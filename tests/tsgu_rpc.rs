//! MS-TSGU over the RPC transport: the TSG_PACKET family in NDR, the TsProxy calls and the client.
//! The octets are derived from the IDL of appendix A and the examples of 4.1.1 (which are symbolic);
//! the NDR rules are the author's reading of C706 chapter 14, which the store does not hold, so the
//! vectors prove the code does what `docs/notes/tsgu_rpc.md` says, not that a Windows gateway agrees.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::ignored_unit_patterns,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;

use rdpkit::Error;
use rdpkit::rpce::{
    self, Body, ContextResult, NDR_SYNTAX, PFC_FIRST_FRAG, PFC_LAST_FRAG, Pdu, RESULT_ACCEPTANCE,
};
use rdpkit::tsgu::Opaque;
use rdpkit::tsgu_rpc::{
    AuthorizeInfo, Call, ContextHandle, E_PROXY_NAP_ACCESSDENIED, E_PROXY_QUARANTINE_ACCESSDENIED,
    ERROR_GRACEFUL_DISCONNECT, EndpointInfo, Event, InitialPacket, MessageBody, MsgResponse, Op,
    PacketAuth, PacketReauth, PacketResponse, QuarEncResponse, QuarRequest,
    RPC_S_CALL_CANCELLED_HRESULT, RedirectionFlags, Return, State, StringMessage,
    TS_PROXY_INTERFACE, TSG_MESSAGING_CAP_CONSENT_SIGN, TSG_MESSAGING_CAP_SERVICE_MSG,
    TSG_NAP_CAPABILITY_IDLE_TIMEOUT, TSG_NAP_CAPABILITY_QUAR_SOH, TsProxyClient, TsProxyConfig,
    TsgPacket, VersionCaps,
};

fn le(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn handle(n: u8) -> ContextHandle {
    let mut h = [0u8; 20];
    h[4..].fill(n);
    ContextHandle(h)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ---------------------------------------------------------------------------------------------
// The octets.
// ---------------------------------------------------------------------------------------------

#[test]
fn create_tunnel_request_octets() {
    // The TSG_PACKET of the 4.1.1 example: version caps with one NAP capability of 1.
    let p = TsgPacket::VersionCaps(VersionCaps::new(1));
    let mut want = Vec::new();
    want.extend_from_slice(&le(&[0x5643, 0x5643, 0x0002_0000])); // packetId, discriminant, arm pointer
    want.extend_from_slice(&[0x52, 0x54, 0x00, 0x00]); // ComponentId 0x5452, PacketId 0
    want.extend_from_slice(&le(&[0x0002_0004, 1])); // TSGCaps pointer, numCapabilities
    want.extend_from_slice(&[1, 0, 1, 0, 0, 0]); // major 1, minor 1, quarantineCapabilities 0
    want.extend_from_slice(&[0, 0]); // pad to the array's four-octet alignment
    want.extend_from_slice(&le(&[1, 1, 1, 1])); // max_count, capabilityType, discriminant, capabilities
    assert_eq!(want.len(), 48);
    let call = Call::CreateTunnel { packet: p.clone() };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(call.opnum(), 1);
    assert_eq!(Call::decode(1, &want).unwrap(), call);
    assert_eq!(TsgPacket::decode(&want).unwrap(), p);
}

#[test]
fn create_channel_request_octets() {
    // 4.1.1: one resource name "myTsMachine", no alternates, Port 222101507.
    let ep = EndpointInfo {
        resource_names: vec!["myTsMachine".into()],
        alternate_names: vec![],
        port: EndpointInfo::port_word(3389),
    };
    assert_eq!(ep.port, 222_101_507);
    let h = handle(0xAB);
    let call = Call::CreateChannel {
        tunnel: h,
        endpoint: ep,
    };
    let mut want = Vec::new();
    want.extend_from_slice(&h.0);
    want.extend_from_slice(&le(&[0x0002_0000, 1, 0])); // resourceName, numResourceNames, alternate (NULL)
    want.extend_from_slice(&[0, 0, 0, 0]); // numAlternateResourceNames and its pad
    want.extend_from_slice(&le(&[222_101_507]));
    want.extend_from_slice(&le(&[1, 0x0002_0004])); // max_count, the element's referent id
    want.extend_from_slice(&le(&[12, 0, 12])); // the string: maximum, offset, actual (with the terminator)
    want.extend_from_slice(&utf16("myTsMachine"));
    want.extend_from_slice(&[0, 0]);
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(Call::decode(4, &want).unwrap(), call);
}

#[test]
fn send_to_server_octets_of_the_example() {
    // 4.1.1: handle 00000000 36411841 dd2d8443 836382cc b6eaf3f9, one buffer of {04 00 00 03}; network byte order.
    let h = ContextHandle([
        0x00, 0x00, 0x00, 0x00, 0x36, 0x41, 0x18, 0x41, 0xdd, 0x2d, 0x84, 0x43, 0x83, 0x63, 0x82,
        0xcc, 0xb6, 0xea, 0xf3, 0xf9,
    ]);
    let call = Call::SendToServer {
        channel: h,
        buffers: vec![Opaque(vec![4, 0, 0, 3])],
    };
    let mut want = h.0.to_vec();
    want.extend_from_slice(&[0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 4, 4, 0, 0, 3]);
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(Call::decode(9, &want).unwrap(), call);
    // Three buffers: the lengths come first, then the data; the total counts a length word per buffer.
    let c3 = Call::SendToServer {
        channel: h,
        buffers: vec![Opaque(vec![1; 2]), Opaque(vec![]), Opaque(vec![3; 3])],
    };
    let e = c3.encode().unwrap();
    assert_eq!(
        &e[20..40],
        &[0, 0, 0, 17, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3]
    );
    assert_eq!(&e[40..], &[1, 1, 3, 3, 3]);
    assert_eq!(Call::decode(9, &e).unwrap(), c3);
}

#[test]
fn send_to_server_rules_of_3_2_6_2_1() {
    let h = handle(1);
    let enc = |b: Vec<Vec<u8>>| {
        Call::SendToServer {
            channel: h,
            buffers: b.into_iter().map(Opaque).collect(),
        }
        .encode()
    };
    assert!(enc(vec![]).is_err());
    assert!(enc(vec![vec![]]).is_err()); // buffer1Length must be non-zero
    assert!(enc(vec![vec![1]; 4]).is_err()); // at most three buffers
    assert!(enc(vec![vec![0; 32768]]).is_err()); // pRpcMessage is at most 32768 octets
    assert!(enc(vec![vec![0; 32768 - 32]]).is_ok());
    let good = enc(vec![vec![9, 9]]).unwrap();
    let mut z = good.clone();
    z[23] = 0; // totalDataBytes 0
    assert!(Call::decode(9, &z).is_err());
    let mut n = good.clone();
    n[27] = 4; // numBuffers 4
    assert!(Call::decode(9, &n).is_err());
    let mut t = good.clone();
    t[23] = 5; // total smaller than the lengths add up to
    assert!(Call::decode(9, &t).is_err());
    let mut b = good.clone();
    b[31] = 0; // buffer1Length 0
    assert!(Call::decode(9, &b).is_err());
    assert_eq!(
        Call::decode(9, &good[..good.len() - 1]),
        Err(Error::Truncated)
    );
}

fn quar_enc(caps: u32) -> QuarEncResponse {
    QuarEncResponse {
        flags: 0,
        cert_chain: Some("CERT".into()),
        nonce: [0x11; 16],
        version_caps: Some(VersionCaps::new(caps)),
    }
}

#[test]
fn quarenc_response_octets() {
    let p = TsgPacket::QuarEncResponse(quar_enc(0x1B));
    let r = Return::CreateTunnel {
        packet: Some(p.clone()),
        tunnel: handle(7),
        tunnel_id: 1,
        result: 0,
    };
    let mut want = Vec::new();
    want.extend_from_slice(&le(&[0x0002_0000, 0x4552, 0x4552, 0x0002_0004])); // out pointer, packetId, disc, arm
    want.extend_from_slice(&le(&[0, 5, 0x0002_0008])); // flags, certChainLen (4 + NUL), certChainData
    want.extend_from_slice(&[0x11; 16]); // nonce
    want.extend_from_slice(&le(&[0x0002_000C])); // versionCaps pointer
    want.extend_from_slice(&le(&[5, 0, 5])); // the certificate string
    want.extend_from_slice(&utf16("CERT"));
    want.extend_from_slice(&[0, 0]);
    want.extend_from_slice(&[0, 0]); // pad to four for the versionCaps pointee: 20 + 12 + 16 + 4 + 12 + 10 = 74 -> 76
    want.extend_from_slice(&[0x52, 0x54, 0, 0]); // header
    want.extend_from_slice(&le(&[0x0002_0010, 1]));
    want.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&le(&[1, 1, 1, 0x1B]));
    want.extend_from_slice(&handle(7).0);
    want.extend_from_slice(&le(&[1, 0]));
    assert_eq!(r.encode().unwrap(), want);
    assert_eq!(Return::decode(1, &want).unwrap(), r);
}

// ---------------------------------------------------------------------------------------------
// Round trips and hostile input.
// ---------------------------------------------------------------------------------------------

fn msg(body: MessageBody, present: bool) -> MsgResponse {
    MsgResponse {
        msg_id: 1,
        is_present: present,
        message: body,
    }
}

fn all_packets() -> Vec<TsgPacket> {
    let vc = VersionCaps::new(0x1F);
    let auth = PacketAuth {
        version_caps: vc.clone(),
        cookie: Opaque(vec![1, 2, 3, 4, 5]),
    };
    let service = StringMessage {
        display_mandatory: true,
        consent_mandatory: false,
        text: "Test".into(),
    };
    vec![
        TsgPacket::Header {
            component_id: 0x5452,
            packet_id: 9,
        },
        TsgPacket::VersionCaps(vc.clone()),
        TsgPacket::VersionCaps(VersionCaps {
            capabilities: vec![],
            ..vc.clone()
        }),
        TsgPacket::QuarConfigRequest { flags: 3 },
        TsgPacket::QuarRequest(QuarRequest {
            flags: 0,
            machine_name: "mymachine".into(),
            data: Some(Opaque(vec![7; 33])),
        }),
        TsgPacket::QuarRequest(QuarRequest {
            flags: 5,
            machine_name: String::new(),
            data: None,
        }),
        TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(vec![9; 10]),
            redirection: RedirectionFlags {
                drive_disabled: true,
                pnp_disabled: true,
                ..RedirectionFlags::default()
            },
        }),
        TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(vec![]),
            redirection: RedirectionFlags::default(),
        }),
        TsgPacket::QuarEncResponse(quar_enc(3)),
        TsgPacket::QuarEncResponse(QuarEncResponse {
            cert_chain: None,
            version_caps: None,
            ..quar_enc(0)
        }),
        TsgPacket::CapsResponse {
            quar_enc: quar_enc(0x0F),
            consent: msg(
                MessageBody::Consent(StringMessage {
                    text: "Consent \u{1F600} text".into(),
                    ..service.clone()
                }),
                true,
            ),
        },
        TsgPacket::MsgRequest {
            max_messages_per_batch: 1,
        },
        TsgPacket::MsgResponse(msg(MessageBody::Service(service.clone()), true)),
        TsgPacket::MsgResponse(msg(
            MessageBody::Reauth {
                tunnel_context: 0x0102_0304_0506_0708,
            },
            true,
        )),
        TsgPacket::Auth(auth.clone()),
        TsgPacket::Auth(PacketAuth {
            cookie: Opaque(vec![]),
            ..auth.clone()
        }),
        TsgPacket::Reauth(PacketReauth {
            tunnel_context: u64::MAX - 1,
            initial: InitialPacket::VersionCaps(vc),
        }),
        TsgPacket::Reauth(PacketReauth {
            tunnel_context: 77,
            initial: InitialPacket::Auth(auth),
        }),
    ]
}

#[test]
fn every_packet_round_trips() {
    for p in all_packets() {
        let b = p.encode().unwrap();
        assert_eq!(TsgPacket::decode(&b).unwrap(), p, "{p:?}");
        // As a call and as an out parameter.
        let c = Call::MakeTunnelCall {
            tunnel: handle(2),
            proc_id: 1,
            packet: p.clone(),
        };
        assert_eq!(Call::decode(3, &c.encode().unwrap()).unwrap(), c);
        let r = Return::Packet {
            opnum: 3,
            packet: Some(p),
            result: 0,
        };
        assert_eq!(Return::decode(3, &r.encode().unwrap()).unwrap(), r);
    }
    let r = Return::Packet {
        opnum: 2,
        packet: None,
        result: RPC_S_CALL_CANCELLED_HRESULT,
    };
    assert_eq!(r.encode().unwrap(), le(&[0, RPC_S_CALL_CANCELLED_HRESULT]));
    assert_eq!(Return::decode(2, &r.encode().unwrap()).unwrap(), r);
}

#[test]
fn reauth_packet_aligns_its_tunnel_context_to_eight() {
    let p = TsgPacket::Reauth(PacketReauth {
        tunnel_context: 0x1122_3344_5566_7788,
        initial: InitialPacket::VersionCaps(VersionCaps::new(1)),
    });
    let b = p.encode().unwrap();
    // packetId, discriminant, referent id: 12 octets, then four of padding so the __int64 sits at 16.
    assert_eq!(&b[..4], &0x5250u32.to_le_bytes());
    assert_eq!(&b[12..16], &[0; 4]);
    assert_eq!(&b[16..24], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&b[24..28], &0x5643u32.to_le_bytes());
}

#[test]
fn counts_pointers_and_discriminants_are_checked() {
    let good = TsgPacket::QuarRequest(QuarRequest {
        flags: 0,
        machine_name: "m".into(),
        data: Some(Opaque(vec![1, 2, 3])),
    })
    .encode()
    .unwrap();
    // Layout: packetId, disc, ptr | flags, namePtr, nameLength, dataPtr, dataLen | string | array.
    let set = |at: usize, v: u32| {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        b
    };
    assert_eq!(
        TsgPacket::decode(&set(4, 0x5152 + 1)),
        Err(Error::Invalid("union discriminant"))
    );
    assert!(TsgPacket::decode(&set(8, 0)).is_err(), "NULL arm pointer");
    assert!(
        TsgPacket::decode(&set(0, 0x1234)).is_err(),
        "unknown packetId"
    );
    // A string with a non-zero offset is not a string this layer reads.
    assert!(TsgPacket::decode(&set(36, 1)).is_err());
    // nameLength outside 0..=513, and different from the string's maximum count.
    assert!(TsgPacket::decode(&set(20, 514)).is_err());
    assert!(TsgPacket::decode(&set(20, 3)).is_err());
    // dataLen over 8000 or not equal to the array's maximum count.
    assert!(TsgPacket::decode(&set(28, 8001)).is_err());
    assert!(TsgPacket::decode(&set(28, 2)).is_err());
    // A NULL pointer with a non-zero count (MS-RPCE 3.1.1.5.3.3.1.2).
    assert!(TsgPacket::decode(&set(24, 0)).is_err());
    assert!(TsgPacket::decode(&set(16, 0)).is_err());
    // A huge count with no octets behind it is an error and no allocation.
    let vc = TsgPacket::VersionCaps(VersionCaps::new(1))
        .encode()
        .unwrap();
    let mut huge = vc.clone();
    huge[20..24].copy_from_slice(&32u32.to_le_bytes());
    huge[32..36].copy_from_slice(&32u32.to_le_bytes());
    assert_eq!(TsgPacket::decode(&huge), Err(Error::Truncated));
    let mut over = vc.clone();
    over[20..24].copy_from_slice(&33u32.to_le_bytes());
    assert_eq!(
        TsgPacket::decode(&over),
        Err(Error::Invalid("count outside its range"))
    );
    // A capability type other than NAP is not a union arm.
    let mut cap = vc.clone();
    cap[36..40].copy_from_slice(&2u32.to_le_bytes());
    cap[40..44].copy_from_slice(&2u32.to_le_bytes());
    assert!(TsgPacket::decode(&cap).is_err());
    // A message type outside 1..=3.
    let m = TsgPacket::MsgResponse(msg(MessageBody::Reauth { tunnel_context: 1 }, true))
        .encode()
        .unwrap();
    let mut mt = m.clone();
    mt[16..20].copy_from_slice(&9u32.to_le_bytes());
    mt[24..28].copy_from_slice(&9u32.to_le_bytes());
    assert!(TsgPacket::decode(&mt).is_err());
    // Ranges on the way out: a name or cookie past its bound.
    assert!(
        TsgPacket::QuarRequest(QuarRequest {
            flags: 0,
            machine_name: "x".repeat(513),
            data: None
        })
        .encode()
        .is_err()
    );
    assert!(
        TsgPacket::QuarRequest(QuarRequest {
            flags: 0,
            machine_name: String::new(),
            data: Some(Opaque(vec![0; 8001]))
        })
        .encode()
        .is_err()
    );
    assert!(
        TsgPacket::VersionCaps(VersionCaps {
            capabilities: vec![0; 33],
            ..VersionCaps::new(0)
        })
        .encode()
        .is_err()
    );
    let ep = |n: usize, a: usize| EndpointInfo {
        resource_names: vec!["h".into(); n],
        alternate_names: vec!["a".into(); a],
        port: 3,
    };
    for (n, a, ok) in [
        (0, 0, false),
        (1, 0, true),
        (50, 3, true),
        (51, 0, false),
        (1, 4, false),
    ] {
        let r = Call::CreateChannel {
            tunnel: handle(1),
            endpoint: ep(n, a),
        }
        .encode();
        assert_eq!(r.is_ok(), ok, "{n} {a}");
        if let Ok(b) = r {
            assert!(Call::decode(4, &b).is_ok());
        }
    }
}

#[test]
fn hostile_stubs_never_panic() {
    let mut samples: Vec<(u16, Vec<u8>)> = Vec::new();
    for p in all_packets() {
        samples.push((
            1,
            Call::CreateTunnel { packet: p.clone() }.encode().unwrap(),
        ));
        samples.push((
            3,
            Return::Packet {
                opnum: 3,
                packet: Some(p),
                result: 0,
            }
            .encode()
            .unwrap(),
        ));
    }
    samples.push((
        4,
        Call::CreateChannel {
            tunnel: handle(1),
            endpoint: EndpointInfo {
                resource_names: vec!["a".into(), "b".into()],
                alternate_names: vec!["c".into()],
                port: 3,
            },
        }
        .encode()
        .unwrap(),
    ));
    samples.push((
        9,
        Call::SendToServer {
            channel: handle(1),
            buffers: vec![Opaque(vec![1, 2, 3])],
        }
        .encode()
        .unwrap(),
    ));
    for (op, s) in &samples {
        for n in 0..s.len() {
            let _ = Call::decode(*op, &s[..n]);
            let _ = Return::decode(*op, &s[..n]);
        }
        for i in 0..s.len() {
            for v in [0x00u8, 0xFF, 0x80, 0x01] {
                let mut m = s.clone();
                m[i] = v;
                let _ = Call::decode(*op, &m);
                let _ = Return::decode(*op, &m);
            }
        }
    }
    assert!(matches!(Call::decode(0, &[]), Err(Error::Unsupported(_))));
    assert!(matches!(Call::decode(5, &[]), Err(Error::Unsupported(_))));
    assert!(matches!(
        Return::decode(8, &[0; 4]),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn close_calls_and_returns() {
    let h = handle(3);
    for (op, c) in [
        (6, Call::CloseChannel { channel: h }),
        (7, Call::CloseTunnel { tunnel: h }),
        (8, Call::SetupReceivePipe { channel: h }),
    ] {
        let e = c.encode().unwrap();
        assert_eq!(e, h.0.to_vec());
        assert_eq!(c.opnum(), op);
        assert_eq!(Call::decode(op, &e).unwrap(), c);
    }
    let r = Return::Close {
        opnum: 6,
        handle: ContextHandle([0; 20]),
        result: 0,
    };
    assert_eq!(r.encode().unwrap(), vec![0; 24]);
    assert!(
        matches!(Return::decode(6, &[0; 24]).unwrap(), Return::Close { handle, .. } if handle.is_null())
    );
    assert_eq!(
        Return::SendToServer { result: 0x4E3 }.encode().unwrap(),
        vec![0xE3, 4, 0, 0]
    );
    assert_eq!(
        Return::decode(4, &[&handle(9).0[..], &le(&[5, 0])].concat()).unwrap(),
        Return::CreateChannel {
            channel: handle(9),
            channel_id: 5,
            result: 0
        }
    );
}

#[test]
fn nothing_secret_reaches_debug_output() {
    let a = TsgPacket::Auth(PacketAuth {
        version_caps: VersionCaps::new(1),
        cookie: Opaque(b"COOKIESECRET".to_vec()),
    });
    let r = TsgPacket::Response(PacketResponse {
        flags: 0,
        reserved: 0,
        response_data: Opaque(b"SOHRESPONSE".to_vec()),
        redirection: RedirectionFlags::default(),
    });
    let s = Call::SendToServer {
        channel: handle(1),
        buffers: vec![Opaque(b"RELAYEDSECRET".to_vec())],
    };
    for d in [
        format!("{a:?}"),
        format!("{r:?}"),
        format!("{s:?}"),
        format!("{:?}", Event::PipeData(Opaque(b"RELAYEDSECRET".to_vec()))),
    ] {
        assert!(!d.contains("SECRET") && !d.contains("SOHRESPONSE"), "{d}");
        assert!(d.contains("octets"));
    }
    let e = TsgPacket::decode(&[1, 2, 3]).unwrap_err();
    assert!(!format!("{e}").contains('1'));
}

// ---------------------------------------------------------------------------------------------
// A minimal in-test server and the client against it.
// ---------------------------------------------------------------------------------------------

struct Server {
    buf: Vec<u8>,
    stubs: BTreeMap<u32, (u16, Vec<u8>)>,
}

enum Got {
    Bind(u32),
    Call(u32, Call),
}

impl Server {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            stubs: BTreeMap::new(),
        }
    }

    fn read(&mut self, bytes: &[u8]) -> Vec<Got> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(n) = Pdu::frame_len(&self.buf).unwrap() {
            if self.buf.len() < n {
                break;
            }
            let p = Pdu::decode(&self.buf[..n]).unwrap();
            self.buf.drain(..n);
            match p.body {
                Body::Bind(b) => {
                    assert_eq!(b.contexts[0].abstract_syntax, TS_PROXY_INTERFACE);
                    out.push(Got::Bind(p.call_id));
                }
                Body::Request { opnum, stub, .. } => {
                    let e = self.stubs.entry(p.call_id).or_insert((opnum, Vec::new()));
                    e.1.extend_from_slice(&stub);
                    if p.pfc_flags & PFC_LAST_FRAG != 0 {
                        let (op, st) = self.stubs.remove(&p.call_id).unwrap();
                        out.push(Got::Call(p.call_id, Call::decode(op, &st).unwrap()));
                    }
                }
                _ => panic!("unexpected PDU from the client"),
            }
        }
        out
    }
}

fn bind_ack(call_id: u32) -> Vec<u8> {
    Pdu {
        pfc_flags: 3,
        call_id,
        body: Body::BindAck(rpce::BindAckBody {
            max_xmit_frag: 5840,
            max_recv_frag: 5840,
            assoc_group_id: 1,
            sec_addr: vec![],
            results: vec![ContextResult {
                result: RESULT_ACCEPTANCE,
                reason: 0,
                transfer_syntax: NDR_SYNTAX,
            }],
        }),
        auth: None,
    }
    .encode()
    .unwrap()
}

fn reply(call_id: u32, r: &Return) -> Vec<u8> {
    let stub = r.encode().unwrap();
    resp_pdu(call_id, PFC_FIRST_FRAG | PFC_LAST_FRAG, &stub)
}

fn resp_pdu(call_id: u32, flags: u8, stub: &[u8]) -> Vec<u8> {
    Pdu {
        pfc_flags: flags,
        call_id,
        body: Body::Response {
            alloc_hint: u32::try_from(stub.len()).unwrap(),
            context_id: 0,
            cancel_count: 0,
            stub: stub.to_vec(),
        },
        auth: None,
    }
    .encode()
    .unwrap()
}

fn fault(call_id: u32, status: u32) -> Vec<u8> {
    Pdu {
        pfc_flags: 3,
        call_id,
        body: Body::Fault {
            alloc_hint: 0,
            context_id: 0,
            cancel_count: 0,
            status,
            has_extended_error: false,
        },
        auth: None,
    }
    .encode()
    .unwrap()
}

fn up() -> (TsProxyClient, Server) {
    let mut c = TsProxyClient::new(TsProxyConfig::default(), None).unwrap();
    let mut s = Server::new();
    let b = c.start().unwrap();
    let Got::Bind(id) = s.read(&b).remove(0) else {
        panic!()
    };
    let o = c.feed(&bind_ack(id)).unwrap();
    assert_eq!(o.events, vec![Event::Bound]);
    assert_eq!(c.state(), State::Ready);
    (c, s)
}

fn one(s: &mut Server, bytes: &[u8]) -> (u32, Call) {
    let mut v = s.read(bytes);
    assert_eq!(v.len(), 1);
    let Got::Call(id, c) = v.remove(0) else {
        panic!()
    };
    (id, c)
}

const CAPS: u32 = TSG_NAP_CAPABILITY_QUAR_SOH
    | TSG_NAP_CAPABILITY_IDLE_TIMEOUT
    | TSG_MESSAGING_CAP_CONSENT_SIGN
    | TSG_MESSAGING_CAP_SERVICE_MSG;

fn tunnel(c: &mut TsProxyClient, s: &mut Server) -> u32 {
    let b = c
        .create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(CAPS)))
        .unwrap();
    let (id, call) = one(s, &b);
    assert!(matches!(
        call,
        Call::CreateTunnel {
            packet: TsgPacket::VersionCaps(_)
        }
    ));
    id
}

fn tunnel_reply(id: u32, caps: u32) -> Vec<u8> {
    reply(
        id,
        &Return::CreateTunnel {
            packet: Some(TsgPacket::QuarEncResponse(quar_enc(caps))),
            tunnel: handle(1),
            tunnel_id: 42,
            result: 0,
        },
    )
}

fn authorized(c: &mut TsProxyClient, s: &mut Server, caps: u32) {
    let id = tunnel(c, s);
    let o = c.feed(&tunnel_reply(id, caps)).unwrap();
    assert!(matches!(o.events[0], Event::TunnelCreated(_)));
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, call) = one(s, &b);
    assert!(matches!(call, Call::AuthorizeTunnel { tunnel, .. } if tunnel == handle(1)));
    let r = Return::Packet {
        opnum: 2,
        packet: Some(TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(vec![]),
            redirection: RedirectionFlags::default(),
        })),
        result: 0,
    };
    c.feed(&reply(id, &r)).unwrap();
    assert_eq!(c.state(), State::Authorized);
}

/// Packet integrity, a token of eight zero octets, and no header signing from the server.
struct NullAuth;

impl rpce::Auth for NullAuth {
    fn auth_type(&self) -> u8 {
        rpce::AUTHN_WINNT
    }
    fn level(&self) -> u8 {
        rpce::AUTHN_LEVEL_PKT_INTEGRITY
    }
    fn context_id(&self) -> u32 {
        1
    }
    fn initiate(&mut self) -> Result<Vec<u8>, Error> {
        Ok(vec![1])
    }
    fn step(&mut self, _: &[u8]) -> Result<rpce::AuthStep, Error> {
        Ok(rpce::AuthStep::Done)
    }
    fn token_len(&self) -> usize {
        8
    }
    fn protect(&mut self, _: &[u8], _: &mut [u8], _: &[u8], _: &mut [u8]) -> Result<(), Error> {
        Ok(())
    }
    fn unprotect(&mut self, _: &[u8], _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}

/// A server PDU with the security context's trailer on it.
fn secured(pdu: &[u8]) -> Vec<u8> {
    let mut p = Pdu::decode(pdu).unwrap();
    p.auth = Some(rpce::AuthTrailer {
        auth_type: rpce::AUTHN_WINNT,
        auth_level: rpce::AUTHN_LEVEL_PKT_INTEGRITY,
        context_id: 1,
        token: vec![0; 8],
    });
    p.encode().unwrap()
}

/// The call id, the stub of the one request in `bytes` and whether a verification trailer is in it.
fn trailed(bytes: &[u8]) -> (u32, Vec<u8>, bool) {
    let p = Pdu::decode(bytes).unwrap();
    let Body::Request { stub, .. } = p.body else {
        panic!("not a request")
    };
    let found = stub
        .windows(8)
        .any(|w| w == rpce::VERIFICATION_TRAILER_SIGNATURE);
    (p.call_id, stub, found)
}

/// MS-TSGU 3.6.5: `TsProxySetupReceivePipe` and `TsProxySendToServer` carry no verification
/// trailer; the other calls of a connection without header signing do (MS-RPCE 2.2.2.13).
#[test]
fn the_pipe_and_send_calls_carry_no_verification_trailer() {
    let mut c = TsProxyClient::new(TsProxyConfig::default(), Some(Box::new(NullAuth))).unwrap();
    let bind = Pdu::decode(&c.start().unwrap()).unwrap();
    c.feed(&secured(&bind_ack(bind.call_id))).unwrap();
    assert_eq!(c.state(), State::Ready);
    let b = c
        .create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(CAPS)))
        .unwrap();
    let (id, _, found) = trailed(&b);
    assert!(found, "CreateTunnel");
    c.feed(&secured(&tunnel_reply(id, CAPS))).unwrap();
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, _, found) = trailed(&b);
    assert!(found, "AuthorizeTunnel");
    let r = Return::Packet {
        opnum: 2,
        packet: Some(TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(vec![]),
            redirection: RedirectionFlags::default(),
        })),
        result: 0,
    };
    c.feed(&secured(&reply(id, &r))).unwrap();
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _, found) = trailed(&b);
    assert!(found, "CreateChannel");
    let r = Return::CreateChannel {
        channel: handle(2),
        channel_id: 7,
        result: 0,
    };
    c.feed(&secured(&reply(id, &r))).unwrap();
    let b = c.setup_receive_pipe().unwrap();
    let (_, stub, found) = trailed(&b);
    assert!(!found, "SetupReceivePipe");
    assert_eq!(
        stub,
        Call::SetupReceivePipe { channel: handle(2) }
            .encode()
            .unwrap()
    );
    let b = c.send_to_server(vec![vec![4, 0, 0, 3]]).unwrap();
    let (_, stub, found) = trailed(&b);
    assert!(!found, "SendToServer");
    assert_eq!(
        stub,
        Call::SendToServer {
            channel: handle(2),
            buffers: vec![Opaque(vec![4, 0, 0, 3])]
        }
        .encode()
        .unwrap()
    );
}

fn quar_request() -> QuarRequest {
    QuarRequest {
        flags: 0,
        machine_name: "mymachine".into(),
        data: Some(Opaque(vec![0x11; 16])),
    }
}

fn endpoint() -> EndpointInfo {
    EndpointInfo {
        resource_names: vec!["target.example".into()],
        alternate_names: vec![],
        port: EndpointInfo::port_word(3389),
    }
}

#[test]
fn client_runs_the_4_1_1_sequence_against_a_server() {
    let (mut c, mut s) = up();
    // 1. CreateTunnel. The server answers with the consent capability, so a CAPS_RESPONSE.
    let id = tunnel(&mut c, &mut s);
    let r = Return::CreateTunnel {
        packet: Some(TsgPacket::CapsResponse {
            quar_enc: quar_enc(CAPS),
            consent: msg(
                MessageBody::Consent(StringMessage {
                    display_mandatory: true,
                    consent_mandatory: true,
                    text: "Please consent".into(),
                }),
                true,
            ),
        }),
        tunnel: handle(1),
        tunnel_id: 42,
        result: 0,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    let Event::TunnelCreated(t) = &o.events[0] else {
        panic!()
    };
    assert_eq!(
        (t.tunnel_id, t.nonce, t.capabilities),
        (42, [0x11; 16], CAPS)
    );
    assert_eq!(t.cert_chain.as_deref(), Some("CERT"));
    assert_eq!(t.consent.as_ref().unwrap().text, "Please consent");
    assert_eq!(c.state(), State::Connected);
    assert_eq!(c.negotiated_capabilities(), CAPS);
    // Out of sequence: nothing but Authorize is allowed now.
    assert!(c.create_channel(endpoint()).is_err());
    assert!(c.setup_receive_pipe().is_err());
    assert!(c.request_message(1).is_err());
    // 2. AuthorizeTunnel: with idle timeout and SoH negotiated, responseData is the minutes then the SoHR.
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, call) = one(&mut s, &b);
    let Call::AuthorizeTunnel {
        packet: TsgPacket::QuarRequest(q),
        ..
    } = call
    else {
        panic!()
    };
    assert_eq!(q.machine_name, "mymachine");
    let mut data = 15u32.to_le_bytes().to_vec();
    data.extend_from_slice(b"SOHR");
    let r = Return::Packet {
        opnum: 2,
        packet: Some(TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(data),
            redirection: RedirectionFlags {
                clipboard_disabled: true,
                ..RedirectionFlags::default()
            },
        })),
        result: 0,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Authorized(AuthorizeInfo {
            idle_timeout_minutes: 15,
            soh_response: Opaque(b"SOHR".to_vec()),
            redirection: RedirectionFlags {
                clipboard_disabled: true,
                ..RedirectionFlags::default()
            },
        })]
    );
    assert_eq!(c.state(), State::Authorized);
    // 3. The administrative message request is queued; a second one is refused; the server holds it.
    let b = c.request_message(1).unwrap();
    let (msg_id, call) = one(&mut s, &b);
    assert!(matches!(call, Call::MakeTunnelCall { proc_id: 1, .. }));
    assert!(c.request_message(1).is_err());
    // 4. CreateChannel.
    let b = c.create_channel(endpoint()).unwrap();
    let (id, call) = one(&mut s, &b);
    let Call::CreateChannel {
        endpoint: e,
        tunnel,
    } = call
    else {
        panic!()
    };
    assert_eq!((e, tunnel), (endpoint(), handle(1)));
    let r = Return::CreateChannel {
        channel: handle(2),
        channel_id: 7,
        result: 0,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert_eq!(o.events, vec![Event::ChannelCreated { channel_id: 7 }]);
    assert_eq!(c.state(), State::ChannelCreated);
    // 5. The receive pipe, then data both ways.
    assert!(c.send_to_server(vec![vec![1]]).is_err()); // not until the pipe exists
    let b = c.setup_receive_pipe().unwrap();
    let (pipe_id, call) = one(&mut s, &b);
    assert_eq!(call, Call::SetupReceivePipe { channel: handle(2) });
    assert_eq!(c.state(), State::PipeCreated);
    let b = c.send_to_server(vec![vec![4, 0, 0, 3]]).unwrap();
    let (send_id, call) = one(&mut s, &b);
    assert_eq!(
        call,
        Call::SendToServer {
            channel: handle(2),
            buffers: vec![Opaque(vec![4, 0, 0, 3])]
        }
    );
    assert!(
        c.send_to_server(vec![vec![1]]).is_err(),
        "sequential: wait for the first"
    );
    let mut wire = resp_pdu(pipe_id, PFC_FIRST_FRAG, b"from target");
    wire.extend_from_slice(&reply(send_id, &Return::SendToServer { result: 0 }));
    wire.extend_from_slice(&resp_pdu(pipe_id, 0, b" more"));
    let o = c.feed(&wire).unwrap();
    assert_eq!(
        o.events,
        vec![
            Event::PipeData(Opaque(b"from target".to_vec())),
            Event::Sent,
            Event::PipeData(Opaque(b" more".to_vec())),
        ]
    );
    // 6. A service message completes the pending call; the client queues another.
    let r = Return::Packet {
        opnum: 3,
        packet: Some(TsgPacket::MsgResponse(msg(
            MessageBody::Service(StringMessage {
                display_mandatory: true,
                consent_mandatory: false,
                text: "Test".into(),
            }),
            true,
        ))),
        result: 0,
    };
    let o = c.feed(&reply(msg_id, &r)).unwrap();
    assert!(
        matches!(&o.events[0], Event::Message(m) if rdpkit::tsgu_rpc::message_text(m) == Some("Test"))
    );
    let b = c.request_message(1).unwrap();
    let (msg2, _) = one(&mut s, &b);
    // 7. Shutdown: cancel the message call, close the channel, close the tunnel; each when the one
    // before returns, and the pipe's final response arrives in between.
    let b = c.shutdown().unwrap();
    let (cancel_id, call) = one(&mut s, &b);
    assert!(matches!(call, Call::MakeTunnelCall { proc_id: 2, .. }));
    let mut wire = reply(
        msg2,
        &Return::Packet {
            opnum: 3,
            packet: None,
            result: RPC_S_CALL_CANCELLED_HRESULT,
        },
    );
    wire.extend_from_slice(&reply(
        cancel_id,
        &Return::Packet {
            opnum: 3,
            packet: None,
            result: 0,
        },
    ));
    let o = c.feed(&wire).unwrap();
    assert_eq!(o.events, vec![Event::MessageCancelled]);
    let (close_id, call) = one(&mut s, &o.send);
    assert_eq!(call, Call::CloseChannel { channel: handle(2) });
    let mut wire = resp_pdu(
        pipe_id,
        PFC_LAST_FRAG,
        &ERROR_GRACEFUL_DISCONNECT.to_le_bytes(),
    );
    wire.extend_from_slice(&reply(
        close_id,
        &Return::Close {
            opnum: 6,
            handle: ContextHandle([0; 20]),
            result: 0,
        },
    ));
    let o = c.feed(&wire).unwrap();
    assert_eq!(
        o.events,
        vec![
            Event::PipeClosed(ERROR_GRACEFUL_DISCONNECT),
            Event::ChannelClosed
        ]
    );
    let (tun_close, call) = one(&mut s, &o.send);
    assert_eq!(call, Call::CloseTunnel { tunnel: handle(1) });
    let o = c
        .feed(&reply(
            tun_close,
            &Return::Close {
                opnum: 7,
                handle: ContextHandle([0; 20]),
                result: 0,
            },
        ))
        .unwrap();
    assert_eq!(o.events, vec![Event::TunnelClosed]);
    assert_eq!(c.state(), State::Closed);
    assert!(c.shutdown().is_err());
}

#[test]
fn the_server_dropping_the_pipe_ends_the_protocol() {
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, 0);
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _) = one(&mut s, &b);
    c.feed(&reply(
        id,
        &Return::CreateChannel {
            channel: handle(2),
            channel_id: 1,
            result: 0,
        },
    ))
    .unwrap();
    let b = c.setup_receive_pipe().unwrap();
    let (pipe, _) = one(&mut s, &b);
    // 3.2.6.2.2: a final response carries a return code and every code leaves the connection in Tunnel
    // Close Pending; the client then closes the tunnel without a channel close.
    let o = c
        .feed(&resp_pdu(pipe, PFC_LAST_FRAG, &0x59DDu32.to_le_bytes()))
        .unwrap();
    assert_eq!(o.events, vec![Event::PipeClosed(0x59DD)]);
    assert_eq!(c.state(), State::TunnelClosePending);
    let b = c.shutdown().unwrap();
    let (_, call) = one(&mut s, &b);
    assert_eq!(call, Call::CloseTunnel { tunnel: handle(1) });
    // A final response that is not four octets is a protocol error.
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, 0);
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _) = one(&mut s, &b);
    c.feed(&reply(
        id,
        &Return::CreateChannel {
            channel: handle(2),
            channel_id: 1,
            result: 0,
        },
    ))
    .unwrap();
    let b = c.setup_receive_pipe().unwrap();
    let (pipe, _) = one(&mut s, &b);
    assert!(c.feed(&resp_pdu(pipe, PFC_LAST_FRAG, &[1, 2, 3])).is_err());
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn refusals_follow_the_return_tables() {
    // CreateTunnel failing ends the protocol.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    let r = Return::CreateTunnel {
        packet: None,
        tunnel: ContextHandle([0; 20]),
        tunnel_id: 0,
        result: 0x8007_59EE,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Refused {
            op: Op::CreateTunnel,
            result: 0x8007_59EE
        }]
    );
    assert_eq!(c.state(), State::Failed);
    assert!(c.authorize_tunnel(quar_request()).is_err());

    // A success that brings a NULL tunnel handle or the wrong packet is a protocol violation.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    let r = Return::CreateTunnel {
        packet: Some(TsgPacket::QuarEncResponse(quar_enc(0))),
        tunnel: ContextHandle([0; 20]),
        tunnel_id: 1,
        result: 0,
    };
    assert!(c.feed(&reply(id, &r)).is_err());
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    let r = Return::CreateTunnel {
        packet: Some(TsgPacket::QuarConfigRequest { flags: 0 }),
        tunnel: handle(1),
        tunnel_id: 1,
        result: 0,
    };
    assert!(c.feed(&reply(id, &r)).is_err());

    // Authorize: policy denial is Tunnel Close Pending.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    c.feed(&tunnel_reply(id, 0)).unwrap();
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::Packet {
        opnum: 2,
        packet: None,
        result: E_PROXY_NAP_ACCESSDENIED,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Refused {
            op: Op::AuthorizeTunnel,
            result: E_PROXY_NAP_ACCESSDENIED
        }]
    );
    assert_eq!(c.state(), State::TunnelClosePending);
    assert!(c.create_channel(endpoint()).is_err());

    // Quarantine denial still carries a response packet (3.6.4 step 7): reported, then final.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    c.feed(&tunnel_reply(id, 0)).unwrap();
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::Packet {
        opnum: 2,
        packet: Some(TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(b"QUARANTINE".to_vec()),
            redirection: RedirectionFlags::default(),
        })),
        result: E_PROXY_QUARANTINE_ACCESSDENIED,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert!(
        matches!(&o.events[0], Event::Authorized(a) if a.soh_response.0 == b"QUARANTINE" && a.idle_timeout_minutes == 0)
    );
    assert_eq!(
        o.events[1],
        Event::Refused {
            op: Op::AuthorizeTunnel,
            result: E_PROXY_QUARANTINE_ACCESSDENIED
        }
    );
    assert_eq!(c.state(), State::TunnelClosePending);

    // CreateChannel refused: the tunnel is still to be closed.
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, 0);
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::CreateChannel {
        channel: ContextHandle([0; 20]),
        channel_id: 0,
        result: 0x8007_59DA,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert!(matches!(
        o.events[0],
        Event::Refused {
            op: Op::CreateChannel,
            ..
        }
    ));
    assert_eq!(c.state(), State::TunnelClosePending);

    // SendToServer failing: Channel Close Pending, and the channel can still be closed.
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, 0);
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _) = one(&mut s, &b);
    c.feed(&reply(
        id,
        &Return::CreateChannel {
            channel: handle(2),
            channel_id: 1,
            result: 0,
        },
    ))
    .unwrap();
    c.setup_receive_pipe().unwrap();
    let b = c.send_to_server(vec![vec![1]]).unwrap();
    let (id, _) = one(&mut s, &b);
    let o = c
        .feed(&reply(id, &Return::SendToServer { result: 0x4E3 }))
        .unwrap();
    assert_eq!(
        o.events,
        vec![Event::Refused {
            op: Op::SendToServer,
            result: 0x4E3
        }]
    );
    assert_eq!(c.state(), State::ChannelClosePending);

    // An rpc_fault on a call ends the protocol.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    let o = c.feed(&fault(id, 0x1C01_0003)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Fault {
            op: Op::CreateTunnel,
            status: 0x1C01_0003
        }]
    );
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn reauthentication_message_and_cancel_rules() {
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, CAPS);
    assert!(c.cancel_message().is_err(), "nothing pending");
    let b = c.request_message(1).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::Packet {
        opnum: 3,
        packet: Some(TsgPacket::MsgResponse(msg(
            MessageBody::Reauth {
                tunnel_context: 0xDEAD_BEEF_0000_0001,
            },
            true,
        ))),
        result: 0,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::ReauthRequired {
            tunnel_context: 0xDEAD_BEEF_0000_0001
        }]
    );
    // The new connection's first packet carries that context (3.6.4).
    let p = TsgPacket::Reauth(PacketReauth {
        tunnel_context: 0xDEAD_BEEF_0000_0001,
        initial: InitialPacket::VersionCaps(VersionCaps::new(CAPS)),
    });
    assert_eq!(TsgPacket::decode(&p.encode().unwrap()).unwrap(), p);
    // ERROR_ACCESS_DENIED to a message call ends the protocol.
    let b = c.request_message(1).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::Packet {
        opnum: 3,
        packet: None,
        result: 5,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert!(matches!(o.events[0], Event::Refused { result: 5, .. }));
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn negotiated_capabilities_gate_the_response_data_reading() {
    // Without the idle timeout capability every octet of responseData is the SoH response.
    let (mut c, mut s) = up();
    let id = tunnel(&mut c, &mut s);
    c.feed(&tunnel_reply(id, TSG_NAP_CAPABILITY_QUAR_SOH))
        .unwrap();
    let b = c.authorize_tunnel(quar_request()).unwrap();
    let (id, _) = one(&mut s, &b);
    let r = Return::Packet {
        opnum: 2,
        packet: Some(TsgPacket::Response(PacketResponse {
            flags: 0x5152,
            reserved: 0,
            response_data: Opaque(vec![15, 0, 0, 0, 1, 2]),
            redirection: RedirectionFlags::default(),
        })),
        result: 0,
    };
    let o = c.feed(&reply(id, &r)).unwrap();
    assert!(
        matches!(&o.events[0], Event::Authorized(a) if a.idle_timeout_minutes == 0 && a.soh_response.0 == [15, 0, 0, 0, 1, 2])
    );
    // The negotiated capability comes from TSGCaps[0] of the response, not from what was offered.
    assert_eq!(c.negotiated_capabilities(), TSG_NAP_CAPABILITY_QUAR_SOH);
}

#[test]
fn calls_out_of_sequence_and_protocol_violations() {
    let mut c = TsProxyClient::new(TsProxyConfig::default(), None).unwrap();
    assert!(
        c.create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(1)))
            .is_err()
    ); // not bound
    assert!(c.shutdown().is_err());
    let (mut c, mut s) = up();
    let b = c
        .create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(1)))
        .unwrap();
    let (id, _) = one(&mut s, &b);
    assert!(
        c.create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(1)))
            .is_err()
    );
    // A response to a call the client never made.
    let r = Return::SendToServer { result: 0 };
    let mut c2 = c;
    assert!(c2.feed(&reply(id + 100, &r)).is_err());
    assert_eq!(c2.state(), State::Failed);
    // Garbage on the wire.
    let (mut c, _s) = up();
    assert!(c.feed(&[0xFF; 32]).is_err());
    assert_eq!(c.state(), State::Failed);
}

#[test]
#[ignore = "not implemented: needs a capture from a Windows RD Gateway to settle the NDR layouts (C706 chapter 14 is not in the store) and the pipe stub byte order"]
fn windows_capture_vectors() {}

#[test]
fn a_refused_channel_close_drops_the_handle_and_the_tunnel_close_follows() {
    // Mutation audit: a CloseChannel that returns an error still drops the handle, so the next request of the
    // shutdown is the tunnel close and not a second channel close.
    let (mut c, mut s) = up();
    authorized(&mut c, &mut s, 0);
    let b = c.create_channel(endpoint()).unwrap();
    let (id, _) = one(&mut s, &b);
    c.feed(&reply(
        id,
        &Return::CreateChannel {
            channel: handle(2),
            channel_id: 1,
            result: 0,
        },
    ))
    .unwrap();
    let b = c.shutdown().unwrap();
    let (close_id, call) = one(&mut s, &b);
    assert_eq!(call, Call::CloseChannel { channel: handle(2) });
    let o = c
        .feed(&reply(
            close_id,
            &Return::Close {
                opnum: 6,
                handle: ContextHandle([0; 20]),
                result: 0x8007_59DA,
            },
        ))
        .unwrap();
    assert_eq!(
        o.events,
        vec![Event::Refused {
            op: Op::CloseChannel,
            result: 0x8007_59DA
        }]
    );
    let (_, call) = one(&mut s, &o.send);
    assert_eq!(call, Call::CloseTunnel { tunnel: handle(1) });
}
