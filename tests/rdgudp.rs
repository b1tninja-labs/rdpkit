//! MS-TSGU over UDP (RDGUDP): 2.2.11 structures, the fragmentation of 3.8.3 and the client of 3.8.2.
//! The specification has one symbolic example (4.3.1) and no octet dump; the vectors are typed by hand
//! from the field tables, with every multi-byte field little-endian (stated for 2.2.11.9 and 2.2.11.10
//! only; `docs/notes/rdgudp.md`).

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::ignored_unit_patterns,
    clippy::cast_possible_truncation
)]

use rdpkit::Error;
use rdpkit::rdgudp::{
    AASYNDATA_LEN, AUTHN_COOKIE_DATA_LEN, AasynData, AasynDataResp, AuthnCookieData, Client,
    ClientConfig, ConnectFragment, ConnectPkt, ConnectPktResp, DiscPkt, Event, FragmentAssembler,
    Packet, State, correlation_info, fragment_connect, parse_correlation_info,
};
use rdpkit::tsgu::Opaque;

fn syn() -> AasynData {
    AasynData {
        up_stream_mtu: 1500,
        down_stream_mtu: 1500,
        lossy: true,
        send_isn: -1,
    }
}

fn cfg(cookie: Vec<u8>) -> ClientConfig {
    ClientConfig {
        port: 3389,
        authn_cookie: cookie,
        syn: syn(),
        max_attempts: 3,
    }
}

#[test]
fn connect_pkt_octets_of_the_4_3_1_example() {
    // 4.3.1: port 3389, fLossy 1, both MTUs 1500, snSendISN -1, and a cookie (4 octets here).
    let p = Packet::Connect(ConnectPkt {
        port: 3389,
        syn: syn(),
        authn_cookie: Opaque(vec![0xC0, 0x0C, 0x1E, 0x01]),
    });
    let want = vec![
        0x01, 0x00, 0x14, 0x00, // pktID 1, pktLen 20 (everything after the header)
        0x3D, 0x0D, 0x04, 0x00, // usPortNumber, cbAuthnCookieLen
        0xDC, 0x05, 0xDC, 0x05, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, // AASYNDATA
        0xC0, 0x0C, 0x1E, 0x01,
    ];
    assert_eq!(p.encode().unwrap(), want);
    assert_eq!(Packet::decode(&want).unwrap(), p);
    assert_eq!(AASYNDATA_LEN, 12);
}

#[test]
fn connect_pkt_resp_octets_of_the_4_3_1_example() {
    // 4.3.1: result S_OK, both MTUs 1386, snRecvISN -1.
    let p = Packet::ConnectResp(ConnectPktResp {
        syn_response: AasynDataResp {
            up_stream_mtu: 1386,
            down_stream_mtu: 1386,
            recv_isn: -1,
        },
        result: 0,
    });
    let want = vec![
        0x02, 0x00, 0x10, 0x00, 0x6A, 0x05, 0x6A, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    assert_eq!(p.encode().unwrap(), want);
    assert_eq!(Packet::decode(&want).unwrap(), p);
    let Packet::ConnectResp(r) = p else { panic!() };
    assert!(r.succeeded());
    // E_ACCESS_DENIED (0x80070005) is a failure; S_FALSE is not.
    let d = ConnectPktResp {
        result: 0x8007_0005,
        ..r
    };
    assert!(!d.succeeded());
    assert_eq!(d.hresult(), 0x8007_0005);
    assert!(ConnectPktResp { result: 1, ..r }.succeeded());
}

#[test]
fn data_disc_and_fragment_octets() {
    let d = Packet::Data(Opaque(vec![1, 2, 3]));
    assert_eq!(d.encode().unwrap(), vec![3, 0, 3, 0, 1, 2, 3]);
    let x = Packet::Disc(DiscPkt { reason: 0x0102 });
    assert_eq!(
        x.encode().unwrap(),
        vec![4, 0, 8, 0, 2, 1, 0, 0, 0, 0, 0, 0]
    );
    let f = Packet::ConnectFragment(ConnectFragment {
        fragment_id: 1,
        fragment_count: 3,
        fragment: Opaque(vec![9, 9]),
    });
    assert_eq!(
        f.encode().unwrap(),
        vec![5, 0, 8, 0, 1, 0, 3, 0, 2, 0, 9, 9]
    );
    for p in [d, x, f] {
        assert_eq!(Packet::decode(&p.encode().unwrap()).unwrap(), p);
    }
    // pktLen counts what follows the header, so padding after the packet is not part of it.
    let mut padded = vec![3, 0, 1, 0, 7];
    padded.extend_from_slice(&[0; 20]);
    assert_eq!(
        Packet::decode(&padded).unwrap(),
        Packet::Data(Opaque(vec![7]))
    );
}

#[test]
fn correlation_info_octets() {
    let id: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap() + 1);
    let c = correlation_info(&id);
    let mut want = vec![0, 0, 0, 0, 0xAA, 0x1D];
    want.extend_from_slice(&id);
    want.extend_from_slice(&[0x1D, 0xAA, 26, 0]);
    assert_eq!(c.to_vec(), want);
    assert_eq!(parse_correlation_info(&c).unwrap(), id);
    // Trailing octets (the rest of the ClientHello datagram) are not read.
    let mut more = c.to_vec();
    more.extend_from_slice(&[1, 2, 3]);
    assert_eq!(parse_correlation_info(&more).unwrap(), id);
    for at in [0, 4, 22, 24] {
        let mut bad = c;
        bad[at] ^= 1;
        assert!(parse_correlation_info(&bad).is_err(), "{at}");
    }
    assert_eq!(parse_correlation_info(&c[..25]), Err(Error::Truncated));
}

#[test]
fn authn_cookie_data_layout() {
    assert_eq!(AUTHN_COOKIE_DATA_LEN, 1730);
    let a = AuthnCookieData {
        user_name: "DOMAIN\\user".into(),
        primary_scheme: "UDPCookieAuth".into(),
        expiry: 0x01D9_0000_1234_5678,
        server_ip: "10.0.0.5".into(),
        server_name: "target.example.com".into(),
        ts_port: 3389,
    };
    let b = a.encode().unwrap();
    assert_eq!(b.len(), 1730);
    // The fields follow each other at 0, 1042, 1084, 1092, 1206 and 1726, strings in UTF-16LE.
    assert_eq!(&b[..4], &[b'D', 0, b'O', 0]);
    assert_eq!(&b[1042..1046], &[b'U', 0, b'D', 0]);
    assert_eq!(&b[1084..1092], &0x01D9_0000_1234_5678u64.to_le_bytes());
    assert_eq!(&b[1092..1096], &[b'1', 0, b'0', 0]);
    assert_eq!(&b[1206..1210], &[b't', 0, b'a', 0]);
    assert_eq!(&b[1726..], &3389u32.to_le_bytes());
    assert_eq!(AuthnCookieData::decode(&b).unwrap(), a);
    // A string that leaves no room for its terminator does not fit.
    let long = |n: usize| AuthnCookieData {
        server_ip: "1".repeat(n),
        ..a.clone()
    };
    assert!(long(56).encode().is_ok());
    assert!(long(57).encode().is_err());
    assert!(AuthnCookieData::decode(&b[..1729]).is_err());
    assert!(!format!("{a:?}").contains("DOMAIN") && !format!("{a:?}").contains("target"));
    // An unpaired surrogate in a field is an error, not a replacement character.
    let mut bad = b;
    bad[0] = 0x00;
    bad[1] = 0xD8;
    assert!(AuthnCookieData::decode(&bad).is_err());
}

#[test]
fn connect_request_fragments_and_reassembles() {
    let cookie: Vec<u8> = (0..2500u32).map(|i| (i % 253) as u8).collect();
    let pkt = ConnectPkt {
        port: 3389,
        syn: syn(),
        authn_cookie: Opaque(cookie),
    };
    // 3.8.3: the first datagram is padded to MaxUdpPacketSize = uUpStreamMtu - 100.
    let ds = fragment_connect(&pkt, 1400).unwrap();
    assert_eq!(ds.len(), 3); // 2520 octets in pieces of at most 1000
    assert_eq!(ds[0].len(), 1400);
    let sizes: Vec<usize> = ds
        .iter()
        .map(|d| {
            let Packet::ConnectFragment(f) = Packet::decode(d).unwrap() else {
                panic!()
            };
            assert_eq!(f.fragment_count, 3);
            f.fragment.0.len()
        })
        .collect();
    assert_eq!(sizes, vec![1000, 1000, 2520 - 2000]);
    assert_eq!(ds[1].len(), 4 + 6 + 1000);
    // Reassembly in any order, with a duplicate.
    let frags: Vec<ConnectFragment> = ds
        .iter()
        .map(|d| match Packet::decode(d).unwrap() {
            Packet::ConnectFragment(f) => f,
            _ => panic!(),
        })
        .collect();
    let mut a = FragmentAssembler::new();
    assert_eq!(a.push(&frags[2]).unwrap(), None);
    assert_eq!(a.push(&frags[0]).unwrap(), None);
    assert_eq!(a.push(&frags[0]).unwrap(), None);
    let whole = a.push(&frags[1]).unwrap().unwrap();
    assert_eq!(
        Packet::decode(&whole).unwrap(),
        Packet::Connect(pkt.clone())
    );
    // A single-piece request is one fragment of count 1; the assembler is reusable.
    let one = fragment_connect(
        &ConnectPkt {
            authn_cookie: Opaque(vec![1; 10]),
            ..pkt.clone()
        },
        0,
    )
    .unwrap();
    assert_eq!(one.len(), 1);
    let Packet::ConnectFragment(f) = Packet::decode(&one[0]).unwrap() else {
        panic!()
    };
    assert!(a.push(&f).unwrap().is_some());
    // Inconsistent fragments.
    let mut a = FragmentAssembler::new();
    a.push(&frags[0]).unwrap();
    let other_count = ConnectFragment {
        fragment_count: 4,
        ..frags[1].clone()
    };
    assert!(a.push(&other_count).is_err());
    let differs = ConnectFragment {
        fragment: Opaque(vec![0; 3]),
        ..frags[0].clone()
    };
    assert!(a.push(&differs).is_err());
    let out_of_range = ConnectFragment {
        fragment_id: 3,
        ..frags[0].clone()
    };
    assert!(FragmentAssembler::new().push(&out_of_range).is_err());
    // Bounds: more than 70 fragments cannot be described, nor sent.
    let big = ConnectPkt {
        authn_cookie: Opaque(vec![0; 65_519]),
        ..pkt
    };
    assert_eq!(fragment_connect(&big, 0).unwrap().len(), 66);
    // pktLen is sixteen bits: a cookie that makes the request longer than that cannot be encoded.
    let too_big = ConnectPkt {
        authn_cookie: Opaque(vec![0; 65_520]),
        ..big.clone()
    };
    assert!(fragment_connect(&too_big, 0).is_err());
    let wire = Packet::ConnectFragment(ConnectFragment {
        fragment_id: 0,
        fragment_count: 71,
        fragment: Opaque(vec![]),
    })
    .encode()
    .unwrap();
    assert!(Packet::decode(&wire).is_err());
}

/// What an in-test RDGUDP server does with the client's plaintext datagrams.
struct Server {
    asm: FragmentAssembler,
}

impl Server {
    fn connect(&mut self, ds: &[Vec<u8>]) -> Option<ConnectPkt> {
        for d in ds {
            match Packet::decode(d).unwrap() {
                Packet::ConnectFragment(f) => {
                    if let Some(w) = self.asm.push(&f).unwrap() {
                        let Packet::Connect(c) = Packet::decode(&w).unwrap() else {
                            panic!()
                        };
                        return Some(c);
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        None
    }
}

fn resp(result: u64) -> Vec<u8> {
    Packet::ConnectResp(ConnectPktResp {
        syn_response: AasynDataResp {
            up_stream_mtu: 1386,
            down_stream_mtu: 1300,
            recv_isn: 7,
        },
        result,
    })
    .encode()
    .unwrap()
}

#[test]
fn client_connects_transfers_data_and_disconnects() {
    let cookie = vec![0xAB; 1500];
    let mut c = Client::new(cfg(cookie.clone())).unwrap();
    assert_eq!(c.state(), State::Idle);
    assert!(c.send_data(b"x").is_err());
    let ds = c.start().unwrap();
    assert_eq!(c.state(), State::Connecting);
    assert_eq!(ds[0].len(), 1400); // the first datagram is padded to uUpStreamMtu - 100
    let mut s = Server {
        asm: FragmentAssembler::new(),
    };
    let got = s.connect(&ds).unwrap();
    assert_eq!(
        (got.port, got.syn, got.authn_cookie.0),
        (3389, syn(), cookie)
    );
    // Data before the response is a protocol error; so is a second start.
    assert!(c.start().is_err());
    let e = c.feed(&resp(0)).unwrap().unwrap();
    assert_eq!(
        e,
        Event::Connected {
            up_stream_mtu: 1386,
            down_stream_mtu: 1300,
            recv_isn: 7
        }
    );
    assert_eq!(c.state(), State::Connected);
    assert_eq!(c.fragment_limit(), 1300); // the smaller of the two (3.8.2 step 7)
    // Data both ways.
    let d = c.send_data(b"rdp udp data").unwrap();
    assert_eq!(
        Packet::decode(&d).unwrap(),
        Packet::Data(Opaque(b"rdp udp data".to_vec()))
    );
    let e = c
        .feed(
            &Packet::Data(Opaque(b"from target".to_vec()))
                .encode()
                .unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(e, Event::Data(Opaque(b"from target".to_vec())));
    // The server's DISC_PKT ends the connection.
    let e = c
        .feed(&Packet::Disc(DiscPkt { reason: 5 }).encode().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(e, Event::Disconnected { reason: 5 });
    assert_eq!(c.state(), State::Disconnected);
    assert!(c.send_data(b"x").is_err());
    // A client-initiated disconnect.
    let mut c = Client::new(cfg(vec![1])).unwrap();
    c.start().unwrap();
    c.feed(&resp(0)).unwrap();
    let b = c.disconnect(9).unwrap();
    assert_eq!(
        Packet::decode(&b).unwrap(),
        Packet::Disc(DiscPkt { reason: 9 })
    );
    assert_eq!(c.state(), State::Disconnected);
    assert!(c.disconnect(1).is_err());
}

#[test]
fn refusal_retransmission_and_sequence_violations() {
    // The server refuses: the client fails (3.8.2 step 6).
    let mut c = Client::new(cfg(vec![1])).unwrap();
    c.start().unwrap();
    let e = c.feed(&resp(0x8007_0005)).unwrap().unwrap();
    assert_eq!(
        e,
        Event::Refused {
            result: 0x8007_0005
        }
    );
    assert_eq!(c.state(), State::Failed);
    // No answer: the request goes again, up to max_attempts, then the client fails (step 3).
    let mut c = Client::new(cfg(vec![1; 2000])).unwrap();
    let first = c.start().unwrap();
    assert_eq!(c.on_timeout().unwrap(), first);
    assert_eq!(c.on_timeout().unwrap(), first);
    assert!(c.on_timeout().is_err());
    assert_eq!(c.state(), State::Failed);
    // A response after a retransmission still connects.
    let mut c = Client::new(cfg(vec![1])).unwrap();
    c.start().unwrap();
    c.on_timeout().unwrap();
    assert!(matches!(
        c.feed(&resp(0)).unwrap(),
        Some(Event::Connected { .. })
    ));
    assert!(c.on_timeout().is_err(), "no retransmission once connected");
    // Packets that do not fit the phase fail the client: data before the response, a second response,
    // a client-to-server packet.
    for p in [
        Packet::Data(Opaque(vec![1])),
        Packet::ConnectFragment(ConnectFragment {
            fragment_id: 0,
            fragment_count: 1,
            fragment: Opaque(vec![]),
        }),
    ] {
        let mut c = Client::new(cfg(vec![1])).unwrap();
        c.start().unwrap();
        assert!(c.feed(&p.encode().unwrap()).is_err());
        assert_eq!(c.state(), State::Failed);
    }
    let mut c = Client::new(cfg(vec![1])).unwrap();
    c.start().unwrap();
    c.feed(&resp(0)).unwrap();
    assert!(c.feed(&resp(0)).is_err());
    assert_eq!(c.state(), State::Failed);
    // Garbage once connected fails the client; garbage while connecting is dropped (the next datagram may be good).
    let mut c = Client::new(cfg(vec![1])).unwrap();
    c.start().unwrap();
    assert!(c.feed(&[0xFF; 3]).is_err());
    assert_eq!(c.state(), State::Connecting);
    c.feed(&resp(0)).unwrap();
    assert!(c.feed(&[9, 9, 9, 9]).is_err());
    assert_eq!(c.state(), State::Failed);
    // Configuration limits.
    assert!(
        Client::new(ClientConfig {
            max_attempts: 0,
            ..cfg(vec![])
        })
        .is_err()
    );
    let small = AasynData {
        up_stream_mtu: 100,
        ..syn()
    };
    assert!(
        Client::new(ClientConfig {
            syn: small,
            ..cfg(vec![])
        })
        .is_err()
    );
}

#[test]
fn hostile_datagrams_are_errors_not_panics() {
    let samples = vec![
        Packet::Connect(ConnectPkt {
            port: 1,
            syn: syn(),
            authn_cookie: Opaque(vec![5; 9]),
        })
        .encode()
        .unwrap(),
        resp(0),
        Packet::Data(Opaque(vec![1, 2, 3])).encode().unwrap(),
        Packet::Disc(DiscPkt { reason: 1 }).encode().unwrap(),
        Packet::ConnectFragment(ConnectFragment {
            fragment_id: 0,
            fragment_count: 2,
            fragment: Opaque(vec![1, 2]),
        })
        .encode()
        .unwrap(),
    ];
    for s in &samples {
        for n in 0..s.len() {
            let _ = Packet::decode(&s[..n]);
        }
        for i in 0..s.len() {
            for v in [0u8, 0xFF, 0x80, 1] {
                let mut m = s.clone();
                m[i] = v;
                let _ = Packet::decode(&m);
            }
        }
    }
    // A cbAuthnCookieLen that disagrees with pktLen is invalid, and one that outruns it truncated.
    let mut c = samples[0].clone();
    c[6] = 200;
    assert!(Packet::decode(&c).is_err());
    let mut t = samples[0].clone();
    t[2] = 255;
    assert_eq!(Packet::decode(&t), Err(Error::Truncated));
    assert!(Packet::decode(&[9, 0, 0, 0]).is_err()); // unknown pktID
    // A fragment numbered at or past the count is invalid, as is a count of zero.
    for (id, n) in [(2u16, 2u16), (0, 0)] {
        let f = Packet::ConnectFragment(ConnectFragment {
            fragment_id: id,
            fragment_count: n,
            fragment: Opaque(vec![]),
        })
        .encode()
        .unwrap();
        assert!(Packet::decode(&f).is_err());
    }
    // Nothing secret in Debug output.
    let cp = Packet::Connect(ConnectPkt {
        port: 1,
        syn: syn(),
        authn_cookie: Opaque(b"COOKIESECRET".to_vec()),
    });
    let d = format!("{cp:?} {:?}", Packet::Data(Opaque(b"RDPSECRET".to_vec())));
    assert!(!d.contains("SECRET") && d.contains("<12 octets>"));
    let f = format!("{:?}", Event::Data(Opaque(b"RDPSECRET".to_vec())));
    assert!(!f.contains("SECRET"));
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Read off the wire between this crate's `rdgprobe` and the RD Gateway role of a Windows Server 2025 Datacenter
/// evaluation guest (build 26100) on 2026-12-06: DTLS 1.2 to the `udpPort` of the channel response (a `HelloVerifyRequest`
/// first), then the connect request in two `CONNECT_PKT_FRAGMENT` datagrams, answered by a `CONNECT_PKT_RESP`
/// (`docs/notes/live-gateway.md`). The gateway parsed the request (it logged the user, the policies and an attempt on the
/// target), so the layout below is the one it reads; the cookie is a credential and a zero filler of the same length
/// stands in for it.
#[test]
fn live_gateway_wire_conventions() {
    let syn = AasynData {
        up_stream_mtu: 1232,
        down_stream_mtu: 1232,
        lossy: true,
        send_isn: -1,
    };
    let pkt = ConnectPkt {
        port: 3389,
        syn,
        authn_cookie: Opaque(vec![0; 1407]),
    };
    // The whole request: pktID 1, pktLen 0x058f, port, cbAuthnCookieLen 0x057f, then the 12 octets of AASYNDATA
    // (both MTUs, fLossy as four octets, snSendISN), then the cookie.
    let whole = Packet::Connect(pkt.clone()).encode().unwrap();
    assert_eq!(
        whole[..20],
        unhex("0100 8f05 3d0d 7f05 d004 d004 01000000 ffffffff")[..]
    );
    // Two fragments, the first padded with zeros to the datagram size of uUpStreamMtu - 100 (1132) and accepted so.
    let frags = fragment_connect(&pkt, 1132).unwrap();
    assert_eq!(frags.len(), 2);
    assert_eq!(frags[0].len(), 1132);
    assert_eq!(frags[1].len(), 437);
    assert_eq!(frags[0][..10], unhex("0500 ee03 0000 0200 e803")[..]);
    assert_eq!(frags[1][..10], unhex("0500 b101 0100 0200 ab01")[..]);
    // The answer when the gateway could not reach the target over UDP (its log: error 23005): hdr (pktID 2, pktLen 12),
    // SynResponse (the MTUs and snRecvISN -1) and a result of FOUR octets, 0x800759dd, where the text and its
    // example say eight.
    let resp = unhex("0200 0c00 d004 d004 ffffffff dd590780");
    let Packet::ConnectResp(r) = Packet::decode(&resp).unwrap() else {
        panic!()
    };
    assert_eq!(
        r.syn_response,
        AasynDataResp {
            up_stream_mtu: 1232,
            down_stream_mtu: 1232,
            recv_isn: -1
        }
    );
    assert_eq!(r.hresult(), 0x8007_59DD);
    assert!(!r.succeeded());
    // The client reports it as a refusal.
    let mut c = Client::new(ClientConfig {
        syn,
        ..cfg(vec![0; 1407])
    })
    .unwrap();
    c.start().unwrap();
    assert_eq!(
        c.feed(&resp).unwrap(),
        Some(Event::Refused {
            result: 0x8007_59DD
        })
    );
    assert_eq!(c.state(), State::Failed);
    // The eight-octet form of the text still reads.
    let wide = unhex("0200 1000 d004 d004 ffffffff 00000000 00000000");
    assert!(matches!(
        Packet::decode(&wide).unwrap(),
        Packet::ConnectResp(w) if w.succeeded()
    ));
}

#[test]
#[ignore = "not implemented, not settled: the gateway answered every connect request with a refusal (it could not reach the target over UDP), so DATA_PKT, DISC_PKT and the width of discReason were never seen, and whether the first fragment must be padded was not tried"]
fn live_gateway_data_and_disconnect() {}

#[test]
fn fragment_connect_refuses_a_padding_size_no_datagram_can_have() {
    let pkt = ConnectPkt {
        port: 3389,
        syn: syn(),
        authn_cookie: Opaque(vec![1, 2, 3]),
    };
    // The padding is allocated: a size near usize::MAX must be an error, not an abort.
    assert!(fragment_connect(&pkt, usize::MAX).is_err());
    assert!(fragment_connect(&pkt, rdpkit::rdgudp::MAX_PADDED_DATAGRAM + 1).is_err());
    let ds = fragment_connect(&pkt, rdpkit::rdgudp::MAX_PADDED_DATAGRAM).unwrap();
    assert_eq!(ds[0].len(), rdpkit::rdgudp::MAX_PADDED_DATAGRAM);
}
