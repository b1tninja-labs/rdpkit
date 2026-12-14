//! Connection-oriented RPC (MS-RPCE 2.2.2, 3.3). The octets of bind, bind_ack, request, response and
//! fault are typed by hand from the C706 12.6 layouts, which the specification store does not hold
//! (`docs/notes/rpce.md`); the numbers MS-RPCE does give are checked against them.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::ignored_unit_patterns,
    clippy::cast_possible_truncation
)]

use rdpkit::Error;
use rdpkit::rpce::{
    AUTHN_LEVEL_PKT_PRIVACY, AUTHN_WINNT, Auth, AuthStep, AuthTrailer, BindAckBody, BindBody,
    BindState, Body, CallKind, Client, ClientConfig, ContextElement, ContextResult,
    EXTENDED_ERROR_SIGNATURE, Event, FEATURE_KEEP_CONNECTION_ON_ORPHAN,
    FEATURE_SECURITY_CONTEXT_MULTIPLEXING, NDR_SYNTAX, PFC_FIRST_FRAG, PFC_LAST_FRAG,
    PFC_OBJECT_UUID, PTYPE_AUTH3, Pdu, RESULT_ACCEPTANCE, RESULT_NEGOTIATE_ACK, SyntaxId, Uuid,
};
use rdpkit::tsgu_rpc::TS_PROXY_INTERFACE;

const IFACE_WIRE: [u8; 20] = [
    0xdd, 0x65, 0xe2, 0x44, 0xaf, 0x7d, 0xcd, 0x42, 0x85, 0x60, 0x3c, 0xdb, 0x6e, 0x7a, 0x27, 0x29,
    0x01, 0x00, 0x03, 0x00,
];
const NDR_WIRE: [u8; 20] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
    0x02, 0x00, 0x00, 0x00,
];

fn cfg() -> ClientConfig {
    ClientConfig::new(TS_PROXY_INTERFACE)
}

fn bind_ack_bytes(
    call_id: u32,
    max_recv: u16,
    features: Option<u16>,
    auth: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut results = vec![ContextResult {
        result: RESULT_ACCEPTANCE,
        reason: 0,
        transfer_syntax: NDR_SYNTAX,
    }];
    if let Some(f) = features {
        results.push(ContextResult {
            result: RESULT_NEGOTIATE_ACK,
            reason: f,
            transfer_syntax: SyntaxId::new(Uuid([0; 16]), 0, 0),
        });
    }
    Pdu {
        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
        call_id,
        body: Body::BindAck(BindAckBody {
            max_xmit_frag: 5840,
            max_recv_frag: max_recv,
            assoc_group_id: 0x1234,
            sec_addr: b"443\0".to_vec(),
            results,
        }),
        auth: auth.map(|t| AuthTrailer {
            auth_type: AUTHN_WINNT,
            auth_level: AUTHN_LEVEL_PKT_PRIVACY,
            context_id: 1,
            token: t,
        }),
    }
    .encode()
    .unwrap()
}

fn response(call_id: u32, flags: u8, stub: &[u8]) -> Vec<u8> {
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

fn bound_client() -> Client {
    let mut c = Client::new(cfg(), None).unwrap();
    c.start().unwrap();
    let o = c.feed(&bind_ack_bytes(1, 5840, None, None)).unwrap();
    assert!(matches!(o.events[0], Event::Bound { .. }));
    c
}

/// Split a stream of PDUs.
fn pdus(mut b: &[u8]) -> Vec<Pdu> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let n = Pdu::frame_len(b).unwrap().unwrap();
        v.push(Pdu::decode(&b[..n]).unwrap());
        b = &b[n..];
    }
    v
}

#[test]
fn bind_pdu_octets() {
    let mut c = Client::new(cfg(), None).unwrap();
    let bind = c.start().unwrap();
    let mut want = vec![
        0x05, 0x00, 0x0B, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00,
    ];
    want.extend_from_slice(&[0xD0, 0x16, 0xD0, 0x16, 0, 0, 0, 0, 1, 0, 0, 0]);
    want.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    want.extend_from_slice(&IFACE_WIRE);
    want.extend_from_slice(&NDR_WIRE);
    assert_eq!(bind, want);
    assert_eq!(c.state(), BindState::BindSent);
    // And the octets read back as the same PDU.
    let p = Pdu::decode(&want).unwrap();
    assert_eq!(p.call_id, 1);
    let Body::Bind(b) = p.body else { panic!() };
    assert_eq!(b.contexts[0].abstract_syntax, TS_PROXY_INTERFACE);
    assert_eq!(b.contexts[0].transfer_syntaxes, vec![NDR_SYNTAX]);
    assert!(c.start().is_err());
}

#[test]
fn bind_ack_octets_and_secondary_address_alignment() {
    let mut b = vec![
        0x05, 0x00, 0x0C, 0x03, 0x10, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00,
    ];
    b.extend_from_slice(&[
        0xD0, 0x16, 0xD0, 0x16, 0x78, 0x56, 0x34, 0x12, 0x04, 0x00, b'4', b'4', b'3', 0x00, 0, 0,
    ]);
    b.extend_from_slice(&[0x01, 0, 0, 0, 0x00, 0x00, 0x00, 0x00]);
    b.extend_from_slice(&NDR_WIRE);
    assert_eq!(b.len(), 0x3C);
    let p = Pdu::decode(&b).unwrap();
    let Body::BindAck(a) = &p.body else { panic!() };
    assert_eq!(a.assoc_group_id, 0x1234_5678);
    assert_eq!(a.sec_addr, b"443\0");
    assert_eq!(a.results.len(), 1);
    assert_eq!(a.results[0].transfer_syntax, NDR_SYNTAX);
    // Our encoder pads the same way.
    assert_eq!(p.encode().unwrap(), b);
    // An empty secondary address needs no padding beyond the count.
    let q = Pdu {
        body: Body::BindAck(BindAckBody {
            sec_addr: vec![],
            ..a.clone()
        }),
        ..p
    };
    let e = q.encode().unwrap();
    assert_eq!(e.len(), 16 + 8 + 2 + 2 + 4 + 24);
    assert_eq!(Pdu::decode(&e).unwrap(), q);
}

#[test]
fn request_octets_and_object_uuid() {
    let mut c = bound_client();
    let (id, bytes) = c.call(3, &[1, 2, 3, 4, 5], CallKind::Normal).unwrap();
    assert_eq!(id, 2);
    let want: Vec<u8> = vec![
        0x05, 0x00, 0x00, 0x03, 0x10, 0x00, 0x00, 0x00, 0x1D, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, // header
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, // alloc_hint, p_cont_id, opnum
        1, 2, 3, 4, 5,
    ];
    assert_eq!(bytes, want);
    // With an object UUID the flag is set and 16 octets precede the stub.
    let p = Pdu {
        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
        call_id: 9,
        body: Body::Request {
            alloc_hint: 0,
            context_id: 0,
            opnum: 1,
            object: Some(Uuid([7; 16])),
            stub: vec![],
        },
        auth: None,
    };
    let e = p.encode().unwrap();
    assert_eq!(e[3] & PFC_OBJECT_UUID, PFC_OBJECT_UUID);
    assert_eq!(e.len(), 16 + 8 + 16);
    assert_eq!(Pdu::decode(&e).unwrap().body, p.body);
}

#[test]
fn responses_match_requests_by_call_id() {
    let mut c = bound_client();
    let (a, _) = c.call(1, b"a", CallKind::Normal).unwrap();
    let (b, _) = c.call(2, b"b", CallKind::Normal).unwrap();
    assert_ne!(a, b);
    assert_eq!(c.calls_in_flight(), 2);
    let mut wire = response(b, PFC_FIRST_FRAG | PFC_LAST_FRAG, b"reply-b");
    wire.extend_from_slice(&response(a, PFC_FIRST_FRAG | PFC_LAST_FRAG, b"reply-a"));
    let o = c.feed(&wire).unwrap();
    assert_eq!(
        o.events,
        vec![
            Event::Response {
                call_id: b,
                stub: b"reply-b".to_vec()
            },
            Event::Response {
                call_id: a,
                stub: b"reply-a".to_vec()
            },
        ]
    );
    assert_eq!(c.calls_in_flight(), 0);
    // A response for a call that is not in flight ends the client.
    assert!(c.feed(&response(a, 3, b"late")).is_err());
    assert_eq!(c.state(), BindState::Failed);
    assert!(c.feed(&[]).is_err());
}

#[test]
fn fragmented_request_and_response() {
    let mut cfg = cfg();
    cfg.max_xmit_frag = 128;
    let mut c = Client::new(cfg, None).unwrap();
    c.start().unwrap();
    // The server will take 128 octet fragments.
    c.feed(&bind_ack_bytes(1, 128, None, None)).unwrap();
    assert_eq!(c.send_fragment_size(), 128);
    // The client never sends more than the server will take, nor more than it offered.
    let mut wide = Client::new(ClientConfig::new(TS_PROXY_INTERFACE), None).unwrap();
    wide.start().unwrap();
    wide.feed(&bind_ack_bytes(1, 300, None, None)).unwrap();
    assert_eq!(wide.send_fragment_size(), 300);
    let mut narrow = Client::new(
        ClientConfig {
            max_xmit_frag: 256,
            ..ClientConfig::new(TS_PROXY_INTERFACE)
        },
        None,
    )
    .unwrap();
    narrow.start().unwrap();
    narrow.feed(&bind_ack_bytes(1, 5840, None, None)).unwrap();
    assert_eq!(narrow.send_fragment_size(), 256);
    let stub: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let (id, bytes) = c.call(7, &stub, CallKind::Normal).unwrap();
    let ps = pdus(&bytes);
    assert_eq!(ps.len(), 3);
    let mut got = Vec::new();
    let mut remaining = 300u32;
    for (i, p) in ps.iter().enumerate() {
        assert_eq!(p.call_id, id);
        assert_eq!(p.pfc_flags & PFC_FIRST_FRAG != 0, i == 0);
        assert_eq!(p.pfc_flags & PFC_LAST_FRAG != 0, i == 2);
        let Body::Request {
            alloc_hint, stub, ..
        } = &p.body
        else {
            panic!()
        };
        // alloc_hint is the stub data still to come, this fragment included (MS-RPCE 2.2.2.6).
        assert_eq!(*alloc_hint, remaining);
        remaining -= u32::try_from(stub.len()).unwrap();
        got.extend_from_slice(stub);
    }
    assert_eq!(got, stub);
    // The response arrives in three fragments, one at a time and cut anywhere.
    let mut wire = response(id, PFC_FIRST_FRAG, &stub[..100]);
    wire.extend_from_slice(&response(id, 0, &stub[100..200]));
    wire.extend_from_slice(&response(id, PFC_LAST_FRAG, &stub[200..]));
    let mut events = Vec::new();
    for ch in wire.chunks(7) {
        events.extend(c.feed(ch).unwrap().events);
    }
    assert_eq!(events, vec![Event::Response { call_id: id, stub }]);
}

#[test]
fn response_fragment_order_is_checked() {
    let mut c = bound_client();
    let (id, _) = c.call(1, b"x", CallKind::Normal).unwrap();
    // A middle fragment with no first one.
    assert!(c.feed(&response(id, 0, b"mid")).is_err());
    let mut c = bound_client();
    let (id, _) = c.call(1, b"x", CallKind::Normal).unwrap();
    c.feed(&response(id, PFC_FIRST_FRAG, b"one")).unwrap();
    // A second first fragment.
    assert!(c.feed(&response(id, PFC_FIRST_FRAG, b"two")).is_err());
}

#[test]
fn pipe_calls_deliver_every_response() {
    let mut c = bound_client();
    let (pipe, _) = c.call(8, &[0; 20], CallKind::Pipe).unwrap();
    let (other, _) = c.call(9, b"z", CallKind::Normal).unwrap();
    let mut wire = response(pipe, PFC_FIRST_FRAG, b"chunk1");
    wire.extend_from_slice(&response(other, 3, &[0, 0, 0, 0]));
    wire.extend_from_slice(&response(pipe, 0, b"chunk2"));
    wire.extend_from_slice(&response(pipe, PFC_LAST_FRAG, &[0xCA, 0x04, 0, 0]));
    let o = c.feed(&wire).unwrap();
    assert_eq!(
        o.events,
        vec![
            Event::PipeData {
                call_id: pipe,
                data: b"chunk1".to_vec()
            },
            Event::Response {
                call_id: other,
                stub: vec![0; 4]
            },
            Event::PipeData {
                call_id: pipe,
                data: b"chunk2".to_vec()
            },
            Event::Response {
                call_id: pipe,
                stub: vec![0xCA, 4, 0, 0]
            },
        ]
    );
    assert_eq!(c.calls_in_flight(), 0);
}

#[test]
fn fault_octets_and_forbidden_statuses() {
    let mut c = bound_client();
    let (id, _) = c.call(1, b"x", CallKind::Normal).unwrap();
    let mut f = vec![
        0x05, 0x00, 0x03, 0x03, 0x10, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0, 0, 0, 0,
    ];
    f[12..16].copy_from_slice(&id.to_le_bytes());
    f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x00, 0x01, 0x1C, 0, 0, 0, 0]);
    assert_eq!(f.len(), 0x20);
    let p = Pdu::decode(&f).unwrap();
    assert!(matches!(
        p.body,
        Body::Fault {
            status: 0x1C01_0003,
            ..
        }
    ));
    assert_eq!(p.encode().unwrap(), f);
    let o = c.feed(&f).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Fault {
            call_id: id,
            status: 0x1C01_0003
        }]
    );
    // A status a server must not send is a protocol error (MS-RPCE 3.3.3.5.1).
    let (id, _) = c.call(1, b"x", CallKind::Normal).unwrap();
    let mut g = f.clone();
    g[12..16].copy_from_slice(&id.to_le_bytes());
    g[24..28].copy_from_slice(&0xC000_0005u32.to_le_bytes());
    assert!(c.feed(&g).is_err());
}

#[test]
fn bind_nak_and_extended_error() {
    let mut c = Client::new(cfg(), None).unwrap();
    c.start().unwrap();
    let mut nak = vec![
        0x05, 0x00, 0x0D, 0x03, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00,
    ];
    nak.extend_from_slice(&[0x04, 0x00, 0x01, 0x05, 0x00]);
    nak[8] = u8::try_from(nak.len()).unwrap();
    let p = Pdu::decode(&nak).unwrap();
    assert_eq!(
        p.body,
        Body::BindNak {
            reason: 4,
            versions: vec![(5, 0)],
            extended_error: None
        }
    );
    // The signature of 2.2.1.1.2 announces extended error information up to the end of the PDU.
    let with = Pdu {
        body: Body::BindNak {
            reason: 8,
            versions: vec![(5, 0)],
            extended_error: Some(vec![1, 2, 3]),
        },
        ..p.clone()
    };
    let e = with.encode().unwrap();
    assert_eq!(&e[21..37], &EXTENDED_ERROR_SIGNATURE.0);
    assert_eq!(Pdu::decode(&e).unwrap(), with);
    // A different 16 octets are ignored.
    let mut other = e.clone();
    other[21] ^= 0xFF;
    assert!(matches!(
        Pdu::decode(&other).unwrap().body,
        Body::BindNak {
            extended_error: None,
            ..
        }
    ));
    let o = c.feed(&nak).unwrap();
    assert_eq!(o.events, vec![Event::BindRejected { reason: 4 }]);
    assert_eq!(c.state(), BindState::Failed);
    assert!(c.call(1, b"", CallKind::Normal).is_err());
}

#[test]
fn bind_time_feature_negotiation() {
    let mut cfg = cfg();
    cfg.bind_time_features =
        FEATURE_SECURITY_CONTEXT_MULTIPLEXING | FEATURE_KEEP_CONNECTION_ON_ORPHAN;
    let mut c = Client::new(cfg, None).unwrap();
    let bind = c.start().unwrap();
    let Body::Bind(b) = Pdu::decode(&bind).unwrap().body else {
        panic!()
    };
    assert_eq!(b.contexts.len(), 2);
    let f = &b.contexts[1];
    // The UUID prefix 6CB71C2C-9812-4540, then the eight octets of the bitmask; version 1.0.
    assert_eq!(
        &f.transfer_syntaxes[0].uuid.0[..8],
        &[0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45]
    );
    assert_eq!(f.transfer_syntaxes[0].uuid.0[8], 3);
    assert_eq!(f.transfer_syntaxes[0].version, 1);
    assert_eq!(f.abstract_syntax, b.contexts[0].abstract_syntax);
    assert_eq!(f.transfer_syntaxes.len(), 1);
    // The server acknowledges only the first feature.
    let o = c.feed(&bind_ack_bytes(1, 5840, Some(1), None)).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Bound {
            assoc_group_id: 0x1234,
            features: 1
        }]
    );
    // One result short is refused.
    let mut c2 = Client::new(
        {
            let mut k = cfg_with_features();
            k.bind_time_features = 1;
            k
        },
        None,
    )
    .unwrap();
    c2.start().unwrap();
    assert!(c2.feed(&bind_ack_bytes(1, 5840, None, None)).is_err());
}

fn cfg_with_features() -> ClientConfig {
    cfg()
}

/// A test security provider: three legs like NTLM; the token of a protected PDU is the sum of the
/// octets it covers in eight octets, and privacy XORs the body with 0x5A.
struct Toy {
    seen_server: bool,
    corrupt: bool,
}

impl Auth for Toy {
    fn auth_type(&self) -> u8 {
        AUTHN_WINNT
    }
    fn level(&self) -> u8 {
        AUTHN_LEVEL_PKT_PRIVACY
    }
    fn context_id(&self) -> u32 {
        1
    }
    fn initiate(&mut self) -> Result<Vec<u8>, Error> {
        Ok(b"NEGOTIATE".to_vec())
    }
    fn step(&mut self, server_token: &[u8]) -> Result<AuthStep, Error> {
        assert_eq!(server_token, b"CHALLENGE");
        self.seen_server = true;
        Ok(AuthStep::Auth3(b"AUTHENTICATE".to_vec()))
    }
    fn token_len(&self) -> usize {
        8
    }
    fn protect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &mut [u8],
    ) -> Result<(), Error> {
        let sum: u64 = header.iter().chain(trailer).map(|b| u64::from(*b)).sum();
        for b in body.iter_mut() {
            *b ^= 0x5A;
        }
        token.copy_from_slice(&sum.to_le_bytes());
        if self.corrupt {
            token[0] ^= 1;
        }
        Ok(())
    }
    fn unprotect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &[u8],
    ) -> Result<(), Error> {
        let sum: u64 = header.iter().chain(trailer).map(|b| u64::from(*b)).sum();
        if token != sum.to_le_bytes() {
            return Err(Error::Invalid("signature"));
        }
        for b in body.iter_mut() {
            *b ^= 0x5A;
        }
        Ok(())
    }
}

#[test]
fn three_leg_bind_sends_auth3_and_requests_carry_a_trailer() {
    let mut c = Client::new(
        cfg(),
        Some(Box::new(Toy {
            seen_server: false,
            corrupt: false,
        })),
    )
    .unwrap();
    let bind = c.start().unwrap();
    let p = Pdu::decode(&bind).unwrap();
    // PFC_SUPPORT_HEADER_SIGN (0x04) is set with the first and last fragment flags (MS-RPCE 4.2).
    assert_eq!(p.pfc_flags, 0x07);
    let a = p.auth.unwrap();
    assert_eq!(
        (a.auth_type, a.auth_level, a.context_id),
        (AUTHN_WINNT, 6, 1)
    );
    assert_eq!(a.token, b"NEGOTIATE");
    // The trailer starts at frag_length - auth_length - 8 (2.2.2.11) and is 16-octet aligned from the body.
    let trailer_at = bind.len() - 9 - 8;
    assert_eq!((trailer_at - 16) % 16, 0);
    assert_eq!(
        bind[trailer_at + 2],
        u8::try_from(trailer_at - 16 - (8 + 4 + 44)).unwrap()
    );

    let o = c
        .feed(&bind_ack_bytes(1, 5840, None, Some(b"CHALLENGE".to_vec())))
        .unwrap();
    assert!(matches!(o.events[0], Event::Bound { .. }));
    // rpc_auth_3: PTYPE 0x10, a four octet pad then the sec_trailer (2.2.2.10).
    assert_eq!(o.send[2], PTYPE_AUTH3);
    let a3 = Pdu::decode(&o.send).unwrap();
    assert_eq!(a3.body, Body::Auth3);
    assert_eq!(a3.auth.unwrap().token, b"AUTHENTICATE");
    assert_eq!(a3.call_id, 1);

    // A request is protected: the stub is sealed, padded to 16 and followed by the trailer and token.
    let (id, req) = c.call(5, b"hello", CallKind::Normal).unwrap();
    let lay = Pdu::auth_layout(&req).unwrap().unwrap();
    assert_eq!(lay.fixed_end, 24);
    assert_eq!(lay.token_off, req.len() - 8);
    // The PDU body is the stub: 5 octets, pad 11.
    assert_eq!(lay.trailer_off, 24 + 16);
    assert_eq!(
        req[lay.trailer_off..lay.trailer_off + 4],
        [AUTHN_WINNT, 6, 11, 0]
    );
    assert_eq!(req[lay.trailer_off + 4..lay.token_off], 1u32.to_le_bytes());
    let sealed: Vec<u8> = b"hello".iter().map(|b| b ^ 0x5A).collect();
    assert_eq!(&req[24..29], &sealed[..]);
    assert_eq!(&req[10..12], &8u16.to_le_bytes());

    // A response must be authenticated and verifies.
    let mut resp = Pdu {
        pfc_flags: 3,
        call_id: id,
        body: Body::Response {
            alloc_hint: 2,
            context_id: 0,
            cancel_count: 0,
            stub: b"ok".to_vec(),
        },
        auth: Some(AuthTrailer {
            auth_type: AUTHN_WINNT,
            auth_level: 6,
            context_id: 1,
            token: vec![0; 8],
        }),
    }
    .encode()
    .unwrap();
    let l = Pdu::auth_layout(&resp).unwrap().unwrap();
    let sum: u64 = resp[..l.fixed_end]
        .iter()
        .chain(&resp[l.trailer_off..l.token_off])
        .map(|b| u64::from(*b))
        .sum();
    for b in &mut resp[l.fixed_end..l.fixed_end + 2] {
        *b ^= 0x5A;
    }
    let n = resp.len();
    resp[n - 8..].copy_from_slice(&sum.to_le_bytes());
    let o = c.feed(&resp).unwrap();
    assert_eq!(
        o.events,
        vec![Event::Response {
            call_id: id,
            stub: b"ok".to_vec()
        }]
    );
    // A response with a bad signature, or none, ends the client.
    let (id, _) = c.call(5, b"x", CallKind::Normal).unwrap();
    let mut bad = resp.clone();
    bad[12..16].copy_from_slice(&id.to_le_bytes());
    assert!(c.feed(&bad).is_err());
    let mut c = bound_auth_client();
    let (id, _) = c.call(5, b"x", CallKind::Normal).unwrap();
    assert!(c.feed(&response(id, 3, b"plain")).is_err());
}

fn bound_auth_client() -> Client {
    let mut c = Client::new(
        cfg(),
        Some(Box::new(Toy {
            seen_server: false,
            corrupt: false,
        })),
    )
    .unwrap();
    c.start().unwrap();
    c.feed(&bind_ack_bytes(1, 5840, None, Some(b"CHALLENGE".to_vec())))
        .unwrap();
    c
}

#[test]
fn fragments_with_protection_stay_inside_the_fragment_size() {
    let mut cfg = cfg();
    cfg.max_xmit_frag = 256;
    let mut c = Client::new(
        cfg,
        Some(Box::new(Toy {
            seen_server: false,
            corrupt: false,
        })),
    )
    .unwrap();
    c.start().unwrap();
    c.feed(&bind_ack_bytes(1, 256, None, Some(b"CHALLENGE".to_vec())))
        .unwrap();
    let stub = vec![0x11u8; 1000];
    let (_, bytes) = c.call(1, &stub, CallKind::Normal).unwrap();
    let mut total = 0;
    let mut rest = &bytes[..];
    let mut n = 0;
    while !rest.is_empty() {
        let f = Pdu::frame_len(rest).unwrap().unwrap();
        assert!(f <= 256);
        let p = Pdu::decode(&rest[..f]).unwrap();
        assert!(p.auth.is_some());
        let Body::Request { stub, .. } = p.body else {
            panic!()
        };
        total += stub.len();
        n += 1;
        rest = &rest[f..];
    }
    // The stub is sealed per fragment; its length is what matters here.
    assert_eq!(total, 1000);
    assert!(n >= 5);
}

#[test]
fn hostile_pdus_are_errors_not_panics() {
    // Every prefix of every kind of PDU, and every single-octet mutation of a bind, bind_ack,
    // request and fault, is an error or a PDU; none panics or allocates past the input.
    let samples: Vec<Vec<u8>> = {
        let mut c = bound_client();
        let (_, req) = c.call(1, b"abc", CallKind::Normal).unwrap();
        let mut c2 = Client::new(cfg(), None).unwrap();
        let bind = c2.start().unwrap();
        vec![
            bind,
            req,
            bind_ack_bytes(1, 5840, Some(3), None),
            response(2, 3, b"stub"),
            Pdu {
                pfc_flags: 3,
                call_id: 1,
                body: Body::BindNak {
                    reason: 1,
                    versions: vec![(5, 0)],
                    extended_error: Some(vec![9; 4]),
                },
                auth: None,
            }
            .encode()
            .unwrap(),
        ]
    };
    for s in &samples {
        for n in 0..s.len() {
            let _ = Pdu::decode(&s[..n]);
            let _ = Pdu::frame_len(&s[..n]);
        }
        for i in 0..s.len() {
            for v in [0x00u8, 0xFF, 0x80, 0x7F] {
                let mut m = s.clone();
                m[i] = v;
                let _ = Pdu::decode(&m);
                let _ = Pdu::auth_layout(&m);
            }
        }
    }
    // A context count that outruns the PDU is Truncated before anything is allocated.
    let mut b = samples[0].clone();
    b[24] = 255;
    assert_eq!(Pdu::decode(&b), Err(Error::Truncated));
    // A frag_length shorter than the header, a version 6, a PTYPE that is not defined, big-endian data.
    let mut h = samples[1].clone();
    h[8] = 8;
    h[9] = 0;
    assert!(Pdu::frame_len(&h).is_err());
    let mut h = samples[1].clone();
    h[0] = 6;
    assert!(Pdu::frame_len(&h).is_err());
    let mut h = samples[1].clone();
    h[2] = 7;
    assert!(Pdu::frame_len(&h).is_err());
    let mut h = samples[1].clone();
    h[4] = 0;
    assert!(matches!(Pdu::decode(&h), Err(Error::Unsupported(_))));
    // auth_length larger than the fragment.
    let mut h = samples[1].clone();
    h[10] = 0xF0;
    assert!(Pdu::decode(&h).is_err());
    // A fragment longer than its frag_length says.
    let mut h = samples[1].clone();
    h.push(0);
    assert!(Pdu::decode(&h).is_err());
}

#[test]
fn client_limits_and_a_stream_cut_anywhere() {
    let mut c = Client::new(
        {
            let mut k = cfg();
            k.max_calls = 2;
            k.max_stub = 10;
            k
        },
        None,
    )
    .unwrap();
    assert!(c.call(1, b"", CallKind::Normal).is_err()); // not bound
    c.start().unwrap();
    // The bind_ack arrives one octet at a time.
    let ack = bind_ack_bytes(1, 5840, None, None);
    let mut ev = Vec::new();
    for b in &ack {
        ev.extend(c.feed(&[*b]).unwrap().events);
    }
    assert_eq!(ev.len(), 1);
    assert!(c.call(1, &[0; 11], CallKind::Normal).is_err());
    c.call(1, b"a", CallKind::Normal).unwrap();
    c.call(1, b"a", CallKind::Normal).unwrap();
    assert!(c.call(1, b"a", CallKind::Normal).is_err());
    // alloc_hint above 2^31 - 1 is refused (MS-RPCE 3.3.2.5.2).
    {
        let mut c = bound_client();
        let (id, _) = c.call(1, b"a", CallKind::Normal).unwrap();
        let mut r = response(id, 3, b"x");
        r[16..20].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        assert!(c.feed(&r).is_err());
        let mut c = bound_client();
        let (id, _) = c.call(1, b"a", CallKind::Normal).unwrap();
        let mut r = response(id, 3, b"x");
        r[16..20].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        assert!(c.feed(&r).is_ok());
    }
    // A response over the stub bound is an error.
    let (id, _) = {
        let mut c = Client::new(
            {
                let mut k = cfg();
                k.max_stub = 4;
                k
            },
            None,
        )
        .unwrap();
        c.start().unwrap();
        c.feed(&ack).unwrap();
        let (id, _) = c.call(1, b"a", CallKind::Normal).unwrap();
        assert!(c.feed(&response(id, 3, b"too long")).is_err());
        (id, ())
    };
    let _ = id;
    // The RPC client's own Debug shows no stub.
    let p = Pdu {
        pfc_flags: 3,
        call_id: 1,
        body: Body::Request {
            alloc_hint: 4,
            context_id: 0,
            opnum: 1,
            object: None,
            stub: b"SECRETDATA".to_vec(),
        },
        auth: Some(AuthTrailer {
            auth_type: 10,
            auth_level: 6,
            context_id: 1,
            token: b"TOKENBYTES".to_vec(),
        }),
    };
    let d = format!("{p:?}");
    assert!(!d.contains("SECRET") && !d.contains("TOKEN") && d.contains("<10 octets>"));
    let e = format!(
        "{:?}",
        Event::Response {
            call_id: 1,
            stub: b"SECRETDATA".to_vec(),
        }
    );
    assert!(!e.contains("SECRET"));
    let _ = ContextElement {
        id: 0,
        abstract_syntax: TS_PROXY_INTERFACE,
        transfer_syntaxes: vec![],
    };
    let _ = BindBody {
        max_xmit_frag: 1,
        max_recv_frag: 1,
        assoc_group_id: 0,
        contexts: vec![],
    };
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Read off a TCP connection to port 135 of a Windows Server 2025 Datacenter evaluation guest (build 26100) on
/// 2026-12-06, by `rpcprobe` (`tools/rdpconnect`): the endpoint mapper interface (`e1af8308-5d1f-11c9-91a4-08002b14a0fa`
/// version 3.0) bound with no security provider, then one `ept_lookup` (opnum 2). The client's bind and request are the
/// ones the server accepted; the server's bind_ack and response are what the client must read. This settles the
/// unauthenticated bodies of C706 12.6 (common header, bind, bind_ack with its secondary address, request, response)
/// and the bind-time feature negotiation against a real peer; the `sec_trailer` of an authenticated bind is not in it
/// (`docs/notes/live-gateway.md`).
#[test]
fn windows_capture_vectors() {
    let epm = SyntaxId::new(
        Uuid::from_fields(
            0xe1af_8308,
            0x5d1f,
            0x11c9,
            [0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa],
        ),
        3,
        0,
    );
    // No features offered: one context, the NDR transfer syntax, fragment sizes 5840 (0x16d0).
    let mut c = Client::new(ClientConfig::new(epm), None).unwrap();
    let bind = c.start().unwrap();
    assert_eq!(
        bind,
        unhex(
            "05000b03 10000000 4800 0000 01000000 d016 d016 00000000 01000000 0000 0100 \
             0883afe11f5dc91191a408002b14a0fa 03000000 045d888aeb1cc9119fe808002b104860 02000000"
        )
    );
    let ack = unhex(
        "05000c03 10000000 3c00 0000 01000000 d016 d016 a2070000 0400 31333500 0000 01000000 \
         00000000 045d888aeb1cc9119fe808002b104860 02000000",
    );
    let Pdu {
        body: Body::BindAck(a),
        ..
    } = Pdu::decode(&ack).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (a.max_xmit_frag, a.max_recv_frag, a.assoc_group_id),
        (5840, 5840, 1954)
    );
    assert_eq!(a.sec_addr, b"135\0");
    assert_eq!(a.results.len(), 1);
    let out = c.feed(&ack).unwrap();
    assert_eq!(
        out.events,
        vec![Event::Bound {
            assoc_group_id: 1954,
            features: 0
        }]
    );
    // ept_lookup: alloc_hint 40, p_cont_id 0, opnum 2, then the stub.
    let stub = unhex(
        "00000000 00000000 00000000 01000000 00000000 00000000 00000000 00000000 00000000 01000000",
    );
    let (id, req) = c.call(2, &stub, CallKind::Normal).unwrap();
    assert_eq!(id, 2);
    assert_eq!(
        req,
        unhex(
            "05000003 10000000 4000 0000 02000000 28000000 0000 0200 \
             00000000 00000000 00000000 01000000 00000000 00000000 00000000 00000000 00000000 01000000"
        )
    );
    let resp = unhex(
        "0500020310000000c400000002000000ac0000000000000000000000aa89f2cfe8f3a24ea40ff17b85fa09e6\
         01000000010000000000000001000000000000000000000000000000000000000100000000000000140000004e\
         676320506f70204b65792053657276696365004b0000004b000000050013000dae27a2515b82f241b4a91ac955\
         7a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200\
         c2000100090400c0a88cdd0000000000",
    );
    let out = c.feed(&resp).unwrap();
    let [Event::Response { call_id, stub }] = &out.events[..] else {
        panic!("{:?}", out.events)
    };
    assert_eq!((*call_id, stub.len()), (2, 172));
    // The stub ends with the status (0) after the entries; num_ents is 1 at offset 20.
    assert_eq!(stub[20..24], [1, 0, 0, 0]);
    assert_eq!(stub[168..], [0, 0, 0, 0]);

    // With both bind-time features offered: a second context element with the same abstract syntax and the 6cb71c2c
    // transfer syntax carrying the bitmask (3), answered `negotiate_ack` with the bitmask in `reason`.
    let mut cfg = ClientConfig::new(epm);
    cfg.bind_time_features = 3;
    let mut c = Client::new(cfg, None).unwrap();
    assert_eq!(
        c.start().unwrap(),
        unhex(
            "05000b03 10000000 7400 0000 01000000 d016 d016 00000000 02000000 \
             0000 0100 0883afe11f5dc91191a408002b14a0fa 03000000 045d888aeb1cc9119fe808002b104860 02000000 \
             0100 0100 0883afe11f5dc91191a408002b14a0fa 03000000 2c1cb76c12984045 0300000000000000 01000000"
        )
    );
    let out = c
        .feed(&unhex(
            "05000c03 10000000 5400 0000 01000000 d016 d016 a3070000 0400 31333500 0000 02000000 \
             00000000 045d888aeb1cc9119fe808002b104860 02000000 \
             0300 0300 0000000000000000 0000000000000000 00000000",
        ))
        .unwrap();
    assert_eq!(
        out.events,
        vec![Event::Bound {
            assoc_group_id: 1955,
            features: 3
        }]
    );
}

#[test]
#[ignore = "not implemented, not settled (the live half): `rpce_auth` has NTLM and Kerberos providers, tested only in memory; no authenticated bind was made to a Windows peer, so its `sec_trailer` padding was not seen (TSGateway's port 3388 answers a plain bind with the text `ncacn_http/1.0`: it speaks RPC over HTTP RTS PDUs, which this crate does not)"]
fn windows_authenticated_bind_sec_trailer() {}

/// One large read of tiny fragments costs time in proportion to its length. Copying the rest of
/// the buffer for each fragment would move over 100 GB here; the bound leaves a debug build on a
/// loaded machine a wide margin.
#[test]
fn a_large_read_of_tiny_fragments_is_processed_in_linear_time() {
    const COUNT: usize = 1 << 17;
    let one = Pdu {
        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
        call_id: 1,
        body: Body::Shutdown,
        auth: None,
    }
    .encode()
    .unwrap();
    let mut wire = one.repeat(COUNT);
    // A fragment cut off at the end is held until its rest arrives.
    wire.extend_from_slice(&one[..5]);
    let mut c = Client::new(cfg(), None).unwrap();
    let started = std::time::Instant::now();
    let out = c.feed(&wire).unwrap();
    let took = started.elapsed();
    assert_eq!(out.events.len(), COUNT);
    assert!(took.as_secs() < 5, "{took:?}");
    assert_eq!(c.feed(&one[5..]).unwrap().events, vec![Event::Shutdown]);
}

#[test]
#[ignore = "not implemented: no verification trailer (MS-RPCE 2.2.2.13) is appended to the last request fragment"]
fn verification_trailer_protects_a_call_without_header_signing() {}
