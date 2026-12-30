//! Row `rdp.dvc.manager`. The exchange follows MS-RDPEDYC 3.2.3.1 (capabilities), 3.2.3.2.1 (create),
//! 3.1.5.2.3 (reassembly), 3.2.5.2 (close) and 3.2.5.3 (soft-sync). Wire vectors reuse the dumps of
//! MS-RDPEDYC 4.1 to 4.4 where they exist; the rest are built with the crate's own encoder.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::bulk::{Rdp8Decompressor, Rdp8LiteCompressor};
use rdpkit::dvc::{
    CapsRequest, DvcPdu, SOFT_SYNC_CHANNEL_LIST_PRESENT, SOFT_SYNC_TCP_FLUSHED, Sender,
    SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
};
use rdpkit::dvc_manager::{
    CREATE_STATUS_FAILED, DvcHandler, DvcLimits, DvcManager, Outbound, Route, StaticChunk,
};

/// MS-RDPEDYC 4.1.1.
const CAPS_V2: [u8; 12] = [
    0x58, 0, 2, 0, 0x33, 0x33, 0x11, 0x11, 0x3d, 0x0a, 0xa7, 0x04,
];
/// MS-RDPEDYC 4.1.2.
const CAPS_RSP: [u8; 4] = [0x50, 0, 2, 0];
/// MS-RDPEDYC 4.2.1.
const CREATE_REQ: [u8; 10] = [0x10, 0x03, b't', b'e', b's', b't', b'd', b'v', b'c', 0];
/// MS-RDPEDYC 4.2.2.
const CREATE_RSP: [u8; 6] = [0x10, 0x03, 0, 0, 0, 0];
/// MS-RDPEDYC 4.4.1.
const CLOSE: [u8; 2] = [0x40, 0x03];

#[derive(Default)]
struct Log {
    opened: Vec<(u32, u8)>,
    messages: Vec<(u32, Vec<u8>)>,
    closed: Vec<u32>,
}

struct Echo {
    log: Rc<RefCell<Log>>,
    accept: bool,
}

impl DvcHandler for Echo {
    fn open(&mut self, channel_id: u32, priority: u8) -> bool {
        self.log.borrow_mut().opened.push((channel_id, priority));
        self.accept
    }
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.log
            .borrow_mut()
            .messages
            .push((channel_id, data.to_vec()));
        vec![data.to_vec()]
    }
    fn closed(&mut self, channel_id: u32) {
        self.log.borrow_mut().closed.push(channel_id);
    }
}

fn manager(limits: DvcLimits, accept: bool) -> (DvcManager, Rc<RefCell<Log>>) {
    let log = Rc::new(RefCell::new(Log::default()));
    let mut m = DvcManager::new(limits);
    m.register(
        b"testdvc",
        Box::new(Echo {
            log: log.clone(),
            accept,
        }),
    )
    .unwrap();
    (m, log)
}

fn negotiated(limits: DvcLimits) -> (DvcManager, Rc<RefCell<Log>>) {
    let (mut m, log) = manager(limits, true);
    assert_eq!(m.handle(&CAPS_V2).unwrap(), vec![CAPS_RSP.to_vec()]);
    (m, log)
}

fn opened(limits: DvcLimits) -> (DvcManager, Rc<RefCell<Log>>) {
    let (mut m, log) = negotiated(limits);
    assert_eq!(m.handle(&CREATE_REQ).unwrap(), vec![CREATE_RSP.to_vec()]);
    (m, log)
}

#[allow(clippy::needless_pass_by_value)]
fn enc(p: DvcPdu) -> Vec<u8> {
    p.encode().unwrap()
}

fn client_pdu(bytes: &[u8]) -> DvcPdu {
    DvcPdu::decode(bytes, Sender::Client).unwrap()
}

#[test]
fn manager_negotiates_creates_routes_and_closes() {
    let (mut m, log) = manager(DvcLimits::default(), true);
    assert_eq!(m.version(), None);
    // 4.1.1 in, 4.1.2 out.
    assert_eq!(m.handle(&CAPS_V2).unwrap(), vec![CAPS_RSP.to_vec()]);
    assert_eq!(m.version(), Some(2));
    // 4.2.1 in, 4.2.2 out; the handler saw the id and the priority.
    assert_eq!(m.handle(&CREATE_REQ).unwrap(), vec![CREATE_RSP.to_vec()]);
    assert!(m.is_open(3));
    assert_eq!(log.borrow().opened, vec![(3, 0)]);
    // A whole message in one Data PDU is echoed back.
    let data = enc(DvcPdu::Data {
        channel_id: 3,
        data: b"hello".to_vec(),
    });
    assert_eq!(m.handle(&data).unwrap(), vec![data.clone()]);
    // A message split over Data First and Data is reassembled, then echoed.
    let first = enc(DvcPdu::DataFirst {
        channel_id: 3,
        total_length: 6,
        data: b"abc".to_vec(),
    });
    assert_eq!(m.handle(&first).unwrap().len(), 0);
    let rest = enc(DvcPdu::Data {
        channel_id: 3,
        data: b"def".to_vec(),
    });
    assert_eq!(
        m.handle(&rest).unwrap(),
        vec![enc(DvcPdu::Data {
            channel_id: 3,
            data: b"abcdef".to_vec()
        })]
    );
    assert_eq!(log.borrow().messages.len(), 2);
    assert_eq!(log.borrow().messages[1], (3, b"abcdef".to_vec()));
    // Application send, long enough to fragment.
    let big = vec![7u8; 3000];
    let sent = m.send(3, &big).unwrap();
    assert!(sent.len() > 1 && sent.iter().all(|s| s.len() <= 1600));
    // 4.4.1: the server closes, the client answers with the same PDU.
    assert_eq!(m.handle(&CLOSE).unwrap(), vec![CLOSE.to_vec()]);
    assert!(!m.is_open(3));
    assert_eq!(log.borrow().closed, vec![3]);
    // A second close of the same channel is ignored (3.2.5.2).
    assert_eq!(m.handle(&CLOSE).unwrap().len(), 0);
    assert_eq!(log.borrow().closed, vec![3]);
    // The id can be created again, and a client-initiated close is unsolicited.
    assert_eq!(m.handle(&CREATE_REQ).unwrap(), vec![CREATE_RSP.to_vec()]);
    assert_eq!(m.close(3).unwrap(), CLOSE.to_vec());
    assert!(m.send(3, b"x").is_err());
}

#[test]
fn version_is_the_lower_of_request_and_limit() {
    for (req, limit, want) in [(1u16, 3u16, 1u16), (3, 3, 3), (3, 2, 2), (2, 1, 1)] {
        let (mut m, _) = manager(
            DvcLimits {
                max_version: limit,
                ..DvcLimits::default()
            },
            true,
        );
        let pc = [0x3333, 0x1111, 0x0a3d, 0x04a7];
        let r = match req {
            1 => CapsRequest::V1,
            2 => CapsRequest::V2(pc),
            _ => CapsRequest::V3(pc),
        };
        let out = m.handle(&enc(DvcPdu::CapsRequest(r))).unwrap();
        assert_eq!(client_pdu(&out[0]), DvcPdu::CapsResponse { version: want });
    }
}

#[test]
fn unknown_name_and_refusal_answer_a_failure_status() {
    let (mut m, log) = negotiated(DvcLimits::default());
    let other = enc(DvcPdu::CreateRequest {
        channel_id: 9,
        priority: 0,
        name: b"nobody".to_vec(),
    });
    let out = m.handle(&other).unwrap();
    assert_eq!(
        client_pdu(&out[0]),
        DvcPdu::CreateResponse {
            channel_id: 9,
            status: CREATE_STATUS_FAILED
        }
    );
    const { assert!(CREATE_STATUS_FAILED < 0) };
    assert!(!m.is_open(9));
    // The failed id may be reused without a close (3.2.3.2.1).
    assert_eq!(m.handle(&other).unwrap().len(), 1);
    assert_eq!(log.borrow().opened.len(), 0);
    // A handler that refuses is not kept either.
    let (mut m, log2) = manager(DvcLimits::default(), false);
    m.handle(&CAPS_V2).unwrap();
    let out = m.handle(&CREATE_REQ).unwrap();
    assert!(matches!(
        client_pdu(&out[0]),
        DvcPdu::CreateResponse { channel_id: 3, status } if status < 0
    ));
    assert!(!m.is_open(3));
    assert_eq!(log2.borrow().opened.len(), 1);
}

#[test]
fn channel_count_is_capped() {
    let limits = DvcLimits {
        max_channels: 1,
        ..DvcLimits::default()
    };
    let (mut m, _) = opened(limits);
    let second = enc(DvcPdu::CreateRequest {
        channel_id: 4,
        priority: 0,
        name: b"testdvc".to_vec(),
    });
    let out = m.handle(&second).unwrap();
    assert!(matches!(
        client_pdu(&out[0]),
        DvcPdu::CreateResponse { status, .. } if status < 0
    ));
    assert!(!m.is_open(4));
}

#[test]
fn message_byte_cap_closes_the_channel_and_keeps_the_manager() {
    let limits = DvcLimits {
        max_message: 8,
        ..DvcLimits::default()
    };
    let (mut m, log) = opened(limits);
    // Exactly at the cap is fine.
    let ok = enc(DvcPdu::Data {
        channel_id: 3,
        data: vec![1; 8],
    });
    assert_eq!(m.handle(&ok).unwrap().len(), 1);
    // A Data First announcing more than the cap closes the channel before any data is buffered.
    let over = enc(DvcPdu::DataFirst {
        channel_id: 3,
        total_length: 9,
        data: vec![1; 4],
    });
    assert_eq!(m.handle(&over).unwrap(), vec![CLOSE.to_vec()]);
    assert!(!m.is_open(3));
    assert_eq!(log.borrow().closed, vec![3]);
    assert!(!m.is_dead());
    // A single Data PDU over the cap does the same.
    m.handle(&CREATE_REQ).unwrap();
    let big = enc(DvcPdu::Data {
        channel_id: 3,
        data: vec![1; 9],
    });
    assert_eq!(m.handle(&big).unwrap(), vec![CLOSE.to_vec()]);
    // Data that arrives after our close is ignored, not an error.
    assert_eq!(m.handle(&big).unwrap().len(), 0);
}

#[test]
fn soft_sync_is_answered_once_with_no_tunnels() {
    let (mut m, _) = negotiated(DvcLimits::default());
    let req = enc(DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED,
        channel_lists: vec![],
    });
    let out = m.handle(&req).unwrap();
    assert_eq!(
        client_pdu(&out[0]),
        DvcPdu::SoftSyncResponse { tunnels: vec![] }
    );
    assert!(m.soft_synced());
    assert!(m.handle(&req).is_err());
}

#[test]
fn out_of_sequence_and_unrecognized_pdus_end_the_manager() {
    // A create before capabilities.
    let (mut m, _) = manager(DvcLimits::default(), true);
    assert!(m.handle(&CREATE_REQ).is_err());
    assert!(m.is_dead());
    assert!(m.handle(&CAPS_V2).is_err(), "dead stays dead");
    // Repeated capabilities.
    let (mut m, _) = negotiated(DvcLimits::default());
    assert!(m.handle(&CAPS_V2).is_err());
    // The same channel id created twice.
    let (mut m, _) = opened(DvcLimits::default());
    assert!(m.handle(&CREATE_REQ).is_err());
    // A data PDU that overruns its announced length.
    let (mut m, _) = opened(DvcLimits::default());
    let first = enc(DvcPdu::DataFirst {
        channel_id: 3,
        total_length: 4,
        data: vec![0; 3],
    });
    m.handle(&first).unwrap();
    let rest = enc(DvcPdu::Data {
        channel_id: 3,
        data: vec![0; 2],
    });
    assert!(matches!(m.handle(&rest), Err(Error::Invalid(_))));
    // Compressed data is refused by the codec, and the manager ends.
    let (mut m, _) = opened(DvcLimits::default());
    assert!(m.handle(&[0x60, 0x03, 0x01, 0x00]).is_err());
    assert!(m.is_dead());
}

#[test]
fn malformed_input_never_panics() {
    let (mut m, _) = opened(DvcLimits::default());
    assert!(m.handle(&[]).is_err());
    // Every prefix of the dumped messages, each on a fresh manager.
    let seeds: [&[u8]; 4] = [&CAPS_V2, &CREATE_REQ, &CREATE_RSP, &CLOSE];
    for seed in seeds {
        for n in 0..=seed.len() {
            let (mut m, _) = opened(DvcLimits::default());
            let _ = m.handle(&seed[..n]);
            let _ = m.send(3, b"x");
        }
    }
    // Every first octet with assorted tails.
    for b in 0..=255u8 {
        for tail in [&[][..], &[3][..], &[3, 0, 0, 0][..], &[0xff; 16][..]] {
            let (mut m, _) = opened(DvcLimits::default());
            let mut msg = vec![b];
            msg.extend_from_slice(tail);
            let _ = m.handle(&msg);
        }
    }
    // A deterministic generator over longer inputs.
    let mut x = 0x1234_5678u32;
    for _ in 0..2000 {
        let (mut m, _) = opened(DvcLimits::default());
        let len = (x % 40) as usize;
        let msg: Vec<u8> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        let _ = m.handle(&msg);
    }
}

/// The same sweep over what this row added: compressed blocks (random, so most are bad streams),
/// soft-sync requests with random lists, and datagrams offered on either tunnel.
#[test]
fn tunnel_and_compressed_input_never_panics() {
    let mut x = 0x9e37_79b9u32;
    let mut next = move || {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 24) as u8
    };
    for round in 0..1500u32 {
        let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
        m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
        m.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
        if round % 2 == 0 {
            let _ = m.handle(&soft_sync(&[
                (TUNNELTYPE_UDPFECR, &[3]),
                (TUNNELTYPE_UDPFECL, &[4]),
            ]));
        }
        for _ in 0..6 {
            let len = usize::from(next() % 40);
            let mut msg: Vec<u8> = (0..len).map(|_| next()).collect();
            // Steer half of them to the compressed and data commands on channels 3 and 4.
            if let Some(h) = msg.first_mut() {
                if next() % 2 == 0 {
                    *h = 0x60 + 0x10 * (next() % 2) + (next() % 3);
                }
            }
            if msg.len() > 1 && next() % 2 == 0 {
                msg[1] = 3 + next() % 2;
            }
            let from = match next() % 3 {
                0 => Route::Static,
                1 => Route::Tunnel(TUNNELTYPE_UDPFECR),
                _ => Route::Tunnel(TUNNELTYPE_UDPFECL),
            };
            let _ = m.handle_routed(from, &msg);
            let _ = m.queue_message(3, &msg);
            while m.next_outbound().is_some() {}
        }
    }
    // The compressed dumps with every single octet changed.
    for seed in [&FIRST_COMPRESSED[..], &NEXT_COMPRESSED[..]] {
        for i in 0..seed.len() {
            for v in 0..=255u8 {
                let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
                let mut bad = seed.to_vec();
                bad[i] = v;
                let _ = m.handle(&FIRST_COMPRESSED);
                let _ = m.handle(&bad);
            }
        }
    }
}

#[test]
fn register_refuses_empty_duplicate_and_nul_names() {
    let (mut m, log) = manager(DvcLimits::default(), true);
    let h = || -> Box<dyn DvcHandler> {
        Box::new(Echo {
            log: log.clone(),
            accept: true,
        })
    };
    assert!(m.register(b"", h()).is_err());
    assert!(m.register(b"a\0b", h()).is_err());
    assert!(m.register(b"testdvc", h()).is_err());
    assert!(m.register(b"second", h()).is_ok());
}

// ---- tunnels, compressed data and priority classes (MS-RDPEDYC 3.1.5.3, 2.2.3.3, 2.2.3.4) ------

const ECHO: &[u8] = b"testdvc";

/// A manager that negotiated `request` with a handler for `testdvc` on channel 3 and `other` on 4.
fn with_channels(request: CapsRequest) -> (DvcManager, Rc<RefCell<Log>>) {
    let (mut m, log) = manager(DvcLimits::default(), true);
    m.register(
        b"other",
        Box::new(Echo {
            log: log.clone(),
            accept: true,
        }),
    )
    .unwrap();
    m.handle(&enc(DvcPdu::CapsRequest(request))).unwrap();
    m.handle(&CREATE_REQ).unwrap();
    m.handle(&enc(DvcPdu::CreateRequest {
        channel_id: 4,
        priority: 0,
        name: b"other".to_vec(),
    }))
    .unwrap();
    (m, log)
}

const CHARGES: [u16; 4] = [936, 3276, 9362, 21845];

fn soft_sync(lists: &[(u32, &[u32])]) -> Vec<u8> {
    enc(DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED | SOFT_SYNC_CHANNEL_LIST_PRESENT,
        channel_lists: lists
            .iter()
            .map(|&(tunnel_type, ids)| SoftSyncChannelList {
                tunnel_type,
                dvc_ids: ids.to_vec(),
            })
            .collect(),
    })
}

fn data_pdu(channel_id: u32, data: &[u8]) -> Vec<u8> {
    enc(DvcPdu::Data {
        channel_id,
        data: data.to_vec(),
    })
}

fn route(r: Route, pdu: Vec<u8>) -> Outbound {
    Outbound { route: r, pdu }
}

/// MS-RDPEDYC 2.2.5.1.1 and 3.2.5.3: the server moves channel 3 to the reliable tunnel and the client
/// switches its own writes to it, after which both directions of that channel use the tunnel and
/// channel 4 stays on the static channel.
#[test]
fn soft_sync_switches_dvc_data_to_a_tunnel() {
    let (mut m, log) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    assert_eq!(m.route_of(3), Some(Route::Static));
    // 3.2.5.3.1: no data is read from a tunnel before the request. The datagram is an error but the
    // manager lives, so the caller can offer it again afterwards.
    let early = data_pdu(3, b"early");
    assert_eq!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &early),
        Err(Error::Invalid("DVC tunnel data before soft-sync"))
    );
    assert!(!m.is_dead());
    // The request goes on the static channel; the answer names the tunnel (2.2.5.2).
    let out = m
        .handle_routed(Route::Static, &soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])]))
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].route, Route::Static);
    assert_eq!(
        client_pdu(&out[0].pdu),
        DvcPdu::SoftSyncResponse {
            tunnels: vec![TUNNELTYPE_UDPFECR]
        }
    );
    assert!(m.soft_synced());
    assert_eq!(m.route_of(3), Some(Route::Tunnel(TUNNELTYPE_UDPFECR)));
    assert_eq!(m.route_of(4), Some(Route::Static));
    // The offered-again datagram is now read, and the echo goes back on the tunnel.
    let tunnel = Route::Tunnel(TUNNELTYPE_UDPFECR);
    assert_eq!(
        m.handle_routed(tunnel, &early).unwrap(),
        vec![route(tunnel, data_pdu(3, b"early"))]
    );
    assert_eq!(
        log.borrow().messages.last().unwrap(),
        &(3, b"early".to_vec())
    );
    // Application sends follow the same route: the static-only `send` refuses, `send_routed` obeys.
    assert!(m.send(3, b"x").is_err());
    assert_eq!(
        m.send_routed(3, b"x").unwrap(),
        vec![route(tunnel, data_pdu(3, b"x"))]
    );
    assert_eq!(
        m.send_routed(4, b"x").unwrap(),
        vec![route(Route::Static, data_pdu(4, b"x"))]
    );
    // A long message fragments, every PDU on the tunnel.
    let big = m.send_routed(3, &vec![1u8; 3000]).unwrap();
    assert!(big.len() > 1 && big.iter().all(|o| o.route == tunnel));
}

#[test]
fn a_tunnel_never_ends_the_manager_and_takes_only_what_it_was_given() {
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])])).unwrap();
    let t = Route::Tunnel(TUNNELTYPE_UDPFECR);
    // Data for the channel that stayed on the static channel, a tunnel the request did not name, a
    // PDU that is not data or a create or a close, a close of a channel that stayed on the static
    // channel, garbage and a Data First over the cap: errors, and nothing ends.
    assert!(m.handle_routed(t, &data_pdu(4, b"x")).is_err());
    assert!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &data_pdu(3, b"x"))
            .is_err()
    );
    assert!(m.handle_routed(t, &[0x40, 0x04]).is_err());
    assert!(m.handle_routed(t, &CAPS_RSP).is_err());
    assert!(m.handle_routed(t, &[0xA0]).is_err());
    assert!(m.handle_routed(t, &[]).is_err());
    assert!(!m.is_dead());
    // Data for a channel that is not open is ignored, as on the static channel.
    assert_eq!(m.handle_routed(t, &data_pdu(9, b"x")).unwrap(), vec![]);
    // The channel still works.
    assert_eq!(
        m.handle_routed(t, &data_pdu(3, b"ok")).unwrap(),
        vec![route(t, data_pdu(3, b"ok"))]
    );
}

/// A Windows Server 2025 (2026-12-05, `docs/notes/live-udp.md`) sent a Create Request for
/// `Microsoft::Windows::RDS::Input` and later Close PDUs as the payload of an `RDP_TUNNEL_DATA` once soft-sync had
/// named the reliable tunnel. The answers go back on that tunnel, the channel then lives on it, and a close of it
/// comes from there too.
#[test]
fn a_create_and_a_close_on_the_tunnel_are_answered_on_the_tunnel() {
    let (mut m, log) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])])).unwrap();
    let t = Route::Tunnel(TUNNELTYPE_UDPFECR);
    // The create of a new channel id with the name of a registered handler, priority 3.
    let create = enc(DvcPdu::CreateRequest {
        channel_id: 7,
        priority: 3,
        name: b"testdvc".to_vec(),
    });
    assert_eq!(
        m.handle_routed(t, &create).unwrap(),
        vec![route(
            t,
            enc(DvcPdu::CreateResponse {
                channel_id: 7,
                status: 0
            })
        )]
    );
    assert_eq!(
        m.route_of(7),
        Some(t),
        "the channel is written on the tunnel it was made on"
    );
    assert!(log.borrow().opened.contains(&(7, 3)));
    // Its data is read from that tunnel, and not from the static channel.
    assert_eq!(
        m.handle_routed(t, &data_pdu(7, b"hi")).unwrap(),
        vec![route(t, data_pdu(7, b"hi"))]
    );
    assert!(m.handle(&data_pdu(7, b"hi")).is_err());
}

#[test]
fn a_create_on_the_tunnel_for_an_unknown_name_is_refused_on_the_tunnel() {
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])])).unwrap();
    let t = Route::Tunnel(TUNNELTYPE_UDPFECR);
    let create = enc(DvcPdu::CreateRequest {
        channel_id: 9,
        priority: 3,
        name: b"Microsoft::Windows::RDS::Input".to_vec(),
    });
    assert_eq!(
        m.handle_routed(t, &create).unwrap(),
        vec![route(
            t,
            enc(DvcPdu::CreateResponse {
                channel_id: 9,
                status: CREATE_STATUS_FAILED
            })
        )]
    );
    assert!(!m.is_open(9));
    assert!(!m.is_dead());
    // The same id twice is a protocol error that does not end the manager.
    let again = enc(DvcPdu::CreateRequest {
        channel_id: 3,
        priority: 0,
        name: b"testdvc".to_vec(),
    });
    assert!(m.handle_routed(t, &again).is_err());
    assert!(!m.is_dead());
    // A close of a channel that is on this tunnel is answered on it.
    assert_eq!(
        m.handle_routed(t, &CLOSE).unwrap(),
        vec![route(t, CLOSE.to_vec())]
    );
    assert!(!m.is_open(3));
}

#[test]
fn static_data_for_a_channel_the_server_moved_is_a_protocol_error() {
    // SOFT_SYNC_TCP_FLUSHED: the server sends no more data for the listed channels over TCP.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])])).unwrap();
    // Channel 4 was not listed and is unaffected.
    assert_eq!(m.handle(&data_pdu(4, b"x")).unwrap().len(), 1);
    assert_eq!(
        m.handle(&data_pdu(3, b"x")),
        Err(Error::Invalid(
            "DVC data on the static channel after soft-sync"
        ))
    );
    assert!(m.is_dead());
}

#[test]
fn the_response_lists_only_tunnels_that_are_ready_and_carry_an_open_channel() {
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    // The lossy tunnel is not ready, a channel the client never opened is listed, an unknown tunnel
    // type is listed: none of those is switched.
    let out = m
        .handle(&soft_sync(&[
            (TUNNELTYPE_UDPFECR, &[3, 77]),
            (TUNNELTYPE_UDPFECL, &[4]),
            (9, &[5]),
        ]))
        .unwrap();
    assert_eq!(
        client_pdu(&out[0]),
        DvcPdu::SoftSyncResponse {
            tunnels: vec![TUNNELTYPE_UDPFECR]
        }
    );
    assert_eq!(m.route_of(3), Some(Route::Tunnel(TUNNELTYPE_UDPFECR)));
    // Channel 4 is on the lossy tunnel for reading, but this side keeps writing on the static channel.
    assert_eq!(m.route_of(4), Some(Route::Static));
    assert_eq!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &data_pdu(4, b"hi"))
            .unwrap(),
        vec![route(Route::Static, data_pdu(4, b"hi"))]
    );
    // A tunnel type that is neither of the two cannot be made ready.
    assert!(m.tunnel_ready(2).is_err());
}

#[test]
fn a_channel_or_tunnel_in_two_lists_is_refused() {
    // 2.2.5.1.1: a TunnelType and a ChannelId MUST NOT appear in more than one list.
    for lists in [
        vec![
            (TUNNELTYPE_UDPFECR, &[3u32][..]),
            (TUNNELTYPE_UDPFECL, &[3]),
        ],
        vec![(TUNNELTYPE_UDPFECR, &[3][..]), (TUNNELTYPE_UDPFECR, &[4])],
        vec![(TUNNELTYPE_UDPFECR, &[3, 3][..])],
        // Mutation audit (dvc_manager.rs 765): a repeat that is not next to its twin as sent.
        vec![
            (TUNNELTYPE_UDPFECR, &[3, 5][..]),
            (TUNNELTYPE_UDPFECL, &[4, 3]),
        ],
    ] {
        let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
        m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
        assert!(matches!(
            m.handle(&soft_sync(&lists)),
            Err(Error::Invalid(_))
        ));
        assert!(m.is_dead());
        assert_eq!(m.route_of(3), Some(Route::Static), "nothing was switched");
    }
}

#[test]
fn a_lost_tunnel_stops_its_channels_and_drops_their_queue() {
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[3])])).unwrap();
    m.queue_message(3, b"on the tunnel").unwrap();
    m.queue_message(4, b"on the static channel").unwrap();
    assert_eq!(m.queued(), 2);
    assert_eq!(m.tunnel_closed(TUNNELTYPE_UDPFECR), vec![3]);
    assert_eq!(m.queued(), 1, "the tunnel channel's PDU was dropped");
    assert!(m.send_routed(3, b"x").is_err());
    assert!(m.queue_message(3, b"x").is_err());
    assert!(m.send_routed(4, b"x").is_ok());
}

// ---- compressed data PDUs ------------------------------------------------------------------------

/// MS-RDPEDYC 4.3.3 and 4.3.4. The dump's `Length` of 3195 does not equal what its two blocks
/// decompress to (1595 and 1597 octets, 3192), so the tests that reassemble the message set it to 3192.
const FIRST_COMPRESSED: [u8; 12] = [
    0x64, 0x03, 0x78, 0x0c, 0xe0, 0x26, 0x38, 0xc4, 0x3f, 0xf4, 0x74, 0x01,
];
const NEXT_COMPRESSED: [u8; 9] = [0x70, 0x03, 0xe0, 0x26, 0x88, 0x7f, 0xe8, 0xf4, 0x02];

#[test]
fn compressed_blocks_are_decompressed_and_reassembled() {
    let (mut m, log) = with_channels(CapsRequest::V3(CHARGES));
    assert_eq!(m.version(), Some(3));
    assert_eq!(m.handle(&FIRST_COMPRESSED).unwrap().len(), 0);
    let out = m.handle(&NEXT_COMPRESSED).unwrap();
    // The handler saw one message of 1595 + 1597 octets, and its echo is fragmented again.
    let (id, msg) = log.borrow().messages.last().unwrap().clone();
    assert_eq!((id, msg.len()), (3, 3192));
    assert!(msg.iter().all(|&b| b == b'q'));
    assert!(out.len() > 1);
}

#[test]
fn a_compressed_pdu_alone_is_a_whole_message_and_blocks_may_mix() {
    let (mut m, log) = with_channels(CapsRequest::V3(CHARGES));
    // A single Data Compressed: an RDP_SEGMENTED_DATA of one unflagged segment (type 6, no
    // PACKET_COMPRESSED), which 2.2.3.4 describes as two octets larger than the data.
    let mut one = vec![0x70, 0x03, 0xE0, 0x06];
    one.extend_from_slice(b"hello");
    let out = m.handle(&one).unwrap();
    assert_eq!(log.borrow().messages.last().unwrap().1, b"hello".to_vec());
    assert_eq!(out, vec![data_pdu(3, b"hello")]);
    // A plain Data First followed by a compressed block, then a compressed first block followed by a
    // plain Data.
    let first = enc(DvcPdu::DataFirst {
        channel_id: 3,
        total_length: 6,
        data: b"abc".to_vec(),
    });
    assert_eq!(m.handle(&first).unwrap().len(), 0);
    let mut rest = vec![0x70, 0x03, 0xE0, 0x06];
    rest.extend_from_slice(b"def");
    m.handle(&rest).unwrap();
    assert_eq!(log.borrow().messages.last().unwrap().1, b"abcdef".to_vec());
    let mut head = vec![0x60, 0x03, 0x06, 0xE0, 0x06];
    head.extend_from_slice(b"uvw");
    assert_eq!(m.handle(&head).unwrap().len(), 0);
    m.handle(&data_pdu(3, b"xyz")).unwrap();
    assert_eq!(log.borrow().messages.last().unwrap().1, b"uvwxyz".to_vec());
}

#[test]
fn each_channel_has_its_own_decompression_context() {
    // 3.1.5.2.6: a channel's compressed data refers only to the prior data on that channel. The
    // second dump block reaches back to the "q" of the first; on channel 4 there is none.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.handle(&FIRST_COMPRESSED).unwrap();
    let mut other = NEXT_COMPRESSED;
    other[1] = 4;
    assert!(matches!(m.handle(&other), Err(Error::Invalid(_))));
    assert!(m.is_dead());
    // On channel 3 itself the same block works.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.handle(&FIRST_COMPRESSED).unwrap();
    assert!(m.handle(&NEXT_COMPRESSED).is_ok());
}

#[test]
fn compressed_data_needs_version_3_one_segment_and_a_reliable_transport() {
    // Answered with version 2 (the server asked for 2), compressed PDUs are not allowed.
    let (mut m, _) = with_channels(CapsRequest::V2(CHARGES));
    assert!(matches!(
        m.handle(&FIRST_COMPRESSED),
        Err(Error::Invalid(_))
    ));
    assert!(m.is_dead());
    // The caller can also cap the version below what the server offers.
    let (mut m, _) = manager(
        DvcLimits {
            max_version: 2,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    assert_eq!(m.version(), Some(2));
    m.handle(&CREATE_REQ).unwrap();
    assert!(m.handle(&NEXT_COMPRESSED).is_err());
    // A multipart descriptor (0xE1) is not the single segment 2.2.3.4 describes.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    assert_eq!(
        m.handle(&[0x70, 0x03, 0xE1, 0, 0, 0, 0, 0, 0]),
        Err(Error::Invalid("compressed DVC data descriptor"))
    );
    // On the lossy tunnel compressed data is refused without ending the manager; on the reliable
    // one it is decoded.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    m.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[
        (TUNNELTYPE_UDPFECR, &[3]),
        (TUNNELTYPE_UDPFECL, &[4]),
    ]))
    .unwrap();
    let mut on_lossy = vec![0x70, 0x04, 0xE0, 0x06];
    on_lossy.extend_from_slice(b"zz");
    assert_eq!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &on_lossy),
        Err(Error::Invalid("compressed DVC data on the lossy tunnel"))
    );
    assert!(!m.is_dead());
    assert!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &FIRST_COMPRESSED)
            .is_ok()
    );
}

#[test]
fn a_compressed_message_over_the_cap_closes_the_channel() {
    // The dump announces 3192 octets against a cap of 1000: a policy limit, so the channel is closed
    // and the manager lives, as for an uncompressed message.
    let (mut m, log) = manager(
        DvcLimits {
            max_message: 1000,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    m.handle(&CREATE_REQ).unwrap();
    let out = m.handle(&FIRST_COMPRESSED).unwrap();
    assert_eq!(out, vec![CLOSE.to_vec()]);
    assert!(!m.is_open(3));
    assert_eq!(log.borrow().closed, vec![3]);
    assert!(!m.is_dead());
}

// ---- priority classes ----------------------------------------------------------------------------

/// Channels 1 to 4 on the one handler, with `Pri` 0 to 3.
fn four_classes(request: CapsRequest) -> DvcManager {
    let (mut m, _) = manager(
        DvcLimits {
            max_queued: 32 * 1024 * 1024,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(request))).unwrap();
    for pri in 0..4u8 {
        let out = m
            .handle(&enc(DvcPdu::CreateRequest {
                channel_id: u32::from(pri) + 1,
                priority: pri,
                name: ECHO.to_vec(),
            }))
            .unwrap();
        assert_eq!(out.len(), 1);
    }
    m
}

fn channel_of(pdu: &[u8]) -> u32 {
    match DvcPdu::decode(pdu, Sender::Server).unwrap() {
        DvcPdu::Data { channel_id, .. } | DvcPdu::DataFirst { channel_id, .. } => channel_id,
        other => panic!("{other:?}"),
    }
}

#[test]
fn priority_classes_share_the_octets_by_their_charges() {
    // 2.2.1.1.2's example: charges 936, 3276, 9362 and 21845 give 70%, 20%, 7% and 3%.
    let mut m = four_classes(CapsRequest::V2(CHARGES));
    let msg = vec![0u8; 1000];
    for _ in 0..1500 {
        for ch in 1..=4 {
            m.queue_message(ch, &msg).unwrap();
        }
    }
    let mut octets = [0usize; 5];
    for _ in 0..2000 {
        let o = m.next_outbound().unwrap();
        assert_eq!(o.route, Route::Static);
        octets[channel_of(&o.pdu) as usize] += o.pdu.len();
    }
    let total: usize = octets.iter().sum();
    // Per mille: the shares are within 0.6 percentage points of 70, 20, 7 and 3.
    for (ch, want) in [(1usize, 700usize), (2, 200), (3, 70), (4, 30)] {
        let share = octets[ch] * 1000 / total;
        assert!(
            share.abs_diff(want) <= 6,
            "channel {ch}: {share} per mille, not {want}"
        );
    }
}

#[test]
fn a_zero_charge_class_is_sent_at_once_ahead_of_the_priced_ones() {
    // 2.2.1.1.2: a charge of 0 means "the data is sent immediately"; the rest share what is left.
    let mut m = four_classes(CapsRequest::V3([100, 0, 100, 100]));
    for ch in [1u32, 3, 4] {
        for _ in 0..5 {
            m.queue_message(ch, b"priced").unwrap();
        }
    }
    for _ in 0..5 {
        m.queue_message(2, b"now").unwrap();
    }
    let order: Vec<u32> = (0..20)
        .map(|_| channel_of(&m.next_outbound().unwrap().pdu))
        .collect();
    assert_eq!(&order[..5], &[2; 5]);
    assert!(order[5..].iter().all(|&c| c != 2));
    // The priced classes alternate by octets: equal charges and equal sizes.
    let count = |c| order[5..].iter().filter(|&&x| x == c).count();
    assert_eq!((count(1), count(3), count(4)), (5, 5, 5));
    assert_eq!(m.next_outbound(), None);
}

#[test]
fn a_class_that_was_idle_does_not_save_up_credit() {
    // Equal charges. Class 0 alone sends 100 PDUs; then both are backlogged. Without rejoining at the
    // other class's clock, class 1 (clock zero) would take every PDU until it caught up.
    let mut m = four_classes(CapsRequest::V2([100, 100, 100, 100]));
    for _ in 0..100 {
        m.queue_message(1, b"aaaaaaaaaa").unwrap();
    }
    while m.next_outbound().is_some() {}
    for _ in 0..100 {
        m.queue_message(1, b"aaaaaaaaaa").unwrap();
        m.queue_message(2, b"bbbbbbbbbb").unwrap();
    }
    let first: Vec<u32> = (0..20)
        .map(|_| channel_of(&m.next_outbound().unwrap().pdu))
        .collect();
    let ones = first.iter().filter(|&&c| c == 1).count();
    assert!((9..=11).contains(&ones), "{first:?}");
}

#[test]
fn a_channels_pdus_keep_their_order_and_version_1_has_one_class() {
    let mut m = four_classes(CapsRequest::V2(CHARGES));
    m.queue_message(4, &vec![5u8; 3000]).unwrap();
    m.queue_message(4, b"second").unwrap();
    let mut got = Vec::new();
    while let Some(o) = m.next_outbound() {
        got.push(DvcPdu::decode(&o.pdu, Sender::Server).unwrap());
    }
    assert!(matches!(
        got[0],
        DvcPdu::DataFirst {
            total_length: 3000,
            ..
        }
    ));
    assert!(matches!(got[1], DvcPdu::Data { .. }));
    assert_eq!(
        got[2],
        DvcPdu::Data {
            channel_id: 4,
            data: b"second".to_vec()
        }
    );
    // Version 1 has no priority classes (2.2.2.1: Pri is ignored): arrival order wins.
    let mut m = four_classes(CapsRequest::V1);
    m.queue_message(4, b"low").unwrap();
    m.queue_message(1, b"high").unwrap();
    assert_eq!(channel_of(&m.next_outbound().unwrap().pdu), 4);
    assert_eq!(channel_of(&m.next_outbound().unwrap().pdu), 1);
}

#[test]
fn the_send_queue_is_bounded_and_a_closed_channel_leaves_it() {
    let (mut m, _) = manager(
        DvcLimits {
            max_queued: 5000,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&CAPS_V2).unwrap();
    m.handle(&CREATE_REQ).unwrap();
    m.queue_message(3, &[0; 2000]).unwrap();
    m.queue_message(3, &[0; 2000]).unwrap();
    assert_eq!(
        m.queue_message(3, &[0; 2000]),
        Err(Error::TooLong("DVC send queue"))
    );
    assert_eq!(m.queued(), 4);
    assert!(m.queue_message(9, b"x").is_err());
    m.close(3).unwrap();
    assert_eq!(m.queued(), 0);
    assert_eq!(m.next_outbound(), None);
}

/// A handler that sends a greeting once open and asks to be closed once it has seen a message.
struct Greeter {
    log: Rc<RefCell<Log>>,
}

impl DvcHandler for Greeter {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.log
            .borrow_mut()
            .messages
            .push((channel_id, data.to_vec()));
        vec![data.to_vec()]
    }
    fn closed(&mut self, channel_id: u32) {
        self.log.borrow_mut().closed.push(channel_id);
    }
    fn initial_messages(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        vec![b"hi".to_vec()]
    }
    fn close_requested(&mut self, _channel_id: u32) -> bool {
        !self.log.borrow().messages.is_empty()
    }
}

/// The follow-ups of `docs/notes/egfx-client.md`: initial messages go out after the create response,
/// and a handler can have the manager close its channel after its replies. Handlers that implement
/// neither (`Echo`) are unchanged, which every test above shows.
#[test]
fn a_handler_can_send_first_and_ask_the_manager_to_close() {
    let log = Rc::new(RefCell::new(Log::default()));
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"testdvc", Box::new(Greeter { log: log.clone() }))
        .unwrap();
    m.handle(&CAPS_V2).unwrap();
    let out = m.handle(&CREATE_REQ).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0], CREATE_RSP.to_vec());
    assert_eq!(
        client_pdu(&out[1]),
        DvcPdu::Data {
            channel_id: 3,
            data: b"hi".to_vec()
        }
    );
    assert!(m.is_open(3), "no message yet, so no close request");
    // The message is answered, then the channel closes and the handler hears of it.
    let data = enc(DvcPdu::Data {
        channel_id: 3,
        data: b"x".to_vec(),
    });
    let out = m.handle(&data).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(client_pdu(&out[1]), DvcPdu::Close { channel_id: 3 });
    assert!(!m.is_open(3));
    assert_eq!(log.borrow().closed, vec![3]);
}

// ---- sending compressed data (MS-RDPEDYC 3.1.5.1.3, 3.1.5.1.4) ------------------------------------

/// What a version 3 server does with the PDUs the client sent: one RDP 8.0 Lite context per channel,
/// Data First and Data (compressed or not) reassembled. Returns the messages and, per PDU, its `Cmd`.
struct ServerEnd {
    contexts: Vec<(u32, Rdp8Decompressor)>,
    partial: Option<(u32, usize, Vec<u8>)>,
}

impl ServerEnd {
    fn new() -> Self {
        Self {
            contexts: Vec::new(),
            partial: None,
        }
    }

    fn block(&mut self, channel_id: u32, data: &[u8]) -> Vec<u8> {
        if !self.contexts.iter().any(|c| c.0 == channel_id) {
            self.contexts
                .push((channel_id, Rdp8Decompressor::new_lite()));
        }
        let ctx = self
            .contexts
            .iter_mut()
            .find(|c| c.0 == channel_id)
            .unwrap();
        ctx.1.decompress(data, 8192).unwrap()
    }

    /// Feed one PDU; the message it completes, if any.
    fn feed(&mut self, pdu: &[u8]) -> Option<Vec<u8>> {
        let (id, total, block) = match DvcPdu::decode(pdu, Sender::Client).unwrap() {
            DvcPdu::DataFirst {
                channel_id,
                total_length,
                data,
            } => (channel_id, Some(total_length), data),
            DvcPdu::Data { channel_id, data } => (channel_id, None, data),
            DvcPdu::DataFirstCompressed {
                channel_id,
                total_length,
                data,
            } => (
                channel_id,
                Some(total_length),
                self.block(channel_id, &data),
            ),
            DvcPdu::DataCompressed { channel_id, data } => {
                (channel_id, None, self.block(channel_id, &data))
            }
            other => panic!("not data: {other:?}"),
        };
        match (total, self.partial.take()) {
            (Some(t), None) => {
                if block.len() == t as usize {
                    return Some(block);
                }
                self.partial = Some((id, t as usize, block));
                None
            }
            (None, None) => Some(block),
            (None, Some((pid, t, mut have))) => {
                assert_eq!(pid, id);
                have.extend_from_slice(&block);
                assert!(have.len() <= t);
                if have.len() == t {
                    return Some(have);
                }
                self.partial = Some((pid, t, have));
                None
            }
            (Some(_), Some(_)) => panic!("data first inside a message"),
        }
    }
}

fn cmd_of(pdu: &[u8]) -> u8 {
    pdu[0] >> 4
}

fn compressing(request: CapsRequest) -> (DvcManager, Rc<RefCell<Log>>) {
    let (mut m, log) = manager(
        DvcLimits {
            compress: true,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(request))).unwrap();
    m.handle(&CREATE_REQ).unwrap();
    (m, log)
}

/// A redundant message: the same sentence, numbered.
fn text(n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|i| format!("line {} of the same report\r\n", i % 7).into_bytes())
        .collect()
}

#[test]
fn compressed_sending_is_opt_in_and_needs_version_3() {
    let msg = text(40);
    // Not asked for: plain Data, whatever was negotiated.
    let (mut m, _) = with_channels(CapsRequest::V3(CHARGES));
    assert_eq!(m.send(3, &msg).unwrap(), vec![data_pdu(3, &msg)]);
    // Asked for, but the server offered version 2: plain.
    let (mut m, _) = compressing(CapsRequest::V2(CHARGES));
    assert_eq!(m.version(), Some(2));
    assert_eq!(m.send(3, &msg).unwrap(), vec![data_pdu(3, &msg)]);
    // Asked for with version 3: one Data Compressed PDU, smaller than the message.
    let (mut m, _) = compressing(CapsRequest::V3(CHARGES));
    let sent = m.send(3, &msg).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(cmd_of(&sent[0]), 7);
    assert!(sent[0].len() < msg.len() / 4, "{} octets", sent[0].len());
    assert_eq!(ServerEnd::new().feed(&sent[0]).unwrap(), msg);
    // Asked for but the answer is capped to version 2: plain again.
    let (mut m, _) = manager(
        DvcLimits {
            compress: true,
            max_version: 2,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    m.handle(&CREATE_REQ).unwrap();
    assert_eq!(m.send(3, &msg).unwrap(), vec![data_pdu(3, &msg)]);
}

#[test]
fn compressed_messages_fragment_into_first_and_data_pdus_and_share_one_context() {
    let (mut m, _) = compressing(CapsRequest::V3(CHARGES));
    let mut server = ServerEnd::new();
    let short = b"hello".to_vec();
    let medium = text(70); // over 1,590 octets: Data First Compressed, then Data Compressed
    let long = text(2000);
    // Random octets do not shrink, and every PDU still fits the 1,600 octet bound.
    let mut seed = 0x9e37_79b9u32;
    let random: Vec<u8> = (0..6000)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            u8::try_from((seed >> 11) & 0xFF).unwrap()
        })
        .collect();
    let mut sizes = Vec::new();
    let repeat = random[..1000].to_vec();
    for msg in [&short, &medium, &long, &random, &repeat] {
        let pdus = m.send(3, msg).unwrap();
        assert!(pdus.iter().all(|p| p.len() <= 1600));
        let first = cmd_of(&pdus[0]);
        assert_eq!(first, if msg.len() > 1590 { 6 } else { 7 });
        assert!(pdus[1..].iter().all(|p| cmd_of(p) == 7));
        if let DvcPdu::DataFirstCompressed { total_length, .. } =
            DvcPdu::decode(&pdus[0], Sender::Client).unwrap()
        {
            assert_eq!(total_length as usize, msg.len(), "the uncompressed total");
        }
        let mut done = None;
        for p in &pdus {
            done = server.feed(p);
        }
        assert_eq!(done.as_ref(), Some(msg));
        sizes.push(pdus.iter().map(Vec::len).sum::<usize>());
    }
    // The text is much smaller on the wire; the random octets are not.
    assert!(sizes[2] * 8 < long.len());
    assert!(sizes[3] > random.len());
    // A repeat of the start of the random message refers to the history that message left (3.1.5.1.3: any
    // compressed data refers only to the prior data sent on that channel).
    assert!(sizes[4] < 200, "{} octets", sizes[4]);
}

#[test]
fn each_channel_compresses_with_its_own_context() {
    let (mut m, _) = manager(
        DvcLimits {
            compress: true,
            ..DvcLimits::default()
        },
        true,
    );
    m.register(
        b"other",
        Box::new(Echo {
            log: Rc::default(),
            accept: true,
        }),
    )
    .unwrap();
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    m.handle(&CREATE_REQ).unwrap();
    m.handle(&enc(DvcPdu::CreateRequest {
        channel_id: 4,
        priority: 0,
        name: b"other".to_vec(),
    }))
    .unwrap();
    let msg = text(40);
    let a = m.send(3, &msg).unwrap();
    let b = m.send(4, &msg).unwrap();
    // Channel 4 has no history of its own, so its first copy is as large as channel 3's first copy;
    // a second copy on channel 3 is far smaller.
    let again = m.send(3, &msg).unwrap();
    assert_eq!(a[0].len() - 1, b[0].len() - 1);
    assert!(again[0].len() < a[0].len() / 2);
    // Each decodes in a server that keeps one context per channel.
    let mut server = ServerEnd::new();
    for p in [&a[0], &b[0], &again[0]] {
        assert_eq!(server.feed(p).unwrap(), msg);
    }
}

#[test]
fn compression_goes_on_the_static_channel_and_the_reliable_tunnel_never_the_lossy_one() {
    let msg = text(40);
    for (tunnel, compressed) in [(TUNNELTYPE_UDPFECR, true), (TUNNELTYPE_UDPFECL, false)] {
        let (mut m, _) = compressing(CapsRequest::V3(CHARGES));
        // Static channel before soft-sync: compressed.
        let out = m.send_routed(3, &msg).unwrap();
        assert_eq!((out[0].route, cmd_of(&out[0].pdu)), (Route::Static, 7));
        m.tunnel_ready(tunnel).unwrap();
        m.handle(&soft_sync(&[(tunnel, &[3])])).unwrap();
        let t = Route::Tunnel(tunnel);
        assert_eq!(m.route_of(3), Some(t));
        let out = m.send_routed(3, &msg).unwrap();
        assert!(out.iter().all(|o| o.route == t));
        if compressed {
            assert_eq!(cmd_of(&out[0].pdu), 7);
        } else {
            // The lossy transport takes plain data (2.2.3.3: reliable transports only).
            assert_eq!(out, vec![route(t, data_pdu(3, &msg))]);
        }
    }
}

#[test]
fn a_compressed_pdu_queued_before_the_channel_went_lossy_is_not_sent_there() {
    let msg = text(40);
    let (mut m, _) = compressing(CapsRequest::V3(CHARGES));
    m.queue_message(3, &msg).unwrap();
    m.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECL, &[3])])).unwrap();
    assert_eq!(m.queued(), 1);
    assert_eq!(m.next_outbound(), None);
    // What is queued afterwards is plain and goes.
    m.queue_message(3, &msg).unwrap();
    let out = m.next_outbound().unwrap();
    assert_eq!(
        out,
        route(Route::Tunnel(TUNNELTYPE_UDPFECL), data_pdu(3, &msg))
    );
    // On the static channel a queued compressed message goes out as queued.
    let (mut m, _) = compressing(CapsRequest::V3(CHARGES));
    m.queue_message(3, &msg).unwrap();
    let out = m.next_outbound().unwrap();
    assert_eq!((out.route, cmd_of(&out.pdu)), (Route::Static, 7));
    assert_eq!(ServerEnd::new().feed(&out.pdu).unwrap(), msg);
}

#[test]
fn a_refused_queue_entry_leaves_the_compression_context_alone() {
    let msg = text(40);
    let (mut m, _) = manager(
        DvcLimits {
            compress: true,
            max_queued: 300,
            ..DvcLimits::default()
        },
        true,
    );
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    m.handle(&CREATE_REQ).unwrap();
    let mut server = ServerEnd::new();
    let first = m.send(3, &msg).unwrap();
    assert_eq!(server.feed(&first[0]).unwrap(), msg);
    // The worst case of this message (it does not shrink) passes the bound of 300 octets, so it is
    // refused before anything is compressed.
    let other: Vec<u8> = (0..=255u8).cycle().take(400).collect();
    assert_eq!(
        m.queue_message(3, &other),
        Err(Error::TooLong("DVC send queue"))
    );
    assert_eq!(m.queued(), 0);
    // The context still equals the server's: a copy of the first message refers to its history.
    let second = m.send(3, &msg).unwrap();
    assert_eq!(server.feed(&second[0]).unwrap(), msg);
    assert!(second[0].len() < first[0].len());
}

// ---- static virtual channels over dynamic channels (MS-RDPEDYC 3.1.5.4) ------------------------

type Chunks = Rc<RefCell<Vec<(u32, u32, u32, Vec<u8>)>>>;

/// The application end of a tunnelled static channel: it logs each block and answers the last one.
struct Chunker {
    chunks: Chunks,
}

impl DvcHandler for Chunker {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        panic!("a tunnelled static channel is never reassembled");
    }
    fn closed(&mut self, _channel_id: u32) {}
    fn chunk(&mut self, channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        self.chunks.borrow_mut().push((
            channel_id,
            chunk.flags,
            chunk.total_length,
            chunk.data.to_vec(),
        ));
        if chunk.last() {
            vec![b"ack".to_vec()]
        } else {
            Vec::new()
        }
    }
}

const FIRST: u32 = 1;
const LAST: u32 = 2;

/// A manager with the static channel `cliprdr` registered; the server creates it as channel 5.
fn tunnelling(enable: bool, limits: DvcLimits) -> (DvcManager, Chunks) {
    let chunks = Chunks::default();
    let mut m = DvcManager::new(limits);
    m.register_static_channel(
        b"cliprdr",
        Box::new(Chunker {
            chunks: chunks.clone(),
        }),
    )
    .unwrap();
    if enable {
        m.enable_static_channel_tunnelling();
    }
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
        .unwrap();
    (m, chunks)
}

fn create_static(m: &mut DvcManager, id: u32) -> Vec<Vec<u8>> {
    m.handle(&enc(DvcPdu::CreateRequest {
        channel_id: id,
        priority: 0,
        name: b"cliprdr".to_vec(),
    }))
    .unwrap()
}

#[test]
fn a_tunnelled_static_name_matches_in_any_case_and_a_dynamic_name_does_not() {
    let (mut m, _) = tunnelling(true, DvcLimits::default());
    let h = || -> Box<dyn DvcHandler> {
        Box::new(Chunker {
            chunks: Chunks::default(),
        })
    };
    assert!(m.register_static_channel(b"CLIPRDR", h()).is_err());
    m.register(b"testdvc", h()).unwrap();
    let mut create = |id, name: &[u8]| {
        let out = m
            .handle(&enc(DvcPdu::CreateRequest {
                channel_id: id,
                priority: 0,
                name: name.to_vec(),
            }))
            .unwrap();
        client_pdu(&out[0])
    };
    let answer = |channel_id, status| DvcPdu::CreateResponse { channel_id, status };
    assert_eq!(create(5, b"CLIPRDR"), answer(5, 0));
    assert_eq!(create(6, b"TESTDVC"), answer(6, CREATE_STATUS_FAILED));
}

fn data_first(id: u32, total: u32, data: &[u8]) -> Vec<u8> {
    enc(DvcPdu::DataFirst {
        channel_id: id,
        total_length: total,
        data: data.to_vec(),
    })
}

#[test]
fn static_channel_tunnelling_needs_both_sides_and_never_takes_drdynvc() {
    use rdpkit::dvc_manager::{
        SOFTSYNC_TCP_TO_UDP, TRANSPORTTYPE_UDP_PREFERRED, static_channel_tunnelling_supported,
    };
    let both = TRANSPORTTYPE_UDP_PREFERRED | SOFTSYNC_TCP_TO_UDP;
    assert!(static_channel_tunnelling_supported(both, both));
    assert!(static_channel_tunnelling_supported(
        TRANSPORTTYPE_UDP_PREFERRED,
        both
    ));
    assert!(!static_channel_tunnelling_supported(
        both,
        SOFTSYNC_TCP_TO_UDP
    ));
    assert!(!static_channel_tunnelling_supported(0, both));
    // 3.1.5.4.1: DRDYNVC stays a static channel; names are still checked.
    let mut m = DvcManager::new(DvcLimits::default());
    let h = || {
        Box::new(Chunker {
            chunks: Chunks::default(),
        })
    };
    for name in [&b"drdynvc"[..], b"DRDYNVC", b"", b"a\0b"] {
        assert!(matches!(
            m.register_static_channel(name, h()),
            Err(Error::Invalid(_))
        ));
    }
    m.register_static_channel(b"rdpsnd", h()).unwrap();
    assert!(m.register_static_channel(b"rdpsnd", h()).is_err());
    assert!(m.register(b"rdpsnd", h()).is_err());
    // Not enabled: the create request is answered with a failure and nothing opens.
    let (mut m, chunks) = tunnelling(false, DvcLimits::default());
    let out = create_static(&mut m, 5);
    assert_eq!(
        client_pdu(&out[0]),
        DvcPdu::CreateResponse {
            channel_id: 5,
            status: CREATE_STATUS_FAILED
        }
    );
    assert!(!m.is_open(5) && chunks.borrow().is_empty());
    // Enabled: it opens and is a tunnelled static channel.
    let (mut m, _) = tunnelling(true, DvcLimits::default());
    assert_eq!(
        client_pdu(&create_static(&mut m, 5)[0]),
        DvcPdu::CreateResponse {
            channel_id: 5,
            status: 0
        }
    );
    assert!(m.is_open(5) && m.is_static_channel(5));
}

/// 3.1.5.4.2 and 3.1.5.4.4: the blocks are handed over as they arrive, not reassembled, with FIRST and
/// LAST recovered from the PDU kinds; what the application sends goes out as dynamic channel data.
#[test]
fn static_channel_blocks_are_not_reassembled_and_carry_the_recovered_flags() {
    let (mut m, chunks) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    // A whole message in one Data PDU: FIRST and LAST.
    let out = m.handle(&data_pdu(5, b"whole")).unwrap();
    assert_eq!(
        chunks.borrow().last().unwrap(),
        &(5, FIRST | LAST, 5, b"whole".to_vec())
    );
    // The handler's answer is an ordinary Data PDU on the dynamic channel, no Channel PDU Header.
    assert_eq!(out, vec![data_pdu(5, b"ack")]);
    // A Data First, a middle block and the last block of one message.
    assert_eq!(m.handle(&data_first(5, 10, b"abcd")).unwrap().len(), 0);
    assert_eq!(m.handle(&data_pdu(5, b"efg")).unwrap().len(), 0);
    let out = m.handle(&data_pdu(5, b"hij")).unwrap();
    assert_eq!(out, vec![data_pdu(5, b"ack")]);
    let log = chunks.borrow();
    assert_eq!(
        &log[1..],
        &[
            (5, FIRST, 10, b"abcd".to_vec()),
            (5, 0, 10, b"efg".to_vec()),
            (5, LAST, 10, b"hij".to_vec()),
        ]
    );
    drop(log);
    // A message is announced, not held: a huge announced total is no allocation and no refusal.
    assert_eq!(m.handle(&data_first(5, u32::MAX, b"x")).unwrap().len(), 0);
    assert_eq!(chunks.borrow().last().unwrap().2, u32::MAX);
}

#[test]
fn static_channel_blocks_may_be_compressed_and_the_flags_still_follow() {
    let (mut m, chunks) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    let mut c = Rdp8LiteCompressor::new();
    let body = text(10);
    let (a, b) = body.split_at(120);
    // Cmd 6, Len code 1 (two octets), cbId 0, channel 5, the total length.
    let mut first = vec![0x64, 5];
    first.extend_from_slice(&u16::try_from(body.len()).unwrap().to_le_bytes());
    first.extend_from_slice(&c.compress(a).unwrap());
    assert_eq!(m.handle(&first).unwrap().len(), 0);
    let mut next = vec![0x70, 5];
    next.extend_from_slice(&c.compress(b).unwrap());
    m.handle(&next).unwrap();
    let log = chunks.borrow();
    assert_eq!(
        log[0],
        (5, FIRST, u32::try_from(body.len()).unwrap(), a.to_vec())
    );
    assert_eq!(
        log[1],
        (5, LAST, u32::try_from(body.len()).unwrap(), b.to_vec())
    );
}

#[test]
fn a_static_channel_block_past_its_announced_total_is_a_protocol_error() {
    let (mut m, _) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    m.handle(&data_first(5, 4, b"ab")).unwrap();
    assert!(matches!(
        m.handle(&data_pdu(5, b"cde")),
        Err(Error::Invalid(_))
    ));
    assert!(m.is_dead());
    let (mut m, _) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    m.handle(&data_first(5, 4, b"ab")).unwrap();
    // A Data First inside a message, as the reassembler of an ordinary channel refuses it.
    assert!(matches!(
        m.handle(&data_first(5, 4, b"ab")),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn a_tunnelled_static_channel_moves_to_the_reliable_tunnel_and_refuses_the_lossy_one() {
    let (mut m, chunks) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    m.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECR, &[5])])).unwrap();
    let t = Route::Tunnel(TUNNELTYPE_UDPFECR);
    assert_eq!(m.route_of(5), Some(t));
    // Its data now arrives on the tunnel, still in blocks, and the answer goes back there.
    let out = m.handle_routed(t, &data_first(5, 6, b"abc")).unwrap();
    assert_eq!(out.len(), 0);
    let out = m.handle_routed(t, &data_pdu(5, b"def")).unwrap();
    assert_eq!(out, vec![route(t, data_pdu(5, b"ack"))]);
    assert_eq!(chunks.borrow().len(), 2);
    // 3.1.5.4.3: the server MUST name a reliable transport. A request that names the lossy tunnel for
    // this channel ends the manager.
    let (mut m, _) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    m.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    assert!(matches!(
        m.handle(&soft_sync(&[(TUNNELTYPE_UDPFECL, &[5])])),
        Err(Error::Invalid(_))
    ));
    assert!(m.is_dead());
}

#[test]
fn a_closed_static_channel_keeps_its_dynamic_channel_and_drops_what_arrives() {
    let (mut m, chunks) = tunnelling(true, DvcLimits::default());
    create_static(&mut m, 5);
    // A channel that is not a tunnelled static channel, or not open, cannot be discarded.
    assert!(m.discard_static_channel(9).is_err());
    m.handle(&data_pdu(5, b"one")).unwrap();
    m.discard_static_channel(5).unwrap();
    // 3.1.5.4.5: the channel stays open, nothing is sent, nothing is delivered, even for a PDU that would
    // otherwise be an error to the application.
    assert!(m.is_open(5));
    assert_eq!(m.handle(&data_pdu(5, b"two")).unwrap().len(), 0);
    assert_eq!(m.handle(&data_first(5, 9, b"abc")).unwrap().len(), 0);
    assert_eq!(chunks.borrow().len(), 1);
    assert!(!m.is_dead());
    // Sending on it is refused.
    assert!(m.send(5, b"x").is_err());
    assert!(m.send_routed(5, b"x").is_err());
    assert!(m.queue_message(5, b"x").is_err());
    // The server may still close it, and the answer is the usual one.
    let out = m.handle(&enc(DvcPdu::Close { channel_id: 5 })).unwrap();
    assert_eq!(out, vec![enc(DvcPdu::Close { channel_id: 5 })]);
    // An ordinary channel is not a static channel.
    let (mut m, _) = opened(DvcLimits::default());
    assert!(m.discard_static_channel(3).is_err());
}

#[test]
fn static_channel_sends_are_compressed_like_any_other_dynamic_channel_data() {
    let (mut m, _) = tunnelling(
        true,
        DvcLimits {
            compress: true,
            ..DvcLimits::default()
        },
    );
    create_static(&mut m, 5);
    // 3.1.5.4.4: static channel bulk compression is not used; dynamic channel compression may be.
    let msg = text(40);
    let sent = m.send(5, &msg).unwrap();
    assert_eq!(cmd_of(&sent[0]), 7);
    assert_eq!(ServerEnd::new().feed(&sent[0]).unwrap(), msg);
}

#[test]
fn compressed_sending_with_odd_pdu_bounds_is_an_error_or_fits_and_never_panics() {
    for max_pdu in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 100, 1600, 20_000] {
        let (mut m, _) = manager(
            DvcLimits {
                compress: true,
                max_pdu,
                ..DvcLimits::default()
            },
            true,
        );
        m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3(CHARGES))))
            .unwrap();
        m.handle(&CREATE_REQ).unwrap();
        let mut server = ServerEnd::new();
        for len in [0usize, 1, 2, 3, 10, 1589, 1590, 1591, 5000, 17_000] {
            let msg = text(len / 27 + 1)[..len].to_vec();
            if let Ok(pdus) = m.send(3, &msg) {
                assert!(pdus.iter().all(|p| p.len() <= max_pdu), "{max_pdu}/{len}");
                let mut done = None;
                for p in &pdus {
                    done = server.feed(p);
                }
                assert_eq!(done, Some(msg.clone()), "{max_pdu}/{len}");
            }
        }
    }
}

// ---- reading a registered handler back ----

struct Counter {
    seen: usize,
}

impl DvcHandler for Counter {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        self.seen += 1;
        Vec::new()
    }
    fn closed(&mut self, _channel_id: u32) {}
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

#[test]
#[allow(clippy::assert_is_empty)]
fn a_registered_handler_can_be_read_back_and_downcast() {
    let (mut m, _log) = manager(DvcLimits::default(), true);
    m.register(b"counter", Box::new(Counter { seen: 0 }))
        .unwrap();
    assert_eq!(m.handler_names(), vec![&b"testdvc"[..], &b"counter"[..]]);
    assert!(m.handler(b"counter").is_some());
    assert!(m.handler(b"missing").is_none());
    assert!(m.handler_mut(b"missing").is_none());

    // A handler that opted in is a Counter; the state its messages changed is readable.
    m.handle(&CAPS_V2).unwrap();
    m.handle(&[0x10, 0x05, b'c', b'o', b'u', b'n', b't', b'e', b'r', 0])
        .unwrap();
    m.handle(&enc(DvcPdu::Data {
        channel_id: 5,
        data: vec![1, 2, 3],
    }))
    .unwrap();
    assert_eq!(m.handler_as::<Counter>(b"counter").unwrap().seen, 1);
    m.handler_as_mut::<Counter>(b"counter").unwrap().seen = 40;
    assert_eq!(m.handler_as::<Counter>(b"counter").unwrap().seen, 40);
    // The wrong type, the wrong name and a handler that did not opt in give None.
    assert!(m.handler_as::<String>(b"counter").is_none());
    assert!(m.handler_as::<Counter>(b"missing").is_none());
    assert!(m.handler_as::<Counter>(b"testdvc").is_none());
    // The borrowed handler is the registered one: drive it directly.
    let h = m.handler_mut(b"counter").unwrap();
    assert!(h.open(9, 0));
    assert!(h.message(9, &[1]).is_empty());
    assert_eq!(m.handler_as::<Counter>(b"counter").unwrap().seen, 41);
}

/// The opening of a Windows Server 2025 `drdynvc` exchange, captured from Windows Server 2025, 2026-12-05 (octets
/// rebuilt from the lengths and the field values the capture showed; no payload content): a version 3 capabilities
/// request with the charges 13107, 4369, 2621 and 1191, then Create Requests at priority 2 for the graphics channel
/// and for channels this client has no handler for. The client answers version 3, accepts the one it registered and
/// refuses the others without ending the manager; the server re-uses a refused channel id (it did, for id 11 and 12).
#[test]
fn a_windows_server_2025_opening_is_answered_and_a_refused_id_can_be_reused() {
    let log = Rc::new(RefCell::new(Log::default()));
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(
        b"Microsoft::Windows::RDS::Graphics",
        Box::new(Echo {
            log: log.clone(),
            accept: true,
        }),
    )
    .unwrap();
    let mut caps = vec![0x50, 0, 3, 0];
    for c in [13107u16, 4369, 2621, 1191] {
        caps.extend_from_slice(&c.to_le_bytes());
    }
    let r = m.handle(&caps).unwrap();
    assert_eq!(r, vec![vec![0x50, 0, 3, 0]]);
    let create = |id: u8, name: &str| {
        let mut v = vec![0x18, id];
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        v
    };
    let status = |reply: &[Vec<u8>]| {
        let b = &reply[0];
        i32::from_le_bytes([b[2], b[3], b[4], b[5]])
    };
    let g = m
        .handle(&create(7, "Microsoft::Windows::RDS::Graphics"))
        .unwrap();
    assert_eq!(&g[0][..2], &[0x10, 7]);
    assert!(status(&g) >= 0);
    assert_eq!(log.borrow().opened, vec![(7, 2)]);
    for _ in 0..2 {
        let other = m
            .handle(&create(11, "Microsoft::Windows::RDS::Geometry::v08.01"))
            .unwrap();
        assert_eq!(&other[0][..2], &[0x10, 11]);
        assert!(status(&other) < 0, "refused");
    }
    assert!(!m.is_dead());
    assert!(m.is_open(7) && !m.is_open(11));
}

#[test]
fn a_message_of_exactly_the_cap_is_reassembled_from_pieces() {
    let limits = DvcLimits {
        max_message: 8,
        ..DvcLimits::default()
    };
    let (mut m, log) = opened(limits);
    let first = enc(DvcPdu::DataFirst {
        channel_id: 3,
        total_length: 8,
        data: vec![1; 4],
    });
    assert_eq!(m.handle(&first).unwrap().len(), 0);
    let rest = enc(DvcPdu::Data {
        channel_id: 3,
        data: vec![2; 4],
    });
    assert_eq!(m.handle(&rest).unwrap().len(), 1);
    assert!(m.is_open(3));
    assert_eq!(
        log.borrow().messages,
        vec![(3, vec![1, 1, 1, 1, 2, 2, 2, 2])]
    );
    assert_eq!(log.borrow().closed.len(), 0);
}
