//! Row `rdp.dvc.manager`. The exchange follows MS-RDPEDYC 3.2.3.1 (capabilities), 3.2.3.2.1 (create),
//! 3.1.5.2.3 (reassembly), 3.2.5.2 (close) and 3.2.5.3 (soft-sync). Wire vectors reuse the dumps of
//! MS-RDPEDYC 4.1 to 4.4 where they exist; the rest are built with the crate's own encoder.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{
    CapsRequest, DvcPdu, SOFT_SYNC_CHANNEL_LIST_PRESENT, SOFT_SYNC_TCP_FLUSHED, Sender,
    SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
};
use rdpkit::dvc_manager::{
    CREATE_STATUS_FAILED, DvcHandler, DvcLimits, DvcManager, Outbound, Route,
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
    // PDU that is not data, garbage and a Data First over the cap: errors, and nothing ends.
    assert!(m.handle_routed(t, &data_pdu(4, b"x")).is_err());
    assert!(
        m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &data_pdu(3, b"x"))
            .is_err()
    );
    assert!(m.handle_routed(t, &CLOSE).is_err());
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
