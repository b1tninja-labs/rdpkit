//! Row `rdp.dvc.manager`. The exchange follows MS-RDPEDYC 3.2.3.1 (capabilities), 3.2.3.2.1 (create),
//! 3.1.5.2.3 (reassembly), 3.2.5.2 (close) and 3.2.5.3 (soft-sync). Wire vectors reuse the dumps of
//! MS-RDPEDYC 4.1 to 4.4 where they exist; the rest are built with the crate's own encoder.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, SOFT_SYNC_TCP_FLUSHED, Sender};
use rdpkit::dvc_manager::{CREATE_STATUS_FAILED, DvcHandler, DvcLimits, DvcManager};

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

#[test]
#[ignore = "not implemented: tunnelled DVC data, soft-sync tunnel switching, priority-class scheduling and compressed data (MS-RDPEMT, D6)"]
fn soft_sync_switches_dvc_data_to_a_tunnel() {}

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
