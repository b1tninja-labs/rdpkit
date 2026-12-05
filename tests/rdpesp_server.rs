//! Rows `rdpesp_server.*`: the server side of serial and parallel port redirection (MS-RDPESP 3.3) over
//! `rdpkit::rdpdr_server::Server`, against the client of this crate (`rdpkit::rdpdr::Session` with attached
//! `rdpesp::PortDevice`s).
//!
//! Vectors are the dumps of MS-RDPESP 4.2 and 4.4. The dumps of 4.4 do not agree with each other on the ids
//! (`docs/notes/rdpesp.md`), so each request is compared after its `DeviceId`, `FileId` and `CompletionId`
//! are set to the ones that dump prints.

#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::manual_let_else,
    clippy::assert_is_empty,
    clippy::too_many_arguments
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::rdpdr::{
    DeferredResult, DeviceAnnounce, Event, NoDrives, NtStatus, Policy, Session, code,
};
use rdpkit::rdpdr_server::{AbortReason, Server, ServerEvent, ServerPolicy};
use rdpkit::rdpesp::{self, IOCTLS, PortBackend, PortClient, PortDevice, PortKind, Reply, ioctl};
use rdpkit::rdpesp_server::{
    PortEvent, PortInfo, PortOp, PortServer, PortServerError, PortServerPolicy, TypedControl,
    typed_control_reply,
};

const COM2: u32 = 2;
const LPT1: u32 = 1;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// The three id fields of a request PDU (octets 4 to 16) set as a dump prints them.
fn with_ids(pdu: &[u8], device: u32, file: u32, completion: u32) -> Vec<u8> {
    let mut v = pdu.to_vec();
    v[4..8].copy_from_slice(&device.to_le_bytes());
    v[8..12].copy_from_slice(&file.to_le_bytes());
    v[12..16].copy_from_slice(&completion.to_le_bytes());
    v
}

// ---------------------------------------------------------------------------------------------
// The client's ports.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct State {
    open_status: Option<NtStatus>,
    pend_read: bool,
    short_read: Option<usize>,
    wrote: Vec<u8>,
    log: Vec<String>,
    control_status: Option<NtStatus>,
}

#[derive(Clone, Default)]
struct Mock(Rc<RefCell<State>>);

impl PortBackend for Mock {
    fn open(&mut self, file_id: u32) -> Result<(), NtStatus> {
        let s = self.0.borrow();
        s.open_status.map_or(Ok(()), Err).inspect(|()| {
            let _ = file_id;
        })
    }
    fn close(&mut self, file_id: u32) {
        self.0.borrow_mut().log.push(format!("close {file_id}"));
    }
    fn read(&mut self, _file_id: u32, max: usize) -> Reply<Vec<u8>> {
        let s = self.0.borrow();
        if s.pend_read {
            return Reply::Pending;
        }
        Reply::Ready(Ok(vec![0x5A; s.short_read.map_or(max, |n| n.min(max))]))
    }
    fn write(&mut self, _file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        self.0.borrow_mut().wrote.extend_from_slice(data);
        Ok(data.len())
    }
    fn control(
        &mut self,
        _file_id: u32,
        code: u32,
        _input: &[u8],
        _max_output: usize,
    ) -> Reply<Vec<u8>> {
        if let Some(s) = self.0.borrow().control_status {
            return Reply::Ready(Err(s));
        }
        match code {
            ioctl::IOCTL_SERIAL_GET_BAUD_RATE => Reply::Ready(Ok(vec![0x80, 0x25, 0, 0])),
            ioctl::IOCTL_SERIAL_WAIT_ON_MASK => Reply::Pending,
            _ => Reply::Ready(Ok(Vec::new())),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The rig.
// ---------------------------------------------------------------------------------------------

struct Rig {
    srv: Server,
    cli: Session<NoDrives>,
    ps: PortServer,
    com: Rc<RefCell<State>>,
    now: u64,
    client_events: Vec<Event>,
    wire: Vec<Vec<u8>>,
    announced: Vec<PortEvent>,
}

impl Rig {
    fn new(policy: PortServerPolicy) -> Self {
        Self::with(policy, ServerPolicy::default(), Mock::default())
    }

    fn with(policy: PortServerPolicy, sp: ServerPolicy, com: Mock) -> Self {
        let state = com.0.clone();
        let mut cli = Session::new(
            NoDrives,
            Policy {
                computer_name: "RDPKIT".into(),
                ..Policy::default()
            },
            vec![],
        )
        .unwrap();
        cli.attach_device(
            PortDevice::new(PortClient::new(PortKind::Serial, COM2, com), "COM2").unwrap(),
        )
        .unwrap();
        cli.attach_device(
            PortDevice::new(
                PortClient::new(PortKind::Parallel, LPT1, Mock::default()),
                "LPT1",
            )
            .unwrap(),
        )
        .unwrap();
        let mut srv = Server::new(ServerPolicy {
            user_logged_on: true,
            ..sp
        })
        .unwrap();
        let first = srv.start().unwrap().send;
        let mut rig = Self {
            srv,
            cli,
            ps: PortServer::new(policy).unwrap(),
            com: state,
            now: 0,
            client_events: Vec::new(),
            wire: Vec::new(),
            announced: Vec::new(),
        };
        rig.announced = rig.run(first, Vec::new());
        rig
    }

    fn run(&mut self, mut to_client: Vec<Vec<u8>>, mut to_server: Vec<Vec<u8>>) -> Vec<PortEvent> {
        let mut events = Vec::new();
        for _ in 0..100 {
            if to_client.is_empty() && to_server.is_empty() {
                return events;
            }
            for p in to_client.drain(..) {
                self.wire.push(p.clone());
                let o = self.cli.receive(&p).unwrap();
                self.client_events.extend(o.events);
                to_server.extend(o.send);
            }
            for p in std::mem::take(&mut to_server) {
                let o = self.srv.receive(&p).unwrap();
                to_client.extend(o.send);
                for ev in &o.events {
                    events.extend(self.ps.on_event(ev));
                }
            }
        }
        panic!("the ends did not go quiet");
    }

    fn pump(&mut self, to_client: Vec<Vec<u8>>) -> Vec<PortEvent> {
        self.run(to_client, Vec::new())
    }

    fn open(&mut self, device: u32) -> u32 {
        let (_, o) = self.ps.open(&mut self.srv, self.now, device).unwrap();
        let ev = self.pump(o.send);
        let [PortEvent::Opened { file_id, .. }] = ev.as_slice() else {
            panic!("{ev:?}")
        };
        *file_id
    }

    fn control(
        &mut self,
        device: u32,
        file: u32,
        code: u32,
        input: &[u8],
        out: u32,
    ) -> Vec<PortEvent> {
        let (_, o) = self
            .ps
            .control(&mut self.srv, self.now, device, file, code, input, out)
            .unwrap();
        self.pump(o.send)
    }
}

// ---------------------------------------------------------------------------------------------

#[test]
fn ports_are_learned_from_their_announcements() {
    let rig = Rig::new(PortServerPolicy::default());
    // 3.3.5.1.1: a pseudo port per announced device, with the DeviceId kept.
    assert_eq!(rig.ps.ports().count(), 2);
    assert_eq!(
        rig.ps.port(COM2),
        Some(&PortInfo {
            device_id: COM2,
            kind: PortKind::Serial,
            name: "COM2".into()
        })
    );
    assert_eq!(rig.ps.port(LPT1).unwrap().kind, PortKind::Parallel);
    assert_eq!(rig.ps.port(LPT1).unwrap().name, "LPT1");
    assert_eq!(
        rig.announced
            .iter()
            .filter(|e| matches!(e, PortEvent::PortAdded(_)))
            .count(),
        2
    );

    // A port with device data, which 2.2.2.1 says is 0, is reported and not tracked; so is a refused one.
    let mut srv = Server::new(ServerPolicy::default()).unwrap();
    let mut ps = PortServer::new(PortServerPolicy::default()).unwrap();
    let mut bad = rdpesp::port_announce(PortKind::Serial, 9, "COM9").unwrap();
    bad.device_data = vec![1];
    let ev = ps.on_event(&ServerEvent::DeviceAnnounced {
        device: bad,
        status: NtStatus::SUCCESS,
    });
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::PortInvalid {
            device_id: 9,
            error: Error::Invalid(_)
        }]
    ));
    let refused = ps.on_event(&ServerEvent::DeviceAnnounced {
        device: rdpesp::port_announce(PortKind::Serial, 8, "COM8").unwrap(),
        status: NtStatus::NOT_SUPPORTED,
    });
    assert!(refused.is_empty());
    assert_eq!(ps.ports().count(), 0);
    // A device of another type is not a port.
    let drive = DeviceAnnounce::smart_card(5);
    assert!(
        ps.on_event(&ServerEvent::DeviceAnnounced {
            device: drive,
            status: NtStatus::SUCCESS
        })
        .is_empty()
    );
    let _ = &mut srv;
}

#[test]
fn create_write_read_control_and_close_are_the_dumps_of_4_2_and_4_4() {
    let mut rig = Rig::new(PortServerPolicy::default());

    // 4.2 the create request (DeviceId 1, CompletionId 1).
    let (cid, o) = rig.ps.open(&mut rig.srv, 0, LPT1).unwrap();
    let want = hex("72 44 52 49 01 00 00 00 00 00 00 00 01 00 00 00 \
        00 00 00 00 00 00 00 00 80 00 10 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 07 00 00 00 01 00 00 00 \
        60 00 00 00 00 00 00 00");
    assert_eq!(with_ids(&o.send[0], 1, 0, 1), want);
    let ev = rig.pump(o.send);
    let [
        PortEvent::Opened {
            completion_id,
            device_id,
            file_id: lpt_file,
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!((*completion_id, *device_id), (cid, LPT1));
    let lpt_file = *lpt_file;
    assert!(rig.ps.is_open(LPT1, lpt_file));
    let com_file = rig.open(COM2);
    assert_eq!(rig.ps.open_files(), 2);

    // 4.4 the write request: 520 octets (header only: the dump is cut after the first eight octets of data).
    let body: Vec<u8> = (0..520u32).map(|i| (i % 251) as u8).collect();
    let (_, o) = rig
        .ps
        .write(&mut rig.srv, 0, LPT1, lpt_file, &body)
        .unwrap();
    assert_eq!(o.send[0].len(), 576);
    let want = hex("72 44 52 49 01 00 00 00 02 00 00 00 00 00 00 00 \
        04 00 00 00 00 00 00 00 08 02 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00");
    assert_eq!(with_ids(&o.send[0], 1, 2, 0)[..56], want);
    assert_eq!(o.send[0][56..], body);
    let ev = rig.pump(o.send);
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::Written {
            length: 520,
            device_id: LPT1,
            ..
        }]
    ));
    assert_eq!(
        rig.com.borrow().wrote.len(),
        0,
        "the serial port got nothing"
    );

    // 4.4 the read request: Length 0x208.
    let (_, o) = rig.ps.read(&mut rig.srv, 0, COM2, com_file, 0x208).unwrap();
    let want = hex("72 44 52 49 02 00 00 00 02 00 00 00 00 00 00 00 \
        03 00 00 00 00 00 00 00 08 02 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00");
    assert_eq!(with_ids(&o.send[0], 2, 2, 0), want);
    let ev = rig.pump(o.send);
    let [PortEvent::Read { data, .. }] = ev.as_slice() else {
        panic!("{ev:?}")
    };
    assert_eq!(data.len(), 0x208);

    // 4.4 the device control request: IOCTL_SERIAL_GET_BAUD_RATE, OutputBufferLength 4, no input.
    let (_, o) = rig
        .ps
        .control(
            &mut rig.srv,
            0,
            COM2,
            com_file,
            ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
            &[],
            4,
        )
        .unwrap();
    let want = hex("72 44 52 49 02 00 00 00 02 00 00 00 00 00 00 00 \
        0E 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00 \
        50 00 1b 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00");
    assert_eq!(with_ids(&o.send[0], 2, 2, 0), want);
    let ev = rig.pump(o.send);
    // The reply of the dump: 80 25 00 00, 9600 baud.
    let [
        PortEvent::Control {
            ioctl: code,
            output,
            typed,
            ..
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*code, ioctl::IOCTL_SERIAL_GET_BAUD_RATE);
    assert_eq!(output, &[0x80, 0x25, 0, 0]);
    assert_eq!(*typed, Some(TypedControl::BaudRate(9600)));

    // 4.4 the close request.
    let (_, o) = rig.ps.close(&mut rig.srv, 0, LPT1, lpt_file).unwrap();
    let mut want = hex("72 44 52 49 01 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 00 00 00 00");
    want.extend([0; 32]);
    assert_eq!(with_ids(&o.send[0], 1, 1, 1), want);
    assert!(rig.ps.is_open(LPT1, lpt_file), "open until the response");
    let ev = rig.pump(o.send);
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::Closed {
            device_id: LPT1,
            ..
        }]
    ));
    assert!(!rig.ps.is_open(LPT1, lpt_file));
    assert_eq!(rig.ps.open_files(), 1);
    assert_eq!(rig.ps.outstanding(), 0);
}

#[test]
fn control_codes_are_checked_against_the_table_and_the_kind_of_port() {
    let mut rig = Rig::new(PortServerPolicy {
        max_outstanding: 1000,
        ..PortServerPolicy::default()
    });
    let com = rig.open(COM2);
    let lpt = rig.open(LPT1);
    let mut sent = 0;
    for &(code, name, kind) in &IOCTLS {
        let (device, file, other, other_file) = match kind {
            PortKind::Serial => (COM2, com, LPT1, lpt),
            PortKind::Parallel => (LPT1, lpt, COM2, com),
        };
        let r = rig.ps.control(&mut rig.srv, 0, device, file, code, &[], 16);
        let (_, o) = r.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        rig.pump(o.send);
        sent += 1;
        // The same code on the other kind of port is refused before anything is sent.
        let before = rig.srv.outstanding();
        assert_eq!(
            rig.ps
                .control(&mut rig.srv, 0, other, other_file, code, &[], 16)
                .unwrap_err(),
            PortServerError::IoctlNotListed,
            "{name}"
        );
        assert_eq!(rig.srv.outstanding(), before);
    }
    assert_eq!(sent, 49);
    // A code outside the table is refused too; with the switch on it is sent and the client refuses it.
    assert_eq!(
        rig.ps
            .control(&mut rig.srv, 0, COM2, com, 0x00220003, &[], 4)
            .unwrap_err(),
        PortServerError::IoctlNotListed
    );
    let mut open = Rig::new(PortServerPolicy {
        allow_unlisted_ioctls: true,
        ..PortServerPolicy::default()
    });
    let file = open.open(COM2);
    let ev = open.control(COM2, file, 0x00220003, &[1, 2], 4);
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::Failed {
            op: PortOp::Control(0x00220003),
            status: NtStatus::INVALID_DEVICE_REQUEST,
            ..
        }]
    ));
}

#[test]
fn pending_operations_finish_later_and_a_close_cancels_them() {
    let mock = Mock::default();
    mock.0.borrow_mut().pend_read = true;
    let mut rig = Rig::with(PortServerPolicy::default(), ServerPolicy::default(), mock);
    let file = rig.open(COM2);

    // IOCTL_SERIAL_WAIT_ON_MASK stays pending in the client until the caller finishes it.
    let (wait, o) = rig
        .ps
        .control(
            &mut rig.srv,
            0,
            COM2,
            file,
            ioctl::IOCTL_SERIAL_WAIT_ON_MASK,
            &[],
            4,
        )
        .unwrap();
    assert!(rig.pump(o.send).is_empty());
    assert_eq!(rig.ps.outstanding(), 1);
    let o = rig
        .cli
        .complete_request(COM2, wait, DeferredResult::Data(Ok(vec![1, 0, 0, 0])))
        .unwrap();
    let ev = rig.run(Vec::new(), o.send);
    let [
        PortEvent::Control {
            completion_id,
            output,
            ..
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(
        (*completion_id, output.as_slice()),
        (wait, &[1u8, 0, 0, 0][..])
    );

    // A read left pending is cancelled by the close: its completion says so, then the close completes.
    let (read, o) = rig.ps.read(&mut rig.srv, 0, COM2, file, 64).unwrap();
    assert!(rig.pump(o.send).is_empty());
    let (_, o) = rig.ps.close(&mut rig.srv, 0, COM2, file).unwrap();
    let ev = rig.pump(o.send);
    assert!(matches!(
        &ev[0],
        PortEvent::Failed { completion_id, op: PortOp::Read, status: NtStatus::CANCELLED, .. } if *completion_id == read
    ));
    assert!(matches!(&ev[1], PortEvent::Closed { .. }));
    assert_eq!(rig.ps.outstanding(), 0);
}

#[test]
fn partial_reads_and_failed_requests_are_forwarded() {
    let mock = Mock::default();
    mock.0.borrow_mut().short_read = Some(3);
    let mut rig = Rig::with(PortServerPolicy::default(), ServerPolicy::default(), mock);
    let file = rig.open(COM2);
    // 3.2.5.1.4: the client may answer with less than was asked.
    let (_, o) = rig.ps.read(&mut rig.srv, 0, COM2, file, 100).unwrap();
    let ev = rig.pump(o.send);
    assert!(matches!(ev.as_slice(), [PortEvent::Read { data, .. }] if data.len() == 3));
    // A control the device refuses is forwarded with its status.
    rig.com.borrow_mut().control_status = Some(NtStatus::DEVICE_NOT_READY);
    let ev = rig.control(COM2, file, ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[], 4);
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::Failed { op: PortOp::Control(_), status: NtStatus::DEVICE_NOT_READY, file_id, .. }] if *file_id == file
    ));
    // A create the device refuses: no file.
    rig.com.borrow_mut().open_status = Some(NtStatus::ACCESS_DENIED);
    let (_, o) = rig.ps.open(&mut rig.srv, 0, COM2).unwrap();
    let ev = rig.pump(o.send);
    assert!(matches!(
        ev.as_slice(),
        [PortEvent::Failed {
            op: PortOp::Open,
            status: NtStatus::ACCESS_DENIED,
            file_id: 0,
            ..
        }]
    ));
    assert_eq!(rig.ps.open_files(), 1);
}

#[test]
fn bounds_and_refusals_leave_the_state_unchanged() {
    let mut rig = Rig::new(PortServerPolicy {
        max_open: 2,
        max_outstanding: 3,
        max_read: 100,
        max_write: 10,
        max_control: 8,
        ..PortServerPolicy::default()
    });
    assert_eq!(
        rig.ps.open(&mut rig.srv, 0, 77).unwrap_err(),
        PortServerError::UnknownPort
    );
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, COM2, 1, &[1]).unwrap_err(),
        PortServerError::NotOpen
    );
    assert_eq!(
        rig.ps.close(&mut rig.srv, 0, COM2, 1).unwrap_err(),
        PortServerError::NotOpen
    );
    assert_eq!(
        rig.ps.read(&mut rig.srv, 0, 77, 1, 1).unwrap_err(),
        PortServerError::UnknownPort
    );
    let a = rig.open(COM2);
    // Two files on a port: a third (and an opening one) is refused.
    let b = rig.open(COM2);
    assert_ne!(a, b);
    let wire = rig.srv.outstanding();
    assert_eq!(
        rig.ps.open(&mut rig.srv, 0, COM2).unwrap_err(),
        PortServerError::LimitExceeded("open files")
    );
    assert_eq!(rig.srv.outstanding(), wire);
    // The other port has its own allowance.
    let _ = rig.open(LPT1);

    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, COM2, a, &[]).unwrap_err(),
        PortServerError::Invalid("no data")
    );
    assert_eq!(
        rig.ps
            .write(&mut rig.srv, 0, COM2, a, &[0; 11])
            .unwrap_err(),
        PortServerError::LimitExceeded("write size")
    );
    assert_eq!(
        rig.ps.read(&mut rig.srv, 0, COM2, a, 0).unwrap_err(),
        PortServerError::Invalid("read length")
    );
    assert_eq!(
        rig.ps.read(&mut rig.srv, 0, COM2, a, 101).unwrap_err(),
        PortServerError::LimitExceeded("read size")
    );
    assert_eq!(
        rig.ps
            .control(
                &mut rig.srv,
                0,
                COM2,
                a,
                ioctl::IOCTL_SERIAL_SET_TIMEOUTS,
                &[0; 9],
                0
            )
            .unwrap_err(),
        PortServerError::LimitExceeded("control buffer")
    );
    assert_eq!(
        rig.ps
            .control(
                &mut rig.srv,
                0,
                COM2,
                a,
                ioctl::IOCTL_SERIAL_GET_TIMEOUTS,
                &[],
                9
            )
            .unwrap_err(),
        PortServerError::LimitExceeded("control buffer")
    );

    // Three requests fill the table; the fourth is refused with nothing sent.
    for _ in 0..3 {
        rig.ps
            .control(
                &mut rig.srv,
                0,
                COM2,
                a,
                ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
                &[],
                4,
            )
            .unwrap();
    }
    assert_eq!(rig.ps.outstanding(), 3);
    let wire = rig.srv.outstanding();
    assert_eq!(
        rig.ps
            .control(
                &mut rig.srv,
                0,
                COM2,
                a,
                ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
                &[],
                4
            )
            .unwrap_err(),
        PortServerError::LimitExceeded("outstanding requests")
    );
    assert_eq!(rig.srv.outstanding(), wire);

    for bad in [
        PortServerPolicy {
            max_open: 0,
            ..PortServerPolicy::default()
        },
        PortServerPolicy {
            max_outstanding: 0,
            ..PortServerPolicy::default()
        },
        PortServerPolicy {
            max_read: 0,
            ..PortServerPolicy::default()
        },
        PortServerPolicy {
            max_write: 0,
            ..PortServerPolicy::default()
        },
        PortServerPolicy {
            max_control: 0,
            ..PortServerPolicy::default()
        },
    ] {
        assert!(PortServer::new(bad).is_err());
    }
}

#[test]
fn a_removed_port_a_closed_channel_and_a_timeout_end_the_requests() {
    // The client removes the port (the channel queues it although 2.2.2.1 says ports are not removed).
    let mut rig = Rig::new(PortServerPolicy::default());
    let file = rig.open(COM2);
    let o = rig.cli.remove_device(COM2).unwrap();
    let ev = rig.run(Vec::new(), o.send);
    assert_eq!(ev, [PortEvent::PortRemoved { device_id: COM2 }]);
    assert!(rig.ps.port(COM2).is_none());
    assert!(!rig.ps.is_open(COM2, file));
    assert!(rig.ps.port(LPT1).is_some());

    // The channel ends with a request in flight.
    let mut rig = Rig::new(PortServerPolicy::default());
    let file = rig.open(COM2);
    let (cid, _o) = rig.ps.write(&mut rig.srv, 0, COM2, file, &[1, 2]).unwrap();
    let t = rig.srv.terminate();
    let mut got = Vec::new();
    for e in &t.events {
        got.extend(rig.ps.on_event(e));
    }
    assert_eq!(
        got,
        [PortEvent::Aborted {
            completion_id: cid,
            device_id: COM2,
            reason: AbortReason::ChannelClosed
        }]
    );
    assert!(!rig.ps.is_open(COM2, file));
    rig.ps.terminate();
    assert_eq!(rig.ps.ports().count(), 0);

    // The caller's timeout.
    let mut rig = Rig::with(
        PortServerPolicy::default(),
        ServerPolicy {
            request_timeout: Some(5),
            ..ServerPolicy::default()
        },
        Mock::default(),
    );
    let file = rig.open(COM2);
    let (cid, _o) = rig.ps.read(&mut rig.srv, 0, COM2, file, 4).unwrap();
    let out = rig.srv.poll_timeouts(6);
    let mut got = Vec::new();
    for e in &out.events {
        got.extend(rig.ps.on_event(e));
    }
    assert_eq!(
        got,
        [PortEvent::TimedOut {
            completion_id: cid,
            device_id: COM2
        }]
    );
    assert_eq!(rig.ps.outstanding(), 0);
}

#[test]
fn the_baud_rate_is_the_one_typed_reply_and_everything_else_stays_opaque() {
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[0x80, 0x25, 0, 0]),
        Some(TypedControl::BaudRate(9600))
    );
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[0, 0, 0xC2, 1]),
        Some(TypedControl::BaudRate(0x01C2_0000))
    );
    // Another size, another code: not decoded.
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[1, 2, 3]),
        None
    );
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[]),
        None
    );
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[0; 5]),
        None
    );
    assert_eq!(
        typed_control_reply(ioctl::IOCTL_SERIAL_GET_LINE_CONTROL, &[0; 4]),
        None
    );
    let _ = code::RDPDR_DTYP_SERIAL;
}

#[test]
fn debug_output_shows_lengths_not_port_data() {
    let mut rig = Rig::new(PortServerPolicy::default());
    let file = rig.open(COM2);
    let (_, o) = rig.ps.read(&mut rig.srv, 0, COM2, file, 4).unwrap();
    let ev = rig.pump(o.send);
    let (_, o) = rig
        .ps
        .control(
            &mut rig.srv,
            0,
            COM2,
            file,
            ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
            &[],
            4,
        )
        .unwrap();
    let ev2 = rig.pump(o.send);
    let text = format!("{ev:?} {ev2:?} {:?}", rig.ps);
    // The mock's read data is 0x5A (90) and the baud rate octets are 0x80 0x25.
    assert!(!text.contains("90, 90"), "{text}");
    assert!(!text.contains("128, 37"), "{text}");
    assert!(text.contains("len"), "{text}");
}

#[test]
#[ignore = "not implemented: the serial, parallel and IEEE 1284 buffers are defined in sources the specification store does not hold"]
fn typed_serial_and_parallel_buffers() {}

#[test]
#[ignore = "not implemented: needs a capture of a Windows port redirection session to confirm the chosen readings"]
fn port_server_against_a_real_client_confirms_the_readings() {}
