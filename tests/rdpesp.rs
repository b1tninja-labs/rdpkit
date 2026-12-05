//! Rows `rdp.rdpesp.*`: MS-RDPESP. The vectors are the annotated dumps of MS-RDPESP 4.1 to 4.4. The
//! 4.3 and 4.4 response dumps carry a DeviceId and CompletionId in their octets that differ from the
//! request dumps and from their own annotations (the captures are not of one exchange); the octets are
//! followed, so each exchange is replayed against a client whose DeviceId is the one in the octets.
//! The IOCTL buffers are opaque in MS-RDPESP; the one buffer the text shows (4.4, 9600 baud) is a vector.
#![allow(clippy::assert_is_empty)] // `assert!(x.is_empty())` reads better than a comparison with a typed empty value
#![allow(clippy::too_many_lines)] // one assertion per annotated message or sequence
#![allow(clippy::many_single_char_names)] // r, m, c, k and v are the usual short names here
#![allow(clippy::doc_markdown)] // the specification's own names appear in prose

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::rdpdr::{CompletionBody, IoCompletion, IoRequest, NtStatus, Pdu, RequestBody, code};
use rdpkit::rdpesp::{
    Handled, IOCTLS, PortBackend, PortClient, PortKind, PortLimits, Reply, decode_port_announce,
    ioctl, ioctl_info, port_announce,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

#[derive(Default)]
struct Log {
    opened: Vec<u32>,
    closed: Vec<u32>,
    cancelled: Vec<(u32, u32)>,
    reads: Vec<(u32, usize)>,
    writes: Vec<(u32, Vec<u8>)>,
    controls: Vec<(u32, u32, Vec<u8>, usize)>,
    fail_open: Option<NtStatus>,
    read_script: VecDeque<Reply<Vec<u8>>>,
    control_script: VecDeque<Reply<Vec<u8>>>,
    write_result: Option<Result<usize, NtStatus>>,
}

type Shared = Rc<RefCell<Log>>;

struct Backend(Shared);

impl PortBackend for Backend {
    fn open(&mut self, file_id: u32) -> Result<(), NtStatus> {
        let mut l = self.0.borrow_mut();
        if let Some(s) = l.fail_open {
            return Err(s);
        }
        l.opened.push(file_id);
        Ok(())
    }

    fn close(&mut self, file_id: u32) {
        self.0.borrow_mut().closed.push(file_id);
    }

    fn read(&mut self, file_id: u32, max: usize) -> Reply<Vec<u8>> {
        let mut l = self.0.borrow_mut();
        l.reads.push((file_id, max));
        l.read_script
            .pop_front()
            .unwrap_or(Reply::Ready(Ok(Vec::new())))
    }

    fn write(&mut self, file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        let mut l = self.0.borrow_mut();
        l.writes.push((file_id, data.to_vec()));
        l.write_result.unwrap_or(Ok(data.len()))
    }

    fn control(
        &mut self,
        file_id: u32,
        ioctl: u32,
        input: &[u8],
        max_output: usize,
    ) -> Reply<Vec<u8>> {
        let mut l = self.0.borrow_mut();
        l.controls
            .push((file_id, ioctl, input.to_vec(), max_output));
        l.control_script
            .pop_front()
            .unwrap_or(Reply::Ready(Ok(Vec::new())))
    }

    fn cancel(&mut self, file_id: u32, completion_id: u32) {
        self.0.borrow_mut().cancelled.push((file_id, completion_id));
    }
}

fn client(kind: PortKind, device: u32, limits: PortLimits) -> (PortClient<Backend>, Shared) {
    let log = Shared::default();
    (
        PortClient::with_limits(kind, device, Backend(log.clone()), limits),
        log,
    )
}

fn completions(h: Handled) -> Vec<IoCompletion> {
    match h {
        Handled::Completions(c) => c,
        Handled::NotMine => panic!("not mine"),
    }
}

fn send(c: &mut PortClient<Backend>, wire: &[u8]) -> Vec<IoCompletion> {
    completions(c.handle_pdu(&Pdu::decode(wire).unwrap()).unwrap())
}

fn send_req(c: &mut PortClient<Backend>, req: &IoRequest) -> Vec<IoCompletion> {
    send(c, &req.encode().unwrap())
}

fn only(mut v: Vec<IoCompletion>) -> IoCompletion {
    assert_eq!(v.len(), 1, "{v:?}");
    v.pop().unwrap()
}

/// MS-RDPESP 4.2: the Server Create Request (56 octets), DeviceId 1.
const CREATE_REQ_4_2: &str = "
72 44 52 49 01 00 00 00 00 00 00 00 01 00 00 00
00 00 00 00 00 00 00 00 80 00 10 00 00 00 00 00
00 00 00 00 00 00 00 00 07 00 00 00 01 00 00 00
60 00 00 00 00 00 00 00";

fn rewrite_device(mut wire: Vec<u8>, device: u32) -> Vec<u8> {
    wire[4..8].copy_from_slice(&device.to_le_bytes());
    wire
}

fn req(device: u32, file: u32, completion: u32, body: RequestBody) -> IoRequest {
    IoRequest {
        device_id: device,
        file_id: file,
        completion_id: completion,
        body,
    }
}

fn open_one(c: &mut PortClient<Backend>, device: u32, completion: u32) -> u32 {
    let wire = rewrite_device(hex(CREATE_REQ_4_2), device);
    let mut r = Pdu::decode(&wire).unwrap();
    if let Pdu::IoRequest(q) = &mut r {
        q.completion_id = completion;
    }
    let done = completions(c.handle_pdu(&r).unwrap());
    let CompletionBody::Create { file_id, .. } = only(done).body else {
        panic!()
    };
    file_id
}

#[test]
fn announce_dumps_match() {
    // 4.1: COM2.
    let com2 = hex("72 44 41 44 01 00 00 00 01 00 00 00 01 00 00 00
                    43 4f 4d 32 00 00 00 00 00 00 00 00");
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&com2).unwrap() else {
        panic!()
    };
    assert_eq!(
        decode_port_announce(&list[0]).unwrap(),
        (PortKind::Serial, 1, "COM2".to_string())
    );
    let built = port_announce(PortKind::Serial, 1, "COM2").unwrap();
    assert_eq!(built, list[0]);
    assert_eq!(Pdu::DeviceListAnnounce(vec![built]).encode().unwrap(), com2);

    // 4.1: the LPT1 entry that ends the three-device dump.
    let lpt1 = hex("72 44 41 44 01 00 00 00
                    02 00 00 00 02 00 00 00 4c 50 54 31 00 00 00 00 00 00 00 00");
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&lpt1).unwrap() else {
        panic!()
    };
    assert_eq!(
        decode_port_announce(&list[0]).unwrap(),
        (PortKind::Parallel, 2, "LPT1".to_string())
    );
    assert_eq!(
        Pdu::DeviceListAnnounce(vec![port_announce(PortKind::Parallel, 2, "LPT1").unwrap()])
            .encode()
            .unwrap(),
        lpt1
    );
}

#[test]
fn announce_validation() {
    assert_eq!(
        port_announce(PortKind::Serial, 1, ""),
        Err(Error::Invalid("port name"))
    );
    assert_eq!(
        port_announce(PortKind::Serial, 1, "COMTOOLONG"),
        Err(Error::Invalid("port name"))
    );
    assert_eq!(
        port_announce(PortKind::Serial, 1, "COM/1"),
        Err(Error::Invalid("port name"))
    );
    assert!(port_announce(PortKind::Serial, 1, "COM1234").is_ok()); // seven characters
    assert!(port_announce(PortKind::Serial, 1, "COM12345").is_err()); // eight leave no NUL
    let mut d = port_announce(PortKind::Serial, 1, "COM1").unwrap();
    d.device_data = vec![0];
    assert_eq!(
        decode_port_announce(&d),
        Err(Error::Invalid("port device data"))
    );
    d.device_data.clear();
    d.device_type = code::RDPDR_DTYP_FILESYSTEM;
    assert_eq!(
        decode_port_announce(&d),
        Err(Error::Invalid("not a port device"))
    );
}

#[test]
fn the_ioctl_table_is_the_specifications() {
    assert_eq!(IOCTLS.len(), 49);
    let mut seen = std::collections::BTreeSet::new();
    for (c, name, kind) in IOCTLS {
        assert!(seen.insert(c), "{name} repeats");
        // The two device groups of the table: serial codes carry 0x001B in their high half and
        // parallel and IEEE 1284 codes 0x0016.
        let high = c >> 16;
        assert_eq!(
            high,
            match kind {
                PortKind::Serial => 0x1B,
                PortKind::Parallel => 0x16,
            },
            "{name}"
        );
        assert_eq!(ioctl_info(c).unwrap().name, name);
    }
    assert_eq!(
        IOCTLS.iter().filter(|e| e.2 == PortKind::Serial).count(),
        37
    );
    // Spot values from 2.2.2.6.
    assert_eq!(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, 0x001B_0050);
    assert_eq!(ioctl::IOCTL_SERIAL_WAIT_ON_MASK, 0x001B_0048);
    assert_eq!(ioctl::IOCTL_SERIAL_SET_FIFO_CONTROL, 0x001B_009C);
    assert_eq!(ioctl::IOCTL_PAR_QUERY_DEVICE_ID, 0x0016_000C);
    assert_eq!(ioctl::IOCTL_PAR_IS_PORT_FREE, 0x0016_0054);
    assert_eq!(ioctl_info(0x001B_0050).unwrap().kind, PortKind::Serial);
    assert_eq!(ioctl_info(0x0016_0054).unwrap().kind, PortKind::Parallel);
    assert!(ioctl_info(0x001B_0000).is_none());
}

#[test]
fn create_exchange_matches_the_4_2_and_4_3_dumps() {
    // The request is the 4.2 dump; the client answers it as the 4.3 dump does (whose octets name
    // DeviceId 2 and CompletionId 0, so the request is replayed with those).
    let mut wire = rewrite_device(hex(CREATE_REQ_4_2), 2);
    wire[12..16].copy_from_slice(&0u32.to_le_bytes());
    let (mut c, log) = client(PortKind::Serial, 2, PortLimits::default());
    let r = only(send(&mut c, &wire));
    let dump_4_3 = hex("72 44 43 49 02 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00");
    assert_eq!(r.encode().unwrap(), dump_4_3);
    assert_eq!(log.borrow().opened, vec![1]);
    assert_eq!(c.open_files(), 1);

    // The 4.2 request itself decodes as a create with the stated fields and an empty path.
    let Pdu::IoRequest(q) = Pdu::decode(&hex(CREATE_REQ_4_2)).unwrap() else {
        panic!()
    };
    let RequestBody::Create(cr) = q.body else {
        panic!()
    };
    assert_eq!(cr.desired_access, 0x0010_0080);
    assert_eq!(cr.shared_access, 7);
    assert_eq!(cr.create_disposition, 1);
    assert_eq!(cr.create_options, 0x60);
    assert!(cr.path.is_empty());
}

#[test]
fn read_write_control_close_match_the_4_4_dumps() {
    // Device 2: two opens, so that FileId 2 of the dumps exists.
    let (mut c, log) = client(PortKind::Serial, 2, PortLimits::default());
    assert_eq!(open_one(&mut c, 2, 0), 1);
    assert_eq!(open_one(&mut c, 2, 1), 2);

    // Read: Length 0x208, Offset 0; the answer is the 540-octet response of the dump.
    let read_req = hex("72 44 52 49 02 00 00 00 02 00 00 00 00 00 00 00
                        03 00 00 00 00 00 00 00 08 02 00 00 00 00 00 00
                        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                        00 00 00 00 00 00 00 00");
    let mut data = hex("29 00 00 00 c4 00 7a 00 4c 4f 43 41");
    data.resize(0x208, 0);
    log.borrow_mut()
        .read_script
        .push_back(Reply::Ready(Ok(data.clone())));
    let r = only(send(&mut c, &read_req));
    let wire = r.encode().unwrap();
    assert_eq!(wire.len(), 540);
    assert_eq!(
        &wire[..28],
        hex("72 44 43 49 02 00 00 00 00 00 00 00 00 00 00 00 08 02 00 00 29 00 00 00 c4 00 7a 00")
            .as_slice()
    );
    assert_eq!(log.borrow().reads, vec![(2, 0x208)]);

    // Device control: GET_BAUD_RATE with OutputBufferLength 4; the answer is the 24-octet response.
    let ctl_req = hex("72 44 52 49 02 00 00 00 02 00 00 00 00 00 00 00
                       0E 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00
                       50 00 1b 00 00 00 00 00 00 00 00 00 00 00 00 00
                       00 00 00 00 00 00 00 00");
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(9600u32.to_le_bytes().to_vec())));
    let r = only(send(&mut c, &ctl_req));
    assert_eq!(
        r.encode().unwrap(),
        hex("72 44 43 49 02 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00 80 25 00 00")
    );
    assert_eq!(
        log.borrow().controls,
        vec![(2, ioctl::IOCTL_SERIAL_GET_BAUD_RATE, vec![], 4)]
    );

    // Close of FileId 2: the 20-octet response.
    let mut close_req = hex("72 44 52 49 02 00 00 00 02 00 00 00 00 00 00 00
                             02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00");
    let r = only(send(&mut c, &close_req));
    assert_eq!(
        r.encode().unwrap(),
        hex("72 44 43 49 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00")
    );
    assert_eq!(log.borrow().closed, vec![2]);
    // The file is gone: a second close of it fails.
    close_req[12] = 3;
    assert_eq!(
        only(send(&mut c, &close_req)).io_status,
        NtStatus::UNSUCCESSFUL
    );

    // Device 1: the write dump (Length 0x208, 520 data octets) and its 21-octet response.
    let (mut c1, log1) = client(PortKind::Serial, 1, PortLimits::default());
    open_one(&mut c1, 1, 0);
    open_one(&mut c1, 1, 1);
    let mut write_req = hex("72 44 52 49 01 00 00 00 02 00 00 00 00 00 00 00
                             04 00 00 00 00 00 00 00 08 02 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00");
    write_req.extend_from_slice(&hex("29 00 00 00 c4 00 7a 00"));
    write_req.resize(56 + 0x208, 0);
    let r = only(send(&mut c1, &write_req));
    assert_eq!(
        r.encode().unwrap(),
        hex("72 44 43 49 01 00 00 00 00 00 00 00 00 00 00 00 08 02 00 00 00")
    );
    assert_eq!(log1.borrow().writes.len(), 1);
    assert_eq!(log1.borrow().writes[0].1.len(), 0x208);
    assert_eq!(&log1.borrow().writes[0].1[..4], &[0x29, 0, 0, 0]);
}

#[test]
fn unlisted_codes_and_the_wrong_kind_do_not_reach_the_backend() {
    let (mut c, log) = client(PortKind::Parallel, 3, PortLimits::default());
    let f = open_one(&mut c, 3, 0);
    // A serial code on a parallel port, and a code the table does not have.
    for code in [ioctl::IOCTL_SERIAL_GET_BAUD_RATE, 0x0009_0000] {
        let r = only(send_req(
            &mut c,
            &req(
                3,
                f,
                1,
                RequestBody::DeviceControl {
                    output_buffer_length: 4,
                    io_control_code: code,
                    input: vec![],
                },
            ),
        ));
        assert_eq!(r.io_status, NtStatus::INVALID_DEVICE_REQUEST);
        assert_eq!(r.body, CompletionBody::DeviceControl(vec![]));
    }
    assert!(log.borrow().controls.is_empty());
    // A listed one goes through.
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(vec![1, 2])));
    let r = only(send_req(
        &mut c,
        &req(
            3,
            f,
            2,
            RequestBody::DeviceControl {
                output_buffer_length: 8,
                io_control_code: ioctl::IOCTL_PAR_QUERY_DEVICE_ID,
                input: vec![9],
            },
        ),
    ));
    assert_eq!(r.body, CompletionBody::DeviceControl(vec![1, 2]));
    assert_eq!(
        log.borrow().controls,
        vec![(f, ioctl::IOCTL_PAR_QUERY_DEVICE_ID, vec![9], 8)]
    );

    // The caller may choose to pass unlisted codes to the driver (what Windows does).
    let (mut c, log) = client(
        PortKind::Parallel,
        3,
        PortLimits {
            allow_unlisted_ioctls: true,
            ..PortLimits::default()
        },
    );
    let f = open_one(&mut c, 3, 0);
    let r = only(send_req(
        &mut c,
        &req(
            3,
            f,
            1,
            RequestBody::DeviceControl {
                output_buffer_length: 0,
                io_control_code: 0x0009_0000,
                input: vec![],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::SUCCESS);
    assert_eq!(log.borrow().controls.len(), 1);
}

#[test]
fn handle_device_control_returns_status_and_output() {
    let (mut c, log) = client(PortKind::Serial, 1, PortLimits::default());
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(vec![1, 2, 3, 4])));
    assert_eq!(
        c.handle_device_control(ioctl::IOCTL_SERIAL_GET_BAUD_RATE, &[]),
        Ok((NtStatus::SUCCESS, vec![1, 2, 3, 4]))
    );
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Err(NtStatus::DEVICE_NOT_READY)));
    assert_eq!(
        c.handle_device_control(ioctl::IOCTL_SERIAL_SET_DTR, &[]),
        Ok((NtStatus::DEVICE_NOT_READY, vec![]))
    );
    assert_eq!(
        c.handle_device_control(0x1234, &[]),
        Ok((NtStatus::INVALID_DEVICE_REQUEST, vec![]))
    );
    // An input over the bound.
    let c2 = PortLimits {
        max_control_input: 4,
        ..PortLimits::default()
    };
    let (mut c, _) = client(PortKind::Serial, 1, c2);
    assert_eq!(
        c.handle_device_control(ioctl::IOCTL_SERIAL_SET_TIMEOUTS, &[0; 5]),
        Ok((NtStatus::INVALID_PARAMETER, vec![]))
    );
    // The output cap reaches the backend, and an answer over it is a backend bug, not data.
    let (mut c, log) = client(
        PortKind::Serial,
        1,
        PortLimits {
            max_control_output: 2,
            ..PortLimits::default()
        },
    );
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(vec![1, 2, 3])));
    assert_eq!(
        c.handle_device_control(ioctl::IOCTL_SERIAL_GET_PROPERTIES, &[]),
        Err(Error::TooLong("device control output"))
    );
    assert_eq!(log.borrow().controls[0].3, 2);
    assert_eq!(
        c.handle_device_control_bounded(ioctl::IOCTL_SERIAL_GET_PROPERTIES, &[], 1)
            .map(|r| r.0),
        Ok(NtStatus::SUCCESS)
    );
    assert_eq!(log.borrow().controls[1].3, 1);
    // A call that stays pending has no answer here.
    log.borrow_mut().control_script.push_back(Reply::Pending);
    assert_eq!(
        c.handle_device_control(ioctl::IOCTL_SERIAL_WAIT_ON_MASK, &[]),
        Err(Error::Unsupported("pending device control"))
    );
}

#[test]
fn the_answer_never_exceeds_the_request() {
    let (mut c, log) = client(PortKind::Serial, 1, PortLimits::default());
    let f = open_one(&mut c, 1, 0);
    // A read answered with more than Length is refused; a partial read is allowed.
    log.borrow_mut()
        .read_script
        .push_back(Reply::Ready(Ok(vec![0; 9])));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            1,
            RequestBody::Read {
                length: 8,
                offset: 12345, // non-zero: ignored (3.2.5.1.4)
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::Read(vec![]));
    log.borrow_mut()
        .read_script
        .push_back(Reply::Ready(Ok(vec![7; 3])));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            2,
            RequestBody::Read {
                length: 8,
                offset: 0,
            },
        ),
    ));
    assert_eq!(r.body, CompletionBody::Read(vec![7; 3]));
    // A control answer over OutputBufferLength is refused too.
    log.borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(vec![0; 5])));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            3,
            RequestBody::DeviceControl {
                output_buffer_length: 4,
                io_control_code: ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
                input: vec![],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    // A write that claims more octets than it was given.
    log.borrow_mut().write_result = Some(Ok(99));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            4,
            RequestBody::Write {
                offset: 77,
                data: vec![1, 2],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::Write { length: 0 });
    log.borrow_mut().write_result = Some(Ok(1));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            5,
            RequestBody::Write {
                offset: 0,
                data: vec![1, 2],
            },
        ),
    ));
    assert_eq!(r.body, CompletionBody::Write { length: 1 }); // a partial write says so
    log.borrow_mut().write_result = Some(Err(NtStatus::DISK_FULL));
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            6,
            RequestBody::Write {
                offset: 0,
                data: vec![1],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::DISK_FULL);
}

#[test]
fn bounds_become_statuses() {
    let (mut c, log) = client(
        PortKind::Serial,
        1,
        PortLimits {
            max_open: 1,
            max_read: 4,
            max_write: 2,
            ..PortLimits::default()
        },
    );
    let f = open_one(&mut c, 1, 0);
    let wire = rewrite_device(hex(CREATE_REQ_4_2), 1);
    let r = only(send(&mut c, &wire));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(
        r.body,
        CompletionBody::Create {
            file_id: 0,
            information: 0
        }
    );
    // A bigger read is served as a partial read.
    only(send_req(
        &mut c,
        &req(
            1,
            f,
            1,
            RequestBody::Read {
                length: u32::MAX,
                offset: 0,
            },
        ),
    ));
    assert_eq!(log.borrow().reads, vec![(f, 4)]);
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            2,
            RequestBody::Write {
                offset: 0,
                data: vec![0; 3],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert!(log.borrow().writes.is_empty());
    // A failed open leaves nothing open.
    let (mut c, log) = client(PortKind::Serial, 1, PortLimits::default());
    log.borrow_mut().fail_open = Some(NtStatus::ACCESS_DENIED);
    let r = only(send(&mut c, &wire));
    assert_eq!(r.io_status, NtStatus::ACCESS_DENIED);
    assert_eq!(c.open_files(), 0);
}

#[test]
fn pending_operations_finish_later_or_are_cancelled_by_close() {
    let (mut c, log) = client(PortKind::Serial, 1, PortLimits::default());
    let f = open_one(&mut c, 1, 0);
    log.borrow_mut().control_script.push_back(Reply::Pending);
    log.borrow_mut().read_script.push_back(Reply::Pending);
    let wait = req(
        1,
        f,
        10,
        RequestBody::DeviceControl {
            output_buffer_length: 4,
            io_control_code: ioctl::IOCTL_SERIAL_WAIT_ON_MASK,
            input: vec![],
        },
    );
    assert!(send_req(&mut c, &wait).is_empty());
    let rd = req(
        1,
        f,
        11,
        RequestBody::Read {
            length: 8,
            offset: 0,
        },
    );
    assert!(send_req(&mut c, &rd).is_empty());
    assert_eq!(c.pending_requests(), 2);

    // The wait finishes: its completion is a device control completion for its CompletionId.
    let done = c.complete(10, Ok(vec![1, 0, 0, 0])).unwrap();
    assert_eq!(done.completion_id, 10);
    assert_eq!(done.io_status, NtStatus::SUCCESS);
    assert_eq!(done.body, CompletionBody::DeviceControl(vec![1, 0, 0, 0]));
    // Once only.
    assert_eq!(
        c.complete(10, Ok(vec![])),
        Err(Error::Invalid("no such pending request"))
    );
    // Too much data leaves the read pending.
    assert_eq!(
        c.complete(11, Ok(vec![0; 9])),
        Err(Error::TooLong("completion data"))
    );
    assert_eq!(c.pending_requests(), 1);

    // Close cancels what is still pending, each answered, and then answers the close.
    let out = send_req(&mut c, &req(1, f, 12, RequestBody::Close));
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].completion_id, 11);
    assert_eq!(out[0].io_status, NtStatus::CANCELLED);
    assert_eq!(out[0].body, CompletionBody::Read(vec![]));
    assert_eq!(out[1].completion_id, 12);
    assert_eq!(out[1].io_status, NtStatus::SUCCESS);
    assert_eq!(log.borrow().cancelled, vec![(f, 11)]);
    assert_eq!(log.borrow().closed, vec![f]);
    assert_eq!(c.pending_requests(), 0);
    assert_eq!(
        c.complete(11, Ok(vec![])),
        Err(Error::Invalid("no such pending request"))
    );
}

#[test]
fn pending_is_bounded_and_ids_are_unique() {
    let (mut c, log) = client(
        PortKind::Serial,
        1,
        PortLimits {
            max_pending: 2,
            ..PortLimits::default()
        },
    );
    let f = open_one(&mut c, 1, 0);
    for _ in 0..4 {
        log.borrow_mut().read_script.push_back(Reply::Pending);
    }
    let rd = |id| {
        req(
            1,
            f,
            id,
            RequestBody::Read {
                length: 1,
                offset: 0,
            },
        )
    };
    assert!(send_req(&mut c, &rd(1)).is_empty());
    assert!(send_req(&mut c, &rd(2)).is_empty());
    let r = only(send_req(&mut c, &rd(3)));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(log.borrow().cancelled, vec![(f, 3)]);
    // A repeated CompletionId is not held twice.
    let (mut c, log) = client(PortKind::Serial, 1, PortLimits::default());
    let f = open_one(&mut c, 1, 0);
    log.borrow_mut().read_script.push_back(Reply::Pending);
    log.borrow_mut().read_script.push_back(Reply::Pending);
    assert!(send_req(&mut c, &rd2(f, 5)).is_empty());
    let r = only(send_req(&mut c, &rd2(f, 5)));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(c.pending_requests(), 1);
}

fn rd2(f: u32, id: u32) -> IoRequest {
    req(
        1,
        f,
        id,
        RequestBody::Read {
            length: 1,
            offset: 0,
        },
    )
}

#[test]
fn other_devices_files_and_functions() {
    let (mut c, _) = client(PortKind::Serial, 1, PortLimits::default());
    assert_eq!(
        c.handle_pdu(&Pdu::IoRequest(req(2, 1, 1, RequestBody::Close)))
            .unwrap(),
        Handled::NotMine
    );
    assert_eq!(c.handle_pdu(&Pdu::UserLoggedOn).unwrap(), Handled::NotMine);
    // A file that was never opened: read, write, control and close all fail.
    for body in [
        RequestBody::Read {
            length: 1,
            offset: 0,
        },
        RequestBody::Write {
            offset: 0,
            data: vec![1],
        },
        RequestBody::DeviceControl {
            output_buffer_length: 0,
            io_control_code: ioctl::IOCTL_SERIAL_SET_DTR,
            input: vec![],
        },
        RequestBody::Close,
    ] {
        let r = only(send_req(&mut c, &req(1, 9, 1, body)));
        assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    }
    // A function the port protocol does not use.
    let f = open_one(&mut c, 1, 2);
    let r = only(send_req(
        &mut c,
        &req(
            1,
            f,
            3,
            RequestBody::QueryInformation {
                class: 4,
                buffer: vec![],
            },
        ),
    ));
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::QueryInformation(vec![]));
    assert_eq!(c.announce("COM3").unwrap().device_id, 1);
    assert_eq!(c.kind(), PortKind::Serial);
    assert_eq!(c.device_id(), 1);
    assert!(format!("{c:?}").starts_with("PortClient"));
}

#[test]
fn corrupted_requests_never_panic() {
    let (mut c, log) = client(PortKind::Serial, 2, PortLimits::default());
    let f = open_one(&mut c, 2, 0);
    let ctl = req(
        2,
        f,
        1,
        RequestBody::DeviceControl {
            output_buffer_length: 4,
            io_control_code: ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
            input: vec![1, 2, 3],
        },
    )
    .encode()
    .unwrap();
    for i in 0..ctl.len() {
        for v in [0x00, 0x01, 0x7F, 0xFF] {
            let mut m = ctl.clone();
            m[i] = v;
            if let Ok(p) = Pdu::decode(&m) {
                let _ = c.handle_pdu(&p);
            }
        }
    }
    for n in 0..ctl.len() {
        let _ = Pdu::decode(&ctl[..n]);
    }
    let _ = log;
}

/// Captured from Windows Server 2025 (2026-12-05, `rdpconnect --serial --device-trace`, a COM port opened from a
/// PowerShell session): the control codes it sent with their buffer lengths. The table of MS-RDPESP 2.2.2.6 has
/// `IOCTL_SERIAL_SET_CHARS` and `IOCTL_SERIAL_GET_CHARS` the other way round.
#[test]
fn the_serial_chars_codes_are_the_ones_windows_sends() {
    // (code, OutputBufferLength, InputBufferLength, name) as seen.
    let seen = [
        (0x001B_0050, 4, 0, "IOCTL_SERIAL_GET_BAUD_RATE"),
        (0x001B_0054, 3, 0, "IOCTL_SERIAL_GET_LINE_CONTROL"),
        (0x001B_0058, 6, 0, "IOCTL_SERIAL_GET_CHARS"),
        (0x001B_005C, 0, 6, "IOCTL_SERIAL_SET_CHARS"),
        (0x001B_0060, 16, 0, "IOCTL_SERIAL_GET_HANDFLOW"),
        (0x001B_0064, 0, 16, "IOCTL_SERIAL_SET_HANDFLOW"),
        (0x001B_0020, 20, 0, "IOCTL_SERIAL_GET_TIMEOUTS"),
        (0x001B_001C, 0, 20, "IOCTL_SERIAL_SET_TIMEOUTS"),
        (0x001B_0048, 4, 0, "IOCTL_SERIAL_WAIT_ON_MASK"),
    ];
    for (code, out_len, in_len, name) in seen {
        assert_eq!(ioctl_info(code).map(|i| i.name), Some(name), "{code:#x}");
        // A get has an output buffer and no input; a set the reverse.
        let get = name.contains("_GET_") || name.ends_with("WAIT_ON_MASK");
        assert_eq!(get, out_len > 0 && in_len == 0, "{name}");
    }
    assert_eq!(ioctl::IOCTL_SERIAL_GET_CHARS, 0x001B_0058);
    assert_eq!(ioctl::IOCTL_SERIAL_SET_CHARS, 0x001B_005C);
}

#[test]
#[ignore = "not implemented: typed SERIAL_* and parallel buffers; their layouts are in the Windows driver headers, which primarysource does not hold"]
fn typed_ioctl_buffers() {}

#[test]
#[ignore = "not implemented: a live Windows server; the statuses and the refusal of unlisted codes chosen where the text is silent are unconfirmed"]
fn live_server_exchange() {}
