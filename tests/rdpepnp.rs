//! Rows `rdp.rdpepnp.*`: MS-RDPEPNP. The PDU vectors are the annotated dumps of MS-RDPEPNP 4.1 to 4.4
//! (4.4's write and IOControl requests end with an "unused" octet the dump leaves at 0x20 or 0; the
//! decoders ignore it and the encoders write 0). The driver is exercised through a real
//! `DvcManager`; the answers the text leaves to the client (the HRESULTs of refusals) are CHOSEN
//! readings, marked in `docs/notes/rdpepnp.md`.
#![allow(clippy::assert_is_empty)] // `assert!(x.is_empty())` reads better than a comparison with a typed empty value
#![allow(clippy::too_many_lines)] // one assertion per annotated message or sequence
#![allow(clippy::many_single_char_names)] // r, m, c, k and v are the usual short names here
#![allow(clippy::doc_markdown)] // the specification's own names appear in prose

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpepnp::{
    ClientMessage, CreateFile, DeviceDescription, Event, INFO_CHANNEL_NAME, IO_CHANNEL_NAME,
    InfoPdu, MAX_REQUEST_ID, PnpBackend, PnpClient, PnpDevice, PnpLimits, Reply, ReplyKind,
    ServerBody, ServerRequest, Version, devcaps, hresult, multisz_decode, multisz_encode,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ---- MS-RDPEPNP 4.1 to 4.4 -------------------------------------------------------------------

const SERVER_VERSION: &str = "14000000 65000000 01000000 06000000 01000000";
const CLIENT_VERSION: &str = "14000000 65000000 01000000 06000000 01000000";
const AUTHENTICATED: &str = "08000000 67000000";
const DEVICE_ADDITION: &str = "
6a000000 66000000 01000000 04000000 56000000 10000000 469c4a2b 8d65f24a a91d1e69 1861706c
12000000 57005500 44004600 5c004c00 42000000 0000 00000000 1c000000 54007300 20004600
61006b00 65002000 44006500 76006900 63006500 04000000 02000000";
const DEVICE_REMOVAL: &str = "0c000000 68000000 04000000";

const CAPS_REQ: &str = "00000000 05000000 0600";
const CAPS_REPLY: &str = "00000000 0600";
const CREATE_REQ: &str = "00000000 04000000 04000000 000000c0 03000000 03000000 80000040";
const CREATE_REPLY: &str = "00000000 00000000";
const READ_REQ: &str = "00000000 00000000 08000000 01000070 ffffffff";
const READ_REPLY: &str = "00000000 00000000 08000000 2d000000 20720000 00";
const WRITE_REQ: &str = "00000000 01000000 08000000 00000000 01000000 01000000 2d000000 20";
const WRITE_REPLY: &str = "00000000 00000000 08000000";
const IOCTL_REQ: &str =
    "00000000 02000000 40242200 10000000 08000000 02000000 2d000000 20720000 6c590000 00";
const IOCTL_REPLY: &str = "00000000 00000000 08000000 2d000000 20720000 00";
const CANCEL_REQ: &str = "ffffffff 06000000 00000000";
const CUSTOM_EVENT: &str =
    "00000001 11111111 80805f42 922adabf 3de3f69a 08000000 204c0f00 c4000f00 00";

const GUID: [u8; 16] = [
    0x46, 0x9c, 0x4a, 0x2b, 0x8d, 0x65, 0xf2, 0x4a, 0xa9, 0x1d, 0x1e, 0x69, 0x18, 0x61, 0x70, 0x6c,
];

fn dump_device() -> DeviceDescription {
    DeviceDescription {
        client_device_id: 4,
        interface_guids: vec![GUID],
        hardware_id: multisz_encode(&["WUDF\\LB"]),
        compatibility_id: Vec::new(),
        device_description: utf16("Ts Fake Device"),
        custom_flag: 2,
        container_id: None,
        device_caps: None,
    }
}

#[test]
fn info_dumps_decode_and_encode_to_the_same_octets() {
    let v = Version {
        major: 1,
        minor: 6,
        capabilities: 1,
    };
    for dump in [SERVER_VERSION, CLIENT_VERSION] {
        let b = hex(dump);
        assert_eq!(InfoPdu::decode(&b).unwrap(), InfoPdu::Version(v));
        assert_eq!(InfoPdu::Version(v).encode().unwrap(), b);
    }
    let b = hex(AUTHENTICATED);
    assert_eq!(InfoPdu::decode(&b).unwrap(), InfoPdu::ServerLogon);
    assert_eq!(InfoPdu::ServerLogon.encode().unwrap(), b);

    let b = hex(DEVICE_ADDITION);
    assert_eq!(b.len(), 106);
    let InfoPdu::RedirectDevices(list) = InfoPdu::decode(&b).unwrap() else {
        panic!()
    };
    assert_eq!(list, vec![dump_device()]);
    let d = &list[0];
    assert_eq!(multisz_decode(&d.hardware_id).unwrap(), vec!["WUDF\\LB"]);
    assert_eq!(d.hardware_id.len(), 18);
    assert!(multisz_decode(&d.compatibility_id).unwrap().is_empty());
    assert_eq!(d.description_text().unwrap(), "Ts Fake Device");
    assert_eq!(d.device_description.len(), 0x1c);
    assert_eq!(InfoPdu::RedirectDevices(list).encode().unwrap(), b);

    let b = hex(DEVICE_REMOVAL);
    assert_eq!(
        InfoPdu::decode(&b).unwrap(),
        InfoPdu::UnredirectDevice {
            client_device_id: 4
        }
    );
    assert_eq!(
        InfoPdu::UnredirectDevice {
            client_device_id: 4
        }
        .encode()
        .unwrap(),
        b
    );
}

/// The write and IOControl requests of the dumps end with an unused octet; the encoder writes 0.
fn zero_last(mut b: Vec<u8>) -> Vec<u8> {
    *b.last_mut().unwrap() = 0;
    b
}

#[test]
fn io_dumps_decode_and_encode_to_the_same_octets() {
    let req = |dump: &str, id: u32, body: ServerBody, exact: bool| {
        let b = hex(dump);
        let r = ServerRequest::decode(&b).unwrap();
        assert_eq!(
            r,
            ServerRequest {
                request_id: id,
                body
            }
        );
        assert_eq!(r.encode().unwrap(), if exact { b } else { zero_last(b) });
    };
    req(CAPS_REQ, 0, ServerBody::Capabilities { version: 6 }, true);
    req(
        CREATE_REQ,
        0,
        ServerBody::CreateFile(CreateFile {
            device_id: 4,
            desired_access: 0xC000_0000,
            share_mode: 3,
            creation_disposition: 3,
            flags_and_attributes: 0x4000_0080,
        }),
        true,
    );
    req(
        READ_REQ,
        0,
        ServerBody::Read {
            bytes_to_read: 8,
            offset: 0x7000_0001_FFFF_FFFF,
        },
        true,
    );
    req(
        WRITE_REQ,
        0,
        ServerBody::Write {
            offset: 1,
            data: hex("01000000 2d000000"),
        },
        false, // the dump's unused octet is 0x20
    );
    req(
        IOCTL_REQ,
        0,
        ServerBody::IoControl {
            io_code: 0x0022_2440,
            cb_out: 8,
            data_in: hex("02000000 2d000000 20720000 6c590000"),
            data_out: Vec::new(),
        },
        true,
    );
    // The cancel dump's header word is 0xFFFFFFFF: its unused high octet is 0xFF, written as 0.
    let b = hex(CANCEL_REQ);
    let r = ServerRequest::decode(&b).unwrap();
    assert_eq!(
        r,
        ServerRequest {
            request_id: MAX_REQUEST_ID,
            body: ServerBody::IoCancel { id_to_cancel: 0 }
        }
    );
    let mut expect = b.clone();
    expect[3] = 0;
    assert_eq!(r.encode().unwrap(), expect);

    let rsp = |dump: &str, kind: ReplyKind, m: ClientMessage| {
        let b = hex(dump);
        assert_eq!(ClientMessage::decode(&b, kind).unwrap(), m);
        assert_eq!(m.encode().unwrap(), b);
    };
    rsp(
        CAPS_REPLY,
        ReplyKind::Capabilities,
        ClientMessage::Capabilities {
            request_id: 0,
            version: 6,
        },
    );
    rsp(
        CREATE_REPLY,
        ReplyKind::CreateFile,
        ClientMessage::CreateFile {
            request_id: 0,
            result: 0,
        },
    );
    rsp(
        READ_REPLY,
        ReplyKind::Read,
        ClientMessage::Read {
            request_id: 0,
            result: 0,
            data: hex("2d000000 20720000"),
        },
    );
    rsp(
        WRITE_REPLY,
        ReplyKind::Write,
        ClientMessage::Write {
            request_id: 0,
            result: 0,
            bytes_written: 8,
        },
    );
    rsp(
        IOCTL_REPLY,
        ReplyKind::IoControl,
        ClientMessage::IoControl {
            request_id: 0,
            result: 0,
            data: hex("2d000000 20720000"),
        },
    );
    let custom = ClientMessage::CustomEvent {
        guid: [
            0x11, 0x11, 0x11, 0x11, 0x80, 0x80, 0x5f, 0x42, 0x92, 0x2a, 0xda, 0xbf, 0x3d, 0xe3,
            0xf6, 0x9a,
        ],
        data: hex("204c0f00 c4000f00"),
    };
    let b = hex(CUSTOM_EVENT);
    assert_eq!(
        ClientMessage::decode(&b, ReplyKind::Read).unwrap(), // the packet type decides, not the kind
        custom
    );
    assert_eq!(custom.encode().unwrap(), b);
}

#[test]
fn request_ids_use_24_bits_and_the_unused_byte_is_ignored() {
    // The high octet of the first word is unused in a request (2.2.2.1.1) and the packet type in a reply.
    let mut b = hex(READ_REQ);
    b[3] = 0xAA;
    b[0] = 0x34;
    b[1] = 0x12;
    assert_eq!(ServerRequest::decode(&b).unwrap().request_id, 0x1234);
    assert!(
        ServerRequest {
            request_id: 0x0100_0000,
            body: ServerBody::Capabilities { version: 4 }
        }
        .encode()
        .is_err()
    );
    assert!(
        ClientMessage::Write {
            request_id: 0x0100_0000,
            result: 0,
            bytes_written: 0
        }
        .encode()
        .is_err()
    );
    assert!(
        ServerRequest {
            request_id: 0,
            body: ServerBody::IoCancel {
                id_to_cancel: 0x0100_0000
            }
        }
        .encode()
        .is_err()
    );
    // A reply with another packet type than 0 and 1.
    assert_eq!(
        ClientMessage::decode(&hex("00000002 00000000 08000000"), ReplyKind::Write),
        Err(Error::Invalid("PacketType"))
    );
    // IoCancel's idToCancel is the upper 24 bits of its word.
    let r = ServerRequest::decode(&hex("05000000 06000000 00123400")).unwrap();
    assert_eq!(
        r.body,
        ServerBody::IoCancel {
            id_to_cancel: 0x0034_1200 >> 8
        }
    );
}

#[test]
fn malformed_messages_are_errors() {
    // Info: Size must be the whole message.
    let good = hex(DEVICE_ADDITION);
    let mut bad = good.clone();
    bad[0] = 0x6b;
    assert_eq!(InfoPdu::decode(&bad), Err(Error::Invalid("Size")));
    assert_eq!(
        InfoPdu::decode(&hex("08000000 99000000")),
        Err(Error::Invalid("PacketId"))
    );
    // The Authenticated Client message has no payload.
    assert!(InfoPdu::decode(&hex("0c000000 67000000 00000000")).is_err());
    // A count the octets cannot hold.
    assert_eq!(
        InfoPdu::decode(&hex("0c000000 66000000 ffffffff")),
        Err(Error::Invalid("DeviceCount"))
    );
    for n in 0..good.len() {
        assert!(InfoPdu::decode(&good[..n]).is_err(), "{n}");
    }
    // Inside the description: DataSize past the end, a bad CustomFlagLength, GUID array length.
    let mut m = good.clone();
    m[16..20].copy_from_slice(&0x57u32.to_le_bytes());
    assert!(InfoPdu::decode(&m).is_err());
    let mut m = good.clone();
    m[100..104].copy_from_slice(&5u32.to_le_bytes()); // CustomFlagLength
    assert_eq!(InfoPdu::decode(&m), Err(Error::Invalid("CustomFlagLength")));
    let mut m = good.clone();
    m[20..24].copy_from_slice(&15u32.to_le_bytes()); // cbInterfaceLength not a multiple of 16
    assert!(InfoPdu::decode(&m).is_err());

    // I/O: an unknown function id, a duplicate write length, octets after the layout.
    assert_eq!(
        ServerRequest::decode(&hex("00000000 03000000")),
        Err(Error::Invalid("FunctionId"))
    );
    assert_eq!(
        ServerRequest::decode(&hex("00000000 07000000")),
        Err(Error::Invalid("FunctionId"))
    );
    assert!(ServerRequest::decode(&hex("00000000 05000000 0600 00")).is_err());
    assert!(
        ServerRequest::decode(&hex("00000000 00000000 08000000 01000070 ffffffff 00")).is_err()
    );
    assert!(ServerRequest::decode(&hex("00000000 01000000 ffffffff 00000000 00000000")).is_err());
    assert!(ClientMessage::decode(&hex("00000000 00000000 ffffffff"), ReplyKind::Read).is_err());
    for n in 0..hex(IOCTL_REQ).len() - 1 {
        assert!(ServerRequest::decode(&hex(IOCTL_REQ)[..n]).is_err(), "{n}");
    }
    // A write whose data is followed by more than the unused octet.
    let mut w = hex(WRITE_REQ);
    w.push(0);
    assert!(ServerRequest::decode(&w).is_err());
    // The unused octet is optional on a write and on a reply.
    let mut w = hex(WRITE_REQ);
    w.pop();
    assert!(ServerRequest::decode(&w).is_ok());
}

#[test]
fn optional_description_fields() {
    let mut d = dump_device();
    d.container_id = Some([7; 16]);
    d.device_caps = Some(devcaps::REMOVABLE | devcaps::EJECTSUPPORTED);
    let b = InfoPdu::RedirectDevices(vec![d.clone(), dump_device()])
        .encode()
        .unwrap();
    let InfoPdu::RedirectDevices(list) = InfoPdu::decode(&b).unwrap() else {
        panic!()
    };
    assert_eq!(list, vec![d.clone(), dump_device()]);
    // The container id alone is allowed; the caps alone cannot be encoded.
    let mut only_container = dump_device();
    only_container.container_id = Some([1; 16]);
    let b = InfoPdu::RedirectDevices(vec![only_container.clone()])
        .encode()
        .unwrap();
    assert_eq!(
        InfoPdu::decode(&b).unwrap(),
        InfoPdu::RedirectDevices(vec![only_container])
    );
    let mut caps_only = dump_device();
    caps_only.device_caps = Some(1);
    assert_eq!(
        InfoPdu::RedirectDevices(vec![caps_only]).encode(),
        Err(Error::Invalid("DeviceCaps without a ContainerId"))
    );
    // cbContainerId and cbDeviceCaps must be 16 and 4.
    let mut b = InfoPdu::RedirectDevices(vec![d]).encode().unwrap();
    let at = b.len() - 8;
    b[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(InfoPdu::decode(&b), Err(Error::Invalid("cbDeviceCaps")));
    let at = b.len() - 8 - 4 - 16;
    b[at..at + 4].copy_from_slice(&15u32.to_le_bytes());
    assert_eq!(InfoPdu::decode(&b), Err(Error::Invalid("cbContainerId")));
}

#[test]
fn multisz_strings() {
    assert_eq!(multisz_encode(&[]), Vec::<u8>::new());
    let m = multisz_encode(&["a", "bc"]);
    assert_eq!(m, hex("6100 0000 6200 6300 0000 0000"));
    assert_eq!(multisz_decode(&m).unwrap(), vec!["a", "bc"]);
    assert_eq!(multisz_decode(&[]).unwrap(), Vec::<String>::new());
    assert!(multisz_decode(&hex("6100 6200")).is_err()); // no final NUL
    assert!(multisz_decode(&[0]).is_err());
    assert!(multisz_decode(&hex("00d8 0000 0000")).is_err()); // unpaired surrogate
}

// ---- the driver through a DvcManager ---------------------------------------------------------

#[derive(Default)]
struct Log {
    created: Vec<(u32, CreateFile)>,
    reads: Vec<(u32, u32, usize, u64)>,
    writes: Vec<(u32, u32, u64, Vec<u8>)>,
    controls: Vec<(u32, u32, u32, Vec<u8>, usize)>,
    cancelled: Vec<(u32, u32)>,
    closed: Vec<u32>,
    create_result: Option<u32>,
    read_script: VecDeque<Reply<Vec<u8>>>,
    control_script: VecDeque<Reply<Vec<u8>>>,
    write_result: Option<Result<u32, u32>>,
}

type Shared = Rc<RefCell<Log>>;

struct Mock(Shared);

impl PnpBackend for Mock {
    fn create(&mut self, channel_id: u32, request: &CreateFile) -> Result<(), u32> {
        let mut l = self.0.borrow_mut();
        l.created.push((channel_id, *request));
        match l.create_result {
            Some(h) => Err(h),
            None => Ok(()),
        }
    }

    fn read(&mut self, ch: u32, id: u32, max: usize, offset: u64) -> Reply<Vec<u8>> {
        let mut l = self.0.borrow_mut();
        l.reads.push((ch, id, max, offset));
        l.read_script
            .pop_front()
            .unwrap_or_else(|| Reply::Ready(Ok(hex("2d000000 20720000"))))
    }

    fn write(&mut self, ch: u32, id: u32, offset: u64, data: &[u8]) -> Result<u32, u32> {
        let mut l = self.0.borrow_mut();
        l.writes.push((ch, id, offset, data.to_vec()));
        l.write_result
            .unwrap_or(Ok(u32::try_from(data.len()).unwrap()))
    }

    fn io_control(
        &mut self,
        ch: u32,
        id: u32,
        code: u32,
        input: &[u8],
        max: usize,
    ) -> Reply<Vec<u8>> {
        let mut l = self.0.borrow_mut();
        l.controls.push((ch, id, code, input.to_vec(), max));
        l.control_script
            .pop_front()
            .unwrap_or_else(|| Reply::Ready(Ok(hex("2d000000 20720000"))))
    }

    fn cancel(&mut self, ch: u32, id: u32) {
        self.0.borrow_mut().cancelled.push((ch, id));
    }

    fn close(&mut self, ch: u32) {
        self.0.borrow_mut().closed.push(ch);
    }
}

const INFO: u32 = 1;
const IO: u32 = 2;

struct Rig {
    manager: DvcManager,
    client: PnpClient,
    log: Shared,
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Client).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

fn create_status(rsp: &[u8]) -> i32 {
    match DvcPdu::decode(rsp, Sender::Client).unwrap() {
        DvcPdu::CreateResponse { status, .. } => status,
        other => panic!("{other:?}"),
    }
}

impl Rig {
    fn new(limits: PnpLimits) -> Self {
        let client = PnpClient::with_limits(limits);
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(INFO_CHANNEL_NAME, client.info_handler())
            .unwrap();
        manager
            .register(IO_CHANNEL_NAME, client.io_handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        Self {
            manager,
            client,
            log: Shared::default(),
        }
    }

    fn open(&mut self, channel_id: u32, name: &[u8]) -> i32 {
        let rsp = self
            .manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id,
                    priority: 0,
                    name: name.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        create_status(&rsp[0])
    }

    fn send(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let pdu = DvcPdu::Data {
            channel_id,
            data: data.to_vec(),
        }
        .encode()
        .unwrap();
        self.manager
            .handle(&pdu)
            .unwrap()
            .iter()
            .filter_map(|p| data_of(p))
            .collect()
    }

    fn add(&self, d: DeviceDescription) {
        self.client
            .add_device(
                PnpDevice { description: d },
                Box::new(Mock(Rc::clone(&self.log))),
            )
            .unwrap();
    }

    /// Open both channels, exchange versions and authenticate.
    fn ready(limits: PnpLimits) -> Self {
        let mut r = Self::new(limits);
        assert_eq!(r.open(INFO, INFO_CHANNEL_NAME), 0);
        assert_eq!(
            r.send(INFO, &hex(SERVER_VERSION)),
            vec![hex(CLIENT_VERSION)]
        );
        r
    }

    /// An I/O channel past the capabilities exchange and a successful CreateFile of device 4.
    fn open_file(&mut self, channel: u32) {
        assert_eq!(self.open(channel, IO_CHANNEL_NAME), 0);
        assert_eq!(self.send(channel, &hex(CAPS_REQ)), vec![hex(CAPS_REPLY)]);
        assert_eq!(
            self.send(channel, &hex(CREATE_REQ)),
            vec![hex(CREATE_REPLY)]
        );
    }
}

fn req(id: u32, body: ServerBody) -> Vec<u8> {
    ServerRequest {
        request_id: id,
        body,
    }
    .encode()
    .unwrap()
}

#[test]
fn control_channel_follows_the_4_1_and_4_2_dumps() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    // Nothing is sent before the Authenticated Client message (3.2.5.1.1.3).
    assert!(r.client.take_info_outgoing().is_empty());
    assert!(!r.client.is_authenticated());
    assert_eq!(r.client.info_channel_id(), Some(INFO));
    // The addition goes out as the reply to it, and is the 4.2 dump.
    assert_eq!(
        r.send(INFO, &hex(AUTHENTICATED)),
        vec![hex(DEVICE_ADDITION)]
    );
    assert!(r.client.is_authenticated());
    assert!(r.client.take_info_outgoing().is_empty());

    // A device added later is queued for the control channel; a removal likewise.
    let mut second = dump_device();
    second.client_device_id = 5;
    r.add(second.clone());
    let out = r.client.take_info_outgoing();
    assert_eq!(out.len(), 1);
    assert_eq!(
        InfoPdu::decode(&out[0]).unwrap(),
        InfoPdu::RedirectDevices(vec![second])
    );
    r.client.remove_device(4).unwrap();
    assert_eq!(r.client.take_info_outgoing(), vec![hex(DEVICE_REMOVAL)]);
    assert_eq!(
        r.client.remove_device(4),
        Err(Error::Invalid("unknown device"))
    );

    let ev = r.client.take_events();
    assert_eq!(
        ev[0],
        Event::VersionExchanged {
            server: Version {
                major: 1,
                minor: 6,
                capabilities: 1
            }
        }
    );
    assert!(ev.contains(&Event::Authenticated));
    assert!(ev.contains(&Event::DevicesAnnounced { count: 1 }));
    assert!(ev.contains(&Event::DeviceRemoved {
        client_device_id: 4
    }));
}

#[test]
fn devices_are_announced_again_after_the_control_channel_reopens() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.send(INFO, &hex(AUTHENTICATED));
    r.manager
        .handle(&DvcPdu::Close { channel_id: INFO }.encode().unwrap())
        .unwrap();
    assert_eq!(r.client.info_channel_id(), None);
    assert!(!r.client.is_authenticated());
    assert_eq!(r.open(3, INFO_CHANNEL_NAME), 0);
    assert_eq!(r.send(3, &hex(SERVER_VERSION)), vec![hex(CLIENT_VERSION)]);
    assert_eq!(r.send(3, &hex(AUTHENTICATED)), vec![hex(DEVICE_ADDITION)]);
}

#[test]
fn one_control_channel_at_a_time_and_a_bad_order_closes_it() {
    let mut r = Rig::new(PnpLimits::default());
    assert_eq!(r.open(INFO, INFO_CHANNEL_NAME), 0);
    assert!(
        r.open(3, INFO_CHANNEL_NAME) < 0,
        "a second control channel is refused"
    );
    // The Authenticated Client message before the Server Version ends the channel.
    assert!(r.send(INFO, &hex(AUTHENTICATED)).is_empty());
    assert!(!r.manager.is_open(INFO));
    let ev = r.client.take_events();
    assert_eq!(
        ev,
        vec![Event::ProtocolError {
            channel_id: None,
            reason: "Authenticated Client before Server Version"
        }]
    );
    // A repeated Server Version, a repeated Authenticated Client, a client message, garbage.
    for (first, second, why) in [
        (SERVER_VERSION, SERVER_VERSION, "repeated Server Version"),
        (
            AUTHENTICATED,
            AUTHENTICATED,
            "repeated Authenticated Client",
        ),
        (
            SERVER_VERSION,
            DEVICE_REMOVAL,
            "client message from the server",
        ),
        (SERVER_VERSION, "01020304", "malformed message"),
    ] {
        let mut r = Rig::new(PnpLimits::default());
        r.open(INFO, INFO_CHANNEL_NAME);
        if first == AUTHENTICATED {
            r.send(INFO, &hex(SERVER_VERSION));
        }
        r.send(INFO, &hex(first));
        r.send(INFO, &hex(second));
        assert!(!r.manager.is_open(INFO), "{why}");
        assert!(r.client.take_events().iter().any(|e| matches!(
            e,
            Event::ProtocolError { reason, .. } if *reason == why
        )));
    }
}

#[test]
fn io_channel_follows_the_4_3_and_4_4_dumps() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.open_file(IO);
    assert_eq!(
        r.log.borrow().created,
        vec![(
            IO,
            CreateFile {
                device_id: 4,
                desired_access: 0xC000_0000,
                share_mode: 3,
                creation_disposition: 3,
                flags_and_attributes: 0x4000_0080
            }
        )]
    );
    assert_eq!(r.send(IO, &hex(READ_REQ)), vec![hex(READ_REPLY)]);
    assert_eq!(
        r.log.borrow().reads,
        vec![(IO, 0, 8, 0x7000_0001_FFFF_FFFF)]
    );
    assert_eq!(r.send(IO, &hex(WRITE_REQ)), vec![hex(WRITE_REPLY)]);
    assert_eq!(
        r.log.borrow().writes,
        vec![(IO, 0, 1, hex("01000000 2d000000"))]
    );
    assert_eq!(r.send(IO, &hex(IOCTL_REQ)), vec![hex(IOCTL_REPLY)]);
    assert_eq!(
        r.log.borrow().controls,
        vec![(
            IO,
            0,
            0x0022_2440,
            hex("02000000 2d000000 20720000 6c590000"),
            8
        )]
    );
    // A cancel with nothing pending is ignored (3.2.5.2.2.9).
    assert!(r.send(IO, &hex(CANCEL_REQ)).is_empty());
    assert!(r.manager.is_open(IO));
    assert!(r.log.borrow().cancelled.is_empty());
    // The channel closing releases the file.
    r.manager
        .handle(&DvcPdu::Close { channel_id: IO }.encode().unwrap())
        .unwrap();
    assert_eq!(r.log.borrow().closed, vec![IO]);
    let ev = r.client.take_events();
    assert!(ev.contains(&Event::IoChannelReady {
        channel_id: IO,
        version: 6
    }));
    assert!(ev.contains(&Event::FileCreated {
        channel_id: IO,
        device_id: 4,
        ok: true
    }));
}

#[test]
fn custom_events_need_version_6_on_both_ends() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.open_file(IO);
    let guid = hex("11111111 80805f42 922adabf 3de3f69a");
    r.client
        .send_custom_event(
            IO,
            guid.clone().try_into().unwrap(),
            hex("204c0f00 c4000f00"),
        )
        .unwrap();
    assert_eq!(r.client.take_outgoing(IO), vec![hex(CUSTOM_EVENT)]);
    assert!(r.client.take_outgoing(IO).is_empty());
    assert_eq!(
        r.client.send_custom_event(99, [0; 16], vec![]),
        Err(Error::Invalid("no such channel"))
    );

    // A version 4 server: the reply carries 4 and custom events are refused.
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.open(IO, IO_CHANNEL_NAME);
    assert_eq!(
        r.send(IO, &req(0, ServerBody::Capabilities { version: 4 })),
        vec![hex("00000000 0400")]
    );
    assert_eq!(
        r.client.send_custom_event(IO, [0; 16], vec![]),
        Err(Error::Invalid("custom events need version 6 on both ends"))
    );
    // A client that offers only version 4 never sends them either, and a server above 6 is met at 6.
    let mut r = Rig::ready(PnpLimits {
        io_version: 4,
        ..PnpLimits::default()
    });
    r.open(IO, IO_CHANNEL_NAME);
    assert_eq!(r.send(IO, &hex(CAPS_REQ)), vec![hex("00000000 0400")]);
    assert!(r.client.send_custom_event(IO, [0; 16], vec![]).is_err());
    let mut r = Rig::ready(PnpLimits::default());
    r.open(IO, IO_CHANNEL_NAME);
    assert_eq!(
        r.send(IO, &req(0, ServerBody::Capabilities { version: 9 })),
        vec![hex("00000000 0600")]
    );
}

#[test]
fn io_channel_order_violations_close_the_channel() {
    let cases: Vec<(&str, Vec<Vec<u8>>, &str)> = vec![
        (
            "read first",
            vec![hex(READ_REQ)],
            "request before the capabilities exchange",
        ),
        (
            "create first",
            vec![hex(CREATE_REQ)],
            "request before the capabilities exchange",
        ),
        (
            "caps twice",
            vec![hex(CAPS_REQ), hex(CAPS_REQ)],
            "repeated capabilities request",
        ),
        (
            "read before create",
            vec![hex(CAPS_REQ), hex(READ_REQ)],
            "request before CreateFile",
        ),
        (
            "write before create",
            vec![hex(CAPS_REQ), hex(WRITE_REQ)],
            "request before CreateFile",
        ),
        (
            "ioctl before create",
            vec![hex(CAPS_REQ), hex(IOCTL_REQ)],
            "request before CreateFile",
        ),
        (
            "cancel before create",
            vec![hex(CAPS_REQ), hex(CANCEL_REQ)],
            "request before CreateFile",
        ),
        (
            "create twice",
            vec![hex(CAPS_REQ), hex(CREATE_REQ), hex(CREATE_REQ)],
            "second CreateFile on a channel",
        ),
        (
            "unknown function",
            vec![hex(CAPS_REQ), hex("00000000 09000000")],
            "malformed request",
        ),
        ("garbage", vec![hex("0102")], "malformed request"),
    ];
    for (name, msgs, why) in cases {
        let mut r = Rig::ready(PnpLimits::default());
        r.add(dump_device());
        assert_eq!(r.open(IO, IO_CHANNEL_NAME), 0, "{name}");
        for m in msgs {
            r.send(IO, &m);
        }
        assert!(!r.manager.is_open(IO), "{name}");
        assert!(
            r.client.take_events().iter().any(|e| matches!(
                e,
                Event::ProtocolError { channel_id: Some(IO), reason } if *reason == why
            )),
            "{name}"
        );
    }
}

#[test]
fn create_failures_are_answered_with_an_hresult() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    // A device that was never announced.
    r.open(IO, IO_CHANNEL_NAME);
    r.send(IO, &hex(CAPS_REQ));
    let unknown = req(
        0,
        ServerBody::CreateFile(CreateFile {
            device_id: 77,
            desired_access: 0,
            share_mode: 0,
            creation_disposition: 3,
            flags_and_attributes: 0,
        }),
    );
    assert_eq!(
        ClientMessage::decode(&r.send(IO, &unknown)[0], ReplyKind::CreateFile).unwrap(),
        ClientMessage::CreateFile {
            request_id: 0,
            result: hresult::FILE_NOT_FOUND
        }
    );
    // The channel is still usable for a create of a real device; the backend's HRESULT passes through.
    r.log.borrow_mut().create_result = Some(0x8007_0020);
    assert_eq!(
        ClientMessage::decode(&r.send(IO, &hex(CREATE_REQ))[0], ReplyKind::CreateFile).unwrap(),
        ClientMessage::CreateFile {
            request_id: 0,
            result: 0x8007_0020
        }
    );
    // But with no file, I/O on the channel is a protocol error.
    r.send(IO, &hex(READ_REQ));
    assert!(!r.manager.is_open(IO));
    assert!(r.log.borrow().reads.is_empty());
}

#[test]
fn ioctl_output_size_rules() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.open_file(IO);
    let ctl = |data_out: Vec<u8>| {
        req(
            1,
            ServerBody::IoControl {
                io_code: 7,
                cb_out: 8,
                data_in: vec![1],
                data_out,
            },
        )
    };
    // A DataOut that is there and is not cbOut long: ERROR_INSUFFICIENT_BUFFER, backend not called.
    let rsp = r.send(IO, &ctl(vec![0; 3]));
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::IoControl).unwrap(),
        ClientMessage::IoControl {
            request_id: 1,
            result: hresult::INSUFFICIENT_BUFFER,
            data: vec![]
        }
    );
    assert!(r.log.borrow().controls.is_empty());
    // One that is exactly cbOut long, or absent, is served.
    for out in [vec![0; 8], vec![]] {
        r.send(IO, &ctl(out));
    }
    assert_eq!(r.log.borrow().controls.len(), 2);
    // An answer longer than cbOut is not sent.
    r.log
        .borrow_mut()
        .control_script
        .push_back(Reply::Ready(Ok(vec![0; 9])));
    let rsp = r.send(IO, &ctl(vec![]));
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::IoControl).unwrap(),
        ClientMessage::IoControl {
            request_id: 1,
            result: hresult::E_FAIL,
            data: vec![]
        }
    );
}

#[test]
fn backend_failures_and_limits() {
    let mut r = Rig::ready(PnpLimits {
        max_io: 4,
        ..PnpLimits::default()
    });
    r.add(dump_device());
    r.open_file(IO);
    // A read bigger than the limit is served as a partial read.
    r.send(
        IO,
        &req(
            1,
            ServerBody::Read {
                bytes_to_read: u32::MAX,
                offset: 0,
            },
        ),
    );
    assert_eq!(r.log.borrow().reads[0].2, 4);
    // A read answered with more than it asked for.
    r.log
        .borrow_mut()
        .read_script
        .push_back(Reply::Ready(Ok(vec![0; 5])));
    let rsp = r.send(
        IO,
        &req(
            2,
            ServerBody::Read {
                bytes_to_read: 4,
                offset: 0,
            },
        ),
    );
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::Read).unwrap(),
        ClientMessage::Read {
            request_id: 2,
            result: hresult::E_FAIL,
            data: vec![]
        }
    );
    // A read that fails carries the HRESULT and no data.
    r.log
        .borrow_mut()
        .read_script
        .push_back(Reply::Ready(Err(0x8007_001F)));
    let rsp = r.send(
        IO,
        &req(
            3,
            ServerBody::Read {
                bytes_to_read: 4,
                offset: 0,
            },
        ),
    );
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::Read).unwrap(),
        ClientMessage::Read {
            request_id: 3,
            result: 0x8007_001F,
            data: vec![]
        }
    );
    // Writes: over the limit, over-claimed, failed, partial.
    let wr = |id, n: usize| {
        req(
            id,
            ServerBody::Write {
                offset: 0,
                data: vec![0; n],
            },
        )
    };
    let write_reply = |rsp: &[Vec<u8>]| ClientMessage::decode(&rsp[0], ReplyKind::Write).unwrap();
    assert_eq!(
        write_reply(&r.send(IO, &wr(4, 5))),
        ClientMessage::Write {
            request_id: 4,
            result: hresult::E_INVALIDARG,
            bytes_written: 0
        }
    );
    assert!(r.log.borrow().writes.is_empty());
    r.log.borrow_mut().write_result = Some(Ok(9));
    assert_eq!(
        write_reply(&r.send(IO, &wr(5, 4))),
        ClientMessage::Write {
            request_id: 5,
            result: hresult::E_FAIL,
            bytes_written: 0
        }
    );
    r.log.borrow_mut().write_result = Some(Err(0x8007_0005));
    assert_eq!(
        write_reply(&r.send(IO, &wr(6, 4))),
        ClientMessage::Write {
            request_id: 6,
            result: 0x8007_0005,
            bytes_written: 0
        }
    );
    r.log.borrow_mut().write_result = Some(Ok(2));
    assert_eq!(
        write_reply(&r.send(IO, &wr(7, 4))),
        ClientMessage::Write {
            request_id: 7,
            result: 0,
            bytes_written: 2
        }
    );
}

#[test]
fn pending_requests_finish_later_or_are_cancelled() {
    let mut r = Rig::ready(PnpLimits {
        max_pending: 2,
        ..PnpLimits::default()
    });
    r.add(dump_device());
    r.open_file(IO);
    r.log.borrow_mut().read_script.push_back(Reply::Pending);
    r.log.borrow_mut().control_script.push_back(Reply::Pending);
    let rd = |id| {
        req(
            id,
            ServerBody::Read {
                bytes_to_read: 8,
                offset: 0,
            },
        )
    };
    assert!(r.send(IO, &rd(10)).is_empty());
    assert!(
        r.send(
            IO,
            &req(
                11,
                ServerBody::IoControl {
                    io_code: 1,
                    cb_out: 4,
                    data_in: vec![],
                    data_out: vec![]
                }
            )
        )
        .is_empty()
    );
    // The pending bound: a third pending request is failed at once.
    r.log.borrow_mut().read_script.push_back(Reply::Pending);
    let rsp = r.send(IO, &rd(12));
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::Read).unwrap(),
        ClientMessage::Read {
            request_id: 12,
            result: hresult::E_FAIL,
            data: vec![]
        }
    );
    assert_eq!(r.log.borrow().cancelled, vec![(IO, 12)]);

    // Finish the read; the reply waits for the caller to send it.
    r.client.complete(IO, 10, Ok(vec![1, 2, 3])).unwrap();
    let out = r.client.take_outgoing(IO);
    assert_eq!(
        ClientMessage::decode(&out[0], ReplyKind::Read).unwrap(),
        ClientMessage::Read {
            request_id: 10,
            result: 0,
            data: vec![1, 2, 3]
        }
    );
    assert_eq!(
        r.client.complete(IO, 10, Ok(vec![])),
        Err(Error::Invalid("no such pending request"))
    );
    // Too much data leaves the control pending; a failure becomes the reply's HRESULT.
    assert_eq!(
        r.client.complete(IO, 11, Ok(vec![0; 5])),
        Err(Error::TooLong("completion data"))
    );
    // A cancel of the control: the backend is told and the reply is still sent (3.2.5.2.2.9).
    let rsp = r.send(IO, &req(20, ServerBody::IoCancel { id_to_cancel: 11 }));
    assert_eq!(
        ClientMessage::decode(&rsp[0], ReplyKind::IoControl).unwrap(),
        ClientMessage::IoControl {
            request_id: 11,
            result: hresult::OPERATION_ABORTED,
            data: vec![]
        }
    );
    assert_eq!(r.log.borrow().cancelled, vec![(IO, 12), (IO, 11)]);
    // Cancelling it again is ignored.
    assert!(
        r.send(IO, &req(21, ServerBody::IoCancel { id_to_cancel: 11 }))
            .is_empty()
    );
    assert!(r.client.complete(IO, 11, Ok(vec![])).is_err());
    assert_eq!(
        r.client.complete(55, 1, Ok(vec![])),
        Err(Error::Invalid("no such channel"))
    );

    // A failure result.
    r.log.borrow_mut().read_script.push_back(Reply::Pending);
    assert!(r.send(IO, &rd(30)).is_empty());
    r.client.complete(IO, 30, Err(0x8007_0015)).unwrap();
    assert_eq!(
        ClientMessage::decode(&r.client.take_outgoing(IO)[0], ReplyKind::Read).unwrap(),
        ClientMessage::Read {
            request_id: 30,
            result: 0x8007_0015,
            data: vec![]
        }
    );

    // A request id that is still pending cannot be used again: the channel ends (3.1.1).
    r.log.borrow_mut().read_script.push_back(Reply::Pending);
    assert!(r.send(IO, &rd(40)).is_empty());
    assert!(r.send(IO, &rd(40)).is_empty());
    assert!(!r.manager.is_open(IO));
    assert!(r.client.take_events().iter().any(|e| matches!(
        e,
        Event::ProtocolError {
            reason: "duplicate RequestId",
            ..
        }
    )));
}

#[test]
fn registering_devices_is_checked() {
    let c = PnpClient::with_limits(PnpLimits {
        max_devices: 2,
        ..PnpLimits::default()
    });
    let log = Shared::default();
    let add = |c: &PnpClient, d: DeviceDescription| {
        c.add_device(PnpDevice { description: d }, Box::new(Mock(log.clone())))
    };
    assert!(add(&c, dump_device()).is_ok());
    assert_eq!(
        add(&c, dump_device()),
        Err(Error::Invalid("duplicate ClientDeviceID"))
    );
    let mut b = dump_device();
    b.client_device_id = 5;
    b.device_description = vec![0x41]; // an odd length is not UTF-16
    assert!(add(&c, b.clone()).is_err());
    b.device_description = utf16("ok");
    b.hardware_id = vec![0x41, 0, 0x42, 0]; // a multisz without its final NUL
    assert!(add(&c, b.clone()).is_err());
    b.hardware_id = multisz_encode(&["HW"]);
    b.compatibility_id = vec![1];
    assert!(add(&c, b.clone()).is_err());
    b.compatibility_id = Vec::new();
    assert!(add(&c, b.clone()).is_ok());
    let mut d = dump_device();
    d.client_device_id = 6;
    assert_eq!(add(&c, d), Err(Error::TooLong("device list")));
    assert!(format!("{c:?}").starts_with("PnpClient"));
}

#[test]
fn removing_a_device_closes_its_files() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.send(INFO, &hex(AUTHENTICATED));
    r.open_file(IO);
    r.client.remove_device(4).unwrap();
    assert_eq!(r.log.borrow().closed, vec![IO]);
    assert_eq!(r.client.take_info_outgoing(), vec![hex(DEVICE_REMOVAL)]);
    // Further I/O on the channel ends it: the device is gone.
    r.send(IO, &hex(READ_REQ));
    assert!(!r.manager.is_open(IO));
    // A device removed before it was announced sends no removal.
    let r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.client.remove_device(4).unwrap();
    assert!(r.client.take_info_outgoing().is_empty());
}

#[test]
fn io_channels_are_bounded() {
    let mut r = Rig::ready(PnpLimits {
        max_channels: 1,
        ..PnpLimits::default()
    });
    assert_eq!(r.open(IO, IO_CHANNEL_NAME), 0);
    assert!(r.open(3, IO_CHANNEL_NAME) < 0);
}

#[test]
fn corrupted_messages_never_panic() {
    let mut r = Rig::ready(PnpLimits::default());
    r.add(dump_device());
    r.send(INFO, &hex(AUTHENTICATED));
    for dump in [
        DEVICE_ADDITION,
        SERVER_VERSION,
        DEVICE_REMOVAL,
        AUTHENTICATED,
    ] {
        let b = hex(dump);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = b.clone();
                m[i] = v;
                let _ = InfoPdu::decode(&m);
            }
        }
    }
    for dump in [
        CAPS_REQ, CREATE_REQ, READ_REQ, WRITE_REQ, IOCTL_REQ, CANCEL_REQ,
    ] {
        let b = hex(dump);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = b.clone();
                m[i] = v;
                let _ = ServerRequest::decode(&m);
                // And through a live channel.
                let mut r = Rig::ready(PnpLimits::default());
                r.add(dump_device());
                r.open(IO, IO_CHANNEL_NAME);
                r.send(IO, &hex(CAPS_REQ));
                r.send(IO, &hex(CREATE_REQ));
                r.send(IO, &m);
            }
        }
    }
    for dump in [CAPS_REPLY, READ_REPLY, WRITE_REPLY, CUSTOM_EVENT] {
        let b = hex(dump);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = b.clone();
                m[i] = v;
                for k in [
                    ReplyKind::Capabilities,
                    ReplyKind::CreateFile,
                    ReplyKind::Read,
                    ReplyKind::Write,
                    ReplyKind::IoControl,
                ] {
                    let _ = ClientMessage::decode(&m, k);
                }
            }
        }
    }
}

#[test]
#[ignore = "not implemented: a live Windows server; the HRESULTs and the order checks the text leaves open are unconfirmed"]
fn live_server_exchange() {}
