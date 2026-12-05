//! Rows `rdpepnp_server.*`: the server side of Plug and Play device redirection (MS-RDPEPNP 3.3) as two
//! `DvcServerHandler`s on `rdpkit::dvc_server::DvcServerManager`, against `rdpkit::dvc_manager::DvcManager`
//! with the client driver `rdpkit::rdpepnp::PnpClient`.
//!
//! The octets of the whole exchange are the dumps of MS-RDPEPNP 4.1 to 4.4. They carry `RequestId` 0 in every
//! message (each is answered before the next is sent), which the server's lowest-free-id allocation
//! reproduces.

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
    clippy::struct_field_names
)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::rdpepnp::{
    ClientMessage, CreateFile, DeviceDescription, INFO_CHANNEL_NAME, IO_CHANNEL_NAME, IO_VERSION_4,
    InfoPdu, PnpBackend, PnpClient, PnpDevice, PnpLimits, Reply, ReplyKind, hresult,
    multisz_encode,
};
use rdpkit::rdpepnp_server::{PnpOpen, PnpServer, PnpServerEvent, PnpServerLimits};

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

// MS-RDPEPNP 4.1 to 4.4.
const SERVER_VERSION: &str = "14000000 65000000 01000000 06000000 01000000";
const CLIENT_VERSION: &str = "14000000 65000000 01000000 06000000 01000000";
const AUTHENTICATED: &str = "08000000 67000000";
const DEVICE_ADDITION: &str = "
6a000000 66000000 01000000 04000000 56000000 10000000 469c4a2b 8d65f24a a91d1e69 1861706c
12000000 57005500 44004600 5c004c00 42000000 0000 00000000 1c000000 54007300 20004600
61006b00 65002000 44006500 76006900 63006500 04000000 02000000";
const CAPS_REQ: &str = "00000000 05000000 0600";
const CAPS_REPLY: &str = "00000000 0600";
const CREATE_REQ: &str = "00000000 04000000 04000000 000000c0 03000000 03000000 80000040";
const CREATE_REPLY: &str = "00000000 00000000";
const READ_REQ: &str = "00000000 00000000 08000000 01000070 ffffffff";
const READ_REPLY: &str = "00000000 00000000 08000000 2d000000 20720000 00";
const WRITE_REQ: &str = "00000000 01000000 08000000 00000000 01000000 01000000 2d000000 00";
const WRITE_REPLY: &str = "00000000 00000000 08000000";
const IOCTL_REQ: &str =
    "00000000 02000000 40242200 10000000 08000000 02000000 2d000000 20720000 6c590000 00";
const IOCTL_REPLY: &str = "00000000 00000000 08000000 2d000000 20720000 00";
const CANCEL_REQ: &str = "ffffff00 06000000 00000000";

const GUID: [u8; 16] = [
    0x46, 0x9c, 0x4a, 0x2b, 0x8d, 0x65, 0xf2, 0x4a, 0xa9, 0x1d, 0x1e, 0x69, 0x18, 0x61, 0x70, 0x6c,
];

fn dump_device(id: u32) -> DeviceDescription {
    DeviceDescription {
        client_device_id: id,
        interface_guids: vec![GUID],
        hardware_id: multisz_encode(&["WUDF\\LB"]),
        compatibility_id: Vec::new(),
        device_description: utf16("Ts Fake Device"),
        custom_flag: 2,
        container_id: None,
        device_caps: None,
    }
}

// ---------------------------------------------------------------------------------------------
// The client's device.
// ---------------------------------------------------------------------------------------------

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
}

type Shared = Rc<RefCell<Log>>;

struct Mock(Shared);

impl PnpBackend for Mock {
    fn create(&mut self, channel_id: u32, request: &CreateFile) -> Result<(), u32> {
        let mut l = self.0.borrow_mut();
        l.created.push((channel_id, *request));
        l.create_result.map_or(Ok(()), Err)
    }
    fn read(&mut self, ch: u32, id: u32, max: usize, offset: u64) -> Reply<Vec<u8>> {
        let mut l = self.0.borrow_mut();
        l.reads.push((ch, id, max, offset));
        l.read_script
            .pop_front()
            .unwrap_or_else(|| Reply::Ready(Ok(hex("2d000000 20720000"))))
    }
    fn write(&mut self, ch: u32, id: u32, offset: u64, data: &[u8]) -> Result<u32, u32> {
        self.0
            .borrow_mut()
            .writes
            .push((ch, id, offset, data.to_vec()));
        Ok(u32::try_from(data.len()).unwrap())
    }
    fn io_control(
        &mut self,
        ch: u32,
        id: u32,
        code: u32,
        input: &[u8],
        max: usize,
    ) -> Reply<Vec<u8>> {
        self.0
            .borrow_mut()
            .controls
            .push((ch, id, code, input.to_vec(), max));
        Reply::Ready(Ok(hex("2d000000 20720000")))
    }
    fn cancel(&mut self, ch: u32, id: u32) {
        self.0.borrow_mut().cancelled.push((ch, id));
    }
    fn close(&mut self, ch: u32) {
        self.0.borrow_mut().closed.push(ch);
    }
}

// ---------------------------------------------------------------------------------------------
// The rig: the real server manager, the real client manager, both drivers.
// ---------------------------------------------------------------------------------------------

struct Rig {
    srv: DvcServerManager,
    cli: DvcManager,
    client: PnpClient,
    server: PnpServer,
    log: Shared,
    /// Every Data message the server sent, `(channel, payload)`.
    to_client: Vec<(u32, Vec<u8>)>,
    /// Every Data message the client sent.
    to_server: Vec<(u32, Vec<u8>)>,
    info: u32,
    io_channels: Vec<u32>,
}

impl Rig {
    fn new(server_limits: PnpServerLimits, client_limits: PnpLimits) -> Self {
        let client = PnpClient::with_limits(client_limits);
        let mut cli = DvcManager::new(DvcLimits::default());
        cli.register(INFO_CHANNEL_NAME, client.info_handler())
            .unwrap();
        cli.register(IO_CHANNEL_NAME, client.io_handler()).unwrap();
        let log = Shared::default();
        client
            .add_device(
                PnpDevice {
                    description: dump_device(4),
                },
                Box::new(Mock(Rc::clone(&log))),
            )
            .unwrap();
        let mut rig = Self {
            srv: DvcServerManager::new(DvcServerLimits::default()),
            cli,
            client,
            server: PnpServer::with_limits(server_limits),
            log,
            to_client: Vec::new(),
            to_server: Vec::new(),
            info: 0,
            io_channels: Vec::new(),
        };
        let start = rig.srv.start().unwrap();
        rig.pump(vec![start]);
        rig
    }

    /// Shuttle messages until quiet: the client's replies and unprompted messages one way, the server's
    /// replies and polled messages the other.
    fn pump(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..200 {
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                if let DvcPdu::Data { channel_id, data } =
                    DvcPdu::decode(&m, Sender::Server).unwrap()
                {
                    self.to_client.push((channel_id, data));
                }
                to_server.extend(self.cli.handle(&m).unwrap());
            }
            // The client's own messages: finished requests, custom events, device changes.
            let mut own = self.client.take_info_outgoing();
            let info = self.client.info_channel_id();
            let mut sends: Vec<(u32, Vec<u8>)> =
                own.drain(..).filter_map(|m| info.map(|c| (c, m))).collect();
            for &ch in &self.io_channels {
                for m in self.client.take_outgoing(ch) {
                    sends.push((ch, m));
                }
            }
            for (ch, m) in sends {
                if self.cli.is_open(ch) {
                    to_server.extend(self.cli.send(ch, &m).unwrap());
                }
            }
            for m in to_server.drain(..) {
                if let DvcPdu::Data { channel_id, data } =
                    DvcPdu::decode(&m, Sender::Client).unwrap()
                {
                    self.to_server.push((channel_id, data));
                }
                to_client.extend(self.srv.handle(&m).unwrap());
            }
            to_client.extend(self.srv.poll().unwrap().into_iter().map(|o| o.pdu));
            if to_client.is_empty() {
                return;
            }
        }
        panic!("the ends did not go quiet");
    }

    fn open_info(&mut self) {
        let (id, out) = self
            .srv
            .create_channel(INFO_CHANNEL_NAME, 0, self.server.info_handler())
            .unwrap();
        self.info = id;
        self.pump(out);
    }

    fn open_file(&mut self, open: PnpOpen) -> u32 {
        let (id, out) = self
            .srv
            .create_channel(IO_CHANNEL_NAME, 0, self.server.io_handler(open).unwrap())
            .unwrap();
        self.io_channels.push(id);
        self.pump(out);
        id
    }

    /// The control channel up, the user logged on and the device announced.
    fn ready(&mut self) {
        self.open_info();
        self.server.user_logged_on();
        self.pump(Vec::new());
    }

    fn poll(&mut self) {
        self.pump(Vec::new());
    }
}

fn rig() -> Rig {
    Rig::new(PnpServerLimits::default(), PnpLimits::default())
}

fn data_on(r: &Rig, ch: u32) -> Vec<Vec<u8>> {
    r.to_client
        .iter()
        .filter(|(c, _)| *c == ch)
        .map(|(_, d)| d.clone())
        .collect()
}

fn from_client_on(r: &Rig, ch: u32) -> Vec<Vec<u8>> {
    r.to_server
        .iter()
        .filter(|(c, _)| *c == ch)
        .map(|(_, d)| d.clone())
        .collect()
}

// ---------------------------------------------------------------------------------------------

#[test]
fn the_control_channel_is_the_dumps_of_4_1_and_4_2_in_the_order_of_3_3_5_1() {
    let mut r = rig();
    r.open_info();
    // 3.3.5.1.1.1: the Server Version is the first message the server sends; the client answered (4.1).
    assert_eq!(data_on(&r, r.info), vec![hex(SERVER_VERSION)]);
    assert_eq!(from_client_on(&r, r.info), vec![hex(CLIENT_VERSION)]);
    let events = r.server.take_events();
    assert!(matches!(
        events.as_slice(),
        [PnpServerEvent::ClientVersion { client }] if client.major == 1 && client.minor == 6 && client.capabilities == 1
    ));
    // 3.3.5.1.1.3: the Authenticated Client message waits for the user to log on.
    assert!(!r.server.is_authenticated());
    assert!(r.server.devices().is_empty());
    r.server.user_logged_on();
    assert!(r.server.is_authenticated());
    r.poll();
    assert_eq!(
        data_on(&r, r.info),
        vec![hex(SERVER_VERSION), hex(AUTHENTICATED)]
    );
    // The client announced its device after it (4.2), and the server instantiated it (3.3.5.1.2.1).
    assert_eq!(
        from_client_on(&r, r.info),
        vec![hex(CLIENT_VERSION), hex(DEVICE_ADDITION)]
    );
    assert_eq!(r.server.device(4), Some(dump_device(4)));
    assert_eq!(r.server.devices().len(), 1);
    assert_eq!(
        r.server.take_events(),
        [
            PnpServerEvent::AuthenticatedSent,
            PnpServerEvent::DeviceAdded { device_id: 4 }
        ]
    );
    // Logging on first is the same: the message goes out as soon as the version arrived.
    let mut r2 = rig();
    r2.server.user_logged_on();
    r2.open_info();
    assert!(r2.server.is_authenticated());
    assert_eq!(r2.server.devices().len(), 1);
    assert_eq!(
        data_on(&r2, r2.info),
        vec![hex(SERVER_VERSION), hex(AUTHENTICATED)]
    );
}

#[test]
fn an_io_channel_opens_with_capabilities_then_createfile_and_serves_the_dumps_of_4_3_and_4_4() {
    let mut r = rig();
    r.ready();
    let _ = r.server.take_events();
    let ch = r.open_file(PnpOpen::dump(4));
    // 3.3.5.2.1.1 and 3.3.5.2.2.1: capabilities first, then the CreateFile once the version arrived (4.3, 4.4).
    assert_eq!(data_on(&r, ch), vec![hex(CAPS_REQ), hex(CREATE_REQ)]);
    assert_eq!(
        from_client_on(&r, ch),
        vec![hex(CAPS_REPLY), hex(CREATE_REPLY)]
    );
    assert_eq!(
        r.server.take_events(),
        [
            PnpServerEvent::IoChannelReady {
                channel_id: ch,
                device_id: 4,
                version: 6
            },
            PnpServerEvent::FileOpened {
                channel_id: ch,
                device_id: 4
            }
        ]
    );
    assert!(r.server.is_open(ch));
    assert_eq!(r.server.io_version(ch), Some(6));
    let created = r.log.borrow().created.clone();
    assert_eq!(created.len(), 1);
    assert_eq!(
        created[0].1,
        CreateFile {
            device_id: 4,
            desired_access: 0xC000_0000,
            share_mode: 3,
            creation_disposition: 3,
            flags_and_attributes: 0x4000_0080
        }
    );

    // Read (4.4): the dump's offset and size; the client's device answers 8 octets.
    let id = r.server.read(ch, 8, 0x7000_0001_FFFF_FFFF).unwrap();
    assert_eq!(id, 0, "lowest free id, as the dumps have it");
    assert_eq!(r.server.pending(ch), 1);
    r.poll();
    assert_eq!(data_on(&r, ch).last().unwrap(), &hex(READ_REQ));
    assert_eq!(from_client_on(&r, ch).last().unwrap(), &hex(READ_REPLY));
    assert_eq!(r.server.pending(ch), 0);
    assert_eq!(
        r.server.take_events(),
        [PnpServerEvent::ReadDone {
            channel_id: ch,
            request_id: 0,
            result: 0,
            data: hex("2d000000 20720000")
        }]
    );

    // Write (4.4; the dump's last octet is 0x20 where this crate writes 0).
    r.server.write(ch, 1, &hex("01000000 2d000000")).unwrap();
    r.poll();
    assert_eq!(data_on(&r, ch).last().unwrap(), &hex(WRITE_REQ));
    assert_eq!(from_client_on(&r, ch).last().unwrap(), &hex(WRITE_REPLY));
    assert_eq!(
        r.server.take_events(),
        [PnpServerEvent::WriteDone {
            channel_id: ch,
            request_id: 0,
            result: 0,
            bytes_written: 8
        }]
    );
    assert_eq!(r.log.borrow().writes[0].2, 1);

    // IOControl (4.4): cbOut 8, the 16 octets of input, no DataOut.
    r.server
        .io_control(
            ch,
            0x0022_2440,
            &hex("02000000 2d000000 20720000 6c590000"),
            8,
        )
        .unwrap();
    r.poll();
    assert_eq!(data_on(&r, ch).last().unwrap(), &hex(IOCTL_REQ));
    assert_eq!(from_client_on(&r, ch).last().unwrap(), &hex(IOCTL_REPLY));
    let ev = r.server.take_events();
    assert!(matches!(
        ev.as_slice(),
        [PnpServerEvent::IoControlDone { result: 0, data, .. }] if data.len() == 8
    ));
    assert_eq!(r.log.borrow().controls[0].2, 0x0022_2440);
    assert_eq!(r.log.borrow().controls[0].4, 8);

    // Closing the file closes the channel on both ends.
    r.server.close_file(ch).unwrap();
    r.poll();
    assert!(!r.srv.is_open(ch));
    assert_eq!(r.log.borrow().closed, vec![ch]);
    assert!(matches!(
        r.server.take_events().last(),
        Some(PnpServerEvent::ChannelClosed { channel_id: Some(c) }) if *c == ch
    ));
}

#[test]
fn a_pending_read_is_cancelled_once_and_the_reply_completes_it() {
    let mut r = rig();
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    r.log.borrow_mut().read_script.push_back(Reply::Pending);
    let id = r.server.read(ch, 8, 0).unwrap();
    r.poll();
    // The device holds it: no reply yet, the request stays outstanding.
    assert_eq!(r.server.pending(ch), 1);
    assert!(r.server.take_events().is_empty());

    // 3.3.5.2.2.9: the cancel is the dump's 4.4 message and is sent once per request.
    r.server.cancel(ch, id).unwrap();
    assert!(r.server.cancel(ch, id).is_err());
    assert!(
        r.server.cancel(ch, 77).is_err(),
        "nothing outstanding with that id"
    );
    r.poll();
    assert_eq!(data_on(&r, ch).last().unwrap(), &hex(CANCEL_REQ));
    assert_eq!(r.log.borrow().cancelled, vec![(ch, id)]);
    // The pending request is completed only by the reply (3.3.5.2.2.9): the client answers it as aborted.
    assert_eq!(r.server.pending(ch), 0);
    let ev = r.server.take_events();
    assert!(matches!(
        ev.as_slice(),
        [PnpServerEvent::ReadDone { result, data, .. }] if *result == hresult::OPERATION_ABORTED && data.is_empty()
    ));
    // The id is free again and is reused.
    assert_eq!(r.server.read(ch, 8, 0).unwrap(), id);
    // Two outstanding requests get two ids.
    let second = r.server.write(ch, 0, &[1]).unwrap();
    assert_ne!(second, id);
}

#[test]
fn a_custom_event_is_passed_on_at_version_6_on_both_ends_and_ignored_otherwise() {
    // Both at 6: the event reaches the application with the device of the channel.
    let mut r = rig();
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    let guid = [7u8; 16];
    r.client
        .send_custom_event(ch, guid, hex("204c0f00 c4000f00"))
        .unwrap();
    r.poll();
    assert_eq!(
        r.server.take_events(),
        [PnpServerEvent::CustomEvent {
            channel_id: ch,
            device_id: 4,
            guid,
            data: hex("204c0f00 c4000f00")
        }]
    );

    // A server that offers version 4 never sees one: the client refuses to send it (2.2.2.3.10) ...
    let mut r = Rig::new(
        PnpServerLimits {
            io_version: IO_VERSION_4,
            ..PnpServerLimits::default()
        },
        PnpLimits::default(),
    );
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    assert_eq!(r.server.io_version(ch), Some(4));
    assert!(r.client.send_custom_event(ch, guid, vec![1]).is_err());
    // ... and one that arrives anyway is ignored (3.3.5.2.2.10).
    let _ = r.server.take_events();
    let m = ClientMessage::CustomEvent {
        guid,
        data: vec![1, 2],
    }
    .encode()
    .unwrap();
    let out = r.cli.send(ch, &m).unwrap();
    r.srv.handle(&out[0]).unwrap();
    assert!(r.server.take_events().is_empty());
    assert!(r.srv.is_open(ch));
}

#[test]
fn a_repeated_device_id_ends_the_control_channel_and_keeps_the_devices_and_files() {
    let mut r = rig();
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    // The client sends the same device again (3.3.5.1.2.1: the server SHOULD terminate the control channel).
    let m = InfoPdu::RedirectDevices(vec![dump_device(4)])
        .encode()
        .unwrap();
    let out = r.cli.send(r.info, &m).unwrap();
    for p in out {
        r.pump_one(p);
    }
    r.poll();
    assert!(!r.srv.is_open(r.info), "the control channel was closed");
    let ev = r.server.take_events();
    assert!(matches!(
        ev.first(),
        Some(PnpServerEvent::ProtocolError { channel_id: None, reason }) if reason.contains("duplicate")
    ));
    assert!(ev.contains(&PnpServerEvent::ChannelClosed { channel_id: None }));
    // "The FileRedirectorChannel channel continues to process IO for existing devices."
    assert_eq!(r.server.devices().len(), 1);
    assert!(r.srv.is_open(ch));
    r.server.read(ch, 8, 0).unwrap();
    r.poll();
    assert!(matches!(
        r.server.take_events().as_slice(),
        [PnpServerEvent::ReadDone { .. }]
    ));
}

impl Rig {
    /// Hand one client PDU to the server manager and let the server answer.
    fn pump_one(&mut self, pdu: Vec<u8>) {
        let back = self.srv.handle(&pdu).unwrap();
        self.pump(back);
    }
}

#[test]
fn a_normal_close_of_the_control_channel_forgets_the_devices_and_a_new_one_starts_over() {
    let mut r = rig();
    r.ready();
    assert_eq!(r.server.devices().len(), 1);
    let close = r.srv.close(r.info).unwrap();
    r.pump(vec![close]);
    assert!(r.server.devices().is_empty());
    assert!(!r.server.is_authenticated());
    // The client announces its device again on the next control channel, which is not a duplicate.
    let _ = r.server.take_events();
    r.open_info();
    r.poll();
    assert_eq!(r.server.devices().len(), 1);
    assert!(r.server.is_authenticated());
}

#[test]
fn optional_devices_may_be_skipped_and_removed_devices_end_their_channels() {
    let mut r = Rig::new(
        PnpServerLimits {
            accept_optional: false,
            ..PnpServerLimits::default()
        },
        PnpLimits::default(),
    );
    r.client
        .add_device(
            PnpDevice {
                description: DeviceDescription {
                    custom_flag: 1,
                    ..dump_device(9)
                },
            },
            Box::new(Mock(Rc::clone(&r.log))),
        )
        .unwrap();
    r.ready();
    // 3.3.5.1.2.1: dropped silently, the client is not told.
    assert!(r.server.device(9).is_none());
    assert!(r.server.device(4).is_some());
    assert!(
        r.server
            .take_events()
            .contains(&PnpServerEvent::DeviceSkipped { device_id: 9 })
    );
    assert!(r.server.io_handler(PnpOpen::dump(9)).is_err());

    // 3.3.5.1.2.2: a removal drops every reference, so the files of the device end.
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    r.client.remove_device(4).unwrap();
    r.poll();
    assert!(r.server.device(4).is_none());
    assert!(!r.srv.is_open(ch));
    let ev = r.server.take_events();
    assert_eq!(ev[0], PnpServerEvent::DeviceRemoved { device_id: 4 });
    assert!(ev.contains(&PnpServerEvent::ChannelClosed {
        channel_id: Some(ch)
    }));
    // A removal of a device that is not held is ignored.
    let m = InfoPdu::UnredirectDevice {
        client_device_id: 4,
    }
    .encode()
    .unwrap();
    let out = r.cli.send(r.info, &m).unwrap();
    for p in out {
        r.pump_one(p);
    }
    assert!(r.srv.is_open(r.info));
}

#[test]
fn a_failed_createfile_aborts_the_operation() {
    let mut r = rig();
    r.log.borrow_mut().create_result = Some(hresult::FILE_NOT_FOUND);
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let ev = r.server.take_events();
    assert!(ev.contains(&PnpServerEvent::FileFailed {
        channel_id: ch,
        device_id: 4,
        result: hresult::FILE_NOT_FOUND
    }));
    assert!(!r.server.is_open(ch));
    assert!(!r.srv.is_open(ch), "the channel was closed (3.3.5.2.2.2)");
    // A request on a channel that never opened, or is gone, is refused.
    assert!(r.server.read(ch, 8, 0).is_err());
}

#[test]
fn protocol_violations_close_the_channel() {
    // Device messages before the Authenticated Client message ("SHOULD NOT accept ... until a user has logged on").
    let mut r = rig();
    r.open_info();
    let m = InfoPdu::RedirectDevices(vec![dump_device(5)])
        .encode()
        .unwrap();
    for p in r.cli.send(r.info, &m).unwrap() {
        r.pump_one(p);
    }
    r.poll();
    assert!(!r.srv.is_open(r.info));
    assert!(r.server.device(5).is_none());
    assert!(matches!(
        r.server
            .take_events()
            .iter()
            .find(|e| matches!(e, PnpServerEvent::ProtocolError { .. })),
        Some(PnpServerEvent::ProtocolError {
            channel_id: None,
            ..
        })
    ));

    // A repeated Client Version, a server message from the client, and garbage.
    for bytes in [
        InfoPdu::Version(rdpkit::rdpepnp::Version {
            major: 1,
            minor: 6,
            capabilities: 1,
        })
        .encode()
        .unwrap(),
        InfoPdu::ServerLogon.encode().unwrap(),
        vec![1, 2, 3],
    ] {
        let mut r = rig();
        r.ready();
        for p in r.cli.send(r.info, &bytes).unwrap() {
            r.pump_one(p);
        }
        r.poll();
        assert!(!r.srv.is_open(r.info), "{bytes:?}");
    }

    // A reply to a request that was never made, on an I/O channel.
    let mut r = rig();
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    let m = ClientMessage::Write {
        request_id: 5,
        result: 0,
        bytes_written: 1,
    }
    .encode()
    .unwrap();
    for p in r.cli.send(ch, &m).unwrap() {
        r.pump_one(p);
    }
    r.poll();
    assert!(!r.srv.is_open(ch));
    assert!(matches!(
        r.server.take_events().first(),
        Some(PnpServerEvent::ProtocolError { channel_id: Some(c), .. }) if *c == ch
    ));

    // An IOControl reply longer than cbOut terminates the channel (3.3.5.2.2.8); so does a read or write
    // reply that claims more than the request allowed (this crate's reading), or one of the wrong kind.
    for case in 0..3 {
        let mut r = rig();
        r.ready();
        let ch = r.open_file(PnpOpen::dump(4));
        let _ = r.server.take_events();
        // Hold the request so the client does not answer it, then answer by hand.
        r.log.borrow_mut().read_script.push_back(Reply::Pending);
        let (id, reply) = match case {
            0 => {
                let id = r.server.io_control(ch, 0x42, &[], 4).unwrap();
                (
                    id,
                    ClientMessage::IoControl {
                        request_id: id,
                        result: 0,
                        data: vec![0; 5],
                    },
                )
            }
            1 => {
                let id = r.server.read(ch, 4, 0).unwrap();
                (
                    id,
                    ClientMessage::Read {
                        request_id: id,
                        result: 0,
                        data: vec![0; 5],
                    },
                )
            }
            _ => {
                let id = r.server.write(ch, 0, &[1, 2]).unwrap();
                (
                    id,
                    ClientMessage::Write {
                        request_id: id,
                        result: 0,
                        bytes_written: 3,
                    },
                )
            }
        };
        // Deliver the request to the client's manager only; its own answer is discarded.
        let out = r.srv.poll().unwrap();
        for o in &out {
            let _ = r.cli.handle(&o.pdu).unwrap();
        }
        let _ = id;
        let bytes = reply.encode().unwrap();
        for p in r.cli.send(ch, &bytes).unwrap() {
            r.srv.handle(&p).unwrap();
        }
        r.poll();
        assert!(!r.srv.is_open(ch), "case {case}");
    }
    let _ = ReplyKind::Read;
}

#[test]
fn requests_are_checked_and_bounded_before_they_are_queued() {
    let mut r = Rig::new(
        PnpServerLimits {
            max_pending: 2,
            max_io: 16,
            max_channels: 1,
            ..PnpServerLimits::default()
        },
        PnpLimits::default(),
    );
    // No device yet: no handler.
    assert!(r.server.io_handler(PnpOpen::dump(4)).is_err());
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    // The channel cap: one I/O channel at a time here.
    assert!(
        r.server.io_handler(PnpOpen::dump(4)).is_err(),
        "one I/O channel is open and the cap is one"
    );
    assert!(r.server.read(99, 8, 0).is_err());
    assert!(r.server.cancel(99, 0).is_err());
    assert!(r.server.close_file(99).is_err());
    assert!(r.server.read(ch, 17, 0).is_err());
    assert!(r.server.write(ch, 0, &[0; 17]).is_err());
    assert!(r.server.io_control(ch, 1, &[], 17).is_err());
    assert_eq!(r.server.pending(ch), 0, "nothing was queued");
    // Two outstanding requests fill the table.
    r.log
        .borrow_mut()
        .read_script
        .extend([Reply::Pending, Reply::Pending]);
    r.server.read(ch, 8, 0).unwrap();
    r.server.read(ch, 8, 0).unwrap();
    assert!(r.server.read(ch, 8, 0).is_err());
    assert_eq!(r.server.pending(ch), 2);
}

#[test]
fn random_input_to_the_handlers_never_panics() {
    let server = PnpServer::new();
    // Give the server a device through the real control path first.
    let mut r = rig();
    r.ready();
    let _ = &server;
    let mut x: u32 = 0x9E37_79B9;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for round in 0..400 {
        let mut info = r.server.info_handler();
        let _ = info.open(1);
        let n = (next() % 120) as usize;
        let junk: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        let _ = info.message(1, &junk);
        let _ = info.outgoing(1);
        let _ = info.close_requested(1);
        info.close(1);
        if let Ok(mut io) = r.server.io_handler(PnpOpen::dump(4)) {
            let _ = io.open(1000 + round);
            let _ = io.message(1000 + round, &junk);
            let _ = io.outgoing(1000 + round);
            let _ = io.close_requested(1000 + round);
            io.close(1000 + round);
        }
        // The controlled channel survives the noise on other channel ids.
    }
}

#[test]
fn debug_output_shows_lengths_not_device_data() {
    let mut r = rig();
    r.ready();
    let ch = r.open_file(PnpOpen::dump(4));
    let _ = r.server.take_events();
    r.server.read(ch, 8, 0).unwrap();
    r.poll();
    let ev = r.server.take_events();
    let text = format!("{ev:?} {:?}", r.server);
    // The device answered 2d 00 00 00 20 72 00 00: 45, 32, 114 as decimal octets.
    assert!(!text.contains("45, 0, 0, 0"), "{text}");
    assert!(text.contains("len"), "{text}");
}

#[test]
#[ignore = "not implemented: needs a capture of a Windows Plug and Play redirection session to confirm the chosen readings"]
fn pnp_server_against_a_real_client_confirms_the_readings() {}
