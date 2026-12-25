//! Rows `rdpdr.*`: the device redirection channel (MS-RDPEFS) and its drive client.
//!
//! Vectors are the dumps of MS-RDPEFS 4.3 to 4.35, read through `openspecs`. Where the text's
//! field annotation disagrees with its own octets (4.12, whose annotation is shifted by one field)
//! the octets are followed and the test says so. The printer cache PDUs have no dump in
//! MS-RDPEPC as read, so their vectors are DERIVED from the field tables.

#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::items_after_statements,
    clippy::type_complexity,
    clippy::struct_field_names,
    clippy::doc_markdown,
    clippy::manual_assert,
    clippy::single_match_else,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::cast_possible_wrap,
    clippy::manual_let_else,
    clippy::manual_assert_eq,
    clippy::ignored_unit_patterns,
    clippy::range_plus_one,
    clippy::redundant_closure_for_method_calls
)]

use std::collections::BTreeMap;

use rdpkit::Error;
use rdpkit::channel_host::{ChannelEndpoint, DriveChannel};
use rdpkit::rdpdr::{
    Capabilities, CapabilitySet, ClientName, CompletionBody, CompletionKind, CreateRequest,
    DeviceAnnounce, DeviceReply, DirectoryEntry, DriveBackend, DrivePath, DriveSpec, Event,
    FileAttributeTagInformation, FileBasicInformation, FileStandardInformation,
    FsAttributeInformation, FsDeviceInformation, FsFullSizeInformation, FsLabelInformation,
    FsSizeInformation, FsVolumeInformation, GeneralCaps, IoCompletion, IoRequest, LockInfo,
    LockOperation, NotifyResult, NtStatus, OpenRequest, Output, Pdu, Policy, PrnCacheData,
    PrnUsingXps, RdpFileRenameInformation, RequestBody, Session, SessionError, VersionInfo,
    WriteOffset, code, encode_for_channel, path_string,
};
use rdpkit::rdpdr::{DeferredResult, DeviceHandler, DeviceOutput, NoDrives};
use rdpkit::rdpepc::{self, CacheChange, PrinterAnnounce, PrinterBackend, PrinterClient};
use rdpkit::rdpesp::{self, PortBackend, PortClient, PortDevice, PortKind, port_announce};
use rdpkit::scard::{
    Blocking, Bytes as ScardBytes, Call, CardState, CardStatus, Charset as ScardCharset,
    IoRequest as ScardIoRequest, Output as ScardOutput, ReaderStateCall, ReaderStateReturn, Return,
    SCARD_AUTOALLOCATE, ScardClient, ScardCode, ScardContext, ScardDevice, ScardHandle,
    SmartCardBackend, TransmitResponse, decode_multistring,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

// MS-RDPEFS 4.3 to 4.11.
const SERVER_ANNOUNCE: &str = "72446e49 01000c00 01000000";
const CLIENT_ANNOUNCE_REPLY: &str = "72444343 01000c00 01000000";
const SERVER_CLIENTID_CONFIRM: &str = "72444343 01000c00 01000000";
const CLIENT_NAME: &str = "72444e43 01000000 00000000 1e000000 54005300 44004500 56002d00 \
    53004500 4c004600 48004f00 53005400 0000";
const SERVER_CAPS: &str = "72445053 05000000 01002c00 02000000 02000000 00000000 01000c00 \
    ffff0000 00000000 07000000 00000000 00000000 02000000 02000800 01000000 03000800 01000000 \
    04000800 02000000 05000800 01000000";
const CLIENT_CAPS: &str = "72445043 05000000 01002c00 02000000 02000000 00000600 01000c00 \
    ffff0000 00000000 07000000 00000000 00000000 00000000 02000800 01000000 03000800 01000000 \
    04000800 01000000 05000800 01000000";
const DEVICE_LIST: &str = "72444144 03000000 08000000 03000000 453a0000 00000000 00000000 \
    08000000 02000000 443a0000 00000000 00000000 08000000 01000000 433a0000 00000000 00000000";
const DEVICE_REMOVE: &str = "7244 4d44 01000000 01000000";

// MS-RDPEFS 4.12 to 4.35.
const CREATE_REQ: &str = "72445249 03000000 00000000 01000000 00000000 00000000 80000000 \
    00000000 00000000 00000000 07000000 01000000 01000000 00000000";
const CREATE_RSP: &str = "72444349 03000000 01000000 a30000c0 00000000 00";
const CLOSE_REQ: &str = "72445249 02000000 01000000 01000000 02000000 00000000 00000000 \
    00000000 00000000 00000000 00000000 00000000 00000000 00000000";
const CLOSE_RSP: &str = "72444349 02000000 01000000 00000000 00000000";
const READ_REQ: &str = "72445249 01000000 32000000 03000000 03000000 00000000 00060000 \
    002c0000 00000000 00000000 00000000 00000000 00000000 00000000";
const WRITE_REQ: &str = "72445249 01000000 23020000 06000000 04000000 00000000 09000000 \
    00000000 00000000 00000000 00000000 00000000 00000000 00000000 7366646473616673 61";
const WRITE_RSP: &str = "72444349 01000000 06000000 00000000 09000000 00";
const CONTROL_REQ: &str = "72445249 01000000 f8010000 08000000 0e000000 00000000 00400000 \
    00000000 a8000900 00000000 00000000 00000000 00000000 00000000";
const CONTROL_RSP: &str = "72444349 01000000 08000000 010000c0 00000000";
const QUERY_VOLUME_REQ: &str = "72445249 01000000 fa010000 08000000 0a000000 00000000 05000000 \
    00000000 00000000 00000000 00000000 00000000 00000000 00000000";
const QUERY_VOLUME_RSP: &str = "72444349 01000000 08000000 00000000 14000000 ff002700 ff000000 \
    08000000 4e005400 46005300";
const SET_VOLUME_REQ: &str = "72445249 02000000 06000000 02000000 0b000000 00000000 02000000 \
    1c000000 00000000 00000000 00000000 00000000 00000000 00000000 16000000 54006500 73007400 \
    20005600 6f006c00 75006d00 65000000";
const SET_VOLUME_RSP: &str = "72444349 02000000 02000000 220000c0 1c000000 00";
const QUERY_INFO_REQ: &str = "72445249 02000000 01000000 01000000 05000000 00000000 04000000 \
    00000000 00000000 00000000 00000000 00000000 00000000 00000000";
const QUERY_INFO_RSP: &str = "72444349 02000000 01000000 00000000 24000000 20f71d52 cc5bc701 \
    e860acbe 95a6c701 e860acbe 95a6c701 00000000 00000000 16000000";
const SET_INFO_REQ: &str = "72445249 01000000 0c020000 08000000 06000000 00000000 04000000 \
    24000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 \
    00000000 00000000 00000000 00000000 00000000 a0000000";
const SET_INFO_RSP: &str = "72444349 01000000 08000000 00000000 24000000 00";
const QUERY_DIR_REQ: &str = "72445249 01000000 02000000 01000000 0c000000 01000000 03000000 \
    01060000 00000000 00000000 00000000 00000000 00000000 00000000 5c002a00 0000";
const QUERY_DIR_RSP: &str = "72444349 01000000 01000000 00000000 75000000 00000000 00000000 8bebe4c4     63a4c701 f47dde99 91a6c701 16adc98e 40a4c701 00000000 00000000 00000000     00000000 00000000 00000000 16000000 18000000 00000000 00000000 00000000     00000000 00000000 00000000 00000000 00240052 00650063 00790063 006c0065     002e0042 0069006e 00";
const NOTIFY_REQ: &str = "72445249 01000000 03000000 02000000 0c000000 02000000 00170000 \
    00000000 00000000 00000000 00000000 00000000 00000000 00000000";
const NOTIFY_RSP: &str = "72444349 01000000 02000000 00000000 00000000 00";
const LOCK_REQ: &str = "72445249 0c000000 52000000 02000000 11000000 00000000 03000000 \
    00000000 01000000 55555555 55555555 55555555 55555555 55555555 64000000 00000000 \
    c8000000 00000000";
const LOCK_RSP: &str = "72444349 0c000000 02000000 00000000 0000000000";

// ----------------------------------------------------------------------------------------------
// PDU rows.
// ----------------------------------------------------------------------------------------------

#[test]
fn initialization_pdus_match_spec_dumps() {
    let v = VersionInfo {
        major: 1,
        minor: 12,
        client_id: 1,
    };
    for (dump, expect) in [
        (SERVER_ANNOUNCE, Pdu::ServerAnnounce(v)),
        (CLIENT_ANNOUNCE_REPLY, Pdu::ClientIdConfirm(v)),
        (SERVER_CLIENTID_CONFIRM, Pdu::ClientIdConfirm(v)),
        (
            CLIENT_NAME,
            Pdu::ClientName(ClientName {
                unicode: true,
                code_page: 0,
                computer_name: "TSDEV-SELFHOST".into(),
            }),
        ),
    ] {
        let bytes = hex(dump);
        assert_eq!(Pdu::decode(&bytes).unwrap(), expect, "{dump}");
        assert_eq!(expect.encode().unwrap(), bytes, "{dump}");
    }
    assert_eq!(Pdu::UserLoggedOn.encode().unwrap(), hex("72444c55"));
    assert_eq!(Pdu::decode(&hex("72444c55")).unwrap(), Pdu::UserLoggedOn);

    // 4.8 and 4.9: five capability sets each.
    for (dump, client) in [(SERVER_CAPS, false), (CLIENT_CAPS, true)] {
        let bytes = hex(dump);
        let pdu = Pdu::decode(&bytes).unwrap();
        let caps = match (&pdu, client) {
            (Pdu::ServerCapability(c), false) | (Pdu::ClientCapability(c), true) => c,
            other => panic!("wrong direction {other:?}"),
        };
        assert_eq!(caps.sets.len(), 5);
        let g = caps.general().unwrap();
        assert_eq!(g.version, 2);
        assert_eq!(g.protocol_minor, 12);
        assert_eq!(g.io_code1, 0xffff);
        assert_eq!(g.extended_pdu, 7);
        assert_eq!(caps.drive_version(), Some(if client { 1 } else { 2 }));
        assert_eq!(pdu.encode().unwrap(), bytes, "{dump}");
    }
    let server = match Pdu::decode(&hex(SERVER_CAPS)).unwrap() {
        Pdu::ServerCapability(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(server.general().unwrap().special_type_device_cap, 2);
    assert_eq!(server.sets[1], CapabilitySet::Printer(1));
    assert_eq!(server.sets[2], CapabilitySet::Port(1));
    assert_eq!(server.sets[4], CapabilitySet::SmartCard(1));

    // A version 1 general set has no SpecialTypeDeviceCap (2.2.2.7.1): 40 octets.
    let v1 = Capabilities {
        sets: vec![CapabilitySet::General(GeneralCaps {
            version: 1,
            os_type: 0,
            os_version: 0,
            protocol_major: 1,
            protocol_minor: 5,
            io_code1: 0x3fff,
            io_code2: 0,
            extended_pdu: 0,
            extra_flags1: 0,
            extra_flags2: 0,
            special_type_device_cap: 0,
        })],
    };
    let bytes = Pdu::ClientCapability(v1.clone()).encode().unwrap();
    assert_eq!(bytes.len(), 8 + 40);
    assert_eq!(Pdu::decode(&bytes).unwrap(), Pdu::ClientCapability(v1));
}

#[test]
fn device_list_pdus_match_spec_dumps() {
    let bytes = hex(DEVICE_LIST);
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&bytes).unwrap() else {
        panic!("not a list")
    };
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].device_type, code::RDPDR_DTYP_FILESYSTEM);
    assert_eq!(
        list.iter().map(|d| d.device_id).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    assert_eq!(
        list.iter()
            .map(DeviceAnnounce::dos_name)
            .collect::<Vec<_>>(),
        ["E:", "D:", "C:"]
    );
    assert!(list.iter().all(|d| d.device_data.is_empty()));
    assert_eq!(Pdu::DeviceListAnnounce(list).encode().unwrap(), bytes);

    let bytes = hex(DEVICE_REMOVE);
    assert_eq!(Pdu::decode(&bytes).unwrap(), Pdu::DeviceListRemove(vec![1]));
    assert_eq!(Pdu::DeviceListRemove(vec![1]).encode().unwrap(), bytes);

    // 2.2.2.1 has no dump: DERIVED. Header, DeviceId, ResultCode.
    let reply = Pdu::DeviceReply(DeviceReply {
        device_id: 3,
        result_code: NtStatus::ACCESS_DENIED,
    });
    let b = reply.encode().unwrap();
    assert_eq!(b, hex("72447264 03000000 220000c0"));
    assert_eq!(Pdu::decode(&b).unwrap(), reply);

    // 2.2.3.1: a drive announce carries the full name in DeviceData, after the 8-octet DOS name.
    let d = DeviceAnnounce::drive(7, "Documents", Some("Documents")).unwrap();
    assert_eq!(d.dos_name(), "Documents"[..7].to_owned());
    assert_eq!(d.full_name().unwrap().as_deref(), Some("Documents"));
    let b = Pdu::DeviceListAnnounce(vec![d.clone()]).encode().unwrap();
    assert_eq!(Pdu::decode(&b).unwrap(), Pdu::DeviceListAnnounce(vec![d]));
    // 2.2.1.3: the DOS name cannot hold the invalid characters, so they are replaced.
    let d = DeviceAnnounce::drive(8, "a<b|c:d", None).unwrap();
    assert_eq!(d.dos_name(), "a_b_c_d");
    assert!(rdpkit::rdpdr::dos_name_is_valid(&d.preferred_dos_name));
    assert!(rdpkit::rdpdr::dos_name_is_valid(b"C:\0\0\0\0\0\0"));
    assert!(!rdpkit::rdpdr::dos_name_is_valid(b"C:x\0\0\0\0\0"));
    assert!(!rdpkit::rdpdr::dos_name_is_valid(b"a\\b\0\0\0\0\0"));
    assert!(!rdpkit::rdpdr::dos_name_is_valid(b"12345678"));
    assert!(DeviceAnnounce::drive(1, "", None).is_err());
    assert!(DeviceAnnounce::drive(1, "x", Some("a\\b")).is_err());
    // 2.2.1.3: a smart card is named SCARD with no device data.
    let sc = DeviceAnnounce::smart_card(9);
    assert_eq!(sc.dos_name(), "SCARD");
    assert!(sc.device_data.is_empty());
}

fn request(dump: &str) -> (Vec<u8>, IoRequest) {
    let bytes = hex(dump);
    let req = IoRequest::decode(&bytes).unwrap();
    // The 4.34 dump fills its ignored padding with 0x55; this crate writes zeros, so that dump is
    // compared field by field after a round trip.
    if bytes.contains(&0x55) {
        assert_eq!(IoRequest::decode(&req.encode().unwrap()).unwrap(), req);
    } else {
        assert_eq!(req.encode().unwrap(), bytes, "{dump}");
    }
    assert_eq!(Pdu::decode(&bytes).unwrap(), Pdu::IoRequest(req.clone()));
    (bytes, req)
}

#[test]
fn io_requests_match_spec_dumps() {
    // 4.12. The text annotates SharedAccess 0 and Disposition 7; its octets (and the field order of
    // 2.2.1.4.1) read SharedAccess 7, CreateDisposition 1 (FILE_OPEN), CreateOptions 1 and an
    // empty path. The octets are followed.
    let (_, r) = request(CREATE_REQ);
    assert_eq!((r.device_id, r.file_id, r.completion_id), (3, 0, 1));
    let RequestBody::Create(c) = &r.body else {
        panic!()
    };
    assert_eq!(c.desired_access, 0x80);
    assert_eq!(c.shared_access, 7);
    assert_eq!(c.create_disposition, 1);
    assert_eq!(c.create_options, 1);
    assert!(c.path.is_empty());
    assert_eq!(c.path_string().unwrap(), "");

    let (_, r) = request(CLOSE_REQ);
    assert_eq!(r.body, RequestBody::Close);
    assert_eq!((r.device_id, r.file_id), (2, 1));

    let (_, r) = request(READ_REQ);
    assert_eq!(
        r.body,
        RequestBody::Read {
            length: 0x600,
            offset: 0x2c00
        }
    );
    assert_eq!(r.file_id, 0x32);

    let (_, r) = request(WRITE_REQ);
    assert_eq!(
        r.body,
        RequestBody::Write {
            offset: 0,
            data: b"sfddsafsa".to_vec()
        }
    );

    let (_, r) = request(CONTROL_REQ);
    assert_eq!(
        r.body,
        RequestBody::DeviceControl {
            output_buffer_length: 0x4000,
            io_control_code: 0x0009_00a8,
            input: vec![]
        }
    );

    let (_, r) = request(QUERY_VOLUME_REQ);
    assert_eq!(
        r.body,
        RequestBody::QueryVolumeInformation {
            class: code::FILE_FS_ATTRIBUTE_INFORMATION,
            buffer: vec![]
        }
    );

    let (_, r) = request(SET_VOLUME_REQ);
    let RequestBody::SetVolumeInformation { class, buffer } = &r.body else {
        panic!()
    };
    assert_eq!(*class, code::FILE_FS_LABEL_INFORMATION);
    assert_eq!(buffer.len(), 28);
    let label = FsLabelInformation::decode(buffer).unwrap();
    assert_eq!(
        String::from_utf16(&label.volume_label).unwrap(),
        "Test Volume"
    );

    // 4.26 is annotated FileFsDeviceInformation under IRP_MJ_QUERY_INFORMATION; the octets decode
    // as written: class 4, no buffer.
    let (_, r) = request(QUERY_INFO_REQ);
    assert_eq!(
        r.body,
        RequestBody::QueryInformation {
            class: code::FILE_BASIC_INFORMATION,
            buffer: vec![]
        }
    );

    let (_, r) = request(SET_INFO_REQ);
    let RequestBody::SetInformation { class, buffer } = &r.body else {
        panic!()
    };
    assert_eq!((*class, buffer.len()), (4, 0x24));

    // 4.30: the example names a file system class under a directory function; the octets decode.
    let (_, r) = request(QUERY_DIR_REQ);
    assert_eq!(
        r.body,
        RequestBody::QueryDirectory {
            class: 3,
            initial_query: true,
            path: utf16z("\\*")
        }
    );
    assert_eq!(r.functions(), (0xc, 1));

    let (_, r) = request(NOTIFY_REQ);
    assert_eq!(
        r.body,
        RequestBody::NotifyChangeDirectory {
            watch_tree: false,
            completion_filter: 0x17
        }
    );
    assert_eq!(r.functions(), (0xc, 2));

    let (_, r) = request(LOCK_REQ);
    assert_eq!(
        r.body,
        RequestBody::LockControl {
            operation: code::RDP_LOWIO_OP_EXCLUSIVELOCK,
            wait: false,
            locks: vec![LockInfo {
                length: 0x64,
                offset: 0xc8
            }]
        }
    );

    // An undescribed major function is kept, not an error (3.1.5.2 completes it with a status).
    let mut b = hex(CLOSE_REQ);
    b[16] = 0x77;
    let r = IoRequest::decode(&b).unwrap();
    assert!(matches!(r.body, RequestBody::Other { major: 0x77, .. }));
    assert_eq!(r.completion_kind(), None);
    assert_eq!(r.encode().unwrap(), b);

    // With InitialQuery zero the Path is ignored whatever PathLength says (2.2.3.3.10).
    let mut b = hex(QUERY_DIR_REQ);
    b[28] = 0;
    b[29..33].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    let r = IoRequest::decode(&b).unwrap();
    assert!(matches!(
        r.body,
        RequestBody::QueryDirectory {
            initial_query: false,
            ref path,
            ..
        } if path.is_empty()
    ));
}

fn completion(dump: &str, kind: CompletionKind) -> IoCompletion {
    let bytes = hex(dump);
    let c = IoCompletion::decode(&bytes, kind).unwrap();
    assert_eq!(c.encode().unwrap(), bytes, "{dump}");
    c
}

#[test]
fn io_completions_match_spec_dumps() {
    let c = completion(CREATE_RSP, CompletionKind::Create);
    assert_eq!((c.device_id, c.completion_id), (3, 1));
    assert_eq!(c.io_status, NtStatus::DEVICE_NOT_READY);
    assert_eq!(
        c.body,
        CompletionBody::Create {
            file_id: 0,
            information: 0
        }
    );
    // The Information octet MAY be skipped on success (2.2.1.5.1).
    let short = hex("72444349 03000000 01000000 00000000 07000000");
    let c = IoCompletion::decode(&short, CompletionKind::Create).unwrap();
    assert_eq!(
        c.body,
        CompletionBody::Create {
            file_id: 7,
            information: 0
        }
    );

    assert_eq!(
        completion(CLOSE_RSP, CompletionKind::Close).body,
        CompletionBody::Close
    );

    // 4.17: 1536 octets of read data after the length; the specification's data is a dump of a
    // file, so a stand-in of the same size checks the framing.
    let mut read = hex("72444349 01000000 03000000 00000000 00060000");
    read.extend((0..0x600u32).map(|i| (i % 251) as u8));
    let c = IoCompletion::decode(&read, CompletionKind::Read).unwrap();
    assert_eq!(c.encode().unwrap(), read);
    assert!(matches!(&c.body, CompletionBody::Read(d) if d.len() == 1536));
    assert!(
        !format!("{c:?}").contains("251"),
        "Debug must not print data"
    );

    assert_eq!(
        completion(WRITE_RSP, CompletionKind::Write).body,
        CompletionBody::Write { length: 9 }
    );
    let c = completion(CONTROL_RSP, CompletionKind::DeviceControl);
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(c.body, CompletionBody::DeviceControl(vec![]));

    let c = completion(QUERY_VOLUME_RSP, CompletionKind::QueryVolumeInformation);
    let CompletionBody::QueryVolumeInformation(b) = &c.body else {
        panic!()
    };
    // FileFsAttributeInformation (MS-FSCC 2.5.1): the NTFS example.
    let a = FsAttributeInformation::decode(b).unwrap();
    assert_eq!(a.file_system_attributes, 0x0027_00ff);
    assert_eq!(a.maximum_component_name_length, 255);
    assert_eq!(String::from_utf16(&a.file_system_name).unwrap(), "NTFS");
    assert_eq!(&a.encode().unwrap(), b);

    let c = completion(SET_VOLUME_RSP, CompletionKind::SetVolumeInformation);
    assert_eq!(c.io_status, NtStatus::ACCESS_DENIED);
    assert_eq!(
        c.body,
        CompletionBody::SetVolumeInformation { length: 0x1c }
    );

    let c = completion(QUERY_INFO_RSP, CompletionKind::QueryInformation);
    let CompletionBody::QueryInformation(b) = &c.body else {
        panic!()
    };
    let basic = FileBasicInformation::decode(b).unwrap();
    assert_eq!(basic.file_attributes, 0x16);
    assert_eq!(basic.creation_time, 0x01c7_5bcc_521d_f720);
    assert_eq!(&basic.encode(), b);

    let c = completion(SET_INFO_RSP, CompletionKind::SetInformation);
    assert_eq!(c.body, CompletionBody::SetInformation { length: 0x24 });

    // 4.31: a FileBothDirectoryInformation entry for "$Recycle.Bin" with no Reserved octet.
    let c = completion(QUERY_DIR_RSP, CompletionKind::QueryDirectory);
    let CompletionBody::QueryDirectory(b) = &c.body else {
        panic!()
    };
    assert_eq!(b.len(), 117);
    let (e, next) = DirectoryEntry::decode(code::FILE_BOTH_DIRECTORY_INFORMATION, b).unwrap();
    assert_eq!(next, 0);
    assert_eq!(String::from_utf16(&e.file_name).unwrap(), "$Recycle.Bin");
    assert_eq!(e.file_attributes, 0x16);
    assert!(e.short_name.is_empty());
    assert_eq!(&e.encode(code::FILE_BOTH_DIRECTORY_INFORMATION).unwrap(), b);

    let c = completion(NOTIFY_RSP, CompletionKind::NotifyChangeDirectory);
    assert_eq!(c.body, CompletionBody::NotifyChangeDirectory(vec![]));
    assert_eq!(
        completion(LOCK_RSP, CompletionKind::LockControl).body,
        CompletionBody::LockControl
    );

    // A truncated body is an error, not a panic.
    let mut cut = hex(QUERY_VOLUME_RSP);
    cut.truncate(cut.len() - 3);
    assert_eq!(
        IoCompletion::decode(&cut, CompletionKind::QueryVolumeInformation),
        Err(Error::Truncated)
    );
    // A request is not a completion.
    assert!(IoCompletion::decode(&hex(CLOSE_REQ), CompletionKind::Close).is_err());
}

#[test]
fn fscc_information_classes_round_trip() {
    // FileStandardInformation without Reserved (MS-FSCC 2.4.47, MS-RDPEFS 2.2.3.3.8): 22 octets.
    let s = FileStandardInformation {
        allocation_size: 4096,
        end_of_file: 1234,
        number_of_links: 1,
        delete_pending: false,
        directory: true,
    };
    let b = s.encode();
    assert_eq!(b.len(), FileStandardInformation::LEN);
    assert_eq!(&b[16..], [1, 0, 0, 0, 0, 1]);
    assert_eq!(FileStandardInformation::decode(&b).unwrap(), s);

    let t = FileAttributeTagInformation {
        file_attributes: 0x400,
        reparse_tag: 0xa000_000c,
    };
    assert_eq!(FileAttributeTagInformation::decode(&t.encode()).unwrap(), t);

    let v = FsVolumeInformation {
        volume_creation_time: 0x01c7_a695_beac_60e8,
        volume_serial_number: 0xdead_beef,
        supports_objects: true,
        volume_label: utf16("Vol"),
    };
    let b = v.encode().unwrap();
    // 8 + 4 + 4 + 1 + label, no Reserved octet (2.2.3.3.6).
    assert_eq!(b.len(), 17 + 6);
    assert_eq!(b[12..16], 6u32.to_le_bytes());
    assert_eq!(FsVolumeInformation::decode(&b).unwrap(), v);

    let z = FsSizeInformation {
        total_allocation_units: 1000,
        available_allocation_units: 400,
        sectors_per_allocation_unit: 8,
        bytes_per_sector: 512,
    };
    assert_eq!(z.encode().len(), 24);
    assert_eq!(FsSizeInformation::decode(&z.encode()).unwrap(), z);
    let f = FsFullSizeInformation {
        total_allocation_units: 1000,
        caller_available_allocation_units: 400,
        actual_available_allocation_units: 450,
        sectors_per_allocation_unit: 8,
        bytes_per_sector: 512,
    };
    assert_eq!(f.encode().len(), 32);
    assert_eq!(FsFullSizeInformation::decode(&f.encode()).unwrap(), f);
    let d = FsDeviceInformation {
        device_type: 7,
        characteristics: 0x20,
    };
    assert_eq!(FsDeviceInformation::decode(&d.encode()).unwrap(), d);

    let r = RdpFileRenameInformation {
        replace_if_exists: true,
        root_directory: 0,
        file_name: utf16("\\new name.txt"),
    };
    let b = r.encode().unwrap();
    assert_eq!(&b[..6], [1, 0, 26, 0, 0, 0]);
    assert_eq!(RdpFileRenameInformation::decode(&b).unwrap(), r);
    assert_eq!(r.file_name_string().unwrap(), "\\new name.txt");

    // Directory entries: all four classes, and an aligned multi-entry buffer.
    let e = |name: &str| DirectoryEntry {
        file_index: 0,
        creation_time: 1,
        last_access_time: 2,
        last_write_time: 3,
        change_time: 4,
        end_of_file: 5,
        allocation_size: 4096,
        file_attributes: 0x20,
        ea_size: 0,
        short_name: utf16("SHORT~1"),
        file_name: utf16(name),
    };
    for class in [
        code::FILE_DIRECTORY_INFORMATION,
        code::FILE_FULL_DIRECTORY_INFORMATION,
        code::FILE_BOTH_DIRECTORY_INFORMATION,
        code::FILE_NAMES_INFORMATION,
    ] {
        let list = vec![e("a"), e("bb"), e("ccc.txt")];
        let buf = DirectoryEntry::encode_buffer(class, &list).unwrap();
        let back = DirectoryEntry::decode_buffer(class, &buf, 16).unwrap();
        assert_eq!(back.len(), 3, "class {class}");
        assert_eq!(back[2].file_name, utf16("ccc.txt"));
        assert_eq!(back[0].file_name, utf16("a"));
        if class != code::FILE_NAMES_INFORMATION {
            assert_eq!(back[1].end_of_file, 5);
        }
        if class == code::FILE_BOTH_DIRECTORY_INFORMATION {
            assert_eq!(back[0].short_name, utf16("SHORT~1"));
        }
        // Each entry but the last starts 8-aligned: the first offset is a multiple of 8.
        let first = u32::from_le_bytes(buf[..4].try_into().unwrap());
        assert_eq!(first % 8, 0);
        assert!(DirectoryEntry::decode_buffer(class, &buf, 2).is_err());
    }
    assert!(DirectoryEntry::encode_buffer(7, &[e("a")]).is_err());
    // NextEntryOffset that does not advance is refused.
    let mut buf = e("a").encode(code::FILE_NAMES_INFORMATION).unwrap();
    buf[..4].copy_from_slice(&4u32.to_le_bytes());
    assert!(DirectoryEntry::decode_buffer(code::FILE_NAMES_INFORMATION, &buf, 8).is_err());
}

#[test]
fn printer_pdus_round_trip() {
    // MS-RDPEPC 2.2.2.2 to 2.2.2.6: DERIVED from the field tables (no dump read).
    let xps = Pdu::PrnUsingXps(PrnUsingXps {
        printer_id: 5,
        flags: 0xdead,
    });
    let b = xps.encode().unwrap();
    assert_eq!(b, hex("5250 4355 05000000 adde0000"));
    assert_eq!(Pdu::decode(&b).unwrap(), xps);

    let add = Pdu::PrnCacheData(PrnCacheData::Add {
        port_dos_name: *b"LPT1\0\0\0\0",
        pnp_name: utf16z("pnp"),
        driver_name: utf16z("drv"),
        printer_name: utf16z("HP"),
        config_data: vec![1, 2, 3],
    });
    let b = add.encode().unwrap();
    assert_eq!(&b[..8], hex("5250 4350 01000000"));
    assert_eq!(b[8..16], *b"LPT1\0\0\0\0");
    assert_eq!(Pdu::decode(&b).unwrap(), add);
    assert!(!format!("{add:?}").contains("[1, 2, 3]"));

    for p in [
        PrnCacheData::Update {
            printer_name: utf16z("HP"),
            config_data: vec![9; 10],
        },
        PrnCacheData::Delete {
            printer_name: utf16z("HP"),
        },
        PrnCacheData::Rename {
            old_name: utf16z("HP"),
            new_name: utf16z("HP2"),
        },
    ] {
        let pdu = Pdu::PrnCacheData(p);
        assert_eq!(Pdu::decode(&pdu.encode().unwrap()).unwrap(), pdu);
    }
    // Unknown event id.
    let mut bad = add.encode().unwrap();
    bad[4] = 9;
    assert_eq!(
        Pdu::decode(&bad),
        Err(Error::Invalid("printer cache event"))
    );
}

#[test]
fn unknown_components_and_hostile_counts_are_errors() {
    assert_eq!(
        Pdu::decode(&hex("1234 5678")),
        Err(Error::Invalid("component"))
    );
    assert_eq!(
        Pdu::decode(&hex("7244 9999")),
        Err(Error::Invalid("packet id"))
    );
    assert_eq!(Pdu::decode(&hex("7244")), Err(Error::Truncated));
    // A device count of four billion in twelve octets must fail, not allocate.
    assert!(Pdu::decode(&hex("72444144 ffffffff 08000000")).is_err());
    assert!(Pdu::decode(&hex("7244444d ffffffff 01000000")).is_err());
    assert!(Pdu::decode(&hex("72445053 ffff0000")).is_err());
    // A capability set of an unknown type (3.1.5.2) and of a bad general length.
    assert!(Pdu::decode(&hex("72445053 01000000 7700 0800 01000000")).is_err());
    assert!(Pdu::decode(&hex("72445053 01000000 0100 0c00 02000000 00000000")).is_err());
    // ClientName with data after the terminator, and non-ASCII octets in an ASCII name.
    assert!(
        Pdu::decode(&hex(
            "72444e43 01000000 00000000 08000000 41000000 42000000"
        ))
        .is_err()
    );
    assert!(Pdu::decode(&hex("72444e43 00000000 00000000 02000000 ff00")).is_err());
    // Odd-length UTF-16 path.
    assert!(path_string(&[0x41, 0]).is_ok());
    assert!(path_string(&[0x41]).is_err());
    assert!(path_string(&[0x41, 0, 0, 0, 0x42, 0]).is_err());
    // Chunking a PDU for the channel.
    let chunks = encode_for_channel(&hex(SERVER_CAPS), 40).unwrap();
    assert!(chunks.len() >= 2);
}

// ----------------------------------------------------------------------------------------------
// The client.
// ----------------------------------------------------------------------------------------------

#[derive(Default)]
struct Handle {
    path: String,
    dir: bool,
    cursor: usize,
    pattern: String,
}

#[derive(Default)]
struct MemFs {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
    opens: Vec<OpenRequest>,
    closed: Vec<(String, bool)>,
    label: String,
    notify_pending: bool,
    locks: Vec<(LockOperation, bool, usize)>,
}

impl MemFs {
    fn new() -> Self {
        let mut m = Self::default();
        m.dirs.push("\\".into());
        m.files
            .insert("\\hello.txt".into(), b"hello world".to_vec());
        m.files.insert("\\second.txt".into(), b"2".to_vec());
        m.label = "Share".into();
        m
    }
}

fn entry(name: &str, size: i64, dir: bool) -> DirectoryEntry {
    DirectoryEntry {
        end_of_file: size,
        allocation_size: size,
        file_attributes: if dir { 0x10 } else { 0x20 },
        file_name: utf16(name),
        ..DirectoryEntry::default()
    }
}

impl DriveBackend for MemFs {
    type Handle = Handle;

    fn open(&mut self, r: &OpenRequest) -> Result<Handle, NtStatus> {
        self.opens.push(r.clone());
        let path = r.path.to_backslash_string();
        let dir = self.dirs.contains(&path);
        let exists = dir || self.files.contains_key(&path);
        match r.create_disposition {
            code::FILE_OPEN if !exists => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
            code::FILE_CREATE if exists => return Err(NtStatus::OBJECT_NAME_COLLISION),
            _ => {}
        }
        if !exists {
            if r.is_directory() {
                self.dirs.push(path.clone());
            } else {
                self.files.insert(path.clone(), Vec::new());
            }
        }
        Ok(Handle {
            dir: r.is_directory() || dir,
            path,
            ..Handle::default()
        })
    }

    fn close(&mut self, h: Handle, delete: bool) -> Result<(), NtStatus> {
        if delete {
            self.files.remove(&h.path);
        }
        self.closed.push((h.path, delete));
        Ok(())
    }

    fn read(&mut self, h: &mut Handle, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let f = self.files.get(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = usize::try_from(offset).unwrap().min(f.len());
        let end = (start + length as usize).min(f.len());
        Ok(f[start..end].to_vec())
    }

    fn write(&mut self, h: &mut Handle, at: WriteOffset, data: &[u8]) -> Result<u32, NtStatus> {
        let f = self.files.get_mut(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = match at {
            WriteOffset::At(o) => usize::try_from(o).unwrap(),
            WriteOffset::Append => f.len(),
        };
        if f.len() < start + data.len() {
            f.resize(start + data.len(), 0);
        }
        f[start..start + data.len()].copy_from_slice(data);
        Ok(u32::try_from(data.len()).unwrap())
    }

    fn device_control(
        &mut self,
        _h: &mut Handle,
        code: u32,
        input: &[u8],
        max: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        if code == 0x1234 {
            Ok(input.iter().copied().take(max as usize + 5).collect())
        } else {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    fn query_basic(&mut self, h: &mut Handle) -> Result<FileBasicInformation, NtStatus> {
        Ok(FileBasicInformation {
            creation_time: 1,
            file_attributes: if h.dir { 0x10 } else { 0x20 },
            ..FileBasicInformation::default()
        })
    }

    fn query_standard(&mut self, h: &mut Handle) -> Result<FileStandardInformation, NtStatus> {
        let n = self.files.get(&h.path).map_or(0, Vec::len);
        Ok(FileStandardInformation {
            end_of_file: i64::try_from(n).unwrap(),
            allocation_size: i64::try_from(n).unwrap(),
            number_of_links: 1,
            delete_pending: false,
            directory: h.dir,
        })
    }

    fn query_attribute_tag(
        &mut self,
        _h: &mut Handle,
    ) -> Result<FileAttributeTagInformation, NtStatus> {
        Ok(FileAttributeTagInformation::default())
    }

    fn set_end_of_file(&mut self, h: &mut Handle, size: u64) -> Result<(), NtStatus> {
        self.files
            .get_mut(&h.path)
            .ok_or(NtStatus::UNSUCCESSFUL)?
            .resize(usize::try_from(size).unwrap(), 0);
        Ok(())
    }

    fn rename(&mut self, h: &mut Handle, to: &DrivePath, replace: bool) -> Result<(), NtStatus> {
        let dest = to.to_backslash_string();
        if self.files.contains_key(&dest) && !replace {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }
        let data = self.files.remove(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        self.files.insert(dest.clone(), data);
        h.path = dest;
        Ok(())
    }

    fn query_directory(
        &mut self,
        h: &mut Handle,
        _class: u32,
        pattern: Option<&str>,
    ) -> Result<Option<DirectoryEntry>, NtStatus> {
        if let Some(p) = pattern {
            h.cursor = 0;
            h.pattern = p.into();
        }
        let names: Vec<(String, i64)> = self
            .files
            .iter()
            .filter(|(k, _)| h.pattern.is_empty() || h.pattern == "*" || k.ends_with(&h.pattern))
            .map(|(k, v)| (k.trim_start_matches('\\').to_owned(), v.len() as i64))
            .collect();
        let e = names.get(h.cursor).map(|(n, s)| entry(n, *s, false));
        h.cursor += 1;
        Ok(e)
    }

    fn notify_change(
        &mut self,
        _h: &mut Handle,
        _w: bool,
        _f: u32,
    ) -> Result<NotifyResult, NtStatus> {
        if self.notify_pending {
            Ok(NotifyResult::Pending)
        } else {
            Ok(NotifyResult::Ready(vec![1, 2, 3]))
        }
    }

    fn lock(
        &mut self,
        _h: &mut Handle,
        op: LockOperation,
        wait: bool,
        locks: &[LockInfo],
    ) -> Result<(), NtStatus> {
        self.locks.push((op, wait, locks.len()));
        Ok(())
    }

    fn volume_information(&mut self, _id: u32) -> Result<FsVolumeInformation, NtStatus> {
        Ok(FsVolumeInformation {
            volume_serial_number: 7,
            volume_label: utf16(&"L".repeat(40)),
            ..FsVolumeInformation::default()
        })
    }

    fn size_information(&mut self, _id: u32) -> Result<FsSizeInformation, NtStatus> {
        Ok(FsSizeInformation {
            total_allocation_units: 100,
            available_allocation_units: 50,
            sectors_per_allocation_unit: 8,
            bytes_per_sector: 512,
        })
    }

    fn attribute_information(&mut self, _id: u32) -> Result<FsAttributeInformation, NtStatus> {
        Ok(FsAttributeInformation {
            file_system_attributes: 3,
            maximum_component_name_length: 255,
            file_system_name: utf16("RDPKITFS"),
        })
    }

    fn set_volume_label(&mut self, _id: u32, label: &[u16]) -> Result<(), NtStatus> {
        self.label = String::from_utf16_lossy(label);
        Ok(())
    }
}

const DRIVE: u32 = 3;

fn spec(read_only: bool) -> DriveSpec {
    DriveSpec {
        device_id: DRIVE,
        name: "Share".into(),
        read_only,
    }
}

fn policy() -> Policy {
    Policy {
        computer_name: "TSDEV-SELFHOST".into(),
        ..Policy::default()
    }
}

/// Run the initialization sequence of 3.1.3 against `s`, with the server's example packets.
fn handshake(s: &mut Session<MemFs>) {
    let o = s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    assert_eq!(o.send.len(), 2);
    let o = s.receive(&hex(SERVER_CAPS)).unwrap();
    assert_eq!(o.send.len(), 1);
    let o = s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    assert!(o.send.is_empty(), "waits for User Logged On");
    let o = s.receive(&hex("72444c55")).unwrap();
    assert_eq!(
        o.events,
        [Event::UserLoggedOn, Event::DevicesAnnounced { count: 1 }]
    );
    let reply = Pdu::DeviceReply(DeviceReply {
        device_id: DRIVE,
        result_code: NtStatus::SUCCESS,
    })
    .encode()
    .unwrap();
    s.receive(&reply).unwrap();
    assert!(s.drive_accepted(DRIVE));
}

fn session(read_only: bool) -> Session<MemFs> {
    let mut s = Session::new(MemFs::new(), policy(), vec![spec(read_only)]).unwrap();
    handshake(&mut s);
    s
}

fn req(completion_id: u32, file_id: u32, body: RequestBody) -> Vec<u8> {
    IoRequest {
        device_id: DRIVE,
        file_id,
        completion_id,
        body,
    }
    .encode()
    .unwrap()
}

fn create_body(path: &str, disposition: u32, options: u32, access: u32) -> RequestBody {
    let mut c = CreateRequest {
        desired_access: access,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 7,
        create_disposition: disposition,
        create_options: options,
        path: vec![],
    };
    c.set_path(path);
    RequestBody::Create(c)
}

/// Send one request, return the single completion.
fn call(
    s: &mut Session<MemFs>,
    id: u32,
    file: u32,
    body: RequestBody,
    kind: CompletionKind,
) -> IoCompletion {
    let o = s.receive(&req(id, file, body)).unwrap();
    assert_eq!(o.send.len(), 1, "one completion: {o:?}");
    let c = IoCompletion::decode(&o.send[0], kind).unwrap();
    assert_eq!((c.device_id, c.completion_id), (DRIVE, id));
    c
}

fn open(s: &mut Session<MemFs>, path: &str) -> u32 {
    let c = call(
        s,
        1,
        0,
        create_body(path, code::FILE_OPEN, 0, 0x80),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS, "open {path}");
    match c.body {
        CompletionBody::Create { file_id, .. } => file_id,
        _ => unreachable!(),
    }
}

#[test]
fn client_runs_the_initialization_sequence() {
    let mut s = Session::new(MemFs::new(), policy(), vec![spec(false)]).unwrap();
    // Nothing is legal before the Server Announce Request.
    assert!(matches!(
        s.receive(&hex(SERVER_CAPS)),
        Err(SessionError::Unexpected(_))
    ));

    // 4.3 -> 4.4 and 4.5: the reply and the name are byte-identical to the specification's.
    let o = s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    assert_eq!(o.send, [hex(CLIENT_ANNOUNCE_REPLY), hex(CLIENT_NAME)]);
    assert_eq!(s.server_minor(), 12);

    // 4.8 -> a Client Core Capability Response with the General and Drive sets.
    let o = s.receive(&hex(SERVER_CAPS)).unwrap();
    let Pdu::ClientCapability(c) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    let g = c.general().unwrap();
    assert_eq!((g.version, g.protocol_major, g.protocol_minor), (2, 1, 12));
    assert_eq!(g.io_code1, code::IO_CODE1_CORE);
    assert_eq!(g.io_code2, 0);
    assert_eq!(g.extra_flags1, 0);
    assert_eq!(
        g.extended_pdu,
        code::RDPDR_DEVICE_REMOVE_PDUS
            | code::RDPDR_CLIENT_DISPLAY_NAME_PDU
            | code::RDPDR_USER_LOGGEDON_PDU
    );
    assert_eq!(c.drive_version(), Some(2));
    assert!(!s.drives_announced());
    // A second capability request is out of sequence.
    assert!(matches!(
        s.receive(&hex(SERVER_CAPS)),
        Err(SessionError::Unexpected(_))
    ));

    // A confirm with the wrong client id is refused.
    assert!(matches!(
        s.receive(&hex("72444343 01000c00 02000000")),
        Err(SessionError::Invalid(_))
    ));
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    assert!(
        !s.drives_announced(),
        "User Logged On is advertised, so the drives wait"
    );
    // User Logged On before the capabilities would be refused; here it releases the announce.
    let o = s.receive(&hex("72444c55")).unwrap();
    assert!(s.drives_announced());
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].device_type, list[0].device_id), (8, DRIVE));
    assert_eq!(list[0].dos_name(), "Share");
    assert_eq!(list[0].full_name().unwrap().as_deref(), Some("Share"));

    // The server's reply: success accepts, failure rejects, an unknown device is an error.
    let reply = |id, st| {
        Pdu::DeviceReply(DeviceReply {
            device_id: id,
            result_code: st,
        })
        .encode()
        .unwrap()
    };
    assert!(matches!(
        s.receive(&reply(99, NtStatus::SUCCESS)),
        Err(SessionError::Invalid(_))
    ));
    let o = s.receive(&reply(DRIVE, NtStatus::ACCESS_DENIED)).unwrap();
    assert_eq!(
        o.events,
        [Event::DeviceReply {
            device_id: DRIVE,
            status: NtStatus::ACCESS_DENIED
        }]
    );
    assert!(!s.drive_accepted(DRIVE));
    // A refused drive gets no I/O: requests are ignored (3.1.5.2).
    let o = s
        .receive(&req(5, 0, create_body("\\x", 1, 0, 0x80)))
        .unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [Event::IgnoredRequest {
            device_id: DRIVE,
            completion_id: 5
        }]
    );
    assert!(s.backend().opens.is_empty());

    // Client-to-server PDUs are not legal input.
    assert!(matches!(
        s.receive(&hex(CLIENT_NAME)),
        Err(SessionError::Unexpected(_))
    ));
    // PDU size cap.
    let mut small = Session::new(
        MemFs::new(),
        Policy {
            max_pdu: 8,
            ..policy()
        },
        vec![],
    )
    .unwrap();
    assert!(matches!(
        small.receive(&hex(SERVER_ANNOUNCE)),
        Err(SessionError::Unexpected(_) | SessionError::LimitExceeded(_))
    ));
}

#[test]
fn client_handshake_variants() {
    // Server minor below 12: the client supplies its own id (3.2.5.1.2, 3.2.5.1.3).
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            client_id: 0xabcd,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    let o = s.receive(&hex("72446e49 01000a00 01000000")).unwrap();
    assert_eq!(o.send[0], hex("72444343 01000c00 cdab0000"));
    // The confirm must carry that id.
    assert!(s.receive(&hex("72444343 01000a00 01000000")).is_err());

    // A client that does not advertise User Logged On announces once caps and confirm are in,
    // in either order (3.2.5.1.5).
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            user_logged_on_pdu: false,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    assert!(!s.drives_announced());
    let o = s.receive(&hex(SERVER_CAPS)).unwrap();
    assert_eq!(o.send.len(), 2);
    assert!(s.drives_announced());
    let Pdu::ClientCapability(c) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert_eq!(
        c.general().unwrap().extended_pdu & code::RDPDR_USER_LOGGEDON_PDU,
        0
    );

    // A server without a Drive Capability Set gets no announce.
    let mut s = Session::new(MemFs::new(), policy(), vec![spec(false)]).unwrap();
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    let no_drive = Pdu::ServerCapability(Capabilities {
        sets: vec![CapabilitySet::Printer(1)],
    })
    .encode()
    .unwrap();
    s.receive(&no_drive).unwrap();
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    let o = s.receive(&hex("72444c55")).unwrap();
    assert!(o.events.contains(&Event::DrivesNotSupported));
    assert!(o.send.is_empty());

    // Capability version 1 on the server: the full name is not put in DeviceData.
    let mut s = Session::new(MemFs::new(), policy(), vec![spec(false)]).unwrap();
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    let v1 = Pdu::ServerCapability(Capabilities {
        sets: vec![CapabilitySet::Drive(1)],
    })
    .encode()
    .unwrap();
    s.receive(&v1).unwrap();
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    let o = s.receive(&hex("72444c55")).unwrap();
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert!(list[0].device_data.is_empty());

    // Bad configuration is refused up front.
    let bad = |p: Policy, d: Vec<DriveSpec>| Session::new(MemFs::new(), p, d).is_err();
    assert!(bad(
        Policy {
            protocol_minor: 7,
            ..policy()
        },
        vec![]
    ));
    assert!(bad(
        Policy {
            computer_name: String::new(),
            ..policy()
        },
        vec![]
    ));
    assert!(bad(policy(), vec![spec(false), spec(true)]));
    assert!(bad(
        policy(),
        vec![DriveSpec {
            device_id: 1,
            name: String::new(),
            read_only: false
        }]
    ));
    assert!(bad(
        Policy {
            max_drives: 0,
            ..policy()
        },
        vec![spec(false)]
    ));
}

#[test]
fn client_serves_drive_requests_through_the_backend() {
    let mut s = session(false);

    // Create: the information value follows the disposition table (2.2.1.5.1).
    let c = call(
        &mut s,
        1,
        0,
        create_body("\\hello.txt", code::FILE_OPEN_IF, 0, 0x3),
        CompletionKind::Create,
    );
    let CompletionBody::Create {
        file_id,
        information,
    } = c.body
    else {
        panic!()
    };
    assert_ne!(file_id, 0);
    assert_eq!(information, code::FILE_OPENED);
    let id = file_id;
    assert_eq!(s.open_files(), 1);
    let o = s.backend().opens.last().unwrap();
    assert_eq!(o.path.components(), ["hello.txt"]);
    assert_eq!(o.desired_access, 3);

    // Read, clamped to what exists.
    let c = call(
        &mut s,
        2,
        id,
        RequestBody::Read {
            length: 5,
            offset: 6,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.body, CompletionBody::Read(b"world".to_vec()));

    // Write, then read back; an append needs minor version 13.
    let c = call(
        &mut s,
        3,
        id,
        RequestBody::Write {
            offset: 0,
            data: b"J".to_vec(),
        },
        CompletionKind::Write,
    );
    assert_eq!(
        (c.io_status, c.body),
        (NtStatus::SUCCESS, CompletionBody::Write { length: 1 })
    );
    let c = call(
        &mut s,
        4,
        id,
        RequestBody::Write {
            offset: u64::MAX,
            data: b"!".to_vec(),
        },
        CompletionKind::Write,
    );
    assert_eq!(
        c.io_status,
        NtStatus::INVALID_PARAMETER,
        "append before minor 13"
    );
    let c = call(
        &mut s,
        5,
        id,
        RequestBody::Read {
            length: 100,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.body, CompletionBody::Read(b"Jello world".to_vec()));

    // Query information.
    let c = call(
        &mut s,
        6,
        id,
        RequestBody::QueryInformation {
            class: code::FILE_STANDARD_INFORMATION,
            buffer: vec![],
        },
        CompletionKind::QueryInformation,
    );
    let CompletionBody::QueryInformation(b) = c.body else {
        panic!()
    };
    let st = FileStandardInformation::decode(&b).unwrap();
    assert_eq!((st.end_of_file, st.directory), (11, false));
    let c = call(
        &mut s,
        7,
        id,
        RequestBody::QueryInformation {
            class: code::FILE_BASIC_INFORMATION,
            buffer: vec![],
        },
        CompletionKind::QueryInformation,
    );
    assert!(matches!(&c.body, CompletionBody::QueryInformation(b) if b.len() == 36));
    let c = call(
        &mut s,
        8,
        id,
        RequestBody::QueryInformation {
            class: code::FILE_ATTRIBUTE_TAG_INFORMATION,
            buffer: vec![],
        },
        CompletionKind::QueryInformation,
    );
    assert!(matches!(&c.body, CompletionBody::QueryInformation(b) if b.len() == 8));
    let c = call(
        &mut s,
        9,
        id,
        RequestBody::QueryInformation {
            class: 0x44,
            buffer: vec![],
        },
        CompletionKind::QueryInformation,
    );
    assert_eq!(c.io_status, NtStatus::INVALID_INFO_CLASS);

    // Set information: end of file, a rename, a bad length, a negative size, root directory set.
    let eof = |n: i64| RequestBody::SetInformation {
        class: code::FILE_END_OF_FILE_INFORMATION,
        buffer: n.to_le_bytes().to_vec(),
    };
    let c = call(&mut s, 10, id, eof(5), CompletionKind::SetInformation);
    assert_eq!(
        (c.io_status, c.body),
        (
            NtStatus::SUCCESS,
            CompletionBody::SetInformation { length: 8 }
        )
    );
    assert_eq!(s.backend().files["\\hello.txt"], b"Jello");
    let c = call(&mut s, 11, id, eof(-1), CompletionKind::SetInformation);
    assert_eq!(c.io_status, NtStatus::INVALID_PARAMETER);
    let c = call(
        &mut s,
        12,
        id,
        RequestBody::SetInformation {
            class: code::FILE_END_OF_FILE_INFORMATION,
            buffer: vec![1, 2],
        },
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::INFO_LENGTH_MISMATCH);
    let rename = |root: u8, name: &str, replace: bool| RequestBody::SetInformation {
        class: code::FILE_RENAME_INFORMATION,
        buffer: RdpFileRenameInformation {
            replace_if_exists: replace,
            root_directory: root,
            file_name: utf16(name),
        }
        .encode()
        .unwrap(),
    };
    let c = call(
        &mut s,
        13,
        id,
        rename(1, "\\r.txt", false),
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::INVALID_PARAMETER);
    let c = call(
        &mut s,
        14,
        id,
        rename(0, "\\second.txt", false),
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_COLLISION);
    let c = call(
        &mut s,
        15,
        id,
        rename(0, "\\r.txt", false),
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert!(s.backend().files.contains_key("\\r.txt"));
    let c = call(
        &mut s,
        16,
        id,
        rename(0, "\\..\\escape.txt", false),
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_INVALID);
    let c = call(
        &mut s,
        17,
        id,
        rename(0, "\\", false),
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_INVALID);

    // Disposition with an empty buffer marks the file for deletion, honoured at close.
    let c = call(
        &mut s,
        18,
        id,
        RequestBody::SetInformation {
            class: code::FILE_DISPOSITION_INFORMATION,
            buffer: vec![],
        },
        CompletionKind::SetInformation,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    let c = call(&mut s, 19, id, RequestBody::Close, CompletionKind::Close);
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(
        s.backend().closed.last().unwrap(),
        &("\\r.txt".to_owned(), true)
    );
    assert!(!s.backend().files.contains_key("\\r.txt"));
    assert_eq!(s.open_files(), 0);
    // The id is dead after the close (3.1.5.2: STATUS_UNSUCCESSFUL).
    let c = call(
        &mut s,
        20,
        id,
        RequestBody::Read {
            length: 1,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    let c = call(&mut s, 21, id, RequestBody::Close, CompletionKind::Close);
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);

    // Create with FILE_DELETE_ON_CLOSE.
    let c = call(
        &mut s,
        22,
        0,
        create_body(
            "\\tmp.txt",
            code::FILE_CREATE,
            code::FILE_DELETE_ON_CLOSE,
            0x10003,
        ),
        CompletionKind::Create,
    );
    let CompletionBody::Create {
        file_id: t,
        information,
    } = c.body
    else {
        panic!()
    };
    assert_eq!(information, code::FILE_SUPERSEDED);
    assert!(s.backend().files.contains_key("\\tmp.txt"));
    call(&mut s, 23, t, RequestBody::Close, CompletionKind::Close);
    assert!(!s.backend().files.contains_key("\\tmp.txt"));
    // A backend refusal is the response status; FILE_CREATE of an existing name collides.
    let c = call(
        &mut s,
        24,
        0,
        create_body("\\second.txt", code::FILE_CREATE, 0, 3),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_COLLISION);
    let c = call(
        &mut s,
        25,
        0,
        create_body("\\missing.txt", code::FILE_OPEN, 0, 1),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_NOT_FOUND);
    let c = call(
        &mut s,
        26,
        0,
        create_body("\\x", 9, 0, 1),
        CompletionKind::Create,
    );
    assert_eq!(
        c.io_status,
        NtStatus::INVALID_PARAMETER,
        "disposition over 5"
    );
    let c = call(
        &mut s,
        27,
        0,
        create_body("\\o.txt", code::FILE_OVERWRITE_IF, 0, 3),
        CompletionKind::Create,
    );
    assert!(
        matches!(c.body, CompletionBody::Create { information, .. } if information == code::FILE_OVERWRITTEN)
    );

    // Device control: the output cannot exceed OutputBufferLength; unknown codes are unsupported.
    let d = open(&mut s, "\\second.txt");
    let ctl = |code, input: Vec<u8>, out| RequestBody::DeviceControl {
        output_buffer_length: out,
        io_control_code: code,
        input,
    };
    let c = call(
        &mut s,
        30,
        d,
        ctl(0x1234, vec![1, 2], 8),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.body, CompletionBody::DeviceControl(vec![1, 2]));
    let c = call(
        &mut s,
        31,
        d,
        ctl(0x1234, vec![7; 20], 4),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::BUFFER_TOO_SMALL);
    let c = call(
        &mut s,
        32,
        d,
        ctl(0x9, vec![], 4),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::NOT_SUPPORTED);

    // Volume information: each class, the label cut to 32 characters, an unknown class refused.
    let vol = |class| RequestBody::QueryVolumeInformation {
        class,
        buffer: vec![],
    };
    let c = call(
        &mut s,
        40,
        d,
        vol(code::FILE_FS_VOLUME_INFORMATION),
        CompletionKind::QueryVolumeInformation,
    );
    let CompletionBody::QueryVolumeInformation(b) = c.body else {
        panic!()
    };
    let v = FsVolumeInformation::decode(&b).unwrap();
    assert_eq!((v.volume_serial_number, v.volume_label.len()), (7, 32));
    let c = call(
        &mut s,
        41,
        d,
        vol(code::FILE_FS_SIZE_INFORMATION),
        CompletionKind::QueryVolumeInformation,
    );
    assert!(matches!(&c.body, CompletionBody::QueryVolumeInformation(b) if b.len() == 24));
    let c = call(
        &mut s,
        42,
        d,
        vol(code::FILE_FS_ATTRIBUTE_INFORMATION),
        CompletionKind::QueryVolumeInformation,
    );
    let CompletionBody::QueryVolumeInformation(b) = c.body else {
        panic!()
    };
    assert_eq!(
        FsAttributeInformation::decode(&b)
            .unwrap()
            .maximum_component_name_length,
        255
    );
    // Not implemented by the backend: NOT_SUPPORTED, and the unknown class.
    let c = call(
        &mut s,
        43,
        d,
        vol(code::FILE_FS_FULL_SIZE_INFORMATION),
        CompletionKind::QueryVolumeInformation,
    );
    assert_eq!(c.io_status, NtStatus::NOT_SUPPORTED);
    let c = call(
        &mut s,
        44,
        d,
        vol(code::FILE_FS_DEVICE_INFORMATION),
        CompletionKind::QueryVolumeInformation,
    );
    assert_eq!(c.io_status, NtStatus::NOT_SUPPORTED);
    let c = call(
        &mut s,
        45,
        d,
        vol(0x42),
        CompletionKind::QueryVolumeInformation,
    );
    assert_eq!(c.io_status, NtStatus::INVALID_INFO_CLASS);
    // Set volume label echoes the request length; other classes are refused.
    let c = call(
        &mut s,
        46,
        d,
        RequestBody::SetVolumeInformation {
            class: code::FILE_FS_LABEL_INFORMATION,
            buffer: FsLabelInformation {
                volume_label: utf16("New"),
            }
            .encode()
            .unwrap(),
        },
        CompletionKind::SetVolumeInformation,
    );
    assert_eq!(
        (c.io_status, c.body),
        (
            NtStatus::SUCCESS,
            CompletionBody::SetVolumeInformation { length: 10 }
        )
    );
    assert_eq!(s.backend().label, "New");
    let c = call(
        &mut s,
        47,
        d,
        RequestBody::SetVolumeInformation {
            class: 4,
            buffer: vec![0; 8],
        },
        CompletionKind::SetVolumeInformation,
    );
    assert_eq!(
        (c.io_status, c.body),
        (
            NtStatus::INVALID_INFO_CLASS,
            CompletionBody::SetVolumeInformation { length: 8 }
        )
    );

    // Locks: a valid operation reaches the backend, an invalid one fails at once (2.2.3.3.12).
    let lock = |op| RequestBody::LockControl {
        operation: op,
        wait: true,
        locks: vec![
            LockInfo {
                length: 0,
                offset: 4,
            },
            LockInfo {
                length: 1,
                offset: 8,
            },
        ],
    };
    let c = call(
        &mut s,
        50,
        d,
        lock(code::RDP_LOWIO_OP_SHAREDLOCK),
        CompletionKind::LockControl,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(s.backend().locks, [(LockOperation::Shared, true, 2)]);
    let c = call(&mut s, 51, d, lock(9), CompletionKind::LockControl);
    assert_eq!(c.io_status, NtStatus::INVALID_PARAMETER);
    assert_eq!(s.backend().locks.len(), 1);

    // An undescribed function completes with STATUS_UNSUCCESSFUL (3.1.5.2).
    let mut b = req(60, d, RequestBody::Close);
    b[16] = 0x55;
    let o = s.receive(&b).unwrap();
    let c = IoCompletion::decode(&o.send[0], CompletionKind::Close).unwrap();
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    // A FileId that belongs to nothing.
    let c = call(
        &mut s,
        61,
        0x7777,
        RequestBody::Read {
            length: 1,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);

    // Directory enumeration: initial query with a pattern, continuations, the end.
    let dir = {
        let c = call(
            &mut s,
            70,
            0,
            create_body("\\", code::FILE_OPEN, code::FILE_DIRECTORY_FILE, 1),
            CompletionKind::Create,
        );
        match c.body {
            CompletionBody::Create { file_id, .. } => file_id,
            _ => unreachable!(),
        }
    };
    let q = |initial: bool| RequestBody::QueryDirectory {
        class: code::FILE_BOTH_DIRECTORY_INFORMATION,
        initial_query: initial,
        path: if initial { utf16z("\\*") } else { vec![] },
    };
    let mut names = Vec::new();
    let mut first = true;
    loop {
        let c = call(&mut s, 71, dir, q(first), CompletionKind::QueryDirectory);
        first = false;
        if c.io_status == NtStatus::NO_MORE_FILES {
            assert_eq!(c.body, CompletionBody::QueryDirectory(vec![0; 0]));
            break;
        }
        assert_eq!(c.io_status, NtStatus::SUCCESS);
        let CompletionBody::QueryDirectory(b) = c.body else {
            panic!()
        };
        let (e, _) = DirectoryEntry::decode(code::FILE_BOTH_DIRECTORY_INFORMATION, &b).unwrap();
        names.push(String::from_utf16(&e.file_name).unwrap());
    }
    assert_eq!(names, ["o.txt", "second.txt"]);
    // An initial query that finds nothing is NO_SUCH_FILE, not NO_MORE_FILES (2.2.3.3.10).
    let c = call(
        &mut s,
        72,
        dir,
        RequestBody::QueryDirectory {
            class: code::FILE_NAMES_INFORMATION,
            initial_query: true,
            path: utf16z("\\zzz"),
        },
        CompletionKind::QueryDirectory,
    );
    assert_eq!(c.io_status, NtStatus::NO_SUCH_FILE);
    let c = call(
        &mut s,
        73,
        dir,
        RequestBody::QueryDirectory {
            class: 0x99,
            initial_query: true,
            path: utf16z("\\*"),
        },
        CompletionKind::QueryDirectory,
    );
    assert_eq!(c.io_status, NtStatus::INVALID_INFO_CLASS);
}

#[test]
fn append_is_available_from_minor_version_13() {
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            protocol_minor: 13,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    handshake(&mut s);
    let id = open(&mut s, "\\hello.txt");
    let c = call(
        &mut s,
        2,
        id,
        RequestBody::Write {
            offset: u64::MAX,
            data: b"!".to_vec(),
        },
        CompletionKind::Write,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(s.backend().files["\\hello.txt"], b"hello world!");
}

#[test]
fn client_refuses_path_traversal_and_reserved_names() {
    let mut s = session(false);
    let bad = [
        "\\..\\secret",
        "..",
        "\\a\\..\\..\\b",
        "\\.",
        "\\a\\.\\b",
        "C:\\Windows\\win.ini",
        "\\hello.txt:stream",
        "\\a/b",
        "\\..\\",
        "\\a\\..",
    ];
    for p in bad {
        let c = call(
            &mut s,
            1,
            0,
            create_body(p, code::FILE_OPEN, 0, 1),
            CompletionKind::Create,
        );
        assert_eq!(c.io_status, NtStatus::OBJECT_NAME_INVALID, "{p}");
    }
    // A NUL inside the path, odd-length octets and a lone surrogate.
    for raw in [
        vec![0x5c, 0, 0x41, 0, 0, 0, 0x42, 0, 0, 0],
        vec![0x41],
        vec![0x00, 0xd8, 0, 0],
    ] {
        let mut c = CreateRequest {
            desired_access: 1,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: 1,
            create_options: 0,
            path: raw,
        };
        let o = s
            .receive(&req(2, 0, RequestBody::Create(c.clone())))
            .unwrap();
        let r = IoCompletion::decode(&o.send[0], CompletionKind::Create).unwrap();
        assert_eq!(r.io_status, NtStatus::OBJECT_NAME_INVALID);
        c.path.clear();
    }
    // The reserved device names of 3.2.5.2.3, any case, with or without the leading backslash.
    for p in [
        "\\NUL", "nul", "\\Con", "PRN", "\\aux", "\\COM1", "com9", "\\LPT5", "\\CLOCK$",
    ] {
        let c = call(
            &mut s,
            3,
            0,
            create_body(p, code::FILE_OPEN, 0, 1),
            CompletionKind::Create,
        );
        assert_eq!(c.io_status, NtStatus::ACCESS_DENIED, "{p}");
    }
    // Not reserved: COM0, COM10, a name that merely starts with CON.
    for p in ["\\COM0", "\\COM10", "\\CONSOLE"] {
        let c = call(
            &mut s,
            4,
            0,
            create_body(p, code::FILE_OPEN, 0, 1),
            CompletionKind::Create,
        );
        assert_eq!(c.io_status, NtStatus::OBJECT_NAME_NOT_FOUND, "{p}");
    }
    // The backend saw only the three not-reserved paths: nothing hostile reached it.
    assert_eq!(s.backend().opens.len(), 3);
    assert_eq!(s.open_files(), 0);

    // Over-long paths.
    let long = format!("\\{}", "a".repeat(2000));
    let c = call(
        &mut s,
        5,
        0,
        create_body(&long, code::FILE_OPEN, 0, 1),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::OBJECT_NAME_INVALID);

    // The query-directory pattern is checked the same way; a pattern may hold wildcards.
    let dir = open(&mut s, "\\");
    for p in ["\\..\\*", "\\a\\..\\*", "\\x:*", "..", "\\a/b"] {
        let c = call(
            &mut s,
            6,
            dir,
            RequestBody::QueryDirectory {
                class: 1,
                initial_query: true,
                path: utf16z(p),
            },
            CompletionKind::QueryDirectory,
        );
        assert_eq!(c.io_status, NtStatus::OBJECT_NAME_INVALID, "{p}");
    }
    // DrivePath on its own.
    assert!(DrivePath::parse("\\a\\b", 100).unwrap().components() == ["a", "b"]);
    assert!(DrivePath::parse("\\", 100).unwrap().is_root());
    assert!(
        DrivePath::parse("a\\\\b\\", 100)
            .unwrap()
            .to_backslash_string()
            == "\\a\\b"
    );
    assert_eq!(
        DrivePath::parse("a:b", 100),
        Err(NtStatus::OBJECT_NAME_INVALID)
    );
    assert_eq!(
        DrivePath::parse("a\\b", 2),
        Err(NtStatus::OBJECT_NAME_INVALID)
    );
}

#[test]
fn client_enforces_bounds_and_read_only() {
    // Read-only: every change is refused and the backend is not asked.
    let mut s = session(true);
    let id = open(&mut s, "\\hello.txt");
    let before = s.backend().files.clone();
    let write = RequestBody::Write {
        offset: 0,
        data: b"x".to_vec(),
    };
    assert_eq!(
        call(&mut s, 2, id, write, CompletionKind::Write).io_status,
        NtStatus::ACCESS_DENIED
    );
    for (disp, opts, access) in [
        (code::FILE_CREATE, 0, 0x80),
        (code::FILE_OVERWRITE_IF, 0, 0x80),
        (code::FILE_SUPERSEDE, 0, 0x80),
        (code::FILE_OPEN, code::FILE_DELETE_ON_CLOSE, 0x80),
        (code::FILE_OPEN, 0, code::FILE_WRITE_DATA),
        (code::FILE_OPEN, 0, code::DELETE),
        (code::FILE_OPEN, 0, code::GENERIC_WRITE),
        (code::FILE_OPEN, 0, code::GENERIC_ALL),
        (code::FILE_OPEN, 0, code::FILE_WRITE_ATTRIBUTES),
    ] {
        let c = call(
            &mut s,
            3,
            0,
            create_body("\\hello.txt", disp, opts, access),
            CompletionKind::Create,
        );
        assert_eq!(
            c.io_status,
            NtStatus::ACCESS_DENIED,
            "{disp} {opts:x} {access:x}"
        );
    }
    for class in [4, 0x14, 0x0d, 0x0a, 0x13] {
        let c = call(
            &mut s,
            4,
            id,
            RequestBody::SetInformation {
                class,
                buffer: vec![0; 40],
            },
            CompletionKind::SetInformation,
        );
        assert_eq!(c.io_status, NtStatus::ACCESS_DENIED, "class {class}");
    }
    let c = call(
        &mut s,
        5,
        id,
        RequestBody::SetVolumeInformation {
            class: 2,
            buffer: vec![0, 0, 0, 0],
        },
        CompletionKind::SetVolumeInformation,
    );
    assert_eq!(c.io_status, NtStatus::ACCESS_DENIED);
    let c = call(
        &mut s,
        6,
        id,
        RequestBody::DeviceControl {
            output_buffer_length: 4,
            io_control_code: 0x1234,
            input: vec![],
        },
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::ACCESS_DENIED);
    assert_eq!(s.backend().files, before);
    assert_eq!(
        s.backend().opens.len(),
        1,
        "only the plain open reached the backend"
    );
    // Reads and queries still work.
    let c = call(
        &mut s,
        7,
        id,
        RequestBody::Read {
            length: 5,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.body, CompletionBody::Read(b"hello".to_vec()));

    // Open file cap.
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            max_open_files: 2,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    handshake(&mut s);
    open(&mut s, "\\hello.txt");
    open(&mut s, "\\hello.txt");
    let c = call(
        &mut s,
        9,
        0,
        create_body("\\hello.txt", 1, 0, 1),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(s.open_files(), 2);

    // Read cap: a 4 GiB request is answered with at most max_read.
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            max_read: 4,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    handshake(&mut s);
    let id = open(&mut s, "\\hello.txt");
    let c = call(
        &mut s,
        2,
        id,
        RequestBody::Read {
            length: u32::MAX,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.body, CompletionBody::Read(b"hell".to_vec()));

    // A backend that returns more than asked is a failure, not a long response.
    struct Greedy;
    impl DriveBackend for Greedy {
        type Handle = ();
        fn open(&mut self, _: &OpenRequest) -> Result<(), NtStatus> {
            Ok(())
        }
        fn close(&mut self, (): (), _: bool) -> Result<(), NtStatus> {
            Ok(())
        }
        fn read(&mut self, (): &mut (), _: u64, _: u32) -> Result<Vec<u8>, NtStatus> {
            Ok(vec![0; 100])
        }
        fn write(&mut self, (): &mut (), _: WriteOffset, _: &[u8]) -> Result<u32, NtStatus> {
            Ok(99)
        }
    }
    let mut g = Session::new(Greedy, policy(), vec![spec(false)]).unwrap();
    for p in [
        hex(SERVER_ANNOUNCE),
        hex(SERVER_CAPS),
        hex(SERVER_CLIENTID_CONFIRM),
        hex("72444c55"),
    ] {
        g.receive(&p).unwrap();
    }
    let mut run = |id, file, body| {
        let o = g.receive(&req(id, file, body)).unwrap();
        o.send[0].clone()
    };
    let b = run(1, 0, create_body("\\f", 1, 0, 1));
    let CompletionBody::Create { file_id, .. } = IoCompletion::decode(&b, CompletionKind::Create)
        .unwrap()
        .body
    else {
        panic!()
    };
    let b = run(
        2,
        file_id,
        RequestBody::Read {
            length: 10,
            offset: 0,
        },
    );
    assert_eq!(
        IoCompletion::decode(&b, CompletionKind::Read)
            .unwrap()
            .io_status,
        NtStatus::UNSUCCESSFUL
    );
    let b = run(
        3,
        file_id,
        RequestBody::Write {
            offset: 0,
            data: vec![1],
        },
    );
    assert_eq!(
        IoCompletion::decode(&b, CompletionKind::Write)
            .unwrap()
            .io_status,
        NtStatus::UNSUCCESSFUL
    );
}

#[test]
fn pending_requests_are_cancelled_on_close_and_reset() {
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            max_pending: 2,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    handshake(&mut s);
    s.backend_mut().notify_pending = true;
    let dir = open(&mut s, "\\");
    let notify = |_: ()| RequestBody::NotifyChangeDirectory {
        watch_tree: true,
        completion_filter: 0x17,
    };

    // A notification that cannot be answered yet is held: no response, one event.
    let o = s.receive(&req(10, dir, notify(()))).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [Event::NotifyPending {
            device_id: DRIVE,
            completion_id: 10
        }]
    );
    assert_eq!(s.pending_requests(), 1);
    // The same completion id while it is pending is a protocol error.
    assert!(matches!(
        s.receive(&req(10, dir, notify(()))),
        Err(SessionError::Duplicate(_))
    ));
    s.receive(&req(11, dir, notify(()))).unwrap();
    // Over the cap: failed, not held.
    let c = call(
        &mut s,
        12,
        dir,
        notify(()),
        CompletionKind::NotifyChangeDirectory,
    );
    assert_eq!(c.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(s.pending_requests(), 2);

    // The caller completes one; an unknown one is an error.
    let o = s.complete_notify(DRIVE, 11, Ok(vec![9, 9])).unwrap();
    let c = IoCompletion::decode(&o.send[0], CompletionKind::NotifyChangeDirectory).unwrap();
    assert_eq!((c.completion_id, c.io_status), (11, NtStatus::SUCCESS));
    assert_eq!(c.body, CompletionBody::NotifyChangeDirectory(vec![9, 9]));
    assert!(matches!(
        s.complete_notify(DRIVE, 11, Ok(vec![])),
        Err(SessionError::NotAvailable(_))
    ));
    assert!(matches!(
        s.complete_notify(DRIVE + 1, 10, Ok(vec![])),
        Err(SessionError::NotAvailable(_))
    ));
    let o = s
        .complete_notify(DRIVE, 10, Err(NtStatus::NOT_SUPPORTED))
        .unwrap();
    assert_eq!(
        IoCompletion::decode(&o.send[0], CompletionKind::NotifyChangeDirectory)
            .unwrap()
            .io_status,
        NtStatus::NOT_SUPPORTED
    );

    // Closing the directory cancels what is pending on it with STATUS_CANCELLED (3.2.5.2.5), then
    // answers the close.
    s.receive(&req(20, dir, notify(()))).unwrap();
    s.receive(&req(21, dir, notify(()))).unwrap();
    let o = s.receive(&req(22, dir, RequestBody::Close)).unwrap();
    assert_eq!(o.send.len(), 3);
    for (i, id) in [20, 21].into_iter().enumerate() {
        let c = IoCompletion::decode(&o.send[i], CompletionKind::NotifyChangeDirectory).unwrap();
        assert_eq!((c.completion_id, c.io_status), (id, NtStatus::CANCELLED));
    }
    let c = IoCompletion::decode(&o.send[2], CompletionKind::Close).unwrap();
    assert_eq!((c.completion_id, c.io_status), (22, NtStatus::SUCCESS));
    assert_eq!(s.pending_requests(), 0);

    // A second Server Announce Request resets: files released, pending dropped, drive re-announced.
    let a = open(&mut s, "\\hello.txt");
    assert_ne!(a, 0);
    let d2 = open(&mut s, "\\");
    s.receive(&req(30, d2, notify(()))).unwrap();
    assert_eq!((s.open_files(), s.pending_requests()), (2, 1));
    let o = s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    assert_eq!(o.events, [Event::Reset]);
    assert_eq!((s.open_files(), s.pending_requests()), (0, 0));
    assert_eq!(s.backend().closed.iter().filter(|(_, del)| !del).count(), 3);
    assert!(!s.drives_announced());
    assert!(!s.drive_accepted(DRIVE));
    // Requests wait for the new announcement.
    let o = s
        .receive(&req(31, 0, create_body("\\hello.txt", 1, 0, 1)))
        .unwrap();
    assert!(matches!(o.events[0], Event::IgnoredRequest { .. }));
    s.receive(&hex(SERVER_CAPS)).unwrap();
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    let o = s.receive(&hex("72444c55")).unwrap();
    assert!(o.events.contains(&Event::DevicesAnnounced { count: 1 }));

    // An immediately-known change is answered at once.
    s.backend_mut().notify_pending = false;
    s.receive(
        &Pdu::DeviceReply(DeviceReply {
            device_id: DRIVE,
            result_code: NtStatus::SUCCESS,
        })
        .encode()
        .unwrap(),
    )
    .unwrap();
    let d3 = open(&mut s, "\\");
    let c = call(
        &mut s,
        40,
        d3,
        notify(()),
        CompletionKind::NotifyChangeDirectory,
    );
    assert_eq!(c.body, CompletionBody::NotifyChangeDirectory(vec![1, 2, 3]));
}

#[test]
fn drives_can_be_added_and_removed() {
    let mut s = session(false);
    let id = open(&mut s, "\\hello.txt");
    // Add after the initial announcement: sent at once (3.2.5.1.9).
    let o = s
        .add_drive(DriveSpec {
            device_id: 4,
            name: "Backup".into(),
            read_only: true,
        })
        .unwrap();
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert_eq!(list[0].device_id, 4);
    assert!(matches!(
        s.add_drive(DriveSpec {
            device_id: 4,
            name: "x".into(),
            read_only: false
        }),
        Err(SessionError::Duplicate(_))
    ));
    // Remove drive 3: the PDU matches 4.11's layout, its files are released, requests are ignored.
    let o = s.remove_drive(DRIVE).unwrap();
    assert_eq!(o.send[0], hex("72444d44 01000000 03000000"));
    assert_eq!(s.open_files(), 0);
    assert_eq!(s.backend().closed.len(), 1);
    let o = s
        .receive(&req(
            5,
            id,
            RequestBody::Read {
                length: 1,
                offset: 0,
            },
        ))
        .unwrap();
    assert!(matches!(
        o.events[0],
        Event::IgnoredRequest {
            device_id: DRIVE,
            ..
        }
    ));
    assert!(matches!(
        s.remove_drive(DRIVE),
        Err(SessionError::NotAvailable(_))
    ));
    // The id may be reused after a remove (2.2.1.3).
    s.add_drive(spec(false)).unwrap();

    // A server that did not allow removal: refused for an announced drive.
    let mut s = Session::new(MemFs::new(), policy(), vec![spec(false)]).unwrap();
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    let mut caps = match Pdu::decode(&hex(SERVER_CAPS)).unwrap() {
        Pdu::ServerCapability(c) => c,
        _ => unreachable!(),
    };
    if let CapabilitySet::General(g) = &mut caps.sets[0] {
        g.extended_pdu = 0;
    }
    s.receive(&Pdu::ServerCapability(caps).encode().unwrap())
        .unwrap();
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    s.receive(&hex("72444c55")).unwrap();
    assert!(matches!(
        s.remove_drive(DRIVE),
        Err(SessionError::NotAllowed(_))
    ));
    // A drive added before the announcement is only registered; removing it needs no PDU.
    let mut s = Session::new(MemFs::new(), policy(), vec![]).unwrap();
    assert!(s.add_drive(spec(false)).unwrap().send.is_empty());
    assert!(s.remove_drive(DRIVE).unwrap().send.is_empty());
}

#[test]
fn debug_output_redacts_data() {
    let w = RequestBody::Write {
        offset: 1,
        data: b"SECRETDATA".to_vec(),
    };
    assert!(!format!("{w:?}").contains("SECRET"));
    assert!(!format!("{w:?}").contains("83"));
    let c = CompletionBody::Read(b"SECRETDATA".to_vec());
    assert!(!format!("{c:?}").contains("SECRET"));
    let d = RequestBody::DeviceControl {
        output_buffer_length: 1,
        io_control_code: 2,
        input: b"SECRET".to_vec(),
    };
    assert!(!format!("{d:?}").contains("83, 69"));
    let e = SessionError::Invalid("x");
    assert!(e.to_string().contains('x'));
    let _: &dyn core::error::Error = &e;
    let _ = Output::default();
}

// ----------------------------------------------------------------------------------------------
// Hostile input.
// ----------------------------------------------------------------------------------------------

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn hostile_input_never_panics() {
    let seeds: Vec<Vec<u8>> = [
        SERVER_ANNOUNCE,
        CLIENT_NAME,
        SERVER_CAPS,
        CLIENT_CAPS,
        DEVICE_LIST,
        DEVICE_REMOVE,
        CREATE_REQ,
        CLOSE_REQ,
        READ_REQ,
        WRITE_REQ,
        CONTROL_REQ,
        QUERY_VOLUME_REQ,
        SET_VOLUME_REQ,
        QUERY_INFO_REQ,
        SET_INFO_REQ,
        QUERY_DIR_REQ,
        NOTIFY_REQ,
        LOCK_REQ,
        CREATE_RSP,
        QUERY_DIR_RSP,
    ]
    .iter()
    .map(|h| hex(h))
    .collect();
    let kinds = [
        CompletionKind::Create,
        CompletionKind::Close,
        CompletionKind::Read,
        CompletionKind::Write,
        CompletionKind::DeviceControl,
        CompletionKind::QueryVolumeInformation,
        CompletionKind::SetVolumeInformation,
        CompletionKind::QueryInformation,
        CompletionKind::SetInformation,
        CompletionKind::QueryDirectory,
        CompletionKind::NotifyChangeDirectory,
        CompletionKind::LockControl,
    ];
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut cases = 0u32;
    let mut feed = |bytes: &[u8]| {
        cases += 1;
        if let Ok(p) = Pdu::decode(bytes) {
            let _ = p.encode();
        }
        for k in kinds {
            let _ = IoCompletion::decode(bytes, k);
        }
        let _ = IoRequest::decode(bytes);
        for class in [1, 2, 3, 4, 5, 0xc, 0x23] {
            let _ = DirectoryEntry::decode(class, bytes);
            let _ = DirectoryEntry::decode_buffer(class, bytes, 64);
        }
        let _ = FsVolumeInformation::decode(bytes);
        let _ = FsAttributeInformation::decode(bytes);
        let _ = RdpFileRenameInformation::decode(bytes);
        let _ = FileBasicInformation::decode(bytes);
        let _ = path_string(bytes);
        // And through a session in each state: a fresh one, and a handshaken one.
        let mut s = Session::new(MemFs::new(), policy(), vec![spec(false)]).unwrap();
        let _ = s.receive(bytes);
        handshake(&mut s);
        let _ = s.receive(bytes);
        let _ = s.receive(&req(1, 0, create_body("\\hello.txt", 1, 0, 1)));
        assert!(s.open_files() <= 256);
    };
    for seed in &seeds {
        for cut in 0..=seed.len() {
            feed(&seed[..cut]);
        }
        for i in 0..seed.len() {
            for bit in [0u8, 3, 7] {
                let mut m = seed.clone();
                m[i] ^= 1 << bit;
                feed(&m);
            }
        }
        // Forged 32-bit length words at every 4-aligned position.
        for i in (0..seed.len().saturating_sub(3)).step_by(4) {
            for v in [0u32, 1, 0x7fff_ffff, 0xffff_ffff, 0xffff_fff0] {
                let mut m = seed.clone();
                m[i..i + 4].copy_from_slice(&v.to_le_bytes());
                feed(&m);
            }
        }
        for _ in 0..200 {
            let mut m = seed.clone();
            for _ in 0..(1 + xorshift(&mut rng) % 4) {
                let at = (xorshift(&mut rng) as usize) % m.len();
                m[at] = xorshift(&mut rng) as u8;
            }
            feed(&m);
        }
    }
    for _ in 0..500 {
        let n = (xorshift(&mut rng) % 96) as usize;
        let m: Vec<u8> = (0..n).map(|_| xorshift(&mut rng) as u8).collect();
        feed(&m);
    }
    assert!(cases > 2000);
}

// ----------------------------------------------------------------------------------------------
// Rows not built: none left in this file (the FSCTL, notification and server rows are in
// tests/rdpdr_fsctl.rs and tests/rdpdr_server.rs).
// ----------------------------------------------------------------------------------------------

#[test]
fn spec_dumps_have_the_stated_lengths() {
    // The sizes MS-RDPEFS 4.x states for each dump.
    for (dump, n) in [
        (SERVER_ANNOUNCE, 12),
        (CLIENT_ANNOUNCE_REPLY, 12),
        (CLIENT_NAME, 46),
        (SERVER_CAPS, 84),
        (CLIENT_CAPS, 84),
        (DEVICE_LIST, 68),
        (DEVICE_REMOVE, 12),
        (CREATE_REQ, 56),
        (CREATE_RSP, 21),
        (CLOSE_REQ, 56),
        (CLOSE_RSP, 20),
        (READ_REQ, 56),
        (WRITE_REQ, 65),
        (WRITE_RSP, 21),
        (CONTROL_REQ, 56),
        (CONTROL_RSP, 20),
        (QUERY_VOLUME_REQ, 56),
        (QUERY_VOLUME_RSP, 40),
        (SET_VOLUME_REQ, 84),
        (SET_VOLUME_RSP, 21),
        (QUERY_INFO_REQ, 56),
        (QUERY_INFO_RSP, 56),
        (SET_INFO_REQ, 92),
        (SET_INFO_RSP, 21),
        (QUERY_DIR_REQ, 62),
        (QUERY_DIR_RSP, 137),
        (NOTIFY_REQ, 56),
        (NOTIFY_RSP, 21),
        (LOCK_REQ, 72),
        (LOCK_RSP, 21),
    ] {
        assert_eq!(hex(dump).len(), n, "{dump}");
    }
}

// ----------------------------------------------------------------------------------------------
// Attached devices: smart card, printer and port clients served through `Session`.
//
// The server requests are built by hand from `IoRequest`; the device modules have their own suites.
// ----------------------------------------------------------------------------------------------

const SCARD: u32 = 20;
const PRINTER: u32 = 21;
const PORT: u32 = 22;
const SCARD_CTX: [u8; 4] = [0, 0, 1, 0xCD];

#[derive(Default)]
struct SmartMock {
    defer: bool,
    log: Vec<&'static str>,
    /// Shared with the test, which cannot reach the backend of a device it removed.
    released: std::rc::Rc<std::cell::Cell<u32>>,
}

impl SmartCardBackend for SmartMock {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        self.log.push("establish");
        ScardContext::new(&SCARD_CTX).map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("release");
        self.released.set(self.released.get() + 1);
        Ok(())
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("cancel");
        Ok(())
    }
    fn list_readers(
        &mut self,
        _c: &ScardContext,
        _groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        Ok(vec!["Reader 0".into()])
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        self.log.push("status_change");
        Ok(readers
            .iter()
            .map(|_| ReaderStateReturn::default())
            .collect())
    }
    fn get_status_change_deferred(
        &mut self,
        c: &ScardContext,
        t: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        if self.defer {
            self.log.push("status_change_deferred");
            Blocking::Pending
        } else {
            Blocking::Ready(self.get_status_change(c, t, readers))
        }
    }
    fn connect(
        &mut self,
        _c: &ScardContext,
        _reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        self.log.push("begin");
        Ok(())
    }
    fn begin_transaction_deferred(&mut self, h: &ScardHandle) -> Blocking<()> {
        if self.defer {
            self.log.push("begin_deferred");
            Blocking::Pending
        } else {
            Blocking::Ready(self.begin_transaction(h))
        }
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &ScardIoRequest,
        _send: &[u8],
        _recv_pci: Option<&ScardIoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn control(&mut self, _h: &ScardHandle, _c: u32, _i: &[u8]) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, _id: u32) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
}

#[derive(Default)]
struct PrnMock {
    log: Vec<String>,
    written: Vec<u8>,
    /// Shared with the test, which cannot reach the backend of a device it removed.
    closed: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl PrinterBackend for PrnMock {
    fn open(&mut self, printer_id: u32, file_id: u32, xps: bool) -> Result<(), NtStatus> {
        self.log
            .push(format!("open {printer_id} {file_id} xps={xps}"));
        Ok(())
    }
    fn write(
        &mut self,
        printer_id: u32,
        file_id: u32,
        xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus> {
        self.log
            .push(format!("write {printer_id} {file_id} xps={xps}"));
        self.written.extend_from_slice(data);
        Ok(data.len())
    }
    fn close(&mut self, printer_id: u32, file_id: u32) -> Result<(), NtStatus> {
        self.log.push(format!("close {printer_id} {file_id}"));
        self.closed
            .borrow_mut()
            .push(format!("close {printer_id} {file_id}"));
        Ok(())
    }
}

#[derive(Default)]
struct PortMock {
    pend_read: bool,
    log: Vec<String>,
    wrote: Vec<u8>,
}

impl PortBackend for PortMock {
    fn open(&mut self, file_id: u32) -> Result<(), NtStatus> {
        self.log.push(format!("open {file_id}"));
        Ok(())
    }
    fn close(&mut self, file_id: u32) {
        self.log.push(format!("close {file_id}"));
    }
    fn read(&mut self, _file_id: u32, max: usize) -> rdpesp::Reply<Vec<u8>> {
        if self.pend_read {
            rdpesp::Reply::Pending
        } else {
            rdpesp::Reply::Ready(Ok(vec![7; max.min(4)]))
        }
    }
    fn write(&mut self, _file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        self.wrote.extend_from_slice(data);
        Ok(data.len())
    }
    fn control(
        &mut self,
        _file_id: u32,
        ioctl: u32,
        _input: &[u8],
        _max_output: usize,
    ) -> rdpesp::Reply<Vec<u8>> {
        match ioctl {
            rdpesp::ioctl::IOCTL_SERIAL_GET_BAUD_RATE => {
                rdpesp::Reply::Ready(Ok(vec![0x80, 0x25, 0, 0]))
            }
            rdpesp::ioctl::IOCTL_SERIAL_WAIT_ON_MASK => rdpesp::Reply::Pending,
            _ => rdpesp::Reply::Ready(Ok(Vec::new())),
        }
    }
    fn cancel(&mut self, file_id: u32, completion_id: u32) {
        self.log.push(format!("cancel {file_id} {completion_id}"));
    }
}

fn smart_device(defer: bool) -> ScardDevice<SmartMock> {
    ScardDevice::new(
        SCARD,
        ScardClient::new(SmartMock {
            defer,
            ..SmartMock::default()
        }),
    )
}

fn printer_spec() -> PrinterAnnounce {
    let mut p = PrinterAnnounce::new(PRINTER, 1, "Generic / Text Only", "Office").unwrap();
    p.flags = rdpepc::flags::XPSFORMAT | rdpepc::flags::DEFAULTPRINTER;
    p
}

fn printer_client() -> PrinterClient<PrnMock> {
    let mut c = PrinterClient::new(PrnMock::default());
    c.add_printer(printer_spec()).unwrap();
    c
}

fn port_device() -> PortDevice<PortMock> {
    PortDevice::new(
        PortClient::new(PortKind::Serial, PORT, PortMock::default()),
        "COM2",
    )
    .unwrap()
}

/// A session with no drive and the three kinds of device attached, before the handshake.
fn attached_session(defer: bool) -> Session<NoDrives> {
    let mut s = Session::new(NoDrives, policy(), vec![]).unwrap();
    assert!(
        s.attach_device(smart_device(defer))
            .unwrap()
            .send
            .is_empty()
    );
    assert!(s.attach_device(printer_client()).unwrap().send.is_empty());
    assert!(s.attach_device(port_device()).unwrap().send.is_empty());
    s
}

/// What the client said during the handshake.
struct Started {
    client_caps: Capabilities,
    announced: Vec<DeviceAnnounce>,
    events: Vec<Event>,
}

/// The server's example capabilities (MS-RDPEFS 4.8) with only the sets of `keep` left.
fn server_caps(keep: &[u16]) -> Vec<u8> {
    let Pdu::ServerCapability(mut c) = Pdu::decode(&hex(SERVER_CAPS)).unwrap() else {
        panic!()
    };
    c.sets.retain(|s| keep.contains(&s.capability_type()));
    Pdu::ServerCapability(c).encode().unwrap()
}

/// The initialization sequence of 3.1.3, accepting every announced device.
fn start<B: DriveBackend>(s: &mut Session<B>, caps: &[u8]) -> Started {
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    let o = s.receive(caps).unwrap();
    let Pdu::ClientCapability(client_caps) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    let o = s.receive(&hex("72444c55")).unwrap();
    let mut announced = Vec::new();
    for b in &o.send {
        let Pdu::DeviceListAnnounce(list) = Pdu::decode(b).unwrap() else {
            panic!()
        };
        announced.extend(list);
    }
    for a in &announced {
        let reply = Pdu::DeviceReply(DeviceReply {
            device_id: a.device_id,
            result_code: NtStatus::SUCCESS,
        })
        .encode()
        .unwrap();
        s.receive(&reply).unwrap();
    }
    Started {
        client_caps,
        announced,
        events: o.events,
    }
}

fn start_all<B: DriveBackend>(s: &mut Session<B>) -> Started {
    start(s, &hex(SERVER_CAPS))
}

fn send_req<B: DriveBackend>(
    s: &mut Session<B>,
    device_id: u32,
    file_id: u32,
    completion_id: u32,
    body: RequestBody,
) -> Result<Output, SessionError> {
    s.receive(
        &IoRequest {
            device_id,
            file_id,
            completion_id,
            body,
        }
        .encode()
        .unwrap(),
    )
}

/// The completions of an output, each decoded with the kind of the request it answers.
fn completions(o: &Output, kinds: &[CompletionKind]) -> Vec<IoCompletion> {
    assert_eq!(o.send.len(), kinds.len(), "{o:?}");
    o.send
        .iter()
        .zip(kinds)
        .map(|(b, k)| IoCompletion::decode(b, *k).unwrap())
        .collect()
}

fn one_completion<B: DriveBackend>(
    s: &mut Session<B>,
    device_id: u32,
    file_id: u32,
    completion_id: u32,
    body: RequestBody,
    kind: CompletionKind,
) -> IoCompletion {
    let o = send_req(s, device_id, file_id, completion_id, body).unwrap();
    let mut c = completions(&o, &[kind]);
    let c = c.remove(0);
    assert_eq!((c.device_id, c.completion_id), (device_id, completion_id));
    c
}

fn plain_create() -> RequestBody {
    RequestBody::Create(CreateRequest {
        desired_access: 0,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 0,
        create_disposition: 0,
        create_options: 0,
        path: vec![],
    })
}

fn open_device<B: DriveBackend>(s: &mut Session<B>, device_id: u32, completion_id: u32) -> u32 {
    let c = one_completion(
        s,
        device_id,
        0,
        completion_id,
        plain_create(),
        CompletionKind::Create,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    match c.body {
        CompletionBody::Create {
            file_id,
            information,
        } => {
            assert_eq!(information, 0);
            file_id
        }
        _ => unreachable!(),
    }
}

fn control_body(call: &Call, output_buffer_length: u32) -> RequestBody {
    RequestBody::DeviceControl {
        output_buffer_length,
        io_control_code: call.ioctl(),
        input: call.encode().unwrap(),
    }
}

fn control_out(c: &IoCompletion) -> &[u8] {
    match &c.body {
        CompletionBody::DeviceControl(o) => o,
        other => panic!("{other:?}"),
    }
}

fn establish_over_rdpdr<B: DriveBackend>(
    s: &mut Session<B>,
    file: u32,
    completion_id: u32,
) -> ScardContext {
    let call = Call::EstablishContext { scope: 2 };
    let c = one_completion(
        s,
        SCARD,
        file,
        completion_id,
        control_body(&call, 2048),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    match Return::decode(call.ioctl(), control_out(&c)).unwrap() {
        Return::EstablishContext { code, context } => {
            assert!(code.is_success());
            context
        }
        other => panic!("{other:?}"),
    }
}

fn status_change(context: &ScardContext) -> Call {
    Call::GetStatusChange {
        charset: ScardCharset::Unicode,
        context: context.clone(),
        timeout: 0xFFFF_FFFF,
        readers: vec![ReaderStateCall {
            reader: "Reader 0".into(),
            current_state: 0,
            event_state: 0,
            atr: ScardBytes::default(),
        }],
    }
}

fn status_return() -> Return {
    Return::StatusChange {
        code: ScardCode::S_SUCCESS,
        readers: vec![ReaderStateReturn {
            current_state: 0,
            event_state: 0x22,
            atr: ScardBytes::default(),
        }],
    }
}

#[test]
fn smart_card_calls_over_device_control() {
    let mut s = attached_session(false);
    let st = start_all(&mut s);

    // MS-RDPEFS 2.2.1.3: DeviceType RDPDR_DTYP_SMARTCARD, PreferredDosName "SCARD", no DeviceData.
    let a = st.announced.iter().find(|a| a.device_id == SCARD).unwrap();
    assert_eq!(a.device_type, 0x20);
    assert_eq!(a.preferred_dos_name, *b"SCARD\0\0\0");
    assert!(a.device_data.is_empty());
    assert_eq!(*a, DeviceAnnounce::smart_card(SCARD));
    assert_eq!(
        st.events.last(),
        Some(&Event::DevicesAnnounced { count: 3 })
    );
    // The capability response claims a smart card set, version 1 (2.2.2.7.5), beside the drive set.
    assert!(st.client_caps.sets.contains(&CapabilitySet::SmartCard(
        code::SMARTCARD_CAPABILITY_VERSION_01
    )));
    assert!(st.client_caps.sets.contains(&CapabilitySet::Drive(2)));

    // The server opens the device, then sends the calls as device control requests.
    let file = open_device(&mut s, SCARD, 1);
    let context = establish_over_rdpdr(&mut s, file, 2);
    assert_eq!(context.as_bytes(), SCARD_CTX);
    assert_eq!(
        s.device_ref::<ScardDevice<SmartMock>>(SCARD)
            .unwrap()
            .client()
            .contexts(),
        std::slice::from_ref(&context)
    );

    // The buffer rule: a return structure longer than OutputBufferLength is STATUS_BUFFER_TOO_SMALL with an empty
    // buffer, the server retries with a doubled length; the same call with room succeeds.
    let list = Call::ListReaders {
        charset: ScardCharset::Unicode,
        context: context.clone(),
        groups: vec![],
        readers_is_null: false,
        cch_readers: SCARD_AUTOALLOCATE,
    };
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        3,
        control_body(&list, 8),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::BUFFER_TOO_SMALL);
    assert!(control_out(&c).is_empty());
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        4,
        control_body(&list, 2048),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    let Return::List { code, msz } = Return::decode(list.ioctl(), control_out(&c)).unwrap() else {
        panic!()
    };
    assert!(code.is_success());
    let ScardOutput::Data(d) = msz else { panic!() };
    assert_eq!(
        decode_multistring(d.as_slice(), ScardCharset::Unicode).unwrap(),
        vec!["Reader 0".to_owned()]
    );

    // A call that does not decode is STATUS_UNSUCCESSFUL with an empty buffer; an IOCTL outside MS-RDPESC 3.1.4 is
    // dropped without any completion.
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        5,
        RequestBody::DeviceControl {
            output_buffer_length: 2048,
            io_control_code: list.ioctl(),
            input: vec![1, 2, 3],
        },
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    assert!(control_out(&c).is_empty());
    let o = send_req(
        &mut s,
        SCARD,
        file,
        6,
        RequestBody::DeviceControl {
            output_buffer_length: 2048,
            io_control_code: 0x0009_00FF,
            input: vec![],
        },
    )
    .unwrap();
    assert!(o.send.is_empty() && o.events.is_empty());
    assert_eq!(s.pending_requests(), 0);

    // MS-RDPEFS 3.1.5.2: a function the device does not serve is STATUS_UNSUCCESSFUL. A device control is served on a FileId that
    // is not open (captured from Windows Server 2025: it sends every call on FileId 1 and never creates a file).
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        7,
        RequestBody::Read {
            length: 16,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    let c = one_completion(
        &mut s,
        SCARD,
        file + 40,
        8,
        control_body(&list, 2048),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);

    // Close ends the file; calls on it are still served (no file is needed), and the context belongs to the client, not the file.
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        9,
        RequestBody::Close,
        CompletionKind::Close,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    let c = one_completion(
        &mut s,
        SCARD,
        file,
        10,
        control_body(&list, 2048),
        CompletionKind::DeviceControl,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(
        s.device_ref::<ScardDevice<SmartMock>>(SCARD)
            .unwrap()
            .client()
            .contexts()
            .len(),
        1
    );
}

/// Captured from Windows Server 2025 (`docs/notes/live-devices.md`): the server sends every smart card call on `FileId` 1
/// and never creates a file on the device. The call is served with no create before it.
#[test]
fn smart_card_calls_need_no_create() {
    let mut s = attached_session(true);
    start_all(&mut s);
    let context = establish_over_rdpdr(&mut s, 1, 2);
    assert_eq!(context.as_bytes(), [0, 0, 1, 0xCD]);
    assert_eq!(
        s.device_ref::<ScardDevice<SmartMock>>(SCARD)
            .unwrap()
            .open_files(),
        0
    );
}

#[test]
#[ignore = "not implemented: the printer, smart card, port and Plug and Play devices were run against one Windows Server 2025 (docs/notes/live-devices.md); PNPDR was never opened, and the cases listed in the ROADMAP row have no capture"]
fn live_devices_remaining() {}

#[test]
fn smart_card_blocking_calls_through_the_session() {
    let mut s = attached_session(true);
    start_all(&mut s);
    let file = open_device(&mut s, SCARD, 1);
    let context = establish_over_rdpdr(&mut s, file, 2);
    let gsc = status_change(&context);
    let handle = ScardHandle::new(context.clone(), &[1, 2]).unwrap();
    let begin = Call::BeginTransaction {
        handle,
        disposition: 0,
    };
    let kinds = [CompletionKind::DeviceControl];

    // GetStatusChange with an infinite timeout and BeginTransaction stay pending: no completion, an event, and the
    // session counts them.
    let o = send_req(&mut s, SCARD, file, 10, control_body(&gsc, 2048)).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [Event::DevicePending {
            device_id: SCARD,
            completion_id: 10
        }]
    );
    let o = send_req(&mut s, SCARD, file, 11, control_body(&begin, 2048)).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(s.pending_requests(), 2);
    // The server may not reuse a CompletionId that is still pending.
    assert_eq!(
        send_req(&mut s, SCARD, file, 10, control_body(&gsc, 2048)).unwrap_err(),
        SessionError::Duplicate("completion id still pending")
    );

    // Cancel on the context completes both pending calls with SCARD_E_CANCELLED, then the Cancel itself.
    let cancel = Call::Cancel {
        context: context.clone(),
    };
    let o = send_req(&mut s, SCARD, file, 12, control_body(&cancel, 2048)).unwrap();
    let cs = completions(&o, &[kinds[0], kinds[0], kinds[0]]);
    assert_eq!(
        cs.iter().map(|c| c.completion_id).collect::<Vec<_>>(),
        [10, 11, 12]
    );
    assert!(cs.iter().all(|c| c.io_status == NtStatus::SUCCESS));
    assert_eq!(
        Return::decode(gsc.ioctl(), control_out(&cs[0])).unwrap(),
        Return::failure(gsc.ioctl(), ScardCode::E_CANCELLED)
    );
    assert_eq!(
        Return::decode(begin.ioctl(), control_out(&cs[1])).unwrap(),
        Return::failure(begin.ioctl(), ScardCode::E_CANCELLED)
    );
    assert_eq!(
        Return::decode(cancel.ioctl(), control_out(&cs[2])).unwrap(),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
    assert_eq!(s.pending_requests(), 0);

    // The caller finishes a pending call: the completion carries the return structure.
    send_req(&mut s, SCARD, file, 13, control_body(&gsc, 2048)).unwrap();
    assert_eq!(s.pending_requests(), 1);
    let o = s
        .complete_request(SCARD, 13, DeferredResult::Scard(status_return()))
        .unwrap();
    let c = completions(&o, &kinds).remove(0);
    assert_eq!((c.completion_id, c.io_status), (13, NtStatus::SUCCESS));
    assert_eq!(
        Return::decode(gsc.ioctl(), control_out(&c)).unwrap(),
        status_return()
    );
    assert_eq!(s.pending_requests(), 0);
    // It is finished once; a request that is not pending, or a device that is not attached, is not available.
    assert_eq!(
        s.complete_request(SCARD, 13, DeferredResult::Scard(status_return()))
            .unwrap_err(),
        SessionError::NotAvailable("pending request")
    );
    assert_eq!(
        s.complete_request(99, 13, DeferredResult::Scard(status_return()))
            .unwrap_err(),
        SessionError::NotAvailable("attached device")
    );

    // A structure of another call, or data where a structure belongs, is refused and the request stays pending.
    send_req(&mut s, SCARD, file, 14, control_body(&gsc, 2048)).unwrap();
    assert!(matches!(
        s.complete_request(
            SCARD,
            14,
            DeferredResult::Scard(Return::Long {
                code: ScardCode::S_SUCCESS
            })
        ),
        Err(SessionError::Codec(_))
    ));
    assert!(matches!(
        s.complete_request(SCARD, 14, DeferredResult::Data(Ok(vec![1]))),
        Err(SessionError::Codec(_))
    ));
    assert_eq!(s.pending_requests(), 1);
    // A late answer longer than the request's OutputBufferLength is STATUS_BUFFER_TOO_SMALL (the rule of the
    // synchronous path).
    send_req(&mut s, SCARD, file, 15, control_body(&gsc, 16)).unwrap();
    let o = s
        .complete_request(SCARD, 15, DeferredResult::Scard(status_return()))
        .unwrap();
    let c = completions(&o, &kinds).remove(0);
    assert_eq!(c.io_status, NtStatus::BUFFER_TOO_SMALL);
    assert!(control_out(&c).is_empty());

    // Closing the file cancels what is pending on it with STATUS_CANCELLED, before the close is answered.
    assert_eq!(s.pending_requests(), 1);
    let o = send_req(&mut s, SCARD, file, 16, RequestBody::Close).unwrap();
    let cs = completions(&o, &[kinds[0], CompletionKind::Close]);
    assert_eq!(
        (cs[0].completion_id, cs[0].io_status),
        (14, NtStatus::CANCELLED)
    );
    assert_eq!(
        (cs[1].completion_id, cs[1].io_status),
        (16, NtStatus::SUCCESS)
    );
    assert_eq!(s.pending_requests(), 0);
    let dev = s.device_ref::<ScardDevice<SmartMock>>(SCARD).unwrap();
    assert_eq!(dev.client().pending_calls(), 0);
    assert_eq!(dev.open_files(), 0);
}

#[test]
fn printer_device_data_and_io() {
    let mut s = attached_session(false);
    let st = start_all(&mut s);

    // MS-RDPEPC 2.2.2.1: the printer's DEVICE_ANNOUNCE is the one the module builds and reads back.
    let a = st
        .announced
        .iter()
        .find(|a| a.device_id == PRINTER)
        .unwrap();
    assert_eq!(*a, printer_spec().to_device_announce().unwrap());
    assert_eq!(a.device_type, code::RDPDR_DTYP_PRINT);
    assert_eq!(
        PrinterAnnounce::from_device_announce(a).unwrap(),
        printer_spec()
    );
    assert!(
        st.client_caps
            .sets
            .contains(&CapabilitySet::Printer(code::PRINT_CAPABILITY_VERSION_01))
    );

    // Set XPS Mode (MS-RDPEPC 3.2.5.1.2) reaches the printer client; create and write then carry XPS.
    let xps = Pdu::PrnUsingXps(PrnUsingXps {
        printer_id: PRINTER,
        flags: 0,
    })
    .encode()
    .unwrap();
    let o = s.receive(&xps).unwrap();
    assert_eq!(
        o.events,
        [Event::PrinterXpsMode {
            printer_id: PRINTER
        }]
    );
    assert!(o.send.is_empty());
    let file = open_device(&mut s, PRINTER, 1);
    let c = one_completion(
        &mut s,
        PRINTER,
        file,
        2,
        RequestBody::Write {
            offset: 0,
            data: b"%!XPS".to_vec(),
        },
        CompletionKind::Write,
    );
    assert_eq!(c.body, CompletionBody::Write { length: 5 });
    let c = one_completion(
        &mut s,
        PRINTER,
        file,
        3,
        RequestBody::Close,
        CompletionKind::Close,
    );
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    let client = s.device_ref::<PrinterClient<PrnMock>>(PRINTER).unwrap();
    assert_eq!(
        client.backend().log,
        [
            format!("open {PRINTER} {file} xps=true"),
            format!("write {PRINTER} {file} xps=true"),
            format!("close {PRINTER} {file}"),
        ]
    );
    assert_eq!(client.backend().written, b"%!XPS");
    assert_eq!(client.open_jobs(), 0);

    // MS-RDPEFS 3.1.5.2: a read on a printer, and a write to a job that is not open, are STATUS_UNSUCCESSFUL.
    let c = one_completion(
        &mut s,
        PRINTER,
        file,
        4,
        RequestBody::Read {
            length: 4,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);
    let c = one_completion(
        &mut s,
        PRINTER,
        file,
        5,
        RequestBody::Write {
            offset: 0,
            data: vec![1],
        },
        CompletionKind::Write,
    );
    assert_eq!(c.io_status, NtStatus::UNSUCCESSFUL);

    // The cache PDUs (MS-RDPEPC 3.2.5.1.3 to 3.2.5.1.6): applied, announced as an event, the change kept for the
    // caller to persist and drained once.
    let add = Pdu::PrnCacheData(PrnCacheData::Add {
        port_dos_name: *b"PRN1\0\0\0\0",
        pnp_name: vec![],
        driver_name: utf16z("drv"),
        printer_name: utf16z("Office"),
        config_data: vec![1, 2, 3],
    })
    .encode()
    .unwrap();
    let o = s.receive(&add).unwrap();
    assert_eq!(o.events, [Event::PrinterCacheChanged]);
    let client = s.device_mut::<PrinterClient<PrnMock>>(PRINTER).unwrap();
    assert_eq!(client.cache().len(), 1);
    assert_eq!(
        client.take_cache_changes(),
        [CacheChange::Added {
            printer_name: "Office".into(),
            port_dos_name: *b"PRN1\0\0\0\0"
        }]
    );
    assert!(client.take_cache_changes().is_empty());

    // XPS mode for a printer no handler serves is an error; the session is unchanged.
    let bad = Pdu::PrnUsingXps(PrnUsingXps {
        printer_id: 99,
        flags: 0,
    })
    .encode()
    .unwrap();
    assert_eq!(
        s.receive(&bad).unwrap_err(),
        SessionError::Invalid("XPS mode for an unknown printer")
    );
    // With no printer attached the printer PDUs are ignored, as before.
    let mut plain = session(false);
    assert!(plain.receive(&xps).unwrap().events.is_empty());
    assert!(plain.receive(&add).unwrap().events.is_empty());
}

#[test]
fn port_device_data_and_io() {
    let mut s = attached_session(false);
    let st = start_all(&mut s);

    // MS-RDPESP 2.2.2.1 and 4.1: DeviceType serial, PreferredDosName COM2, DeviceDataLength 0.
    let a = st.announced.iter().find(|a| a.device_id == PORT).unwrap();
    assert_eq!(*a, port_announce(PortKind::Serial, PORT, "COM2").unwrap());
    assert_eq!(a.device_type, code::RDPDR_DTYP_SERIAL);
    assert_eq!(a.preferred_dos_name, *b"COM2\0\0\0\0");
    assert!(a.device_data.is_empty());
    assert!(
        st.client_caps
            .sets
            .contains(&CapabilitySet::Port(code::PORT_CAPABILITY_VERSION_01))
    );

    let file = open_device(&mut s, PORT, 1);
    // MS-RDPESP 4.4: IOCTL_SERIAL_GET_BAUD_RATE with OutputBufferLength 4 answers 9600.
    let baud = RequestBody::DeviceControl {
        output_buffer_length: 4,
        io_control_code: rdpesp::ioctl::IOCTL_SERIAL_GET_BAUD_RATE,
        input: vec![],
    };
    let c = one_completion(&mut s, PORT, file, 2, baud, CompletionKind::DeviceControl);
    assert_eq!(control_out(&c), [0x80, 0x25, 0, 0]);
    let c = one_completion(
        &mut s,
        PORT,
        file,
        3,
        RequestBody::Write {
            offset: 0,
            data: b"hello".to_vec(),
        },
        CompletionKind::Write,
    );
    assert_eq!(c.body, CompletionBody::Write { length: 5 });
    let c = one_completion(
        &mut s,
        PORT,
        file,
        4,
        RequestBody::Read {
            length: 16,
            offset: 0,
        },
        CompletionKind::Read,
    );
    assert_eq!(c.body, CompletionBody::Read(vec![7; 4]));
    // A code the table does not list for a serial port, and a parallel code on it, never reach the backend.
    for code_ in [0x001B_0FFC, rdpesp::ioctl::IOCTL_PAR_QUERY_INFORMATION] {
        let c = one_completion(
            &mut s,
            PORT,
            file,
            5,
            RequestBody::DeviceControl {
                output_buffer_length: 4,
                io_control_code: code_,
                input: vec![],
            },
            CompletionKind::DeviceControl,
        );
        assert_eq!(c.io_status, NtStatus::INVALID_DEVICE_REQUEST);
    }

    // A wait left pending is held by the session and finished with its CompletionId.
    s.device_mut::<PortDevice<PortMock>>(PORT)
        .unwrap()
        .client_mut()
        .backend_mut()
        .pend_read = true;
    let o = send_req(
        &mut s,
        PORT,
        file,
        6,
        RequestBody::Read {
            length: 16,
            offset: 0,
        },
    )
    .unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [Event::DevicePending {
            device_id: PORT,
            completion_id: 6
        }]
    );
    assert_eq!(s.pending_requests(), 1);
    // More data than the request allowed is refused; the read stays pending.
    assert!(matches!(
        s.complete_request(PORT, 6, DeferredResult::Data(Ok(vec![0; 17]))),
        Err(SessionError::Codec(Error::TooLong(_)))
    ));
    assert_eq!(s.pending_requests(), 1);
    let o = s
        .complete_request(PORT, 6, DeferredResult::Data(Ok(vec![1, 2, 3])))
        .unwrap();
    let c = completions(&o, &[CompletionKind::Read]).remove(0);
    assert_eq!(
        (c.completion_id, c.io_status, c.body),
        (6, NtStatus::SUCCESS, CompletionBody::Read(vec![1, 2, 3]))
    );
    assert_eq!(s.pending_requests(), 0);
    // A smart card structure is not a port result.
    send_req(
        &mut s,
        PORT,
        file,
        7,
        RequestBody::Read {
            length: 4,
            offset: 0,
        },
    )
    .unwrap();
    assert!(matches!(
        s.complete_request(PORT, 7, DeferredResult::Scard(status_return())),
        Err(SessionError::Codec(_))
    ));
    // The close cancels the pending read first (MS-RDPESP 3.2.5.1.3), then answers itself.
    let o = send_req(&mut s, PORT, file, 8, RequestBody::Close).unwrap();
    let cs = completions(&o, &[CompletionKind::Read, CompletionKind::Close]);
    assert_eq!(
        (cs[0].completion_id, cs[0].io_status),
        (7, NtStatus::CANCELLED)
    );
    assert_eq!(
        (cs[1].completion_id, cs[1].io_status),
        (8, NtStatus::SUCCESS)
    );
    assert_eq!(s.pending_requests(), 0);
    let dev = s.device_ref::<PortDevice<PortMock>>(PORT).unwrap();
    assert_eq!(dev.client().backend().wrote, b"hello");
    assert!(
        dev.client()
            .backend()
            .log
            .contains(&format!("close {file}"))
    );
}

#[test]
fn attached_devices_follow_the_servers_capabilities() {
    // The server lists a printer and a drive set only: the printer is announced, the smart card and the port are held
    // back with an event, the client claims only the printer set, and requests for the others are ignored.
    let mut s = attached_session(false);
    let caps = server_caps(&[
        code::CAP_GENERAL_TYPE,
        code::CAP_PRINTER_TYPE,
        code::CAP_DRIVE_TYPE,
    ]);
    let st = start(&mut s, &caps);
    assert_eq!(
        st.announced.iter().map(|a| a.device_id).collect::<Vec<_>>(),
        [PRINTER]
    );
    assert!(
        st.events
            .contains(&Event::DeviceNotSupported { device_id: SCARD })
    );
    assert!(
        st.events
            .contains(&Event::DeviceNotSupported { device_id: PORT })
    );
    assert!(st.events.contains(&Event::DevicesAnnounced { count: 1 }));
    let types: Vec<u16> = st
        .client_caps
        .sets
        .iter()
        .map(CapabilitySet::capability_type)
        .collect();
    assert!(types.contains(&code::CAP_PRINTER_TYPE));
    assert!(!types.contains(&code::CAP_SMARTCARD_TYPE));
    assert!(!types.contains(&code::CAP_PORT_TYPE));
    let o = send_req(&mut s, SCARD, 0, 1, plain_create()).unwrap();
    assert_eq!(
        o.events,
        [Event::IgnoredRequest {
            device_id: SCARD,
            completion_id: 1
        }]
    );

    // A device attached after the initial announcement is announced at once (MS-RDPEFS 3.2.5.1.9) when the server
    // lists its type, and held back with an event when it does not.
    let mut s = Session::new(NoDrives, policy(), vec![]).unwrap();
    let st = start_all(&mut s);
    assert!(st.announced.is_empty());
    let o = s.attach_device(smart_device(false)).unwrap();
    assert_eq!(o.events, [Event::DevicesAnnounced { count: 1 }]);
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert_eq!(list, [DeviceAnnounce::smart_card(SCARD)]);
    let mut s = Session::new(NoDrives, policy(), vec![]).unwrap();
    start(
        &mut s,
        &server_caps(&[code::CAP_GENERAL_TYPE, code::CAP_DRIVE_TYPE]),
    );
    let o = s.attach_device(port_device()).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(o.events, [Event::DeviceNotSupported { device_id: PORT }]);

    // A client that does not take part in the capability exchange (minor version below 5) announces everything after
    // the Server Client ID Confirm.
    let mut s = Session::new(
        NoDrives,
        Policy {
            protocol_minor: 2,
            ..policy()
        },
        vec![],
    )
    .unwrap();
    s.attach_device(smart_device(false)).unwrap();
    s.attach_device(port_device()).unwrap();
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    let o = s.receive(&hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    assert_eq!(o.events, [Event::DevicesAnnounced { count: 2 }]);
}

/// A handler that announces a file system device, which the attach API must refuse.
struct FsHandler;

impl DeviceHandler for FsHandler {
    fn announces(&self) -> Result<Vec<DeviceAnnounce>, Error> {
        Ok(vec![DeviceAnnounce::drive(40, "X", None)?])
    }
    fn serves(&self, device_id: u32) -> bool {
        device_id == 40
    }
    fn handle_io(&mut self, _req: &IoRequest) -> Result<DeviceOutput, Error> {
        Ok(DeviceOutput::default())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

#[test]
fn attaching_devices_is_checked_and_leaves_the_session_unchanged_on_error() {
    let mut s = Session::new(
        MemFs::new(),
        Policy {
            max_drives: 3,
            ..policy()
        },
        vec![spec(false)],
    )
    .unwrap();
    s.attach_device(smart_device(false)).unwrap();
    // The same DeviceId twice, against a drive and against an attached device.
    let same_as_drive = ScardDevice::new(DRIVE, ScardClient::new(SmartMock::default()));
    assert_eq!(
        s.attach_device(same_as_drive).unwrap_err(),
        SessionError::Duplicate("device id")
    );
    assert_eq!(
        s.attach_device(smart_device(false)).unwrap_err(),
        SessionError::Duplicate("device id")
    );
    // A handler with nothing to announce, a file system device and a repeated id inside one handler.
    assert_eq!(
        s.attach_device(PrinterClient::new(PrnMock::default()))
            .unwrap_err(),
        SessionError::Invalid("handler announces no device")
    );
    assert_eq!(
        s.attach_device(FsHandler).unwrap_err(),
        SessionError::Invalid("attached device type")
    );
    // The device bound counts drives and attached devices together.
    s.attach_device(port_device()).unwrap();
    let mut fourth = PrinterClient::new(PrnMock::default());
    fourth.add_printer(printer_spec()).unwrap();
    assert_eq!(
        s.attach_device(fourth).unwrap_err(),
        SessionError::LimitExceeded("drives")
    );
    // Nothing of the refused handlers was registered.
    assert!(s.device_ref::<PrinterClient<PrnMock>>(PRINTER).is_none());
    assert!(s.device_ref::<ScardDevice<SmartMock>>(SCARD).is_some());
    // The wrong type or a drive id gives no handler.
    assert!(s.device_ref::<PortDevice<PortMock>>(SCARD).is_none());
    assert!(s.device_ref::<ScardDevice<SmartMock>>(DRIVE).is_none());
    // The drive and the attached devices are announced together, the drive with its name.
    let st = start_all(&mut s);
    let ids: Vec<u32> = st.announced.iter().map(|a| a.device_id).collect();
    assert_eq!(ids, [DRIVE, SCARD, PORT]);
    assert_eq!(st.announced[0].device_type, code::RDPDR_DTYP_FILESYSTEM);
}

#[test]
fn attached_devices_are_released_on_removal_and_on_a_new_sequence() {
    let closed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let released = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut s = Session::new(NoDrives, policy(), vec![]).unwrap();
    s.attach_device(ScardDevice::new(
        SCARD,
        ScardClient::new(SmartMock {
            defer: true,
            released: released.clone(),
            ..SmartMock::default()
        }),
    ))
    .unwrap();
    let mut printers = PrinterClient::new(PrnMock {
        closed: closed.clone(),
        ..PrnMock::default()
    });
    printers.add_printer(printer_spec()).unwrap();
    s.attach_device(printers).unwrap();
    s.attach_device(port_device()).unwrap();
    start_all(&mut s);
    let scard_file = open_device(&mut s, SCARD, 1);
    establish_over_rdpdr(&mut s, scard_file, 2);
    let gsc = status_change(&ScardContext::new(&SCARD_CTX).unwrap());
    send_req(&mut s, SCARD, scard_file, 3, control_body(&gsc, 2048)).unwrap();
    let job = open_device(&mut s, PRINTER, 4);
    let port_file = open_device(&mut s, PORT, 5);
    assert_eq!(s.pending_requests(), 1);

    // Removing the printer queues the remove PDU (MS-RDPEFS 3.2.5.2.2), ends its job and ignores later requests.
    let o = s.remove_device(PRINTER).unwrap();
    assert_eq!(
        Pdu::decode(&o.send[0]).unwrap(),
        Pdu::DeviceListRemove(vec![PRINTER])
    );
    let o = send_req(&mut s, PRINTER, job, 6, RequestBody::Close).unwrap();
    assert_eq!(
        o.events,
        [Event::IgnoredRequest {
            device_id: PRINTER,
            completion_id: 6
        }]
    );
    assert!(s.device_ref::<PrinterClient<PrnMock>>(PRINTER).is_none());
    assert_eq!(*closed.borrow(), [format!("close {PRINTER} {job}")]);
    // Removing the smart card drops its pending call without an answer.
    let o = s.remove_device(SCARD).unwrap();
    assert_eq!(o.send.len(), 1);
    assert_eq!(s.pending_requests(), 0);
    assert_eq!(
        released.get(),
        1,
        "its context was released through the backend"
    );
    assert_eq!(
        s.remove_device(SCARD).unwrap_err(),
        SessionError::NotAvailable("drive")
    );

    // A repeated Server Announce Request restarts the sequence: the port's open file is closed through its backend,
    // and the devices must be announced again.
    let o = s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    assert_eq!(o.events, [Event::Reset]);
    let dev = s.device_ref::<PortDevice<PortMock>>(PORT).unwrap();
    assert_eq!(dev.client().open_files(), 0);
    assert!(
        dev.client()
            .backend()
            .log
            .contains(&format!("close {port_file}"))
    );
    assert!(!s.drives_announced());

    // The same restart ends a printer's open jobs through its backend.
    let closed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut s = Session::new(NoDrives, policy(), vec![]).unwrap();
    let mut printers = PrinterClient::new(PrnMock {
        closed: closed.clone(),
        ..PrnMock::default()
    });
    printers.add_printer(printer_spec()).unwrap();
    s.attach_device(printers).unwrap();
    start_all(&mut s);
    let job = open_device(&mut s, PRINTER, 1);
    s.receive(&hex(SERVER_ANNOUNCE)).unwrap();
    assert_eq!(*closed.borrow(), [format!("close {PRINTER} {job}")]);
}

#[test]
fn a_session_with_attached_devices_runs_on_the_drive_channel() {
    // `DriveChannel` needs no change: it drives the session, and the attached devices answer through it.
    let mut ch = DriveChannel::new(attached_session(false));
    let out = ch
        .receive(0, &hex(SERVER_ANNOUNCE))
        .expect("server announce");
    assert_eq!(out.len(), 2);
    ch.receive(0, &hex(SERVER_CAPS)).unwrap();
    ch.receive(0, &hex(SERVER_CLIENTID_CONFIRM)).unwrap();
    let out = ch.receive(0, &hex("72444c55")).unwrap();
    assert_eq!(out.len(), 1);
    assert!(
        ch.take_events()
            .contains(&Event::DevicesAnnounced { count: 3 })
    );
    let create = IoRequest {
        device_id: SCARD,
        file_id: 0,
        completion_id: 1,
        body: plain_create(),
    }
    .encode()
    .unwrap();
    let out = ch.receive(0, &create).unwrap();
    let c = IoCompletion::decode(&out[0], CompletionKind::Create).unwrap();
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    // A call made on the session directly goes through `session_mut`.
    let o = ch
        .session_mut()
        .complete_request(SCARD, 77, DeferredResult::Scard(status_return()));
    assert_eq!(
        o.unwrap_err(),
        SessionError::NotAvailable("pending request")
    );
}

/// A Windows Server 2025 (drive capability version 2) named the share after the first octet of
/// `DeviceData` when the name came as UTF-16 (`\\tsclient\X` for `Xyzzy`) and after the whole string
/// when it came as null-terminated 8-bit octets (`\\tsclient\Xyzzy`), captured from Windows Server
/// 2025, 2026-12-05 (`docs/notes/live-channels.md`). MS-RDPEFS 2.2.3.1 says Unicode; the octets that
/// the live server read as the name are what this test pins.
#[test]
fn drive_full_name_goes_out_as_8_bit_octets_when_ascii() {
    let d = DeviceAnnounce::drive(1, "Xyzzy", Some("Xyzzy")).unwrap();
    assert_eq!(d.device_data, b"Xyzzy\0");
    assert_eq!(d.full_name().unwrap().as_deref(), Some("Xyzzy"));
    // The DOS name is unchanged: seven characters at most, NUL terminated.
    assert_eq!(&d.preferred_dos_name, b"Xyzzy\0\0\0");
    // A name with a non-ASCII character keeps the specified form, null-terminated UTF-16LE.
    let u = DeviceAnnounce::drive(2, "Caf\u{e9}", Some("Caf\u{e9}")).unwrap();
    assert_eq!(u.device_data, b"C\0a\0f\0\xe9\0\0\0");
    assert_eq!(u.full_name().unwrap().as_deref(), Some("Caf\u{e9}"));
    // Both forms decode, including the one-character names that look alike.
    for (data, want) in [
        (&b"A\0"[..], "A"),
        (&b"A\0\0\0"[..], "A"),
        (&b"AB\0"[..], "AB"),
        (&b"A\0B\0\0\0"[..], "AB"),
    ] {
        let mut a = d.clone();
        a.device_data = data.to_vec();
        assert_eq!(a.full_name().unwrap().as_deref(), Some(want), "{data:?}");
    }
    // The encoded PDU carries the 8-bit form after its length, 6.
    let b = Pdu::DeviceListAnnounce(vec![d.clone()]).encode().unwrap();
    assert_eq!(&b[b.len() - 10..], b"\x06\0\0\0Xyzzy\0");
    assert_eq!(Pdu::decode(&b).unwrap(), Pdu::DeviceListAnnounce(vec![d]));
}

/// A Windows Server 2025 copying a file from the redirected drive (`copy \\tsclient\rdpshare\f.bin`)
/// asked for `FileAttributeTagInformation` (class 35) after the basic and standard classes and ended
/// the channel when the answer was `STATUS_NOT_SUPPORTED` (captured from Windows Server 2025,
/// 2026-12-05, `docs/notes/live-channels.md`). A backend that implements `query_basic` and nothing
/// else for attributes now answers it, with the attributes and no reparse tag.
#[test]
fn the_attribute_tag_class_is_answered_from_the_basic_information() {
    struct Basic;
    impl DriveBackend for Basic {
        type Handle = ();
        fn open(&mut self, _: &OpenRequest) -> Result<(), NtStatus> {
            Ok(())
        }
        fn close(&mut self, (): (), _: bool) -> Result<(), NtStatus> {
            Ok(())
        }
        fn read(&mut self, (): &mut (), _: u64, _: u32) -> Result<Vec<u8>, NtStatus> {
            Ok(Vec::new())
        }
        fn write(&mut self, (): &mut (), _: WriteOffset, _: &[u8]) -> Result<u32, NtStatus> {
            Ok(0)
        }
        fn query_basic(&mut self, (): &mut ()) -> Result<FileBasicInformation, NtStatus> {
            Ok(FileBasicInformation {
                file_attributes: 0x20,
                ..FileBasicInformation::default()
            })
        }
    }
    fn attribute_tag<B: DriveBackend>(backend: B) -> IoCompletion {
        let mut g = Session::new(backend, policy(), vec![spec(true)]).unwrap();
        for p in [
            hex(SERVER_ANNOUNCE),
            hex(SERVER_CAPS),
            hex(SERVER_CLIENTID_CONFIRM),
            hex("72444c55"),
        ] {
            g.receive(&p).unwrap();
        }
        let o = g
            .receive(&req(1, 0, create_body("\\f.bin", 1, 0, 1)))
            .unwrap();
        let CompletionBody::Create { file_id, .. } =
            IoCompletion::decode(&o.send[0], CompletionKind::Create)
                .unwrap()
                .body
        else {
            panic!()
        };
        let body = RequestBody::QueryInformation {
            class: code::FILE_ATTRIBUTE_TAG_INFORMATION,
            buffer: vec![],
        };
        let o = g.receive(&req(2, file_id, body)).unwrap();
        IoCompletion::decode(&o.send[0], CompletionKind::QueryInformation).unwrap()
    }
    let c = attribute_tag(Basic);
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(
        c.body,
        CompletionBody::QueryInformation(vec![0x20, 0, 0, 0, 0, 0, 0, 0])
    );
    // A backend with nothing for the basic class still says it is not supported.
    struct Nothing;
    impl DriveBackend for Nothing {
        type Handle = ();
        fn open(&mut self, _: &OpenRequest) -> Result<(), NtStatus> {
            Ok(())
        }
        fn close(&mut self, (): (), _: bool) -> Result<(), NtStatus> {
            Ok(())
        }
        fn read(&mut self, (): &mut (), _: u64, _: u32) -> Result<Vec<u8>, NtStatus> {
            Ok(Vec::new())
        }
        fn write(&mut self, (): &mut (), _: WriteOffset, _: &[u8]) -> Result<u32, NtStatus> {
            Ok(0)
        }
    }
    assert_eq!(attribute_tag(Nothing).io_status, NtStatus::NOT_SUPPORTED);
}

#[test]
fn the_drive_bound_is_inclusive() {
    // `max_drives` drives are accepted, one more is refused.
    let drive = |device_id| DriveSpec {
        device_id,
        name: format!("D{device_id}"),
        read_only: false,
    };
    let with = |max_drives, n: u32| {
        Session::new(
            MemFs::new(),
            Policy {
                max_drives,
                ..policy()
            },
            (1..=n).map(drive).collect(),
        )
        .map(|_| ())
    };
    assert_eq!(with(2, 2), Ok(()));
    assert_eq!(with(2, 3), Err(SessionError::LimitExceeded("drives")));
}

#[test]
fn the_path_bound_is_inclusive() {
    // A path of exactly `max_units` UTF-16 units (the leading backslash counts) is parsed, one more
    // is an invalid name.
    assert_eq!(
        DrivePath::parse("\\abcd", 5).unwrap().components(),
        ["abcd"]
    );
    assert_eq!(
        DrivePath::parse("\\abcde", 5),
        Err(NtStatus::OBJECT_NAME_INVALID)
    );
    // Units, not characters: one astral character is two.
    assert!(DrivePath::parse("\\ab\u{1F600}", 5).is_ok());
    assert_eq!(
        DrivePath::parse("\\abc\u{1F600}", 5),
        Err(NtStatus::OBJECT_NAME_INVALID)
    );
}
