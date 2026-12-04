//! Second independent reading, part 6 (see `docs/notes/second-reader.md`): the derived layouts of
//! the clipboard (`clip`), display control (`disp`), input (`touch`), WebAuthn (`webauthn`) and USB
//! (`usb`) channels.
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`
//! of MS-RDPECLIP, MS-RDPEDISP, MS-RDPEI, MS-RDPEWA and MS-RDPEUSB; `rfc_read` of RFC 8949
//! Appendix A for the CBOR heads), not from the code or from the module's own tests. Every
//! expectation is a hand-written octet string or constant. Values differ from the vectors in
//! `tests/clip.rs`, `tests/disp.rs`, `tests/touch.rs`, `tests/webauthn.rs` and `tests/usb.rs` where
//! the specification gives no dump, so a bug that survives one set of values has to survive both.
//! Where the specification prints a dump, the dump is used (cited by section).
//!
//! Each item is decoded through the public API and its fields asserted, then re-encoded and
//! compared with the octets. The HRESULT width of the WebAuthn response is a recorded live-peer
//! question (`docs/notes/webauthn.md`) and is not re-litigated here.

use rdpkit::clip::{
    self, CapabilitySet, ClipCaps, ClipPdu, FileContentsOp, FileContentsRequest, FileDescriptor,
    FileList, FormatList, LongFormatName, ResponseStatus, ShortFormatName,
};
use rdpkit::disp::{self, CapsPdu, DispPdu, Monitor, MonitorLayoutPdu};
use rdpkit::touch::{self, ContactRect, Pdu, PenContact, PenEvent, PenFrame, TouchContact};
use rdpkit::touch::{TouchEvent, TouchFrame};
use rdpkit::usb::{
    self, AddDevice, AddVirtualChannel, CancelRequest, CapabilityRequest, CapabilityResponse,
    ChannelCreated, IoControl, IoControlCompletion, QueryDeviceText, QueryDeviceTextResponse,
    RegisterRequestCallback, RetractDevice, SharedHeader, TransferRequest, TsUrb, TsUrbBody,
    TsUrbHeader, TsUrbResultHeader, UrbCompletion, UsbDeviceCapabilities,
};
use rdpkit::webauthn::{self, Command, Request, Response};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn u16s(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn utf16le(s: &str, total: usize) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.resize(total, 0);
    v
}

// =============================================================================================
// MS-RDPECLIP
// =============================================================================================

#[test]
fn clip_header_constants_match_2_2_1() {
    assert_eq!(clip::HEADER_LEN, 8);
    // msgType table.
    assert_eq!(clip::CB_MONITOR_READY, 0x0001);
    assert_eq!(clip::CB_FORMAT_LIST, 0x0002);
    assert_eq!(clip::CB_FORMAT_LIST_RESPONSE, 0x0003);
    assert_eq!(clip::CB_FORMAT_DATA_REQUEST, 0x0004);
    assert_eq!(clip::CB_FORMAT_DATA_RESPONSE, 0x0005);
    assert_eq!(clip::CB_TEMP_DIRECTORY, 0x0006);
    assert_eq!(clip::CB_CLIP_CAPS, 0x0007);
    assert_eq!(clip::CB_FILECONTENTS_REQUEST, 0x0008);
    assert_eq!(clip::CB_FILECONTENTS_RESPONSE, 0x0009);
    assert_eq!(clip::CB_LOCK_CLIPDATA, 0x000A);
    assert_eq!(clip::CB_UNLOCK_CLIPDATA, 0x000B);
    // msgFlags table.
    assert_eq!(clip::CB_RESPONSE_OK, 0x0001);
    assert_eq!(clip::CB_RESPONSE_FAIL, 0x0002);
    assert_eq!(clip::CB_ASCII_NAMES, 0x0004);
}

#[test]
fn clip_capability_constants_match_2_2_2_1_1() {
    assert_eq!(clip::CB_CAPSTYPE_GENERAL, 0x0001);
    assert_eq!(clip::CB_CAPS_VERSION_1, 1);
    assert_eq!(clip::CB_CAPS_VERSION_2, 2);
    assert_eq!(clip::CB_USE_LONG_FORMAT_NAMES, 0x0000_0002);
    assert_eq!(clip::CB_STREAM_FILECLIP_ENABLED, 0x0000_0004);
    assert_eq!(clip::CB_FILECLIP_NO_FILE_PATHS, 0x0000_0008);
    assert_eq!(clip::CB_CAN_LOCK_CLIPDATA, 0x0000_0010);
    assert_eq!(clip::CB_HUGE_FILE_SUPPORT_ENABLED, 0x0000_0020);
    // Sizes: 2.2.3.1.1.1 (4 + 32), 2.2.2.3 (520), 2.2.5.2.3.1 fileName 520.
    assert_eq!(clip::SHORT_FORMAT_NAME_LEN, 36);
    assert_eq!(clip::TEMP_DIR_LEN, 520);
    assert_eq!(clip::FILE_NAME_LEN, 520);
    // 4 + 32 + 4 + 16 + 8 + 4 + 4 + 520.
    assert_eq!(clip::FILE_DESCRIPTOR_LEN, 592);
}

#[test]
fn clip_file_constants_match_2_2_5_2_3_1_and_2_2_5_3() {
    assert_eq!(clip::FD_ATTRIBUTES, 0x0000_0004);
    assert_eq!(clip::FD_WRITESTIME, 0x0000_0020);
    assert_eq!(clip::FD_FILESIZE, 0x0000_0040);
    assert_eq!(clip::FD_SHOWPROGRESSUI, 0x0000_4000);
    assert_eq!(clip::FILE_ATTRIBUTE_READONLY, 0x01);
    assert_eq!(clip::FILE_ATTRIBUTE_HIDDEN, 0x02);
    assert_eq!(clip::FILE_ATTRIBUTE_SYSTEM, 0x04);
    assert_eq!(clip::FILE_ATTRIBUTE_DIRECTORY, 0x10);
    assert_eq!(clip::FILE_ATTRIBUTE_ARCHIVE, 0x20);
    assert_eq!(clip::FILE_ATTRIBUTE_NORMAL, 0x80);
    assert_eq!(clip::FILECONTENTS_SIZE, 0x0000_0001);
    assert_eq!(clip::FILECONTENTS_RANGE, 0x0000_0002);
}

fn clip_roundtrip(octets: &[u8], long_names: bool, want: &ClipPdu) {
    let got = ClipPdu::decode(octets, long_names).unwrap();
    assert_eq!(&got, want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn clip_capabilities_dump_of_4_1_1() {
    // MS-RDPECLIP 4.1.1, byte for byte: version 2, flags 0x0e.
    let octets = hex("07 00 00 00 10 00 00 00 01 00 00 00 01 00 0c 00 02 00 00 00 0e 00 00 00");
    let want = ClipPdu::Capabilities(ClipCaps {
        sets: vec![CapabilitySet::General {
            version: 2,
            general_flags: 0x0e,
        }],
    });
    clip_roundtrip(&octets, false, &want);
    let ClipPdu::Capabilities(c) = ClipPdu::decode(&octets, false).unwrap() else {
        panic!("not capabilities");
    };
    assert_eq!(
        c.general_flags(),
        clip::CB_USE_LONG_FORMAT_NAMES
            | clip::CB_STREAM_FILECLIP_ENABLED
            | clip::CB_FILECLIP_NO_FILE_PATHS
    );
}

#[test]
fn clip_capabilities_with_every_flag_and_no_set() {
    // Hand-written: version 1, all five flags (0x3e). dataLen = 4 + 12 = 16.
    let octets = hex("07 00 00 00 10 00 00 00 01 00 00 00 01 00 0c 00 01 00 00 00 3e 00 00 00");
    let want = ClipPdu::Capabilities(ClipCaps {
        sets: vec![CapabilitySet::General {
            version: 1,
            general_flags: 0x3e,
        }],
    });
    clip_roundtrip(&octets, false, &want);
    // Zero sets: header, cCapabilitiesSets 0, pad1 0; the default is generalFlags 0 (2.2.2.1.1.1).
    let empty = hex("07 00 00 00 04 00 00 00 00 00 00 00");
    let want = ClipPdu::Capabilities(ClipCaps { sets: vec![] });
    clip_roundtrip(&empty, false, &want);
    assert_eq!(ClipCaps::default().general_flags(), 0);
}

#[test]
fn clip_monitor_ready_is_a_bare_header() {
    let octets = hex("01 00 00 00 00 00 00 00");
    clip_roundtrip(&octets, false, &ClipPdu::MonitorReady);
}

#[test]
fn clip_temporary_directory_is_520_octets() {
    // 2.2.2.3: msgType 6, flags 0, dataLen 0x208, wszTempDir null-terminated and null filled.
    let mut octets = hex("06 00 00 00 08 02 00 00");
    octets.extend(utf16le("d:\\clip", 520));
    assert_eq!(octets.len(), 8 + 520);
    clip_roundtrip(&octets, false, &ClipPdu::TempDirectory("d:\\clip".into()));
}

#[test]
fn clip_long_format_list_dump_of_4_1_5() {
    // MS-RDPECLIP 4.1.5: four Long Format Names, the first "Native" with id 0xc004.
    let octets = hex(
        "02 00 00 00 24 00 00 00 04 c0 00 00 4e 00 61 00 74 00 69 00 76 00 65 00 00 00 \
         03 00 00 00 00 00 08 00 00 00 00 00 11 00 00 00 00 00",
    );
    let want = ClipPdu::FormatList(FormatList::Long(vec![
        LongFormatName {
            format_id: 0xc004,
            name: "Native".into(),
        },
        LongFormatName {
            format_id: 3,
            name: String::new(),
        },
        LongFormatName {
            format_id: 8,
            name: String::new(),
        },
        LongFormatName {
            format_id: 17,
            name: String::new(),
        },
    ]));
    clip_roundtrip(&octets, true, &want);
}

#[test]
fn clip_short_format_list_ascii_and_unicode() {
    // 2.2.3.1.1.1: formatId then 32 octets of name. ASCII 8 with CB_ASCII_NAMES (0x0004).
    let mut name = [0u8; 32];
    name[..4].copy_from_slice(b"Text");
    let want = ClipPdu::FormatList(FormatList::Short {
        ascii: true,
        formats: vec![
            ShortFormatName {
                format_id: 13,
                name,
            },
            ShortFormatName {
                format_id: 0xc0_01,
                name: [0; 32],
            },
        ],
    });
    // Two entries (dataLen 0x48 = 72): the second has no name (all zeros), id 0xc001.
    let mut two = hex("02 00 04 00 48 00 00 00 0d 00 00 00");
    two.extend(name);
    two.extend(hex("01 c0 00 00"));
    two.extend([0u8; 32]);
    clip_roundtrip(&two, false, &want);
    assert_eq!(two.len(), 8 + 72);
    // Without CB_ASCII_NAMES the same body is the Unicode variant.
    let mut uni = hex("02 00 00 00 24 00 00 00 08 00 00 00");
    uni.extend(utf16le("DIB", 32));
    let want = ClipPdu::FormatList(FormatList::Short {
        ascii: false,
        formats: vec![ShortFormatName {
            format_id: 8,
            name: utf16le("DIB", 32).try_into().unwrap(),
        }],
    });
    clip_roundtrip(&uni, false, &want);
}

#[test]
fn clip_format_list_response_flags() {
    // 2.2.3.2: msgType 3, CB_RESPONSE_OK or CB_RESPONSE_FAIL in msgFlags, no body.
    clip_roundtrip(
        &hex("03 00 01 00 00 00 00 00"),
        false,
        &ClipPdu::FormatListResponse(ResponseStatus::Ok),
    );
    clip_roundtrip(
        &hex("03 00 02 00 00 00 00 00"),
        false,
        &ClipPdu::FormatListResponse(ResponseStatus::Fail),
    );
    // Neither flag set: the specification says one MUST be set.
    assert!(ClipPdu::decode(&hex("03 00 00 00 00 00 00 00"), false).is_err());
}

#[test]
fn clip_format_data_request_and_response() {
    // 2.2.5.1: requestedFormatId.
    clip_roundtrip(
        &hex("04 00 00 00 04 00 00 00 0d 00 00 00"),
        false,
        &ClipPdu::FormatDataRequest { format_id: 13 },
    );
    // 2.2.5.2: OK with 3 octets of data, and FAIL with none.
    clip_roundtrip(
        &hex("05 00 01 00 03 00 00 00 aa bb cc"),
        false,
        &ClipPdu::FormatDataResponse {
            status: ResponseStatus::Ok,
            data: vec![0xaa, 0xbb, 0xcc],
        },
    );
    clip_roundtrip(
        &hex("05 00 02 00 00 00 00 00"),
        false,
        &ClipPdu::FormatDataResponse {
            status: ResponseStatus::Fail,
            data: vec![],
        },
    );
}

#[test]
fn clip_lock_and_unlock_dump_of_4_3_1() {
    // MS-RDPECLIP 4.3.1 for lock; unlock is msgType 0x0b with the same body (2.2.4.2).
    clip_roundtrip(
        &hex("0a 00 00 00 04 00 00 00 08 00 00 00"),
        false,
        &ClipPdu::LockClipData { clip_data_id: 8 },
    );
    clip_roundtrip(
        &hex("0b 00 00 00 04 00 00 00 08 00 00 00"),
        false,
        &ClipPdu::UnlockClipData { clip_data_id: 8 },
    );
}

#[test]
fn clip_file_contents_request_dump_of_4_4_3_2() {
    // MS-RDPECLIP 4.4.3.2: streamId 2, lindex 1, FILECONTENTS_RANGE, position 0, cbRequested 0x10000.
    let octets = hex(
        "08 00 00 00 18 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 01 00",
    );
    let want = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 2,
        index: 1,
        op: FileContentsOp::Range {
            offset: 0,
            length: 0x10000,
        },
        clip_data_id: None,
    });
    clip_roundtrip(&octets, false, &want);
}

#[test]
fn clip_file_contents_request_size_with_clip_data_id_and_high_offset() {
    // FILECONTENTS_SIZE: positions 0 and cbRequested 8; the optional clipDataId makes dataLen 28.
    // lindex is signed: -1 is ff ff ff ff.
    let size = hex(
        "08 00 00 00 1c 00 00 00 07 00 00 00 ff ff ff ff 01 00 00 00 00 00 00 00 00 00 00 00 \
         08 00 00 00 11 00 00 00",
    );
    let want = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 7,
        index: -1,
        op: FileContentsOp::Size,
        clip_data_id: Some(0x11),
    });
    clip_roundtrip(&size, false, &want);
    // FILECONTENTS_RANGE: nPositionLow first (0x10), nPositionHigh second (1), so the offset is
    // 0x1_0000_0010.
    let range = hex(
        "08 00 00 00 18 00 00 00 05 00 00 00 03 00 00 00 02 00 00 00 10 00 00 00 01 00 00 00 \
         00 10 00 00",
    );
    let want = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 5,
        index: 3,
        op: FileContentsOp::Range {
            offset: 0x1_0000_0010,
            length: 0x1000,
        },
        clip_data_id: None,
    });
    clip_roundtrip(&range, false, &want);
    // Both operation flags at once is forbidden (2.2.5.3).
    let both = hex(
        "08 00 00 00 18 00 00 00 05 00 00 00 03 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 \
         08 00 00 00",
    );
    assert!(ClipPdu::decode(&both, false).is_err());
    // A size request whose cbRequested is not 8 is forbidden (2.2.5.3).
    let bad = hex(
        "08 00 00 00 18 00 00 00 05 00 00 00 03 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 \
         04 00 00 00",
    );
    assert!(ClipPdu::decode(&bad, false).is_err());
}

#[test]
fn clip_file_contents_response_dump_of_4_4_4_1() {
    // MS-RDPECLIP 4.4.4.1: OK, streamId 2, the 64-bit size 0x2c.
    let octets = hex("09 00 01 00 0c 00 00 00 02 00 00 00 2c 00 00 00 00 00 00 00");
    let want = ClipPdu::FileContentsResponse {
        status: ResponseStatus::Ok,
        stream_id: 2,
        data: hex("2c 00 00 00 00 00 00 00"),
    };
    clip_roundtrip(&octets, false, &want);
    let ClipPdu::FileContentsResponse { data, .. } = ClipPdu::decode(&octets, false).unwrap()
    else {
        panic!();
    };
    assert_eq!(clip::file_size_from_response(&data).unwrap(), 0x2c);
    // A failed response carries the status and the streamId only.
    clip_roundtrip(
        &hex("09 00 02 00 04 00 00 00 09 00 00 00"),
        false,
        &ClipPdu::FileContentsResponse {
            status: ResponseStatus::Fail,
            stream_id: 9,
            data: vec![],
        },
    );
}

/// One `CLIPRDR_FILEDESCRIPTOR` written from the 2.2.5.2.3.1 table: flags 0..4, reserved1 4..36,
/// fileAttributes 36..40, reserved2 40..56, lastWriteTime 56..64, fileSizeHigh 64..68,
/// fileSizeLow 68..72, fileName 72..592.
fn descriptor(flags: u32, attrs: u32, time: u64, high: u32, low: u32, name: &str) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend(flags.to_le_bytes());
    d.extend([0u8; 32]);
    d.extend(attrs.to_le_bytes());
    d.extend([0u8; 16]);
    d.extend(time.to_le_bytes());
    d.extend(high.to_le_bytes());
    d.extend(low.to_le_bytes());
    d.extend(utf16le(name, 520));
    assert_eq!(d.len(), 592);
    d
}

#[test]
fn clip_file_descriptor_field_order_with_a_64_bit_size() {
    // High word before the low word (2.2.5.2.3.1): size 0x0000_0003_0000_0010.
    let mut list = 2u32.to_le_bytes().to_vec();
    list.extend(descriptor(
        0x4064,
        0x20,
        0x01ca_55f3_2c30_5d09, // the lastWriteTime of the 4.5.4 dump
        0,
        0x2c,
        "File1.txt",
    ));
    list.extend(descriptor(
        clip::FD_ATTRIBUTES | clip::FD_FILESIZE,
        clip::FILE_ATTRIBUTE_DIRECTORY | clip::FILE_ATTRIBUTE_HIDDEN,
        0,
        3,
        0x10,
        "d\u{e9}p\u{f4}t",
    ));
    let want = FileList {
        files: vec![
            FileDescriptor {
                flags: 0x4064,
                attributes: 0x20,
                last_write_time: 0x01ca_55f3_2c30_5d09,
                size: 0x2c,
                name: "File1.txt".into(),
            },
            FileDescriptor {
                flags: 0x44,
                attributes: 0x12,
                last_write_time: 0,
                size: 0x3_0000_0010,
                name: "d\u{e9}p\u{f4}t".into(),
            },
        ],
    };
    assert_eq!(FileList::decode(&list).unwrap(), want);
    assert_eq!(want.encode().unwrap(), list);
    // It rides in a Format Data Response (2.2.5.2): dataLen 4 + 2 * 592 = 1188 = 0x4a4, as in 4.5.4.
    let mut pdu = hex("05 00 01 00 a4 04 00 00");
    pdu.extend(&list);
    let ClipPdu::FormatDataResponse { data, .. } = ClipPdu::decode(&pdu, false).unwrap() else {
        panic!();
    };
    assert_eq!(FileList::decode(&data).unwrap(), want);
    // The flags field is 0x4064 = FD_ATTRIBUTES | FD_FILESIZE | FD_WRITESTIME | FD_SHOWPROGRESSUI.
    assert_eq!(
        0x4064,
        clip::FD_ATTRIBUTES | clip::FD_FILESIZE | clip::FD_WRITESTIME | clip::FD_SHOWPROGRESSUI
    );
    // cItems larger than the data is refused.
    let mut short = 3u32.to_le_bytes().to_vec();
    short.extend(&list[4..]);
    assert!(FileList::decode(&short).is_err());
}

// =============================================================================================
// MS-RDPEDISP
// =============================================================================================

#[test]
fn disp_constants_match_2_1_and_2_2() {
    assert_eq!(
        disp::CHANNEL_NAME,
        "Microsoft::Windows::RDS::DisplayControl"
    );
    assert_eq!(disp::PDU_TYPE_CAPS, 0x0000_0005);
    assert_eq!(disp::PDU_TYPE_MONITOR_LAYOUT, 0x0000_0002);
    assert_eq!(disp::MONITOR_PRIMARY, 0x0000_0001);
    assert_eq!(disp::HEADER_LEN, 8);
    assert_eq!(disp::MONITOR_LEN, 40);
    assert_eq!(disp::CAPS_LEN, 20);
    assert_eq!(disp::MIN_DIMENSION, 200);
    assert_eq!(disp::MAX_DIMENSION, 8192);
}

#[test]
fn disp_caps_field_order_2_2_2_1() {
    // Header (type 5, length 20), MaxNumMonitors 4, FactorA 0x2000, FactorB 0x1000.
    let octets = hex("05 00 00 00 14 00 00 00 04 00 00 00 00 20 00 00 00 10 00 00");
    let want = DispPdu::Caps(CapsPdu {
        max_num_monitors: 4,
        max_monitor_area_factor_a: 0x2000,
        max_monitor_area_factor_b: 0x1000,
    });
    assert_eq!(DispPdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // The area is MaxNumMonitors * FactorA * FactorB square pixels.
    let DispPdu::Caps(c) = want else { panic!() };
    assert_eq!(c.max_area(), 4 * 0x2000 * 0x1000);
    // A caps PDU whose Length is not 20 is refused.
    let mut bad = octets.clone();
    bad[4] = 0x18;
    bad.extend([0, 0, 0, 0]);
    assert!(DispPdu::decode(&bad).is_err());
}

fn monitor_octets(m: [u32; 10]) -> Vec<u8> {
    m.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn disp_monitor_layout_field_order_2_2_2_2_and_2_2_2_2_1() {
    // Two monitors. Primary 1920x1080 at (0, 0), 520x290 mm, landscape, 150 % desktop, 140 % device.
    // Secondary 1280x1024 at (-1280, 56), 340x270 mm, portrait (90), 100 % and 100 %.
    // Left is signed: -1280 is 0xfffffb00.
    let mut octets = hex("02 00 00 00 60 00 00 00 28 00 00 00 02 00 00 00");
    octets.extend(monitor_octets([1, 0, 0, 1920, 1080, 520, 290, 0, 150, 140]));
    octets.extend(monitor_octets([
        0,
        0xffff_fb00,
        56,
        1280,
        1024,
        340,
        270,
        90,
        100,
        100,
    ]));
    // Length = 8 + 8 + 2 * 40 = 96 = 0x60.
    let want = DispPdu::MonitorLayout(MonitorLayoutPdu {
        monitors: vec![
            Monitor {
                flags: 1,
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
                physical_width: 520,
                physical_height: 290,
                orientation: 0,
                desktop_scale_factor: 150,
                device_scale_factor: 140,
            },
            Monitor {
                flags: 0,
                left: -1280,
                top: 56,
                width: 1280,
                height: 1024,
                physical_width: 340,
                physical_height: 270,
                orientation: 90,
                desktop_scale_factor: 100,
                device_scale_factor: 100,
            },
        ],
    });
    assert_eq!(DispPdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    let DispPdu::MonitorLayout(l) = want else {
        panic!()
    };
    assert!(l.monitors[0].is_primary());
    assert!(!l.monitors[1].is_primary());
    assert_eq!(l.area(), 1920 * 1080 + 1280 * 1024);
    // A single-monitor PDU: Length 56 = 0x38, NumMonitors 1.
    let mut one = hex("02 00 00 00 38 00 00 00 28 00 00 00 01 00 00 00");
    one.extend(monitor_octets([1, 0, 0, 800, 600, 0, 0, 0, 0, 0]));
    let DispPdu::MonitorLayout(l) = DispPdu::decode(&one).unwrap() else {
        panic!()
    };
    assert_eq!(l.monitors.len(), 1);
    assert_eq!(l.monitors[0].width, 800);
    assert_eq!(l.monitors[0].height, 600);
}

#[test]
fn disp_ignorable_ranges_report_none_and_are_carried() {
    // 2.2.2.2.1: physical size outside 10..=10000 (or its partner outside it), an orientation that
    // is not 0/90/180/270, and scale factors outside the ranges "MUST be ignored".
    let m = |pw, ph, o, d, v| Monitor {
        flags: 1,
        left: 0,
        top: 0,
        width: 1024,
        height: 768,
        physical_width: pw,
        physical_height: ph,
        orientation: o,
        desktop_scale_factor: d,
        device_scale_factor: v,
    };
    assert_eq!(
        m(10, 10_000, 0, 100, 100).physical_size(),
        Some((10, 10_000))
    );
    assert_eq!(m(9, 300, 0, 100, 100).physical_size(), None);
    assert_eq!(m(300, 10_001, 0, 100, 100).physical_size(), None);
    assert!(m(300, 300, 270, 100, 100).orientation().is_some());
    assert_eq!(m(300, 300, 45, 100, 100).orientation(), None);
    assert_eq!(m(300, 300, 0, 500, 180).scale_factors(), Some((500, 180)));
    assert_eq!(m(300, 300, 0, 99, 100).scale_factors(), None);
    assert_eq!(m(300, 300, 0, 501, 100).scale_factors(), None);
    // The device factor must be exactly 100, 140 or 180.
    assert_eq!(m(300, 300, 0, 200, 120).scale_factors(), None);
    assert_eq!(m(300, 300, 0, 200, 140).scale_factors(), Some((200, 140)));
    // Carried as received: the PDU still decodes.
    let mut bytes = hex("02 00 00 00 38 00 00 00 28 00 00 00 01 00 00 00");
    bytes.extend(monitor_octets([1, 0, 0, 1024, 768, 5, 5, 45, 7, 7]));
    let DispPdu::MonitorLayout(l) = DispPdu::decode(&bytes).unwrap() else {
        panic!()
    };
    assert_eq!(l.monitors[0].orientation, 45);
    assert_eq!(l.monitors[0].desktop_scale_factor, 7);
}

fn layout_one(width: u32, height: u32, flags: u32, left: u32, top: u32) -> Vec<u8> {
    let mut v = hex("02 00 00 00 38 00 00 00 28 00 00 00 01 00 00 00");
    v.extend(monitor_octets([
        flags, left, top, width, height, 0, 0, 0, 100, 100,
    ]));
    v
}

#[test]
fn disp_validity_rules_of_2_2_2_2_1() {
    // Width: 200..=8192 and not odd. Height: 200..=8192.
    assert!(DispPdu::decode(&layout_one(200, 200, 1, 0, 0)).is_ok());
    assert!(DispPdu::decode(&layout_one(8192, 8192, 1, 0, 0)).is_ok());
    assert!(DispPdu::decode(&layout_one(198, 200, 1, 0, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(8194, 200, 1, 0, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(201, 200, 1, 0, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(1025, 768, 1, 0, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(1024, 199, 1, 0, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(1024, 8193, 1, 0, 0)).is_err());
    // An odd height is allowed: only the width has that rule.
    assert!(DispPdu::decode(&layout_one(1024, 201, 1, 0, 0)).is_ok());
    // The primary monitor's upper-left corner is (0, 0): "always".
    assert!(DispPdu::decode(&layout_one(1024, 768, 1, 10, 0)).is_err());
    assert!(DispPdu::decode(&layout_one(1024, 768, 1, 0, 10)).is_err());
    // A monitor that is not primary may sit anywhere.
    assert!(DispPdu::decode(&layout_one(1024, 768, 0, 10, 10)).is_ok());
    // MonitorLayoutSize MUST be 40.
    let mut bad = layout_one(1024, 768, 1, 0, 0);
    bad[8] = 41;
    assert!(DispPdu::decode(&bad).is_err());
    // NumMonitors must match the number of structures the Length holds.
    let mut bad = layout_one(1024, 768, 1, 0, 0);
    bad[12] = 2;
    assert!(DispPdu::decode(&bad).is_err());
    // Length (the header) must match the buffer.
    let mut bad = layout_one(1024, 768, 1, 0, 0);
    bad[4] = 0x30;
    assert!(DispPdu::decode(&bad).is_err());
    // The encoder refuses what the decoder refuses.
    let m = Monitor {
        flags: 1,
        left: 0,
        top: 0,
        width: 1001,
        height: 768,
        physical_width: 0,
        physical_height: 0,
        orientation: 0,
        desktop_scale_factor: 100,
        device_scale_factor: 100,
    };
    assert!(
        DispPdu::MonitorLayout(MonitorLayoutPdu { monitors: vec![m] })
            .encode()
            .is_err()
    );
}

// =============================================================================================
// MS-RDPEI
// =============================================================================================

#[test]
fn touch_header_and_flag_constants_match_2_2() {
    assert_eq!(touch::CHANNEL_NAME, "Microsoft::Windows::RDS::Input");
    assert_eq!(touch::HEADER_LEN, 6);
    assert_eq!(touch::EVENTID_SC_READY, 0x0001);
    assert_eq!(touch::EVENTID_CS_READY, 0x0002);
    assert_eq!(touch::EVENTID_TOUCH, 0x0003);
    assert_eq!(touch::EVENTID_SUSPEND_INPUT, 0x0004);
    assert_eq!(touch::EVENTID_RESUME_INPUT, 0x0005);
    assert_eq!(touch::EVENTID_DISMISS_HOVERING_TOUCH_CONTACT, 0x0006);
    assert_eq!(touch::EVENTID_PEN, 0x0008);
    assert_eq!(touch::RDPINPUT_PROTOCOL_V100, 0x0001_0000);
    assert_eq!(touch::RDPINPUT_PROTOCOL_V101, 0x0001_0001);
    assert_eq!(touch::RDPINPUT_PROTOCOL_V200, 0x0002_0000);
    assert_eq!(touch::RDPINPUT_PROTOCOL_V300, 0x0003_0000);
    assert_eq!(touch::SC_READY_MULTIPEN_INJECTION_SUPPORTED, 0x1);
    assert_eq!(touch::CS_READY_FLAGS_SHOW_TOUCH_VISUALS, 0x1);
    assert_eq!(touch::CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION, 0x2);
    assert_eq!(touch::CS_READY_FLAGS_ENABLE_MULTIPEN_INJECTION, 0x4);
    assert_eq!(touch::CONTACT_FLAG_DOWN, 0x01);
    assert_eq!(touch::CONTACT_FLAG_UPDATE, 0x02);
    assert_eq!(touch::CONTACT_FLAG_UP, 0x04);
    assert_eq!(touch::CONTACT_FLAG_INRANGE, 0x08);
    assert_eq!(touch::CONTACT_FLAG_INCONTACT, 0x10);
    assert_eq!(touch::CONTACT_FLAG_CANCELED, 0x20);
    assert_eq!(touch::PEN_FLAG_BARREL_PRESSED, 0x1);
    assert_eq!(touch::PEN_FLAG_ERASER_PRESSED, 0x2);
    assert_eq!(touch::PEN_FLAG_INVERTED, 0x4);
}

#[test]
fn touch_contact_flag_combinations_are_exactly_the_eight_listed() {
    // 2.2.3.3.1.1 and 2.2.3.7.1.1: UP, UP|CANCELED, UPDATE, UPDATE|CANCELED, DOWN|INRANGE|INCONTACT,
    // UPDATE|INRANGE|INCONTACT, UP|INRANGE, UPDATE|INRANGE, and no other.
    let listed: [u32; 8] = [0x04, 0x24, 0x02, 0x22, 0x19, 0x1a, 0x0c, 0x0a];
    for f in 0u32..0x100 {
        assert_eq!(
            touch::is_valid_contact_flags(f),
            listed.contains(&f),
            "flags {f:#x}"
        );
    }
}

fn var<F: FnOnce(&mut Vec<u8>)>(f: F) -> Vec<u8> {
    let mut v = Vec::new();
    f(&mut v);
    v
}

#[test]
fn touch_two_byte_unsigned_2_2_2_1() {
    // The specification's example: 0x1A1B is { 0x9A, 0x1B }.
    let enc = var(|o| touch::write_two_byte_unsigned(o, 0x1a1b).unwrap());
    assert_eq!(enc, [0x9a, 0x1b]);
    assert_eq!(
        touch::read_two_byte_unsigned(&[0x9a, 0x1b]).unwrap(),
        (0x1a1b, 2)
    );
    // One byte up to 0x7f (c = 0, seven value bits), two bytes from 0x80 to 0x7fff.
    let cases: &[(u16, &[u8])] = &[
        (0, &[0x00]),
        (5, &[0x05]),
        (0x7f, &[0x7f]),
        (0x80, &[0x80, 0x80]),
        (0x100, &[0x81, 0x00]),
        (0x7fff, &[0xff, 0xff]),
    ];
    for (v, bytes) in cases {
        let enc = var(|o| touch::write_two_byte_unsigned(o, *v).unwrap());
        assert_eq!(&enc, bytes, "encode {v:#x}");
        assert_eq!(
            touch::read_two_byte_unsigned(bytes).unwrap(),
            (*v, bytes.len())
        );
    }
    // The range is 0..=0x7fff.
    assert!(var_err(|o| touch::write_two_byte_unsigned(o, 0x8000)));
}

fn var_err<F: FnOnce(&mut Vec<u8>) -> Result<(), rdpkit::Error>>(f: F) -> bool {
    let mut v = Vec::new();
    f(&mut v).is_err()
}

#[test]
fn touch_two_byte_signed_2_2_2_2() {
    // Examples: -0x1A1B is { 0xDA, 0x1B } and -2 is { 0x42 }.
    let enc = var(|o| touch::write_two_byte_signed(o, -0x1a1b).unwrap());
    assert_eq!(enc, [0xda, 0x1b]);
    assert_eq!(
        touch::read_two_byte_signed(&[0xda, 0x1b]).unwrap(),
        (-0x1a1b, 2)
    );
    let enc = var(|o| touch::write_two_byte_signed(o, -2).unwrap());
    assert_eq!(enc, [0x42]);
    assert_eq!(touch::read_two_byte_signed(&[0x42]).unwrap(), (-2, 1));
    // c is bit 0 (top), s the next, then six value bits.
    let cases: &[(i16, &[u8])] = &[
        (0, &[0x00]),
        (0x3f, &[0x3f]),
        (-0x3f, &[0x7f]),
        (-1, &[0x41]),
        (0x40, &[0x80, 0x40]),
        (-0x40, &[0xc0, 0x40]),
        (0x3fff, &[0xbf, 0xff]),
        (-0x3fff, &[0xff, 0xff]),
    ];
    for (v, bytes) in cases {
        let enc = var(|o| touch::write_two_byte_signed(o, *v).unwrap());
        assert_eq!(&enc, bytes, "encode {v}");
        assert_eq!(
            touch::read_two_byte_signed(bytes).unwrap(),
            (*v, bytes.len())
        );
    }
    // The range is -0x3fff..=0x3fff.
    assert!(var_err(|o| touch::write_two_byte_signed(o, 0x4000)));
    assert!(var_err(|o| touch::write_two_byte_signed(o, -0x4000)));
}

#[test]
fn touch_four_byte_unsigned_2_2_2_3() {
    // Example: 0x001A1B1C is { 0x9A, 0x1B, 0x1C }.
    let enc = var(|o| touch::write_four_byte_unsigned(o, 0x001a_1b1c).unwrap());
    assert_eq!(enc, [0x9a, 0x1b, 0x1c]);
    assert_eq!(
        touch::read_four_byte_unsigned(&[0x9a, 0x1b, 0x1c]).unwrap(),
        (0x001a_1b1c, 3)
    );
    let cases: &[(u32, &[u8])] = &[
        (0, &[0x00]),
        (0x3f, &[0x3f]),
        (0x40, &[0x40, 0x40]),
        (0x3fff, &[0x7f, 0xff]),
        (0x4000, &[0x80, 0x40, 0x00]),
        (0x3f_ffff, &[0xbf, 0xff, 0xff]),
        (0x40_0000, &[0xc0, 0x40, 0x00, 0x00]),
        (0x3fff_ffff, &[0xff, 0xff, 0xff, 0xff]),
    ];
    for (v, bytes) in cases {
        let enc = var(|o| touch::write_four_byte_unsigned(o, *v).unwrap());
        assert_eq!(&enc, bytes, "encode {v:#x}");
        assert_eq!(
            touch::read_four_byte_unsigned(bytes).unwrap(),
            (*v, bytes.len())
        );
    }
    assert!(var_err(|o| touch::write_four_byte_unsigned(o, 0x4000_0000)));
}

#[test]
fn touch_four_byte_signed_2_2_2_4() {
    // Examples: -0x001A1B1C is { 0xBA, 0x1B, 0x1C } and -2 is { 0x22 }.
    let enc = var(|o| touch::write_four_byte_signed(o, -0x001a_1b1c).unwrap());
    assert_eq!(enc, [0xba, 0x1b, 0x1c]);
    assert_eq!(
        touch::read_four_byte_signed(&[0xba, 0x1b, 0x1c]).unwrap(),
        (-0x001a_1b1c, 3)
    );
    let enc = var(|o| touch::write_four_byte_signed(o, -2).unwrap());
    assert_eq!(enc, [0x22]);
    // c is two bits, s one, then five value bits.
    let cases: &[(i32, &[u8])] = &[
        (0, &[0x00]),
        (0x1f, &[0x1f]),
        (-0x1f, &[0x3f]),
        (-1, &[0x21]),
        (0x20, &[0x40, 0x20]),
        (-0x20, &[0x60, 0x20]),
        (0x1fff, &[0x5f, 0xff]),
        (0x2000, &[0x80, 0x20, 0x00]),
        (0x1f_ffff, &[0x9f, 0xff, 0xff]),
        (0x20_0000, &[0xc0, 0x20, 0x00, 0x00]),
        (0x1fff_ffff, &[0xdf, 0xff, 0xff, 0xff]),
        (-0x1fff_ffff, &[0xff, 0xff, 0xff, 0xff]),
    ];
    for (v, bytes) in cases {
        let enc = var(|o| touch::write_four_byte_signed(o, *v).unwrap());
        assert_eq!(&enc, bytes, "encode {v}");
        assert_eq!(
            touch::read_four_byte_signed(bytes).unwrap(),
            (*v, bytes.len())
        );
    }
    assert!(var_err(|o| touch::write_four_byte_signed(o, 0x2000_0000)));
}

#[test]
fn touch_eight_byte_unsigned_2_2_2_5() {
    // Example: 0x001A1B1C1D1E1F2A is { 0xDA, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x2A } (seven bytes).
    let ex = [0xda, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x2a];
    let enc = var(|o| touch::write_eight_byte_unsigned(o, 0x001a_1b1c_1d1e_1f2a).unwrap());
    assert_eq!(enc, ex);
    assert_eq!(
        touch::read_eight_byte_unsigned(&ex).unwrap(),
        (0x001a_1b1c_1d1e_1f2a, 7)
    );
    // c is three bits, then five value bits.
    let cases: &[(u64, &[u8])] = &[
        (0, &[0x00]),
        (0x1f, &[0x1f]),
        (0x20, &[0x20, 0x20]),
        (0x1fff, &[0x3f, 0xff]),
        (0x2000, &[0x40, 0x20, 0x00]),
        (0x1f_ffff, &[0x5f, 0xff, 0xff]),
        (0x1fff_ffff, &[0x7f, 0xff, 0xff, 0xff]),
        (0x20_0000_0000, &[0xa0, 0x20, 0x00, 0x00, 0x00, 0x00]),
        (
            0x1fff_ffff_ffff_ffff,
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (v, bytes) in cases {
        let enc = var(|o| touch::write_eight_byte_unsigned(o, *v).unwrap());
        assert_eq!(&enc, bytes, "encode {v:#x}");
        assert_eq!(
            touch::read_eight_byte_unsigned(bytes).unwrap(),
            (*v, bytes.len())
        );
    }
    assert!(var_err(|o| touch::write_eight_byte_unsigned(
        o,
        0x2000_0000_0000_0000
    )));
}

#[test]
fn touch_ready_pdus_2_2_3_1_and_2_2_3_2() {
    // SC_READY: eventId 1, pduLength 14, protocolVersion V300, supportedFeatures 1.
    let octets = hex("01 00 0e 00 00 00 00 00 03 00 01 00 00 00");
    let want = Pdu::ScReady {
        protocol_version: 0x0003_0000,
        supported_features: Some(1),
    };
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // Without the optional field (V1.0.1): pduLength 10.
    let octets = hex("01 00 0a 00 00 00 01 00 01 00");
    let want = Pdu::ScReady {
        protocol_version: 0x0001_0001,
        supported_features: None,
    };
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // CS_READY: eventId 2, pduLength 16, flags 5, protocolVersion V200, maxTouchContacts 10.
    let octets = hex("02 00 10 00 00 00 05 00 00 00 00 00 02 00 0a 00");
    let want = Pdu::CsReady {
        flags: 5,
        protocol_version: 0x0002_0000,
        max_touch_contacts: 10,
    };
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn touch_suspend_resume_dismiss_2_2_3_4_to_2_2_3_6() {
    let want = Pdu::SuspendInput;
    assert_eq!(Pdu::decode(&hex("04 00 06 00 00 00")).unwrap(), want);
    assert_eq!(want.encode().unwrap(), hex("04 00 06 00 00 00"));
    let want = Pdu::ResumeInput;
    assert_eq!(Pdu::decode(&hex("05 00 06 00 00 00")).unwrap(), want);
    assert_eq!(want.encode().unwrap(), hex("05 00 06 00 00 00"));
    let want = Pdu::DismissHoveringTouchContact { contact_id: 0xfe };
    assert_eq!(Pdu::decode(&hex("06 00 07 00 00 00 fe")).unwrap(), want);
    assert_eq!(want.encode().unwrap(), hex("06 00 07 00 00 00 fe"));
    // pduLength MUST include the 6 header octets; a wrong one is refused.
    assert!(Pdu::decode(&hex("04 00 07 00 00 00")).is_err());
    assert!(Pdu::decode(&hex("06 00 06 00 00 00 fe")).is_err());
}

#[test]
fn touch_event_with_rect_and_pressure_2_2_3_3() {
    // header 03 00, pduLength 0x17; encodeTime 0x1a (1 byte); frameCount 1; frame: contactCount 1,
    // frameOffset 0; contact: id 2, fieldsPresent 5 (rect | pressure), x 100 = 40 64 (c = 1, s = 0),
    // y -50 = 60 32 (c = 1, s = 1, value 0x32), flags 0x19 (down | in range | in contact),
    // rect left -3 = 43, top -4 = 44, right 5, bottom 6, pressure 0x200 = 42 00.
    let octets = hex("03 00 17 00 00 00 1a 01 01 00 02 05 40 64 60 32 19 43 44 05 06 42 00");
    let want = Pdu::Touch(TouchEvent {
        encode_time: 0x1a,
        frames: vec![TouchFrame {
            frame_offset: 0,
            contacts: vec![TouchContact {
                contact_id: 2,
                x: 100,
                y: -50,
                contact_flags: 0x19,
                contact_rect: Some(ContactRect {
                    left: -3,
                    top: -4,
                    right: 5,
                    bottom: 6,
                }),
                orientation: None,
                pressure: Some(0x200),
            }],
        }],
    });
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn touch_event_with_orientation_two_frames_and_large_offset() {
    // encodeTime 0x1000 = 50 00 (c = 1), frameCount 2.
    // Frame 1: contactCount 1, frameOffset 0; contact id 1, fieldsPresent 2 (orientation), x 0, y 0,
    //   flags 0x1a (update | in range | in contact), orientation 359 = 0x167 = 41 67.
    // Frame 2: contactCount 0, frameOffset 0x20 = 20 20 (the eight-byte form).
    let octets = hex("03 00 15 00 00 00 50 00 02 01 00 01 02 00 00 1a 41 67 00 20 20");
    let want = Pdu::Touch(TouchEvent {
        encode_time: 0x1000,
        frames: vec![
            TouchFrame {
                frame_offset: 0,
                contacts: vec![TouchContact {
                    contact_id: 1,
                    x: 0,
                    y: 0,
                    contact_flags: 0x1a,
                    contact_rect: None,
                    orientation: Some(359),
                    pressure: None,
                }],
            },
            TouchFrame {
                frame_offset: 0x20,
                contacts: vec![],
            },
        ],
    });
    assert_eq!(octets.len(), 0x15);
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn touch_event_refuses_what_the_specification_forbids() {
    // The same valid event with contactFlags 0x19 decodes; with 0x03 (down | update) it does not.
    let ok = hex("03 00 0f 00 00 00 1a 01 01 00 02 00 00 00 19");
    assert!(Pdu::decode(&ok).is_ok());
    let bad_flags = hex("03 00 0f 00 00 00 1a 01 01 00 02 00 00 00 03");
    assert!(Pdu::decode(&bad_flags).is_err());
    // Orientation 360 (> 359) and pressure 1025 (> 1024).
    let orient = hex("03 00 11 00 00 00 1a 01 01 00 02 02 00 00 19 41 68");
    assert!(Pdu::decode(&orient).is_err());
    let orient_ok = hex("03 00 11 00 00 00 1a 01 01 00 02 02 00 00 19 41 67");
    assert!(Pdu::decode(&orient_ok).is_ok());
    let pressure_ok = hex("03 00 11 00 00 00 1a 01 01 00 02 04 00 00 19 44 00");
    assert!(Pdu::decode(&pressure_ok).is_ok());
    let pressure = hex("03 00 11 00 00 00 1a 01 01 00 02 04 00 00 19 44 01");
    assert!(Pdu::decode(&pressure).is_err());
    // fieldsPresent with a bit the table does not define (0x0008).
    let unknown = hex("03 00 0f 00 00 00 1a 01 01 00 02 08 00 00 19");
    assert!(Pdu::decode(&unknown).is_err());
    // pduLength must equal the data length.
    let wrong = hex("03 00 10 00 00 00 1a 01 01 00 02 00 00 00 19");
    assert!(Pdu::decode(&wrong).is_err());
    // An eventId the table does not list (7 is unassigned).
    assert!(Pdu::decode(&hex("07 00 06 00 00 00")).is_err());
}

#[test]
fn pen_event_with_every_optional_field_2_2_3_7() {
    // header 08 00, pduLength 0x18; encodeTime 0; frameCount 1; contactCount 1; frameOffset 500 = 21 f4;
    // contact: deviceId 0, fieldsPresent 0x1f, x 1, y 2, flags 0x1a, penFlags 5 (barrel | inverted),
    // pressure 1024 = 44 00, rotation 359 = 81 67, tiltX -90 = c0 5a, tiltY 45 = 2d.
    let octets = hex("08 00 18 00 00 00 00 01 01 21 f4 00 1f 01 02 1a 05 44 00 81 67 c0 5a 2d");
    let want = Pdu::Pen(PenEvent {
        encode_time: 0,
        frames: vec![PenFrame {
            frame_offset: 500,
            contacts: vec![PenContact {
                device_id: 0,
                x: 1,
                y: 2,
                contact_flags: 0x1a,
                pen_flags: Some(touch::PEN_FLAG_BARREL_PRESSED | touch::PEN_FLAG_INVERTED),
                pressure: Some(1024),
                rotation: Some(359),
                tilt_x: Some(-90),
                tilt_y: Some(45),
            }],
        }],
    });
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // Range checks: rotation 360, tilt 91 and tilt -91 are refused.
    let rot = hex("08 00 18 00 00 00 00 01 01 21 f4 00 1f 01 02 1a 05 44 00 81 68 c0 5a 2d");
    assert!(Pdu::decode(&rot).is_err());
    let tilt = hex("08 00 18 00 00 00 00 01 01 21 f4 00 1f 01 02 1a 05 44 00 81 67 c0 5b 2d");
    assert!(Pdu::decode(&tilt).is_err());
    let tilt_y = hex("08 00 19 00 00 00 00 01 01 21 f4 00 1f 01 02 1a 05 44 00 81 67 c0 5a c0 5b");
    assert!(Pdu::decode(&tilt_y).is_err());
}

#[test]
fn pen_event_with_only_the_flags_present_bit() {
    // fieldsPresent 0x01: penFlags only. deviceId 1, x -1 = 21, y 0, contactFlags 4 (up), penFlags 2.
    // body: encodeTime 05, frameCount 01, contactCount 01, frameOffset 00, then 01 01 21 00 04 02.
    let octets = hex("08 00 10 00 00 00 05 01 01 00 01 01 21 00 04 02");
    let want = Pdu::Pen(PenEvent {
        encode_time: 5,
        frames: vec![PenFrame {
            frame_offset: 0,
            contacts: vec![PenContact {
                device_id: 1,
                x: -1,
                y: 0,
                contact_flags: 4,
                pen_flags: Some(touch::PEN_FLAG_ERASER_PRESSED),
                pressure: None,
                rotation: None,
                tilt_x: None,
                tilt_y: None,
            }],
        }],
    });
    assert_eq!(Pdu::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

// =============================================================================================
// MS-RDPEWA (the HRESULT width is not re-litigated)
// =============================================================================================

#[test]
fn webauthn_command_values_and_channel_name_2_1_and_2_2_1() {
    assert_eq!(webauthn::CHANNEL_NAME, "WebAuthN_Channel");
    assert_eq!(webauthn::CTAPCBOR_CMD_MAKE_CREDENTIAL, 0x01);
    assert_eq!(webauthn::CTAPCBOR_CMD_GET_ASSERTION, 0x02);
    assert_eq!(Command::WebAuthn.value(), 5);
    assert_eq!(Command::Iuvpaa.value(), 6);
    assert_eq!(Command::CancelCurrentOperation.value(), 7);
    assert_eq!(Command::ApiVersion.value(), 8);
    assert_eq!(Command::GetCredential.value(), 9);
    assert_eq!(Command::GetAuthenticatorList.value(), 12);
    for (v, c) in [
        (5, Command::WebAuthn),
        (6, Command::Iuvpaa),
        (7, Command::CancelCurrentOperation),
        (8, Command::ApiVersion),
        (9, Command::GetCredential),
        (12, Command::GetAuthenticatorList),
    ] {
        assert_eq!(Command::from_value(v), c);
    }
    // 10 and 11 are not in the 2.2.1 table.
    assert_eq!(Command::from_value(10), Command::Other(10));
    assert_eq!(Command::from_value(11), Command::Other(11));
}

#[test]
fn webauthn_iuvpaa_request_dump_of_4_2_1() {
    // MS-RDPEWA 4.2.1: {"command": 6, "flags": 0, "timeout": 0, "transactionId": h'00 * 16'}.
    let octets = hex(
        "A4 67 63 6F 6D 6D 61 6E 64 06 65 66 6C 61 67 73 00 67 74 69 6D 65 6F 75 74 00 \
         6D 74 72 61 6E 73 61 63 74 69 6F 6E 49 64 50 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00",
    );
    let got = Request::decode(&octets).unwrap();
    assert_eq!(got.command, Command::Iuvpaa);
    assert_eq!(got.flags, Some(0));
    assert_eq!(got.timeout, Some(0));
    assert_eq!(got.request, None);
    assert_eq!(got.transaction_id, Some(vec![0; 16]));
    assert_eq!(got.extra.len(), 0);
    assert_eq!(got.encode(), octets);
}

#[test]
fn webauthn_cancel_request_dump_of_4_3_1() {
    // MS-RDPEWA 4.3.1: command 7 with the GUID in `request`, in the key order of the dump.
    let octets = hex(
        "A5 67 63 6F 6D 6D 61 6E 64 07 65 66 6C 61 67 73 00 67 74 69 6D 65 6F 75 74 00 \
         67 72 65 71 75 65 73 74 50 7F DF BD DF 00 00 00 00 00 00 00 00 00 00 00 00 \
         6D 74 72 61 6E 73 61 63 74 69 6F 6E 49 64 50 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00",
    );
    let got = Request::decode(&octets).unwrap();
    assert_eq!(got.command, Command::CancelCurrentOperation);
    let guid: [u8; 16] = hex("7F DF BD DF 00 00 00 00 00 00 00 00 00 00 00 00")
        .try_into()
        .unwrap();
    assert_eq!(got.cancel_guid().unwrap(), guid);
    assert_eq!(got.transaction_id, Some(vec![0; 16]));
    assert_eq!(got.encode(), octets);
}

#[test]
fn webauthn_request_with_a_ctap_payload_and_flags() {
    // Built from the 2.2.1 table: {"command": 5, "flags": 0x00400000 (CTAPCLT_UV_REQUIRED_FLAG),
    // "timeout": 60000, "request": h'02 a0'}; the first octet of `request` is the WebAuthn command
    // (0x02 get assertion) and the rest is the CTAP map, here the empty map a0.
    // 0x00400000 is a 4-byte CBOR unsigned: 1a 00 40 00 00. 60000 = 0xea60: 19 ea 60.
    let octets = hex(
        "A4 67 63 6F 6D 6D 61 6E 64 05 65 66 6C 61 67 73 1A 00 40 00 00 \
         67 74 69 6D 65 6F 75 74 19 EA 60 67 72 65 71 75 65 73 74 42 02 A0",
    );
    let got = Request::decode(&octets).unwrap();
    assert_eq!(got.command, Command::WebAuthn);
    assert_eq!(got.flags, Some(0x0040_0000));
    assert_eq!(got.timeout, Some(60000));
    let (cmd, payload) = got.web_authn_payload().unwrap();
    assert_eq!(cmd, webauthn::WebAuthnCommand::GetAssertion);
    assert_eq!(payload, [0xa0]);
    assert_eq!(got.encode(), octets);
    // Command byte 0x01 is MakeCredential; 0x03 is not defined.
    let mut mk = Request::new(Command::WebAuthn);
    mk.request = Some(vec![0x01, 0xa0]);
    assert_eq!(
        mk.web_authn_payload().unwrap().0,
        webauthn::WebAuthnCommand::MakeCredential
    );
    mk.request = Some(vec![0x03, 0xa0]);
    assert!(mk.web_authn_payload().is_err());
}

#[test]
fn webauthn_response_is_hresult_then_body_2_2_2() {
    // API version: HRESULT 0 then a 4-byte little-endian version (here 7).
    let octets = hex("00 00 00 00 07 00 00 00");
    let r = Response::decode(&octets).unwrap();
    assert_eq!(r.hresult, 0);
    assert_eq!(r.body_u32().unwrap(), 7);
    assert_eq!(r.encode(), octets);
    assert_eq!(Response::api_version(7).encode(), octets);
    // IUVPAA: a 4-byte Boolean little-endian, 1 for true and 0 for false.
    assert_eq!(
        Response::iuvpaa(true).encode(),
        hex("00 00 00 00 01 00 00 00")
    );
    assert_eq!(
        Response::iuvpaa(false).encode(),
        hex("00 00 00 00 00 00 00 00")
    );
    // Cancel: no additional bytes.
    assert_eq!(Response::empty().encode(), hex("00 00 00 00"));
}

#[test]
fn webauthn_cbor_heads_match_rfc_8949_appendix_a() {
    use webauthn::Value;
    let enc = |v: &Value| {
        let mut o = Vec::new();
        v.encode(&mut o);
        o
    };
    // (value, octets) from the RFC 8949 Appendix A table.
    let cases: Vec<(Value, Vec<u8>)> = vec![
        (Value::Unsigned(0), hex("00")),
        (Value::Unsigned(23), hex("17")),
        (Value::Unsigned(24), hex("18 18")),
        (Value::Unsigned(100), hex("18 64")),
        (Value::Unsigned(1000), hex("19 03 e8")),
        (Value::Unsigned(1_000_000), hex("1a 00 0f 42 40")),
        (
            Value::Unsigned(1_000_000_000_000),
            hex("1b 00 00 00 e8 d4 a5 10 00"),
        ),
        (Value::Unsigned(u64::MAX), hex("1b ff ff ff ff ff ff ff ff")),
        (Value::Negative(0), hex("20")),
        (Value::Negative(9), hex("29")),
        (Value::Negative(99), hex("38 63")),
        (Value::Negative(999), hex("39 03 e7")),
        (Value::Bool(false), hex("f4")),
        (Value::Bool(true), hex("f5")),
        (Value::Null, hex("f6")),
        (Value::Bytes(vec![]), hex("40")),
        (Value::Bytes(vec![1, 2, 3, 4]), hex("44 01 02 03 04")),
        (Value::Text(String::new()), hex("60")),
        (Value::Text("a".into()), hex("61 61")),
        (Value::Text("IETF".into()), hex("64 49 45 54 46")),
        (Value::Text("\u{fc}".into()), hex("62 c3 bc")),
        (Value::Array(vec![]), hex("80")),
        (
            Value::Array(vec![
                Value::Unsigned(1),
                Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)]),
                Value::Array(vec![Value::Unsigned(4), Value::Unsigned(5)]),
            ]),
            hex("83 01 82 02 03 82 04 05"),
        ),
        (Value::Map(vec![]), hex("a0")),
        (
            Value::Map(vec![
                (Value::Unsigned(1), Value::Unsigned(2)),
                (Value::Unsigned(3), Value::Unsigned(4)),
            ]),
            hex("a2 01 02 03 04"),
        ),
        (
            Value::Map(vec![
                (Value::Text("a".into()), Value::Unsigned(1)),
                (
                    Value::Text("b".into()),
                    Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)]),
                ),
            ]),
            hex("a2 61 61 01 61 62 82 02 03"),
        ),
    ];
    for (v, octets) in &cases {
        assert_eq!(&enc(v), octets, "encode {v:?}");
        assert_eq!(&Value::decode(octets).unwrap(), v, "decode {octets:02x?}");
    }
    // The 25-element array needs a one-octet length head: 98 19.
    let arr = Value::Array((1..=25).map(Value::Unsigned).collect());
    let octets = hex(
        "98 19 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 18 18 19",
    );
    assert_eq!(enc(&arr), octets);
    assert_eq!(Value::decode(&octets).unwrap(), arr);
}

// =============================================================================================
// MS-RDPEUSB
// =============================================================================================

#[test]
fn usb_ids_and_function_ids_match_2_2_1() {
    assert_eq!(usb::STREAM_ID_NONE, 0x0);
    assert_eq!(usb::STREAM_ID_PROXY, 0x1);
    assert_eq!(usb::STREAM_ID_STUB, 0x2);
    assert_eq!(usb::INTERFACE_DEVICE_SINK, 0x1);
    assert_eq!(usb::INTERFACE_CHANNEL_NOTIFY_SERVER, 0x2);
    assert_eq!(usb::INTERFACE_CHANNEL_NOTIFY_CLIENT, 0x3);
    assert_eq!(usb::MAX_INTERFACE_ID, 0x3fff_ffff);
    assert_eq!(usb::FN_RIM_EXCHANGE_CAPABILITY_REQUEST, 0x100);
    assert_eq!(usb::FN_CANCEL_REQUEST, 0x100);
    assert_eq!(usb::FN_REGISTER_REQUEST_CALLBACK, 0x101);
    assert_eq!(usb::FN_IO_CONTROL, 0x102);
    assert_eq!(usb::FN_INTERNAL_IO_CONTROL, 0x103);
    assert_eq!(usb::FN_QUERY_DEVICE_TEXT, 0x104);
    assert_eq!(usb::FN_TRANSFER_IN_REQUEST, 0x105);
    assert_eq!(usb::FN_TRANSFER_OUT_REQUEST, 0x106);
    assert_eq!(usb::FN_RETRACT_DEVICE, 0x107);
    assert_eq!(usb::FN_IOCONTROL_COMPLETION, 0x100);
    assert_eq!(usb::FN_URB_COMPLETION, 0x101);
    assert_eq!(usb::FN_URB_COMPLETION_NO_DATA, 0x102);
    assert_eq!(usb::FN_ADD_VIRTUAL_CHANNEL, 0x100);
    assert_eq!(usb::FN_ADD_DEVICE, 0x101);
    assert_eq!(usb::FN_CHANNEL_CREATED, 0x100);
    assert_eq!(usb::RIM_CAPABILITY_VERSION_01, 1);
    assert_eq!(usb::USB_DEVICE_CAPABILITIES_LEN, 28);
    assert_eq!(usb::USB_RETRACT_REASON_BLOCKED_BY_POLICY, 1);
    assert_eq!(usb::IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME, 0x0022_4000);
    assert_eq!(usb::URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER, 0x0009);
}

#[test]
fn usb_shared_header_packs_interface_and_mask_2_2_1() {
    // Interface in bits 0-29, mask in bits 30-31; function id present except in responses.
    let h = SharedHeader {
        interface_id: 0x3fff_ffff,
        mask: usb::STREAM_ID_STUB,
        message_id: 9,
        function_id: Some(0x105),
    };
    let mut out = Vec::new();
    h.encode_into(&mut out).unwrap();
    assert_eq!(out, hex("ff ff ff bf 09 00 00 00 05 01 00 00"));
    let (back, rest) = SharedHeader::decode(&out, true).unwrap();
    assert_eq!(back, h);
    assert_eq!(rest.len(), 0);
    // A response header has no function id: 8 octets.
    let r = SharedHeader {
        interface_id: 5,
        mask: usb::STREAM_ID_STUB,
        message_id: 1,
        function_id: None,
    };
    let mut out = Vec::new();
    r.encode_into(&mut out).unwrap();
    assert_eq!(out, hex("05 00 00 80 01 00 00 00"));
    // The mask is only two bits and 3 is not a defined value.
    assert!(SharedHeader::decode(&hex("05 00 00 c0 01 00 00 00"), false).is_err());
    let too_big = SharedHeader {
        interface_id: 0x4000_0000,
        mask: 0,
        message_id: 0,
        function_id: None,
    };
    assert!(too_big.encode_into(&mut Vec::new()).is_err());
}

#[test]
fn usb_capability_exchange_2_2_3() {
    // Request: interface 0, mask NONE, function 0x100, CapabilityValue 1.
    let octets = hex("00 00 00 00 11 00 00 00 00 01 00 00 01 00 00 00");
    let want = CapabilityRequest {
        message_id: 0x11,
        capability_value: 1,
    };
    assert_eq!(CapabilityRequest::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // Response: 8-octet header (no function id), CapabilityValue 1, Result 0.
    let octets = hex("00 00 00 00 11 00 00 00 01 00 00 00 00 00 00 00");
    let want = CapabilityResponse {
        interface_id: 0,
        message_id: 0x11,
        capability_value: 1,
        result: 0,
    };
    assert_eq!(CapabilityResponse::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn usb_channel_created_dumps_of_4_1_1() {
    // MS-RDPEUSB 4.1.1, server to client and client to server, byte for byte.
    let server = hex("02 00 00 40 00 00 00 00 00 01 00 00 01 00 00 00 00 00 00 00 00 00 00 00");
    let want = ChannelCreated {
        interface_id: 2,
        message_id: 0,
        major_version: 1,
        minor_version: 0,
        capabilities: 0,
    };
    assert_eq!(ChannelCreated::decode(&server).unwrap(), want);
    assert_eq!(want.encode().unwrap(), server);
    let client = hex("03 00 00 40 00 00 00 00 00 01 00 00 01 00 00 00 00 00 00 00 00 00 00 00");
    let want = ChannelCreated {
        interface_id: 3,
        ..want
    };
    assert_eq!(ChannelCreated::decode(&client).unwrap(), want);
    assert_eq!(want.encode().unwrap(), client);
    // Only 2 (server) and 3 (client) are interface ids a CHANNEL_CREATED may carry.
    let wrong = hex("04 00 00 40 00 00 00 00 00 01 00 00 01 00 00 00 00 00 00 00 00 00 00 00");
    assert!(ChannelCreated::decode(&wrong).is_err());
}

#[test]
fn usb_add_virtual_channel_and_add_device_2_2_4() {
    // ADD_VIRTUAL_CHANNEL: interface 1, mask PROXY, function 0x100, header only.
    let octets = hex("01 00 00 40 05 00 00 00 00 01 00 00");
    let want = AddVirtualChannel { message_id: 5 };
    assert_eq!(AddVirtualChannel::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // ADD_DEVICE: NumUsbDevice 1, UsbDevice 7, four counted strings (counts in UTF-16 units, the
    // terminating null included), then the 28-octet capabilities with CbSize 28.
    let mut octets = hex("01 00 00 40 06 00 00 00 01 01 00 00 01 00 00 00 07 00 00 00");
    octets.extend(hex("03 00 00 00 41 00 42 00 00 00")); // DeviceInstanceId "AB"
    octets.extend(hex("03 00 00 00 43 00 00 00 00 00")); // HardwareIds multisz "C\0\0"
    octets.extend(hex("00 00 00 00")); // CompatibilityIds absent
    octets.extend(hex("03 00 00 00 31 00 32 00 00 00")); // ContainerId "12"
    octets.extend(hex(
        "1c 00 00 00 02 00 00 00 00 05 00 00 00 02 00 00 00 00 00 00 01 00 00 00 20 00 00 00",
    ));
    let want = AddDevice {
        message_id: 6,
        usb_device: 7,
        device_instance_id: u16s("AB\0"),
        hardware_ids: u16s("C\0\0"),
        compatibility_ids: vec![],
        container_id: u16s("12\0"),
        capabilities: UsbDeviceCapabilities {
            usb_bus_interface_version: 2,
            usbdi_version: 0x500,
            supported_usb_version: 0x200,
            hcd_capabilities: 0,
            device_is_high_speed: 1,
            no_ack_isoch_write_jitter_buffer_size_in_ms: 32,
        },
    };
    assert_eq!(AddDevice::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // CbSize other than 28 is refused (2.2.11: MUST be 28).
    let mut bad = octets.clone();
    let at = bad.len() - 28;
    bad[at] = 0x1d;
    assert!(AddDevice::decode(&bad).is_err());
    // NumUsbDevice other than 1 is refused (2.2.4.2: MUST be 1).
    let mut bad = octets;
    bad[12] = 2;
    assert!(AddDevice::decode(&bad).is_err());
}

#[test]
fn usb_register_request_callback_2_2_6_2() {
    let octets = hex("07 00 00 40 08 00 00 00 01 01 00 00 01 00 00 00 09 00 00 00");
    let want = RegisterRequestCallback {
        interface_id: 7,
        message_id: 8,
        request_completion: Some(9),
    };
    assert_eq!(RegisterRequestCallback::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // NumRequestCompletion 0: RequestCompletion is absent.
    let octets = hex("07 00 00 40 08 00 00 00 01 01 00 00 00 00 00 00");
    let want = RegisterRequestCallback {
        interface_id: 7,
        message_id: 8,
        request_completion: None,
    };
    assert_eq!(RegisterRequestCallback::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn usb_io_control_and_internal_io_control_2_2_6_3_and_2_2_6_4() {
    // IO_CONTROL: IoControlCode, InputBufferSize, InputBuffer, OutputBufferSize, RequestId.
    let octets = hex(
        "07 00 00 40 0a 00 00 00 02 01 00 00 04 40 22 00 02 00 00 00 aa bb 10 00 00 00 42 00 00 00",
    );
    let want = IoControl {
        internal: false,
        interface_id: 7,
        message_id: 10,
        io_control_code: 0x0022_4004,
        input: vec![0xaa, 0xbb],
        output_buffer_size: 16,
        request_id: 0x42,
    };
    assert_eq!(IoControl::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // The 4.1.2 dump, INTERNAL_IO_CONTROL for the bus-time code, with no input.
    let dump =
        hex("00 00 00 40 00 00 00 00 03 01 00 00 00 40 22 00 00 00 00 00 04 00 00 00 00 00 00 00");
    let got = IoControl::decode(&dump).unwrap();
    assert!(got.internal);
    assert_eq!(got.io_control_code, 0x0022_4000);
    assert_eq!(got.input.len(), 0);
    assert_eq!(got.output_buffer_size, 4);
    assert_eq!(got.request_id, 0);
    assert_eq!(got.encode().unwrap(), dump);
    assert!(usb::is_query_bus_time(&got));
    // 4.1.3: the completion for it carries the frame number 0x1a5f4b53.
    let completion = hex(
        "00 00 00 40 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00 00 04 00 00 00 04 00 00 00 \
         53 4b 5f 1a",
    );
    let c = IoControlCompletion::decode(&completion).unwrap();
    assert_eq!(c.interface_id, 0);
    assert_eq!(c.request_id, 0);
    assert_eq!(c.hresult, 0);
    assert_eq!(c.information, 4);
    assert_eq!(c.output, hex("53 4b 5f 1a"));
    assert_eq!(c.encode().unwrap(), completion);
    assert_eq!(
        usb::parse_bus_time_output(&c.output).unwrap(),
        Some(0x1a5f_4b53)
    );
}

#[test]
fn usb_cancel_query_text_and_retract_2_2_6() {
    let octets = hex("07 00 00 40 0b 00 00 00 00 01 00 00 99 00 00 00");
    let want = CancelRequest {
        interface_id: 7,
        message_id: 0x0b,
        request_id: 0x99,
    };
    assert_eq!(CancelRequest::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // QUERY_DEVICE_TEXT: TextType then LocaleId.
    let octets = hex("07 00 00 40 0c 00 00 00 04 01 00 00 01 00 00 00 09 04 00 00");
    let want = QueryDeviceText {
        interface_id: 7,
        message_id: 0x0c,
        text_type: 1,
        locale_id: 0x409,
    };
    assert_eq!(QueryDeviceText::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // QUERY_DEVICE_TEXT_RSP: stub mask, no function id, cchDeviceDescription, text, HResult.
    let octets = hex("07 00 00 80 0c 00 00 00 03 00 00 00 48 00 69 00 00 00 00 00 00 00");
    let want = QueryDeviceTextResponse {
        interface_id: 7,
        message_id: 0x0c,
        description: u16s("Hi\0"),
        hresult: 0,
    };
    assert_eq!(QueryDeviceTextResponse::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
    // RETRACT_DEVICE: Reason 1 is UsbRetractReason_BlockedByPolicy.
    let octets = hex("07 00 00 40 0d 00 00 00 07 01 00 00 01 00 00 00");
    let want = RetractDevice {
        interface_id: 7,
        message_id: 0x0d,
        reason: 1,
    };
    assert_eq!(RetractDevice::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}

#[test]
fn usb_transfer_in_dump_of_4_1_4_and_a_transfer_out() {
    // MS-RDPEUSB 4.1.4: TRANSFER_IN_REQUEST, CbTsUrb 0x10, bulk transfer of 0x32 octets.
    let dump = hex(
        "00 00 00 40 00 00 00 00 05 01 00 00 10 00 00 00 10 00 09 00 02 00 00 00 02 00 ff ff \
         03 00 00 00 32 00 00 00",
    );
    let got = TransferRequest::decode(&dump).unwrap();
    assert_eq!(got.interface_id, 0);
    assert_eq!(got.message_id, 0);
    assert_eq!(got.out_data, None);
    assert_eq!(got.output_buffer_size, 0x32);
    assert_eq!(
        got.ts_urb,
        hex("10 00 09 00 02 00 00 00 02 00 ff ff 03 00 00 00")
    );
    assert_eq!(got.encode().unwrap(), dump);
    // The TS_URB inside it: Size 16, URB function 9, RequestId 2, NoAck clear, PipeHandle
    // 0xffff0002, TransferFlags 3.
    let h = TsUrbHeader::parse(&got.ts_urb).unwrap();
    assert_eq!(
        (h.size, h.urb_function, h.request_id, h.no_ack),
        (16, 9, 2, false)
    );
    let urb = TsUrb::decode_by_function(&got.ts_urb).unwrap();
    assert_eq!(
        urb.body,
        TsUrbBody::BulkOrInterruptTransfer {
            pipe_handle: 0xffff_0002,
            transfer_flags: 3,
        }
    );
    assert_eq!(urb.encode().unwrap(), got.ts_urb);
    // TRANSFER_OUT_REQUEST: function 0x106, the same TS_URB with RequestId 3, OutputBufferSize 4
    // and the four octets of data.
    let out = hex(
        "07 00 00 40 01 00 00 00 06 01 00 00 10 00 00 00 10 00 09 00 03 00 00 00 02 00 ff ff \
         02 00 00 00 04 00 00 00 de ad be ef",
    );
    let got = TransferRequest::decode(&out).unwrap();
    assert_eq!(got.interface_id, 7);
    assert_eq!(got.out_data, Some(hex("de ad be ef")));
    assert_eq!(got.output_buffer_size, 4);
    let h = TsUrbHeader::parse(&got.ts_urb).unwrap();
    assert_eq!((h.request_id, h.no_ack), (3, false));
    assert_eq!(got.encode().unwrap(), out);
    // 2.2.9.1.1: NoAck is the highest bit of the second word, RequestId the low 31 bits.
    let h = TsUrbHeader::parse(&hex("10 00 09 00 03 00 00 80")).unwrap();
    assert_eq!((h.request_id, h.no_ack), (3, true));
    let h = TsUrbHeader::parse(&hex("10 00 09 00 ff ff ff 7f")).unwrap();
    assert_eq!((h.request_id, h.no_ack), (0x7fff_ffff, false));
}

#[test]
fn usb_urb_completion_dump_of_4_1_5_and_the_no_data_form() {
    // MS-RDPEUSB 4.1.5, byte for byte: RequestId 2, an 8-octet TS_URB_RESULT whose padding is 9
    // (any value, ignored), HResult 0, 0x32 octets of output.
    let mut dump = hex(
        "00 00 00 40 00 00 00 00 01 01 00 00 02 00 00 00 08 00 00 00 08 00 09 00 00 00 00 00 \
         00 00 00 00 32 00 00 00",
    );
    let mut data = Vec::new();
    for i in 0u32..12 {
        data.extend(i.to_le_bytes());
    }
    data.extend([0, 0]);
    assert_eq!(data.len(), 0x32);
    dump.extend(&data);
    let got = UrbCompletion::decode(&dump).unwrap();
    assert_eq!(got.interface_id, 0);
    assert_eq!(got.request_id, 2);
    assert_eq!(got.ts_urb_result, hex("08 00 09 00 00 00 00 00"));
    assert_eq!(got.hresult, 0);
    assert_eq!(got.output_buffer_size, 0x32);
    assert_eq!(got.data, Some(data));
    assert_eq!(got.encode().unwrap(), dump);
    let h = TsUrbResultHeader::parse(&got.ts_urb_result).unwrap();
    assert_eq!((h.size, h.usbd_status), (8, 0));
    // The padding does not matter and the status is read from the second word.
    let h = TsUrbResultHeader::parse(&hex("08 00 ff ff 00 00 00 c0")).unwrap();
    assert_eq!((h.size, h.usbd_status), (8, 0xc000_0000));
    // URB_COMPLETION_NO_DATA: function 0x102, the same fields without the output buffer.
    let octets = hex(
        "07 00 00 40 03 00 00 00 02 01 00 00 05 00 00 00 08 00 00 00 08 00 00 00 00 00 00 00 \
         00 00 00 00 04 00 00 00",
    );
    let want = UrbCompletion {
        interface_id: 7,
        message_id: 3,
        request_id: 5,
        ts_urb_result: hex("08 00 00 00 00 00 00 00"),
        hresult: 0,
        data: None,
        output_buffer_size: 4,
    };
    assert_eq!(UrbCompletion::decode(&octets).unwrap(), want);
    assert_eq!(want.encode().unwrap(), octets);
}
