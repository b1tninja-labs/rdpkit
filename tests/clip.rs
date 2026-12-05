//! Row `rdp.clipboard`. The vectors are the annotated dumps in MS-RDPECLIP 4.1.1 to 4.1.6 and
//! 4.4.1 / 4.4.2; the short-name, opaque and error cases are constructed (marked below).

use rdpkit::Error;
use rdpkit::clip::{
    CB_CAN_LOCK_CLIPDATA, CB_FILECLIP_NO_FILE_PATHS, CB_STREAM_FILECLIP_ENABLED,
    CB_USE_LONG_FORMAT_NAMES, CapabilitySet, ClipCaps, ClipPdu, FormatList, LongFormatName,
    ResponseStatus, ShortFormatName,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// Decode, check the value, re-encode and require the identical octets.
fn round_trip(bytes: &[u8], long_names: bool, expected: &ClipPdu) {
    let pdu = ClipPdu::decode(bytes, long_names).unwrap();
    assert_eq!(&pdu, expected);
    assert_eq!(pdu.encode().unwrap(), bytes);
}

const CAPS_DUMP: &str = "07 00 00 00 10 00 00 00 01 00 00 00 01 00 0c 00 02 00 00 00 0e 00 00 00";

fn caps_value() -> ClipPdu {
    ClipPdu::Capabilities(ClipCaps {
        sets: vec![CapabilitySet::General {
            version: 2,
            general_flags: CB_USE_LONG_FORMAT_NAMES
                | CB_STREAM_FILECLIP_ENABLED
                | CB_FILECLIP_NO_FILE_PATHS,
        }],
    })
}

fn long_format_list() -> (Vec<u8>, ClipPdu) {
    // 4.1.5
    let bytes = hex("02 00 00 00 24 00 00 00 04 c0 00 00 4e 00 61 00
                     74 00 69 00 76 00 65 00 00 00 03 00 00 00 00 00
                     08 00 00 00 00 00 11 00 00 00 00 00");
    let name = |format_id, name: &str| LongFormatName {
        format_id,
        name: name.into(),
    };
    let value = ClipPdu::FormatList(FormatList::Long(vec![
        name(0xc004, "Native"),
        name(3, ""),
        name(8, ""),
        name(0x11, ""),
    ]));
    (bytes, value)
}

#[test]
fn format_list_and_data_exchange() {
    // 4.1.2 Monitor Ready, 4.1.1 server caps, 4.1.3 client caps.
    round_trip(
        &hex("01 00 00 00 00 00 00 00"),
        false,
        &ClipPdu::MonitorReady,
    );
    round_trip(&hex(CAPS_DUMP), false, &caps_value());
    let ClipPdu::Capabilities(caps) = ClipPdu::decode(&hex(CAPS_DUMP), false).unwrap() else {
        panic!("not capabilities");
    };
    assert_ne!(caps.general_flags() & CB_USE_LONG_FORMAT_NAMES, 0);
    assert_eq!(caps.general_flags() & CB_CAN_LOCK_CLIPDATA, 0);

    // 4.1.4 Temporary Directory: 520 octets, the dump's first 0x88 octets then zeros.
    let mut temp = hex("06 00 00 00 08 02 00 00
        43 00 3a 00 5c 00 44 00 4f 00 43 00 55 00 4d 00 45 00 7e 00 31 00 5c 00 45 00 4c 00 54 00 4f 00
        4e 00 53 00 7e 00 31 00 2e 00 4e 00 54 00 44 00 5c 00 4c 00 4f 00 43 00 41 00 4c 00 53 00 7e 00
        31 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 63 00 64 00 65 00 70 00 6f 00 74 00 73 00 6c 00 68 00
        72 00 64 00 70 00 5f 00 31 00 5c 00 5f 00 54 00 53 00 41 00 42 00 44 00 2e 00 74 00 6d 00 70 00");
    temp.resize(8 + 520, 0);
    round_trip(
        &temp,
        false,
        &ClipPdu::TempDirectory(
            // The annotation prints this lower case; the octets (0x43 ...) are upper case.
            "C:\\DOCUME~1\\ELTONS~1.NTD\\LOCALS~1\\Temp\\cdepotslhrdp_1\\_TSABD.tmp".into(),
        ),
    );

    // 4.1.5 Format List (long names), 4.1.6 Format List Response.
    let (list_bytes, list) = long_format_list();
    round_trip(&list_bytes, true, &list);
    round_trip(
        &hex("03 00 01 00 00 00 00 00"),
        false,
        &ClipPdu::FormatListResponse(ResponseStatus::Ok),
    );

    // 4.4.1 Format Data Request, 4.4.2 Format Data Response ("hello world" in UTF-16LE).
    round_trip(
        &hex("04 00 00 00 04 00 00 00 0d 00 00 00"),
        false,
        &ClipPdu::FormatDataRequest { format_id: 0x0d },
    );
    let response = hex("05 00 01 00 18 00 00 00 68 00 65 00 6c 00 6c 00
                        6f 00 20 00 77 00 6f 00 72 00 6c 00 64 00 00 00");
    round_trip(
        &response,
        false,
        &ClipPdu::FormatDataResponse {
            status: ResponseStatus::Ok,
            data: response[8..].to_vec(),
        },
    );
}

#[test]
fn short_format_names_constructed() {
    // Constructed, not a specification dump: one 36-octet entry, CB_ASCII_NAMES set.
    let mut name = [0u8; 32];
    name[..6].copy_from_slice(b"Native");
    let value = ClipPdu::FormatList(FormatList::Short {
        ascii: true,
        formats: vec![
            ShortFormatName {
                format_id: 0xc004,
                name,
            },
            ShortFormatName {
                format_id: 1,
                name: [0; 32],
            },
        ],
    });
    let bytes = value.encode().unwrap();
    assert_eq!(&bytes[..8], &hex("02 00 04 00 48 00 00 00")[..]);
    round_trip(&bytes, false, &value);
    // The same octets are not a long-names list when the flag says short-with-ASCII.
    assert!(ClipPdu::decode(&bytes, true).is_err());
}

#[test]
fn ignores_the_four_uncounted_trailing_octets() {
    // MS-RDPECLIP section 6 footnote 1 (review finding E1): Monitor Ready with four extra octets.
    let b = hex("01 00 00 00 00 00 00 00 de ad be ef");
    assert_eq!(ClipPdu::decode(&b, false), Ok(ClipPdu::MonitorReady));
    assert_eq!(
        ClipPdu::decode_counted(&b, false),
        Ok((ClipPdu::MonitorReady, 4))
    );
    // Format Data Request with a body, then four trailing octets.
    let b = hex("04 00 00 00 04 00 00 00 0d 00 00 00 00 00 00 00");
    assert_eq!(
        ClipPdu::decode_counted(&b, false),
        Ok((ClipPdu::FormatDataRequest { format_id: 0x0d }, 4))
    );
    // No trailing octets reports zero; any other excess is still refused.
    assert_eq!(
        ClipPdu::decode_counted(&hex("01 00 00 00 00 00 00 00"), false),
        Ok((ClipPdu::MonitorReady, 0))
    );
    assert_eq!(
        ClipPdu::decode(&hex("01 00 00 00 00 00 00 00 00 00 00 00 00"), false),
        Err(Error::Invalid("clipboard dataLen"))
    );
    // dataLen beyond the buffer stays Truncated even when four octets follow.
    assert_eq!(
        ClipPdu::decode(
            &hex("04 00 00 00 10 00 00 00 0d 00 00 00 00 00 00 00"),
            false
        ),
        Err(Error::Truncated)
    );
}

#[test]
fn temporary_directory_with_nul_is_refused() {
    // Review finding E6: a NUL would end the string early on the wire.
    assert_eq!(
        ClipPdu::TempDirectory("C:\\a\0b".into()).encode(),
        Err(Error::Invalid("temporary directory NUL"))
    );
}

#[test]
fn rejects_inconsistent_lengths() {
    // dataLen longer than the buffer, then shorter.
    assert_eq!(
        ClipPdu::decode(&hex("04 00 00 00 04 00 00 00 0d 00 00"), false),
        Err(Error::Truncated)
    );
    assert_eq!(
        ClipPdu::decode(&hex("01 00 00 00 00 00 00 00 00"), false),
        Err(Error::Invalid("clipboard dataLen"))
    );
    assert_eq!(ClipPdu::decode(&[1, 0, 0], false), Err(Error::Truncated));
    // A capability set longer than its PDU.
    assert_eq!(
        ClipPdu::decode(
            &hex("07 00 00 00 10 00 00 00 01 00 00 00 01 00 20 00 02 00 00 00 0e 00 00 00"),
            false
        ),
        Err(Error::Truncated)
    );
    // Long format name with no terminator.
    assert!(ClipPdu::decode(&hex("02 00 00 00 06 00 00 00 03 00 00 00 41 00"), true).is_err());
    // Short names not a multiple of 36.
    assert!(ClipPdu::decode(&hex("02 00 00 00 04 00 00 00 03 00 00 00"), false).is_err());
    // A response with neither flag.
    assert!(ClipPdu::decode(&hex("03 00 00 00 00 00 00 00"), false).is_err());
}

#[test]
fn unknown_and_unimplemented_types_are_opaque() {
    // Constructed: 0x000c and 0x00ff are not defined (this vector was CB_LOCK_CLIPDATA, 0x000a, until it got a typed variant).
    for bytes in [
        hex("0c 00 00 00 04 00 00 00 01 02 03 04"),
        hex("ff 00 12 34 02 00 00 00 aa bb"),
    ] {
        let pdu = ClipPdu::decode(&bytes, false).unwrap();
        assert!(matches!(pdu, ClipPdu::Opaque { .. }));
        assert_eq!(pdu.encode().unwrap(), bytes);
    }
}

// ---------------------------------------------------------------------------------------------
// Lock, Unlock, File Contents and the file list payloads. Vectors are the specification's dumps
// (4.3.1, 4.3.2, 4.4.3.1, 4.4.3.2, 4.4.4.1, 4.4.4.2, 4.5.1 to 4.5.4) unless marked DERIVED. Where
// a dump is mostly zeros it is spelled with `zeros(n)`, which stands for exactly the run of zero
// octets the dump prints.
// ---------------------------------------------------------------------------------------------

use rdpkit::clip::{
    CB_HUGE_FILE_SUPPORT_ENABLED, FD_ATTRIBUTES, FD_FILESIZE, FD_SHOWPROGRESSUI, FD_WRITESTIME,
    FILE_ATTRIBUTE_ARCHIVE, FILE_DESCRIPTOR_LEN, FileContentsOp, FileContentsRequest,
    FileDescriptor, FileList, PackedMetafile, PaletteEntry, decode_palette, encode_palette,
    file_size_from_response,
};

fn zeros(n: usize) -> String {
    "00 ".repeat(n)
}

#[test]
fn copy_sequence_4_2() {
    // 4.2.1: ten long format names (dataLen 0xe0); 4.2.2: the OK response.
    let bytes = hex("02 00 00 00 e0 00 00 00 8a c0 00 00 52 00 69 00
        63 00 68 00 20 00 54 00 65 00 78 00 74 00 20 00
        46 00 6f 00 72 00 6d 00 61 00 74 00 00 00 45 c1
        00 00 52 00 69 00 63 00 68 00 20 00 54 00 65 00
        78 00 74 00 20 00 46 00 6f 00 72 00 6d 00 61 00
        74 00 20 00 57 00 69 00 74 00 68 00 6f 00 75 00
        74 00 20 00 4f 00 62 00 6a 00 65 00 63 00 74 00
        73 00 00 00 43 c1 00 00 52 00 54 00 46 00 20 00
        41 00 73 00 20 00 54 00 65 00 78 00 74 00 00 00
        01 00 00 00 00 00 0d 00 00 00 00 00 04 c0 00 00
        4e 00 61 00 74 00 69 00 76 00 65 00 00 00 0e c0
        00 00 4f 00 62 00 6a 00 65 00 63 00 74 00 20 00
        44 00 65 00 73 00 63 00 72 00 69 00 70 00 74 00
        6f 00 72 00 00 00 03 00 00 00 00 00 10 00 00 00
        00 00 07 00 00 00 00 00");
    let pdu = ClipPdu::decode(&bytes, true).unwrap();
    let ClipPdu::FormatList(FormatList::Long(ref names)) = pdu else {
        panic!("not a long list");
    };
    let got: Vec<(u32, &str)> = names
        .iter()
        .map(|n| (n.format_id, n.name.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (49290, "Rich Text Format"),
            (49477, "Rich Text Format Without Objects"),
            (49475, "RTF As Text"),
            (1, ""),
            (13, ""),
            (49156, "Native"),
            (49166, "Object Descriptor"),
            (3, ""),
            (16, ""),
            (7, ""),
        ]
    );
    assert_eq!(pdu.encode().unwrap(), bytes);
    round_trip(
        &hex("03 00 01 00 00 00 00 00"),
        true,
        &ClipPdu::FormatListResponse(ResponseStatus::Ok),
    );
}

#[test]
fn lock_and_unlock_4_3() {
    // 4.3.1 and 4.3.2.
    round_trip(
        &hex("0a 00 00 00 04 00 00 00 08 00 00 00"),
        true,
        &ClipPdu::LockClipData { clip_data_id: 8 },
    );
    round_trip(
        &hex("0b 00 00 00 04 00 00 00 08 00 00 00"),
        true,
        &ClipPdu::UnlockClipData { clip_data_id: 8 },
    );
    // DERIVED: nonzero flags, and a body that is not 4 octets, are refused.
    assert!(ClipPdu::decode(&hex("0a 00 01 00 04 00 00 00 08 00 00 00"), true).is_err());
    assert!(ClipPdu::decode(&hex("0b 00 00 00 03 00 00 00 08 00 00"), true).is_err());
    assert!(ClipPdu::decode(&hex("0b 00 00 00 05 00 00 00 08 00 00 00 00"), true).is_err());
}

#[test]
fn file_contents_request_4_4_3() {
    // 4.4.3.1: size request.
    round_trip(
        &hex("08 00 00 00 18 00 00 00 02 00 00 00 01 00 00 00
              01 00 00 00 00 00 00 00 00 00 00 00 08 00 00 00"),
        true,
        &ClipPdu::FileContentsRequest(FileContentsRequest {
            stream_id: 2,
            index: 1,
            op: FileContentsOp::Size,
            clip_data_id: None,
        }),
    );
    // 4.4.3.2: range request, 0x00010000 octets from offset 0.
    round_trip(
        &hex("08 00 00 00 18 00 00 00 02 00 00 00 01 00 00 00
              02 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00"),
        true,
        &ClipPdu::FileContentsRequest(FileContentsRequest {
            stream_id: 2,
            index: 1,
            op: FileContentsOp::Range {
                offset: 0,
                length: 0x1_0000,
            },
            clip_data_id: None,
        }),
    );
}

#[test]
fn file_contents_request_field_order_derived() {
    // DERIVED: nPositionLow comes BEFORE nPositionHigh (2.2.5.3). Distinct halves, a negative
    // lindex and the optional clipDataId, so a swapped pair or a missing field is caught.
    let bytes = hex("08 00 00 00 1c 00 00 00
                     07 00 00 00  ff ff ff ff  02 00 00 00
                     78 56 34 12  cd ab 00 00  10 00 00 00
                     09 00 00 00");
    let want = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 7,
        index: -1,
        op: FileContentsOp::Range {
            offset: 0x0000_abcd_1234_5678,
            length: 16,
        },
        clip_data_id: Some(9),
    });
    round_trip(&bytes, true, &want);
}

#[test]
fn file_contents_request_rejects() {
    let base = |dw_flags: &str, low: &str, high: &str, cb: &str| {
        hex(&format!(
            "08 00 00 00 18 00 00 00 02 00 00 00 01 00 00 00 {dw_flags} {low} {high} {cb}"
        ))
    };
    // DERIVED: SIZE and RANGE together, neither, an unknown bit.
    for f in ["03 00 00 00", "00 00 00 00", "04 00 00 00"] {
        assert!(
            ClipPdu::decode(&base(f, "00 00 00 00", "00 00 00 00", "08 00 00 00"), true).is_err(),
            "{f}"
        );
    }
    // SIZE needs cbRequested 8 and both positions 0 (2.2.5.3).
    for (low, high, cb) in [
        ("00 00 00 00", "00 00 00 00", "04 00 00 00"),
        ("01 00 00 00", "00 00 00 00", "08 00 00 00"),
        ("00 00 00 00", "01 00 00 00", "08 00 00 00"),
    ] {
        assert!(ClipPdu::decode(&base("01 00 00 00", low, high, cb), true).is_err());
    }
    // Header flags must be 0; body 20 octets; header only.
    let mut v = base("01 00 00 00", "00 00 00 00", "00 00 00 00", "08 00 00 00");
    v[2] = 1;
    assert!(ClipPdu::decode(&v, true).is_err());
    assert!(
        ClipPdu::decode(
            &hex("08 00 00 00 14 00 00 00 02 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00"),
            true
        )
        .is_err()
    );
    assert!(ClipPdu::decode(&hex("08 00 00 00 00 00 00 00"), true).is_err());
}

#[test]
fn file_contents_response_4_4_4() {
    // 4.4.4.1: the size 0x2c as eight octets.
    let size = hex("09 00 01 00 0c 00 00 00 02 00 00 00 2c 00 00 00 00 00 00 00");
    let pdu = ClipPdu::decode(&size, true).unwrap();
    let ClipPdu::FileContentsResponse {
        status,
        stream_id,
        ref data,
    } = pdu
    else {
        panic!("not a file contents response");
    };
    assert_eq!((status, stream_id), (ResponseStatus::Ok, 2));
    assert_eq!(file_size_from_response(data), Ok(44));
    assert_eq!(pdu.encode().unwrap(), size);
    // 4.4.4.2: 44 octets of file data.
    let text = b"The quick brown fox jumps over the lazy dog.";
    let mut bytes = hex("09 00 01 00 30 00 00 00 02 00 00 00");
    bytes.extend_from_slice(text);
    round_trip(
        &bytes,
        true,
        &ClipPdu::FileContentsResponse {
            status: ResponseStatus::Ok,
            stream_id: 2,
            data: text.to_vec(),
        },
    );
    // DERIVED: a failure response with no data, no status flag, and no streamId at all.
    round_trip(
        &hex("09 00 02 00 04 00 00 00 05 00 00 00"),
        true,
        &ClipPdu::FileContentsResponse {
            status: ResponseStatus::Fail,
            stream_id: 5,
            data: vec![],
        },
    );
    assert!(ClipPdu::decode(&hex("09 00 00 00 04 00 00 00 05 00 00 00"), true).is_err());
    assert_eq!(
        ClipPdu::decode(&hex("09 00 01 00 02 00 00 00 05 00"), true),
        Err(Error::Truncated)
    );
    // A size response that is not eight octets is not a size.
    assert!(file_size_from_response(&[1, 2, 3, 4]).is_err());
    assert_eq!(
        file_size_from_response(&hex("ff ff ff ff 01 00 00 00")),
        Ok(0x1_ffff_ffff)
    );
}

fn descriptor(size_low: &str, name_hex: &str, name_octets: usize) -> String {
    // flags, reserved1, attributes, reserved2, lastWriteTime, fileSizeHigh, fileSizeLow, name.
    format!(
        "64 40 00 00 {} 20 00 00 00 {} 08 5d 30 2c f3 55 ca 01 00 00 00 00 {size_low} {name_hex} {}",
        zeros(32),
        zeros(16),
        zeros(520 - name_octets)
    )
}

fn file_list_dump() -> (Vec<u8>, ClipPdu) {
    // 4.5.4: dataLen 0x4a4 = 4 + 2 * 592, two descriptors.
    let d1 = descriptor(
        "2c 00 00 00",
        "46 00 69 00 6c 00 65 00 31 00 2e 00 74 00 78 00 74 00",
        18,
    );
    let d2 = descriptor(
        "0a 00 00 00",
        "46 00 69 00 6c 00 65 00 32 00 2e 00 74 00 78 00 74 00",
        18,
    );
    let bytes = hex(&format!("05 00 01 00 a4 04 00 00 02 00 00 00 {d1} {d2}"));
    assert_eq!(bytes.len(), 8 + 0x4a4);
    let file = |size, name: &str| FileDescriptor {
        flags: FD_ATTRIBUTES | FD_FILESIZE | FD_WRITESTIME | FD_SHOWPROGRESSUI,
        attributes: FILE_ATTRIBUTE_ARCHIVE,
        // The octets read 08 5d 30 2c f3 55 ca 01; the annotation prints ...5d09 (see notes).
        last_write_time: 0x01ca_55f3_2c30_5d08,
        size,
        name: name.into(),
    };
    let list = FileList {
        files: vec![file(44, "File1.txt"), file(10, "File2.txt")],
    };
    let value = ClipPdu::FormatDataResponse {
        status: ResponseStatus::Ok,
        data: list.encode().unwrap(),
    };
    (bytes, value)
}

#[test]
fn retrieving_a_file_list_4_5() {
    // 4.5.1: Format List advertising FileGroupDescriptorW (long names), 4.5.2, 4.5.3.
    let mut b = hex("02 00 00 00 2e 00 00 00 79 c0 00 00");
    for u in "FileGroupDescriptorW".encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b.extend_from_slice(&[0, 0]);
    round_trip(
        &b,
        true,
        &ClipPdu::FormatList(FormatList::Long(vec![LongFormatName {
            format_id: 0xc079,
            name: "FileGroupDescriptorW".into(),
        }])),
    );
    round_trip(
        &hex("03 00 01 00 00 00 00 00"),
        true,
        &ClipPdu::FormatListResponse(ResponseStatus::Ok),
    );
    round_trip(
        &hex("04 00 00 00 04 00 00 00 79 c0 00 00"),
        true,
        &ClipPdu::FormatDataRequest { format_id: 0xc079 },
    );
    // 4.5.4: the response, as a PDU and as a decoded packed file list.
    let (bytes, value) = file_list_dump();
    round_trip(&bytes, true, &value);
    let ClipPdu::FormatDataResponse { data, .. } = ClipPdu::decode(&bytes, true).unwrap() else {
        panic!()
    };
    let list = FileList::decode(&data).unwrap();
    assert_eq!(list.files.len(), 2);
    // fileSizeHigh precedes fileSizeLow: the dump has 00 00 00 00 then 2c 00 00 00.
    assert_eq!(list.files[0].size, 44);
    assert_eq!(list.files[1].size, 10);
    assert_eq!(list.files[0].name, "File1.txt");
    assert_eq!(list.files[0].last_write_time, 0x01ca_55f3_2c30_5d08);
    assert_eq!(list.encode().unwrap(), data);
}

#[test]
fn file_descriptor_size_halves_and_name_derived() {
    // DERIVED: high and low halves differ, so a swap changes the value; a name with a separator
    // is kept verbatim (never interpreted); reserved octets on receipt are ignored.
    let list = FileList {
        files: vec![FileDescriptor {
            flags: FD_FILESIZE,
            attributes: 0,
            last_write_time: 0x0102_0304_0506_0708,
            size: 0x0000_0003_0000_0002,
            name: "..\\x\\\u{e9}\u{1f600}.txt".into(),
        }],
    };
    let enc = list.encode().unwrap();
    assert_eq!(enc.len(), 4 + FILE_DESCRIPTOR_LEN);
    // lastWriteTime at 4 + 56 little-endian, then fileSizeHigh, fileSizeLow.
    assert_eq!(&enc[60..68], &hex("08 07 06 05 04 03 02 01")[..]);
    assert_eq!(&enc[68..72], &hex("03 00 00 00")[..]);
    assert_eq!(&enc[72..76], &hex("02 00 00 00")[..]);
    assert_eq!(FileList::decode(&enc).unwrap(), list);
    let mut dirty = enc.clone();
    dirty[4 + 4] = 0xff; // reserved1
    dirty[4 + 40] = 0xff; // reserved2
    assert_eq!(FileList::decode(&dirty).unwrap(), list);
}

#[test]
fn file_list_rejects_untrusted_shapes() {
    let (bytes, _) = file_list_dump();
    let data = &bytes[8..];
    // cItems larger than the data: refused before any allocation, even for u32::MAX.
    let mut big = data.to_vec();
    big[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(FileList::decode(&big).is_err());
    assert_eq!(FileList::decode(&hex("ff ff ff 7f")), Err(Error::Truncated));
    // cItems smaller than the data (an overlong list), one octet too many, one too few.
    let mut few = data.to_vec();
    few[0] = 1;
    assert!(FileList::decode(&few).is_err());
    let mut long = data.to_vec();
    long.push(0);
    assert!(FileList::decode(&long).is_err());
    assert_eq!(
        FileList::decode(&data[..data.len() - 1]),
        Err(Error::Truncated)
    );
    assert_eq!(FileList::decode(&[1, 0]), Err(Error::Truncated));
    assert_eq!(
        FileList::decode(&hex("00 00 00 00")),
        Ok(FileList::default())
    );
    // A name with no terminating null (all 260 units non-null), and an unpaired surrogate.
    let mut nonull = data.to_vec();
    for u in 0..260 {
        nonull[76 + 2 * u] = 0x41;
        nonull[76 + 2 * u + 1] = 0;
    }
    assert!(FileList::decode(&nonull).is_err());
    let mut surr = data.to_vec();
    surr[76] = 0x00;
    surr[77] = 0xd8;
    assert!(FileList::decode(&surr).is_err());
    // Encode refuses a 260-unit name (no room for the terminator) and an embedded null.
    let mk = |name: String| FileList {
        files: vec![FileDescriptor {
            flags: 0,
            attributes: 0,
            last_write_time: 0,
            size: 0,
            name,
        }],
    };
    assert_eq!(
        mk("a".repeat(260)).encode(),
        Err(Error::TooLong("file name"))
    );
    assert!(mk("a".repeat(259)).encode().is_ok());
    assert!(mk("a\0b".into()).encode().is_err());
}

#[test]
fn capability_gating() {
    let caps = |f| ClipCaps {
        sets: vec![CapabilitySet::General {
            version: 2,
            general_flags: f,
        }],
    };
    let lock = ClipPdu::LockClipData { clip_data_id: 1 };
    let size = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 1,
        index: 0,
        op: FileContentsOp::Size,
        clip_data_id: None,
    });
    let range = |offset| {
        ClipPdu::FileContentsRequest(FileContentsRequest {
            stream_id: 1,
            index: 0,
            op: FileContentsOp::Range { offset, length: 1 },
            clip_data_id: None,
        })
    };
    let none = ClipCaps::default(); // no General set: flags 0 (2.2.2.1.1.1)
    assert!(!none.allows(&lock) && !none.allows(&size));
    assert!(none.allows(&ClipPdu::MonitorReady));
    assert!(caps(CB_CAN_LOCK_CLIPDATA).allows(&lock));
    assert!(!caps(CB_CAN_LOCK_CLIPDATA).allows(&size));
    assert!(caps(CB_STREAM_FILECLIP_ENABLED).allows(&size));
    assert!(!caps(CB_STREAM_FILECLIP_ENABLED).allows(&lock));
    assert!(caps(CB_STREAM_FILECLIP_ENABLED).allows(&range(0x7fff_ffff)));
    assert!(!caps(CB_STREAM_FILECLIP_ENABLED).allows(&range(0x8000_0000)));
    assert!(
        caps(CB_STREAM_FILECLIP_ENABLED | CB_HUGE_FILE_SUPPORT_ENABLED).allows(&range(1 << 40))
    );
    assert!(caps(CB_FILECLIP_NO_FILE_PATHS).no_file_paths());
    // MS-RDPECLIP 2.2.5.3 and 3.1.5.4.6 say a request may carry `clipDataId` (the ID of an earlier
    // Lock) but not that it needs `CB_CAN_LOCK_CLIPDATA`, so the helper does not demand it. The
    // offset rule is on the combined 64-bit offset: nPositionHigh non-zero is above 2^31 too.
    let with_id = ClipPdu::FileContentsRequest(FileContentsRequest {
        stream_id: 1,
        index: 0,
        op: FileContentsOp::Size,
        clip_data_id: Some(7),
    });
    assert!(caps(CB_STREAM_FILECLIP_ENABLED).allows(&with_id));
    assert!(!caps(CB_STREAM_FILECLIP_ENABLED).allows(&range(1 << 32)));
}

#[test]
fn metafile_and_palette_payloads() {
    // 4.4.5 prefix of the metafile payload: MM_ANISOTROPIC, 556 x 423, then the metafile bytes.
    let head = hex("08 00 00 00 2c 02 00 00 a7 01 00 00 01 00 09 00 00 03");
    let mf = PackedMetafile::decode(&head).unwrap();
    assert_eq!((mf.mapping_mode, mf.x_ext, mf.y_ext), (8, 556, 423));
    assert_eq!(mf.data, hex("01 00 09 00 00 03"));
    assert_eq!(mf.encode(), head);
    assert_eq!(PackedMetafile::decode(&head[..11]), Err(Error::Truncated));
    // 4.4.6 prefix: entries 0 to 6 of the 216-colour palette (red, green, blue, extra).
    let pal =
        hex("00 00 00 00 33 00 00 00 66 00 00 00 99 00 00 00 cc 00 00 00 ff 00 00 00 00 33 00 00");
    let entries = decode_palette(&pal).unwrap();
    assert_eq!(entries.len(), 7);
    assert_eq!(
        entries[6],
        PaletteEntry {
            red: 0,
            green: 0x33,
            blue: 0,
            extra: 0
        }
    );
    assert_eq!(entries[5].red, 0xff);
    assert_eq!(encode_palette(&entries), pal);
    assert!(decode_palette(&pal[..5]).is_err());
}

#[test]
fn an_unknown_capability_set_keeps_its_data_on_the_wire() {
    // Mutation audit (clip.rs 748): the set type, the length (data plus the 4 octet header) and the data.
    let pdu = ClipPdu::Capabilities(ClipCaps {
        sets: vec![CapabilitySet::Unknown {
            set_type: 0x0077,
            data: vec![0xAA, 0xBB, 0xCC, 0xDD],
        }],
    });
    let bytes = pdu.encode().unwrap();
    assert_eq!(
        &bytes[bytes.len() - 8..],
        &[0x77, 0x00, 0x08, 0x00, 0xAA, 0xBB, 0xCC, 0xDD]
    );
    assert_eq!(ClipPdu::decode(&bytes, false).unwrap(), pdu);
}
