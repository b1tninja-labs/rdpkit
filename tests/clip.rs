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
    // Constructed: CB_LOCK_CLIPDATA (0x000a) is defined but not decoded here; 0x00ff is undefined.
    for bytes in [
        hex("0a 00 00 00 04 00 00 00 01 02 03 04"),
        hex("ff 00 12 34 02 00 00 00 aa bb"),
    ] {
        let pdu = ClipPdu::decode(&bytes, false).unwrap();
        assert!(matches!(pdu, ClipPdu::Opaque { .. }));
        assert_eq!(pdu.encode().unwrap(), bytes);
    }
}
