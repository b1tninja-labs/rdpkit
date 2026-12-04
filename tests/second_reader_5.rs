//! Second independent reading, part 5, 2026-12-04 (see `docs/notes/second-reader.md`).
//!
//! Written from the MS-RDPBCGR text read in the same session through `openspecs_read`, not from the
//! code or from the crate's own tests. Every expectation is a hand-written octet string or a
//! constant copied from a field table; each structure is decoded through the public API, its fields
//! are asserted, and it is encoded again and compared with the octets. Checked here:
//!
//! * `src/info.rs`: security headers 2.2.8.1.1.2.1 to 2.2.8.1.1.2.3, the Info Packet 2.2.1.11.1.1
//!   (flags, `CompressionTypeMask`, field order), the Extended Info Packet 2.2.1.11.1.1.1 with its
//!   optional tail, `TS_TIME_ZONE_INFORMATION` 2.2.1.11.1.1.1.1 and `TS_SYSTEMTIME` 2.2.1.11.1.1.1.1.1,
//!   `ARC_CS_PRIVATE_PACKET` 2.2.4.3, the licensing envelope 2.2.1.12 to 2.2.1.12.1.3.
//! * `src/input.rs`: slow-path 2.2.8.1.1.3.1 and 2.2.8.1.1.3.1.1.1 to .7, fast-path 2.2.8.1.2.2 to
//!   2.2.8.1.2.2.7, the Input Capability Set gates 2.2.7.1.6.
//! * `src/update.rs`: Synchronize 2.2.9.1.1.3.1.3, pointer updates 2.2.9.1.1.4.x and 2.2.9.1.2.1.x,
//!   Set Keyboard Indicators 2.2.8.2.1.1, and every row of the `errorInfo` table 2.2.5.1.1, both
//!   directions (each listed code has the right name and value, and no other value has a name).

use rdpkit::Error;
use rdpkit::info::{
    AF_INET, AF_INET6, ArcCsPrivate, BB_CERTIFICATE_BLOB, BB_CLIENT_MACHINE_NAME_BLOB,
    BB_CLIENT_USER_NAME_BLOB, BB_DATA_BLOB, BB_ENCRYPTED_DATA_BLOB, BB_ERROR_BLOB,
    BB_KEY_EXCHG_ALG_BLOB, BB_RANDOM_BLOB, BB_SCOPE_BLOB, ClientInfoPdu, DynamicDst,
    ERR_INVALID_CLIENT, ERR_INVALID_MAC, ERR_INVALID_MESSAGE_LEN, ERR_INVALID_PRODUCTID,
    ERR_INVALID_SCOPE, ERR_INVALID_SERVER_CERTIFICATE, ERR_NO_LICENSE, ERR_NO_LICENSE_SERVER,
    ERROR_ALERT, EXTENDED_ERROR_MSG_SUPPORTED, ExtendedInfo, FIPS_HEADER_LEN, HeaderForm,
    INFO_AUDIOCAPTURE, INFO_AUTOLOGON, INFO_COMPRESSION, INFO_COMPRESSION_TYPE_MASK,
    INFO_DISABLECTRLALTDEL, INFO_ENABLEWINDOWSKEY, INFO_FORCE_ENCRYPTED_CS_PDU,
    INFO_HIDEF_RAIL_SUPPORTED, INFO_LOGONERRORS, INFO_LOGONNOTIFY, INFO_MAXIMIZESHELL, INFO_MOUSE,
    INFO_MOUSE_HAS_WHEEL, INFO_NOAUDIOPLAYBACK, INFO_PASSWORD_IS_SC_PIN, INFO_RAIL,
    INFO_REMOTECONSOLEAUDIO, INFO_RESERVED1, INFO_RESERVED2, INFO_UNICODE, INFO_USING_SAVED_CREDS,
    INFO_VIDEO_DISABLE, InfoPacket, LICENSE_INFO, LICENSE_PREAMBLE_LEN, LICENSE_REQUEST,
    LICENSE_VERSION_MASK, LicenseBlob, LicenseErrorMessage, LicensePdu, Mac, NEW_LICENSE,
    NEW_LICENSE_REQUEST, PERF_DISABLE_CURSOR_SHADOW, PERF_DISABLE_CURSORSETTINGS,
    PERF_DISABLE_FULLWINDOWDRAG, PERF_DISABLE_MENUANIMATIONS, PERF_DISABLE_THEMING,
    PERF_DISABLE_WALLPAPER, PERF_ENABLE_DESKTOP_COMPOSITION, PERF_ENABLE_FONT_SMOOTHING,
    PLATFORM_CHALLENGE, PLATFORM_CHALLENGE_RESPONSE, PREAMBLE_VERSION_2_0, PREAMBLE_VERSION_3_0,
    Password, ReconnectCookie, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_ENCRYPT,
    SEC_EXCHANGE_PKT, SEC_FLAGSHI_VALID, SEC_HEARTBEAT, SEC_IGNORE_SEQNO, SEC_INFO_PKT,
    SEC_LICENSE_ENCRYPT, SEC_LICENSE_PKT, SEC_REDIRECTION_PKT, SEC_RESET_SEQNO,
    SEC_SECURE_CHECKSUM, SEC_TRANSPORT_REQ, SEC_TRANSPORT_RSP, ST_NO_TRANSITION,
    ST_RESEND_LAST_MESSAGE, ST_RESET_PHASE_TO_START, ST_TOTAL_ABORT, STATUS_VALID_CLIENT,
    SecurityHeader, SystemTime, TSFIPS_VERSION1, TimeZoneInformation, UPGRADE_LICENSE,
};
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KBDFLAGS_DOWN, KBDFLAGS_EXTENDED, KBDFLAGS_EXTENDED1,
    KBDFLAGS_RELEASE, KeyboardEvent, PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2, PTRFLAGS_BUTTON3,
    PTRFLAGS_DOWN, PTRFLAGS_HWHEEL, PTRFLAGS_MOVE, PTRFLAGS_WHEEL, PTRFLAGS_WHEEL_NEGATIVE,
    PTRXFLAGS_BUTTON1, PTRXFLAGS_BUTTON2, PTRXFLAGS_DOWN, PointerEvent, RELATIVE_MOUSE_MIN_VERSION,
    RelativePointerEvent, SlowPathEvent, TS_SYNC_CAPS_LOCK, TS_SYNC_KANA_LOCK, TS_SYNC_NUM_LOCK,
    TS_SYNC_SCROLL_LOCK, UnicodeKeyboardEvent, WHEEL_ROTATION_MASK, decode_fast_path_events,
    encode_fast_path_events,
};
use rdpkit::update::{
    ColorPointer, ErrorInfo, FASTPATH_UPDATETYPE_CACHED, FASTPATH_UPDATETYPE_COLOR,
    FASTPATH_UPDATETYPE_LARGE_POINTER, FASTPATH_UPDATETYPE_POINTER,
    FASTPATH_UPDATETYPE_PTR_DEFAULT, FASTPATH_UPDATETYPE_PTR_NULL,
    FASTPATH_UPDATETYPE_PTR_POSITION, FASTPATH_UPDATETYPE_SURFCMDS, LargePointer,
    MAX_LARGE_POINTER_DIM, MAX_POINTER_DIM, NewPointer, PDUTYPE2_POINTER, PDUTYPE2_SET_ERROR_INFO,
    PDUTYPE2_SET_KEYBOARD_INDICATORS, PDUTYPE2_UPDATE, Point, PointerUpdate, SYSPTR_DEFAULT,
    SYSPTR_NULL, SetKeyboardIndicators, SynchronizeUpdate, TS_PTRMSGTYPE_CACHED,
    TS_PTRMSGTYPE_COLOR, TS_PTRMSGTYPE_POINTER, TS_PTRMSGTYPE_POSITION, TS_PTRMSGTYPE_SYSTEM,
    UPDATETYPE_SYNCHRONIZE, and_mask_stride, xor_mask_stride,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// ASCII text as UTF-16LE octets, no terminator.
fn u16le(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

/// ASCII text as UTF-16LE octets with the two-octet null terminator.
fn u16z(s: &str) -> Vec<u8> {
    let mut v = u16le(s);
    v.extend_from_slice(&[0, 0]);
    v
}

/// A 32-character (64 octet) zero padded UTF-16LE name field.
fn name64(s: &str) -> Vec<u8> {
    let mut v = u16le(s);
    v.resize(64, 0);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ---------------------------------------------------------------------------------------------
// Constants copied from the field tables
// ---------------------------------------------------------------------------------------------

#[test]
fn info_packet_and_performance_flag_values_from_2_2_1_11_1_1_tables() {
    // 2.2.1.11.1.1 `flags` table.
    let flags: &[(u32, u32)] = &[
        (INFO_MOUSE, 0x0000_0001),
        (INFO_DISABLECTRLALTDEL, 0x0000_0002),
        (INFO_AUTOLOGON, 0x0000_0008),
        (INFO_UNICODE, 0x0000_0010),
        (INFO_MAXIMIZESHELL, 0x0000_0020),
        (INFO_LOGONNOTIFY, 0x0000_0040),
        (INFO_COMPRESSION, 0x0000_0080),
        (INFO_ENABLEWINDOWSKEY, 0x0000_0100),
        (INFO_COMPRESSION_TYPE_MASK, 0x0000_1E00),
        (INFO_REMOTECONSOLEAUDIO, 0x0000_2000),
        (INFO_FORCE_ENCRYPTED_CS_PDU, 0x0000_4000),
        (INFO_RAIL, 0x0000_8000),
        (INFO_LOGONERRORS, 0x0001_0000),
        (INFO_MOUSE_HAS_WHEEL, 0x0002_0000),
        (INFO_PASSWORD_IS_SC_PIN, 0x0004_0000),
        (INFO_NOAUDIOPLAYBACK, 0x0008_0000),
        (INFO_USING_SAVED_CREDS, 0x0010_0000),
        (INFO_AUDIOCAPTURE, 0x0020_0000),
        (INFO_VIDEO_DISABLE, 0x0040_0000),
        (INFO_RESERVED1, 0x0080_0000),
        (INFO_RESERVED2, 0x0100_0000),
        (INFO_HIDEF_RAIL_SUPPORTED, 0x0200_0000),
    ];
    for (got, want) in flags {
        assert_eq!(got, want, "INFO flag {want:#010x}");
    }
    // 2.2.1.11.1.1.1 `performanceFlags` table (PERF_RESERVED1 0x10 and PERF_RESERVED2 0x8000_0000 have
    // no constant; both are "SHOULD be ignored").
    let perf: &[(u32, u32)] = &[
        (PERF_DISABLE_WALLPAPER, 0x0000_0001),
        (PERF_DISABLE_FULLWINDOWDRAG, 0x0000_0002),
        (PERF_DISABLE_MENUANIMATIONS, 0x0000_0004),
        (PERF_DISABLE_THEMING, 0x0000_0008),
        (PERF_DISABLE_CURSOR_SHADOW, 0x0000_0020),
        (PERF_DISABLE_CURSORSETTINGS, 0x0000_0040),
        (PERF_ENABLE_FONT_SMOOTHING, 0x0000_0080),
        (PERF_ENABLE_DESKTOP_COMPOSITION, 0x0000_0100),
    ];
    for (got, want) in perf {
        assert_eq!(got, want, "PERF flag {want:#010x}");
    }
    assert_eq!(AF_INET, 0x0002);
    assert_eq!(AF_INET6, 0x0017);
}

#[test]
fn security_flag_values_from_2_2_8_1_1_2_1() {
    let flags: &[(u16, u16)] = &[
        (SEC_EXCHANGE_PKT, 0x0001),
        (SEC_TRANSPORT_REQ, 0x0002),
        (SEC_TRANSPORT_RSP, 0x0004),
        (SEC_ENCRYPT, 0x0008),
        (SEC_RESET_SEQNO, 0x0010),
        (SEC_IGNORE_SEQNO, 0x0020),
        (SEC_INFO_PKT, 0x0040),
        (SEC_LICENSE_PKT, 0x0080),
        (SEC_LICENSE_ENCRYPT, 0x0200),
        (SEC_REDIRECTION_PKT, 0x0400),
        (SEC_SECURE_CHECKSUM, 0x0800),
        (SEC_AUTODETECT_REQ, 0x1000),
        (SEC_AUTODETECT_RSP, 0x2000),
        (SEC_HEARTBEAT, 0x4000),
        (SEC_FLAGSHI_VALID, 0x8000),
    ];
    for (got, want) in flags {
        assert_eq!(got, want, "SEC flag {want:#06x}");
    }
    assert_eq!(FIPS_HEADER_LEN, 0x0010);
    assert_eq!(TSFIPS_VERSION1, 0x01);
}

#[test]
fn licensing_constants_from_2_2_1_12_1_1_to_2_2_1_12_1_3() {
    let bytes: &[(u8, u8)] = &[
        (LICENSE_REQUEST, 0x01),
        (PLATFORM_CHALLENGE, 0x02),
        (NEW_LICENSE, 0x03),
        (UPGRADE_LICENSE, 0x04),
        (LICENSE_INFO, 0x12),
        (NEW_LICENSE_REQUEST, 0x13),
        (PLATFORM_CHALLENGE_RESPONSE, 0x15),
        (ERROR_ALERT, 0xFF),
        (LICENSE_VERSION_MASK, 0x0F),
        (EXTENDED_ERROR_MSG_SUPPORTED, 0x80),
        (PREAMBLE_VERSION_2_0, 0x2),
        (PREAMBLE_VERSION_3_0, 0x3),
    ];
    for (got, want) in bytes {
        assert_eq!(got, want, "licensing byte {want:#04x}");
    }
    assert_eq!(LICENSE_PREAMBLE_LEN, 4);
    let blobs: &[(u16, u16)] = &[
        (BB_DATA_BLOB, 0x0001),
        (BB_RANDOM_BLOB, 0x0002),
        (BB_CERTIFICATE_BLOB, 0x0003),
        (BB_ERROR_BLOB, 0x0004),
        (BB_ENCRYPTED_DATA_BLOB, 0x0009),
        (BB_KEY_EXCHG_ALG_BLOB, 0x000D),
        (BB_SCOPE_BLOB, 0x000E),
        (BB_CLIENT_USER_NAME_BLOB, 0x000F),
        (BB_CLIENT_MACHINE_NAME_BLOB, 0x0010),
    ];
    for (got, want) in blobs {
        assert_eq!(got, want, "blob type {want:#06x}");
    }
    let words: &[(u32, u32)] = &[
        (ERR_INVALID_SERVER_CERTIFICATE, 0x01),
        (ERR_NO_LICENSE, 0x02),
        (ERR_INVALID_MAC, 0x03),
        (ERR_INVALID_SCOPE, 0x04),
        (ERR_NO_LICENSE_SERVER, 0x06),
        (STATUS_VALID_CLIENT, 0x07),
        (ERR_INVALID_CLIENT, 0x08),
        (ERR_INVALID_PRODUCTID, 0x0B),
        (ERR_INVALID_MESSAGE_LEN, 0x0C),
        (ST_TOTAL_ABORT, 0x01),
        (ST_NO_TRANSITION, 0x02),
        (ST_RESET_PHASE_TO_START, 0x03),
        (ST_RESEND_LAST_MESSAGE, 0x04),
    ];
    for (got, want) in words {
        assert_eq!(got, want, "licensing dword {want:#x}");
    }
}

// ---------------------------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------------------------

#[test]
fn security_header_three_forms_second_reading() {
    // 2.2.8.1.1.2.1: flags, flagsHi. SEC_FLAGSHI_VALID set, flagsHi 0x1234.
    let basic = hex("40 80 34 12");
    let (h, rest) = SecurityHeader::decode(&basic, HeaderForm::Basic).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(h.flags, 0x8040);
    assert_eq!(h.flags_hi, 0x1234);
    assert_eq!(h.mac, Mac::None);
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, basic);
    assert_eq!(h.encoded_len(), 4);

    // 2.2.8.1.1.2.2: flags, flagsHi, dataSignature (8). SEC_ENCRYPT.
    let sig = hex("a1 a2 a3 a4 a5 a6 a7 a8");
    let nonfips = cat(&[&hex("08 00 00 00"), &sig, &hex("de ad")]);
    let (h, rest) = SecurityHeader::decode(&nonfips, HeaderForm::NonFips).unwrap();
    assert_eq!(rest, &hex("de ad"));
    assert_eq!(h.flags, 0x0008);
    assert_eq!(
        h.mac,
        Mac::NonFips([0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8])
    );
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, nonfips[..12]);
    assert_eq!(h.encoded_len(), 12);

    // 2.2.8.1.1.2.3: flags, flagsHi, length = 0x0010, version = 1, padlen, dataSignature (8).
    let fips = cat(&[&hex("08 00 00 00  10 00  01  05"), &sig]);
    assert_eq!(fips.len(), 16);
    let (h, rest) = SecurityHeader::decode(&fips, HeaderForm::Fips).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(
        h.mac,
        Mac::Fips {
            version: 1,
            pad_len: 5,
            data_signature: [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8],
        }
    );
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, fips);
    assert_eq!(h.encoded_len(), 16);

    // "length MUST be set to 0x0010": 0x0011 is refused.
    let bad = cat(&[&hex("08 00 00 00  11 00  01  05"), &sig]);
    assert!(matches!(
        SecurityHeader::decode(&bad, HeaderForm::Fips),
        Err(Error::Invalid(_))
    ));
    // Cut short in each form.
    assert_eq!(
        SecurityHeader::decode(&basic[..3], HeaderForm::Basic).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        SecurityHeader::decode(&nonfips[..11], HeaderForm::NonFips).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        SecurityHeader::decode(&fips[..15], HeaderForm::Fips).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn security_header_form_selection_from_2_2_1_11_1_and_2_2_1_12() {
    // Not encrypted: Basic whatever the method. Encrypted: 40BIT 0x01, 128BIT 0x02, 56BIT 0x08 are
    // Non-FIPS; FIPS 0x10 is the FIPS header. ENCRYPTION_METHOD_NONE with SEC_ENCRYPT is no form.
    for m in [0u32, 1, 2, 8, 0x10] {
        assert_eq!(
            HeaderForm::select(m, SEC_INFO_PKT).unwrap(),
            HeaderForm::Basic
        );
    }
    for m in [0x01u32, 0x02, 0x08] {
        assert_eq!(
            HeaderForm::select(m, SEC_ENCRYPT | SEC_LICENSE_PKT).unwrap(),
            HeaderForm::NonFips
        );
    }
    assert_eq!(
        HeaderForm::select(0x10, SEC_ENCRYPT | SEC_INFO_PKT).unwrap(),
        HeaderForm::Fips
    );
    assert!(HeaderForm::select(0, SEC_ENCRYPT).is_err());
    assert!(HeaderForm::select(0x04, SEC_ENCRYPT).is_err());
}

// ---------------------------------------------------------------------------------------------
// Client Info PDU
// ---------------------------------------------------------------------------------------------

/// `TS_INFO_PACKET` up to and including `WorkingDir`, 2.2.1.11.1.1 field order.
fn info_wire_core() -> Vec<u8> {
    cat(&[
        &hex("09 04 00 00"), // CodePage 0x0409 (language identifier, INFO_UNICODE)
        // flags: MOUSE | AUTOLOGON | UNICODE | COMPRESSION | type 1 (<< 9) | LOGONERRORS | MOUSE_HAS_WHEEL
        &hex("99 02 03 00"),
        &hex("04 00"), // cbDomain (no terminator counted)
        &hex("06 00"), // cbUserName
        &hex("04 00"), // cbPassword
        &hex("00 00"), // cbAlternateShell
        &hex("00 00"), // cbWorkingDir
        &u16z("AB"),   // Domain
        &u16z("bob"),  // UserName
        &u16z("x1"),   // Password
        &u16z(""),     // AlternateShell
        &u16z(""),     // WorkingDir
    ])
}

#[test]
fn info_packet_without_extra_info_rdp_4_0_form() {
    let wire = info_wire_core();
    let p = InfoPacket::decode(&wire).unwrap();
    assert_eq!(p.code_page, 0x0409);
    assert_eq!(p.flags, 0x0003_0299);
    assert_eq!(
        p.flags,
        INFO_MOUSE
            | INFO_AUTOLOGON
            | INFO_UNICODE
            | INFO_COMPRESSION
            | 0x200
            | INFO_LOGONERRORS
            | INFO_MOUSE_HAS_WHEEL
    );
    // CompressionTypeMask 0x1E00 >> 9 is the package: 0 8K, 1 64K, 2 RDP6, 3 RDP61.
    assert_eq!(p.compression_type(), Some(1));
    assert_eq!(p.domain, "AB");
    assert_eq!(p.user_name, "bob");
    assert_eq!(p.password.expose(), "x1");
    assert_eq!(p.alternate_shell, "");
    assert_eq!(p.working_dir, "");
    assert!(p.extra.is_none());
    assert_eq!(p.encode().unwrap(), wire);
}

#[test]
fn info_packet_compression_type_values_follow_the_mask() {
    for (bits, want) in [(0x0000u32, 0u8), (0x0200, 1), (0x0400, 2), (0x0600, 3)] {
        let mut p = InfoPacket::decode(&info_wire_core()).unwrap();
        p.flags = (p.flags & !INFO_COMPRESSION_TYPE_MASK) | bits;
        assert_eq!(p.compression_type(), Some(want));
        p.flags &= !INFO_COMPRESSION;
        assert_eq!(
            p.compression_type(),
            None,
            "mask is valid only with INFO_COMPRESSION"
        );
    }
}

fn tz_wire() -> Vec<u8> {
    cat(&[
        &hex("2c 01 00 00"),                                     // Bias 300
        &name64("EST"),                                          // StandardName
        &hex("00 00 0a 00 06 00 05 00 03 00 3b 00 3a 00 e7 03"), // StandardDate
        &hex("00 00 00 00"),                                     // StandardBias 0
        &name64("EDT"),                                          // DaylightName
        &hex("00 00 03 00 00 00 02 00 02 00 00 00 00 00 00 00"), // DaylightDate
        &hex("c4 ff ff ff"),                                     // DaylightBias -60
    ])
}

fn ext_wire_full() -> Vec<u8> {
    cat(&[
        &hex("02 00"),                                           // clientAddressFamily AF_INET
        &hex("12 00"),       // cbClientAddress, terminator included
        &u16z("10.0.0.5"),   // clientAddress
        &hex("0a 00"),       // cbClientDir, terminator included
        &u16z("C:\\a"),      // clientDir
        &tz_wire(),          // clientTimeZone, 172 octets
        &hex("0d 0c 0b 0a"), // clientSessionId
        &hex("23 01 00 00"), // performanceFlags: WALLPAPER | FULLWINDOWDRAG | CURSOR_SHADOW | DESKTOP_COMPOSITION
        &hex("1c 00"),       // cbAutoReconnectCookie
        &hex("1c 00 00 00"), // ARC_CS_PRIVATE_PACKET.cbLen
        &hex("01 00 00 00"), // Version
        &hex("04 03 02 01"), // LogonId
        &hex("a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af"), // SecurityVerifier
        &hex("00 00"),       // reserved1
        &hex("00 00"),       // reserved2
        &hex("06 00"),       // cbDynamicDSTTimeZoneKeyName, no terminator
        &u16le("UTC"),       // dynamicDSTTimeZoneKeyName
        &hex("01 00"),       // dynamicDaylightTimeDisabled TRUE
    ])
}

#[test]
fn time_zone_information_is_172_octets_in_field_order() {
    let wire = tz_wire();
    assert_eq!(wire.len(), 172);
    // Through a whole Extended Info that stops after the time zone.
    let head = cat(&[
        &hex("02 00 12 00"),
        &u16z("10.0.0.5"),
        &hex("0a 00"),
        &u16z("C:\\a"),
    ]);
    let mut full = cat(&[&info_wire_core(), &head, &wire]);
    let p = InfoPacket::decode(&full).unwrap();
    let tz = p.extra.as_ref().unwrap().time_zone.as_ref().unwrap();
    assert_eq!(tz.bias, 300);
    assert_eq!(tz.standard_name, "EST");
    assert_eq!(
        tz.standard_date,
        SystemTime {
            year: 0,
            month: 10,
            day_of_week: 6,
            day: 5,
            hour: 3,
            minute: 59,
            second: 58,
            milliseconds: 999,
        }
    );
    assert_eq!(tz.standard_bias, 0);
    assert_eq!(tz.daylight_name, "EDT");
    assert_eq!(
        tz.daylight_date,
        SystemTime {
            year: 0,
            month: 3,
            day_of_week: 0,
            day: 2,
            hour: 2,
            minute: 0,
            second: 0,
            milliseconds: 0,
        }
    );
    assert_eq!(tz.daylight_bias, -60);
    assert_eq!(p.encode().unwrap(), full);
    // A time zone short by one octet is not a time zone.
    full.pop();
    assert!(InfoPacket::decode(&full).is_err());

    // All zero dates and names: "the client does not support daylight saving time".
    let zero = TimeZoneInformation::default();
    let mut ext = ExtendedInfo::new(AF_INET, "10.0.0.5", "C:\\a");
    ext.time_zone = Some(zero);
    let mut p = InfoPacket::decode(&info_wire_core()).unwrap();
    p.extra = Some(ext);
    let enc = p.encode().unwrap();
    let core = info_wire_core().len();
    assert_eq!(&enc[core + head.len()..], &vec![0u8; 172][..]);
    // A 33 unit name does not fit a 32 character field.
    let tz = TimeZoneInformation {
        standard_name: "x".repeat(33),
        ..TimeZoneInformation::default()
    };
    let mut ext = ExtendedInfo::new(AF_INET, "a", "b");
    ext.time_zone = Some(tz);
    p.extra = Some(ext);
    assert!(p.encode().is_err());
}

#[test]
fn extended_info_full_tail_second_reading() {
    let wire = cat(&[&info_wire_core(), &ext_wire_full()]);
    let p = InfoPacket::decode(&wire).unwrap();
    let e = p.extra.as_ref().unwrap();
    assert_eq!(e.address_family, 2);
    assert_eq!(e.client_address, "10.0.0.5");
    assert_eq!(e.client_dir, "C:\\a");
    assert!(e.time_zone.is_some());
    assert_eq!(e.client_session_id, Some(0x0a0b_0c0d));
    assert_eq!(e.performance_flags, Some(0x123));
    assert_eq!(
        e.performance_flags,
        Some(
            PERF_DISABLE_WALLPAPER
                | PERF_DISABLE_FULLWINDOWDRAG
                | PERF_DISABLE_CURSOR_SHADOW
                | PERF_ENABLE_DESKTOP_COMPOSITION
        )
    );
    assert_eq!(
        e.auto_reconnect,
        Some(ReconnectCookie::Present(ArcCsPrivate {
            version: 1,
            logon_id: 0x0102_0304,
            security_verifier: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf
            ],
        }))
    );
    assert_eq!(
        e.dynamic_dst,
        Some(DynamicDst {
            key_name: "UTC".into(),
            daylight_time_disabled: true,
        })
    );
    assert_eq!(p.encode().unwrap(), wire);
}

#[test]
fn extended_info_every_prefix_of_the_optional_tail_round_trips() {
    // "If this field is not present, then all of the subsequent fields MUST NOT be present":
    // the structure may end after clientDir, the time zone, the session id, the performance flags,
    // the cookie (here the cbAutoReconnectCookie = 0 form), or run to the end.
    let ext = ext_wire_full();
    let core = info_wire_core();
    let after_dir = 4 + 18 + 2 + 10;
    let after_tz = after_dir + 172;
    let after_sid = after_tz + 4;
    let after_perf = after_sid + 4;
    let after_cookie = after_perf + 2 + 28;
    for cut in [
        after_dir,
        after_tz,
        after_sid,
        after_perf,
        after_cookie,
        ext.len(),
    ] {
        let wire = cat(&[&core, &ext[..cut]]);
        let p = InfoPacket::decode(&wire).unwrap_or_else(|e| panic!("cut {cut}: {e:?}"));
        assert_eq!(p.encode().unwrap(), wire, "cut {cut}");
    }
    // cbAutoReconnectCookie = 0 and no cookie, then the Dynamic DST tail.
    let zero_cookie = cat(&[
        &core,
        &ext[..after_perf],
        &hex("00 00"),
        &hex("00 00 00 00 00 00"),
        &hex("00 00"),
    ]);
    let p = InfoPacket::decode(&zero_cookie).unwrap();
    let e = p.extra.unwrap();
    assert_eq!(e.auto_reconnect, Some(ReconnectCookie::Absent));
    assert_eq!(e.dynamic_dst.unwrap().key_name, "");
    // cbAutoReconnectCookie "MUST be set to zero or 0x001C".
    let bad = cat(&[&core, &ext[..after_perf], &hex("1d 00")]);
    assert!(InfoPacket::decode(&bad).is_err());
}

#[test]
fn extended_info_field_limits_from_the_text() {
    // clientAddress: 80 octets including the terminator at most; cbClientAddress counts the terminator.
    let mut p = InfoPacket::decode(&info_wire_core()).unwrap();
    p.extra = Some(ExtendedInfo::new(AF_INET6, &"a".repeat(39), "d"));
    assert!(
        p.encode().is_ok(),
        "39 characters and a terminator are 80 octets"
    );
    p.extra = Some(ExtendedInfo::new(AF_INET6, &"a".repeat(40), "d"));
    assert!(p.encode().is_err(), "82 octets exceed the 80 octet limit");
    // clientDir: 512 octets including the terminator.
    p.extra = Some(ExtendedInfo::new(AF_INET, "a", &"d".repeat(255)));
    assert!(p.encode().is_ok());
    p.extra = Some(ExtendedInfo::new(AF_INET, "a", &"d".repeat(256)));
    assert!(p.encode().is_err());
    // dynamicDSTTimeZoneKeyName: 254 octets, no terminator.
    let mut e = ExtendedInfo::new(AF_INET, "a", "d");
    e.time_zone = Some(TimeZoneInformation::default());
    e.client_session_id = Some(0);
    e.performance_flags = Some(0);
    e.auto_reconnect = Some(ReconnectCookie::Absent);
    e.dynamic_dst = Some(DynamicDst {
        key_name: "k".repeat(127),
        daylight_time_disabled: false,
    });
    p.extra = Some(e.clone());
    assert!(p.encode().is_ok());
    e.dynamic_dst = Some(DynamicDst {
        key_name: "k".repeat(128),
        daylight_time_disabled: false,
    });
    p.extra = Some(e);
    assert!(p.encode().is_err());
    // Info Packet strings: 512 octets including the terminator.
    let mut q = InfoPacket::decode(&info_wire_core()).unwrap();
    q.domain = "d".repeat(255);
    assert!(q.encode().is_ok());
    q.domain = "d".repeat(256);
    assert!(q.encode().is_err());
}

#[test]
fn info_packet_reserved_flags_and_ansi_form() {
    let mut p = InfoPacket::decode(&info_wire_core()).unwrap();
    // "MUST NOT be set": INFO_RESERVED1 0x0080_0000 and INFO_RESERVED2 0x0100_0000.
    for bit in [0x0080_0000u32, 0x0100_0000] {
        let mut q = p.clone();
        q.flags |= bit;
        assert!(q.encode().is_err(), "{bit:#x}");
    }
    // Without INFO_UNICODE the strings would be ANSI in the CodePage: not decoded here.
    let mut w = info_wire_core();
    w[4] &= !0x10;
    assert!(matches!(InfoPacket::decode(&w), Err(Error::Unsupported(_))));
    p.flags &= !INFO_UNICODE;
    assert!(p.encode().is_err());
}

#[test]
fn info_packet_password_stays_out_of_debug_output() {
    let mut p = InfoPacket::decode(&info_wire_core()).unwrap();
    p.password = Password::new("s3cr3t-value");
    let shown = format!("{p:?}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
    let c = ArcCsPrivate {
        version: 1,
        logon_id: 7,
        security_verifier: [0x5a; 16],
    };
    let shown = format!("{c:?}");
    assert!(!shown.contains("90") && !shown.contains("5a"), "{shown}");
}

#[test]
fn client_info_pdu_envelope_second_reading() {
    // 2.2.1.11.1: securityHeader (SEC_INFO_PKT, Basic form) then the Info Packet.
    let wire = cat(&[&hex("40 00 00 00"), &info_wire_core()]);
    let pdu = ClientInfoPdu::decode(&wire, HeaderForm::Basic).unwrap();
    assert_eq!(pdu.header.flags, 0x0040);
    assert_eq!(pdu.info.user_name, "bob");
    assert_eq!(pdu.encode().unwrap(), wire);
    // SEC_ENCRYPT set: the plaintext decoder must not pretend to read ciphertext.
    let enc = cat(&[&hex("48 00 00 00"), &info_wire_core()]);
    assert!(matches!(
        ClientInfoPdu::decode(&enc, HeaderForm::Basic),
        Err(Error::Unsupported(_))
    ));
    // "The flags field of the security header MUST contain the SEC_INFO_PKT flag".
    let missing = cat(&[&hex("00 00 00 00"), &info_wire_core()]);
    assert!(ClientInfoPdu::decode(&missing, HeaderForm::Basic).is_err());
    let mut bad = pdu.clone();
    bad.header.flags = SEC_LICENSE_PKT;
    assert!(bad.encode().is_err());
}

// ---------------------------------------------------------------------------------------------
// Licensing envelope
// ---------------------------------------------------------------------------------------------

#[test]
fn license_error_valid_client_pdu_2_2_1_12_1() {
    // preamble: bMsgType ERROR_ALERT, flags (EXTENDED_ERROR_MSG_SUPPORTED | version 3), wMsgSize 16;
    // dwErrorCode STATUS_VALID_CLIENT, dwStateTransition ST_NO_TRANSITION, bbErrorInfo
    // { wBlobType BB_ERROR_BLOB, wBlobLen 0 }.
    let wire = hex("ff 83 10 00  07 00 00 00  02 00 00 00  04 00 00 00");
    let (pdu, rest) = LicensePdu::decode(&wire).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(pdu.msg_type, 0xFF);
    assert_eq!(pdu.flags, 0x83);
    assert_eq!(pdu.flags & 0x0F, 3);
    assert_eq!(pdu.flags & 0x80, 0x80);
    let m = pdu.error_message().unwrap();
    assert_eq!(m.error_code, 7);
    assert_eq!(m.state_transition, 2);
    assert_eq!(m.error_info.blob_type, 4);
    assert_eq!(m.error_info.data.len(), 0);
    assert_eq!(pdu.encode().unwrap(), wire);

    // The crate's own valid-client message in the version 3.0 preamble, without the extended flag.
    let built = LicensePdu::from_error(&LicenseErrorMessage::valid_client()).unwrap();
    assert_eq!(
        built.encode().unwrap(),
        hex("ff 03 10 00  07 00 00 00  02 00 00 00  04 00 00 00")
    );

    // A decrypted packet may carry padding after wMsgSize; it is returned, not parsed.
    let mut padded = wire.clone();
    padded.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    let (p2, rest) = LicensePdu::decode(&padded).unwrap();
    assert_eq!(rest, &[0xaa, 0xbb, 0xcc]);
    assert_eq!(p2, pdu);
}

#[test]
fn license_error_with_blob_and_size_checks() {
    // dwErrorCode ERR_INVALID_SCOPE (4), ST_TOTAL_ABORT (1), blob BB_ERROR_BLOB with 3 octets;
    // wMsgSize = 4 + 4 + 4 + 4 + 3 = 19.
    let wire = hex("ff 03 13 00  04 00 00 00  01 00 00 00  04 00 03 00  aa bb cc");
    let (pdu, rest) = LicensePdu::decode(&wire).unwrap();
    assert_eq!(rest.len(), 0);
    let m = pdu.error_message().unwrap();
    assert_eq!(m.error_code, ERR_INVALID_SCOPE);
    assert_eq!(m.state_transition, ST_TOTAL_ABORT);
    assert_eq!(
        m.error_info,
        LicenseBlob {
            blob_type: BB_ERROR_BLOB,
            data: vec![0xaa, 0xbb, 0xcc]
        }
    );
    assert_eq!(pdu.encode().unwrap(), wire);

    // bbErrorInfo "MUST contain a BLOB of type BB_ERROR_BLOB": another type with data is refused.
    let other = hex("ff 03 13 00  04 00 00 00  01 00 00 00  01 00 03 00  aa bb cc");
    let (pdu, _) = LicensePdu::decode(&other).unwrap();
    assert!(pdu.error_message().is_err());
    // With wBlobLen 0 "the contents of wBlobType SHOULD be ignored".
    let empty = hex("ff 03 10 00  04 00 00 00  01 00 00 00  09 00 00 00");
    let (pdu, _) = LicensePdu::decode(&empty).unwrap();
    assert!(pdu.error_message().is_ok());
    // wMsgSize counts the preamble: below 4 is nonsense, above the buffer is a truncation.
    assert!(matches!(
        LicensePdu::decode(&hex("ff 03 03 00")),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        LicensePdu::decode(&wire[..18]).unwrap_err(),
        Error::Truncated
    );
    // Another message type is opaque and carries its octets verbatim.
    let req = hex("01 03 08 00  de ad be ef");
    let (pdu, _) = LicensePdu::decode(&req).unwrap();
    assert_eq!(pdu.msg_type, LICENSE_REQUEST);
    assert_eq!(pdu.body, hex("de ad be ef"));
    assert!(pdu.error_message().is_err());
    assert_eq!(pdu.encode().unwrap(), req);
}

// ---------------------------------------------------------------------------------------------
// Slow-path input
// ---------------------------------------------------------------------------------------------

#[test]
fn input_flag_values_from_the_field_tables() {
    let words: &[(u16, u16)] = &[
        (KBDFLAGS_EXTENDED, 0x0100),
        (KBDFLAGS_EXTENDED1, 0x0200),
        (KBDFLAGS_DOWN, 0x4000),
        (KBDFLAGS_RELEASE, 0x8000),
        (PTRFLAGS_HWHEEL, 0x0400),
        (PTRFLAGS_WHEEL, 0x0200),
        (PTRFLAGS_WHEEL_NEGATIVE, 0x0100),
        (WHEEL_ROTATION_MASK, 0x01FF),
        (PTRFLAGS_MOVE, 0x0800),
        (PTRFLAGS_DOWN, 0x8000),
        (PTRFLAGS_BUTTON1, 0x1000),
        (PTRFLAGS_BUTTON2, 0x2000),
        (PTRFLAGS_BUTTON3, 0x4000),
        (PTRXFLAGS_DOWN, 0x8000),
        (PTRXFLAGS_BUTTON1, 0x0001),
        (PTRXFLAGS_BUTTON2, 0x0002),
    ];
    for (got, want) in words {
        assert_eq!(got, want, "pointer or keyboard flag {want:#06x}");
    }
    let sync: &[(u32, u32)] = &[
        (TS_SYNC_SCROLL_LOCK, 1),
        (TS_SYNC_NUM_LOCK, 2),
        (TS_SYNC_CAPS_LOCK, 4),
        (TS_SYNC_KANA_LOCK, 8),
    ];
    for (got, want) in sync {
        assert_eq!(got, want);
    }
    for (got, want) in [
        (rdpkit::input::FASTPATH_INPUT_KBDFLAGS_RELEASE, 0x01u8),
        (rdpkit::input::FASTPATH_INPUT_KBDFLAGS_EXTENDED, 0x02),
        (rdpkit::input::FASTPATH_INPUT_KBDFLAGS_EXTENDED1, 0x04),
        (rdpkit::input::FASTPATH_INPUT_SYNC_SCROLL_LOCK, 0x01),
        (rdpkit::input::FASTPATH_INPUT_SYNC_NUM_LOCK, 0x02),
        (rdpkit::input::FASTPATH_INPUT_SYNC_CAPS_LOCK, 0x04),
        (rdpkit::input::FASTPATH_INPUT_SYNC_KANA_LOCK, 0x08),
    ] {
        assert_eq!(got, want);
    }
    // 2.2.7.1.6: relative mouse is honoured from Client Core Data version 0x0008_0011.
    assert_eq!(RELATIVE_MOUSE_MIN_VERSION, 0x0008_0011);
}

fn slow_events_wire() -> Vec<u8> {
    cat(&[
        &hex("07 00 00 00"), // numEvents 7, pad2Octets
        // eventTime, messageType INPUT_EVENT_SYNC 0x0000, pad2Octets, toggleFlags NUM | KANA
        &hex("04 03 02 01  00 00  00 00  0a 00 00 00"),
        // INPUT_EVENT_SCANCODE 0x0004, keyboardFlags EXTENDED | RELEASE, keyCode 0x4d, pad2Octets
        &hex("44 33 22 11  04 00  00 81  4d 00  00 00"),
        // INPUT_EVENT_UNICODE 0x0005, RELEASE, U+20AC, pad
        &hex("05 00 00 00  05 00  00 80  ac 20  00 00"),
        // INPUT_EVENT_MOUSE 0x8001, MOVE | BUTTON1 | DOWN, x 0x0102, y 0x0304
        &hex("06 00 00 00  01 80  00 98  02 01  04 03"),
        // INPUT_EVENT_MOUSEX 0x8002, DOWN | XBUTTON2, x 0x00ff, y 0x0100
        &hex("07 00 00 00  02 80  02 80  ff 00  00 01"),
        // INPUT_EVENT_MOUSE, WHEEL | NEGATIVE | rotation 0x088 (-120 in nine bits is 0x188)
        &hex("08 00 00 00  01 80  88 03  00 00  00 00"),
        // INPUT_EVENT_MOUSEREL 0x8004, MOVE | XBUTTON2, xDelta -5, yDelta 300
        &hex("09 00 00 00  04 80  02 08  fb ff  2c 01"),
    ])
}

#[test]
fn slow_path_input_event_list_second_reading() {
    let wire = slow_events_wire();
    assert_eq!(wire.len(), 4 + 7 * 12);
    let pdu = InputPduData::decode(&wire).unwrap();
    let want = [
        SlowPathEvent {
            event_time: 0x0102_0304,
            event: InputEvent::Sync(0x0a),
        },
        SlowPathEvent {
            event_time: 0x1122_3344,
            event: InputEvent::Scancode(KeyboardEvent {
                flags: 0x8100,
                key_code: 0x4d,
            }),
        },
        SlowPathEvent {
            event_time: 5,
            event: InputEvent::Unicode(UnicodeKeyboardEvent {
                flags: 0x8000,
                unicode_code: 0x20ac,
            }),
        },
        SlowPathEvent {
            event_time: 6,
            event: InputEvent::Mouse(PointerEvent {
                flags: 0x9800,
                x: 0x0102,
                y: 0x0304,
            }),
        },
        SlowPathEvent {
            event_time: 7,
            event: InputEvent::MouseX(PointerEvent {
                flags: 0x8002,
                x: 0x00ff,
                y: 0x0100,
            }),
        },
        SlowPathEvent {
            event_time: 8,
            event: InputEvent::Mouse(PointerEvent {
                flags: 0x0388,
                x: 0,
                y: 0,
            }),
        },
        SlowPathEvent {
            event_time: 9,
            event: InputEvent::MouseRelative(RelativePointerEvent {
                flags: 0x0802,
                x_delta: -5,
                y_delta: 300,
            }),
        },
    ];
    assert_eq!(pdu.events, want);
    assert_eq!(pdu.encode().unwrap(), wire);
    // The wheel flags the crate exports compose to the octets above.
    assert_eq!(PTRFLAGS_WHEEL | PTRFLAGS_WHEEL_NEGATIVE | 0x088, 0x0388);
    assert_eq!(PTRFLAGS_MOVE | PTRFLAGS_BUTTON1 | PTRFLAGS_DOWN, 0x9800);
    assert_eq!(0x188 & WHEEL_ROTATION_MASK, 0x188);
}

#[test]
fn slow_path_padding_is_ignored_and_framing_is_checked() {
    // "pad2Octets ... Values in this field MUST be ignored": junk in every pad decodes, and encodes
    // back as zeros.
    let wire = hex("02 00 ee ee
         01 00 00 00  00 00  ff ff  04 00 00 00
         02 00 00 00  04 00  00 00  1e 00  ee ee");
    let pdu = InputPduData::decode(&wire).unwrap();
    assert_eq!(pdu.events[0].event, InputEvent::Sync(4));
    assert_eq!(
        pdu.events[1].event,
        InputEvent::Scancode(KeyboardEvent {
            flags: 0,
            key_code: 0x1e
        })
    );
    let canon = hex("02 00 00 00
         01 00 00 00  00 00  00 00  04 00 00 00
         02 00 00 00  04 00  00 00  1e 00  00 00");
    assert_eq!(pdu.encode().unwrap(), canon);
    // Count against length.
    assert_eq!(
        InputPduData::decode(&wire[..wire.len() - 1]).unwrap_err(),
        Error::Truncated
    );
    let mut longer = wire.clone();
    longer.push(0);
    assert!(matches!(
        InputPduData::decode(&longer),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        InputPduData::decode(&hex("01 00 00")).unwrap_err(),
        Error::Truncated
    );
    // INPUT_EVENT_UNUSED 0x0002 is a defined type the crate does not decode; 0x0003 is undefined.
    let unused = hex("01 00 00 00  00 00 00 00  02 00  00 00 00 00 00 00");
    assert!(matches!(
        InputPduData::decode(&unused),
        Err(Error::Unsupported(_))
    ));
    let unknown = hex("01 00 00 00  00 00 00 00  03 00  00 00 00 00 00 00");
    assert!(matches!(
        InputPduData::decode(&unknown),
        Err(Error::Invalid(_))
    ));
    // Empty list.
    assert_eq!(
        InputPduData::decode(&hex("00 00 00 00"))
            .unwrap()
            .events
            .len(),
        0
    );
}

#[test]
fn relative_mouse_flag_rules_2_2_8_1_1_3_1_1_7() {
    let ev = |flags: u16| {
        hex("01 00 00 00  00 00 00 00  04 80")
            .into_iter()
            .chain(flags.to_le_bytes())
            .chain([1, 0, 2, 0])
            .collect::<Vec<u8>>()
    };
    // Defined: MOVE, DOWN, BUTTON1 to 3, XBUTTON1, XBUTTON2.
    for ok in [
        0x0800u16, 0x9000, 0xa000, 0xc000, 0x8001, 0x8002, 0x1000, 0x0001, 0x0002, 0x0000,
    ] {
        let pdu = InputPduData::decode(&ev(ok)).unwrap_or_else(|e| panic!("{ok:#06x}: {e:?}"));
        assert_eq!(pdu.encode().unwrap(), ev(ok));
    }
    // PTRFLAGS_DOWN "at least one of these flags MUST be set"; wheel flags are not defined for it.
    for bad in [0x8000u16, 0x0200, 0x0400, 0x0100, 0x0004, 0x0010] {
        assert!(InputPduData::decode(&ev(bad)).is_err(), "{bad:#06x}");
    }
}

#[test]
fn input_capability_gates_2_2_7_1_6() {
    // INPUT_FLAG_MOUSE_RELATIVE 0x0080 plus version >= 0x0008_0011.
    let rel = InputEvent::MouseRelative(RelativePointerEvent {
        flags: PTRFLAGS_MOVE,
        x_delta: 1,
        y_delta: 1,
    });
    assert!(rel.check_capabilities(0x0080, 0x0008_0011).is_ok());
    assert!(rel.check_capabilities(0x0080, 0x0008_0010).is_err());
    assert!(rel.check_capabilities(0x0001, 0x0008_0011).is_err());
    assert!(rel.check_capabilities(0x0080, 0x0008_0004).is_err());
    assert!(InputEvent::Sync(0).check_capabilities(0, 0).is_ok());
    let fp_rel = FastPathEvent::MouseRelative(RelativePointerEvent {
        flags: PTRFLAGS_MOVE,
        x_delta: 0,
        y_delta: 0,
    });
    assert!(fp_rel.check_capabilities(0x0080, 0x0008_0011).is_ok());
    assert!(fp_rel.check_capabilities(0x0000, 0x0008_0011).is_err());
    // TS_INPUT_FLAG_QOE_TIMESTAMPS 0x0200 (not 0x0100, which is TS_INPUT_FLAG_MOUSE_HWHEEL).
    let qoe = FastPathEvent::QoeTimestamp(1);
    assert!(qoe.check_capabilities(0x0200, 0).is_ok());
    assert!(qoe.check_capabilities(0x0100, 0).is_err());
    assert!(qoe.check_capabilities(0x03ff & !0x0200, 0).is_err());
}

// ---------------------------------------------------------------------------------------------
// Fast-path input
// ---------------------------------------------------------------------------------------------

#[test]
fn fast_path_input_events_second_reading() {
    // eventHeader = eventCode << 5 | eventFlags.
    let wire = cat(&[
        &hex("03 4d"),                // SCANCODE 0, RELEASE | EXTENDED, key 0x4d
        &hex("04 1d"),                // SCANCODE, EXTENDED1 (PAUSE), CTRL 0x1d
        &hex("81 ac 20"),             // UNICODE 4, RELEASE, U+20AC
        &hex("20 00 98 02 01 04 03"), // MOUSE 1, flags zero, 0x9800, x 0x0102, y 0x0304
        &hex("40 01 80 0a 00 14 00"), // MOUSEX 2, 0x8001, x 10, y 20
        &hex("6a"),                   // SYNC 3, flags NUM | KANA
        &hex("a0 00 90 ff ff 02 00"), // MOUSEREL 5, 0x9000, dx -1, dy 2
        &hex("c0 04 03 02 01"),       // QOE_TIMESTAMP 6, 0x0102_0304
    ]);
    let events = decode_fast_path_events(&wire, 8).unwrap();
    let want = [
        FastPathEvent::Scancode {
            flags: 0x03,
            key_code: 0x4d,
        },
        FastPathEvent::Scancode {
            flags: 0x04,
            key_code: 0x1d,
        },
        FastPathEvent::Unicode {
            flags: 0x01,
            unicode_code: 0x20ac,
        },
        FastPathEvent::Mouse(PointerEvent {
            flags: 0x9800,
            x: 0x0102,
            y: 0x0304,
        }),
        FastPathEvent::MouseX(PointerEvent {
            flags: 0x8001,
            x: 10,
            y: 20,
        }),
        FastPathEvent::Sync { toggle_flags: 0x0a },
        FastPathEvent::MouseRelative(RelativePointerEvent {
            flags: 0x9000,
            x_delta: -1,
            y_delta: 2,
        }),
        FastPathEvent::QoeTimestamp(0x0102_0304),
    ];
    assert_eq!(events, want);
    assert_eq!(encode_fast_path_events(&events).unwrap(), wire);
    // Used octets per event, as the decoder reports them.
    for (e, n) in want.iter().zip([2usize, 2, 3, 7, 7, 1, 7, 5]) {
        let mut one = Vec::new();
        e.encode_into(&mut one).unwrap();
        assert_eq!(one.len(), n);
        assert_eq!(FastPathEvent::decode(&one).unwrap(), (*e, n));
    }
}

#[test]
fn fast_path_input_rejections() {
    // "The eventFlags bitfield MUST be zeroed out" for MOUSE, MOUSEX, MOUSEREL and QOE_TIMESTAMP.
    for h in [0x21u8, 0x41, 0xa1, 0xc1] {
        let w = [h, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            matches!(FastPathEvent::decode(&w), Err(Error::Invalid(_))),
            "{h:#04x}"
        );
    }
    // eventCode 7 is not defined.
    assert!(matches!(
        FastPathEvent::decode(&hex("e0 00")),
        Err(Error::Invalid(_))
    ));
    // Truncations.
    for w in [
        "",
        "00",
        "80 41",
        "20 00 98 02 01 04",
        "c0 01 02 03",
        "a0 00 90 ff ff 02",
    ] {
        assert_eq!(
            FastPathEvent::decode(&hex(w)).unwrap_err(),
            Error::Truncated,
            "{w:?}"
        );
    }
    // A five bit flags field does not hold 0x20.
    let mut out = Vec::new();
    assert!(
        FastPathEvent::Scancode {
            flags: 0x20,
            key_code: 1
        }
        .encode_into(&mut out)
        .is_err()
    );
    assert!(
        FastPathEvent::Sync { toggle_flags: 0x20 }
            .encode_into(&mut out)
            .is_err()
    );
    // Count against length.
    assert!(decode_fast_path_events(&hex("03 4d 03 4d"), 1).is_err());
    assert_eq!(
        decode_fast_path_events(&hex("03 4d"), 2).unwrap_err(),
        Error::Truncated
    );
    // Relative flags outside the defined set, in the fast path form.
    assert!(FastPathEvent::decode(&hex("a0 00 02 01 00 01 00")).is_err());
    assert!(FastPathEvent::decode(&hex("a0 00 80 01 00 01 00")).is_err());
}

// ---------------------------------------------------------------------------------------------
// Updates: Synchronize, pointer, keyboard indicators
// ---------------------------------------------------------------------------------------------

#[test]
fn update_and_pointer_code_values_from_the_tables() {
    assert_eq!(UPDATETYPE_SYNCHRONIZE, 0x0003);
    // 2.2.8.1.1.1.2 pduType2 values.
    assert_eq!(PDUTYPE2_UPDATE, 0x02);
    assert_eq!(PDUTYPE2_POINTER, 0x1B);
    assert_eq!(PDUTYPE2_SET_KEYBOARD_INDICATORS, 0x29);
    assert_eq!(PDUTYPE2_SET_ERROR_INFO, 0x2F);
    // 2.2.9.1.2.1 updateCode values.
    assert_eq!(FASTPATH_UPDATETYPE_SURFCMDS, 0x4);
    assert_eq!(FASTPATH_UPDATETYPE_PTR_NULL, 0x5);
    assert_eq!(FASTPATH_UPDATETYPE_PTR_DEFAULT, 0x6);
    assert_eq!(FASTPATH_UPDATETYPE_PTR_POSITION, 0x8);
    assert_eq!(FASTPATH_UPDATETYPE_COLOR, 0x9);
    assert_eq!(FASTPATH_UPDATETYPE_CACHED, 0xA);
    assert_eq!(FASTPATH_UPDATETYPE_POINTER, 0xB);
    assert_eq!(FASTPATH_UPDATETYPE_LARGE_POINTER, 0xC);
    // 2.2.9.1.1.4 messageType and 2.2.9.1.1.4.3 systemPointerType.
    assert_eq!(TS_PTRMSGTYPE_SYSTEM, 0x0001);
    assert_eq!(TS_PTRMSGTYPE_POSITION, 0x0003);
    assert_eq!(TS_PTRMSGTYPE_COLOR, 0x0006);
    assert_eq!(TS_PTRMSGTYPE_CACHED, 0x0007);
    assert_eq!(TS_PTRMSGTYPE_POINTER, 0x0008);
    assert_eq!(SYSPTR_NULL, 0x0000_0000);
    assert_eq!(SYSPTR_DEFAULT, 0x0000_7F00);
    // Dimension limits: 96 with LARGE_POINTER_FLAG_96x96, 384 for the large pointer.
    assert_eq!(MAX_POINTER_DIM, 96);
    assert_eq!(MAX_LARGE_POINTER_DIM, 384);
}

#[test]
fn synchronize_update_2_2_9_1_1_3_1_3() {
    // updateType UPDATETYPE_SYNCHRONIZE (3), pad2Octets (ignored).
    assert_eq!(
        SynchronizeUpdate::decode(&hex("03 00 00 00")).unwrap(),
        SynchronizeUpdate
    );
    assert_eq!(
        SynchronizeUpdate::decode(&hex("03 00 ff ff")).unwrap(),
        SynchronizeUpdate
    );
    assert_eq!(SynchronizeUpdate.encode(), hex("03 00 00 00"));
    assert!(SynchronizeUpdate::decode(&hex("02 00 00 00")).is_err());
    assert!(SynchronizeUpdate::decode(&hex("03 00 00")).is_err());
    assert!(SynchronizeUpdate::decode(&hex("03 00 00 00 00")).is_err());
    // 2.2.9.1.2.1.3: the fast-path form has no updateData.
    assert!(SynchronizeUpdate::decode_fastpath(&[]).is_ok());
    assert!(SynchronizeUpdate::decode_fastpath(&[0]).is_err());
}

#[test]
fn pointer_updates_slow_path_second_reading() {
    // 2.2.9.1.1.4: messageType, pad2Octets, pointerAttributeData.
    let cases: Vec<(PointerUpdate, Vec<u8>)> = vec![
        (
            PointerUpdate::Position(Point {
                x: 0x0102,
                y: 0x0304,
            }),
            hex("03 00 00 00  02 01 04 03"),
        ),
        (PointerUpdate::Hidden, hex("01 00 00 00  00 00 00 00")),
        (PointerUpdate::Default, hex("01 00 00 00  00 7f 00 00")),
        (PointerUpdate::Cached(5), hex("07 00 00 00  05 00")),
    ];
    for (u, wire) in &cases {
        assert_eq!(&PointerUpdate::decode(wire).unwrap(), u);
        assert_eq!(&u.encode().unwrap(), wire);
    }
    // systemPointerType other than the two values is refused.
    assert!(PointerUpdate::decode(&hex("01 00 00 00  01 00 00 00")).is_err());
    // A messageType the table does not list (T.128 monochrome 0x0004 among them).
    assert!(PointerUpdate::decode(&hex("04 00 00 00  00 00")).is_err());
}

/// 3x3 pixels: XOR 24 bpp is 3 * 3 = 9 octets padded to 10 per line, 30 in all; AND 1 bpp is one
/// octet padded to two per line, 6 in all (the 3x3 example in 2.2.9.1.1.4.4).
fn color_body(pad: bool) -> Vec<u8> {
    let xor: Vec<u8> = (0u8..30).map(|i| 0x10 + i).collect();
    let and = hex("80 00 40 00 20 00");
    let mut v = cat(&[
        &hex("02 00"),       // cacheIndex
        &hex("01 00 01 00"), // hotSpot (1, 1)
        &hex("03 00"),       // width
        &hex("03 00"),       // height
        &hex("06 00"),       // lengthAndMask
        &hex("1e 00"),       // lengthXorMask
        &xor,
        &and,
    ]);
    if pad {
        v.push(0xff);
    }
    v
}

#[test]
fn color_and_new_pointer_updates_second_reading() {
    let body = color_body(false);
    let wire = cat(&[&hex("06 00 00 00"), &body]);
    let u = PointerUpdate::decode(&wire).unwrap();
    let PointerUpdate::Color(c) = &u else {
        panic!("not a color pointer: {u:?}");
    };
    assert_eq!(c.cache_index, 2);
    assert_eq!(c.hot_spot, Point { x: 1, y: 1 });
    assert_eq!((c.width, c.height), (3, 3));
    assert_eq!(c.xor_mask.len(), 30);
    assert_eq!(c.xor_mask[0], 0x10);
    assert_eq!(c.xor_mask[29], 0x2d);
    assert_eq!(c.and_mask, hex("80 00 40 00 20 00"));
    // Scan-line rules from the text: 3x3 at 24 bpp is 10 octets per line; 7 pixels at 1 bpp is 2.
    assert_eq!(xor_mask_stride(3, 24), 10);
    assert_eq!(and_mask_stride(7), 2);
    assert_eq!(and_mask_stride(16), 2);
    assert_eq!(and_mask_stride(17), 4);
    assert!(c.check_masks(24).is_ok());
    assert!(c.check_masks(32).is_err());
    assert_eq!(u.encode().unwrap(), wire);
    // The optional trailing pad octet is accepted and not reproduced.
    let padded = cat(&[&hex("06 00 00 00"), &color_body(true)]);
    assert_eq!(PointerUpdate::decode(&padded).unwrap(), u);
    // Fast path: same body, updateCode 9.
    assert_eq!(u.fastpath_update_code(), 0x9);
    assert_eq!(u.encode_fastpath().unwrap(), body);
    assert_eq!(PointerUpdate::decode_fastpath(0x9, &body).unwrap(), u);
    assert_eq!(u.message_type(), Some(0x0006));

    // 2.2.9.1.1.4.5: xorBpp then the Color Pointer attribute. 2x2 at 32 bpp is 8 octets per line.
    let xor32: Vec<u8> = (0u8..16).collect();
    let new_body = cat(&[
        &hex("20 00"),       // xorBpp 32
        &hex("00 00"),       // cacheIndex
        &hex("00 00 00 00"), // hotSpot
        &hex("02 00 02 00"), // width, height
        &hex("04 00"),       // lengthAndMask
        &hex("10 00"),       // lengthXorMask
        &xor32,
        &hex("c0 00 c0 00"),
    ]);
    let wire = cat(&[&hex("08 00 00 00"), &new_body]);
    let u = PointerUpdate::decode(&wire).unwrap();
    let PointerUpdate::New(n) = &u else {
        panic!("not a new pointer: {u:?}");
    };
    assert_eq!(n.xor_bpp, 32);
    assert_eq!(n.pointer.cache_index, 0);
    assert_eq!((n.pointer.width, n.pointer.height), (2, 2));
    assert_eq!(n.pointer.xor_mask, xor32);
    assert_eq!(n.pointer.and_mask, hex("c0 00 c0 00"));
    assert_eq!(xor_mask_stride(2, 32), 8);
    assert!(n.pointer.check_masks(n.xor_bpp).is_ok());
    assert_eq!(u.encode().unwrap(), wire);
    assert_eq!(u.fastpath_update_code(), 0xB);
    assert_eq!(u.encode_fastpath().unwrap(), new_body);
    assert_eq!(PointerUpdate::decode_fastpath(0xB, &new_body).unwrap(), u);
    // The same bytes with the wrong message type are a different (shorter or longer) structure.
    let _ = NewPointer {
        xor_bpp: 32,
        pointer: ColorPointer {
            cache_index: 0,
            hot_spot: Point { x: 0, y: 0 },
            width: 0,
            height: 0,
            xor_mask: vec![],
            and_mask: vec![],
        },
    };
}

#[test]
fn pointer_dimension_limits_and_truncation() {
    // Width and height above the limit in force are refused; the lengths do not have to agree here.
    let mk = |w: u8| {
        cat(&[
            &hex("00 00  00 00 00 00"),
            &[w, 0, 1, 0],
            &hex("00 00  00 00"),
        ])
    };
    let body32 = mk(32);
    assert!(PointerUpdate::decode_fastpath_with_limit(9, &body32, 32).is_ok());
    let body33 = mk(33);
    assert!(PointerUpdate::decode_fastpath_with_limit(9, &body33, 32).is_err());
    assert!(PointerUpdate::decode_fastpath_with_limit(9, &body33, 96).is_ok());
    assert!(PointerUpdate::decode_fastpath_with_limit(9, &mk(96), 96).is_ok());
    assert!(PointerUpdate::decode_fastpath_with_limit(9, &mk(97), 96).is_err());
    // A mask length that runs past the data.
    let short = cat(&[&hex("00 00 00 00 00 00 01 00 01 00 02 00 02 00"), &[0u8; 3]]);
    assert_eq!(
        PointerUpdate::decode_fastpath(9, &short).unwrap_err(),
        Error::Truncated
    );
    // Slow-path decode applies the default limit, 96.
    let slow = cat(&[&hex("06 00 00 00"), &mk(97)]);
    assert!(PointerUpdate::decode(&slow).is_err());
}

#[test]
fn fast_path_pointer_updates_second_reading() {
    // 2.2.9.1.2.1.4 to .6, .9: position (updateCode 8), hidden (5), default (6), cached (0xA).
    let pos = PointerUpdate::Position(Point {
        x: 0x0102,
        y: 0x0304,
    });
    assert_eq!(pos.fastpath_update_code(), 0x8);
    assert_eq!(pos.encode_fastpath().unwrap(), hex("02 01 04 03"));
    assert_eq!(
        PointerUpdate::decode_fastpath(0x8, &hex("02 01 04 03")).unwrap(),
        pos
    );
    assert_eq!(PointerUpdate::Hidden.fastpath_update_code(), 0x5);
    assert_eq!(PointerUpdate::Default.fastpath_update_code(), 0x6);
    assert_eq!(PointerUpdate::Hidden.encode_fastpath().unwrap().len(), 0);
    assert_eq!(PointerUpdate::Default.encode_fastpath().unwrap().len(), 0);
    assert_eq!(
        PointerUpdate::decode_fastpath(0x5, &[]).unwrap(),
        PointerUpdate::Hidden
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(0x6, &[]).unwrap(),
        PointerUpdate::Default
    );
    assert!(PointerUpdate::decode_fastpath(0x5, &[0]).is_err());
    let cached = PointerUpdate::Cached(0x0102);
    assert_eq!(cached.fastpath_update_code(), 0xA);
    assert_eq!(cached.encode_fastpath().unwrap(), hex("02 01"));
    assert_eq!(
        PointerUpdate::decode_fastpath(0xA, &hex("02 01")).unwrap(),
        cached
    );
    // Codes this module does not own, and the undefined 0x7.
    assert!(PointerUpdate::decode_fastpath(0x7, &[]).is_err());
    assert!(PointerUpdate::decode_fastpath(0x4, &[]).is_err());
}

#[test]
fn large_pointer_update_2_2_9_1_2_1_11() {
    // xorBpp 24, cacheIndex 3, hotSpot (0, 0), 2x2, lengthAndMask u32 = 4 (two octets per line),
    // lengthXorMask u32 = 12 (2 * 3 = 6 octets per line), xor data, and data.
    let xor: Vec<u8> = (0u8..12).map(|i| 0xc0 + i).collect();
    let body = cat(&[
        &hex("18 00"),
        &hex("03 00"),
        &hex("00 00 00 00"),
        &hex("02 00 02 00"),
        &hex("04 00 00 00"),
        &hex("0c 00 00 00"),
        &xor,
        &hex("80 00 40 00"),
    ]);
    let u = PointerUpdate::decode_fastpath(0xC, &body).unwrap();
    assert_eq!(
        u,
        PointerUpdate::Large(LargePointer {
            xor_bpp: 24,
            cache_index: 3,
            hot_spot: Point { x: 0, y: 0 },
            width: 2,
            height: 2,
            xor_mask: xor,
            and_mask: hex("80 00 40 00"),
        })
    );
    let PointerUpdate::Large(l) = &u else {
        unreachable!()
    };
    assert!(l.check_masks().is_ok());
    assert_eq!(u.fastpath_update_code(), 0xC);
    assert_eq!(u.encode_fastpath().unwrap(), body);
    // "There is no slow-path form": no messageType, and the slow-path encoder refuses.
    assert_eq!(u.message_type(), None);
    assert!(matches!(u.encode(), Err(Error::Unsupported(_))));
    // Maximum 384 by 384; lengths are not cross-checked on decode.
    let mk = |w: u16, h: u16| {
        cat(&[
            &hex("20 00 00 00 00 00 00 00"),
            &w.to_le_bytes(),
            &h.to_le_bytes(),
            &hex("00 00 00 00 00 00 00 00"),
        ])
    };
    assert!(PointerUpdate::decode_fastpath(0xC, &mk(384, 384)).is_ok());
    assert!(PointerUpdate::decode_fastpath(0xC, &mk(385, 1)).is_err());
    assert!(PointerUpdate::decode_fastpath(0xC, &mk(1, 385)).is_err());
    // A length that runs past the data.
    let cut = cat(&[&body[..body.len() - 1]]);
    assert_eq!(
        PointerUpdate::decode_fastpath(0xC, &cut).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn set_keyboard_indicators_2_2_8_2_1_1() {
    // UnitId, LedFlags: both little-endian 16-bit, UnitId first.
    let w = hex("02 01 09 00");
    let k = SetKeyboardIndicators::decode(&w).unwrap();
    assert_eq!(k.unit_id, 0x0102);
    assert_eq!(k.led_flags, 0x0009);
    assert_eq!(k.encode(), w);
    // TS_SYNC_* in this PDU are 16-bit and equal the Synchronize Event's.
    assert_eq!(rdpkit::update::TS_SYNC_SCROLL_LOCK, 0x0001);
    assert_eq!(rdpkit::update::TS_SYNC_NUM_LOCK, 0x0002);
    assert_eq!(rdpkit::update::TS_SYNC_CAPS_LOCK, 0x0004);
    assert_eq!(rdpkit::update::TS_SYNC_KANA_LOCK, 0x0008);
    let k = SetKeyboardIndicators::decode(&hex("00 00 06 00")).unwrap();
    assert_eq!(k.led_flags, 0x0002 | 0x0004);
    assert!(SetKeyboardIndicators::decode(&hex("00 00 06")).is_err());
    assert!(SetKeyboardIndicators::decode(&hex("00 00 06 00 00")).is_err());
}

// ---------------------------------------------------------------------------------------------
// Set Error Info: the whole 2.2.5.1.1 table, value by value
// ---------------------------------------------------------------------------------------------

macro_rules! table {
    ($($n:ident = $v:literal),* $(,)?) => {
        &[$((ErrorInfo::$n, $v, concat!("ERRINFO_", stringify!($n)))),*]
    };
}

/// Every row of the three-column "Value / Meaning" tables of 2.2.5.1.1, typed from the page read
/// on 2026-12-04, in the page's order.
const SPEC_TABLE: &[(ErrorInfo, u32, &str)] = table! {
    NONE = 0x0000_0000,
    RPC_INITIATED_DISCONNECT = 0x0000_0001,
    RPC_INITIATED_LOGOFF = 0x0000_0002,
    IDLE_TIMEOUT = 0x0000_0003,
    LOGON_TIMEOUT = 0x0000_0004,
    DISCONNECTED_BY_OTHERCONNECTION = 0x0000_0005,
    OUT_OF_MEMORY = 0x0000_0006,
    SERVER_DENIED_CONNECTION = 0x0000_0007,
    SERVER_INSUFFICIENT_PRIVILEGES = 0x0000_0009,
    SERVER_FRESH_CREDENTIALS_REQUIRED = 0x0000_000A,
    RPC_INITIATED_DISCONNECT_BYUSER = 0x0000_000B,
    LOGOFF_BY_USER = 0x0000_000C,
    CLOSE_STACK_ON_DRIVER_NOT_READY = 0x0000_000F,
    SERVER_DWM_CRASH = 0x0000_0010,
    CLOSE_STACK_ON_DRIVER_FAILURE = 0x0000_0011,
    CLOSE_STACK_ON_DRIVER_IFACE_FAILURE = 0x0000_0012,
    SERVER_WINLOGON_CRASH = 0x0000_0017,
    SERVER_CSRSS_CRASH = 0x0000_0018,
    SERVER_SHUTDOWN = 0x0000_0019,
    SERVER_REBOOT = 0x0000_001A,
    LICENSE_INTERNAL = 0x0000_0100,
    LICENSE_NO_LICENSE_SERVER = 0x0000_0101,
    LICENSE_NO_LICENSE = 0x0000_0102,
    LICENSE_BAD_CLIENT_MSG = 0x0000_0103,
    LICENSE_HWID_DOESNT_MATCH_LICENSE = 0x0000_0104,
    LICENSE_BAD_CLIENT_LICENSE = 0x0000_0105,
    LICENSE_CANT_FINISH_PROTOCOL = 0x0000_0106,
    LICENSE_CLIENT_ENDED_PROTOCOL = 0x0000_0107,
    LICENSE_BAD_CLIENT_ENCRYPTION = 0x0000_0108,
    LICENSE_CANT_UPGRADE_LICENSE = 0x0000_0109,
    LICENSE_NO_REMOTE_CONNECTIONS = 0x0000_010A,
    CB_DESTINATION_NOT_FOUND = 0x0000_0400,
    CB_LOADING_DESTINATION = 0x0000_0402,
    CB_REDIRECTING_TO_DESTINATION = 0x0000_0404,
    CB_SESSION_ONLINE_VM_WAKE = 0x0000_0405,
    CB_SESSION_ONLINE_VM_BOOT = 0x0000_0406,
    CB_SESSION_ONLINE_VM_NO_DNS = 0x0000_0407,
    CB_DESTINATION_POOL_NOT_FREE = 0x0000_0408,
    CB_CONNECTION_CANCELLED = 0x0000_0409,
    CB_CONNECTION_ERROR_INVALID_SETTINGS = 0x0000_0410,
    CB_SESSION_ONLINE_VM_BOOT_TIMEOUT = 0x0000_0411,
    CB_SESSION_ONLINE_VM_SESSMON_FAILED = 0x0000_0412,
    UNKNOWNPDUTYPE2 = 0x0000_10C9,
    UNKNOWNPDUTYPE = 0x0000_10CA,
    DATAPDUSEQUENCE = 0x0000_10CB,
    CONTROLPDUSEQUENCE = 0x0000_10CD,
    INVALIDCONTROLPDUACTION = 0x0000_10CE,
    INVALIDINPUTPDUTYPE = 0x0000_10CF,
    INVALIDINPUTPDUMOUSE = 0x0000_10D0,
    INVALIDREFRESHRECTPDU = 0x0000_10D1,
    CREATEUSERDATAFAILED = 0x0000_10D2,
    CONNECTFAILED = 0x0000_10D3,
    CONFIRMACTIVEWRONGSHAREID = 0x0000_10D4,
    CONFIRMACTIVEWRONGORIGINATOR = 0x0000_10D5,
    PERSISTENTKEYPDUBADLENGTH = 0x0000_10DA,
    PERSISTENTKEYPDUILLEGALFIRST = 0x0000_10DB,
    PERSISTENTKEYPDUTOOMANYTOTALKEYS = 0x0000_10DC,
    PERSISTENTKEYPDUTOOMANYCACHEKEYS = 0x0000_10DD,
    INPUTPDUBADLENGTH = 0x0000_10DE,
    BITMAPCACHEERRORPDUBADLENGTH = 0x0000_10DF,
    SECURITYDATATOOSHORT = 0x0000_10E0,
    VCHANNELDATATOOSHORT = 0x0000_10E1,
    SHAREDATATOOSHORT = 0x0000_10E2,
    BADSUPRESSOUTPUTPDU = 0x0000_10E3,
    CONFIRMACTIVEPDUTOOSHORT = 0x0000_10E5,
    CAPABILITYSETTOOSMALL = 0x0000_10E7,
    CAPABILITYSETTOOLARGE = 0x0000_10E8,
    NOCURSORCACHE = 0x0000_10E9,
    BADCAPABILITIES = 0x0000_10EA,
    VIRTUALCHANNELDECOMPRESSIONERR = 0x0000_10EC,
    INVALIDVCCOMPRESSIONTYPE = 0x0000_10ED,
    INVALIDCHANNELID = 0x0000_10EF,
    VCHANNELSTOOMANY = 0x0000_10F0,
    REMOTEAPPSNOTENABLED = 0x0000_10F3,
    CACHECAPNOTSET = 0x0000_10F4,
    BITMAPCACHEERRORPDUBADLENGTH2 = 0x0000_10F5,
    OFFSCRCACHEERRORPDUBADLENGTH = 0x0000_10F6,
    DNGCACHEERRORPDUBADLENGTH = 0x0000_10F7,
    GDIPLUSPDUBADLENGTH = 0x0000_10F8,
    SECURITYDATATOOSHORT2 = 0x0000_1111,
    SECURITYDATATOOSHORT3 = 0x0000_1112,
    SECURITYDATATOOSHORT4 = 0x0000_1113,
    SECURITYDATATOOSHORT5 = 0x0000_1114,
    SECURITYDATATOOSHORT6 = 0x0000_1115,
    SECURITYDATATOOSHORT7 = 0x0000_1116,
    SECURITYDATATOOSHORT8 = 0x0000_1117,
    SECURITYDATATOOSHORT9 = 0x0000_1118,
    SECURITYDATATOOSHORT10 = 0x0000_1119,
    SECURITYDATATOOSHORT11 = 0x0000_111A,
    SECURITYDATATOOSHORT12 = 0x0000_111B,
    SECURITYDATATOOSHORT13 = 0x0000_111C,
    SECURITYDATATOOSHORT14 = 0x0000_111D,
    SECURITYDATATOOSHORT15 = 0x0000_111E,
    SECURITYDATATOOSHORT16 = 0x0000_111F,
    SECURITYDATATOOSHORT17 = 0x0000_1120,
    SECURITYDATATOOSHORT18 = 0x0000_1121,
    SECURITYDATATOOSHORT19 = 0x0000_1122,
    SECURITYDATATOOSHORT20 = 0x0000_1123,
    SECURITYDATATOOSHORT21 = 0x0000_1124,
    SECURITYDATATOOSHORT22 = 0x0000_1125,
    SECURITYDATATOOSHORT23 = 0x0000_1126,
    BADMONITORDATA = 0x0000_1129,
    VCDECOMPRESSEDREASSEMBLEFAILED = 0x0000_112A,
    VCDATATOOLONG = 0x0000_112B,
    BAD_FRAME_ACK_DATA = 0x0000_112C,
    GRAPHICSMODENOTSUPPORTED = 0x0000_112D,
    GRAPHICSSUBSYSTEMRESETFAILED = 0x0000_112E,
    GRAPHICSSUBSYSTEMFAILED = 0x0000_112F,
    TIMEZONEKEYNAMELENGTHTOOSHORT = 0x0000_1130,
    TIMEZONEKEYNAMELENGTHTOOLONG = 0x0000_1131,
    DYNAMICDSTDISABLEDFIELDMISSING = 0x0000_1132,
    VCDECODINGERROR = 0x0000_1133,
    VIRTUALDESKTOPTOOLARGE = 0x0000_1134,
    MONITORGEOMETRYVALIDATIONFAILED = 0x0000_1135,
    INVALIDMONITORCOUNT = 0x0000_1136,
    UPDATESESSIONKEYFAILED = 0x0000_1191,
    DECRYPTFAILED = 0x0000_1192,
    ENCRYPTFAILED = 0x0000_1193,
    ENCPKGMISMATCH = 0x0000_1194,
    DECRYPTFAILED2 = 0x0000_1195,
};

#[test]
fn error_info_every_listed_code_has_the_right_value_and_name() {
    // The page lists 19 protocol-independent, 11 licensing, 11 Connection Broker and 78 RDP codes.
    assert_eq!(SPEC_TABLE.len(), 20 + 11 + 11 + 78);
    for (code, value, name) in SPEC_TABLE {
        assert_eq!(code.0, *value, "{name}");
        assert_eq!(code.name(), Some(*name), "{name}");
        assert_eq!(ErrorInfo(*value).name(), Some(*name), "{name}");
        // The PDU body is the value as a 32-bit little-endian integer.
        assert_eq!(code.encode(), value.to_le_bytes().to_vec(), "{name}");
        assert_eq!(
            ErrorInfo::decode(&value.to_le_bytes()).unwrap(),
            *code,
            "{name}"
        );
    }
    // No two rows share a value or a name.
    let mut values: Vec<u32> = SPEC_TABLE.iter().map(|r| r.1).collect();
    values.sort_unstable();
    let n = values.len();
    values.dedup();
    assert_eq!(values.len(), n);
    let mut names: Vec<&str> = SPEC_TABLE.iter().map(|r| r.2).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), n);
}

#[test]
fn error_info_no_value_outside_the_table_has_a_name() {
    let mut values: Vec<u32> = SPEC_TABLE.iter().map(|r| r.1).collect();
    values.sort_unstable();
    for v in 0..0x1300u32 {
        let listed = values.binary_search(&v).is_ok();
        assert_eq!(ErrorInfo(v).name().is_some(), listed, "{v:#x}");
    }
    for v in [0x0000_1FFFu32, 0x7fff_ffff, 0xffff_ffff] {
        assert!(ErrorInfo(v).name().is_none());
        // Unknown codes survive a round trip: "newer servers add them".
        assert_eq!(ErrorInfo::decode(&v.to_le_bytes()).unwrap(), ErrorInfo(v));
    }
}

#[test]
fn error_info_body_framing() {
    assert!(ErrorInfo::NONE.is_none());
    assert!(!ErrorInfo::IDLE_TIMEOUT.is_none());
    assert_eq!(
        ErrorInfo::decode(&hex("92 11 00 00")).unwrap(),
        ErrorInfo::DECRYPTFAILED
    );
    assert_eq!(
        ErrorInfo::decode(&hex("c9 10 00 00")).unwrap(),
        ErrorInfo::UNKNOWNPDUTYPE2
    );
    assert_eq!(
        ErrorInfo::decode(&hex("0a 01 00 00")).unwrap(),
        ErrorInfo::LICENSE_NO_REMOTE_CONNECTIONS
    );
    assert!(ErrorInfo::decode(&hex("92 11 00")).is_err());
    assert!(ErrorInfo::decode(&hex("92 11 00 00 00")).is_err());
}
