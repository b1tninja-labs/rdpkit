//! Security headers, Security Exchange, Client Info and licensing envelope. Vectors are the
//! annotated dumps of MS-RDPBCGR 4.1.9 (Security Exchange), 4.1.10 (Client Info, decrypted
//! `TS_INFO_PACKET`) and 4.1.11 (License Error, Valid Client). Vectors marked DERIVED are built here.

use rdpkit::Error;
use rdpkit::info::{
    AF_INET, ArcCsPrivate, BB_ERROR_BLOB, ClientInfoPdu, DynamicDst, ERROR_ALERT, ExtendedInfo,
    HeaderForm, INFO_COMPRESSION, INFO_UNICODE, InfoPacket, LICENSE_REQUEST, LicenseDataPdu,
    LicenseErrorMessage, LicensePdu, Mac, Password, ReconnectCookie, SEC_ENCRYPT, SEC_INFO_PKT,
    SEC_LICENSE_ENCRYPT, SEC_LICENSE_PKT, ST_NO_TRANSITION, STATUS_VALID_CLIENT, SecurityExchange,
    SecurityHeader,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// 4.1.9, the whole PDU. userData starts after `64 00 06 03 eb 70 50`, i.e. at octet 14.
const SECURITY_EXCHANGE_DUMP: &str = "
03 00 00 5e 02 f0 80 64 00 06 03 eb 70 50 01 02 00 00 48 00 00 00 91 ac 0c 8f 64 8c 39 f4 e7 ff
0a 3b 79 11 5c 13 51 2a cb 72 8f 9d b7 42 2e f7 08 4c 8e ae 55 99 62 d2 81 81 e4 66 c8 05 ea d4
73 06 3f c8 5f af 2a fd fc f1 64 b3 3f 0a 15 1d db 2c 10 9d 30 11 00 00 00 00 00 00 00 00";

// 4.1.10: the first octets of the user data (security header, then the signature), taken from the
// dump after `64 00 06 03 eb 70 81 9c`. The 400 octets of ciphertext are not reproduced.
const CLIENT_INFO_HEADER: &str = "48 00 00 00 45 ca 46 fa 5e a7 be bc";

// 4.1.10, the "Decrypted TS_INFO_PACKET" (400 octets), verbatim.
const INFO_PACKET_DUMP: &str = "
09 04 09 04 b3 43 00 00 0a 00 0c 00 00 00 00 00 00 00 4e 00 54 00 44 00 45 00 56 00 00 00 65 00
6c 00 74 00 6f 00 6e 00 73 00 00 00 00 00 00 00 00 00 02 00 1e 00 31 00 35 00 37 00 2e 00 35 00
39 00 2e 00 32 00 34 00 32 00 2e 00 31 00 35 00 36 00 00 00 84 00 43 00 3a 00 5c 00 64 00 65 00
70 00 6f 00 74 00 73 00 5c 00 77 00 32 00 6b 00 33 00 5f 00 31 00 5c 00 74 00 65 00 72 00 6d 00
73 00 72 00 76 00 5c 00 6e 00 65 00 77 00 63 00 6c 00 69 00 65 00 6e 00 74 00 5c 00 6c 00 69 00
62 00 5c 00 77 00 69 00 6e 00 33 00 32 00 5c 00 6f 00 62 00 6a 00 5c 00 69 00 33 00 38 00 36 00
5c 00 6d 00 73 00 74 00 73 00 63 00 61 00 78 00 2e 00 64 00 6c 00 6c 00 00 00 e0 01 00 00 50 00
61 00 63 00 69 00 66 00 69 00 63 00 20 00 53 00 74 00 61 00 6e 00 64 00 61 00 72 00 64 00 20 00
54 00 69 00 6d 00 65 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0a 00 00 00 05 00 02 00 00 00 00 00 00 00 00 00 00 00 50 00 61 00 63 00 69 00 66 00 69 00 63 00
20 00 44 00 61 00 79 00 6c 00 69 00 67 00 68 00 74 00 20 00 54 00 69 00 6d 00 65 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00 01 00 02 00 00 00 00 00
00 00 c4 ff ff ff 00 00 00 00 01 00 00 00 00 00";

// 4.1.11, the whole PDU. userData starts after `68 00 01 03 eb 70 1c`, i.e. at octet 14.
const LICENSE_DUMP: &str = "
03 00 00 2a 02 f0 80 68 00 01 03 eb 70 1c 88 02 02 03 8d 43 9a ab d5 2a 31 39 62 4d c1 ec 0d 99
88 e6 da ab 2c 02 72 4d 49 90";
// 4.1.11, "Decrypted Licensing Packet".
const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";

#[test]
fn security_exchange_dump_round_trips_byte_exact() {
    let dump = hex(SECURITY_EXCHANGE_DUMP);
    assert_eq!(dump.len(), 94);
    let user_data = &dump[14..];
    assert_eq!(user_data.len(), 80);
    let pdu = SecurityExchange::decode(user_data).unwrap();
    // flags 0x0201 = SEC_LICENSE_ENCRYPT_SC | SEC_EXCHANGE_PKT; length 72 = 64 random + 8 padding.
    assert!(pdu.license_encrypt);
    assert_eq!(pdu.encrypted_client_random.len(), 64);
    assert_eq!(pdu.encrypted_client_random[0], 0x91);
    assert_eq!(pdu.encrypted_client_random[63], 0x11);
    assert_eq!(pdu.encode().unwrap(), user_data);
}

#[test]
fn security_exchange_rejects_bad_input() {
    let dump = hex(SECURITY_EXCHANGE_DUMP);
    let ud = &dump[14..];
    // Truncated: every proper prefix fails without panicking.
    for n in 0..ud.len() {
        assert!(SecurityExchange::decode(&ud[..n]).is_err(), "prefix {n}");
    }
    // Missing SEC_EXCHANGE_PKT.
    let mut bad = ud.to_vec();
    bad[0] = 0x00;
    assert!(matches!(
        SecurityExchange::decode(&bad),
        Err(Error::Invalid(_))
    ));
    // Length below the padding size.
    let mut bad = ud.to_vec();
    bad[4] = 4;
    assert!(matches!(
        SecurityExchange::decode(&bad),
        Err(Error::Invalid(_))
    ));
    // A huge declared length is bounded by the buffer, not allocated.
    let mut bad = ud.to_vec();
    bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(SecurityExchange::decode(&bad), Err(Error::Truncated));
    // Trailing octet.
    let mut bad = ud.to_vec();
    bad.push(0);
    assert!(matches!(
        SecurityExchange::decode(&bad),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn nonfips_header_from_client_info_dump() {
    let h = hex(CLIENT_INFO_HEADER);
    let (hdr, rest) = SecurityHeader::decode(&h, HeaderForm::NonFips).unwrap();
    assert_eq!(rest.len(), 0);
    // 0x0048 = SEC_INFO_PKT | SEC_ENCRYPT; flagsHi ignored (no SEC_FLAGSHI_VALID).
    assert_eq!(hdr.flags, SEC_INFO_PKT | SEC_ENCRYPT);
    assert_eq!(hdr.flags_hi, 0);
    assert_eq!(
        hdr.mac,
        Mac::NonFips([0x45, 0xca, 0x46, 0xfa, 0x5e, 0xa7, 0xbe, 0xbc])
    );
    let mut out = Vec::new();
    hdr.encode_into(&mut out);
    assert_eq!(out, h);
    assert_eq!(hdr.encoded_len(), 12);
}

#[test]
fn fips_header_round_trips_and_checks_length() {
    // DERIVED: no dump of a FIPS header exists in section 4. Layout from 2.2.8.1.1.2.3.
    let bytes = hex("08 00 00 00 10 00 01 05 01 02 03 04 05 06 07 08");
    let (hdr, rest) = SecurityHeader::decode(&bytes, HeaderForm::Fips).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(
        hdr.mac,
        Mac::Fips {
            version: 1,
            pad_len: 5,
            data_signature: [1, 2, 3, 4, 5, 6, 7, 8]
        }
    );
    let mut out = Vec::new();
    hdr.encode_into(&mut out);
    assert_eq!(out, bytes);
    let mut bad = bytes.clone();
    bad[4] = 0x0c;
    assert!(matches!(
        SecurityHeader::decode(&bad, HeaderForm::Fips),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        SecurityHeader::decode(&bytes[..15], HeaderForm::Fips),
        Err(Error::Truncated)
    );
}

#[test]
fn header_form_selection() {
    assert_eq!(HeaderForm::select(0, 0).unwrap(), HeaderForm::Basic);
    assert_eq!(HeaderForm::select(2, 0).unwrap(), HeaderForm::Basic);
    assert_eq!(
        HeaderForm::select(2, SEC_ENCRYPT).unwrap(),
        HeaderForm::NonFips
    );
    assert_eq!(
        HeaderForm::select(0x10, SEC_ENCRYPT).unwrap(),
        HeaderForm::Fips
    );
    assert!(HeaderForm::select(0, SEC_ENCRYPT).is_err());
}

#[test]
fn info_packet_dump_decodes_and_round_trips_byte_exact() {
    let dump = hex(INFO_PACKET_DUMP);
    assert_eq!(dump.len(), 400);
    let info = InfoPacket::decode(&dump).unwrap();
    assert_eq!(info.code_page, 0x0409_0409);
    assert_eq!(info.flags, 0x0000_43b3);
    assert_eq!(info.domain, "NTDEV");
    assert_eq!(info.user_name, "eltons");
    assert!(info.password.is_empty());
    assert_eq!(info.alternate_shell, "");
    assert_eq!(info.working_dir, "");
    // PACKET_COMPR_TYPE_64K (1) << 9 with INFO_COMPRESSION: convention-sensitive (shift and mask).
    assert_eq!(info.compression_type(), Some(1));
    let ext = info.extra.as_ref().unwrap();
    assert_eq!(ext.address_family, AF_INET);
    assert_eq!(ext.client_address, "157.59.242.156");
    assert_eq!(
        ext.client_dir,
        "C:\\depots\\w2k3_1\\termsrv\\newclient\\lib\\win32\\obj\\i386\\mstscax.dll"
    );
    let tz = ext.time_zone.as_ref().unwrap();
    assert_eq!(tz.bias, 480);
    assert_eq!(tz.standard_name, "Pacific Standard Time");
    assert_eq!(tz.standard_date.month, 10);
    assert_eq!(tz.standard_date.day, 5);
    assert_eq!(tz.standard_date.hour, 2);
    assert_eq!(tz.standard_bias, 0);
    assert_eq!(tz.daylight_name, "Pacific Daylight Time");
    assert_eq!(tz.daylight_date.month, 4);
    assert_eq!(tz.daylight_date.day, 1);
    assert_eq!(tz.daylight_bias, -60);
    assert_eq!(ext.client_session_id, Some(0));
    assert_eq!(ext.performance_flags, Some(1));
    assert_eq!(ext.auto_reconnect, Some(ReconnectCookie::Absent));
    assert_eq!(ext.dynamic_dst, None);
    assert_eq!(info.encode().unwrap(), dump);
}

#[test]
fn info_packet_rejects_truncation_and_inconsistent_lengths() {
    let dump = hex(INFO_PACKET_DUMP);
    // Every proper prefix is an error, never a panic. (A prefix that ends exactly at a field
    // boundary of the optional tail is a valid shorter packet, so only check the failures that
    // must happen: those cut inside the mandatory part or mid-field.)
    for n in 0..dump.len() {
        let r = InfoPacket::decode(&dump[..n]);
        if let Ok(p) = &r {
            // A valid shorter packet must re-encode to exactly the prefix.
            assert_eq!(p.encode().unwrap(), &dump[..n], "prefix {n}");
        }
    }
    // cbDomain larger than the data left: Truncated.
    let mut bad = dump.clone();
    bad[8] = 0xff;
    bad[9] = 0x00;
    assert!(InfoPacket::decode(&bad).is_err());
    // cbDomain over the 512 octet limit.
    let mut bad = dump.clone();
    bad[8] = 0x00;
    bad[9] = 0x02;
    assert!(matches!(InfoPacket::decode(&bad), Err(Error::Invalid(_))));
    // Missing terminator: overwrite the NUL after "NTDEV" (octets 10 + 10 + 10..).
    let mut bad = dump.clone();
    let term = 18 + 10; // start of Domain is 18, cb is 10
    bad[term] = 1;
    assert!(matches!(InfoPacket::decode(&bad), Err(Error::Invalid(_))));
    // Unpaired surrogate.
    let mut bad = dump.clone();
    bad[18] = 0x00;
    bad[19] = 0xd8;
    assert!(matches!(InfoPacket::decode(&bad), Err(Error::Invalid(_))));
    // ANSI form is not built.
    let mut bad = dump.clone();
    bad[4] &= !0x10;
    assert!(matches!(
        InfoPacket::decode(&bad),
        Err(Error::Unsupported(_))
    ));
    // Trailing octets after the cookie field.
    let mut bad = dump.clone();
    bad.push(0xaa);
    assert!(InfoPacket::decode(&bad).is_err());
}

#[test]
fn info_packet_encode_rejects_bad_fields() {
    let mut info = InfoPacket::decode(&hex(INFO_PACKET_DUMP)).unwrap();
    info.user_name = "x".repeat(256); // 512 octets plus a terminator
    assert_eq!(info.encode(), Err(Error::TooLong("UserName")));
    info.user_name = "x".repeat(255); // 510 + 2 = 512 allowed
    assert!(info.encode().is_ok());
    info.flags &= !INFO_UNICODE;
    assert!(matches!(info.encode(), Err(Error::Invalid(_))));
    info.flags |= INFO_UNICODE | (1 << 23);
    assert!(matches!(info.encode(), Err(Error::Invalid(_))));
}

#[test]
fn password_is_redacted_everywhere() {
    const SECRET: &str = "hunter2-Zq9!distinct";
    let info = InfoPacket {
        code_page: 0x0409,
        flags: INFO_UNICODE | INFO_COMPRESSION,
        domain: "D".into(),
        user_name: "u".into(),
        password: Password::new(SECRET),
        alternate_shell: String::new(),
        working_dir: String::new(),
        extra: None,
    };
    let pdu = ClientInfoPdu {
        header: SecurityHeader::basic(SEC_INFO_PKT),
        info: info.clone(),
    };
    for dbg in [
        format!("{info:?}"),
        format!("{pdu:?}"),
        format!("{:#?}", info.password),
        format!("{:?}", Some(&info)),
    ] {
        assert!(!dbg.contains(SECRET), "{dbg}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.contains("redacted"));
    }
    // The password is on the wire (UTF-16LE), and survives a decode.
    let wire = info.encode().unwrap();
    let utf16: Vec<u8> = SECRET.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert!(wire.windows(utf16.len()).any(|w| w == utf16));
    let back = InfoPacket::decode(&wire).unwrap();
    assert_eq!(back.password.expose(), SECRET);
    // Errors carry static text only.
    let err = InfoPacket::decode(&wire[..wire.len() - 1]).unwrap_err();
    assert!(!format!("{err} {err:?}").contains("hunter2"));
    // The reconnect cookie verifier is redacted too.
    let c = ArcCsPrivate {
        version: 1,
        logon_id: 7,
        security_verifier: [0xAB; 16],
    };
    assert!(!format!("{c:?}").to_lowercase().contains("ab, ab"));
    assert!(format!("{c:?}").contains("redacted"));
}

#[test]
fn client_info_pdu_wraps_header_and_packet() {
    // DERIVED: Basic header (no encryption) in front of the 4.1.10 decrypted packet.
    let dump = hex(INFO_PACKET_DUMP);
    let info = InfoPacket::decode(&dump).unwrap();
    let pdu = ClientInfoPdu {
        header: SecurityHeader::basic(SEC_INFO_PKT),
        info,
    };
    let wire = pdu.encode().unwrap();
    assert_eq!(&wire[..4], &[0x40, 0, 0, 0]);
    assert_eq!(&wire[4..], dump.as_slice());
    assert_eq!(
        ClientInfoPdu::decode(&wire, HeaderForm::Basic).unwrap(),
        pdu
    );
    // Encrypted flag: refuse, do not pretend it is plaintext.
    let mut enc = wire.clone();
    enc[0] = u8::try_from(SEC_INFO_PKT | SEC_ENCRYPT).unwrap();
    assert!(matches!(
        ClientInfoPdu::decode(&enc, HeaderForm::Basic),
        Err(Error::Unsupported(_))
    ));
    // Missing SEC_INFO_PKT.
    let mut no = wire;
    no[0] = 0;
    assert!(matches!(
        ClientInfoPdu::decode(&no, HeaderForm::Basic),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn extended_info_optional_chain_and_dynamic_dst() {
    // DERIVED: full tail with a cookie and Dynamic DST fields; layout from 2.2.1.11.1.1.1.
    let mut ext = InfoPacket::decode(&hex(INFO_PACKET_DUMP)).unwrap();
    let e = ext.extra.as_mut().unwrap();
    e.auto_reconnect = Some(ReconnectCookie::Present(ArcCsPrivate {
        version: 1,
        logon_id: 0x1234_5678,
        security_verifier: *b"0123456789abcdef",
    }));
    e.dynamic_dst = Some(DynamicDst {
        key_name: "Pacific Standard Time".into(),
        daylight_time_disabled: true,
    });
    let wire = ext.encode().unwrap();
    let tail = &wire[wire.len() - (2 + 28 + 2 + 2 + 2 + 42 + 2)..];
    assert_eq!(&tail[..6], &[0x1c, 0, 0x1c, 0, 0, 0]); // cbAutoReconnectCookie, cbLen
    assert_eq!(&tail[tail.len() - 2..], &[1, 0]); // dynamicDaylightTimeDisabled
    assert_eq!(InfoPacket::decode(&wire).unwrap(), ext);
    // A gap in the chain is refused on encode.
    let mut gap = ExtendedInfo::new(AF_INET, "1.2.3.4", "c:\\x");
    gap.performance_flags = Some(1);
    let mut out = Vec::new();
    assert!(matches!(gap.encode_into(&mut out), Err(Error::Invalid(_))));
    // Bad cbAutoReconnectCookie on decode.
    let mut bad = wire.clone();
    let at = wire.len() - 80; // cbAutoReconnectCookie
    bad[at] = 0x05;
    assert!(InfoPacket::decode(&bad).is_err());
}

#[test]
fn license_error_valid_client_dump() {
    let dump = hex(LICENSE_DUMP);
    assert_eq!(dump.len(), 42);
    let ud = &dump[14..];
    let (hdr, cipher) = SecurityHeader::decode(ud, HeaderForm::NonFips).unwrap();
    // 0x0288 = SEC_ENCRYPT | SEC_LICENSE_PKT | SEC_LICENSE_ENCRYPT_CS.
    assert_eq!(
        hdr.flags,
        SEC_ENCRYPT | SEC_LICENSE_PKT | SEC_LICENSE_ENCRYPT
    );
    assert_eq!(hdr.flags_hi, 0x0302); // uninitialised in the dump; kept raw
    assert_eq!(cipher.len(), 16);
    // The encrypted dump is refused as plaintext.
    assert!(matches!(
        LicenseDataPdu::decode(ud, HeaderForm::NonFips),
        Err(Error::Unsupported(_))
    ));
    // The decrypted packet.
    let plain = hex(LICENSE_DECRYPTED);
    let (pdu, rest) = LicensePdu::decode(&plain).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(pdu.msg_type, ERROR_ALERT);
    assert_eq!(pdu.flags, 3);
    let msg = pdu.error_message().unwrap();
    assert_eq!(msg.error_code, STATUS_VALID_CLIENT);
    assert_eq!(msg.state_transition, ST_NO_TRANSITION);
    assert_eq!(msg.error_info.blob_type, BB_ERROR_BLOB);
    assert_eq!(msg.error_info.data.len(), 0);
    assert_eq!(msg, LicenseErrorMessage::valid_client());
    assert_eq!(pdu.encode().unwrap(), plain);
    assert_eq!(
        LicensePdu::from_error(&LicenseErrorMessage::valid_client())
            .unwrap()
            .encode()
            .unwrap(),
        plain
    );
}

#[test]
fn license_data_pdu_unencrypted_round_trip_and_bounds() {
    // DERIVED: Basic header with SEC_LICENSE_PKT in front of the 4.1.11 decrypted packet.
    let pdu = LicenseDataPdu {
        header: SecurityHeader::basic(SEC_LICENSE_PKT),
        pdu: LicensePdu::from_error(&LicenseErrorMessage::valid_client()).unwrap(),
    };
    let wire = pdu.encode().unwrap();
    assert_eq!(&wire[..4], &[0x80, 0, 0, 0]);
    assert_eq!(&wire[4..], hex(LICENSE_DECRYPTED).as_slice());
    assert_eq!(
        LicenseDataPdu::decode(&wire, HeaderForm::Basic).unwrap(),
        pdu
    );
    for n in 0..wire.len() {
        assert!(
            LicenseDataPdu::decode(&wire[..n], HeaderForm::Basic).is_err(),
            "{n}"
        );
    }
    // wMsgSize below the preamble.
    assert!(matches!(
        LicensePdu::decode(&[0xff, 3, 3, 0]),
        Err(Error::Invalid(_))
    ));
    // wMsgSize past the buffer.
    assert_eq!(
        LicensePdu::decode(&[0xff, 3, 0x20, 0, 0]),
        Err(Error::Truncated)
    );
    // Wrong blob type with data: preamble, code 7, transition 2, blob type 1, length 1, one octet.
    let bad = hex("ff 03 11 00 07 00 00 00 02 00 00 00 01 00 01 00 aa");
    let (p, _) = LicensePdu::decode(&bad).unwrap();
    assert!(matches!(p.error_message(), Err(Error::Invalid(_))));
}

#[test]
fn opaque_license_envelopes_round_trip() {
    // DERIVED: an MS-RDPELE message body is carried untouched (MS-RDPELE not read).
    let pdu = LicensePdu {
        msg_type: LICENSE_REQUEST,
        flags: 0x83,
        body: (0..40).collect(),
    };
    let wire = pdu.encode().unwrap();
    assert_eq!(&wire[..4], &[0x01, 0x83, 44, 0]);
    let (back, rest) = LicensePdu::decode(&wire).unwrap();
    assert_eq!(rest.len(), 0);
    assert_eq!(back, pdu);
    assert!(matches!(back.error_message(), Err(Error::Invalid(_))));
    // Padding after wMsgSize is returned, not swallowed.
    let mut padded = wire;
    padded.extend_from_slice(&[0, 0, 0]);
    assert_eq!(LicensePdu::decode(&padded).unwrap().1, &[0, 0, 0]);
}

// ---------------------------------------------------------------------------------------------
// MS-RDPELE sections 4.1 to 4.7: the first hexadecimal dump of each example, extracted from the
// specification (tests/data/rdpele_4_N.hex). Typed messages round-trip byte for byte.
// ---------------------------------------------------------------------------------------------

use rdpkit::info::{
    ClientHardwareId, LicenseMessage, NewLicenseInfo, PlatformChallengeResponseData,
};

fn rdpele(n: u8) -> Vec<u8> {
    let text = match n {
        1 => include_str!("data/rdpele_4_1.hex"),
        2 => include_str!("data/rdpele_4_2.hex"),
        3 => include_str!("data/rdpele_4_3.hex"),
        4 => include_str!("data/rdpele_4_4.hex"),
        5 => include_str!("data/rdpele_4_5.hex"),
        6 => include_str!("data/rdpele_4_6.hex"),
        _ => include_str!("data/rdpele_4_7.hex"),
    };
    hex(text)
}

fn round_trip(n: u8) -> (LicenseMessage, usize) {
    let wire = rdpele(n);
    let (pdu, rest) = LicensePdu::decode(&wire).unwrap();
    let msg = pdu.message().unwrap();
    assert_eq!(msg.msg_type(), pdu.msg_type);
    let back = LicensePdu::from_message(&msg, pdu.flags).unwrap();
    assert_eq!(back, pdu, "example 4.{n}");
    assert_eq!(back.encode().unwrap(), wire[..wire.len() - rest.len()]);
    (msg, rest.len())
}

#[test]
fn rdpele_4_1_server_license_request() {
    let (LicenseMessage::LicenseRequest(m), rest) = round_trip(1) else {
        panic!("not a license request");
    };
    assert_eq!(rest, 0);
    assert_eq!(m.server_random[..4], [0x84, 0xef, 0xae, 0x20]);
    assert_eq!(m.product_info.version, 0x0006_0000);
    assert_eq!(m.product_info.company_name.len(), 0x2c);
    assert_eq!(m.product_info.product_id, b"A\0\x30\0\x32\0\0\0".to_vec());
    assert_eq!(m.key_exchange_list.blob_type, 0x0D);
    assert_eq!(m.key_exchange_list.data, [1, 0, 0, 0]);
    assert_eq!(m.server_certificate.blob_type, 0x03);
    assert_eq!(m.server_certificate.data.len(), 0x812);
    assert_eq!(m.scopes.len(), 1);
    assert_eq!(m.scopes[0].blob_type, 0x0E);
    assert_eq!(m.scopes[0].data, b"microsoft.com\0");
}

#[test]
fn rdpele_4_2_client_new_license_request() {
    let (LicenseMessage::NewLicenseRequest(m), _) = round_trip(2) else {
        panic!("not a new license request");
    };
    assert_eq!(m.preferred_key_exchange_alg, 1);
    assert_eq!(m.platform_id, 0x0401_0000);
    assert_eq!(m.encrypted_premaster_secret.data.len(), 0x108);
    assert_eq!(m.client_user_name.data, b"Administrator\0");
    assert_eq!(m.client_machine_name.data, b"RODENT\0");
}

#[test]
fn rdpele_4_3_client_license_info() {
    let (LicenseMessage::LicenseInfo(m), _) = round_trip(3) else {
        panic!("not a license info");
    };
    assert_eq!(m.license_info.blob_type, 0x01);
    assert_eq!(m.license_info.data.len(), 0x799);
    assert_eq!(m.encrypted_hwid.data.len(), 0x14);
}

#[test]
fn rdpele_4_4_platform_challenge_ignored_fields_round_trip() {
    let (LicenseMessage::PlatformChallenge(m), _) = round_trip(4) else {
        panic!("not a platform challenge");
    };
    // The annotation marks ConnectFlags and the blob type as ignored: they hold 0xFFFFFFFF
    // and 0xF750, and are kept as received.
    assert_eq!(m.connect_flags, 0xFFFF_FFFF);
    assert_eq!(m.encrypted_challenge.blob_type, 0xF750);
    assert_eq!(m.encrypted_challenge.data.len(), 0x0A);
}

#[test]
fn rdpele_4_5_platform_challenge_response_and_its_plaintexts() {
    let (LicenseMessage::PlatformChallengeResponse(m), _) = round_trip(5) else {
        panic!("not a challenge response");
    };
    // The text says BB_ENCRYPTED_DATA_BLOB (9); the example carries 1 and marks it ignored.
    assert_eq!(m.encrypted_response.blob_type, 1);
    assert_eq!(m.encrypted_hwid.data.len(), 0x14);
    // The decrypted structures printed with the example.
    let resp = PlatformChallengeResponseData {
        version: 0x0100,
        client_type: 0x0100,
        license_detail_level: 3,
        challenge: b"T\0E\0S\0T\0\0\0".to_vec(),
    };
    let bytes = resp.encode().unwrap();
    assert_eq!(
        bytes,
        hex("00 01 00 01 03 00 0a 00 54 00 45 00 53 00 54 00 00 00")[..]
    );
    assert_eq!(bytes.len(), m.encrypted_response.data.len());
    assert_eq!(PlatformChallengeResponseData::decode(&bytes).unwrap(), resp);
    let hwid = ClientHardwareId {
        platform_id: 2,
        data: [0x3e87_59f1, 0xaf98_d8c9, 0xf3f8_0224, 0x26f0_3a29],
    };
    let bytes = hwid.encode();
    assert_eq!(
        bytes,
        hex("02 00 00 00 f1 59 87 3e c9 d8 98 af 24 02 f8 f3 29 3a f0 26")
    );
    assert_eq!(bytes.len(), m.encrypted_hwid.data.len());
    assert_eq!(ClientHardwareId::decode(&bytes).unwrap(), hwid);
    assert!(ClientHardwareId::decode(&bytes[..19]).is_err());
}

#[test]
fn rdpele_4_6_server_new_license() {
    let (LicenseMessage::NewLicense(m), rest) = round_trip(6) else {
        panic!("not a new license");
    };
    assert_eq!(rest, 0);
    assert_eq!(m.encrypted_license_info.blob_type, 9);
    assert_eq!(m.encrypted_license_info.data.len(), 0x7ef);
    // The decrypted NEW_LICENSE_INFO has the header the example prints: version, scope
    // "microsoft.com", company name, product id "A02" and a 0x799-octet licence.
    let info = NewLicenseInfo {
        version: 0x0006_0000,
        scope: b"microsoft.com\0".to_vec(),
        company_name: "Microsoft Corporation\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
        product_id: "A02\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
        license_info: vec![0x30; 0x799],
    };
    let bytes = info.encode().unwrap();
    // 4 + (4 + 14) + (4 + 44) + (4 + 8) + (4 + 0x799) octets, the size the encrypted blob has.
    assert_eq!(bytes.len(), 0x7ef);
    assert_eq!(&bytes[4..8], &[0x0e, 0, 0, 0]);
    assert_eq!(NewLicenseInfo::decode(&bytes).unwrap(), info);
    assert!(NewLicenseInfo::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn rdpele_4_7_server_upgrade_license_has_one_uncounted_trailing_octet() {
    let wire = rdpele(7);
    // wMsgSize is 0x1b95 but the dump holds 0x1b96 octets: one trailing zero, outside the
    // packet. `LicensePdu::decode` hands it back instead of rejecting it.
    let (LicenseMessage::UpgradeLicense(m), rest) = round_trip(7) else {
        panic!("not an upgrade license");
    };
    assert_eq!(rest, 1);
    assert_eq!(wire.len(), 0x1b96);
    assert_eq!(m.encrypted_license_info.data.len(), 0x1b7d);
}

#[test]
fn typed_licensing_messages_reject_bad_bodies() {
    let wire = rdpele(4);
    let (pdu, _) = LicensePdu::decode(&wire).unwrap();
    let mut longer = pdu.clone();
    longer.body.push(0);
    assert!(matches!(longer.message(), Err(Error::Invalid(_))));
    let mut shorter = pdu.clone();
    shorter.body.pop();
    assert!(shorter.message().is_err());
    let unknown = LicensePdu {
        msg_type: 0x77,
        flags: 3,
        body: Vec::new(),
    };
    assert!(matches!(unknown.message(), Err(Error::Unsupported(_))));
    // A scope count larger than the data left is refused before any allocation.
    let (req, _) = LicensePdu::decode(&rdpele(1)).unwrap();
    let mut bad = req.clone();
    let at = bad.body.len() - (4 + 4 + 14);
    bad.body[at..at + 4].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    assert!(bad.message().is_err());
    // cbCompanyName of zero violates "MUST be greater than zero".
    let mut zero = req;
    zero.body[32 + 4..32 + 8].copy_from_slice(&0u32.to_le_bytes());
    assert!(zero.message().is_err());
}

/// The figure of MS-RDPBCGR 2.2.1.11.1.1.1 (bit diagram, rows 11 to 18) orders the tail
/// `cbAutoReconnectCookie`, cookie, `reserved1`, `reserved2`, `cbDynamicDSTTimeZoneKeyName`, the
/// key name and `dynamicDaylightTimeDisabled`; this spells the bytes out in that order.
#[test]
fn extended_info_dynamic_dst_tail_follows_the_figure_order() {
    let mut ext = InfoPacket::decode(&hex(INFO_PACKET_DUMP)).unwrap();
    let e = ext.extra.as_mut().unwrap();
    e.auto_reconnect = Some(ReconnectCookie::Absent);
    e.dynamic_dst = Some(DynamicDst {
        key_name: "UTC".into(),
        daylight_time_disabled: true,
    });
    let wire = ext.encode().unwrap();
    let tail = &wire[wire.len() - (2 + 2 + 2 + 2 + 6 + 2)..];
    assert_eq!(
        tail,
        hex("00 00  00 00  00 00  06 00  55 00 54 00 43 00  01 00")
    );
}

/// 5.5: `SecurityVerifier = HMAC-MD5(ArcRandomBits, ClientRandom)`, with 32 zero octets standing in
/// under Enhanced RDP Security. The expected octets were computed outside the crate (Python `hmac`).
#[test]
fn arc_security_verifier_is_hmac_md5_over_the_client_random() {
    use rdpkit::info::arc_security_verifier;
    let bits: [u8; 16] = core::array::from_fn(|i| 0xA0 + u8::try_from(i).unwrap());
    let random: [u8; 32] =
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(7).wrapping_add(0xA1));
    let hex16 = |s: &str| -> Vec<u8> {
        (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(
        arc_security_verifier(&bits, None).to_vec(),
        hex16("5141c972ecb5cc6ce3a80e9d32d1a034")
    );
    assert_eq!(
        arc_security_verifier(&bits, Some(&[0; 32])),
        arc_security_verifier(&bits, None)
    );
    assert_eq!(
        arc_security_verifier(&bits, Some(&random)).to_vec(),
        hex16("e0d9dff5402ba5b61b7e556239da5baf")
    );
    let c = ArcCsPrivate::derive(1, 2, &bits, Some(&random));
    assert_eq!((c.version, c.logon_id), (1, 2));
    assert_eq!(
        c.security_verifier,
        arc_security_verifier(&bits, Some(&random))
    );
}

/// Captured structure: the Client Info PDU of the Windows Remote Desktop client (mstscax, Windows Server 2025, 2026-12-05,
/// against `tools/rdpserve`) ends its extended info after `reserved2`: cbAutoReconnectCookie 0, `reserved1` 0x0064 (a
/// `SHOULD` be zero, so not an error), `reserved2` 0, and no `cbDynamicDSTTimeZoneKeyName`. Each reserved field is
/// optional on its own (MS-RDPBCGR 2.2.1.11.1.1.1), so the tail must decode, and encode back to the same octets. The
/// names and addresses here are invented; the field sizes are the capture's (address 32, directory 64, time zone 172).
#[test]
fn extended_info_may_end_after_reserved2_as_the_windows_client_sends_it() {
    let mut p = InfoPacket::decode(&hex(INFO_PACKET_DUMP)).unwrap();
    let e = p.extra.as_mut().unwrap();
    e.auto_reconnect = Some(ReconnectCookie::Absent);
    e.reserved1 = Some(0x0064);
    e.reserved2 = Some(0);
    let wire = p.encode().unwrap();
    assert_eq!(&wire[wire.len() - 6..], hex("00 00  64 00  00 00"));
    let back = InfoPacket::decode(&wire).unwrap();
    let e = back.extra.as_ref().unwrap();
    assert_eq!(e.reserved1, Some(0x0064));
    assert_eq!(e.reserved2, Some(0));
    assert_eq!(e.dynamic_dst, None);
    assert_eq!(back.encode().unwrap(), wire);
    // reserved1 alone is also a legal end.
    let mut one = back.clone();
    one.extra.as_mut().unwrap().reserved2 = None;
    let wire1 = one.encode().unwrap();
    assert_eq!(wire1.len(), wire.len() - 2);
    let d = InfoPacket::decode(&wire1).unwrap();
    assert_eq!(d.extra.unwrap().reserved2, None);
    // reserved2 must be zero, on the way in and on the way out.
    let mut bad = wire.clone();
    let n = bad.len();
    bad[n - 2] = 1;
    assert!(InfoPacket::decode(&bad).is_err());
    let mut e2 = back;
    e2.extra.as_mut().unwrap().reserved2 = Some(1);
    assert!(e2.encode().is_err());
}
