//! Second independent reading, part 10 (see `docs/notes/second-reader.md`): the licensing server
//! layouts and key schedule (`licensing_server`, MS-RDPELE 2.2.x, 3.2, 5.1.2 to 5.1.5, and the
//! MS-RDPBCGR 2.2.1.12.1 preamble, blob and error structures they use).
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`
//! of MS-RDPELE 2.2.1 to 2.2.2.8, 3.1.5.1, 3.2.5.x, 5.1.1 to 5.1.5 and MS-RDPBCGR 2.2.1.12.1.1 to
//! 2.2.1.12.1.3), not from the code or the module's own tests. Every octet string below was
//! produced by a separate Python program (hashlib MD5 and SHA-1, a 10-line RC4, Python integers for
//! the RSA public operation) from the field tables and formulas, with values different from the
//! specification's 4.x dumps and from `tests/licensing_server.rs`; the values were pasted here as
//! literals. Each item is decoded through the public API, its fields asserted and re-encoded, and
//! the server's own output is compared with the literal octets.

#![allow(clippy::too_many_lines, clippy::type_complexity)]

use rdpkit::credssp::crypto::md5;
use rdpkit::info::{
    self, BB_CERTIFICATE_BLOB, BB_CLIENT_MACHINE_NAME_BLOB, BB_CLIENT_USER_NAME_BLOB, BB_DATA_BLOB,
    BB_ENCRYPTED_DATA_BLOB, BB_ERROR_BLOB, BB_KEY_EXCHG_ALG_BLOB, BB_RANDOM_BLOB, BB_SCOPE_BLOB,
    ClientHardwareId, LicenseErrorMessage, LicenseMessage, LicensePdu, NewLicenseInfo,
    PlatformChallengeResponseData, ProductInfo,
};
use rdpkit::licensing_server::{
    self, IssueError, IssueRequest, LicenseStatus, LicenseStore, LicensingConfig, LicensingKeys,
    LicensingOutcome, LicensingServer, ServerState,
};
use rdpkit::security::{RsaPrivateKey, sha1};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn roundtrip(octets: &[u8]) -> LicenseMessage {
    let (pdu, rest) = LicensePdu::decode(octets).unwrap();
    assert_eq!(rest, &[] as &[u8]);
    assert_eq!(pdu.encode().unwrap(), octets);
    let msg = pdu.message().unwrap();
    // Re-encoding the typed message with the same preamble flags gives the octets back.
    assert_eq!(
        LicensePdu::from_message(&msg, pdu.flags)
            .unwrap()
            .encode()
            .unwrap(),
        octets
    );
    assert_eq!(msg.msg_type(), pdu.msg_type);
    msg
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0u16])
        .flat_map(u16::to_le_bytes)
        .collect()
}

// ---- vectors (Python-produced; see the header) -------------------------------------------------

const SERVER_RANDOM: &str = "40 43 46 49 4c 4f 52 55 58 5b 5e 61 64 67 6a 6d 70 73 76 79 7c 7f 82 85 \
    88 8b 8e 91 94 97 9a 9d";
const CLIENT_RANDOM: &str = "90 8e 8c 8a 88 86 84 82 80 7e 7c 7a 78 76 74 72 70 6e 6c 6a 68 66 64 62 \
    60 5e 5c 5a 58 56 54 52";
const PREMASTER: &str = "13 1a 21 28 2f 36 3d 44 4b 52 59 60 67 6e 75 7c 83 8a 91 98 9f a6 ad b4 \
    bb c2 c9 d0 d7 de e5 ec f3 fa 01 08 0f 16 1d 24 2b 32 39 40 47 4e 55 5c";
const MASTER_SECRET: &str = "1a c0 04 3d 2d 29 6d 89 db 79 a4 e2 35 33 da b1 03 d3 49 07 7e 1a d0 d2 \
    a5 ff 52 43 41 8c 1e a4 dd 11 21 3d 83 ff 04 1a 9a 26 c5 e2 ba c7 9c cb";
const SESSION_KEY_BLOB: &str = "e0 04 51 a7 ba 71 29 9c 27 52 53 b8 ec 3d 6c e5 03 93 46 25 42 7e 3e 68 \
    6a 44 b7 42 91 90 4f f6 a3 db 45 f5 b0 e7 20 53 b2 a2 47 d6 66 57 ad 20";
const MAC_SALT_KEY: &str = "e0 04 51 a7 ba 71 29 9c 27 52 53 b8 ec 3d 6c e5";
const ENCRYPTION_KEY: &str = "d0 c9 94 45 47 e9 e3 4a 21 cd e5 3f 73 ed f8 32";
const ENCRYPTED_PREMASTER: &str = "73 e8 61 61 0e 81 41 ce 8e 84 52 e6 58 40 39 da 3c 4f f7 4e 29 21 82 a2 \
    12 99 4a 44 86 c3 dc 38 d5 f3 e7 7d ed 9e 35 3e 33 1f 92 29 46 50 b3 4b \
    4e 50 ac c0 18 71 74 d1 9b da df a5 6a f0 95 9e";

const SERVER_LICENSE_REQUEST: &str = "01 03 6e 00 40 43 46 49 4c 4f 52 55 58 5b 5e 61 64 67 6a 6d 70 73 76 79 \
    7c 7f 82 85 88 8b 8e 91 94 97 9a 9d 00 00 0a 00 10 00 00 00 43 00 6f 00 \
    6e 00 74 00 6f 00 73 00 6f 00 00 00 08 00 00 00 41 00 30 00 32 00 00 00 \
    0d 00 04 00 01 00 00 00 03 00 05 00 de ad be ef 01 02 00 00 00 0e 00 05 \
    00 6c 61 62 31 00 0e 00 04 00 7a 65 64 00";
const CLIENT_NEW_LICENSE_REQUEST: &str = "13 03 8a 00 01 00 00 00 05 00 02 03 90 8e 8c 8a 88 86 84 82 80 7e 7c 7a \
    78 76 74 72 70 6e 6c 6a 68 66 64 62 60 5e 5c 5a 58 56 54 52 02 00 48 00 \
    73 e8 61 61 0e 81 41 ce 8e 84 52 e6 58 40 39 da 3c 4f f7 4e 29 21 82 a2 \
    12 99 4a 44 86 c3 dc 38 d5 f3 e7 7d ed 9e 35 3e 33 1f 92 29 46 50 b3 4b \
    4e 50 ac c0 18 71 74 d1 9b da df a5 6a f0 95 9e 00 00 00 00 00 00 00 00 \
    0f 00 04 00 62 6f 62 00 10 00 06 00 48 4f 53 54 37 00";
const SERVER_PLATFORM_CHALLENGE: &str = "02 03 28 00 00 00 00 00 09 00 0c 00 4e d1 a6 c3 4b da 59 99 80 48 b0 36 \
    a9 7b eb 3a 30 c9 85 de d1 55 ec d8 08 77 4f 2c";
const CLIENT_PCR: &str = "15 03 44 00 09 00 14 00 3f b2 f5 78 7d fc 42 91 68 80 58 be 23 70 f7 8a \
    46 07 8a a2 09 00 14 00 3a b3 f7 84 da 5f ec 30 ad 51 b9 4b d2 95 22 43 \
    0b 7e e3 bf 00 75 2a 9f 5b a7 92 27 ee 7a 4e 29 f1 8a 11 10";
const SERVER_NEW_LICENSE: &str = "03 03 4f 00 09 00 37 00 3f b3 ff 87 7b fc 4e 91 75 83 69 cb 16 46 e0 82 \
    df ee 31 01 88 35 60 a2 1b 17 25 6f bf 4f 7c 9a 10 7d 58 d4 f9 d2 bb 9e \
    7b c5 c0 23 90 50 2b ee 24 08 1c a7 ac ca f3 7f 79 5e 57 70 d3 65 7a f2 \
    ac 9c 3d 16 c2 97 90";
const SERVER_UPGRADE_LICENSE: &str = "04 03 4f 00 09 00 37 00 3f b3 ff 87 7b fc 4e 91 75 83 69 cb 16 46 e0 82 \
    df ee 31 01 88 35 60 a2 1b 17 25 6f bf 4f 7c 9a 10 7d 58 d4 f9 d2 bb 9e \
    7b c5 c0 23 90 50 2b ee 24 08 1c a7 ac ca f3 7f 79 5e 57 70 d3 65 7a f2 \
    ac 9c 3d 16 c2 97 90";
const CLIENT_LICENSE_INFO: &str = "12 03 ab 00 01 00 00 00 05 00 02 03 90 8e 8c 8a 88 86 84 82 80 7e 7c 7a \
    78 76 74 72 70 6e 6c 6a 68 66 64 62 60 5e 5c 5a 58 56 54 52 02 00 48 00 \
    73 e8 61 61 0e 81 41 ce 8e 84 52 e6 58 40 39 da 3c 4f f7 4e 29 21 82 a2 \
    12 99 4a 44 86 c3 dc 38 d5 f3 e7 7d ed 9e 35 3e 33 1f 92 29 46 50 b3 4b \
    4e 50 ac c0 18 71 74 d1 9b da df a5 6a f0 95 9e 00 00 00 00 00 00 00 00 \
    01 00 07 00 ca fe ba be 01 02 03 01 00 14 00 3a b3 f7 84 da 5f ec 30 ad \
    51 b9 4b d2 95 22 43 0b 7e e3 bf 8c e1 b7 9a 54 6d 61 65 56 76 65 9f 5b \
    d6 cb 8c";
const CLIENT_LICENSE_INFO_BAD_MAC: &str = "12 03 ab 00 01 00 00 00 05 00 02 03 90 8e 8c 8a 88 86 84 82 80 7e 7c 7a \
    78 76 74 72 70 6e 6c 6a 68 66 64 62 60 5e 5c 5a 58 56 54 52 02 00 48 00 \
    73 e8 61 61 0e 81 41 ce 8e 84 52 e6 58 40 39 da 3c 4f f7 4e 29 21 82 a2 \
    12 99 4a 44 86 c3 dc 38 d5 f3 e7 7d ed 9e 35 3e 33 1f 92 29 46 50 b3 4b \
    4e 50 ac c0 18 71 74 d1 9b da df a5 6a f0 95 9e 00 00 00 00 00 00 00 00 \
    01 00 07 00 ca fe ba be 01 02 03 01 00 14 00 3a b3 f7 84 da 5f ec 30 ad \
    51 b9 4b d2 95 22 43 0b 7e e3 bf 8d e1 b7 9a 54 6d 61 65 56 76 65 9f 5b \
    d6 cb 8c";
const NEW_LICENSE_INFO_PLAIN: &str = "00 00 0a 00 05 00 00 00 6c 61 62 31 00 10 00 00 00 43 00 6f 00 6e 00 74 \
    00 6f 00 73 00 6f 00 00 00 08 00 00 00 41 00 30 00 32 00 00 00 06 00 00 \
    00 30 82 01 00 ee ff";
const PCRD_PLAIN: &str = "00 01 00 ff 03 00 0c 00 71 62 53 44 35 26 17 08 99 aa bb cc";
const HWID_PLAIN: &str = "05 00 02 03 a4 a3 a2 a1 b4 b3 b2 b1 c4 c3 c2 c1 d4 d3 d2 d1";
const CHALLENGE_PLAIN: &str = "71 62 53 44 35 26 17 08 99 aa bb cc";
const ERR_INVALID_CLIENT_ABORT: &str = "ff 03 10 00 08 00 00 00 01 00 00 00 04 00 00 00";
const ERR_INVALID_MAC_ABORT: &str = "ff 03 10 00 03 00 00 00 01 00 00 00 04 00 00 00";
const ERR_VALID_CLIENT: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";
const ERR_NO_LICENSE_SERVER_ABORT: &str = "ff 03 10 00 06 00 00 00 01 00 00 00 04 00 00 00";

// Key pair of MS-RDPBCGR 4.8 (the same 512-bit pair `tests/licensing_server.rs` uses; a key is not a
// vector, and the Python program used the modulus below for the RSA public operation).
const KEY_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
const KEY_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";

// =============================================================================================
// Constants (MS-RDPBCGR 2.2.1.12.1.1 to 2.2.1.12.1.3, 2.2.1.12.1.2; MS-RDPELE 2.2.2.x)
// =============================================================================================

#[test]
fn preamble_types_flags_and_versions_match_2_2_1_12_1_1() {
    assert_eq!(info::LICENSE_REQUEST, 0x01);
    assert_eq!(info::PLATFORM_CHALLENGE, 0x02);
    assert_eq!(info::NEW_LICENSE, 0x03);
    assert_eq!(info::UPGRADE_LICENSE, 0x04);
    assert_eq!(info::LICENSE_INFO, 0x12);
    assert_eq!(info::NEW_LICENSE_REQUEST, 0x13);
    assert_eq!(info::PLATFORM_CHALLENGE_RESPONSE, 0x15);
    assert_eq!(info::ERROR_ALERT, 0xFF);
    assert_eq!(info::LICENSE_VERSION_MASK, 0x0F);
    assert_eq!(info::EXTENDED_ERROR_MSG_SUPPORTED, 0x80);
    assert_eq!(info::PREAMBLE_VERSION_2_0, 0x2);
    assert_eq!(info::PREAMBLE_VERSION_3_0, 0x3);
    assert_eq!(info::LICENSE_PREAMBLE_LEN, 4);
}

#[test]
fn error_codes_state_transitions_and_blob_types_match_2_2_1_12_1_2_and_3() {
    assert_eq!(info::ERR_INVALID_SERVER_CERTIFICATE, 0x01);
    assert_eq!(info::ERR_NO_LICENSE, 0x02);
    assert_eq!(info::ERR_INVALID_MAC, 0x03);
    assert_eq!(info::ERR_INVALID_SCOPE, 0x04);
    assert_eq!(info::ERR_NO_LICENSE_SERVER, 0x06);
    assert_eq!(info::STATUS_VALID_CLIENT, 0x07);
    assert_eq!(info::ERR_INVALID_CLIENT, 0x08);
    assert_eq!(info::ERR_INVALID_PRODUCTID, 0x0B);
    assert_eq!(info::ERR_INVALID_MESSAGE_LEN, 0x0C);
    assert_eq!(info::ST_TOTAL_ABORT, 0x01);
    assert_eq!(info::ST_NO_TRANSITION, 0x02);
    assert_eq!(info::ST_RESET_PHASE_TO_START, 0x03);
    assert_eq!(info::ST_RESEND_LAST_MESSAGE, 0x04);
    assert_eq!(BB_DATA_BLOB, 0x0001);
    assert_eq!(BB_RANDOM_BLOB, 0x0002);
    assert_eq!(BB_CERTIFICATE_BLOB, 0x0003);
    assert_eq!(BB_ERROR_BLOB, 0x0004);
    assert_eq!(BB_ENCRYPTED_DATA_BLOB, 0x0009);
    assert_eq!(BB_KEY_EXCHG_ALG_BLOB, 0x000D);
    assert_eq!(BB_SCOPE_BLOB, 0x000E);
    assert_eq!(BB_CLIENT_USER_NAME_BLOB, 0x000F);
    assert_eq!(BB_CLIENT_MACHINE_NAME_BLOB, 0x0010);
    assert_eq!(info::KEY_EXCHANGE_ALG_RSA, 0x0000_0001);
    assert_eq!(licensing_server::KEY_EXCHANGE_ALG_RSA, 0x0000_0001);
    assert_eq!(licensing_server::PLATFORM_CHALLENGE_VERSION, 0x0100);
}

// =============================================================================================
// Message layouts, decoded from hand-typed octets
// =============================================================================================

#[test]
fn preamble_layout_size_counts_the_preamble_and_padding_follows() {
    // bMsgType, flags (EXTENDED_ERROR_MSG_SUPPORTED | version 3), wMsgSize 16 (little endian).
    let mut octets = hex("ff 83 10 00 0c 00 00 00 02 00 00 00 04 00 00 00");
    octets.extend_from_slice(&[0xAA, 0xBB]); // padding after a decrypted packet
    let (pdu, rest) = LicensePdu::decode(&octets).unwrap();
    assert_eq!(rest, [0xAA, 0xBB]);
    assert_eq!(pdu.msg_type, 0xFF);
    assert_eq!(pdu.flags, 0x83);
    assert_eq!(pdu.flags & info::LICENSE_VERSION_MASK, 3);
    assert_eq!(pdu.flags & info::EXTENDED_ERROR_MSG_SUPPORTED, 0x80);
    assert_eq!(pdu.body.len(), 12);
    let e = pdu.error_message().unwrap();
    assert_eq!(e.error_code, info::ERR_INVALID_MESSAGE_LEN);
    assert_eq!(e.state_transition, info::ST_NO_TRANSITION);
    assert_eq!(e.error_info.data, Vec::<u8>::new());
    assert_eq!(pdu.encode().unwrap(), &octets[..16]);
    // A wMsgSize above the buffer, or below the four octets of the preamble, is refused.
    assert!(LicensePdu::decode(&hex("ff 03 11 00 0c 00 00 00 02 00 00 00 04 00 00 00")).is_err());
    assert!(LicensePdu::decode(&hex("ff 03 03 00")).is_err());
}

#[test]
fn license_error_message_layout_with_and_without_error_info() {
    // dwErrorCode, dwStateTransition, then LICENSE_BINARY_BLOB {wBlobType, wBlobLen, data}.
    let octets = hex("ff 03 13 00 04 00 00 00 03 00 00 00 04 00 03 00 e1 e2 e3");
    let LicenseMessage::Error(e) = roundtrip(&octets) else {
        panic!("not an error");
    };
    assert_eq!(e.error_code, info::ERR_INVALID_SCOPE);
    assert_eq!(e.state_transition, info::ST_RESET_PHASE_TO_START);
    assert_eq!(e.error_info.blob_type, BB_ERROR_BLOB);
    assert_eq!(e.error_info.data, [0xE1, 0xE2, 0xE3]);
    // wBlobLen 0: the blobData field is absent and the type is ignored (2.2.1.12.1.2).
    let octets = hex("ff 03 10 00 07 00 00 00 02 00 00 00 77 66 00 00");
    let (pdu, _) = LicensePdu::decode(&octets).unwrap();
    let e = pdu.error_message().unwrap();
    assert_eq!(e.error_code, info::STATUS_VALID_CLIENT);
    assert_eq!(e.error_info.data.len(), 0);
    assert_eq!(
        LicenseErrorMessage::valid_client().error_code,
        info::STATUS_VALID_CLIENT
    );
    assert_eq!(
        LicenseErrorMessage::valid_client().state_transition,
        info::ST_NO_TRANSITION
    );
}

#[test]
fn server_license_request_layout_2_2_2_1() {
    let octets = hex(SERVER_LICENSE_REQUEST);
    let LicenseMessage::LicenseRequest(r) = roundtrip(&octets) else {
        panic!("not a license request");
    };
    assert_eq!(r.server_random, arr::<32>(SERVER_RANDOM));
    assert_eq!(r.product_info.version, 0x000A_0000);
    assert_eq!(r.product_info.company_name, utf16z("Contoso"));
    assert_eq!(r.product_info.product_id, utf16z("A02"));
    assert_eq!(r.key_exchange_list.blob_type, BB_KEY_EXCHG_ALG_BLOB);
    assert_eq!(r.key_exchange_list.data, [1, 0, 0, 0]);
    assert_eq!(r.server_certificate.blob_type, BB_CERTIFICATE_BLOB);
    assert_eq!(r.server_certificate.data, [0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
    // ScopeList: ScopeCount (UINT32) then that many BB_SCOPE_BLOBs of null-terminated ANSI names.
    assert_eq!(r.scopes.len(), 2);
    assert_eq!(r.scopes[0].blob_type, BB_SCOPE_BLOB);
    assert_eq!(r.scopes[0].data, b"lab1\0");
    assert_eq!(r.scopes[1].data, b"zed\0");
    // PRODUCT_INFO: cbCompanyName counts the terminator (0x10 = "Contoso" 7 + 1 UTF-16 units).
    assert_eq!(&octets[4 + 32 + 4..4 + 32 + 8], [0x10, 0, 0, 0]);
}

#[test]
fn server_license_request_with_no_certificate_and_no_scopes() {
    // wBlobLen 0 for ServerCertificate (the type is then ignored, 2.2.2.1) and ScopeCount 0.
    let mut body = hex(SERVER_RANDOM);
    body.extend(hex(
        "00 00 0a 00 04 00 00 00 41 00 00 00 04 00 00 00 41 00 00 00",
    ));
    body.extend(hex("0d 00 04 00 01 00 00 00"));
    body.extend(hex("03 00 00 00"));
    body.extend(hex("00 00 00 00"));
    let mut octets = vec![0x01, 0x03];
    octets.extend(u16::try_from(body.len() + 4).unwrap().to_le_bytes());
    octets.extend(body);
    let LicenseMessage::LicenseRequest(r) = roundtrip(&octets) else {
        panic!("not a license request");
    };
    assert_eq!(r.server_certificate.data.len(), 0);
    assert_eq!(r.scopes.len(), 0);
    assert_eq!(r.product_info.company_name, [0x41, 0x00, 0x00, 0x00]);
}

#[test]
fn client_new_license_request_layout_2_2_2_2() {
    let octets = hex(CLIENT_NEW_LICENSE_REQUEST);
    let LicenseMessage::NewLicenseRequest(m) = roundtrip(&octets) else {
        panic!("not a new license request");
    };
    assert_eq!(m.preferred_key_exchange_alg, 1);
    assert_eq!(m.platform_id, 0x0302_0005);
    assert_eq!(m.client_random, arr::<32>(CLIENT_RANDOM));
    assert_eq!(m.encrypted_premaster_secret.blob_type, BB_RANDOM_BLOB);
    // 64 octets of ciphertext (a 512-bit modulus) and 8 of zero padding.
    assert_eq!(m.encrypted_premaster_secret.data.len(), 72);
    assert_eq!(
        m.encrypted_premaster_secret.data[..64],
        hex(ENCRYPTED_PREMASTER)[..]
    );
    assert_eq!(m.encrypted_premaster_secret.data[64..], [0u8; 8]);
    assert_eq!(m.client_user_name.blob_type, BB_CLIENT_USER_NAME_BLOB);
    assert_eq!(m.client_user_name.data, b"bob\0");
    assert_eq!(m.client_machine_name.blob_type, BB_CLIENT_MACHINE_NAME_BLOB);
    assert_eq!(m.client_machine_name.data, b"HOST7\0");
}

#[test]
fn client_license_info_layout_2_2_2_3() {
    let octets = hex(CLIENT_LICENSE_INFO);
    let LicenseMessage::LicenseInfo(m) = roundtrip(&octets) else {
        panic!("not a license info");
    };
    assert_eq!(m.preferred_key_exchange_alg, 1);
    assert_eq!(m.platform_id, 0x0302_0005);
    assert_eq!(m.client_random, arr::<32>(CLIENT_RANDOM));
    assert_eq!(m.encrypted_premaster_secret.blob_type, BB_RANDOM_BLOB);
    assert_eq!(m.license_info.blob_type, BB_DATA_BLOB);
    assert_eq!(m.license_info.data, [0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3]);
    assert_eq!(m.encrypted_hwid.data.len(), 20);
    // MACData is the last 16 octets, a bare array, with no blob header.
    assert_eq!(m.mac_data, octets[octets.len() - 16..]);
}

#[test]
fn client_hardware_id_layout_2_2_2_3_1() {
    let h = ClientHardwareId::decode(&hex(HWID_PLAIN)).unwrap();
    assert_eq!(h.platform_id, 0x0302_0005);
    assert_eq!(h.data, [0xA1A2_A3A4, 0xB1B2_B3B4, 0xC1C2_C3C4, 0xD1D2_D3D4]);
    assert_eq!(h.encode(), hex(HWID_PLAIN));
    assert!(ClientHardwareId::decode(&hex(HWID_PLAIN)[..19]).is_err());
}

#[test]
fn server_platform_challenge_layout_2_2_2_4() {
    let octets = hex(SERVER_PLATFORM_CHALLENGE);
    let LicenseMessage::PlatformChallenge(m) = roundtrip(&octets) else {
        panic!("not a platform challenge");
    };
    // ConnectFlags is reserved (4 octets), then the blob, then MACData (16 octets, bare).
    assert_eq!(m.connect_flags, 0);
    assert_eq!(m.encrypted_challenge.blob_type, BB_ENCRYPTED_DATA_BLOB);
    assert_eq!(m.encrypted_challenge.data.len(), 12);
    assert_eq!(m.mac_data, octets[octets.len() - 16..]);
    // A Reserved field and a blob type that are "ignored" in the spec's own dump (4.4) are kept
    // as received.
    let mut odd = octets.clone();
    odd[4..8].copy_from_slice(&[0xFF; 4]);
    odd[8..10].copy_from_slice(&[0x50, 0xF7]);
    let LicenseMessage::PlatformChallenge(m) = roundtrip(&odd) else {
        panic!("not a platform challenge");
    };
    assert_eq!(m.connect_flags, 0xFFFF_FFFF);
    assert_eq!(m.encrypted_challenge.blob_type, 0xF750);
}

#[test]
fn client_platform_challenge_response_layout_2_2_2_5() {
    let octets = hex(CLIENT_PCR);
    let LicenseMessage::PlatformChallengeResponse(m) = roundtrip(&octets) else {
        panic!("not a challenge response");
    };
    assert_eq!(m.encrypted_response.blob_type, BB_ENCRYPTED_DATA_BLOB);
    assert_eq!(m.encrypted_response.data.len(), 20);
    assert_eq!(m.encrypted_hwid.blob_type, BB_ENCRYPTED_DATA_BLOB);
    assert_eq!(m.encrypted_hwid.data.len(), 20);
    assert_eq!(m.mac_data, octets[octets.len() - 16..]);
}

#[test]
fn platform_challenge_response_data_layout_2_2_2_5_1() {
    let d = PlatformChallengeResponseData::decode(&hex(PCRD_PLAIN)).unwrap();
    assert_eq!(d.version, 0x0100);
    assert_eq!(d.client_type, 0xFF00); // OTHER_PLATFORMCHALLENGE_TYPE
    assert_eq!(d.license_detail_level, 3); // LICENSE_DETAIL_DETAIL
    assert_eq!(d.challenge, hex(CHALLENGE_PLAIN));
    assert_eq!(d.encode().unwrap(), hex(PCRD_PLAIN));
    // wClientType 0x0200 (Win16), 0x0300 (WinCE); detail level 1 and 2; wVersion then wClientType
    // are the two halves of the first row, wLicenseDetailLevel and cbChallenge of the second.
    for (octets, ty, level) in [
        ("00 01 00 02 01 00 02 00 aa bb", 0x0200u16, 1u16),
        ("00 01 00 03 02 00 00 00", 0x0300, 2),
        ("00 01 00 01 03 00 01 00 5a", 0x0100, 3),
    ] {
        let d = PlatformChallengeResponseData::decode(&hex(octets)).unwrap();
        assert_eq!(d.version, 0x0100);
        assert_eq!(d.client_type, ty);
        assert_eq!(d.license_detail_level, level);
        assert_eq!(d.encode().unwrap(), hex(octets));
    }
    // Nothing may follow the challenge.
    let mut long = hex(PCRD_PLAIN);
    long.push(0);
    assert!(PlatformChallengeResponseData::decode(&long).is_err());
}

#[test]
fn new_license_info_layout_2_2_2_6_1() {
    let n = NewLicenseInfo::decode(&hex(NEW_LICENSE_INFO_PLAIN)).unwrap();
    assert_eq!(n.version, 0x000A_0000);
    assert_eq!(n.scope, b"lab1\0");
    assert_eq!(n.company_name, utf16z("Contoso"));
    assert_eq!(n.product_id, utf16z("A02"));
    assert_eq!(n.license_info, [0x30, 0x82, 0x01, 0x00, 0xEE, 0xFF]);
    assert_eq!(n.encode().unwrap(), hex(NEW_LICENSE_INFO_PLAIN));
}

#[test]
fn server_new_and_upgrade_license_share_one_body_2_2_2_6_and_2_2_2_7() {
    let new = hex(SERVER_NEW_LICENSE);
    let upg = hex(SERVER_UPGRADE_LICENSE);
    assert_eq!(new[0], 0x03);
    assert_eq!(upg[0], 0x04);
    assert_eq!(new[1..], upg[1..]);
    let LicenseMessage::NewLicense(a) = roundtrip(&new) else {
        panic!("not a new license");
    };
    let LicenseMessage::UpgradeLicense(b) = roundtrip(&upg) else {
        panic!("not an upgrade license");
    };
    assert_eq!(a, b);
    assert_eq!(a.encrypted_license_info.blob_type, BB_ENCRYPTED_DATA_BLOB);
    assert_eq!(
        a.encrypted_license_info.data.len(),
        hex(NEW_LICENSE_INFO_PLAIN).len()
    );
    assert_eq!(a.mac_data, new[new.len() - 16..]);
}

// =============================================================================================
// Key schedule, MAC and RC4 (5.1.2 to 5.1.5)
// =============================================================================================

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// 5.1.2 written out from the text, with the crate's SHA-1 and MD5 only.
fn schedule(pm: &[u8], cr: &[u8], sr: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let salted = |s: &[u8], i: &[u8], a: &[u8], b: &[u8]| -> Vec<u8> {
        md5(&cat(&[s, &sha1(&cat(&[i, s, a, b]))])).to_vec()
    };
    let mut master = Vec::new();
    for i in [&b"A"[..], b"BB", b"CCC"] {
        master.extend(salted(pm, i, cr, sr));
    }
    let mut blob = Vec::new();
    for i in [&b"A"[..], b"BB", b"CCC"] {
        blob.extend(salted(&master, i, sr, cr));
    }
    let enc = md5(&cat(&[&blob[16..32], cr, sr])).to_vec();
    let salt = blob[..16].to_vec();
    (master, blob, salt, enc)
}

fn mac_5_1_5(salt: &[u8], data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).unwrap().to_le_bytes();
    let inner = sha1(&cat(&[salt, &[0x36; 40], &len, data]));
    md5(&cat(&[salt, &[0x5C; 48], &inner])).to_vec()
}

#[test]
fn key_schedule_5_1_2_matches_the_independent_python_derivation() {
    let pm = hex(PREMASTER);
    let cr = hex(CLIENT_RANDOM);
    let sr = hex(SERVER_RANDOM);
    // The reading written out in the test equals the literals Python printed.
    let (master, blob, salt, enc) = schedule(&pm, &cr, &sr);
    assert_eq!(master.len() * 8, 384, "MasterSecret is 384 bits");
    assert_eq!(blob.len() * 8, 384, "SessionKeyBlob is 384 bits");
    assert_eq!(master, hex(MASTER_SECRET));
    assert_eq!(blob, hex(SESSION_KEY_BLOB));
    assert_eq!(salt, hex(MAC_SALT_KEY));
    assert_eq!(enc, hex(ENCRYPTION_KEY));
    // The crate's keys give the same MAC and RC4 stream. (Literals computed in Python from the
    // literal salt and encryption keys above.)
    let keys = LicensingKeys::derive(
        &arr::<48>(PREMASTER),
        &arr::<32>(CLIENT_RANDOM),
        &arr::<32>(SERVER_RANDOM),
    );
    assert_eq!(
        keys.mac(b"abc").to_vec(),
        hex("4d 0e 58 20 0e ed 05 c0 15 17 a1 e1 52 fa ec bb")
    );
    assert_eq!(
        keys.mac(b"").to_vec(),
        hex("48 57 9e 11 fc ed c2 13 57 34 75 cc e4 cd e1 ae")
    );
    let plain: Vec<u8> = (1..=16).collect();
    let cipher = hex("3e b1 f6 83 7b fa 49 99 10 e8 00 f6 1b 58 ef 92");
    assert_eq!(keys.encrypt(&plain), cipher);
    assert_eq!(keys.decrypt(&cipher), plain);
    assert!(keys.verify(
        b"abc",
        &arr::<16>("4d 0e 58 20 0e ed 05 c0 15 17 a1 e1 52 fa ec bb")
    ));
    assert!(!keys.verify(
        b"abd",
        &arr::<16>("4d 0e 58 20 0e ed 05 c0 15 17 a1 e1 52 fa ec bb")
    ));
}

#[test]
fn mac_5_1_5_pads_and_length_prefix() {
    // The MAC of the test reading equals the Python MAC and the crate's, for data of 0, 3 and 100 octets
    // (the length field is the data length as a little-endian UINT32).
    let (_, _, salt, _) = schedule(&hex(PREMASTER), &hex(CLIENT_RANDOM), &hex(SERVER_RANDOM));
    assert_eq!(
        mac_5_1_5(&salt, b"abc"),
        hex("4d 0e 58 20 0e ed 05 c0 15 17 a1 e1 52 fa ec bb")
    );
    let keys = LicensingKeys::derive(
        &arr::<48>(PREMASTER),
        &arr::<32>(CLIENT_RANDOM),
        &arr::<32>(SERVER_RANDOM),
    );
    let data: Vec<u8> = (0..100u8).collect();
    assert_eq!(keys.mac(&data).to_vec(), mac_5_1_5(&salt, &data));
    // Swapping the two randoms in the derivation gives other keys (the order of 5.1.2 matters).
    let swapped = LicensingKeys::derive(
        &arr::<48>(PREMASTER),
        &arr::<32>(SERVER_RANDOM),
        &arr::<32>(CLIENT_RANDOM),
    );
    assert_ne!(swapped.mac(b"abc"), keys.mac(b"abc"));
}

// =============================================================================================
// The server's own PDUs against the literal octets
// =============================================================================================

struct Store {
    status: LicenseStatus,
    seen_user: Vec<u8>,
    seen_machine: Vec<u8>,
    seen_hwid: Option<ClientHardwareId>,
    seen_platform: u32,
    cached: Vec<Vec<u8>>,
    checked: Vec<Vec<u8>>,
}

fn grant() -> NewLicenseInfo {
    NewLicenseInfo {
        version: 0x000A_0000,
        scope: b"lab1\0".to_vec(),
        company_name: utf16z("Contoso"),
        product_id: utf16z("A02"),
        license_info: vec![0x30, 0x82, 0x01, 0x00, 0xEE, 0xFF],
    }
}

impl LicenseStore for Store {
    fn check(
        &mut self,
        license: &[u8],
        hardware_id: &ClientHardwareId,
        _product_info: &ProductInfo,
    ) -> LicenseStatus {
        self.checked.push(license.to_vec());
        self.seen_hwid = Some(*hardware_id);
        self.status
    }
    fn issue(&mut self, r: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
        self.seen_user = r.client_user_name.to_vec();
        self.seen_machine = r.client_machine_name.to_vec();
        self.seen_hwid = Some(r.hardware_id);
        self.seen_platform = r.platform_id;
        Ok(grant())
    }
    fn upgrade(&mut self, _old: &[u8], r: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
        self.seen_hwid = Some(r.hardware_id);
        Ok(grant())
    }
    fn cache(&mut self, license: &[u8]) {
        self.cached.push(license.to_vec());
    }
}

fn store(status: LicenseStatus) -> Store {
    Store {
        status,
        seen_user: Vec::new(),
        seen_machine: Vec::new(),
        seen_hwid: None,
        seen_platform: 0,
        cached: Vec::new(),
        checked: Vec::new(),
    }
}

fn server(status: LicenseStatus, personal: bool) -> LicensingServer<Store> {
    let mut c = LicensingConfig::new(
        arr::<32>(SERVER_RANDOM),
        ProductInfo {
            version: 0x000A_0000,
            company_name: utf16z("Contoso"),
            product_id: utf16z("A02"),
        },
        hex(CHALLENGE_PLAIN),
        RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
    );
    c.server_certificate = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01];
    c.scopes = vec![b"lab1".to_vec(), b"zed".to_vec()];
    c.personal = personal;
    LicensingServer::new(c, store(status)).unwrap()
}

fn pdu(s: &str) -> LicensePdu {
    LicensePdu::decode(&hex(s)).unwrap().0
}

fn sent(v: &[LicensePdu]) -> Vec<Vec<u8>> {
    v.iter().map(|p| p.encode().unwrap()).collect()
}

#[test]
fn server_license_request_octets_equal_the_hand_built_message() {
    let mut s = server(LicenseStatus::Current, false);
    assert_eq!(s.state(), ServerState::Begin);
    let out = s.start().unwrap();
    assert_eq!(out.encode().unwrap(), hex(SERVER_LICENSE_REQUEST));
    assert_eq!(out.msg_type, 0x01);
    assert_eq!(out.flags & 0x0F, 3);
    assert_eq!(s.state(), ServerState::ProcessLicensing);
}

#[test]
fn new_license_flow_octets_match_the_python_vectors() {
    let mut s = server(LicenseStatus::Current, false);
    s.start().unwrap();
    // Client New License Request (premaster secret encrypted with the server's public key and
    // padded) gives the Server Platform Challenge: RC4 of the challenge and the MAC of the plaintext.
    let out = s.handle(&pdu(CLIENT_NEW_LICENSE_REQUEST)).unwrap();
    assert_eq!(sent(&out), vec![hex(SERVER_PLATFORM_CHALLENGE)]);
    assert_eq!(s.client_user_name(), Some(&b"bob\0"[..]));
    assert_eq!(s.client_machine_name(), Some(&b"HOST7\0"[..]));
    // The Client Platform Challenge Response gives the Server New License.
    let out = s.handle(&pdu(CLIENT_PCR)).unwrap();
    assert_eq!(sent(&out), vec![hex(SERVER_NEW_LICENSE)]);
    assert_eq!(s.outcome(), Some(LicensingOutcome::NewLicense));
    assert_eq!(s.state(), ServerState::Completed);
    let st = s.into_store();
    assert_eq!(st.seen_user, b"bob\0");
    assert_eq!(st.seen_machine, b"HOST7\0");
    assert_eq!(st.seen_platform, 0x0302_0005);
    assert_eq!(st.seen_hwid.unwrap().data[3], 0xD1D2_D3D4);
}

#[test]
fn upgrade_flow_octets_match_the_python_vectors() {
    let mut s = server(LicenseStatus::Renewable, false);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_LICENSE_INFO)).unwrap();
    assert_eq!(sent(&out), vec![hex(SERVER_PLATFORM_CHALLENGE)]);
    let out = s.handle(&pdu(CLIENT_PCR)).unwrap();
    assert_eq!(sent(&out), vec![hex(SERVER_UPGRADE_LICENSE)]);
    assert_eq!(s.outcome(), Some(LicensingOutcome::UpgradeLicense));
    let st = s.into_store();
    assert_eq!(st.checked, vec![vec![0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3]]);
    assert_eq!(st.seen_hwid.unwrap().platform_id, 0x0302_0005);
}

#[test]
fn current_license_is_answered_with_status_valid_client() {
    let mut s = server(LicenseStatus::Current, false);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_LICENSE_INFO)).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_VALID_CLIENT)]);
    assert_eq!(s.outcome(), Some(LicensingOutcome::ValidClient));
}

#[test]
fn personal_terminal_server_answers_status_valid_client_and_caches_the_license() {
    let mut s = server(LicenseStatus::Current, true);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_NEW_LICENSE_REQUEST)).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_VALID_CLIENT)]);
    let mut s = server(LicenseStatus::Current, true);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_LICENSE_INFO)).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_VALID_CLIENT)]);
    assert_eq!(
        s.into_store().cached,
        vec![vec![0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3]]
    );
}

#[test]
fn invalid_mac_and_out_of_sequence_alerts_3_2_5_8_and_3_2_5_9() {
    // A MAC that does not match: ERR_INVALID_MAC (3) with ST_TOTAL_ABORT (1), empty BB_ERROR_BLOB.
    let mut s = server(LicenseStatus::Current, false);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_LICENSE_INFO_BAD_MAC)).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_INVALID_MAC_ABORT)]);
    assert_eq!(s.outcome(), Some(LicensingOutcome::Aborted(3)));
    // A message that does not fit the flow: ERR_INVALID_CLIENT (8) with ST_TOTAL_ABORT.
    let mut s = server(LicenseStatus::Current, false);
    s.start().unwrap();
    let out = s.handle(&pdu(CLIENT_PCR)).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_INVALID_CLIENT_ABORT)]);
    assert_eq!(s.state(), ServerState::Aborted);
    // A malformed message (a Client New License Request cut short) is unrecognized: the same alert.
    let mut s = server(LicenseStatus::Current, false);
    s.start().unwrap();
    let mut short = hex(CLIENT_NEW_LICENSE_REQUEST);
    short.truncate(40);
    let bad = LicensePdu {
        msg_type: 0x13,
        flags: 3,
        body: short[4..].to_vec(),
    };
    let out = s.handle(&bad).unwrap();
    assert_eq!(sent(&out), vec![hex(ERR_INVALID_CLIENT_ABORT)]);
}

#[test]
fn grace_period_outcomes_of_3_2_5_5_cases_2_and_3() {
    struct Refusing {
        unreachable: bool,
        grace_over: bool,
    }
    impl LicenseStore for Refusing {
        fn check(&mut self, _: &[u8], _: &ClientHardwareId, _: &ProductInfo) -> LicenseStatus {
            LicenseStatus::Unusable
        }
        fn issue(&mut self, _: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
            Err(if self.unreachable {
                IssueError::ServerUnreachable
            } else {
                IssueError::Refused
            })
        }
        fn upgrade(
            &mut self,
            _: &[u8],
            _: &IssueRequest<'_>,
        ) -> Result<NewLicenseInfo, IssueError> {
            Err(IssueError::Refused)
        }
        fn grace_period_exceeded(&self) -> bool {
            self.grace_over
        }
    }
    let run = |unreachable, grace_over| {
        let mut c = LicensingConfig::new(
            arr::<32>(SERVER_RANDOM),
            ProductInfo {
                version: 0x000A_0000,
                company_name: utf16z("Contoso"),
                product_id: utf16z("A02"),
            },
            hex(CHALLENGE_PLAIN),
            RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
        );
        c.scopes = vec![b"lab1".to_vec()];
        let mut s = LicensingServer::new(
            c,
            Refusing {
                unreachable,
                grace_over,
            },
        )
        .unwrap();
        s.start().unwrap();
        s.handle(&pdu(CLIENT_NEW_LICENSE_REQUEST)).unwrap();
        sent(&s.handle(&pdu(CLIENT_PCR)).unwrap())
    };
    // Case 2, grace not exceeded: STATUS_VALID_CLIENT / ST_NO_TRANSITION.
    assert_eq!(run(true, false), vec![hex(ERR_VALID_CLIENT)]);
    // Case 2, exceeded: ERR_NO_LICENSE_SERVER (6) / ST_TOTAL_ABORT.
    assert_eq!(run(true, true), vec![hex(ERR_NO_LICENSE_SERVER_ABORT)]);
    // Case 3, grace not exceeded: STATUS_VALID_CLIENT; exceeded: ERR_INVALID_CLIENT (8) / ST_TOTAL_ABORT.
    assert_eq!(run(false, false), vec![hex(ERR_VALID_CLIENT)]);
    assert_eq!(run(false, true), vec![hex(ERR_INVALID_CLIENT_ABORT)]);
}
