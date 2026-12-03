//! Row `rdp.preconnect`. The vectors are the three dumps in MS-RDPEPS section 4, verbatim; the
//! rest are derived from the layout and the receiving rules of 3.2.5.1 (stated per test).

use rdpkit::Error;
use rdpkit::preconnect::{MAX_LEN, PreconnectionPdu, V1_LEN, V2_MIN_LEN, decode_size, hyperv_pcb};

/// MS-RDPEPS 4, first example.
const V1_DUMP: [u8; 16] = [
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x99, 0xc6, 0xee,
];

/// MS-RDPEPS 4, second example (the name `TestVM` with its NUL).
const V2_TESTVM: [u8; 32] = [
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x00, 0x54, 0x00, 0x65, 0x00, 0x73, 0x00, 0x74, 0x00, 0x56, 0x00, 0x4d, 0x00, 0x00, 0x00,
];

/// MS-RDPEPS 4, third example (a Windows Server 2012 R2 virtual machine).
const V2_HYPERV: [u8; 122] = [
    0x7a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x34, 0x00, 0x42, 0x00, 0x41, 0x00, 0x31, 0x00, 0x42, 0x00, 0x36, 0x00, 0x44, 0x00, 0x42, 0x00,
    0x44, 0x00, 0x2d, 0x00, 0x38, 0x00, 0x39, 0x00, 0x41, 0x00, 0x43, 0x00, 0x2d, 0x00, 0x34, 0x00,
    0x36, 0x00, 0x33, 0x00, 0x30, 0x00, 0x2d, 0x00, 0x41, 0x00, 0x37, 0x00, 0x33, 0x00, 0x37, 0x00,
    0x2d, 0x00, 0x43, 0x00, 0x34, 0x00, 0x42, 0x00, 0x43, 0x00, 0x43, 0x00, 0x33, 0x00, 0x42, 0x00,
    0x42, 0x00, 0x39, 0x00, 0x39, 0x00, 0x46, 0x00, 0x42, 0x00, 0x3b, 0x00, 0x45, 0x00, 0x6e, 0x00,
    0x68, 0x00, 0x61, 0x00, 0x6e, 0x00, 0x63, 0x00, 0x65, 0x00, 0x64, 0x00, 0x4d, 0x00, 0x6f, 0x00,
    0x64, 0x00, 0x65, 0x00, 0x3d, 0x00, 0x31, 0x00, 0x00, 0x00,
];

const GUID: &str = "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB";

fn v2(pcb: &str) -> PreconnectionPdu {
    PreconnectionPdu::V2 {
        id: 0,
        pcb: pcb.into(),
    }
}

#[test]
fn v1_example_round_trips() {
    let pdu = PreconnectionPdu::V1 { id: 0xEEC6_99EB };
    assert_eq!(pdu.encode().unwrap(), V1_DUMP);
    assert_eq!(PreconnectionPdu::decode(&V1_DUMP).unwrap(), pdu);
}

#[test]
fn v2_testvm_example_round_trips() {
    let pdu = v2("TestVM");
    assert_eq!(pdu.encode().unwrap(), V2_TESTVM);
    assert_eq!(PreconnectionPdu::decode(&V2_TESTVM).unwrap(), pdu);
}

#[test]
fn v2_hyperv_example_round_trips_and_matches_the_builder() {
    let pdu = PreconnectionPdu::hyperv(GUID, true).unwrap();
    assert_eq!(pdu.encode().unwrap(), V2_HYPERV);
    assert_eq!(PreconnectionPdu::decode(&V2_HYPERV).unwrap(), pdu);
}

#[test]
fn hyperv_blob_forms() {
    assert_eq!(
        hyperv_pcb(GUID, true).unwrap(),
        "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB;EnhancedMode=1"
    );
    // Without enhanced mode: the GUID alone; the case is kept.
    let lower = GUID.to_ascii_lowercase();
    assert_eq!(hyperv_pcb(&lower, false).unwrap(), lower);
}

#[test]
fn hyperv_guid_must_be_the_bare_form_and_errors_do_not_echo_it() {
    for bad in [
        "{BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB}",
        "BA1B6DBD89AC4630A737C4BCC3BB99FB",
        "BA1B6DBD-89AC-4630-A737-C4BCC3BB99F",
        "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FG",
        "",
        "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB;EnhancedMode=1",
    ] {
        let err = hyperv_pcb(bad, true).unwrap_err();
        assert_eq!(err, Error::Invalid("VM GUID form"));
        assert!(!format!("{err} {err:?}").contains("BA1B6DBD"));
    }
}

#[test]
fn debug_does_not_show_the_blob() {
    let pdu = PreconnectionPdu::hyperv(GUID, true).unwrap();
    assert!(!format!("{pdu:?}").contains("BA1B6DBD"));
}

// Derived: 3.1.5.2 says cchPCB 0 means no wszPCB and cbSize 18.
#[test]
fn empty_blob_is_cch_zero_and_size_18() {
    let bytes = v2("").encode().unwrap();
    assert_eq!(bytes.len(), V2_MIN_LEN);
    assert_eq!(bytes[0], 18);
    assert_eq!(&bytes[16..], [0, 0]);
    assert_eq!(PreconnectionPdu::decode(&bytes).unwrap(), v2(""));
}

// Derived from 3.1.5.2's worked arithmetic: five characters give cbSize 28. Four letters plus the
// terminator are five characters.
#[test]
fn five_characters_give_size_28() {
    let bytes = v2("abcd").encode().unwrap();
    assert_eq!(bytes.len(), 28);
    assert_eq!(bytes[16], 5);
}

// Convention-sensitive: UTF-16 code units, little-endian, counted by cchPCB. A character outside
// the BMP is two units (our reading; the specification says "Unicode characters" and gives only
// ASCII examples), and the size follows the units.
#[test]
fn units_are_utf16_little_endian() {
    let bytes = v2("\u{e9}\u{1F600}").encode().unwrap();
    // e9 00 | 3d d8 00 de | 00 00 : four units with the terminator.
    assert_eq!(&bytes[16..], [4, 0, 0xe9, 0, 0x3d, 0xd8, 0x00, 0xde, 0, 0]);
    assert_eq!(bytes[0], 26);
    assert_eq!(
        PreconnectionPdu::decode(&bytes).unwrap(),
        v2("\u{e9}\u{1F600}")
    );
}

// 3.2.5.1: the V1/V2 decision is by cbSize; Flags and Version are ignored (2.2.1.1).
#[test]
fn kind_follows_size_and_flags_and_version_are_ignored() {
    let mut bytes = V1_DUMP;
    bytes[4] = 0xff; // Flags
    bytes[8] = 0x07; // Version unknown
    assert_eq!(
        PreconnectionPdu::decode(&bytes).unwrap(),
        PreconnectionPdu::V1 { id: 0xEEC6_99EB }
    );
    let mut bytes = V2_TESTVM;
    bytes[8] = 0x09;
    assert_eq!(PreconnectionPdu::decode(&bytes).unwrap(), v2("TestVM"));
}

// 3.2.5.1: size 16 is V1 even if Version says 2.
#[test]
fn size_16_with_version_2_is_v1() {
    let mut bytes = V1_DUMP;
    bytes[8] = 2;
    assert!(matches!(
        PreconnectionPdu::decode(&bytes),
        Ok(PreconnectionPdu::V1 { .. })
    ));
}

// 3.2.5.1: Version 1 with cbSize above 16 SHOULD be refused.
#[test]
fn version_1_with_a_v2_size_is_refused() {
    let mut bytes = V2_TESTVM;
    bytes[8] = 1;
    assert!(matches!(
        PreconnectionPdu::decode(&bytes),
        Err(Error::Invalid(_))
    ));
}

// 3.2.5.1: cbSize below 16, and 17, are refused; so is a size beyond the largest V2 PDU.
#[test]
fn bad_sizes_are_refused() {
    for size in [0u32, 4, 15, 17, 0x0002_0011, u32::MAX] {
        let mut bytes = V2_TESTVM;
        bytes[..4].copy_from_slice(&size.to_le_bytes());
        assert!(
            matches!(PreconnectionPdu::decode(&bytes), Err(Error::Invalid(_))),
            "{size}"
        );
        assert!(matches!(decode_size(&bytes), Err(Error::Invalid(_))));
    }
    let max = u32::try_from(MAX_LEN).unwrap();
    assert!(decode_size(&(max + 1).to_le_bytes()).is_err());
    assert_eq!(decode_size(&max.to_le_bytes()), Ok(MAX_LEN));
}

#[test]
fn decode_size_reports_the_complete_length_from_a_prefix() {
    assert_eq!(decode_size(&V1_DUMP[..4]), Ok(V1_LEN));
    assert_eq!(decode_size(&V2_HYPERV[..4]), Ok(122));
    assert_eq!(decode_size(&V2_HYPERV[..3]), Err(Error::Truncated));
    assert_eq!(decode_size(&[]), Err(Error::Truncated));
}

// 3.2.5.1: cbSize MUST be at least 18 + 2 * cchPCB. A forged cchPCB larger than the data is refused
// (cchPCB 65535 in a 32-octet PDU), and so is a cchPCB one too large.
#[test]
fn forged_cch_is_refused() {
    let mut bytes = V2_TESTVM;
    bytes[16..18].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(
        PreconnectionPdu::decode(&bytes),
        Err(Error::Invalid("preconnection cchPCB"))
    );
    bytes[16..18].copy_from_slice(&8u16.to_le_bytes());
    assert!(PreconnectionPdu::decode(&bytes).is_err());
    bytes[16..18].copy_from_slice(&7u16.to_le_bytes());
    assert!(PreconnectionPdu::decode(&bytes).is_ok());
}

// 3.2.5.1 says cbSize >= the computed size; Windows ignores the excess (Appendix A footnote 8).
#[test]
fn excess_octets_inside_cbsize_are_ignored() {
    let mut bytes = V2_TESTVM.to_vec();
    bytes[..4].copy_from_slice(&36u32.to_le_bytes());
    bytes.extend_from_slice(&[0xaa; 4]);
    assert_eq!(PreconnectionPdu::decode(&bytes).unwrap(), v2("TestVM"));
}

#[test]
fn truncated_input_is_refused_at_every_length() {
    for dump in [&V1_DUMP[..], &V2_TESTVM[..], &V2_HYPERV[..]] {
        for len in 0..dump.len() {
            assert_eq!(
                PreconnectionPdu::decode(&dump[..len]),
                Err(Error::Truncated),
                "{len}"
            );
        }
    }
}

// The PDU sits before the X.224 Connection Request on the same stream: the prefix decoder stops at
// cbSize, `decode` refuses the rest.
#[test]
fn prefix_decoder_leaves_the_following_octets() {
    let mut stream = V2_HYPERV.to_vec();
    stream.extend_from_slice(&[0x03, 0x00, 0x00, 0x2c]);
    let (pdu, used) = PreconnectionPdu::decode_prefix(&stream).unwrap();
    assert_eq!(used, 122);
    assert_eq!(pdu, PreconnectionPdu::hyperv(GUID, true).unwrap());
    assert!(matches!(
        PreconnectionPdu::decode(&stream),
        Err(Error::Invalid(_))
    ));
}

// Appendix A footnote 9: Hyper-V receivers refuse V1, Remote Assistance receivers refuse V2.
#[test]
fn receiver_profiles_refuse_the_other_version() {
    assert_eq!(
        PreconnectionPdu::decode_v2_only(&V1_DUMP),
        Err(Error::Unsupported("V1 preconnection PDU"))
    );
    assert!(PreconnectionPdu::decode_v2_only(&V2_HYPERV).is_ok());
    assert_eq!(
        PreconnectionPdu::decode_v1_only(&V2_TESTVM),
        Err(Error::Unsupported("V2 preconnection PDU"))
    );
    assert!(PreconnectionPdu::decode_v1_only(&V1_DUMP).is_ok());
}

// Derived: a lone surrogate is not text; an interior NUL is refused; the terminator is optional on
// receipt (the Windows server overwrites the last character, footnote 5, which we do not copy).
#[test]
fn malformed_blobs_are_refused() {
    let mut bytes = V2_TESTVM;
    bytes[18..20].copy_from_slice(&0xd800u16.to_le_bytes());
    assert_eq!(
        PreconnectionPdu::decode(&bytes),
        Err(Error::Invalid("PCB UTF-16"))
    );
    let mut bytes = V2_TESTVM;
    bytes[18..20].copy_from_slice(&[0, 0]);
    assert_eq!(
        PreconnectionPdu::decode(&bytes),
        Err(Error::Invalid("PCB contains NUL"))
    );
    assert_eq!(v2("a\0b").encode(), Err(Error::Invalid("PCB contains NUL")));
    // No terminator: cchPCB 2, "ab", cbSize 22.
    let bytes = [
        22, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, b'a', 0, b'b', 0,
    ];
    assert_eq!(PreconnectionPdu::decode(&bytes).unwrap(), v2("ab"));
}

#[test]
fn oversize_blob_is_refused_on_encode() {
    let long = "a".repeat(65535); // plus the terminator: 65536 units
    assert_eq!(v2(&long).encode(), Err(Error::TooLong("PCB")));
    let max = "a".repeat(65534);
    let bytes = v2(&max).encode().unwrap();
    assert_eq!(bytes.len(), MAX_LEN);
    assert_eq!(PreconnectionPdu::decode(&bytes).unwrap(), v2(&max));
}

#[test]
fn never_panics_on_short_junk() {
    for len in 0..64u8 {
        let junk: Vec<u8> = (0..len)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let _ = PreconnectionPdu::decode(&junk);
        let _ = PreconnectionPdu::decode_prefix(&junk);
        let _ = decode_size(&junk);
    }
}
