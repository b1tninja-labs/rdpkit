//! Second independent reading, part 8 (see `docs/notes/second-reader.md`): the audio output
//! (`rdpsnd`, MS-RDPEA), device redirection (`rdpdr`, MS-RDPEFS and the MS-FSCC classes it names)
//! and RAIL (`rail`, MS-RDPERP) layouts.
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`
//! of MS-RDPEA, MS-RDPEFS, MS-FSCC and MS-RDPERP; `rfc_read` of RFC 2361 Appendix A for the WAVE
//! registration numbers), not from the code or from the module's own tests. Every expectation is
//! a hand-written octet string or constant with values different from the specification's dumps
//! and from `tests/rdpsnd.rs`, `tests/rdpdr.rs` and `tests/rail.rs`. Each item is decoded through
//! the public API, its fields asserted, then re-encoded and compared with the octets.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

use rdpkit::rdpsnd::{
    self, AudioFormat, CryptKey, Formats, QualityMode, SndPdu, Training, UdpWave, UdpWaveLast,
    Wave, Wave2, WaveConfirm, WaveEncrypt, WaveInfo, format_tag,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn roundtrip(octets: &[u8]) -> SndPdu {
    let pdu = SndPdu::decode(octets).unwrap();
    assert_eq!(pdu.encode().unwrap(), octets);
    pdu
}

// =============================================================================================
// MS-RDPEA
// =============================================================================================

#[test]
fn snd_msg_type_and_flag_constants_match_2_2_1_and_2_2_2_2() {
    assert_eq!(rdpsnd::SNDC_CLOSE, 0x01);
    assert_eq!(rdpsnd::SNDC_WAVE, 0x02);
    assert_eq!(rdpsnd::SNDC_SETVOLUME, 0x03);
    assert_eq!(rdpsnd::SNDC_SETPITCH, 0x04);
    assert_eq!(rdpsnd::SNDC_WAVECONFIRM, 0x05);
    assert_eq!(rdpsnd::SNDC_TRAINING, 0x06);
    assert_eq!(rdpsnd::SNDC_FORMATS, 0x07);
    assert_eq!(rdpsnd::SNDC_CRYPTKEY, 0x08);
    assert_eq!(rdpsnd::SNDC_WAVEENCRYPT, 0x09);
    assert_eq!(rdpsnd::SNDC_UDPWAVE, 0x0A);
    assert_eq!(rdpsnd::SNDC_UDPWAVELAST, 0x0B);
    assert_eq!(rdpsnd::SNDC_QUALITYMODE, 0x0C);
    assert_eq!(rdpsnd::SNDC_WAVE2, 0x0D);
    assert_eq!(rdpsnd::TSSNDCAPS_ALIVE, 0x0000_0001);
    assert_eq!(rdpsnd::TSSNDCAPS_VOLUME, 0x0000_0002);
    assert_eq!(rdpsnd::TSSNDCAPS_PITCH, 0x0000_0004);
}

#[test]
fn snd_wave_format_tags_match_rfc_2361_appendix_a() {
    // RFC 2361 Appendix A: "Codec ID in the IANA Namespace" is the hex registration number.
    assert_eq!(format_tag::PCM, 0x0001);
    assert_eq!(format_tag::ADPCM, 0x0002);
    assert_eq!(format_tag::ALAW, 0x0006);
    assert_eq!(format_tag::MULAW, 0x0007);
    assert_eq!(format_tag::DVI_ADPCM, 0x0011);
    assert_eq!(format_tag::DSPGROUP_TRUESPEECH, 0x0022);
    assert_eq!(format_tag::GSM610, 0x0031);
    assert_eq!(format_tag::MSG723, 0x0042);
    assert_eq!(format_tag::MPEGLAYER3, 0x0055);
    assert_eq!(format_tag::VOXWARE_AC8, 0x0070);
    assert_eq!(format_tag::VOXWARE_AC10, 0x0071);
    assert_eq!(format_tag::VOXWARE_AC16, 0x0072);
    assert_eq!(format_tag::VOXWARE_AC20, 0x0073);
}

#[test]
fn snd_quality_mode_values_match_2_2_2_3() {
    for (octets, mode) in [
        ("0c 00 04 00 00 00 00 00", QualityMode::Dynamic),
        ("0c 00 04 00 01 00 00 00", QualityMode::Medium),
        ("0c 00 04 00 02 00 00 00", QualityMode::High),
    ] {
        assert_eq!(roundtrip(&hex(octets)), SndPdu::QualityMode(mode));
    }
    // The reserved word is ignored on receipt (2.2.2.3).
    assert_eq!(
        SndPdu::decode(&hex("0c 77 04 00 02 00 ee ee")).unwrap(),
        SndPdu::QualityMode(QualityMode::High)
    );
}

#[test]
fn snd_client_formats_layout_2_2_2_2() {
    // Header, dwFlags (ALIVE | VOLUME), dwVolume 0x12345678, dwPitch 0x00010000, wDGramPort
    // big-endian 0x1F90, wNumberOfFormats 2, cLastBlockConfirmed 7, wVersion 6, bPad, then two
    // AUDIO_FORMAT: PCM mono 11025 Hz 16-bit and GSM610 with two octets of data.
    let pdu = hex("07 00 3a 00 \
         03 00 00 00 78 56 34 12 00 00 01 00 1f 90 02 00 07 06 00 00 \
         01 00 01 00 11 2b 00 00 22 56 00 00 02 00 10 00 00 00 \
         31 00 01 00 40 1f 00 00 59 06 00 00 41 00 00 00 02 00 40 01");
    let SndPdu::Formats(f) = roundtrip(&pdu) else {
        panic!("not formats");
    };
    assert_eq!(f.flags, rdpsnd::TSSNDCAPS_ALIVE | rdpsnd::TSSNDCAPS_VOLUME);
    assert_eq!(f.volume, 0x1234_5678);
    assert_eq!(f.pitch, 0x0001_0000);
    assert_eq!(f.dgram_port, 0x1F90, "wDGramPort is big-endian");
    assert_eq!(f.last_block_confirmed, 7);
    assert_eq!(f.version, 6);
    assert_eq!(
        f.formats,
        vec![
            AudioFormat {
                format_tag: 1,
                channels: 1,
                samples_per_sec: 11025,
                avg_bytes_per_sec: 22050,
                block_align: 2,
                bits_per_sample: 16,
                extra: vec![],
            },
            AudioFormat {
                format_tag: 0x31,
                channels: 1,
                samples_per_sec: 8000,
                avg_bytes_per_sec: 1625,
                block_align: 0x41,
                bits_per_sample: 0,
                extra: vec![0x40, 0x01],
            },
        ]
    );
    assert_eq!(AudioFormat::FIXED_LEN, 18);
    // Built from the fields, the same octets come out.
    assert_eq!(SndPdu::Formats(Formats { ..f }).encode().unwrap(), pdu);
}

#[test]
fn snd_crypt_key_layout_2_2_2_4() {
    let mut v = hex("08 00 24 00 00 00 00 00");
    v.extend(0xA0u8..=0xBF);
    let SndPdu::CryptKey(CryptKey { seed }) = roundtrip(&v) else {
        panic!("not a crypt key");
    };
    assert_eq!(seed[0], 0xA0);
    assert_eq!(seed[31], 0xBF);
}

#[test]
fn snd_training_layouts_2_2_3_1_and_2_2_3_2() {
    // wTimeStamp 0x1234, wPackSize = the size of the entire PDU (4 + 4 + 4 data).
    let pdu = hex("06 00 08 00 34 12 0c 00 aa bb cc dd");
    let SndPdu::Training(t) = roundtrip(&pdu) else {
        panic!("not training");
    };
    assert_eq!((t.timestamp, t.pack_size), (0x1234, 12));
    assert_eq!(t.data, [0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(
        Training::new(0x1234, vec![0xaa, 0xbb, 0xcc, 0xdd]).unwrap(),
        t
    );
    // With no data, wPackSize MUST be 0.
    let bare = hex("06 00 04 00 99 00 00 00");
    let SndPdu::Training(t) = roundtrip(&bare) else {
        panic!("not training");
    };
    assert_eq!((t.timestamp, t.pack_size, t.data.len()), (0x0099, 0, 0));
    assert_eq!(Training::new(0x0099, vec![]).unwrap().pack_size, 0);
}

#[test]
fn snd_wave_info_and_wave_layouts_2_2_3_3_and_2_2_3_4() {
    // The sample is 35 octets, so BodySize is 12 + (35 - 4) = 43 = 0x2b.
    let info = hex("02 00 2b 00 10 27 03 00 7e 00 00 00 de ad be ef");
    let SndPdu::WaveInfo(WaveInfo {
        timestamp,
        format_no,
        block_no,
        head,
        body_size,
    }) = roundtrip(&info)
    else {
        panic!("not wave info");
    };
    assert_eq!((timestamp, format_no, block_no), (0x2710, 3, 0x7e));
    assert_eq!(head, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(body_size, 43);
    // The Wave PDU has no RDPSND header: four zero octets and the rest of the audio data.
    let mut wave = vec![0, 0, 0, 0];
    wave.extend(1u8..=31);
    assert_eq!(
        Wave::decode(&wave).unwrap().data,
        (1u8..=31).collect::<Vec<_>>()
    );
    assert_eq!(Wave::decode(&wave).unwrap().encode(), wave);
    let mut sample = vec![0xde, 0xad, 0xbe, 0xef];
    sample.extend(1u8..=31);
    let (i, w) = rdpsnd::encode_wave_pair(0x2710, 3, 0x7e, &sample).unwrap();
    assert_eq!((i, w), (info, wave));
}

#[test]
fn snd_wave_confirm_layout_2_2_3_8() {
    let pdu = hex("05 00 04 00 34 12 7e 00");
    assert_eq!(
        roundtrip(&pdu),
        SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 0x1234,
            block_no: 0x7e
        })
    );
}

#[test]
fn snd_close_volume_pitch_layouts() {
    assert_eq!(roundtrip(&hex("01 00 00 00")), SndPdu::Close);
    // 2.2.4.1: Volume 0x8000ffff, low word left, high word right.
    assert_eq!(
        roundtrip(&hex("03 00 04 00 ff ff 00 80")),
        SndPdu::Volume(0x8000_ffff)
    );
    // 2.2.4.2: Pitch; the specification's own example 0x000F8000 is 15.5.
    assert_eq!(
        roundtrip(&hex("04 00 04 00 00 80 0f 00")),
        SndPdu::Pitch(0x000F_8000)
    );
}

#[test]
fn snd_wave2_layout_2_2_3_10() {
    // wTimeStamp 0x0201, wFormatNo 5, cBlockNo 9, bPad, dwAudioTimeStamp 0x12345678, 5 octets.
    let pdu = hex("0d 00 11 00 01 02 05 00 09 00 00 00 78 56 34 12 01 02 03 04 05");
    assert_eq!(
        roundtrip(&pdu),
        SndPdu::Wave2(Wave2 {
            timestamp: 0x0201,
            format_no: 5,
            block_no: 9,
            audio_timestamp: 0x1234_5678,
            data: vec![1, 2, 3, 4, 5],
        })
    );
}

#[test]
fn snd_wave_encrypt_layout_2_2_3_5() {
    // With both versions at least 5 the 8-octet signature follows bPad.
    let pdu = hex("09 00 13 00 05 04 02 00 41 00 00 00 \
         51 52 53 54 55 56 57 58 c1 c2 c3");
    assert_eq!(
        roundtrip(&pdu),
        SndPdu::WaveEncrypt(WaveEncrypt {
            timestamp: 0x0405,
            format_no: 2,
            block_no: 0x41,
            signature: Some([0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58]),
            data: vec![0xc1, 0xc2, 0xc3],
        })
    );
    // Below version 5 there is no signature field.
    let old = hex("09 00 0b 00 05 04 02 00 41 00 00 00 c1 c2 c3");
    assert_eq!(
        SndPdu::decode_with(&old, false).unwrap(),
        SndPdu::WaveEncrypt(WaveEncrypt {
            timestamp: 0x0405,
            format_no: 2,
            block_no: 0x41,
            signature: None,
            data: vec![0xc1, 0xc2, 0xc3],
        })
    );
}

#[test]
fn snd_udp_wave_frag_no_is_one_or_two_octets_2_2_3_6() {
    // First octet below 0x80: one octet.
    let one = hex("0a 33 45 aa bb");
    assert_eq!(
        roundtrip(&one),
        SndPdu::UdpWave(UdpWave {
            block_no: 0x33,
            frag_no: 0x45,
            data: vec![0xaa, 0xbb]
        })
    );
    // First octet at least 0x80: two octets, 7 high-order bits then 8 low-order bits.
    let two = hex("0a 33 92 34 aa bb");
    assert_eq!(
        roundtrip(&two),
        SndPdu::UdpWave(UdpWave {
            block_no: 0x33,
            frag_no: 0x1234,
            data: vec![0xaa, 0xbb]
        })
    );
    let edge = hex("0a 33 80 80 aa");
    assert_eq!(
        roundtrip(&edge),
        SndPdu::UdpWave(UdpWave {
            block_no: 0x33,
            frag_no: 0x0080,
            data: vec![0xaa]
        })
    );
}

#[test]
fn snd_udp_wave_last_layout_2_2_3_7() {
    // Type, wTotalSize 0x0140, wTimeStamp 0x2211, wFormatNo 2, cBlockNo 0x99, bPad, data.
    let pdu = hex("0b 40 01 11 22 02 00 99 00 00 00 aa bb");
    assert_eq!(
        roundtrip(&pdu),
        SndPdu::UdpWaveLast(UdpWaveLast {
            total_size: 0x0140,
            timestamp: 0x2211,
            format_no: 2,
            block_no: 0x99,
            data: vec![0xaa, 0xbb],
        })
    );
}

// =============================================================================================
// MS-RDPEFS and the MS-FSCC classes it names
// =============================================================================================

#[test]
fn rdpdr_header_and_capability_constants_match_2_2_1() {
    use rdpkit::rdpdr::code::*;
    assert_eq!(RDPDR_CTYP_CORE, 0x4472);
    assert_eq!(RDPDR_CTYP_PRN, 0x5052);
    assert_eq!(PAKID_CORE_SERVER_ANNOUNCE, 0x496E);
    assert_eq!(PAKID_CORE_CLIENTID_CONFIRM, 0x4343);
    assert_eq!(PAKID_CORE_CLIENT_NAME, 0x434E);
    assert_eq!(PAKID_CORE_DEVICELIST_ANNOUNCE, 0x4441);
    assert_eq!(PAKID_CORE_DEVICE_REPLY, 0x6472);
    assert_eq!(PAKID_CORE_DEVICE_IOREQUEST, 0x4952);
    assert_eq!(PAKID_CORE_DEVICE_IOCOMPLETION, 0x4943);
    assert_eq!(PAKID_CORE_SERVER_CAPABILITY, 0x5350);
    assert_eq!(PAKID_CORE_CLIENT_CAPABILITY, 0x4350);
    assert_eq!(PAKID_CORE_DEVICELIST_REMOVE, 0x444D);
    assert_eq!(PAKID_PRN_CACHE_DATA, 0x5043);
    assert_eq!(PAKID_CORE_USER_LOGGEDON, 0x554C);
    assert_eq!(PAKID_PRN_USING_XPS, 0x5543);
    assert_eq!(CAP_GENERAL_TYPE, 1);
    assert_eq!(CAP_PRINTER_TYPE, 2);
    assert_eq!(CAP_PORT_TYPE, 3);
    assert_eq!(CAP_DRIVE_TYPE, 4);
    assert_eq!(CAP_SMARTCARD_TYPE, 5);
    assert_eq!(GENERAL_CAPABILITY_VERSION_01, 1);
    assert_eq!(GENERAL_CAPABILITY_VERSION_02, 2);
    assert_eq!(PRINT_CAPABILITY_VERSION_01, 1);
    assert_eq!(PORT_CAPABILITY_VERSION_01, 1);
    assert_eq!(DRIVE_CAPABILITY_VERSION_01, 1);
    assert_eq!(DRIVE_CAPABILITY_VERSION_02, 2);
    assert_eq!(SMARTCARD_CAPABILITY_VERSION_01, 1);
    assert_eq!(VERSION_MINOR_2, 0x0002);
    assert_eq!(VERSION_MINOR_5, 0x0005);
    assert_eq!(VERSION_MINOR_10, 0x000A);
    assert_eq!(VERSION_MINOR_12, 0x000C);
    assert_eq!(VERSION_MINOR_13, 0x000D);
    assert_eq!(RDPDR_DTYP_SERIAL, 1);
    assert_eq!(RDPDR_DTYP_PARALLEL, 2);
    assert_eq!(RDPDR_DTYP_PRINT, 4);
    assert_eq!(RDPDR_DTYP_FILESYSTEM, 8);
    assert_eq!(RDPDR_DTYP_SMARTCARD, 0x20);
}

#[test]
fn rdpdr_io_code_extended_pdu_and_lock_constants_match_2_2_2_7_1_and_2_2_3_3_12() {
    use rdpkit::rdpdr::code::*;
    assert_eq!(RDPDR_IRP_MJ_CREATE, 0x0001);
    assert_eq!(RDPDR_IRP_MJ_CLEANUP, 0x0002);
    assert_eq!(RDPDR_IRP_MJ_CLOSE, 0x0004);
    assert_eq!(RDPDR_IRP_MJ_READ, 0x0008);
    assert_eq!(RDPDR_IRP_MJ_WRITE, 0x0010);
    assert_eq!(RDPDR_IRP_MJ_FLUSH_BUFFERS, 0x0020);
    assert_eq!(RDPDR_IRP_MJ_SHUTDOWN, 0x0040);
    assert_eq!(RDPDR_IRP_MJ_DEVICE_CONTROL, 0x0080);
    assert_eq!(RDPDR_IRP_MJ_QUERY_VOLUME_INFORMATION, 0x0100);
    assert_eq!(RDPDR_IRP_MJ_SET_VOLUME_INFORMATION, 0x0200);
    assert_eq!(RDPDR_IRP_MJ_QUERY_INFORMATION, 0x0400);
    assert_eq!(RDPDR_IRP_MJ_SET_INFORMATION, 0x0800);
    assert_eq!(RDPDR_IRP_MJ_DIRECTORY_CONTROL, 0x1000);
    assert_eq!(RDPDR_IRP_MJ_LOCK_CONTROL, 0x2000);
    assert_eq!(RDPDR_IRP_MJ_QUERY_SECURITY, 0x4000);
    assert_eq!(RDPDR_IRP_MJ_SET_SECURITY, 0x8000);
    assert_eq!(RDPDR_DEVICE_REMOVE_PDUS, 1);
    assert_eq!(RDPDR_CLIENT_DISPLAY_NAME_PDU, 2);
    assert_eq!(RDPDR_USER_LOGGEDON_PDU, 4);
    assert_eq!(ENABLE_ASYNCIO, 1);
    assert_eq!(RDP_LOWIO_OP_SHAREDLOCK, 2);
    assert_eq!(RDP_LOWIO_OP_EXCLUSIVELOCK, 3);
    assert_eq!(RDP_LOWIO_OP_UNLOCK, 4);
    assert_eq!(RDP_LOWIO_OP_UNLOCK_MULTIPLE, 5);
}

#[test]
fn rdpdr_irp_and_fscc_class_constants_match_2_2_1_4_and_2_2_3_3() {
    use rdpkit::rdpdr::code::*;
    assert_eq!(IRP_MJ_CREATE, 0x00);
    assert_eq!(IRP_MJ_CLOSE, 0x02);
    assert_eq!(IRP_MJ_READ, 0x03);
    assert_eq!(IRP_MJ_WRITE, 0x04);
    assert_eq!(IRP_MJ_QUERY_INFORMATION, 0x05);
    assert_eq!(IRP_MJ_SET_INFORMATION, 0x06);
    assert_eq!(IRP_MJ_QUERY_VOLUME_INFORMATION, 0x0A);
    assert_eq!(IRP_MJ_SET_VOLUME_INFORMATION, 0x0B);
    assert_eq!(IRP_MJ_DIRECTORY_CONTROL, 0x0C);
    assert_eq!(IRP_MJ_DEVICE_CONTROL, 0x0E);
    assert_eq!(IRP_MJ_LOCK_CONTROL, 0x11);
    assert_eq!(IRP_MN_QUERY_DIRECTORY, 1);
    assert_eq!(IRP_MN_NOTIFY_CHANGE_DIRECTORY, 2);
    // 2.2.3.3.6 and 2.2.3.3.7 (FileFs*), 2.2.3.3.8, 2.2.3.3.9, 2.2.3.3.10 (File*).
    assert_eq!(FILE_FS_VOLUME_INFORMATION, 0x01);
    assert_eq!(FILE_FS_LABEL_INFORMATION, 0x02);
    assert_eq!(FILE_FS_SIZE_INFORMATION, 0x03);
    assert_eq!(FILE_FS_DEVICE_INFORMATION, 0x04);
    assert_eq!(FILE_FS_ATTRIBUTE_INFORMATION, 0x05);
    assert_eq!(FILE_FS_FULL_SIZE_INFORMATION, 0x07);
    assert_eq!(FILE_DIRECTORY_INFORMATION, 0x01);
    assert_eq!(FILE_FULL_DIRECTORY_INFORMATION, 0x02);
    assert_eq!(FILE_BOTH_DIRECTORY_INFORMATION, 0x03);
    assert_eq!(FILE_BASIC_INFORMATION, 0x04);
    assert_eq!(FILE_STANDARD_INFORMATION, 0x05);
    assert_eq!(FILE_RENAME_INFORMATION, 0x0A);
    assert_eq!(FILE_NAMES_INFORMATION, 0x0C);
    assert_eq!(FILE_DISPOSITION_INFORMATION, 0x0D);
    assert_eq!(FILE_ALLOCATION_INFORMATION, 0x13);
    assert_eq!(FILE_END_OF_FILE_INFORMATION, 0x14);
    assert_eq!(FILE_ATTRIBUTE_TAG_INFORMATION, 0x23);
}

#[test]
fn rdpdr_smb2_create_values_match_ms_smb2_2_2_13() {
    use rdpkit::rdpdr::code::*;
    assert_eq!(
        [
            FILE_SUPERSEDE,
            FILE_OPEN,
            FILE_CREATE,
            FILE_OPEN_IF,
            FILE_OVERWRITE,
            FILE_OVERWRITE_IF
        ],
        [0, 1, 2, 3, 4, 5]
    );
    assert_eq!(FILE_DIRECTORY_FILE, 0x0000_0001);
    assert_eq!(FILE_NON_DIRECTORY_FILE, 0x0000_0040);
    assert_eq!(FILE_DELETE_ON_CLOSE, 0x0000_1000);
    // 2.2.3.4.1 / 2.2.1.5.1 Information values.
    assert_eq!(FILE_SUPERSEDED, 0);
    assert_eq!(FILE_OPENED, 1);
    assert_eq!(FILE_OVERWRITTEN, 3);
    // MS-SMB2 2.2.13.1.1.
    assert_eq!(FILE_WRITE_DATA, 0x0000_0002);
    assert_eq!(FILE_APPEND_DATA, 0x0000_0004);
    assert_eq!(FILE_WRITE_EA, 0x0000_0010);
    assert_eq!(FILE_DELETE_CHILD, 0x0000_0040);
    assert_eq!(FILE_WRITE_ATTRIBUTES, 0x0000_0100);
    assert_eq!(DELETE, 0x0001_0000);
    assert_eq!(WRITE_DAC, 0x0004_0000);
    assert_eq!(WRITE_OWNER, 0x0008_0000);
    assert_eq!(GENERIC_ALL, 0x1000_0000);
    assert_eq!(GENERIC_WRITE, 0x4000_0000);
}

#[test]
fn rdpdr_ntstatus_values_match_ms_erref_2_3_1_and_ms_fscc() {
    use rdpkit::rdpdr::NtStatus;
    assert_eq!(NtStatus::SUCCESS.0, 0x0000_0000);
    assert_eq!(NtStatus::BUFFER_OVERFLOW.0, 0x8000_0005);
    assert_eq!(NtStatus::NO_MORE_FILES.0, 0x8000_0006);
    assert_eq!(NtStatus::UNSUCCESSFUL.0, 0xC000_0001);
    assert_eq!(NtStatus::INVALID_INFO_CLASS.0, 0xC000_0003);
    assert_eq!(NtStatus::INFO_LENGTH_MISMATCH.0, 0xC000_0004);
    assert_eq!(NtStatus::INVALID_PARAMETER.0, 0xC000_000D);
    assert_eq!(NtStatus::NO_SUCH_FILE.0, 0xC000_000F);
    assert_eq!(NtStatus::INVALID_DEVICE_REQUEST.0, 0xC000_0010);
    assert_eq!(NtStatus::END_OF_FILE.0, 0xC000_0011);
    assert_eq!(NtStatus::ACCESS_DENIED.0, 0xC000_0022);
    assert_eq!(NtStatus::BUFFER_TOO_SMALL.0, 0xC000_0023);
    assert_eq!(NtStatus::OBJECT_NAME_INVALID.0, 0xC000_0033);
    assert_eq!(NtStatus::OBJECT_NAME_NOT_FOUND.0, 0xC000_0034);
    assert_eq!(NtStatus::OBJECT_NAME_COLLISION.0, 0xC000_0035);
    assert_eq!(NtStatus::DISK_FULL.0, 0xC000_007F);
    assert_eq!(NtStatus::INSUFFICIENT_RESOURCES.0, 0xC000_009A);
    assert_eq!(NtStatus::DEVICE_NOT_READY.0, 0xC000_00A3);
    assert_eq!(NtStatus::NOT_SUPPORTED.0, 0xC000_00BB);
    assert_eq!(NtStatus::DIRECTORY_NOT_EMPTY.0, 0xC000_0101);
    assert_eq!(NtStatus::CANCELLED.0, 0xC000_0120);
}

fn dr_roundtrip(octets: &[u8]) -> rdpkit::rdpdr::Pdu {
    let pdu = rdpkit::rdpdr::Pdu::decode(octets).unwrap();
    assert_eq!(pdu.encode().unwrap(), octets);
    pdu
}

#[test]
fn rdpdr_announce_confirm_and_name_layouts_2_2_2_2_to_2_2_2_6() {
    use rdpkit::rdpdr::{ClientName, Pdu, VersionInfo};
    // Component 0x4472, PacketId 0x496E, major 1, minor 0x000C, ClientId 0xDEADBEEF.
    let announce = hex("72 44 6e 49 01 00 0c 00 ef be ad de");
    assert_eq!(
        dr_roundtrip(&announce),
        Pdu::ServerAnnounce(VersionInfo {
            major: 1,
            minor: 0x000C,
            client_id: 0xDEAD_BEEF
        })
    );
    // PacketId 0x4343: Client Announce Reply and Server Client ID Confirm share it.
    let confirm = hex("72 44 43 43 01 00 0a 00 78 56 34 12");
    assert_eq!(
        dr_roundtrip(&confirm),
        Pdu::ClientIdConfirm(VersionInfo {
            major: 1,
            minor: 0x000A,
            client_id: 0x1234_5678
        })
    );
    // 2.2.2.4: UnicodeFlag 1, CodePage 0, ComputerNameLen 10 (with the terminator).
    let name = hex("72 44 4e 43 01 00 00 00 00 00 00 00 0a 00 00 00 \
         42 00 4f 00 58 00 37 00 00 00");
    assert_eq!(
        dr_roundtrip(&name),
        Pdu::ClientName(ClientName {
            unicode: true,
            code_page: 0,
            computer_name: "BOX7".into()
        })
    );
    // The ASCII form counts one octet per character and the terminator.
    let ascii = hex("72 44 4e 43 00 00 00 00 00 00 00 00 05 00 00 00 42 4f 58 37 00");
    assert_eq!(
        dr_roundtrip(&ascii),
        Pdu::ClientName(ClientName {
            unicode: false,
            code_page: 0,
            computer_name: "BOX7".into()
        })
    );
    // 2.2.2.5: the header alone.
    assert_eq!(dr_roundtrip(&hex("72 44 4c 55")), Pdu::UserLoggedOn);
}

#[test]
fn rdpdr_capability_request_layout_2_2_2_7_and_general_set_2_2_2_7_1() {
    use rdpkit::rdpdr::{CapabilitySet, GeneralCaps, Pdu};
    // numCapabilities 5, Padding 0; general v2 (length 0x2c), then four 8-octet sets.
    let req = hex("72 44 50 53 05 00 00 00 \
         01 00 2c 00 02 00 00 00 \
         05 00 00 00 02 00 01 00 01 00 0d 00 \
         ff ff 00 00 00 00 00 00 07 00 00 00 01 00 00 00 00 00 00 00 03 00 00 00 \
         02 00 08 00 01 00 00 00 \
         03 00 08 00 01 00 00 00 \
         04 00 08 00 02 00 00 00 \
         05 00 08 00 01 00 00 00");
    let Pdu::ServerCapability(c) = dr_roundtrip(&req) else {
        panic!("not a server capability request");
    };
    assert_eq!(
        c.sets,
        vec![
            CapabilitySet::General(GeneralCaps {
                version: 2,
                os_type: 5,
                os_version: 0x0001_0002,
                protocol_major: 1,
                protocol_minor: 0x000D,
                io_code1: 0xFFFF,
                io_code2: 0,
                extended_pdu: 7,
                extra_flags1: 1,
                extra_flags2: 0,
                special_type_device_cap: 3,
            }),
            CapabilitySet::Printer(1),
            CapabilitySet::Port(1),
            CapabilitySet::Drive(2),
            CapabilitySet::SmartCard(1),
        ]
    );
    // Version 1 has no SpecialTypeDeviceCap and a length of 0x28 (8 + 32).
    let v1 = hex("72 44 50 43 01 00 00 00 \
         01 00 28 00 01 00 00 00 \
         00 00 00 00 00 00 00 00 01 00 0a 00 \
         ff 3f 00 00 00 00 00 00 05 00 00 00 00 00 00 00 00 00 00 00");
    let Pdu::ClientCapability(c) = dr_roundtrip(&v1) else {
        panic!("not a client capability response");
    };
    let g = c.general().unwrap();
    assert_eq!(
        (g.version, g.protocol_minor, g.io_code1, g.extended_pdu),
        (1, 0x000A, 0x3FFF, 5)
    );
    assert_eq!(g.special_type_device_cap, 0);
}

#[test]
fn rdpdr_device_announce_remove_and_reply_layouts_2_2_1_3_2_2_2_1_2_2_3_2() {
    use rdpkit::rdpdr::{DeviceAnnounce, DeviceReply, NtStatus, Pdu};
    // Two DEVICE_ANNOUNCE with no padding between them: a drive with a full name in DeviceData
    // and a smart card (PreferredDosName "SCARD", DeviceDataLength 0).
    let list = hex("72 44 41 44 02 00 00 00 \
         08 00 00 00 0b 00 00 00 5a 00 00 00 00 00 00 00 08 00 00 00 \
         5a 00 65 00 64 00 00 00 \
         20 00 00 00 03 00 00 00 53 43 41 52 44 00 00 00 00 00 00 00");
    let Pdu::DeviceListAnnounce(devs) = dr_roundtrip(&list) else {
        panic!("not a device list");
    };
    assert_eq!(devs.len(), 2);
    assert_eq!((devs[0].device_type, devs[0].device_id), (8, 0x0b));
    assert_eq!(devs[0].dos_name(), "Z");
    assert_eq!(devs[0].full_name().unwrap().as_deref(), Some("Zed"));
    assert_eq!(devs[1], DeviceAnnounce::smart_card(3));
    // 2.2.3.2.
    let remove = hex("72 44 4d 44 02 00 00 00 0b 00 00 00 03 00 00 00");
    assert_eq!(dr_roundtrip(&remove), Pdu::DeviceListRemove(vec![0x0b, 3]));
    // 2.2.2.1: PacketId 0x6472, DeviceId, ResultCode STATUS_ACCESS_DENIED.
    let reply = hex("72 44 72 64 05 00 00 00 22 00 00 c0");
    assert_eq!(
        dr_roundtrip(&reply),
        Pdu::DeviceReply(DeviceReply {
            device_id: 5,
            result_code: NtStatus(0xC000_0022)
        })
    );
}

#[test]
fn rdpdr_preferred_dos_name_rules_2_2_1_3() {
    use rdpkit::rdpdr::dos_name_is_valid;
    let name = |s: &[u8]| {
        let mut n = [0u8; 8];
        n[..s.len()].copy_from_slice(s);
        n
    };
    assert!(dos_name_is_valid(&name(b"DRV1")));
    assert!(
        dos_name_is_valid(&name(b"COM3:")),
        "a colon is valid at the end"
    );
    assert!(
        !dos_name_is_valid(&name(b"C:D")),
        "a colon elsewhere is not"
    );
    for bad in *b"<>\"/\\|" {
        assert!(!dos_name_is_valid(&name(&[b'A', bad])), "{}", bad as char);
    }
    // Eight characters with no terminator leave no room for the null.
    assert!(!dos_name_is_valid(b"ABCDEFGH"));
    assert!(dos_name_is_valid(b"ABCDEFG\0"));
}

#[test]
fn rdpdr_io_request_layouts_2_2_1_4_and_2_2_3_3() {
    use rdpkit::rdpdr::{CreateRequest, IoRequest, LockInfo, Pdu, RequestBody};
    let rq = |octets: &str| -> IoRequest {
        match dr_roundtrip(&hex(octets)) {
            Pdu::IoRequest(r) => r,
            other => panic!("not a request: {other:?}"),
        }
    };
    let z = |n: usize| "00 ".repeat(n);
    // 2.2.1.4.1: DesiredAccess, AllocationSize (64 bits), FileAttributes, SharedAccess,
    // CreateDisposition, CreateOptions, PathLength, Path.
    let r = rq(
        "72 44 52 49 05 00 00 00 00 00 00 00 09 00 00 00 00 00 00 00 00 00 00 00 \
         81 00 10 00 00 00 00 00 01 00 00 00 20 00 00 00 05 00 00 00 03 00 00 00 40 00 00 00 \
         06 00 00 00 5c 00 61 00 00 00",
    );
    assert_eq!((r.device_id, r.file_id, r.completion_id), (5, 0, 9));
    assert_eq!(
        r.body,
        RequestBody::Create(CreateRequest {
            desired_access: 0x0010_0081,
            allocation_size: 0x1_0000_0000,
            file_attributes: 0x20,
            shared_access: 5,
            create_disposition: 3,
            create_options: 0x40,
            path: vec![0x5c, 0, 0x61, 0, 0, 0],
        })
    );
    // 2.2.1.4.2: 32 octets of padding.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0a 00 00 00 02 00 00 00 00 00 00 00 {}",
        z(32)
    ));
    assert_eq!(
        (r.file_id, r.completion_id, r.body),
        (7, 0x0a, RequestBody::Close)
    );
    // 2.2.1.4.3: Length, Offset (64 bits), 20 octets of padding.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0b 00 00 00 03 00 00 00 00 00 00 00 \
         00 10 00 00 9a 78 56 34 12 00 00 00 {}",
        z(20)
    ));
    assert_eq!(
        r.body,
        RequestBody::Read {
            length: 0x1000,
            offset: 0x12_3456_789a
        }
    );
    // 2.2.1.4.4: Length, Offset, 20 octets of padding, WriteData. An offset of all ones means
    // append from minor version 13.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0c 00 00 00 04 00 00 00 00 00 00 00 \
         03 00 00 00 ff ff ff ff ff ff ff ff {} d1 d2 d3",
        z(20)
    ));
    assert_eq!(
        r.body,
        RequestBody::Write {
            offset: u64::MAX,
            data: vec![0xd1, 0xd2, 0xd3]
        }
    );
    // 2.2.1.4.5: OutputBufferLength, InputBufferLength, IoControlCode, padding, InputBuffer.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0d 00 00 00 0e 00 00 00 00 00 00 00 \
         40 00 00 00 02 00 00 00 18 00 09 00 {} aa bb",
        z(20)
    ));
    assert_eq!(
        r.body,
        RequestBody::DeviceControl {
            output_buffer_length: 0x40,
            io_control_code: 0x0009_0018,
            input: vec![0xaa, 0xbb]
        }
    );
    // 2.2.3.3.6 to 2.2.3.3.9: FsInformationClass, Length, 24 octets of padding, buffer.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0e 00 00 00 0a 00 00 00 00 00 00 00 \
         03 00 00 00 00 00 00 00 {}",
        z(24)
    ));
    assert_eq!(
        r.body,
        RequestBody::QueryVolumeInformation {
            class: 3,
            buffer: vec![]
        }
    );
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 0f 00 00 00 0b 00 00 00 00 00 00 00 \
         02 00 00 00 08 00 00 00 {} 04 00 00 00 41 00 42 00",
        z(24)
    ));
    assert_eq!(
        r.body,
        RequestBody::SetVolumeInformation {
            class: 2,
            buffer: hex("04 00 00 00 41 00 42 00")
        }
    );
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 10 00 00 00 05 00 00 00 00 00 00 00 \
         23 00 00 00 00 00 00 00 {}",
        z(24)
    ));
    assert_eq!(
        r.body,
        RequestBody::QueryInformation {
            class: 0x23,
            buffer: vec![]
        }
    );
    // Set Information with RDP_FILE_RENAME_INFORMATION (2.2.3.3.9.1): ReplaceIfExists,
    // RootDirectory, FileNameLength (32 bits), FileName.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 11 00 00 00 06 00 00 00 00 00 00 00 \
         0a 00 00 00 0c 00 00 00 {} 01 00 06 00 00 00 5c 00 78 00 00 00",
        z(24)
    ));
    let RequestBody::SetInformation { class, buffer } = r.body else {
        panic!("not set information");
    };
    assert_eq!(class, 0x0a);
    let ren = rdpkit::rdpdr::RdpFileRenameInformation::decode(&buffer).unwrap();
    assert!(ren.replace_if_exists);
    assert_eq!(ren.root_directory, 0);
    assert_eq!(ren.file_name, vec![0x5c, 0x78, 0]);
    assert_eq!(ren.encode().unwrap(), buffer);
    // 2.2.3.3.10: MajorFunction 0x0C, MinorFunction 1; InitialQuery (1 octet), PathLength
    // (24 bits as drawn, 32 bits by the field list), 23 octets of padding, Path.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 12 00 00 00 0c 00 00 00 01 00 00 00 \
         03 00 00 00 01 04 00 00 00 {} 2a 00 00 00",
        z(23)
    ));
    assert_eq!(
        r.body,
        RequestBody::QueryDirectory {
            class: 3,
            initial_query: true,
            path: vec![0x2a, 0, 0, 0]
        }
    );
    // 2.2.3.3.11: MinorFunction 2; WatchTree, CompletionFilter, 27 octets of padding.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 13 00 00 00 0c 00 00 00 02 00 00 00 \
         01 07 00 00 00 {}",
        z(27)
    ));
    assert_eq!(
        r.body,
        RequestBody::NotifyChangeDirectory {
            watch_tree: true,
            completion_filter: 7
        }
    );
    // 2.2.3.3.12: Operation, flags word (F is bit 0), NumLocks, 20 octets of padding, then
    // RDP_LOCK_INFO { Length, Offset }.
    let r = rq(&format!(
        "72 44 52 49 05 00 00 00 07 00 00 00 14 00 00 00 11 00 00 00 00 00 00 00 \
         03 00 00 00 01 00 00 00 02 00 00 00 {} \
         10 00 00 00 00 00 00 00 20 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00",
        z(20)
    ));
    assert_eq!(
        r.body,
        RequestBody::LockControl {
            operation: 3,
            wait: true,
            locks: vec![
                LockInfo {
                    length: 0x10,
                    offset: 0x20
                },
                LockInfo {
                    length: 0,
                    offset: 0x1000
                }
            ]
        }
    );
}

#[test]
fn rdpdr_io_completion_layouts_2_2_1_5_and_2_2_3_4() {
    use rdpkit::rdpdr::{CompletionBody, CompletionKind, IoCompletion, NtStatus, Pdu};
    // Header 0x4943, DeviceId, CompletionId, IoStatus, then the body.
    let comp = |body: &str, kind: CompletionKind, status: u32| -> IoCompletion {
        let octets = hex(&format!(
            "72 44 43 49 05 00 00 00 09 00 00 00 {} {}",
            status
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            body
        ));
        let Pdu::IoCompletion(raw) = Pdu::decode(&octets).unwrap() else {
            panic!("not a completion");
        };
        assert_eq!((raw.device_id, raw.completion_id), (5, 9));
        let typed = raw.typed(kind).unwrap();
        assert_eq!(typed.io_status, NtStatus(status));
        assert_eq!(typed.encode().unwrap(), octets, "{kind:?}");
        typed
    };
    // 2.2.1.5.1: FileId, Information.
    let c = comp("11 00 00 00 03", CompletionKind::Create, 0);
    assert_eq!(
        c.body,
        CompletionBody::Create {
            file_id: 0x11,
            information: 3
        }
    );
    // 2.2.1.5.2: four octets of padding.
    assert_eq!(
        comp("00 00 00 00", CompletionKind::Close, 0).body,
        CompletionBody::Close
    );
    // 2.2.1.5.3: Length, ReadData.
    assert_eq!(
        comp("03 00 00 00 a1 a2 a3", CompletionKind::Read, 0).body,
        CompletionBody::Read(vec![0xa1, 0xa2, 0xa3])
    );
    // 2.2.1.5.4: Length, one octet of padding.
    assert_eq!(
        comp("2a 00 00 00 00", CompletionKind::Write, 0).body,
        CompletionBody::Write { length: 0x2a }
    );
    // 2.2.1.5.5: OutputBufferLength, OutputBuffer.
    assert_eq!(
        comp("02 00 00 00 b1 b2", CompletionKind::DeviceControl, 0).body,
        CompletionBody::DeviceControl(vec![0xb1, 0xb2])
    );
    // 2.2.3.4.6, 2.2.3.4.8, 2.2.3.4.10, 2.2.3.4.11: Length, Buffer.
    assert_eq!(
        comp("01 00 00 00 c1", CompletionKind::QueryVolumeInformation, 0).body,
        CompletionBody::QueryVolumeInformation(vec![0xc1])
    );
    assert_eq!(
        comp("01 00 00 00 c2", CompletionKind::QueryInformation, 0).body,
        CompletionBody::QueryInformation(vec![0xc2])
    );
    assert_eq!(
        comp(
            "01 00 00 00 c3",
            CompletionKind::QueryDirectory,
            0x8000_0006
        )
        .body,
        CompletionBody::QueryDirectory(vec![0xc3])
    );
    assert_eq!(
        comp("01 00 00 00 c4", CompletionKind::NotifyChangeDirectory, 0).body,
        CompletionBody::NotifyChangeDirectory(vec![0xc4])
    );
    // 2.2.3.4.7, 2.2.3.4.9: Length equal to the request's.
    // (The 2.2.3.4.7 table lists no padding, but the 4.25 dump is 21 octets with one trailing
    // zero, as for 2.2.3.4.9; the dump's reading is pinned.)
    assert_eq!(
        comp("08 00 00 00 00", CompletionKind::SetVolumeInformation, 0).body,
        CompletionBody::SetVolumeInformation { length: 8 }
    );
    assert_eq!(
        comp("0c 00 00 00 00", CompletionKind::SetInformation, 0).body,
        CompletionBody::SetInformation { length: 12 }
    );
    // 2.2.3.4.12: five octets of padding.
    assert_eq!(
        comp("00 00 00 00 00", CompletionKind::LockControl, 0).body,
        CompletionBody::LockControl
    );
}

#[test]
fn rdpdr_fscc_file_information_layouts() {
    use rdpkit::rdpdr::{
        FileAttributeTagInformation, FileBasicInformation, FileStandardInformation,
    };
    // MS-FSCC 2.4.7 without the Reserved field: four times, FileAttributes. 36 octets.
    let basic = hex("08 07 06 05 04 03 02 01 02 01 00 00 00 00 00 00 \
         0c 0b 0a 00 00 00 00 00 01 00 00 00 00 00 00 00 21 00 00 00");
    let b = FileBasicInformation::decode(&basic).unwrap();
    assert_eq!(b.creation_time, 0x0102_0304_0506_0708);
    assert_eq!(b.last_access_time, 0x0102);
    assert_eq!(b.last_write_time, 0x000A_0B0C);
    assert_eq!(b.change_time, 1);
    assert_eq!(b.file_attributes, 0x21);
    assert_eq!(b.encode(), basic);
    // MS-FSCC 2.4.47 without Reserved: AllocationSize, EndOfFile, NumberOfLinks,
    // DeletePending, Directory. 22 octets.
    let std = hex("00 20 00 00 00 00 00 00 34 12 00 00 00 00 00 00 02 00 00 00 01 00");
    let s = FileStandardInformation::decode(&std).unwrap();
    assert_eq!(
        (s.allocation_size, s.end_of_file, s.number_of_links),
        (0x2000, 0x1234, 2)
    );
    assert!(s.delete_pending && !s.directory);
    assert_eq!(s.encode(), std);
    // MS-FSCC 2.4.6: FileAttributes then ReparseTag.
    let tag = hex("00 04 00 00 0c 00 00 a0");
    let t = FileAttributeTagInformation::decode(&tag).unwrap();
    assert_eq!((t.file_attributes, t.reparse_tag), (0x400, 0xA000_000C));
    assert_eq!(t.encode(), tag);
}

#[test]
fn rdpdr_fscc_file_system_information_layouts() {
    use rdpkit::rdpdr::{
        FsAttributeInformation, FsDeviceInformation, FsFullSizeInformation, FsLabelInformation,
        FsSizeInformation, FsVolumeInformation,
    };
    // MS-FSCC 2.5.9 without Reserved: VolumeCreationTime, VolumeSerialNumber,
    // VolumeLabelLength (6), SupportsObjects, VolumeLabel "Vol".
    let vol = hex("ef cd ab 89 67 45 23 01 be ba fe ca 06 00 00 00 01 56 00 6f 00 6c 00");
    let v = FsVolumeInformation::decode(&vol).unwrap();
    assert_eq!(v.volume_creation_time, 0x0123_4567_89AB_CDEF);
    assert_eq!(v.volume_serial_number, 0xCAFE_BABE);
    assert!(v.supports_objects);
    assert_eq!(v.volume_label, "Vol".encode_utf16().collect::<Vec<_>>());
    assert_eq!(v.encode().unwrap(), vol);
    // 2.5.8: Total, Available, SectorsPerAllocationUnit, BytesPerSector. 24 octets.
    let size = hex("e8 03 00 00 00 00 00 00 f4 01 00 00 00 00 00 00 08 00 00 00 00 02 00 00");
    let s = FsSizeInformation::decode(&size).unwrap();
    assert_eq!(
        (
            s.total_allocation_units,
            s.available_allocation_units,
            s.sectors_per_allocation_unit,
            s.bytes_per_sector
        ),
        (1000, 500, 8, 512)
    );
    assert_eq!(s.encode(), size);
    // 2.5.4: Total, CallerAvailable, ActualAvailable, Sectors, Bytes. 32 octets.
    let full = hex("e8 03 00 00 00 00 00 00 f4 01 00 00 00 00 00 00 \
         f9 01 00 00 00 00 00 00 08 00 00 00 00 02 00 00");
    let f = FsFullSizeInformation::decode(&full).unwrap();
    assert_eq!(f.caller_available_allocation_units, 500);
    assert_eq!(f.actual_available_allocation_units, 505);
    assert_eq!(f.encode(), full);
    // 2.5.1: FileSystemAttributes (CASE_PRESERVED | UNICODE | PERSISTENT_ACLS = 0x0e),
    // MaximumComponentNameLength 255, FileSystemNameLength 8, "NTFS".
    let attr = hex("0e 00 00 00 ff 00 00 00 08 00 00 00 4e 00 54 00 46 00 53 00");
    let a = FsAttributeInformation::decode(&attr).unwrap();
    assert_eq!(a.file_system_attributes, 0x0E);
    assert_eq!(a.maximum_component_name_length, 255);
    assert_eq!(
        a.file_system_name,
        "NTFS".encode_utf16().collect::<Vec<_>>()
    );
    assert_eq!(a.encode().unwrap(), attr);
    // 2.5.10: DeviceType 7 (FILE_DEVICE_DISK), Characteristics 0x20.
    let dev = hex("07 00 00 00 20 00 00 00");
    let d = FsDeviceInformation::decode(&dev).unwrap();
    assert_eq!((d.device_type, d.characteristics), (7, 0x20));
    assert_eq!(d.encode(), dev);
    // 2.5.5: VolumeLabelLength then VolumeLabel.
    let label = hex("04 00 00 00 41 00 42 00");
    let l = FsLabelInformation::decode(&label).unwrap();
    assert_eq!(l.volume_label, vec![0x41, 0x42]);
    assert_eq!(l.encode().unwrap(), label);
}

#[test]
fn rdpdr_fscc_directory_entries_2_4_10_2_4_15_2_4_8_2_4_33() {
    use rdpkit::rdpdr::{DirectoryEntry, code};
    let fixed = "00 00 00 00 10 00 00 00 \
         02 00 00 00 01 00 00 00 03 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00 \
         05 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00 20 00 00 00 00 00 00 \
         10 00 00 00 04 00 00 00";
    let entry = DirectoryEntry {
        file_index: 0x10,
        creation_time: 0x0000_0001_0000_0002,
        last_access_time: 3,
        last_write_time: 4,
        change_time: 5,
        end_of_file: 0x1000,
        allocation_size: 0x2000,
        file_attributes: 0x10,
        ea_size: 0,
        short_name: vec![],
        file_name: vec![0x61, 0x62],
    };
    // FileDirectoryInformation: the fixed part then the name.
    let dir = hex(&format!("{fixed} 61 00 62 00"));
    assert_eq!(
        DirectoryEntry::decode(code::FILE_DIRECTORY_INFORMATION, &dir).unwrap(),
        (entry.clone(), 0)
    );
    assert_eq!(entry.encode(code::FILE_DIRECTORY_INFORMATION).unwrap(), dir);
    // FileFullDirectoryInformation: EaSize follows FileNameLength.
    let full = hex(&format!("{fixed} 77 00 00 00 61 00 62 00"));
    let with_ea = DirectoryEntry {
        ea_size: 0x77,
        ..entry.clone()
    };
    assert_eq!(
        DirectoryEntry::decode(code::FILE_FULL_DIRECTORY_INFORMATION, &full).unwrap(),
        (with_ea.clone(), 0)
    );
    assert_eq!(
        with_ea
            .encode(code::FILE_FULL_DIRECTORY_INFORMATION)
            .unwrap(),
        full
    );
    // FileBothDirectoryInformation: EaSize, ShortNameLength, the 24-octet ShortName and no
    // Reserved octet (MS-RDPEFS 2.2.3.3.10 says it MUST NOT be present).
    let both = hex(&format!(
        "{fixed} 77 00 00 00 04 41 00 42 00 {} 61 00 62 00",
        "00 ".repeat(20)
    ));
    let both_entry = DirectoryEntry {
        short_name: vec![0x41, 0x42],
        ..with_ea.clone()
    };
    assert_eq!(
        DirectoryEntry::decode(code::FILE_BOTH_DIRECTORY_INFORMATION, &both).unwrap(),
        (both_entry.clone(), 0)
    );
    assert_eq!(
        both_entry
            .encode(code::FILE_BOTH_DIRECTORY_INFORMATION)
            .unwrap(),
        both
    );
    // FileNamesInformation: NextEntryOffset, FileIndex, FileNameLength, FileName; two entries
    // each starting on an 8-octet boundary (the first is 18 octets, so 6 pad to 24 = 0x18).
    let names = hex(
        "18 00 00 00 01 00 00 00 06 00 00 00 61 00 2e 00 74 00 00 00 00 00 00 00 \
         00 00 00 00 02 00 00 00 02 00 00 00 62 00",
    );
    let list = DirectoryEntry::decode_buffer(code::FILE_NAMES_INFORMATION, &names, 8).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].file_index, 1);
    assert_eq!(list[0].file_name, vec![0x61, 0x2e, 0x74]);
    assert_eq!(list[1].file_index, 2);
    assert_eq!(list[1].file_name, vec![0x62]);
    assert_eq!(
        DirectoryEntry::encode_buffer(code::FILE_NAMES_INFORMATION, &list).unwrap(),
        names
    );
}

// =============================================================================================
// MS-RDPERP
// =============================================================================================

#[test]
fn rail_order_type_and_flag_constants_match_2_2_2_1_to_2_2_2_3() {
    use rdpkit::rail::{
        client_status, exec_flag, exec_result, handshake_ex, level, order_type, sys_command,
        taskbar_msg, window_level, wmsz,
    };
    assert_eq!(rdpkit::rail::CHANNEL_NAME, "RAIL");
    assert_eq!(rdpkit::rail::HEADER_LEN, 4);
    assert_eq!(order_type::EXEC, 0x0001);
    assert_eq!(order_type::ACTIVATE, 0x0002);
    assert_eq!(order_type::SYSPARAM, 0x0003);
    assert_eq!(order_type::SYSCOMMAND, 0x0004);
    assert_eq!(order_type::HANDSHAKE, 0x0005);
    assert_eq!(order_type::NOTIFY_EVENT, 0x0006);
    assert_eq!(order_type::WINDOWMOVE, 0x0008);
    assert_eq!(order_type::LOCALMOVESIZE, 0x0009);
    assert_eq!(order_type::MINMAXINFO, 0x000A);
    assert_eq!(order_type::CLIENTSTATUS, 0x000B);
    assert_eq!(order_type::SYSMENU, 0x000C);
    assert_eq!(order_type::LANGBARINFO, 0x000D);
    assert_eq!(order_type::GET_APPID_REQ, 0x000E);
    assert_eq!(order_type::GET_APPID_RESP, 0x000F);
    assert_eq!(order_type::TASKBARINFO, 0x0010);
    assert_eq!(order_type::LANGUAGEIMEINFO, 0x0011);
    assert_eq!(order_type::COMPARTMENTINFO, 0x0012);
    assert_eq!(order_type::HANDSHAKE_EX, 0x0013);
    assert_eq!(order_type::ZORDER_SYNC, 0x0014);
    assert_eq!(order_type::CLOAK, 0x0015);
    assert_eq!(order_type::POWER_DISPLAY_REQUEST, 0x0016);
    assert_eq!(order_type::SNAP_ARRANGE, 0x0017);
    assert_eq!(order_type::GET_APPID_RESP_EX, 0x0018);
    assert_eq!(order_type::TEXTSCALEINFO, 0x0019);
    assert_eq!(order_type::CARETBLINKINFO, 0x001A);
    assert_eq!(order_type::EXEC_RESULT, 0x0080);
    // 2.2.1.1.1: S, L, H, I, C, M, K, E are bits 0 to 7.
    assert_eq!(level::SUPPORTED, 0x01);
    assert_eq!(level::DOCKED_LANGBAR_SUPPORTED, 0x02);
    assert_eq!(level::SHELL_INTEGRATION_SUPPORTED, 0x04);
    assert_eq!(level::LANGUAGE_IME_SYNC_SUPPORTED, 0x08);
    assert_eq!(level::SERVER_TO_CLIENT_IME_SYNC_SUPPORTED, 0x10);
    assert_eq!(level::HIDE_MINIMIZED_APPS_SUPPORTED, 0x20);
    assert_eq!(level::WINDOW_CLOAKING_SUPPORTED, 0x40);
    assert_eq!(level::HANDSHAKE_EX_SUPPORTED, 0x80);
    assert_eq!(window_level::NOT_SUPPORTED, 0);
    assert_eq!(window_level::SUPPORTED, 1);
    assert_eq!(window_level::SUPPORTED_EX, 2);
    assert_eq!(client_status::ALLOWLOCALMOVESIZE, 0x01);
    assert_eq!(client_status::AUTORECONNECT, 0x02);
    assert_eq!(client_status::ZORDER_SYNC, 0x04);
    assert_eq!(client_status::WINDOW_RESIZE_MARGIN_SUPPORTED, 0x10);
    assert_eq!(client_status::HIGH_DPI_ICONS_SUPPORTED, 0x20);
    assert_eq!(client_status::APPBAR_REMOTING_SUPPORTED, 0x40);
    assert_eq!(client_status::POWER_DISPLAY_REQUEST_SUPPORTED, 0x80);
    assert_eq!(client_status::BIDIRECTIONAL_CLOAK_SUPPORTED, 0x200);
    assert_eq!(client_status::SUPPRESS_ICON_ORDERS, 0x400);
    assert_eq!(handshake_ex::HIDEF, 0x01);
    assert_eq!(handshake_ex::EXTENDED_SPI_SUPPORTED, 0x02);
    assert_eq!(handshake_ex::SNAP_ARRANGE_SUPPORTED, 0x04);
    assert_eq!(handshake_ex::TEXT_SCALE_SUPPORTED, 0x08);
    assert_eq!(handshake_ex::CARET_BLINK_SUPPORTED, 0x10);
    assert_eq!(handshake_ex::EXTENDED_SPI_2_SUPPORTED, 0x20);
    assert_eq!(handshake_ex::EXTENDED_SPI_3_SUPPORTED, 0x40);
    assert_eq!(exec_flag::EXPAND_WORKINGDIRECTORY, 0x01);
    assert_eq!(exec_flag::TRANSLATE_FILES, 0x02);
    assert_eq!(exec_flag::FILE, 0x04);
    assert_eq!(exec_flag::EXPAND_ARGUMENTS, 0x08);
    assert_eq!(exec_flag::APP_USER_MODEL_ID, 0x10);
    assert_eq!(exec_result::S_OK, 0);
    assert_eq!(exec_result::E_HOOK_NOT_LOADED, 1);
    assert_eq!(exec_result::E_DECODE_FAILED, 2);
    assert_eq!(exec_result::E_NOT_IN_ALLOWLIST, 3);
    assert_eq!(exec_result::E_FILE_NOT_FOUND, 5);
    assert_eq!(exec_result::E_FAIL, 6);
    assert_eq!(exec_result::E_SESSION_LOCKED, 7);
    assert_eq!(sys_command::SC_SIZE, 0xF000);
    assert_eq!(sys_command::SC_MOVE, 0xF010);
    assert_eq!(sys_command::SC_MINIMIZE, 0xF020);
    assert_eq!(sys_command::SC_MAXIMIZE, 0xF030);
    assert_eq!(sys_command::SC_CLOSE, 0xF060);
    assert_eq!(sys_command::SC_KEYMENU, 0xF100);
    assert_eq!(sys_command::SC_RESTORE, 0xF120);
    assert_eq!(sys_command::SC_DEFAULT, 0xF160);
    assert_eq!(
        [
            wmsz::LEFT,
            wmsz::RIGHT,
            wmsz::TOP,
            wmsz::TOPLEFT,
            wmsz::TOPRIGHT,
            wmsz::BOTTOM,
            wmsz::BOTTOMLEFT,
            wmsz::BOTTOMRIGHT,
            wmsz::MOVE,
            wmsz::KEYMOVE,
            wmsz::KEYSIZE
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    );
    assert_eq!(
        [
            taskbar_msg::TAB_REGISTER,
            taskbar_msg::TAB_UNREGISTER,
            taskbar_msg::TAB_ORDER,
            taskbar_msg::TAB_ACTIVE,
            taskbar_msg::TAB_PROPERTIES
        ],
        [1, 2, 3, 4, 5]
    );
}

#[test]
fn rail_system_parameter_values_match_2_2_2_4_1_and_2_2_2_5_1() {
    use rdpkit::rail::spi::*;
    assert_eq!(SETDRAGFULLWINDOWS, 0x0000_0025);
    assert_eq!(SETKEYBOARDCUES, 0x0000_100B);
    assert_eq!(SETKEYBOARDPREF, 0x0000_0045);
    assert_eq!(SETWORKAREA, 0x0000_002F);
    assert_eq!(RAIL_DISPLAYCHANGE, 0x0000_F001);
    assert_eq!(SETMOUSEBUTTONSWAP, 0x0000_0021);
    assert_eq!(RAIL_TASKBARPOS, 0x0000_F000);
    assert_eq!(SETHIGHCONTRAST, 0x0000_0043);
    assert_eq!(SETCARETWIDTH, 0x0000_2007);
    assert_eq!(SETSTICKYKEYS, 0x0000_003B);
    assert_eq!(SETTOGGLEKEYS, 0x0000_0035);
    assert_eq!(SETFILTERKEYS, 0x0000_0033);
    assert_eq!(RAIL_DISPLAY_ANIMATIONS_ENABLED, 0xF002);
    assert_eq!(RAIL_DISPLAY_ADVANCED_EFFECTS_ENABLED, 0xF003);
    assert_eq!(RAIL_DISPLAY_AUTO_HIDE_SCROLLBARS, 0xF004);
    assert_eq!(RAIL_DISPLAY_MESSAGE_DURATION, 0xF005);
    assert_eq!(RAIL_CLOSED_CAPTION_FONT_COLOR, 0xF006);
    assert_eq!(RAIL_CLOSED_CAPTION_FONT_OPACITY, 0xF007);
    assert_eq!(RAIL_CLOSED_CAPTION_FONT_SIZE, 0xF008);
    assert_eq!(RAIL_CLOSED_CAPTION_FONT_STYLE, 0xF009);
    assert_eq!(RAIL_CLOSED_CAPTION_FONT_EDGE_EFFECT, 0xF00A);
    assert_eq!(RAIL_CLOSED_CAPTION_BACKGROUND_COLOR, 0xF00B);
    assert_eq!(RAIL_CLOSED_CAPTION_BACKGROUND_OPACITY, 0xF00C);
    assert_eq!(RAIL_CLOSED_CAPTION_REGION_COLOR, 0xF00D);
    assert_eq!(RAIL_CLOSED_CAPTION_REGION_OPACITY, 0xF00E);
    assert_eq!(RAIL_ACCENT_COLOR, 0xF00F);
    assert_eq!(RAIL_SYSTEM_USES_LIGHT_THEME, 0xF010);
    assert_eq!(RAIL_APPS_USE_LIGHT_THEME, 0xF011);
    assert_eq!(SETSCREENSAVEACTIVE, 0x0000_0011);
    assert_eq!(SETSCREENSAVESECURE, 0x0000_0077);
}

#[test]
fn rail_window_order_flag_constants_match_2_2_1_3() {
    use rdpkit::rail::order_flag::*;
    assert_eq!(TYPE_WINDOW, 0x0100_0000);
    assert_eq!(TYPE_NOTIFY, 0x0200_0000);
    assert_eq!(TYPE_DESKTOP, 0x0400_0000);
    assert_eq!(STATE_NEW, 0x1000_0000);
    assert_eq!(STATE_DELETED, 0x2000_0000);
    assert_eq!(ICON, 0x4000_0000);
    assert_eq!(CACHEDICON, 0x8000_0000);
    assert_eq!(ICON_BIG, 0x0000_2000);
    assert_eq!(ICON_OVERLAY, 0x0010_0000);
    assert_eq!(FIELD_OWNER, 0x0000_0002);
    assert_eq!(FIELD_STYLE, 0x0000_0008);
    assert_eq!(FIELD_SHOW, 0x0000_0010);
    assert_eq!(FIELD_TITLE, 0x0000_0004);
    assert_eq!(FIELD_CLIENTAREAOFFSET, 0x0000_4000);
    assert_eq!(FIELD_CLIENTAREASIZE, 0x0001_0000);
    assert_eq!(FIELD_RESIZE_MARGIN_X, 0x0000_0080);
    assert_eq!(FIELD_RESIZE_MARGIN_Y, 0x0800_0000);
    assert_eq!(FIELD_RPCONTENT, 0x0002_0000);
    assert_eq!(FIELD_ROOTPARENT, 0x0004_0000);
    assert_eq!(FIELD_WNDOFFSET, 0x0000_0800);
    assert_eq!(FIELD_CLIENTDELTA, 0x0000_8000);
    assert_eq!(FIELD_WNDSIZE, 0x0000_0400);
    assert_eq!(FIELD_WNDRECTS, 0x0000_0100);
    assert_eq!(FIELD_VISOFFSET, 0x0000_1000);
    assert_eq!(FIELD_VISIBILITY, 0x0000_0200);
    assert_eq!(FIELD_OVERLAY_DESCRIPTION, 0x0040_0000);
    assert_eq!(FIELD_ICON_OVERLAY_NULL, 0x0020_0000);
    assert_eq!(FIELD_TASKBAR_BUTTON, 0x0080_0000);
    assert_eq!(FIELD_ENFORCE_SERVER_ZORDER, 0x0008_0000);
    assert_eq!(FIELD_APPBAR_STATE, 0x0000_0040);
    assert_eq!(FIELD_APPBAR_EDGE, 0x0000_0001);
    assert_eq!(FIELD_NOTIFY_VERSION, 0x0000_0008);
    assert_eq!(FIELD_NOTIFY_TIP, 0x0000_0001);
    assert_eq!(FIELD_NOTIFY_INFO_TIP, 0x0000_0002);
    assert_eq!(FIELD_NOTIFY_STATE, 0x0000_0004);
    assert_eq!(FIELD_DESKTOP_NONE, 0x0000_0001);
    assert_eq!(FIELD_DESKTOP_HOOKED, 0x0000_0002);
    assert_eq!(FIELD_DESKTOP_ARC_COMPLETED, 0x0000_0004);
    assert_eq!(FIELD_DESKTOP_ARC_BEGAN, 0x0000_0008);
    assert_eq!(FIELD_DESKTOP_ZORDER, 0x0000_0010);
    assert_eq!(FIELD_DESKTOP_ACTIVEWND, 0x0000_0020);
    // MS-RDPEGDI 2.2.2.2.1.3.1.1: class TS_SECONDARY (2) in bits 0 and 1, orderType 0x0B in
    // bits 2 to 7.
    assert_eq!(rdpkit::rail::ALTSEC_WINDOW_CONTROL, 0x2E);
}

#[test]
fn rail_capability_sets_2_2_1_1_1_and_2_2_1_1_2() {
    use rdpkit::rail::{RemoteProgramsCaps, WindowListCaps};
    assert_eq!(rdpkit::rail::CAPSTYPE_RAIL, 0x0017);
    assert_eq!(rdpkit::rail::CAPSTYPE_WINDOW, 0x0018);
    // CapabilitySetType, LengthCapability 8, RailSupportLevel (S, H and E).
    let rp = hex("17 00 08 00 85 00 00 00");
    let c = RemoteProgramsCaps::decode(&rp).unwrap();
    assert_eq!(c.rail_support_level, 0x85);
    assert_eq!(c.encode().unwrap(), rp);
    // Length 11: WndSupportLevel (32 bits), NumIconCaches (8 bits), NumIconCacheEntries (16).
    let wl = hex("18 00 0b 00 02 00 00 00 03 20 00");
    let c = WindowListCaps::decode(&wl).unwrap();
    assert_eq!(
        (
            c.wnd_support_level,
            c.num_icon_caches,
            c.num_icon_cache_entries
        ),
        (2, 3, 0x20)
    );
    assert_eq!(c.encode().unwrap(), wl);
}

#[test]
fn rail_client_pdu_layouts_2_2_2() {
    use rdpkit::rail::{
        ClientExec, ClientPdu, ClientStatus, Handshake, NotifyEvent, Rect16, SysCommand, SysMenu,
        WString, WindowRect,
    };
    let rt = |octets: &str| -> ClientPdu {
        let b = hex(octets);
        let pdu = ClientPdu::decode(&b).unwrap();
        assert_eq!(pdu.encode().unwrap(), b);
        pdu
    };
    // 2.2.2.2.1: orderLength counts the header.
    assert_eq!(
        rt("05 00 08 00 b1 1d 00 00"),
        ClientPdu::Handshake(Handshake {
            build_number: 0x1DB1
        })
    );
    // 2.2.2.2.2: Flags.
    assert_eq!(
        rt("0b 00 08 00 25 00 00 00"),
        ClientPdu::Status(ClientStatus { flags: 0x25 })
    );
    // 2.2.2.3.1: Flags (A and C), the three lengths, then the three strings, none terminated.
    assert_eq!(
        rt("01 00 1c 00 05 00 06 00 06 00 04 00 \
            63 00 6d 00 64 00 43 00 3a 00 5c 00 2f 00 6b 00"),
        ClientPdu::Exec(ClientExec {
            flags: 5,
            exe_or_file: WString::from_text("cmd"),
            working_dir: WString::from_text("C:\\"),
            arguments: WString::from_text("/k"),
        })
    );
    // 2.2.2.6.1, 2.2.2.6.2, 2.2.2.6.3, 2.2.2.6.4, 2.2.2.6.5.
    assert_eq!(
        rt("02 00 09 00 02 00 01 00 01"),
        ClientPdu::Activate {
            window_id: 0x0001_0002,
            enabled: true
        }
    );
    assert_eq!(
        rt("0c 00 0c 00 02 00 01 00 fb ff 00 01"),
        ClientPdu::SysMenu(SysMenu {
            window_id: 0x0001_0002,
            left: -5,
            top: 0x0100
        })
    );
    assert_eq!(
        rt("04 00 0a 00 02 00 01 00 30 f0"),
        ClientPdu::SysCommand(SysCommand {
            window_id: 0x0001_0002,
            command: 0xF030
        })
    );
    assert_eq!(
        rt("06 00 10 00 02 00 01 00 07 00 00 00 03 02 00 00"),
        ClientPdu::NotifyEvent(NotifyEvent {
            window_id: 0x0001_0002,
            notify_icon_id: 7,
            message: 0x203
        })
    );
    assert_eq!(
        rt("0e 00 08 00 02 00 01 00"),
        ClientPdu::GetAppId {
            window_id: 0x0001_0002
        }
    );
    // 2.2.2.7.4 and 2.2.2.7.5: Left, Top, Right, Bottom as signed 16-bit values.
    let r = WindowRect {
        window_id: 0x0001_0002,
        left: -10,
        top: 20,
        right: 0x0300,
        bottom: 0x0240,
    };
    assert_eq!(
        rt("08 00 10 00 02 00 01 00 f6 ff 14 00 00 03 40 02"),
        ClientPdu::WindowMove(r)
    );
    assert_eq!(
        rt("17 00 10 00 02 00 01 00 f6 ff 14 00 00 03 40 02"),
        ClientPdu::WindowSnap(r)
    );
    // 2.2.2.12.1, 2.2.2.15.1, 2.2.2.15.2.
    assert_eq!(
        rt("15 00 09 00 02 00 01 00 01"),
        ClientPdu::Cloak {
            window_id: 0x0001_0002,
            cloaked: true
        }
    );
    assert_eq!(
        rt("19 00 08 00 96 00 00 00"),
        ClientPdu::TextScale { factor: 150 }
    );
    assert_eq!(
        rt("1a 00 08 00 ff ff ff ff"),
        ClientPdu::CaretBlink { rate: u32::MAX }
    );
    // Rect16 is left, top, right, bottom (2.2.1.2.2); used by the system parameters below.
    let _ = Rect16::default();
}

#[test]
fn rail_client_system_parameter_bodies_2_2_2_4_1() {
    use rdpkit::rail::{ClientPdu, ClientSysParam, HighContrast, Rect16, WString};
    let rt = |octets: &str| -> ClientSysParam {
        let b = hex(octets);
        let ClientPdu::SysParam(p) = ClientPdu::decode(&b).unwrap() else {
            panic!("not a system parameter PDU");
        };
        assert_eq!(ClientPdu::SysParam(p.clone()).encode().unwrap(), b);
        p
    };
    // SPI_SETDRAGFULLWINDOWS: one-octet body.
    assert_eq!(
        rt("03 00 09 00 25 00 00 00 01"),
        ClientSysParam::DragFullWindows(true)
    );
    // SPI_SETWORKAREA: a TS_RECTANGLE_16 (left, top, right, bottom).
    assert_eq!(
        rt("03 00 10 00 2f 00 00 00 10 00 20 00 00 03 40 02"),
        ClientSysParam::WorkArea(Rect16 {
            left: 0x10,
            top: 0x20,
            right: 0x300,
            bottom: 0x240
        })
    );
    assert_eq!(
        rt("03 00 10 00 01 f0 00 00 00 00 00 00 80 07 38 04"),
        ClientSysParam::DisplayChange(Rect16 {
            left: 0,
            top: 0,
            right: 0x780,
            bottom: 0x438
        })
    );
    // SPI_SETCARETWIDTH: a 32-bit body.
    assert_eq!(
        rt("03 00 0c 00 07 20 00 00 05 00 00 00"),
        ClientSysParam::CaretWidth(5)
    );
    // SPI_SETHIGHCONTRAST: Flags, ColorSchemeLength, ColorScheme (null-terminated).
    assert_eq!(
        rt("03 00 18 00 43 00 00 00 05 00 00 00 08 00 00 00 41 00 42 00 43 00 00 00"),
        ClientSysParam::HighContrast(HighContrast {
            flags: 5,
            // The terminator is part of ColorSchemeLength and is kept.
            color_scheme: WString::new(vec![0x41, 0x42, 0x43, 0])
        })
    );
    // RAIL_SPI_DISPLAY_MESSAGE_DURATION is 32 bits, RAIL_SPI_DISPLAY_ANIMATIONS_ENABLED one octet,
    // and the two theme parameters are 32 bits.
    assert_eq!(
        rt("03 00 0c 00 05 f0 00 00 1e 00 00 00"),
        ClientSysParam::DisplayMessageDuration(30)
    );
    assert_eq!(
        rt("03 00 09 00 02 f0 00 00 00"),
        ClientSysParam::DisplayAnimationsEnabled(false)
    );
    assert_eq!(
        rt("03 00 0c 00 10 f0 00 00 01 00 00 00"),
        ClientSysParam::SystemUsesLightTheme(true)
    );
}

#[test]
fn rail_server_pdu_layouts_2_2_2() {
    use rdpkit::rail::{
        AppIdResponse, ExecResult, Handshake, HandshakeEx, LocalMoveSize, MinMaxInfo, ServerPdu,
        ServerSysParam, TaskbarInfo, WString,
    };
    let rt = |octets: &str| -> ServerPdu {
        let b = hex(octets);
        let pdu = ServerPdu::decode(&b).unwrap();
        assert_eq!(pdu.encode().unwrap(), b);
        pdu
    };
    assert_eq!(
        rt("05 00 08 00 b1 1d 00 00"),
        ServerPdu::Handshake(Handshake {
            build_number: 0x1DB1
        })
    );
    // 2.2.2.2.3.
    assert_eq!(
        rt("13 00 0c 00 b1 1d 00 00 15 00 00 00"),
        ServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0x1DB1,
            flags: 0x15
        })
    );
    // 2.2.2.3.2: Flags, ExecResult, RawResult, Padding, ExeOrFileLength, ExeOrFile.
    assert_eq!(
        rt("80 00 1a 00 04 00 05 00 02 00 07 80 00 00 0a 00 \
            61 00 2e 00 65 00 78 00 65 00"),
        ServerPdu::ExecResult(ExecResult {
            flags: 4,
            exec_result: 5,
            raw_result: 0x8007_0002,
            exe_or_file: WString::from_text("a.exe"),
        })
    );
    // 2.2.2.5.1.
    assert_eq!(
        rt("03 00 09 00 11 00 00 00 01"),
        ServerPdu::SysParam(ServerSysParam::ScreenSaveActive(true))
    );
    assert_eq!(
        rt("03 00 09 00 77 00 00 00 00"),
        ServerPdu::SysParam(ServerSysParam::ScreenSaveSecure(false))
    );
    // 2.2.2.7.1: eight signed 16-bit values after WindowId.
    assert_eq!(
        rt("0a 00 18 00 02 00 01 00 20 03 58 02 fc ff 00 00 78 00 5a 00 80 07 38 04"),
        ServerPdu::MinMaxInfo(MinMaxInfo {
            window_id: 0x0001_0002,
            max_width: 800,
            max_height: 600,
            max_pos_x: -4,
            max_pos_y: 0,
            min_track_width: 120,
            min_track_height: 90,
            max_track_width: 1920,
            max_track_height: 1080,
        })
    );
    // 2.2.2.7.2 (start, IsMoveSizeStart nonzero) and 2.2.2.7.3 (end, zero).
    assert_eq!(
        rt("09 00 10 00 02 00 01 00 01 00 09 00 14 00 0a 00"),
        ServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: 0x0001_0002,
            start: true,
            move_size_type: 9,
            x: 20,
            y: 10
        })
    );
    assert_eq!(
        rt("09 00 10 00 02 00 01 00 00 00 03 00 f0 ff 0a 00"),
        ServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: 0x0001_0002,
            start: false,
            move_size_type: 3,
            x: -16,
            y: 10
        })
    );
    // 2.2.2.11.1, 2.2.2.12.1, 2.2.2.13.1, 2.2.2.14.1.
    assert_eq!(
        rt("14 00 08 00 02 00 01 00"),
        ServerPdu::ZOrderSync {
            window_id_marker: 0x0001_0002
        }
    );
    assert_eq!(
        rt("15 00 09 00 02 00 01 00 00"),
        ServerPdu::Cloak {
            window_id: 0x0001_0002,
            cloaked: false
        }
    );
    assert_eq!(
        rt("16 00 08 00 01 00 00 00"),
        ServerPdu::PowerDisplayRequest { active: true }
    );
    assert_eq!(
        rt("10 00 10 00 03 00 00 00 02 00 01 00 09 00 00 00"),
        ServerPdu::TaskbarInfo(TaskbarInfo {
            message: 3,
            window_id_tab: 0x0001_0002,
            body: 9
        })
    );
    // 2.2.2.8.1 prints ApplicationId as 520 octets; the 4.5.7 dump has 512. The crate writes
    // the dump's width and reads both (docs/notes/rail.md), so both are decoded here.
    for width in [512usize, 520] {
        let mut v = hex("0f 00 00 00 02 00 01 00");
        let len = u16::try_from(8 + width).unwrap().to_le_bytes();
        v[2..4].copy_from_slice(&len);
        let mut id = vec![0x41, 0, 0x42, 0, 0x43, 0];
        id.resize(width, 0);
        v.extend_from_slice(&id);
        assert_eq!(
            ServerPdu::decode(&v).unwrap(),
            ServerPdu::AppId(AppIdResponse {
                window_id: 0x0001_0002,
                application_id: WString::from_text("ABC"),
            }),
            "width {width}"
        );
    }
}

fn rail_order(octets: &str) -> rdpkit::rail::WindowOrder {
    let b = hex(octets);
    let (o, n) = rdpkit::rail::WindowOrder::decode(&b).unwrap();
    assert_eq!(n, b.len());
    assert_eq!(o.encode().unwrap(), b);
    o
}

#[test]
fn rail_window_information_order_field_order_2_2_1_3_1_2_1() {
    use rdpkit::rail::{Rect16, WString, WindowInfo, WindowOrder};
    // Header: control 0x2E, OrderSize 0x6e, FieldsPresentFlags 0x1988DFDF (new window and every
    // field of the table except the three EX ones and the overlay description), WindowId 0x42;
    // then the fields in table order.
    let o = rail_order(
        "2e 6e 00 df df 88 19 42 00 00 00 \
         07 00 00 00 \
         00 00 cf 00 00 01 00 00 \
         03 \
         04 00 48 00 69 00 \
         08 00 00 00 1f 00 00 00 \
         04 00 00 00 05 00 00 00 \
         06 00 00 00 07 00 00 00 \
         64 00 00 00 ec ff ff ff \
         09 00 00 00 20 00 00 00 \
         80 02 00 00 e0 01 00 00 \
         01 00 00 00 00 00 80 02 e0 01 \
         65 00 00 00 ed ff ff ff \
         01 00 01 00 02 00 03 00 04 00 \
         01 01 01 02",
    );
    let expected = WindowInfo {
        window_id: 0x42,
        is_new: true,
        owner_window_id: Some(7),
        style: Some((0x00CF_0000, 0x0000_0100)),
        show_state: Some(3),
        title: Some(WString::from_text("Hi")),
        client_offset: Some((8, 31)),
        resize_margin_x: Some((4, 5)),
        resize_margin_y: Some((6, 7)),
        window_offset: Some((100, -20)),
        window_client_delta: Some((9, 32)),
        window_size: Some((640, 480)),
        window_rects: Some(vec![Rect16 {
            left: 0,
            top: 0,
            right: 640,
            bottom: 480,
        }]),
        visible_offset: Some((101, -19)),
        visibility_rects: Some(vec![Rect16 {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        }]),
        taskbar_button: Some(1),
        enforce_server_zorder: Some(1),
        app_bar_state: Some(1),
        app_bar_edge: Some(2),
        ..WindowInfo::default()
    };
    assert_eq!(o, WindowOrder::Window(expected));
}

#[test]
fn rail_window_information_order_ex_fields_2_2_1_3_1_2_1() {
    use rdpkit::rail::{WindowInfo, WindowOrder};
    // An existing window (no STATE_NEW) with ClientAreaWidth and ClientAreaHeight (0x10000),
    // RPContent (0x20000) and RootParentHandle (0x40000): 0x01070000.
    let o = rail_order(
        "2e 18 00 00 00 07 01 42 00 00 00 \
         2c 01 00 00 c8 00 00 00 \
         01 \
         dd cc bb aa",
    );
    assert_eq!(
        o,
        WindowOrder::Window(WindowInfo {
            window_id: 0x42,
            is_new: false,
            client_area_size: Some((300, 200)),
            rp_content: Some(1),
            root_parent_handle: Some(0xAABB_CCDD),
            ..WindowInfo::default()
        })
    );
}

#[test]
fn rail_icon_cached_icon_and_deleted_window_orders_2_2_1_3_1_2_2_to_4() {
    use rdpkit::rail::{CachedIconInfo, IconInfo, WindowCachedIcon, WindowIcon, WindowOrder};
    // New, large application icon (0x51002000): TS_ICON_INFO with Bpp 32 has no color table.
    let o = rail_order(
        "2e 2b 00 00 20 00 51 09 00 00 00 \
         03 00 01 20 02 00 02 00 04 00 10 00 \
         a1 a2 a3 a4 \
         b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 ba bb bc bd be bf",
    );
    let WindowOrder::Icon(i) = o else {
        panic!("not an icon order");
    };
    assert_eq!(
        (i.window_id, i.is_new, i.big, i.overlay),
        (9, true, true, false)
    );
    assert_eq!(
        (
            i.icon.cache_entry,
            i.icon.cache_id,
            i.icon.bpp,
            i.icon.width,
            i.icon.height
        ),
        (3, 1, 32, 2, 2)
    );
    assert!(i.icon.color_table.is_none());
    assert_eq!(i.icon.bits_mask, [0xa1, 0xa2, 0xa3, 0xa4]);
    assert_eq!(i.icon.bits_color.len(), 16);
    // Bpp 8: CbColorTable, CbBitsMask, CbBitsColor, then BitsMask, ColorTable, BitsColor.
    let o = rail_order(
        "2e 20 00 00 00 00 51 0a 00 00 00 \
         00 00 ff 08 01 00 01 00 04 00 02 00 01 00 \
         ee ef \
         c0 c1 c2 c3 \
         dd",
    );
    let WindowOrder::Icon(WindowIcon {
        icon:
            IconInfo {
                cache_id,
                bpp,
                color_table,
                bits_mask,
                bits_color,
                ..
            },
        ..
    }) = o
    else {
        panic!("not an icon order");
    };
    assert_eq!((cache_id, bpp), (0xff, 8));
    assert_eq!(color_table.as_deref(), Some(&[0xc0, 0xc1, 0xc2, 0xc3][..]));
    assert_eq!(bits_mask, [0xee, 0xef]);
    assert_eq!(bits_color, [0xdd]);
    // Cached icon, existing window, overlay (0x81100000): TS_CACHED_ICON_INFO is 3 octets.
    assert_eq!(
        rail_order("2e 0e 00 00 00 10 81 11 00 00 00 05 00 02"),
        WindowOrder::CachedIcon(WindowCachedIcon {
            window_id: 0x11,
            is_new: false,
            big: false,
            overlay: true,
            cached: CachedIconInfo {
                cache_entry: 5,
                cache_id: 2
            }
        })
    );
    // Deleted window (0x21000000): the header and nothing else.
    assert_eq!(
        rail_order("2e 0b 00 00 00 00 21 33 00 00 00"),
        WindowOrder::DeletedWindow { window_id: 0x33 }
    );
}

#[test]
fn rail_notification_icon_orders_2_2_1_3_2() {
    use rdpkit::rail::{CachedIconInfo, InfoTip, NotifyIconInfo, WString, WindowOrder};
    // 15-octet header (WindowId, NotifyIconId); flags 0x9200000F: new, version, tooltip,
    // infotip, state and a cached icon.
    let o = rail_order(
        "2e 34 00 0f 00 00 92 20 00 00 00 05 00 00 00 \
         04 00 00 00 \
         06 00 54 00 69 00 70 00 \
         88 13 00 00 01 00 00 00 04 00 61 00 62 00 02 00 54 00 \
         01 00 00 00 \
         07 00 03",
    );
    assert_eq!(
        o,
        WindowOrder::NotifyIcon(NotifyIconInfo {
            window_id: 0x20,
            notify_icon_id: 5,
            is_new: true,
            version: Some(4),
            tool_tip: Some(WString::from_text("Tip")),
            info_tip: Some(InfoTip {
                timeout: 5000,
                info_flags: 1,
                text: WString::from_text("ab"),
                title: WString::from_text("T"),
            }),
            state: Some(1),
            icon: None,
            cached_icon: Some(CachedIconInfo {
                cache_entry: 7,
                cache_id: 3
            }),
        })
    );
    // Deleted notification icon (0x22000000): header only.
    assert_eq!(
        rail_order("2e 0f 00 00 00 00 22 20 00 00 00 05 00 00 00"),
        WindowOrder::DeletedNotifyIcon {
            window_id: 0x20,
            notify_icon_id: 5
        }
    );
}

#[test]
fn rail_desktop_orders_2_2_1_3_3() {
    use rdpkit::rail::{MonitoredDesktop, WindowOrder};
    // 7-octet header; flags 0x04000032: hooked, z-order list, active window.
    assert_eq!(
        rail_order("2e 14 00 32 00 00 04 30 00 00 00 02 31 00 00 00 32 00 00 00"),
        WindowOrder::Desktop(MonitoredDesktop {
            hooked: true,
            arc_began: false,
            arc_completed: false,
            active_window_id: Some(0x30),
            window_ids: Some(vec![0x31, 0x32]),
        })
    );
    // 0x0400000A: hooked and ARC began, nothing else.
    assert_eq!(
        rail_order("2e 07 00 0a 00 00 04"),
        WindowOrder::Desktop(MonitoredDesktop {
            hooked: true,
            arc_began: true,
            ..MonitoredDesktop::default()
        })
    );
    // 0x04000004: ARC completed only (it MUST NOT be combined with other flags).
    assert_eq!(
        rail_order("2e 07 00 04 00 00 04"),
        WindowOrder::Desktop(MonitoredDesktop {
            arc_completed: true,
            ..MonitoredDesktop::default()
        })
    );
    // 2.2.1.3.3.2.2: 0x04000001.
    assert_eq!(
        rail_order("2e 07 00 01 00 00 04"),
        WindowOrder::NonMonitoredDesktop
    );
}

// END
