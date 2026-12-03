//! Second independent reading, 2026-12-03 (see `docs/notes/second-reader.md`).
//!
//! Written from the specification text read in the same session (`rfc_read`, `rfc_grep`,
//! `openspecs_read`), not from the code or from `tests/second_reader.rs`. Values differ from the
//! first reader's vectors on purpose, so a bug that happens to survive one set of values has to
//! survive both. Checked here:
//!
//! * RFC 4120 7.5.1 key usage numbers (all of them, including the ticket usage 2 the first reader
//!   left out), RFC 4121 2 and 4.1 token constants, MS-KILE 3.1.1.7 OID.
//! * MS-RDPEGFX 2.2.1.1 to 2.2.1.6, 2.2.2.1 to 2.2.2.23, 2.2.3.x, field by field.
//! * MD5 (RFC 1321 A.5 test suite) and SHA-256 (RFC 6234 8.5 vectors), which exercise every
//!   round constant; the constant tables themselves were compared with RFC 1321 A.3 and RFC 6234
//!   8.2.2 outside the crate (the tables are crate-private).
//! * MS-NLMP 2.2.2.5 `NegotiateFlags` bit positions.

use rdpkit::credssp::crypto::{md5, sha256};
use rdpkit::credssp::flag;
use rdpkit::egfx::{
    CACHE_ENTRIES_LIMIT, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC_THINCLIENT,
    CAPS_FLAG_SCALEDMAP_DISABLE, CAPS_FLAG_SMALL_CACHE, CacheEntryMetadata, CapSet, CodecId,
    Color32, FrameTime, MonitorDef, Pdu, PixelFormat, Point16, RESET_GRAPHICS_PDU_LEN, Rect16,
    WireToSurface1,
};
use rdpkit::kerberos::{OID_MS_KERBEROS_V5, TOK_AP_REP, TOK_AP_REQ, TOK_ERROR, usage};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Kerberos
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_key_usage_numbers_second_reading_of_rfc_4120_7_5_1() {
    // RFC 4120 7.5.1 list, item number as printed, with the constants that claim to be them.
    // Items the crate has no constant for (4, 5, 10, 13 to 15, 19) are not tested here.
    let list: &[(u32, u32)] = &[
        (1, usage::AS_REQ_PA_ENC_TIMESTAMP), // PA-ENC-TIMESTAMP, client key
        (2, usage::TICKET),                  // AS-REP / TGS-REP Ticket, service key
        (3, usage::AS_REP_ENC_PART),         // AS-REP encrypted part, client key
        (6, usage::TGS_REQ_AUTH_CKSUM),      // PA-TGS-REQ Authenticator cksum, TGS session key
        (7, usage::TGS_REQ_AUTH),            // PA-TGS-REQ Authenticator, TGS session key
        (8, usage::TGS_REP_ENC_PART_SESSION), // TGS-REP encrypted part, TGS session key
        (9, usage::TGS_REP_ENC_PART_SUBKEY), // TGS-REP encrypted part, authenticator subkey
        (11, usage::AP_REQ_AUTH),            // AP-REQ Authenticator, application session key
        (12, usage::AP_REP_ENC_PART),        // AP-REP encrypted part, application session key
        // RFC 4121 2 table: ACCEPTOR-SEAL 22, ACCEPTOR-SIGN 23, INITIATOR-SEAL 24,
        // INITIATOR-SIGN 25; RFC 4120 7.5.1 reserves "22-25" for the GSS-API mechanisms.
        (22, usage::ACCEPTOR_SEAL),
        (23, usage::ACCEPTOR_SIGN),
        (24, usage::INITIATOR_SEAL),
        (25, usage::INITIATOR_SIGN),
    ];
    for (want, got) in list {
        assert_eq!(got, want, "key usage {want}");
    }
    // No two constants share a number.
    let mut nums: Vec<u32> = list.iter().map(|x| x.1).collect();
    nums.sort_unstable();
    nums.dedup();
    assert_eq!(nums.len(), list.len());
}

/// Dotted arcs of the content octets of an OID (X.690 8.19).
fn arcs(content: &[u8]) -> String {
    let mut vals = Vec::new();
    let mut v: u64 = 0;
    for &b in content {
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            vals.push(v);
            v = 0;
        }
    }
    let first = vals[0];
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    let mut s = format!("{a}.{b}");
    for x in &vals[1..] {
        s.push('.');
        s.push_str(&x.to_string());
    }
    s
}

#[test]
fn kerberos_gss_constants_second_reading_of_rfc_4121_4_1_and_ms_kile_3_1_1_7() {
    // RFC 4121 4.1 table "Token / TOK_ID Value in Hex".
    assert_eq!(TOK_AP_REQ, [0x01, 0x00]);
    assert_eq!(TOK_AP_REP, [0x02, 0x00]);
    assert_eq!(TOK_ERROR, [0x03, 0x00]);
    // MS-KILE 3.1.1.7: the truncated Kerberos OID 1.2.840.48018.1.2.2.
    assert_eq!(arcs(OID_MS_KERBEROS_V5), "1.2.840.48018.1.2.2");
}

// ---------------------------------------------------------------------------------------------
// MS-NLMP 2.2.2.5 NegotiateFlags: the layout diagram lists, from bit 0 (most significant, the
// diagram is read left to right and the field is little-endian on the wire) to bit 31, the
// letters W V U r1 r2 r3 T r4 S R r5 Q P r6 O N M r7 L K J r8 H r9 G F E D r10 C B A.
// ---------------------------------------------------------------------------------------------

#[test]
fn ntlm_negotiate_flags_match_ms_nlmp_2_2_2_5_diagram_positions() {
    // (diagram position, our constant). Value = 1 << (31 - position).
    let table: &[(u32, u32, &str)] = &[
        (0, flag::NEGOTIATE_56, "W"),
        (1, flag::NEGOTIATE_KEY_EXCH, "V"),
        (2, flag::NEGOTIATE_128, "U"),
        (6, flag::NEGOTIATE_VERSION, "T"),
        (8, flag::NEGOTIATE_TARGET_INFO, "S"),
        (12, flag::NEGOTIATE_EXTENDED_SESSIONSECURITY, "P"),
        (14, flag::TARGET_TYPE_SERVER, "O"),
        (15, flag::TARGET_TYPE_DOMAIN, "N"),
        (16, flag::NEGOTIATE_ALWAYS_SIGN, "M"),
        (18, flag::NEGOTIATE_OEM_WORKSTATION_SUPPLIED, "L"),
        (19, flag::NEGOTIATE_OEM_DOMAIN_SUPPLIED, "K"),
        (22, flag::NEGOTIATE_NTLM, "H"),
        (24, flag::NEGOTIATE_LM_KEY, "G"),
        (25, flag::NEGOTIATE_DATAGRAM, "F"),
        (26, flag::NEGOTIATE_SEAL, "E"),
        (27, flag::NEGOTIATE_SIGN, "D"),
        (29, flag::REQUEST_TARGET, "C"),
        (30, flag::NEGOTIATE_OEM, "B"),
        (31, flag::NEGOTIATE_UNICODE, "A"),
    ];
    for (pos, ours, letter) in table {
        assert_eq!(
            *ours,
            1u32 << (31 - pos),
            "flag {letter} at diagram bit {pos}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Hashes: every message runs all 64 rounds, so one wrong K entry changes every digest below.
// ---------------------------------------------------------------------------------------------

#[test]
fn md5_matches_the_rfc_1321_appendix_a_5_test_suite() {
    let long = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    let suite: &[(&str, &str)] = &[
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (long, "57edf4a22be3c955ac49da2e2107b67a"),
    ];
    assert_eq!(long.len(), 80);
    for (msg, digest) in suite {
        assert_eq!(to_hex(&md5(msg.as_bytes())), *digest, "MD5 of {msg:?}");
    }
}

#[test]
fn sha256_matches_the_rfc_6234_8_5_vectors() {
    // TEST1, TEST2_1, TEST3 (one million 'a').
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        to_hex(&sha256(&million)),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

// ---------------------------------------------------------------------------------------------
// MS-RDPEGFX
// ---------------------------------------------------------------------------------------------

fn rect(l: u16, t: u16, r: u16, b: u16) -> Rect16 {
    Rect16 {
        left: l,
        top: t,
        right: r,
        bottom: b,
    }
}

fn check(pdu: &Pdu, section: &str, wire: &[u8]) {
    assert_eq!(pdu.encode().unwrap(), wire, "{section} encode");
    let (back, n) = Pdu::decode(wire).unwrap();
    assert_eq!(&back, pdu, "{section} decode");
    assert_eq!(n, wire.len(), "{section} consumed");
    // RDPGFX_HEADER 2.2.1.5: cmdId u16, flags u16 (zero), pduLength u32 including the header.
    assert_eq!(wire[2..4], [0, 0], "{section} flags");
    assert_eq!(
        u32::from_le_bytes(wire[4..8].try_into().unwrap()) as usize,
        wire.len(),
        "{section} pduLength"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one table row per PDU
fn egfx_every_command_pdu_second_reading_of_ms_rdpegfx_2_2_2() {
    // 2.2.2.1: surfaceId, codecId, pixelFormat, destRect, bitmapDataLength, bitmapData.
    check(
        &Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 0x0a0b,
            codec: CodecId::Planar,
            pixel_format: PixelFormat::Argb8888,
            dest_rect: rect(0x0101, 0x0202, 0x0303, 0x0404),
            bitmap_data: vec![1, 2, 3, 4, 5],
        }),
        "2.2.2.1",
        &hex(
            "01 00 00 00 1e 00 00 00  0b 0a  0a 00  21  01 01 02 02 03 03 04 04
              05 00 00 00  01 02 03 04 05",
        ),
    );
    // 2.2.2.2: surfaceId, codecId = CAPROGRESSIVE (0x0009), codecContextId, pixelFormat,
    // bitmapDataLength, bitmapData.
    check(
        &Pdu::WireToSurface2 {
            surface_id: 0x0c0d,
            codec_context_id: 0x0102_0304,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: vec![9],
        },
        "2.2.2.2",
        &hex("02 00 00 00 16 00 00 00  0d 0c  09 00  04 03 02 01  20  01 00 00 00  09"),
    );
    // 2.2.2.3: surfaceId, codecContextId.
    check(
        &Pdu::DeleteEncodingContext {
            surface_id: 0x1112,
            codec_context_id: 0x2122_2324,
        },
        "2.2.2.3",
        &hex("03 00 00 00 0e 00 00 00  12 11  24 23 22 21"),
    );
    // 2.2.2.4: surfaceId, fillPixel (B G R XA), fillRectCount, fillRects.
    check(
        &Pdu::SolidFill {
            surface_id: 7,
            fill_pixel: Color32 {
                b: 0x10,
                g: 0x20,
                r: 0x30,
                xa: 0xff,
            },
            rects: vec![rect(10, 20, 30, 40)],
        },
        "2.2.2.4",
        &hex("04 00 00 00 18 00 00 00  07 00  10 20 30 ff  01 00  0a 00 14 00 1e 00 28 00"),
    );
    check(
        &Pdu::SolidFill {
            surface_id: 7,
            fill_pixel: Color32 {
                b: 0,
                g: 0,
                r: 0,
                xa: 0,
            },
            rects: vec![],
        },
        "2.2.2.4 empty",
        &hex("04 00 00 00 10 00 00 00  07 00  00 00 00 00  00 00"),
    );
    // 2.2.2.5: surfaceIdSrc, surfaceIdDest, rectSrc, destPtsCount, destPts (signed).
    check(
        &Pdu::SurfaceToSurface {
            surface_id_src: 3,
            surface_id_dest: 4,
            rect_src: rect(0, 0, 64, 32),
            dest_pts: vec![Point16 { x: -5, y: 7 }],
        },
        "2.2.2.5",
        &hex("05 00 00 00 1a 00 00 00  03 00  04 00  00 00 00 00 40 00 20 00  01 00  fb ff 07 00"),
    );
    // 2.2.2.6: surfaceId, cacheKey (8), cacheSlot, rectSrc.
    check(
        &Pdu::SurfaceToCache {
            surface_id: 5,
            cache_key: 0x0102_0304_0506_0708,
            cache_slot: 0x00a1,
            rect_src: rect(6, 7, 8, 9),
        },
        "2.2.2.6",
        &hex(
            "06 00 00 00 1c 00 00 00  05 00  08 07 06 05 04 03 02 01  a1 00
              06 00 07 00 08 00 09 00",
        ),
    );
    // 2.2.2.7: cacheSlot, surfaceId, destPtsCount, destPts.
    check(
        &Pdu::CacheToSurface {
            cache_slot: 0x00b2,
            surface_id: 6,
            dest_pts: vec![Point16 { x: 0x10, y: 0x20 }],
        },
        "2.2.2.7",
        &hex("07 00 00 00 12 00 00 00  b2 00  06 00  01 00  10 00 20 00"),
    );
    // 2.2.2.8: cacheSlot.
    check(
        &Pdu::EvictCacheEntry { cache_slot: 0x0abc },
        "2.2.2.8",
        &hex("08 00 00 00 0a 00 00 00  bc 0a"),
    );
    // 2.2.2.9: surfaceId, width, height, pixelFormat.
    check(
        &Pdu::CreateSurface {
            surface_id: 8,
            width: 0x0780,
            height: 0x0438,
            pixel_format: PixelFormat::Xrgb8888,
        },
        "2.2.2.9",
        &hex("09 00 00 00 0f 00 00 00  08 00  80 07  38 04  20"),
    );
    // 2.2.2.10: surfaceId.
    check(
        &Pdu::DeleteSurface { surface_id: 0x0bcd },
        "2.2.2.10",
        &hex("0a 00 00 00 0a 00 00 00  cd 0b"),
    );
    // 2.2.2.11: timestamp, frameId.
    check(
        &Pdu::StartFrame {
            timestamp: 0x1122_3344,
            frame_id: 1,
        },
        "2.2.2.11",
        &hex("0b 00 00 00 10 00 00 00  44 33 22 11  01 00 00 00"),
    );
    // 2.2.2.12: frameId.
    check(
        &Pdu::EndFrame {
            frame_id: 0xdead_beef,
        },
        "2.2.2.12",
        &hex("0c 00 00 00 0c 00 00 00  ef be ad de"),
    );
    // 2.2.2.13: queueDepth, frameId, totalFramesDecoded (SUSPEND_FRAME_ACKNOWLEDGEMENT here).
    check(
        &Pdu::FrameAcknowledge {
            queue_depth: 0xffff_ffff,
            frame_id: 2,
            total_frames_decoded: 3,
        },
        "2.2.2.13",
        &hex("0d 00 00 00 14 00 00 00  ff ff ff ff  02 00 00 00  03 00 00 00"),
    );
    // 2.2.2.15: surfaceId, reserved (zero), outputOriginX, outputOriginY.
    check(
        &Pdu::MapSurfaceToOutput {
            surface_id: 9,
            output_origin_x: 0x40,
            output_origin_y: 0x80,
        },
        "2.2.2.15",
        &hex("0f 00 00 00 14 00 00 00  09 00  00 00  40 00 00 00  80 00 00 00"),
    );
    // 2.2.2.16 / 2.2.2.16.1: cacheEntriesCount, then { cacheKey (8), bitmapLength (4) }.
    check(
        &Pdu::CacheImportOffer {
            entries: vec![
                CacheEntryMetadata {
                    cache_key: 0x0807_0605_0403_0201,
                    bitmap_length: 0x10,
                },
                CacheEntryMetadata {
                    cache_key: 0xf0,
                    bitmap_length: 0x20,
                },
            ],
        },
        "2.2.2.16",
        &hex("10 00 00 00 22 00 00 00  02 00
              01 02 03 04 05 06 07 08  10 00 00 00
              f0 00 00 00 00 00 00 00  20 00 00 00"),
    );
    // 2.2.2.17: importedEntriesCount, cacheSlots.
    check(
        &Pdu::CacheImportReply {
            cache_slots: vec![2, 0x0abc, 0],
        },
        "2.2.2.17",
        &hex("11 00 00 00 10 00 00 00  03 00  02 00 bc 0a 00 00"),
    );
    // 2.2.2.20: surfaceId, windowId (8), mappedWidth, mappedHeight.
    check(
        &Pdu::MapSurfaceToWindow {
            surface_id: 0x0a,
            window_id: 0x8877_6655_4433_2211,
            mapped_width: 100,
            mapped_height: 200,
        },
        "2.2.2.20",
        &hex("15 00 00 00 1a 00 00 00  0a 00  11 22 33 44 55 66 77 88
              64 00 00 00  c8 00 00 00"),
    );
    // 2.2.2.21: frameId, timestamp, timeDiffSE, timeDiffEDR.
    check(
        &Pdu::QoeFrameAcknowledge {
            frame_id: 7,
            timestamp: 0xa0b0_c0d0,
            time_diff_se: 0x0102,
            time_diff_edr: 0x0304,
        },
        "2.2.2.21",
        &hex("16 00 00 00 14 00 00 00  07 00 00 00  d0 c0 b0 a0  02 01  04 03"),
    );
    // 2.2.2.22: surfaceId, reserved, outputOriginX, outputOriginY, targetWidth, targetHeight.
    check(
        &Pdu::MapSurfaceToScaledOutput {
            surface_id: 1,
            output_origin_x: 2,
            output_origin_y: 3,
            target_width: 0x500,
            target_height: 0x2d0,
        },
        "2.2.2.22",
        &hex(
            "17 00 00 00 1c 00 00 00  01 00  00 00  02 00 00 00  03 00 00 00
              00 05 00 00  d0 02 00 00",
        ),
    );
    // 2.2.2.23: surfaceId, windowId, mappedWidth, mappedHeight, targetWidth, targetHeight.
    check(
        &Pdu::MapSurfaceToScaledWindow {
            surface_id: 2,
            window_id: 1,
            mapped_width: 10,
            mapped_height: 20,
            target_width: 30,
            target_height: 40,
        },
        "2.2.2.23",
        &hex("18 00 00 00 22 00 00 00  02 00  01 00 00 00 00 00 00 00
              0a 00 00 00  14 00 00 00  1e 00 00 00  28 00 00 00"),
    );
}

#[test]
fn egfx_reset_graphics_and_capability_pdus_second_reading() {
    // 2.2.2.14: width, height, monitorCount, TS_MONITOR_DEF array (left, top, right, bottom i32,
    // flags u32 = 20 octets each, MS-RDPBCGR 2.2.1.3.6.1), padding to pduLength 340.
    let mut wire = hex(
        "0e 00 00 00 54 01 00 00  00 0f 00 00  38 04 00 00  02 00 00 00
         00 00 00 00  00 00 00 00  7f 07 00 00  37 04 00 00  01 00 00 00
         80 07 00 00  00 00 00 00  ff 0e 00 00  37 04 00 00  00 00 00 00",
    );
    wire.resize(RESET_GRAPHICS_PDU_LEN, 0);
    check(
        &Pdu::ResetGraphics {
            width: 3840,
            height: 1080,
            monitors: vec![
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 1919,
                    bottom: 1079,
                    flags: 1,
                },
                MonitorDef {
                    left: 1920,
                    top: 0,
                    right: 3839,
                    bottom: 1079,
                    flags: 0,
                },
            ],
        },
        "2.2.2.14",
        &wire,
    );

    // 2.2.2.18: capsSetCount, then RDPGFX_CAPSET { version, capsDataLength = 4, flags }.
    check(
        &Pdu::CapsAdvertise {
            caps_sets: vec![
                CapSet::V81(CAPS_FLAG_SMALL_CACHE | 0x10),
                CapSet::V10(CAPS_FLAG_SMALL_CACHE),
                CapSet::V107(CAPS_FLAG_SCALEDMAP_DISABLE),
            ],
        },
        "2.2.2.18",
        &hex("12 00 00 00 2e 00 00 00  03 00
              05 01 08 00  04 00 00 00  12 00 00 00
              02 00 0a 00  04 00 00 00  02 00 00 00
              01 07 0a 00  04 00 00 00  80 00 00 00"),
    );
    // 2.2.2.19: one RDPGFX_CAPSET. 2.2.3.6 carries AVC_DISABLED 0x20 and AVC_THINCLIENT 0x40.
    check(
        &Pdu::CapsConfirm {
            caps_set: CapSet::V103(CAPS_FLAG_AVC_DISABLED),
        },
        "2.2.2.19 / 2.2.3.6",
        &hex("13 00 00 00 14 00 00 00  01 03 0a 00  04 00 00 00  20 00 00 00"),
    );
    check(
        &Pdu::CapsConfirm {
            caps_set: CapSet::V105(CAPS_FLAG_AVC_THINCLIENT),
        },
        "2.2.2.19 / 2.2.3.8",
        &hex("13 00 00 00 14 00 00 00  02 05 0a 00  04 00 00 00  40 00 00 00"),
    );
}

#[test]
fn egfx_frame_timestamp_bit_layout_matches_ms_rdpegfx_2_2_2_11() {
    // milliseconds bits 0-9, seconds 10-15, minutes 16-21, hours 22-31.
    let t = FrameTime::from_raw(0x0103_0801);
    assert_eq!(t.milliseconds, 1);
    assert_eq!(t.seconds, 2);
    assert_eq!(t.minutes, 3);
    assert_eq!(t.hours, 4);
    assert_eq!(t.to_raw(), 0x0103_0801);
    // The largest values the field allows: 999 ms, 59 s, 59 min, 23 h.
    let max = FrameTime::from_raw(0x05fb_efe7);
    assert_eq!(
        (max.milliseconds, max.seconds, max.minutes, max.hours),
        (999, 59, 59, 23)
    );
}

#[test]
fn egfx_cache_offer_limit_is_below_5462_per_ms_rdpegfx_2_2_2_16() {
    // "MUST be less than 5462 (0x1556)".
    assert_eq!(CACHE_ENTRIES_LIMIT, 5462);
    let entry = CacheEntryMetadata {
        cache_key: 1,
        bitmap_length: 1,
    };
    let ok = Pdu::CacheImportOffer {
        entries: vec![entry; 5461],
    };
    assert_eq!(ok.encode().unwrap().len(), 8 + 2 + 5461 * 12);
    let too_many = Pdu::CacheImportOffer {
        entries: vec![entry; 5462],
    };
    assert!(too_many.encode().is_err());
}
