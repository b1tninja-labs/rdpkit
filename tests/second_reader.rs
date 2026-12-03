//! Independent second reading of layouts the authors derived themselves (2026-12-03).
//!
//! Every table below was written from the specification text read in the same session, not from
//! the code or its tests: MS-RDPEGFX 2.2.1 to 2.2.3 and 2.2.5 (via `openspecs_read`), RFC 4178
//! Appendix A and MS-SPNG 2.2.1, 2.2.2 (via `rfc_grep` and `openspecs_read`), RFC 4120 7.5.1 and
//! RFC 4121 2 (via `rfc_read` and `rfc_grep`). Every field carries a distinct value so a swap of
//! two fields of one width fails. No specification dump exists for these PDUs, so each vector is
//! hand-derived from the field tables and cited by section. See `docs/notes/egfx.md` and
//! `docs/notes/spnego.md`, "Second reading".

use core::fmt::Write as _;

use rdpkit::egfx::{
    CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC_THINCLIENT, CAPS_FLAG_AVC420_ENABLED,
    CAPS_FLAG_SCALEDMAP_DISABLE, CAPS_FLAG_SMALL_CACHE, CAPS_FLAG_THINCLIENT, CacheEntryMetadata,
    CapSet, CodecId, Color32, MonitorDef, Pdu, PixelFormat, Point16, QUEUE_DEPTH_UNAVAILABLE,
    RESET_GRAPHICS_PDU_LEN, Rect16, SUSPEND_FRAME_ACKNOWLEDGEMENT, WireToSurface1,
};
use rdpkit::kerberos::usage;
use rdpkit::spnego::{
    NegState, NegTokenInit, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM, OID_SPNEGO,
    decode_initial_context_token, decode_negotiation_token,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Kerberos key usage numbers: RFC 4120 7.5.1 and RFC 4121 2, written out literally.
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_key_usage_numbers_match_rfc_4120_7_5_1_and_rfc_4121_2() {
    // (RFC 4120 7.5.1 list item text, number printed there, our constant)
    let table: &[(&str, u32, u32)] = &[
        (
            "1. AS-REQ PA-ENC-TIMESTAMP padata timestamp, client key",
            1,
            usage::AS_REQ_PA_ENC_TIMESTAMP,
        ),
        (
            "3. AS-REP encrypted part, client key",
            3,
            usage::AS_REP_ENC_PART,
        ),
        (
            "6. TGS-REQ PA-TGS-REQ padata AP-REQ Authenticator cksum, TGS session key",
            6,
            usage::TGS_REQ_AUTH_CKSUM,
        ),
        (
            "7. TGS-REQ PA-TGS-REQ padata AP-REQ Authenticator, TGS session key",
            7,
            usage::TGS_REQ_AUTH,
        ),
        (
            "8. TGS-REP encrypted part, TGS session key",
            8,
            usage::TGS_REP_ENC_PART_SESSION,
        ),
        (
            "9. TGS-REP encrypted part, TGS authenticator subkey",
            9,
            usage::TGS_REP_ENC_PART_SUBKEY,
        ),
        (
            "11. AP-REQ Authenticator, application session key",
            11,
            usage::AP_REQ_AUTH,
        ),
        (
            "12. AP-REP encrypted part, application session key",
            12,
            usage::AP_REP_ENC_PART,
        ),
        // RFC 4121 2: KG-USAGE-ACCEPTOR-SEAL 22, ACCEPTOR-SIGN 23, INITIATOR-SEAL 24,
        // INITIATOR-SIGN 25 (inside the 22-25 range RFC 4120 7.5.1 reserves for them).
        ("KG-USAGE-ACCEPTOR-SEAL", 22, usage::ACCEPTOR_SEAL),
        ("KG-USAGE-ACCEPTOR-SIGN", 23, usage::ACCEPTOR_SIGN),
        ("KG-USAGE-INITIATOR-SEAL", 24, usage::INITIATOR_SEAL),
        ("KG-USAGE-INITIATOR-SIGN", 25, usage::INITIATOR_SIGN),
    ];
    for (what, rfc, ours) in table {
        assert_eq!(ours, rfc, "{what}");
    }
}

// ---------------------------------------------------------------------------------------------
// SPNEGO: RFC 4178 Appendix A (EXPLICIT TAGS module), MS-SPNG 2.2.1 and 2.2.2.
// ---------------------------------------------------------------------------------------------

/// Dotted form of the content octets of an OID (X.690 8.19), to compare with the OIDs the
/// specifications print.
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
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut s = format!("{a}.{b}");
    for x in &vals[1..] {
        let _ = write!(s, ".{x}");
    }
    s
}

#[test]
fn spnego_oids_are_the_ones_the_specifications_print() {
    // RFC 4178 4.2 (SPNEGO), MS-SPNG 4 dump (NLMP), RFC 4178 Appendix D (Kerberos V5).
    assert_eq!(arcs(OID_SPNEGO), "1.3.6.1.5.5.2");
    assert_eq!(arcs(OID_NTLM), "1.3.6.1.4.1.311.2.2.10");
    assert_eq!(arcs(OID_KERBEROS_V5), "1.2.840.113554.1.2.2");
}

const NTLM_OID_TLV: &str = "06 0a 2b 06 01 04 01 82 37 02 02 0a";

#[test]
fn spnego_negtokeninit_field_order_and_tags_match_rfc_4178_appendix_a() {
    // NegotiationToken ::= CHOICE { negTokenInit [0] NegTokenInit, ... } (EXPLICIT)
    // NegTokenInit ::= SEQUENCE { mechTypes [0] MechTypeList, reqFlags [1] ContextFlags OPTIONAL,
    //                             mechToken [2] OCTET STRING OPTIONAL, mechListMIC [3] OCTET STRING OPTIONAL }
    // ContextFlags ::= BIT STRING (SIZE (32)) with delegFlag (0): one bit set = 03 02 07 80.
    let want = hex(&format!(
        "a0 24 30 22
         a0 0e 30 0c {NTLM_OID_TLV}
         a1 04 03 02 07 80
         a2 04 04 02 41 42
         a3 04 04 02 43 44"
    ));
    let init = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        req_flags: Some(vec![0x07, 0x80]),
        mech_token: Some(b"AB".to_vec()),
        mech_list_mic: Some(b"CD".to_vec()),
        neg_hints: None,
    };
    assert_eq!(init.encode().unwrap(), want);
    assert_eq!(
        decode_negotiation_token(&want).unwrap(),
        NegotiationToken::Init(init.clone())
    );
    // RFC 4178 4.2: the first token only is framed, [APPLICATION 0] { thisMech, token }.
    let mut framed = hex("60 2e 06 06 2b 06 01 05 05 02");
    framed.extend_from_slice(&want);
    assert_eq!(init.encode_initial_context_token().unwrap(), framed);
    assert_eq!(decode_initial_context_token(&framed).unwrap(), init);
}

#[test]
fn spnego_negtokenresp_field_order_and_tags_match_rfc_4178_appendix_a() {
    // NegTokenResp ::= SEQUENCE { negState [0] ENUMERATED {accept-completed (0), accept-incomplete (1),
    //   reject (2), request-mic (3)} OPTIONAL, supportedMech [1] MechType OPTIONAL,
    //   responseToken [2] OCTET STRING OPTIONAL, mechListMIC [3] OCTET STRING OPTIONAL }
    // NegotiationToken alternative negTokenResp is [1], so the outer octet is a1.
    let want = hex(&format!(
        "a1 21 30 1f
         a0 03 0a 01 01
         a1 0c {NTLM_OID_TLV}
         a2 04 04 02 41 42
         a3 04 04 02 43 44"
    ));
    let resp = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(OID_NTLM.to_vec()),
        response_token: Some(b"AB".to_vec()),
        mech_list_mic: Some(b"CD".to_vec()),
    };
    assert_eq!(resp.encode().unwrap(), want);
    assert_eq!(
        decode_negotiation_token(&want).unwrap(),
        NegotiationToken::Resp(resp)
    );
}

#[test]
fn spnego_negstate_values_match_rfc_4178_appendix_a() {
    for (state, value) in [
        (NegState::AcceptCompleted, 0u8),
        (NegState::AcceptIncomplete, 1),
        (NegState::Reject, 2),
        (NegState::RequestMic, 3),
    ] {
        let resp = NegTokenResp {
            neg_state: Some(state),
            ..NegTokenResp::default()
        };
        assert_eq!(
            resp.encode().unwrap(),
            [0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, value]
        );
    }
    // 4 is not an alternative of the ENUMERATED.
    assert!(decode_negotiation_token(&hex("a1 07 30 05 a0 03 0a 01 04")).is_err());
}

#[test]
fn spnego_negtokeninit2_tags_match_ms_spng_2_2_1() {
    // NegTokenInit2: mechTypes [0], reqFlags [1], mechToken [2], negHints [3] NegHints,
    // mechListMIC [4]. NegHints ::= SEQUENCE { hintName [0] GeneralString, hintAddress [1] OCTET STRING }.
    // Hint contents here: hintName [0] "A" (GeneralString is tag 1b).
    let want = hex(&format!(
        "a0 21 30 1f
         a0 0e 30 0c {NTLM_OID_TLV}
         a3 07 30 05 a0 03 1b 01 41
         a4 04 04 02 43 44"
    ));
    let init = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        neg_hints: Some(hex("a0 03 1b 01 41")),
        mech_list_mic: Some(b"CD".to_vec()),
        ..NegTokenInit::default()
    };
    assert_eq!(init.encode().unwrap(), want);
    assert_eq!(
        decode_negotiation_token(&want).unwrap(),
        NegotiationToken::Init(init)
    );
}

// ---------------------------------------------------------------------------------------------
// MS-RDPEGFX 2.2: every command PDU, a distinct value in every field. All fields little-endian.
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
    assert_eq!(n, wire.len(), "{section} pduLength");
    // RDPGFX_HEADER (2.2.1.5): cmdId u16, flags u16 = 0, pduLength u32 including the header.
    assert_eq!(wire[2..4], [0, 0], "{section} flags");
    assert_eq!(
        u32::from_le_bytes(wire[4..8].try_into().unwrap()) as usize,
        wire.len(),
        "{section} header length"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one table row per PDU
fn egfx_command_pdus_field_order_matches_ms_rdpegfx_2_2_2() {
    // 2.2.2.1: surfaceId, codecId, pixelFormat (1), destRect, bitmapDataLength, bitmapData.
    check(
        &Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 0x0102,
            codec: CodecId::Uncompressed,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0x11, 0x22, 0x33, 0x44),
            bitmap_data: vec![0xaa, 0xbb, 0xcc],
        }),
        "2.2.2.1",
        &hex(
            "01 00 00 00 1c 00 00 00  02 01  00 00  20  11 00 22 00 33 00 44 00
             03 00 00 00  aa bb cc",
        ),
    );
    // 2.2.2.2: surfaceId, codecId (CAPROGRESSIVE 0x0009), codecContextId, pixelFormat, length, data.
    check(
        &Pdu::WireToSurface2 {
            surface_id: 0x0102,
            codec_context_id: 0x0a0b_0c0d,
            pixel_format: PixelFormat::Argb8888,
            bitmap_data: vec![0xee, 0xff],
        },
        "2.2.2.2",
        &hex("02 00 00 00 17 00 00 00  02 01  09 00  0d 0c 0b 0a  21  02 00 00 00  ee ff"),
    );
    // 2.2.2.3: surfaceId, codecContextId.
    check(
        &Pdu::DeleteEncodingContext {
            surface_id: 0x0102,
            codec_context_id: 0x0a0b_0c0d,
        },
        "2.2.2.3",
        &hex("03 00 00 00 0e 00 00 00  02 01  0d 0c 0b 0a"),
    );
    // 2.2.2.4: surfaceId, fillPixel (RDPGFX_COLOR32: B, G, R, XA), fillRectCount, fillRects.
    check(
        &Pdu::SolidFill {
            surface_id: 0x0102,
            fill_pixel: Color32 {
                b: 1,
                g: 2,
                r: 3,
                xa: 4,
            },
            rects: vec![rect(1, 2, 3, 4), rect(5, 6, 7, 8)],
        },
        "2.2.2.4",
        &hex("04 00 00 00 20 00 00 00  02 01  01 02 03 04  02 00
             01 00 02 00 03 00 04 00  05 00 06 00 07 00 08 00"),
    );
    // 2.2.2.5: surfaceIdSrc, surfaceIdDest, rectSrc, destPtsCount, destPts (x, y signed).
    check(
        &Pdu::SurfaceToSurface {
            surface_id_src: 0x0102,
            surface_id_dest: 0x0304,
            rect_src: rect(1, 2, 3, 4),
            dest_pts: vec![Point16 { x: -1, y: 2 }, Point16 { x: 3, y: -4 }],
        },
        "2.2.2.5",
        &hex(
            "05 00 00 00 1e 00 00 00  02 01  04 03  01 00 02 00 03 00 04 00  02 00
             ff ff 02 00  03 00 fc ff",
        ),
    );
    // 2.2.2.6: surfaceId, cacheKey (u64), cacheSlot, rectSrc.
    check(
        &Pdu::SurfaceToCache {
            surface_id: 0x0102,
            cache_key: 0x1112_1314_1516_1718,
            cache_slot: 0x0304,
            rect_src: rect(1, 2, 3, 4),
        },
        "2.2.2.6",
        &hex(
            "06 00 00 00 1c 00 00 00  02 01  18 17 16 15 14 13 12 11  04 03
             01 00 02 00 03 00 04 00",
        ),
    );
    // 2.2.2.7: cacheSlot FIRST, then surfaceId, destPtsCount, destPts.
    check(
        &Pdu::CacheToSurface {
            cache_slot: 0x0304,
            surface_id: 0x0102,
            dest_pts: vec![Point16 { x: 1, y: 2 }, Point16 { x: 3, y: 4 }],
        },
        "2.2.2.7",
        &hex("07 00 00 00 16 00 00 00  04 03  02 01  02 00  01 00 02 00  03 00 04 00"),
    );
    // 2.2.2.8: cacheSlot.
    check(
        &Pdu::EvictCacheEntry { cache_slot: 0x0304 },
        "2.2.2.8",
        &hex("08 00 00 00 0a 00 00 00  04 03"),
    );
    // 2.2.2.9: surfaceId, width, height, pixelFormat (1 octet).
    check(
        &Pdu::CreateSurface {
            surface_id: 0x0102,
            width: 0x0304,
            height: 0x0506,
            pixel_format: PixelFormat::Argb8888,
        },
        "2.2.2.9",
        &hex("09 00 00 00 0f 00 00 00  02 01  04 03  06 05  21"),
    );
    // 2.2.2.10: surfaceId.
    check(
        &Pdu::DeleteSurface { surface_id: 0x0102 },
        "2.2.2.10",
        &hex("0a 00 00 00 0a 00 00 00  02 01"),
    );
    // 2.2.2.11: timestamp, THEN frameId.
    check(
        &Pdu::StartFrame {
            timestamp: 0x0102_0304,
            frame_id: 0x0506_0708,
        },
        "2.2.2.11",
        &hex("0b 00 00 00 10 00 00 00  04 03 02 01  08 07 06 05"),
    );
    // 2.2.2.12: frameId.
    check(
        &Pdu::EndFrame {
            frame_id: 0x0506_0708,
        },
        "2.2.2.12",
        &hex("0c 00 00 00 0c 00 00 00  08 07 06 05"),
    );
    // 2.2.2.13: queueDepth, frameId, totalFramesDecoded.
    check(
        &Pdu::FrameAcknowledge {
            queue_depth: 0x0102_0304,
            frame_id: 0x0506_0708,
            total_frames_decoded: 0x090a_0b0c,
        },
        "2.2.2.13",
        &hex("0d 00 00 00 14 00 00 00  04 03 02 01  08 07 06 05  0c 0b 0a 09"),
    );
    // 2.2.2.15: surfaceId, reserved (0), outputOriginX, outputOriginY.
    check(
        &Pdu::MapSurfaceToOutput {
            surface_id: 0x0102,
            output_origin_x: 0x0102_0304,
            output_origin_y: 0x0506_0708,
        },
        "2.2.2.15",
        &hex("0f 00 00 00 14 00 00 00  02 01  00 00  04 03 02 01  08 07 06 05"),
    );
    // 2.2.2.16 and 2.2.2.16.1: cacheEntriesCount u16, then { cacheKey u64, bitmapLength u32 }.
    check(
        &Pdu::CacheImportOffer {
            entries: vec![CacheEntryMetadata {
                cache_key: 0x1112_1314_1516_1718,
                bitmap_length: 0x0102_0304,
            }],
        },
        "2.2.2.16",
        &hex("10 00 00 00 16 00 00 00  01 00  18 17 16 15 14 13 12 11  04 03 02 01"),
    );
    // 2.2.2.17: importedEntriesCount u16, cacheSlots u16 each.
    check(
        &Pdu::CacheImportReply {
            cache_slots: vec![0x0006, 0x0009],
        },
        "2.2.2.17",
        &hex("11 00 00 00 0e 00 00 00  02 00  06 00 09 00"),
    );
    // 2.2.2.20: surfaceId, windowId (u64), mappedWidth, mappedHeight.
    check(
        &Pdu::MapSurfaceToWindow {
            surface_id: 0x0102,
            window_id: 0x1112_1314_1516_1718,
            mapped_width: 0x0102_0304,
            mapped_height: 0x0506_0708,
        },
        "2.2.2.20",
        &hex("15 00 00 00 1a 00 00 00  02 01  18 17 16 15 14 13 12 11
             04 03 02 01  08 07 06 05"),
    );
    // 2.2.2.21: frameId, timestamp, timeDiffSE (u16), timeDiffEDR (u16).
    check(
        &Pdu::QoeFrameAcknowledge {
            frame_id: 0x0102_0304,
            timestamp: 0x0506_0708,
            time_diff_se: 0x090a,
            time_diff_edr: 0x0b0c,
        },
        "2.2.2.21",
        &hex("16 00 00 00 14 00 00 00  04 03 02 01  08 07 06 05  0a 09  0c 0b"),
    );
    // 2.2.2.22: as 2.2.2.15, then targetWidth, targetHeight.
    check(
        &Pdu::MapSurfaceToScaledOutput {
            surface_id: 0x0102,
            output_origin_x: 0x0102_0304,
            output_origin_y: 0x0506_0708,
            target_width: 0x090a_0b0c,
            target_height: 0x0d0e_0f10,
        },
        "2.2.2.22",
        &hex(
            "17 00 00 00 1c 00 00 00  02 01  00 00  04 03 02 01  08 07 06 05
             0c 0b 0a 09  10 0f 0e 0d",
        ),
    );
    // 2.2.2.23: as 2.2.2.20, then targetWidth, targetHeight.
    check(
        &Pdu::MapSurfaceToScaledWindow {
            surface_id: 0x0102,
            window_id: 0x1112_1314_1516_1718,
            mapped_width: 0x0102_0304,
            mapped_height: 0x0506_0708,
            target_width: 0x090a_0b0c,
            target_height: 0x0d0e_0f10,
        },
        "2.2.2.23",
        &hex("18 00 00 00 22 00 00 00  02 01  18 17 16 15 14 13 12 11
             04 03 02 01  08 07 06 05  0c 0b 0a 09  10 0f 0e 0d"),
    );
}

#[test]
fn egfx_reset_graphics_layout_matches_ms_rdpegfx_2_2_2_14() {
    // header (pduLength 340), width, height, monitorCount, monitorDefArray of TS_MONITOR_DEF
    // (MS-RDPBCGR 2.2.1.3.6.1: left, top, right, bottom as i32, flags u32), pad to 340.
    let mut wire = hex(
        "0e 00 00 00 54 01 00 00  80 07 00 00  38 04 00 00  01 00 00 00
         ff ff ff ff  02 00 00 00  03 00 00 00  04 00 00 00  01 00 00 00",
    );
    wire.resize(RESET_GRAPHICS_PDU_LEN, 0);
    assert_eq!(wire.len(), 340);
    check(
        &Pdu::ResetGraphics {
            width: 1920,
            height: 1080,
            monitors: vec![MonitorDef {
                left: -1,
                top: 2,
                right: 3,
                bottom: 4,
                flags: 1,
            }],
        },
        "2.2.2.14",
        &wire,
    );
    // The padding is ignored on input (2.2.2.14: "MUST be ignored").
    let mut padded = wire.clone();
    *padded.last_mut().unwrap() = 0x5a;
    assert!(Pdu::decode(&padded).is_ok());
    // Limits printed in 2.2.2.14: 32766 pixels, at most 16 monitors.
    let at_limit = Pdu::ResetGraphics {
        width: 32766,
        height: 32766,
        monitors: vec![
            MonitorDef {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
                flags: 0
            };
            16
        ],
    };
    assert_eq!(at_limit.encode().unwrap().len(), 340);
    assert!(
        Pdu::ResetGraphics {
            width: 32767,
            height: 1,
            monitors: vec![]
        }
        .encode()
        .is_err()
    );
}

#[test]
fn egfx_capability_set_versions_lengths_and_flags_match_ms_rdpegfx_2_2_3() {
    // (type, version as printed in 2.2.1.6 and 2.2.3.x, little-endian on the wire)
    let flagged: &[(CapSet, &str)] = &[
        (CapSet::V8(0x20), "04 00 08 00"),   // 0x00080004
        (CapSet::V81(0x20), "05 01 08 00"),  // 0x00080105
        (CapSet::V10(0x20), "02 00 0a 00"),  // 0x000A0002
        (CapSet::V102(0x20), "00 02 0a 00"), // 0x000A0200
        (CapSet::V103(0x20), "01 03 0a 00"), // 0x000A0301
        (CapSet::V104(0x20), "00 04 0a 00"), // 0x000A0400
        (CapSet::V105(0x20), "02 05 0a 00"), // 0x000A0502
        (CapSet::V106(0x20), "00 06 0a 00"), // 0x000A0600
        (CapSet::V107(0x20), "01 07 0a 00"), // 0x000A0701
    ];
    for (cap, version) in flagged {
        // capsDataLength MUST be 4, then the u32 flags.
        let body = hex(&format!("{version}  04 00 00 00  20 00 00 00"));
        let mut wire = hex("13 00 00 00 14 00 00 00");
        wire.extend_from_slice(&body);
        check(
            &Pdu::CapsConfirm {
                caps_set: cap.clone(),
            },
            "2.2.2.19 / 2.2.3",
            &wire,
        );
    }
    // 2.2.3.4: VERSION101 has capsDataLength 0x10 and sixteen reserved zero octets, no flags.
    let mut v101 = hex("13 00 00 00 20 00 00 00  00 01 0a 00  10 00 00 00");
    v101.extend_from_slice(&[0; 16]);
    check(
        &Pdu::CapsConfirm {
            caps_set: CapSet::V101,
        },
        "2.2.3.4",
        &v101,
    );
    // 2.2.2.18: capsSetCount u16, then RDPGFX_CAPSET structures.
    let mut adv = hex(
        "12 00 00 00 2e 00 00 00  02 00  04 00 08 00 04 00 00 00 01 00 00 00
         00 01 0a 00 10 00 00 00",
    );
    adv.extend_from_slice(&[0; 16]);
    check(
        &Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V8(1), CapSet::V101],
        },
        "2.2.2.18",
        &adv,
    );
}

#[test]
fn egfx_enumerated_values_match_ms_rdpegfx_2_2() {
    // 2.2.1.4, observed on the wire: the pixelFormat octet of a create-surface PDU (offset 14).
    let px = |f: PixelFormat| {
        Pdu::CreateSurface {
            surface_id: 0,
            width: 0,
            height: 0,
            pixel_format: f,
        }
        .encode()
        .unwrap()[14]
    };
    assert_eq!(px(PixelFormat::Xrgb8888), 0x20);
    assert_eq!(px(PixelFormat::Argb8888), 0x21);
    // 2.2.2.1 and 2.2.2.2 codec ids.
    for (c, v) in [
        (CodecId::Uncompressed, 0x0000u16),
        (CodecId::CaVideo, 0x0003),
        (CodecId::ClearCodec, 0x0008),
        (CodecId::CaProgressive, 0x0009),
        (CodecId::Planar, 0x000A),
        (CodecId::Avc420, 0x000B),
        (CodecId::Alpha, 0x000C),
        (CodecId::Avc444, 0x000E),
        (CodecId::Avc444V2, 0x000F),
    ] {
        assert_eq!(c.to_u16(), v);
        assert_eq!(CodecId::from_u16(v), Some(c));
    }
    // 0x0001, 0x0002, 0x0004 to 0x0007 and 0x000D are not listed.
    for v in [1u16, 2, 4, 5, 6, 7, 0x0d, 0x10] {
        assert_eq!(CodecId::from_u16(v), None, "{v:#x}");
    }
    // Capability flags, 2.2.3.1 to 2.2.3.10.
    assert_eq!(CAPS_FLAG_THINCLIENT, 0x01);
    assert_eq!(CAPS_FLAG_SMALL_CACHE, 0x02);
    assert_eq!(CAPS_FLAG_AVC420_ENABLED, 0x10);
    assert_eq!(CAPS_FLAG_AVC_DISABLED, 0x20);
    assert_eq!(CAPS_FLAG_AVC_THINCLIENT, 0x40);
    assert_eq!(CAPS_FLAG_SCALEDMAP_DISABLE, 0x80);
    // 2.2.2.13 queueDepth values.
    assert_eq!(QUEUE_DEPTH_UNAVAILABLE, 0);
    assert_eq!(SUSPEND_FRAME_ACKNOWLEDGEMENT, 0xFFFF_FFFF);
}

#[test]
fn egfx_unlisted_cmd_ids_and_nonzero_flags_are_refused_per_ms_rdpegfx_2_2_1_5() {
    // 0x0014 is not in the cmdId table of 2.2.1.5, nor is anything above 0x0018.
    for cmd in [0x14u8, 0x19] {
        assert!(matches!(
            Pdu::decode(&[cmd, 0, 0, 0, 8, 0, 0, 0]),
            Err(rdpkit::Error::Unsupported(_))
        ));
    }
    // 2.2.1.5: flags "MUST be set to zero".
    assert!(Pdu::decode(&hex("0a 00 01 00 0a 00 00 00 00 00")).is_err());
}
