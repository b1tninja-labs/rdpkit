//! Second independent reading, part 4 (see `docs/notes/second-reader.md`): the capability sets of
//! `src/caps.rs` and the share headers and finalization PDUs of `src/share.rs`.
//!
//! Written from the field tables read in the same session through `openspecs_read`: MS-RDPBCGR
//! 2.2.7.1.1 to 2.2.7.1.11 (with 2.2.7.1.4.2.1), 2.2.7.2.1 to 2.2.7.2.10.1.1.1, 2.2.1.13.1.1,
//! 2.2.1.13.1.1.1, 2.2.1.13.2.1, 2.2.8.1.1.1.1, 2.2.8.1.1.1.2, 2.2.1.14.1, 2.2.1.15.1, 2.2.1.17.1,
//! 2.2.1.18.1, 2.2.1.22.1, 4.1.14; MS-RDPEGDI 2.2.1.1 to 2.2.1.3.3; MS-RDPRFX 2.2.1.3. Nothing
//! is copied from `src/caps.rs`, `src/share.rs` or the earlier tests: every octet below is typed
//! from a field table, and the values are chosen to differ from the annotated dumps and from the
//! first reading's.
//!
//! Each item is decoded through the public API from hand-written octets, the fields are asserted,
//! and the value is encoded again and compared with the octets. A set whose specification says a
//! pad field "MUST be ignored" is decoded from octets with junk in the pad and must re-encode to
//! the zero-padded form.

use rdpkit::Error;
use rdpkit::caps::{
    Bitmap, Brush, CacheDefinition, ColorCache, Control as ControlCap, Font, OffscreenCache, Sound,
};
use rdpkit::caps::{
    BitmapCacheHostSupport, BitmapCacheRev1, BitmapCacheRev2, BitmapCodec, BitmapCodecs,
    CapabilitySet, CellCacheInfo, CodecGuid, CompDesk, DrawGdiPlus, DrawNineGrid, FrameAcknowledge,
    General, GlyphCache, Input, LargePointer, MultifragmentUpdate, NsCodecProperties, Order,
    Pointer, Share as ShareCap, SurfaceCommands, VirtualChannel, WindowActivation, decode_list,
    encode_list,
};
use rdpkit::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries,
    ShareControlHeader, SharePdu, Synchronize,
};

fn h(parts: &[&str]) -> Vec<u8> {
    parts
        .iter()
        .flat_map(|p| p.split_whitespace())
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// Decode one set from `octets`, compare with `want`, and check the re-encoding equals `canon`.
fn check_with_canon(octets: &[u8], want: &CapabilitySet, canon: &[u8]) {
    let (got, used) = CapabilitySet::decode(octets).expect("decode");
    assert_eq!(used, octets.len(), "lengthCapability consumed");
    assert_eq!(&got, want);
    let mut out = Vec::new();
    want.encode(&mut out).expect("encode");
    assert_eq!(out, canon, "re-encoding");
    let mut again = Vec::new();
    got.encode(&mut again).unwrap();
    assert_eq!(again, canon);
}

fn check(octets: &[u8], want: &CapabilitySet) {
    check_with_canon(octets, want, octets);
}

// ---------------------------------------------------------------------------------------------
// 2.2.1.13.1.1.1: the type codes and the 4-octet header
// ---------------------------------------------------------------------------------------------

#[test]
fn capability_type_codes_match_the_2_2_1_13_1_1_1_table() {
    use rdpkit::caps::*;
    let table: &[(u16, u16)] = &[
        (0x0001, CAPSTYPE_GENERAL),
        (0x0002, CAPSTYPE_BITMAP),
        (0x0003, CAPSTYPE_ORDER),
        (0x0004, CAPSTYPE_BITMAPCACHE),
        (0x0005, CAPSTYPE_CONTROL),
        (0x0007, CAPSTYPE_ACTIVATION),
        (0x0008, CAPSTYPE_POINTER),
        (0x0009, CAPSTYPE_SHARE),
        (0x000A, CAPSTYPE_COLORCACHE),
        (0x000C, CAPSTYPE_SOUND),
        (0x000D, CAPSTYPE_INPUT),
        (0x000E, CAPSTYPE_FONT),
        (0x000F, CAPSTYPE_BRUSH),
        (0x0010, CAPSTYPE_GLYPHCACHE),
        (0x0011, CAPSTYPE_OFFSCREENCACHE),
        (0x0012, CAPSTYPE_BITMAPCACHE_HOSTSUPPORT),
        (0x0013, CAPSTYPE_BITMAPCACHE_REV2),
        (0x0014, CAPSTYPE_VIRTUALCHANNEL),
        (0x0015, CAPSTYPE_DRAWNINEGRIDCACHE),
        (0x0016, CAPSTYPE_DRAWGDIPLUS),
        (0x0017, CAPSTYPE_RAIL),
        (0x0018, CAPSTYPE_WINDOW),
        (0x0019, CAPSETTYPE_COMPDESK),
        (0x001A, CAPSETTYPE_MULTIFRAGMENTUPDATE),
        (0x001B, CAPSETTYPE_LARGE_POINTER),
        (0x001C, CAPSETTYPE_SURFACE_COMMANDS),
        (0x001D, CAPSETTYPE_BITMAP_CODECS),
        (0x001E, CAPSSETTYPE_FRAME_ACKNOWLEDGE),
    ];
    for (want, got) in table {
        assert_eq!(got, want, "capabilitySetType {want:#06x}");
    }
    assert_eq!(CAPS_HEADER_LEN, 4);
}

#[test]
fn unknown_set_keeps_type_and_data_and_the_length_covers_the_header() {
    // capabilitySetType 0x0017 (CAPSTYPE_RAIL, not typed here), lengthCapability 7, 3 data octets.
    let wire = h(&["17 00 07 00 aa bb cc"]);
    check(
        &wire,
        &CapabilitySet::Unknown {
            cap_type: 0x0017,
            data: vec![0xaa, 0xbb, 0xcc],
        },
    );
    // lengthCapability below the header size, and a length past the buffer, are refused.
    assert!(CapabilitySet::decode(&h(&["01 00 03 00"])).is_err());
    assert!(matches!(
        CapabilitySet::decode(&h(&["17 00 09 00 aa bb cc"])),
        Err(Error::Truncated)
    ));
}

// ---------------------------------------------------------------------------------------------
// 2.2.7.1.x
// ---------------------------------------------------------------------------------------------

#[test]
fn general_2_2_7_1_1() {
    // type 1, length 24, osMajor UNIX 4, osMinor NATIVE_XSERVER 7, protocolVersion 0x0200,
    // pad2octetsA, compressionTypes 0, extraFlags 0x041D, updateCapabilityFlag 0,
    // remoteUnshareFlag 0, compressionLevel 0, refreshRectSupport 1, suppressOutputSupport 1.
    let wire = h(&[
        "01 00 18 00",
        "04 00 07 00",
        "00 02 00 00",
        "00 00 1d 04",
        "00 00 00 00",
        "00 00 01 01",
    ]);
    let want = CapabilitySet::General(General {
        os_major_type: 4,
        os_minor_type: 7,
        protocol_version: 0x0200,
        // FASTPATH_OUTPUT_SUPPORTED 0x0001 | LONG_CREDENTIALS_SUPPORTED 0x0004 |
        // AUTORECONNECT_SUPPORTED 0x0008 | ENC_SALTED_CHECKSUM 0x0010 |
        // NO_BITMAP_COMPRESSION_HDR 0x0400.
        extra_flags: 0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0400,
        refresh_rect_support: 1,
        suppress_output_support: 1,
    });
    check(&wire, &want);
    // pad2octetsA is ignored: junk in it decodes to the same value and re-encodes as zeros.
    let junk = h(&[
        "01 00 18 00",
        "04 00 07 00",
        "00 02 ab cd",
        "00 00 1d 04",
        "00 00 00 00",
        "00 00 01 01",
    ]);
    check_with_canon(&junk, &want, &wire);
    // The set is exactly 24 octets.
    assert!(
        CapabilitySet::decode(&h(&[
            "01 00 14 00 00 00 00 00 00 02 00 00 00 00 00 00 00 00 00 00"
        ]))
        .is_err()
    );
}

#[test]
fn bitmap_2_2_7_1_2() {
    // preferredBitsPerPixel 32, receive1/4/8 TRUE, desktop 1280x1024, pad2octets,
    // desktopResizeFlag TRUE, bitmapCompressionFlag TRUE, highColorFlags 0,
    // drawingFlags 0x0E, multipleRectangleSupport TRUE, pad2octetsB.
    let wire = h(&[
        "02 00 1c 00",
        "20 00 01 00",
        "01 00 01 00",
        "00 05 00 04",
        "00 00 01 00",
        "01 00 00 0e",
        "01 00 00 00",
    ]);
    let want = CapabilitySet::Bitmap(Bitmap {
        preferred_bits_per_pixel: 32,
        receive_1_bit_per_pixel: 1,
        receive_4_bits_per_pixel: 1,
        receive_8_bits_per_pixel: 1,
        desktop_width: 1280,
        desktop_height: 1024,
        desktop_resize_flag: 1,
        bitmap_compression_flag: 1,
        high_color_flags: 0,
        // DRAW_ALLOW_DYNAMIC_COLOR_FIDELITY 0x02 | DRAW_ALLOW_COLOR_SUBSAMPLING 0x04 |
        // DRAW_ALLOW_SKIP_ALPHA 0x08.
        drawing_flags: 0x02 | 0x04 | 0x08,
        multiple_rectangle_support: 1,
    });
    check(&wire, &want);
    // A second vector with every 16-bit field distinct, so a swap of two neighbours shows:
    // 16 bpp, receive 1/4/8 = 1/0/1, 800x600, resize FALSE, compression TRUE, highColorFlags 3,
    // drawingFlags 0x02, multipleRectangleSupport 1.
    check(
        &h(&[
            "02 00 1c 00",
            "10 00 01 00",
            "00 00 01 00",
            "20 03 58 02",
            "00 00 00 00",
            "01 00 03 02",
            "01 00 00 00",
        ]),
        &CapabilitySet::Bitmap(Bitmap {
            preferred_bits_per_pixel: 16,
            receive_1_bit_per_pixel: 1,
            receive_4_bits_per_pixel: 0,
            receive_8_bits_per_pixel: 1,
            desktop_width: 800,
            desktop_height: 600,
            desktop_resize_flag: 0,
            bitmap_compression_flag: 1,
            high_color_flags: 3,
            drawing_flags: 0x02,
            multiple_rectangle_support: 1,
        }),
    );
    // Both pads are ignored.
    let junk = h(&[
        "02 00 1c 00",
        "20 00 01 00",
        "01 00 01 00",
        "00 05 00 04",
        "77 77 01 00",
        "01 00 00 0e",
        "01 00 88 88",
    ]);
    check_with_canon(&junk, &want, &wire);
}

fn order_wire(order_support: &[u8; 32], pads: u8) -> Vec<u8> {
    let p = |n: usize| vec![pads; n];
    let mut v = h(&["03 00 58 00"]);
    v.extend(vec![0u8; 16]); // terminalDescriptor
    v.extend(p(4)); // pad4octetsA
    v.extend(h(&["01 00 14 00"])); // desktopSaveX/YGranularity 1 and 20
    v.extend(p(2)); // pad2octetsA
    v.extend(h(&["01 00 00 00"])); // maximumOrderLevel 1, numberFonts 0
    v.extend(h(&["aa 00"])); // orderFlags 0x00AA
    v.extend_from_slice(order_support);
    v.extend(h(&["00 00"])); // textFlags
    v.extend(h(&["06 00"])); // orderSupportExFlags
    v.extend(p(4)); // pad4octetsB
    v.extend(h(&["00 84 03 00"])); // desktopSaveSize 230400
    v.extend(p(2)); // pad2octetsC
    v.extend(p(2)); // pad2octetsD
    v.extend(h(&["e4 04"])); // textANSICodePage 1252
    v.extend(p(2)); // pad2octetsE
    v
}

#[test]
fn order_2_2_7_1_3() {
    // Negotiation indices from the orderSupport table: DSTBLT 0x00, PATBLT 0x01, SCRBLT 0x02,
    // MEMBLT 0x03, LINETO 0x08, SAVEBITMAP 0x0B, FAST_INDEX 0x13, INDEX (GlyphIndex) 0x1B.
    let mut os = [0u8; 32];
    for i in [0x00usize, 0x01, 0x02, 0x03, 0x08, 0x0B, 0x13, 0x1B] {
        os[i] = 1;
    }
    let wire = order_wire(&os, 0);
    assert_eq!(wire.len(), 88);
    let want = CapabilitySet::Order(Order {
        desktop_save_x_granularity: 1,
        desktop_save_y_granularity: 20,
        maximum_order_level: 1,
        number_fonts: 0,
        // NEGOTIATEORDERSUPPORT 0x0002 | ZEROBOUNDSDELTASSUPPORT 0x0008 | COLORINDEXSUPPORT 0x0020 |
        // ORDERFLAGS_EXTRA_FLAGS 0x0080.
        order_flags: 0x0002 | 0x0008 | 0x0020 | 0x0080,
        order_support: os,
        // ORDERFLAGS_EX_CACHE_BITMAP_REV3_SUPPORT 0x0002 | ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT 0x0004.
        order_support_ex_flags: 0x0002 | 0x0004,
        desktop_save_size: 230_400,
        text_ansi_code_page: 1252,
    });
    check(&wire, &want);
    // Every pad is ignored; terminalDescriptor and textFlags are not kept and come out zero.
    let junk = order_wire(&os, 0x5a);
    check_with_canon(&junk, &want, &wire);
    let mut with_td = wire.clone();
    with_td[4..20].copy_from_slice(&[0xee; 16]);
    with_td[4 + 16 + 4 + 2 + 2 + 2 + 2 + 2 + 2 + 32..][..2].copy_from_slice(&[0x12, 0x34]);
    check_with_canon(&with_td, &want, &wire);
}

#[test]
fn order_supporting_helper_uses_the_negotiation_indices_and_the_assumed_values() {
    // granularity assumed 1 and 20, level ORD_LEVEL_1_ORDERS 1, flags 0x2a
    // (NEGOTIATEORDERSUPPORT | ZEROBOUNDSDELTASSUPPORT | COLORINDEXSUPPORT).
    let o = Order::supporting(&[0x00, 0x1B, 0x07, 0xFF]);
    assert_eq!(o.desktop_save_x_granularity, 1);
    assert_eq!(o.desktop_save_y_granularity, 20);
    assert_eq!(o.maximum_order_level, 1);
    assert_eq!(o.order_flags, 0x0002 | 0x0008 | 0x0020);
    let mut want = [0u8; 32];
    want[0x00] = 1;
    want[0x07] = 1; // TS_NEG_DRAWNINEGRID_INDEX
    want[0x1B] = 1;
    assert_eq!(o.order_support, want);
}

#[test]
fn bitmap_cache_revision_1_2_2_7_1_4_1() {
    // pad1..pad6 (24 octets), then Cache0 200 entries / 768, Cache1 600 / 3072, Cache2 65535 / 12288.
    let wire = h(&[
        "04 00 28 00",
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "c8 00 00 03",
        "58 02 00 0c",
        "ff ff 00 30",
    ]);
    let want = CapabilitySet::BitmapCacheRev1(BitmapCacheRev1 {
        caches: [
            CacheDefinition {
                entries: 200,
                max_cell_size: 768,
            },
            CacheDefinition {
                entries: 600,
                max_cell_size: 3072,
            },
            CacheDefinition {
                entries: 65535,
                max_cell_size: 12288,
            },
        ],
    });
    check(&wire, &want);
    let mut junk = wire.clone();
    junk[4..28].fill(0x99);
    check_with_canon(&junk, &want, &wire);
}

#[test]
fn bitmap_cache_revision_2_2_2_7_1_4_2() {
    // CacheFlags PERSISTENT_KEYS_EXPECTED 0x0001 | ALLOW_CACHE_WAITING_LIST 0x0002, Pad2,
    // NumCellCaches 3; CellInfo0 = 600 with k (bit 31) set, CellInfo1 = 600, CellInfo2 = 65536;
    // CellInfo3/4 not valid; Pad3 (12).
    let wire = h(&[
        "13 00 28 00",
        "03 00 00 03",
        "58 02 00 80",
        "58 02 00 00",
        "00 00 01 00",
        "00 00 00 00",
        "00 00 00 00",
        "00 00 00 00 00 00 00 00 00 00 00 00",
    ]);
    let want = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0x0001 | 0x0002,
        cells: vec![
            CellCacheInfo {
                num_entries: 600,
                persistent: true,
            },
            CellCacheInfo {
                num_entries: 600,
                persistent: false,
            },
            CellCacheInfo {
                num_entries: 65536,
                persistent: false,
            },
        ],
    });
    check(&wire, &want);
    // Cells past NumCellCaches "are only valid if": junk there and in the pads is not read.
    let mut junk = wire.clone();
    junk[6] = 0x42; // Pad2
    junk[20..24].copy_from_slice(&[1, 2, 3, 4]); // CellInfo3
    junk[24..28].copy_from_slice(&[5, 6, 7, 8]); // CellInfo4
    junk[28..40].fill(0x31); // Pad3
    check_with_canon(&junk, &want, &wire);

    // Five caches with the stated per-cache maxima 600, 600, 65536, 4096, 2048.
    let five = h(&[
        "13 00 28 00",
        "01 00 00 05",
        "58 02 00 80",
        "58 02 00 00",
        "00 00 01 00",
        "00 10 00 00",
        "00 08 00 00",
        "00 00 00 00 00 00 00 00 00 00 00 00",
    ]);
    let want5 = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0x0001,
        cells: [
            (600, true),
            (600, false),
            (65536, false),
            (4096, false),
            (2048, false),
        ]
        .iter()
        .map(|&(num_entries, persistent)| CellCacheInfo {
            num_entries,
            persistent,
        })
        .collect(),
    });
    check(&five, &want5);

    // "maximum allowed value of 5": a count of 6 is refused.
    let mut six = five.clone();
    six[7] = 6;
    assert!(CapabilitySet::decode(&six).is_err());
    // A 31-bit NumEntries only: 0x80000000 as a count does not fit.
    let too_big = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0,
        cells: vec![CellCacheInfo {
            num_entries: 0x8000_0000,
            persistent: false,
        }],
    });
    assert!(too_big.encode(&mut Vec::new()).is_err());
}

#[test]
fn pointer_2_2_7_1_5_both_lengths() {
    // colorPointerFlag TRUE, colorPointerCacheSize 25, pointerCacheSize 31.
    let wire = h(&["08 00 0a 00", "01 00 19 00", "1f 00"]);
    check(
        &wire,
        &CapabilitySet::Pointer(Pointer {
            color_pointer_flag: 1,
            color_pointer_cache_size: 25,
            pointer_cache_size: Some(31),
        }),
    );
    // "does not include this field": the 8-octet form has no pointerCacheSize.
    let short = h(&["08 00 08 00", "01 00 19 00"]);
    check(
        &short,
        &CapabilitySet::Pointer(Pointer {
            color_pointer_flag: 1,
            color_pointer_cache_size: 25,
            pointer_cache_size: None,
        }),
    );
}

#[test]
fn input_2_2_7_1_6() {
    // inputFlags SCANCODES 0x0001 | MOUSEX 0x0004 | FASTPATH_INPUT2 0x0020 | MOUSE_RELATIVE 0x0080 |
    // MOUSE_HWHEEL 0x0100 | QOE_TIMESTAMPS 0x0200; pad2octetsA; keyboardLayout 0x00010407 (German
    // IBM); keyboardType 4; subtype 0; function keys 12; imeFileName "ime.dll" UTF-16LE + zeros.
    let mut ime = [0u8; 64];
    for (i, c) in "ime.dll".encode_utf16().enumerate() {
        ime[2 * i..2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    let mut wire = h(&[
        "0d 00 58 00",
        "a5 03 00 00",
        "07 04 01 00",
        "04 00 00 00",
        "00 00 00 00",
        "0c 00 00 00",
    ]);
    wire.extend_from_slice(&ime);
    assert_eq!(wire.len(), 88);
    let want = CapabilitySet::Input(Input {
        input_flags: 0x0001 | 0x0004 | 0x0020 | 0x0080 | 0x0100 | 0x0200,
        keyboard_layout: 0x0001_0407,
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: ime,
    });
    check(&wire, &want);
    let mut junk = wire.clone();
    junk[6..8].copy_from_slice(&[0xfe, 0xca]);
    check_with_canon(&junk, &want, &wire);
    // The flag constants (2.2.7.1.6 table).
    assert_eq!(rdpkit::caps::INPUT_FLAG_SCANCODES, 0x0001);
    assert_eq!(rdpkit::caps::INPUT_FLAG_MOUSEX, 0x0004);
    assert_eq!(rdpkit::caps::INPUT_FLAG_FASTPATH_INPUT, 0x0008);
    assert_eq!(rdpkit::caps::INPUT_FLAG_UNICODE, 0x0010);
    assert_eq!(rdpkit::caps::INPUT_FLAG_FASTPATH_INPUT2, 0x0020);
    assert_eq!(rdpkit::caps::INPUT_FLAG_MOUSE_RELATIVE, 0x0080);
    assert_eq!(rdpkit::caps::INPUT_FLAG_MOUSE_HWHEEL, 0x0100);
    assert_eq!(rdpkit::caps::INPUT_FLAG_QOE_TIMESTAMPS, 0x0200);
}

#[test]
fn brush_2_2_7_1_7() {
    // brushSupportLevel BRUSH_COLOR_FULL 0x00000002.
    check(
        &h(&["0f 00 08 00", "02 00 00 00"]),
        &CapabilitySet::Brush(Brush {
            brush_support_level: 2,
        }),
    );
}

#[test]
fn glyph_cache_2_2_7_1_8() {
    // Ten TS_CACHE_DEFINITION (entries, maximum cell size), FragCache 256 / 256,
    // GlyphSupportLevel GLYPH_SUPPORT_ENCODE 3, pad2octets.
    let wire = h(&[
        "10 00 34 00",
        "fe 00 04 00",
        "fe 00 04 00",
        "fe 00 08 00",
        "fe 00 08 00",
        "fe 00 10 00",
        "fe 00 20 00",
        "fe 00 40 00",
        "fe 00 80 00",
        "fe 00 00 01",
        "40 00 00 08",
        "00 01 00 01",
        "03 00 00 00",
    ]);
    assert_eq!(wire.len(), 52);
    let cd = |entries, max_cell_size| CacheDefinition {
        entries,
        max_cell_size,
    };
    let want = CapabilitySet::GlyphCache(GlyphCache {
        glyph_cache: [
            cd(254, 4),
            cd(254, 4),
            cd(254, 8),
            cd(254, 8),
            cd(254, 16),
            cd(254, 32),
            cd(254, 64),
            cd(254, 128),
            cd(254, 256),
            cd(64, 2048),
        ],
        frag_cache: cd(256, 256),
        glyph_support_level: 3,
    });
    check(&wire, &want);
    let mut junk = wire.clone();
    junk[50..52].copy_from_slice(&[0x13, 0x37]);
    check_with_canon(&junk, &want, &wire);
}

#[test]
fn offscreen_2_2_7_1_9() {
    // offscreenSupportLevel TRUE, offscreenCacheSize 7680 KB (0x1E00), offscreenCacheEntries 100.
    check(
        &h(&["11 00 0c 00", "01 00 00 00", "00 1e 64 00"]),
        &CapabilitySet::OffscreenCache(OffscreenCache {
            offscreen_support_level: 1,
            offscreen_cache_size: 0x1e00,
            offscreen_cache_entries: 100,
        }),
    );
}

#[test]
fn virtual_channel_2_2_7_1_10_both_lengths() {
    // flags VCCAPS_COMPR_SC 0x1 | VCCAPS_COMPR_CS_8K 0x2, VCChunkSize 1600 (CHANNEL_CHUNK_LENGTH).
    check(
        &h(&["14 00 0c 00", "03 00 00 00", "40 06 00 00"]),
        &CapabilitySet::VirtualChannel(VirtualChannel {
            flags: 0x3,
            vc_chunk_size: Some(1600),
        }),
    );
    // VCChunkSize is optional: the 8-octet form.
    check(
        &h(&["14 00 08 00", "00 00 00 00"]),
        &CapabilitySet::VirtualChannel(VirtualChannel {
            flags: 0,
            vc_chunk_size: None,
        }),
    );
    // Neither a 6-octet nor a 16-octet form is in the table.
    assert!(CapabilitySet::decode(&h(&["14 00 0a 00", "00 00 00 00", "00 00"])).is_err());
}

#[test]
fn sound_2_2_7_1_11() {
    // soundFlags SOUND_FLAG_BEEPS 0x0001, pad2octetsA.
    let wire = h(&["0c 00 08 00", "01 00 00 00"]);
    let want = CapabilitySet::Sound(Sound { sound_flags: 1 });
    check(&wire, &want);
    check_with_canon(&h(&["0c 00 08 00", "01 00 12 34"]), &want, &wire);
}

// ---------------------------------------------------------------------------------------------
// 2.2.7.2.x and the MS-RDPEGDI / MS-RDPRFX sets
// ---------------------------------------------------------------------------------------------

#[test]
fn bitmap_cache_host_support_2_2_7_2_1() {
    // cacheVersion TS_BITMAPCACHE_REV2 0x01, pad1, pad2.
    let wire = h(&["12 00 08 00", "01 00 00 00"]);
    let want = CapabilitySet::BitmapCacheHostSupport(BitmapCacheHostSupport { cache_version: 1 });
    check(&wire, &want);
    check_with_canon(&h(&["12 00 08 00", "01 aa bb cc"]), &want, &wire);
}

#[test]
fn control_2_2_7_2_2() {
    // controlFlags 0, remoteDetachFlag FALSE, controlInterest 2, detachInterest 2
    // (CONTROLPRIORITY_NEVER).
    check(
        &h(&["05 00 0c 00", "00 00 00 00", "02 00 02 00"]),
        &CapabilitySet::Control(ControlCap {
            control_flags: 0,
            remote_detach_flag: 0,
            control_interest: 2,
            detach_interest: 2,
        }),
    );
    // The four fields are distinct 16-bit values in this order.
    check(
        &h(&["05 00 0c 00", "01 00 02 00", "03 00 04 00"]),
        &CapabilitySet::Control(ControlCap {
            control_flags: 1,
            remote_detach_flag: 2,
            control_interest: 3,
            detach_interest: 4,
        }),
    );
}

#[test]
fn window_activation_2_2_7_2_3() {
    check(
        &h(&["07 00 0c 00", "00 00 00 00", "00 00 00 00"]),
        &CapabilitySet::WindowActivation(WindowActivation {
            help_key_flag: 0,
            help_key_index_flag: 0,
            help_extended_key_flag: 0,
            window_manager_key_flag: 0,
        }),
    );
    check(
        &h(&["07 00 0c 00", "05 00 06 00", "07 00 08 00"]),
        &CapabilitySet::WindowActivation(WindowActivation {
            help_key_flag: 5,
            help_key_index_flag: 6,
            help_extended_key_flag: 7,
            window_manager_key_flag: 8,
        }),
    );
}

#[test]
fn share_2_2_7_2_4() {
    // nodeID the server channel ID 0x03EA, pad2octets.
    let wire = h(&["09 00 08 00", "ea 03 00 00"]);
    let want = CapabilitySet::Share(ShareCap { node_id: 0x03ea });
    check(&wire, &want);
    check_with_canon(&h(&["09 00 08 00", "ea 03 99 99"]), &want, &wire);
    // A client sends nodeID 0.
    check(
        &h(&["09 00 08 00", "00 00 00 00"]),
        &CapabilitySet::Share(ShareCap { node_id: 0 }),
    );
}

#[test]
fn font_2_2_7_2_5() {
    // fontSupportFlags FONTSUPPORT_FONTLIST 0x0001, pad2octets.
    let wire = h(&["0e 00 08 00", "01 00 00 00"]);
    let want = CapabilitySet::Font(Font {
        font_support_flags: Some(1),
    });
    check(&wire, &want);
    check_with_canon(&h(&["0e 00 08 00", "01 00 ab ab"]), &want, &wire);
}

#[test]
fn color_table_cache_ms_rdpegdi_2_2_1_1() {
    // colorTableCacheSize 6 ("assumed to be 0x0006"), pad2octets arbitrary.
    let wire = h(&["0a 00 08 00", "06 00 00 00"]);
    let want = CapabilitySet::ColorCache(ColorCache {
        color_table_cache_size: 6,
    });
    check(&wire, &want);
    check_with_canon(&h(&["0a 00 08 00", "06 00 31 41"]), &want, &wire);
}

#[test]
fn multifragment_update_2_2_7_2_6() {
    // MaxRequestSize 608,299, the stated minimum for 384x384 pointers.
    check(
        &h(&["1a 00 08 00", "2b 48 09 00"]),
        &CapabilitySet::MultifragmentUpdate(MultifragmentUpdate {
            max_request_size: 608_299,
        }),
    );
}

#[test]
fn large_pointer_2_2_7_2_7() {
    // largePointerSupportFlags is 2 octets: 96x96 0x0001 | 384x384 0x0002. The set is 6 octets.
    check(
        &h(&["1b 00 06 00", "03 00"]),
        &CapabilitySet::LargePointer(LargePointer { flags: 3 }),
    );
    check(
        &h(&["1b 00 06 00", "01 00"]),
        &CapabilitySet::LargePointer(LargePointer { flags: 1 }),
    );
    // The flags field is not four octets wide: an 8-octet set is not the layout.
    assert!(CapabilitySet::decode(&h(&["1b 00 08 00", "03 00 00 00"])).is_err());
}

#[test]
fn desktop_composition_2_2_7_2_8() {
    check(
        &h(&["19 00 06 00", "01 00"]),
        &CapabilitySet::CompDesk(CompDesk {
            comp_desk_support_level: 1,
        }),
    );
    check(
        &h(&["19 00 06 00", "00 00"]),
        &CapabilitySet::CompDesk(CompDesk {
            comp_desk_support_level: 0,
        }),
    );
}

#[test]
fn surface_commands_2_2_7_2_9() {
    // cmdFlags SETSURFACEBITS 0x02 | FRAMEMARKER 0x10 | STREAMSURFACEBITS 0x40 = 0x52, reserved 0.
    check(
        &h(&["1c 00 0c 00", "52 00 00 00", "00 00 00 00"]),
        &CapabilitySet::SurfaceCommands(SurfaceCommands {
            cmd_flags: 0x02 | 0x10 | 0x40,
        }),
    );
}

#[test]
fn frame_acknowledge_ms_rdprfx_2_2_1_3() {
    check(
        &h(&["1e 00 08 00", "03 00 00 00"]),
        &CapabilitySet::FrameAcknowledge(FrameAcknowledge {
            max_unacknowledged_frame_count: 3,
        }),
    );
    // maxUnacknowledgedFrameCount is 4 octets wide.
    check(
        &h(&["1e 00 08 00", "78 56 34 12"]),
        &CapabilitySet::FrameAcknowledge(FrameAcknowledge {
            max_unacknowledged_frame_count: 0x1234_5678,
        }),
    );
}

#[test]
fn draw_ninegrid_ms_rdpegdi_2_2_1_2() {
    // support level DRAW_NINEGRID_SUPPORTED_REV2 2, cache size 2560 KB (0x0A00), 256 entries.
    check(
        &h(&["15 00 0c 00", "02 00 00 00", "00 0a 00 01"]),
        &CapabilitySet::DrawNineGrid(DrawNineGrid {
            support_level: 2,
            cache_size: 2560,
            cache_entries: 256,
        }),
    );
}

#[test]
fn draw_gdiplus_ms_rdpegdi_2_2_1_3() {
    // level 1, GdipVersion 0x00010203, cache level 1; TS_GDIPLUS_CACHE_ENTRIES graphics 10,
    // brush 5, pen 5, image 10, image attributes 2; TS_GDIPLUS_CACHE_CHUNK_SIZE graphics 512,
    // brush 2048, pen 1024, image attributes 64; TS_GDIPLUS_IMAGE_CACHE_PROPERTIES chunk 4096,
    // total 256, max 128.
    let wire = h(&[
        "16 00 28 00",
        "01 00 00 00",
        "03 02 01 00",
        "01 00 00 00",
        "0a 00 05 00 05 00 0a 00 02 00",
        "00 02 00 08 00 04 40 00",
        "00 10 00 01 80 00",
    ]);
    assert_eq!(wire.len(), 40);
    check(
        &wire,
        &CapabilitySet::DrawGdiPlus(DrawGdiPlus {
            support_level: 1,
            gdip_version: 0x0001_0203,
            cache_level: 1,
            cache_entries: [10, 5, 5, 10, 2],
            cache_chunk_size: [512, 2048, 1024, 64],
            image_cache: [4096, 256, 128],
        }),
    );
}

// ---------------------------------------------------------------------------------------------
// 2.2.7.2.10: the bitmap codecs and the GUID layout
// ---------------------------------------------------------------------------------------------

#[test]
fn codec_guid_wire_layout_and_the_four_named_guids() {
    // 2.2.7.2.10.1.1.1: GUID1 4 octets, GUID2 and GUID3 2 octets each (little-endian), GUID4..11
    // one octet each in order.
    let nsc = CodecGuid::new(
        0xCA8D_1BB9,
        0x000F,
        0x154F,
        [0x58, 0x9F, 0xAE, 0x2D, 0x1A, 0x87, 0xE2, 0xD6],
    );
    let nsc_wire: [u8; 16] = [
        0xb9, 0x1b, 0x8d, 0xca, 0x0f, 0x00, 0x4f, 0x15, 0x58, 0x9f, 0xae, 0x2d, 0x1a, 0x87, 0xe2,
        0xd6,
    ];
    assert_eq!(nsc.to_bytes(), nsc_wire);
    assert_eq!(CodecGuid::from_bytes(&nsc_wire), nsc);
    assert_eq!(CodecGuid::NSCODEC, nsc);

    // CODEC_GUID_REMOTEFX {0x76772F12, 0xBD72, 0x4463, AF B3 B7 3C 9C 6F 78 86}.
    let rfx_wire: [u8; 16] = [
        0x12, 0x2f, 0x77, 0x76, 0x72, 0xbd, 0x63, 0x44, 0xaf, 0xb3, 0xb7, 0x3c, 0x9c, 0x6f, 0x78,
        0x86,
    ];
    assert_eq!(CodecGuid::REMOTEFX.to_bytes(), rfx_wire);
    // CODEC_GUID_IMAGE_REMOTEFX {0x2744CCD4, 0x9D8A, 0x4E74, 80 3C 0E CB EE A1 9C 54}.
    let img_wire: [u8; 16] = [
        0xd4, 0xcc, 0x44, 0x27, 0x8a, 0x9d, 0x74, 0x4e, 0x80, 0x3c, 0x0e, 0xcb, 0xee, 0xa1, 0x9c,
        0x54,
    ];
    assert_eq!(CodecGuid::IMAGE_REMOTEFX.to_bytes(), img_wire);
    // CODEC_GUID_IGNORE {0x9C4351A6, 0x3535, 0x42AE, 91 0C CD FC E5 76 0B 58}.
    let ign_wire: [u8; 16] = [
        0xa6, 0x51, 0x43, 0x9c, 0x35, 0x35, 0xae, 0x42, 0x91, 0x0c, 0xcd, 0xfc, 0xe5, 0x76, 0x0b,
        0x58,
    ];
    assert_eq!(CodecGuid::IGNORE.to_bytes(), ign_wire);
}

#[test]
fn bitmap_codecs_2_2_7_2_10_two_entries_and_the_empty_array() {
    // bitmapCodecCount 2; entry 1: NSCodec GUID, codecID 0x01 (mandatory for NSCodec),
    // codecPropertiesLength 3, TS_NSCODEC_CAPABILITYSET fAllowDynamicFidelity 1,
    // fAllowSubsampling 1, colorLossLevel 3; entry 2: RemoteFX GUID, codecID 0x03, length 4 and
    // four opaque octets.
    let wire = h(&[
        "1d 00 32 00",
        "02",
        "b9 1b 8d ca 0f 00 4f 15 58 9f ae 2d 1a 87 e2 d6",
        "01 03 00",
        "01 01 03",
        "12 2f 77 76 72 bd 63 44 af b3 b7 3c 9c 6f 78 86",
        "03 04 00",
        "de ad be ef",
    ]);
    assert_eq!(wire.len(), 0x32);
    let want = CapabilitySet::BitmapCodecs(BitmapCodecs {
        codecs: vec![
            BitmapCodec {
                guid: CodecGuid::NSCODEC,
                codec_id: 1,
                properties: vec![1, 1, 3],
            },
            BitmapCodec {
                guid: CodecGuid::REMOTEFX,
                codec_id: 3,
                properties: vec![0xde, 0xad, 0xbe, 0xef],
            },
        ],
    });
    check(&wire, &want);
    // The three NSCodec property octets read back as the 3 octets of MS-RDPNSC 2.2.1.
    let CapabilitySet::BitmapCodecs(c) = CapabilitySet::decode(&wire).unwrap().0 else {
        unreachable!()
    };
    assert_eq!(
        c.codecs[0].nscodec_properties().unwrap(),
        NsCodecProperties {
            allow_dynamic_fidelity: true,
            allow_subsampling: true,
            color_loss_level: 3,
        }
    );
    // Zero codecs: just the count octet.
    check(
        &h(&["1d 00 05 00", "00"]),
        &CapabilitySet::BitmapCodecs(BitmapCodecs { codecs: vec![] }),
    );
    // A count that promises more entries than the set holds is refused.
    assert!(CapabilitySet::decode(&h(&["1d 00 05 00", "01"])).is_err());
    // The GUID of the IGNORE entry keeps its codecProperties octets and round-trips too.
    check(
        &h(&[
            "1d 00 18 00",
            "01",
            "a6 51 43 9c 35 35 ae 42 91 0c cd fc e5 76 0b 58",
            "07 00 00",
        ]),
        &CapabilitySet::BitmapCodecs(BitmapCodecs {
            codecs: vec![BitmapCodec {
                guid: CodecGuid::IGNORE,
                codec_id: 7,
                properties: vec![],
            }],
        }),
    );
}

// ---------------------------------------------------------------------------------------------
// 2.2.1.13.1.1: the list inside a Demand/Confirm Active PDU
// ---------------------------------------------------------------------------------------------

#[test]
fn capability_list_is_count_pad_then_sets() {
    // numberCapabilities 2, pad2Octets (ignored), then a Share set and a Brush set.
    let wire = h(&[
        "02 00 00 00",
        "09 00 08 00 ea 03 00 00",
        "0f 00 08 00 01 00 00 00",
    ]);
    let sets = decode_list(&wire).unwrap();
    assert_eq!(
        sets,
        vec![
            CapabilitySet::Share(ShareCap { node_id: 0x03ea }),
            CapabilitySet::Brush(Brush {
                brush_support_level: 1
            }),
        ]
    );
    assert_eq!(encode_list(&sets).unwrap(), wire);
    // The pad is ignored.
    let mut junk = wire.clone();
    junk[2..4].copy_from_slice(&[0xab, 0xcd]);
    assert_eq!(decode_list(&junk).unwrap(), sets);
    // A count of 3 with two sets present is truncated; octets past the count are refused.
    let mut three = wire.clone();
    three[0] = 3;
    assert!(decode_list(&three).is_err());
    let mut extra = wire.clone();
    extra.push(0);
    assert!(decode_list(&extra).is_err());
}

// ---------------------------------------------------------------------------------------------
// MS-RDPBCGR 2.2.8.1.1.1.1 and 2.2.8.1.1.1.2
// ---------------------------------------------------------------------------------------------

#[test]
fn share_control_header_2_2_8_1_1_1_1() {
    // totalLength 6, pduType = PDUVersion 1 << 4 | type 0x1, pduSource 0x03EA.
    let wire = h(&["06 00 11 00 ea 03"]);
    let (hd, rest) = ShareControlHeader::decode(&wire).unwrap();
    assert_eq!(rest, &[] as &[u8]);
    assert_eq!(hd.total_length, 6);
    assert_eq!(hd.pdu_type, 0x1);
    assert_eq!(hd.pdu_version, 0x1);
    assert_eq!(hd.pdu_source, 0x03ea);
    let mut out = Vec::new();
    hd.encode_into(&mut out).unwrap();
    assert_eq!(out, wire);

    // The pduType octets for each type with PDUVersion 1: 0x11, 0x13, 0x16, 0x17, 0x1A.
    for (ty, first) in [
        (0x1u8, 0x11u8),
        (0x3, 0x13),
        (0x6, 0x16),
        (0x7, 0x17),
        (0xA, 0x1a),
    ] {
        let w = h(&[&format!("06 00 {first:02x} 00 01 00")]);
        let (hd, _) = ShareControlHeader::decode(&w).unwrap();
        assert_eq!(hd.pdu_type, ty);
        assert_eq!(hd.pdu_version, 1);
    }
    // PDUVersion occupies bits 4 to 15: 0x0ABC << 4 | 0x7 is 0xABC7.
    let (hd, _) = ShareControlHeader::decode(&h(&["06 00 c7 ab 01 00"])).unwrap();
    assert_eq!(hd.pdu_type, 7);
    assert_eq!(hd.pdu_version, 0x0abc);
    let mut out = Vec::new();
    hd.encode_into(&mut out).unwrap();
    assert_eq!(out, h(&["06 00 c7 ab 01 00"]));

    // totalLength 0x8000: a T.128 FlowPDU, not decoded. Below the header size: invalid.
    assert!(matches!(
        ShareControlHeader::decode(&h(&["00 80 11 00 ea 03"])),
        Err(Error::Unsupported(_))
    ));
    assert!(ShareControlHeader::decode(&h(&["05 00 11 00 ea 03"])).is_err());
    // The type constants.
    assert_eq!(rdpkit::share::PDUTYPE_DEMANDACTIVEPDU, 0x1);
    assert_eq!(rdpkit::share::PDUTYPE_CONFIRMACTIVEPDU, 0x3);
    assert_eq!(rdpkit::share::PDUTYPE_DEACTIVATEALLPDU, 0x6);
    assert_eq!(rdpkit::share::PDUTYPE_DATAPDU, 0x7);
    assert_eq!(rdpkit::share::PDUTYPE_SERVER_REDIR_PKT, 0xA);
    assert_eq!(rdpkit::share::TS_PROTOCOL_VERSION, 0x1);
}

#[test]
fn share_data_header_2_2_8_1_1_1_2_constants_and_layout() {
    use rdpkit::share::*;
    assert_eq!(SHARE_DATA_HEADER_LEN, 18);
    assert_eq!(SHARE_CONTROL_HEADER_LEN, 6);
    assert_eq!(STREAM_UNDEFINED, 0x00);
    assert_eq!(STREAM_LOW, 0x01);
    assert_eq!(STREAM_MED, 0x02);
    assert_eq!(STREAM_HI, 0x04);
    assert_eq!(PDUTYPE2_CONTROL, 0x14);
    assert_eq!(PDUTYPE2_INPUT, 0x1C);
    assert_eq!(PDUTYPE2_SYNCHRONIZE, 0x1F);
    assert_eq!(PDUTYPE2_FONTLIST, 0x27);
    assert_eq!(PDUTYPE2_FONTMAP, 0x28);
    assert_eq!(SYNCMSGTYPE_SYNC, 1);
    assert_eq!(FONTLIST_FIRST, 1);
    assert_eq!(FONTLIST_LAST, 2);
    assert_eq!(FONTMAP_FIRST, 1);
    assert_eq!(FONTMAP_LAST, 2);
    assert_eq!(SERVER_CHANNEL_ID, 0x03EA);

    // The 12 octets after the Share Control Header: shareID, pad1, streamID, uncompressedLength,
    // pduType2, compressedType, compressedLength.
    let tail = h(&[
        "0a 0b 0c 0d",
        "5a",
        "04",
        "34 12",
        "1f",
        "00",
        "00 00",
        "dd",
    ]);
    let (dh, rest) = ShareDataHeader::decode(&tail).unwrap();
    assert_eq!(dh.share_id, 0x0d0c_0b0a);
    assert_eq!(dh.pad1, 0x5a);
    assert_eq!(dh.stream_id, STREAM_HI);
    assert_eq!(dh.uncompressed_length, 0x1234);
    assert_eq!(dh.pdu_type2, 0x1f);
    assert_eq!(rest, [0xdd]);
    // A PACKET_COMPRESSED (0x20) payload is not decoded here.
    let comp = h(&["0a 0b 0c 0d", "00", "01", "08 00", "1f", "20", "04 00"]);
    assert!(ShareDataHeader::decode(&comp).is_err());
}

// ---------------------------------------------------------------------------------------------
// Demand Active and Confirm Active, 2.2.1.13.1.1 and 2.2.1.13.2.1
// ---------------------------------------------------------------------------------------------

#[test]
fn demand_active_2_2_1_13_1_1() {
    // shareControlHeader (totalLength 42, PDUVersion 1 | DEMANDACTIVEPDU, pduSource 0x03EA),
    // shareID 0x000103EA, lengthSourceDescriptor 4, lengthCombinedCapabilities 20 (count + pad +
    // the two sets), sourceDescriptor "RDP\0", numberCapabilities 2, pad2Octets, Share set, Brush
    // set, sessionId 1.
    let wire = h(&[
        "2a 00 11 00 ea 03",
        "ea 03 01 00",
        "04 00",
        "14 00",
        "52 44 50 00",
        "02 00 00 00",
        "09 00 08 00 ea 03 00 00",
        "0f 00 08 00 02 00 00 00",
        "01 00 00 00",
    ]);
    assert_eq!(wire.len(), 42);
    let want = DemandActive {
        pdu_source: 0x03ea,
        share_id: 0x0001_03ea,
        source_descriptor: b"RDP\0".to_vec(),
        capabilities: vec![
            CapabilitySet::Share(ShareCap { node_id: 0x03ea }),
            CapabilitySet::Brush(Brush {
                brush_support_level: 2,
            }),
        ],
        session_id: 1,
    };
    assert_eq!(DemandActive::decode(&wire).unwrap(), want);
    assert_eq!(want.encode().unwrap(), wire);
    assert_eq!(
        SharePdu::decode(&wire).unwrap(),
        SharePdu::DemandActive(want.clone())
    );
    assert_eq!(SharePdu::DemandActive(want).encode().unwrap(), wire);

    // The pad2Octets is ignored; a wrong PDUVersion, a wrong type and octets after sessionId are
    // refused.
    let mut junk = wire.clone();
    junk[16..18].copy_from_slice(&[0xaa, 0xbb]);
    assert!(DemandActive::decode(&junk).is_ok());
    let mut v2 = wire.clone();
    v2[2] = 0x21;
    assert!(DemandActive::decode(&v2).is_err());
    let mut wrong_type = wire.clone();
    wrong_type[2] = 0x13;
    assert!(DemandActive::decode(&wrong_type).is_err());
    let mut longer = wire.clone();
    longer.push(0);
    longer[0] = 43;
    assert!(DemandActive::decode(&longer).is_err());
}

#[test]
fn confirm_active_2_2_1_13_2_1() {
    // totalLength 46, PDUVersion 1 | CONFIRMACTIVEPDU, pduSource 0x03EF (the client's user
    // channel), shareID 0x000203EA, originatorID 0x03EA, lengthSourceDescriptor 6,
    // lengthCombinedCapabilities 24, sourceDescriptor "MSTSC\0", numberCapabilities 2, pad,
    // a Control set and a Font set.
    let wire = h(&[
        "2e 00 13 00 ef 03",
        "ea 03 02 00",
        "ea 03",
        "06 00",
        "18 00",
        "4d 53 54 53 43 00",
        "02 00 00 00",
        "05 00 0c 00 00 00 00 00 02 00 02 00",
        "0e 00 08 00 01 00 00 00",
    ]);
    assert_eq!(wire.len(), 46);
    let want = ConfirmActive {
        pdu_source: 0x03ef,
        share_id: 0x0002_03ea,
        originator_id: 0x03ea,
        source_descriptor: b"MSTSC\0".to_vec(),
        capabilities: vec![
            CapabilitySet::Control(ControlCap {
                control_flags: 0,
                remote_detach_flag: 0,
                control_interest: 2,
                detach_interest: 2,
            }),
            CapabilitySet::Font(Font {
                font_support_flags: Some(1),
            }),
        ],
    };
    assert_eq!(ConfirmActive::decode(&wire).unwrap(), want);
    assert_eq!(want.encode().unwrap(), wire);
    assert_eq!(
        SharePdu::decode(&wire).unwrap(),
        SharePdu::ConfirmActive(want.clone())
    );

    // originatorID MUST be 0x03EA, on decode and on encode.
    let mut bad = wire.clone();
    bad[12] = 0xeb;
    assert!(ConfirmActive::decode(&bad).is_err());
    let mut bad_want = want;
    bad_want.originator_id = 0x03eb;
    assert!(bad_want.encode().is_err());
}

// ---------------------------------------------------------------------------------------------
// Data PDUs: Synchronize 2.2.1.14.1, Control 2.2.1.15.1, Font List 2.2.1.18.1, Font Map 2.2.1.22.1
// ---------------------------------------------------------------------------------------------

fn data_wire(
    source: &str,
    share: &str,
    stream: &str,
    ulen: &str,
    ty2: &str,
    body: &str,
) -> Vec<u8> {
    let inner_len = 6 + 12 + body.split_whitespace().count();
    let mut v = h(&[&format!("{inner_len:02x} 00 17 00"), source]);
    v.extend(h(&[share, "00", stream, ulen, ty2, "00", "00 00", body]));
    v
}

fn data(source: u16, share: u32, stream: u8, body: DataBody) -> DataPdu {
    DataPdu {
        pdu_source: source,
        share_id: share,
        pad1: 0,
        stream_id: stream,
        uncompressed_length: None,
        body,
    }
}

#[test]
fn synchronize_2_2_1_14_1() {
    // Share Control Header: totalLength 22, PDUVersion 1 | DATAPDU, pduSource 0x03F0; Share Data
    // Header: shareID 0x000203EA, pad1 0, streamID MED 2, uncompressedLength 8, pduType2 0x1F,
    // compressedType 0, compressedLength 0; messageType 1, targetUser 0x03EC.
    let wire = h(&[
        "16 00 17 00 f0 03",
        "ea 03 02 00",
        "00 02",
        "08 00",
        "1f 00",
        "00 00",
        "01 00 ec 03",
    ]);
    assert_eq!(wire.len(), 22);
    assert_eq!(
        wire,
        data_wire("f0 03", "ea 03 02 00", "02", "08 00", "1f", "01 00 ec 03")
    );
    let want = data(
        0x03f0,
        0x0002_03ea,
        2,
        DataBody::Synchronize(Synchronize {
            target_user: 0x03ec,
        }),
    );
    let got = DataPdu::decode(&wire).unwrap();
    assert_eq!(got.pdu_source, 0x03f0);
    assert_eq!(got.share_id, 0x0002_03ea);
    assert_eq!(got.stream_id, 2);
    assert_eq!(got.uncompressed_length, Some(8));
    assert_eq!(got.body, want.body);
    // uncompressedLength is derived (body plus the 4 octets from pduType2 on) when absent.
    assert_eq!(want.encode().unwrap(), wire);
    assert_eq!(got.encode().unwrap(), wire);
    assert_eq!(SharePdu::decode(&wire).unwrap(), SharePdu::Data(got));
    // messageType other than SYNCMSGTYPE_SYNC (1) is refused.
    let mut bad = wire.clone();
    bad[18] = 2;
    assert!(DataPdu::decode(&bad).is_err());
}

#[test]
fn control_2_2_1_15_1_every_action() {
    for (action, code) in [
        (ControlAction::RequestControl, 1u8),
        (ControlAction::GrantedControl, 2),
        (ControlAction::Detach, 3),
        (ControlAction::Cooperate, 4),
    ] {
        // action, grantId 0x03EF, controlId 0x000003EA.
        let body = format!("{code:02x} 00 ef 03 ea 03 00 00");
        let wire = data_wire("ef 03", "ea 03 01 00", "01", "0c 00", "14", &body);
        assert_eq!(wire.len(), 26);
        let got = DataPdu::decode(&wire).unwrap();
        assert_eq!(
            got.body,
            DataBody::Control(Control {
                action,
                grant_id: 0x03ef,
                control_id: 0x03ea,
            })
        );
        assert_eq!(got.uncompressed_length, Some(12));
        assert_eq!(got.encode().unwrap(), wire);
    }
    // Action 0 and 5 are not in the table.
    for code in ["00", "05"] {
        let wire = data_wire(
            "ef 03",
            "ea 03 01 00",
            "01",
            "0c 00",
            "14",
            &format!("{code} 00 00 00 00 00 00 00"),
        );
        assert!(DataPdu::decode(&wire).is_err());
    }
}

#[test]
fn font_list_and_font_map_2_2_1_18_1_and_2_2_1_22_1() {
    // Font List: numberFonts 0, totalNumFonts 0, listFlags 0x0003, entrySize 0x0032.
    let list = data_wire(
        "ef 03",
        "ea 03 01 00",
        "01",
        "0c 00",
        "27",
        "00 00 00 00 03 00 32 00",
    );
    let got = DataPdu::decode(&list).unwrap();
    assert_eq!(got.body, DataBody::FontList(FontEntries::FONT_LIST_DEFAULT));
    assert_eq!(
        FontEntries::FONT_LIST_DEFAULT,
        FontEntries {
            number: 0,
            total: 0,
            flags: 0x0003,
            entry_size: 0x0032
        }
    );
    assert_eq!(got.encode().unwrap(), list);

    // Font Map: numberEntries 0, totalNumEntries 0, mapFlags 0x0003, entrySize 0x0004.
    let map = data_wire(
        "ea 03",
        "ea 03 01 00",
        "01",
        "0c 00",
        "28",
        "00 00 00 00 03 00 04 00",
    );
    let got = DataPdu::decode(&map).unwrap();
    assert_eq!(got.body, DataBody::FontMap(FontEntries::FONT_MAP_DEFAULT));
    assert_eq!(
        FontEntries::FONT_MAP_DEFAULT,
        FontEntries {
            number: 0,
            total: 0,
            flags: 0x0003,
            entry_size: 0x0004
        }
    );
    assert_eq!(got.encode().unwrap(), map);

    // The four fields in order, all distinct: numberFonts 2, totalNumFonts 5, flags 1, size 50.
    let odd = data_wire(
        "ef 03",
        "ea 03 01 00",
        "01",
        "0c 00",
        "27",
        "02 00 05 00 01 00 32 00",
    );
    let DataBody::FontList(f) = DataPdu::decode(&odd).unwrap().body else {
        panic!("not a font list")
    };
    assert_eq!(
        f,
        FontEntries {
            number: 2,
            total: 5,
            flags: 1,
            entry_size: 50
        }
    );
}

#[test]
fn persistent_key_list_2_2_1_17_1_is_passed_through_untyped() {
    use core::fmt::Write as _;
    // MS-RDPBCGR 2.2.1.17.1 has a layout (five numEntries, five totalEntries, bBitMask, Pad2,
    // Pad3, 8-octet keys) but the crate has no type for it: pduType2 0x2B arrives as
    // DataBody::Other with the 24 + 8n octets and must come back unchanged. One key for cache 0
    // and two for cache 1, PERSIST_PDU_FIRST | PERSIST_PDU_LAST (0x03).
    let mut body = String::from("01 00 02 00 00 00 00 00 00 00");
    body.push_str(" 01 00 02 00 00 00 00 00 00 00");
    body.push_str(" 03 00 00 00");
    for k in 0..3u8 {
        let _ = write!(body, " {k:02x} 11 22 33 44 55 66 77");
    }
    let wire = data_wire("ef 03", "ea 03 01 00", "01", "34 00", "2b", &body);
    let got = DataPdu::decode(&wire).unwrap();
    let DataBody::Other { pdu_type2, data } = &got.body else {
        panic!("persistent key list is untyped; got {:?}", got.body)
    };
    assert_eq!(*pdu_type2, 0x2b);
    assert_eq!(data.len(), 24 + 8 * 3);
    assert_eq!(got.encode().unwrap(), wire);
}

#[test]
fn encoded_uncompressed_length_counts_the_four_octets_from_pdu_type2() {
    // 4.1.14 shows uncompressedLength 8 for a 4-octet Synchronize body; the rule is body + 4.
    let pdu = data(
        0x03ef,
        1,
        1,
        DataBody::Other {
            pdu_type2: 0x2c,
            data: vec![0; 10],
        },
    );
    let wire = pdu.encode().unwrap();
    assert_eq!(&wire[0..2], &[6 + 12 + 10, 0]);
    assert_eq!(&wire[12..14], &[14, 0]);
    assert_eq!(wire[14], 0x2c);
}
