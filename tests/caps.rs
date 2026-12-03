//! Row `rdp.capabilities`. The vector is the combined capabilities of the Demand Active PDU dump in
//! MS-RDPBCGR 4.1.12 (decrypted `TS_DEMAND_ACTIVE_PDU`, from `numberCapabilities` for 337 octets).
//! That dump's Font Capability Set is 4 octets long (the page calls it a bug). Fields the
//! specification says to ignore (padding, `terminalDescriptor`, `textFlags`) are not kept, so
//! re-encoding is asserted exact after zeroing exactly those octets, see `masked`.

use rdpkit::Error;
use rdpkit::caps::{
    Bitmap, BitmapCacheHostSupport, BitmapCacheRev1, BitmapCacheRev2, BitmapCodec, BitmapCodecs,
    Brush, CacheDefinition, CapabilitySet, CellCacheInfo, CodecGuid, ColorCache, CompDesk, Control,
    DrawGdiPlus, DrawNineGrid, Font, FrameAcknowledge, General, INPUT_FLAG_FASTPATH_INPUT2,
    INPUT_FLAG_MOUSEX, INPUT_FLAG_SCANCODES, INPUT_FLAG_UNICODE, Input, LargePointer,
    MultifragmentUpdate, NsCodecProperties, OffscreenCache, Order, Pointer, RfxCapsContainer,
    RfxEntropy, RfxIcap, Share, Sound, SurfaceCommands, VirtualChannel, WindowActivation,
    decode_list, encode_list,
};

const COMBINED: [u8; 337] = [
    0x0d, 0x00, 0x00, 0x00, 0x09, 0x00, 0x08, 0x00, 0xea, 0x03, 0xdc, 0xe2, 0x01, 0x00, 0x18, 0x00,
    0x01, 0x00, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x01, 0x14, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x16, 0x00, 0x28, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x70, 0xf6, 0x13, 0xf3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x9c, 0xf6, 0x13, 0xf3, 0x61, 0xa6, 0x82, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x50, 0x91, 0xbf, 0x0e, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1c, 0x00, 0x18, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x01, 0x00, 0x14, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x22, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x06, 0x00, 0x00, 0x40, 0x42, 0x0f, 0x00,
    0x40, 0x42, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x12, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
    0x01, 0x00, 0x19, 0x00, 0x19, 0x00, 0x0d, 0x00, 0x58, 0x00, 0x35, 0x00, 0x00, 0x00, 0xa1, 0x06,
    0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x0c, 0xf6, 0x13, 0xf3, 0x93, 0x5a, 0x37, 0xf3, 0x00, 0x90,
    0x30, 0xe1, 0x34, 0x1c, 0x38, 0xf3, 0x40, 0xf6, 0x13, 0xf3, 0x04, 0x00, 0x00, 0x00, 0x4c, 0x54,
    0xdc, 0xe2, 0x08, 0x50, 0xdc, 0xe2, 0x01, 0x00, 0x00, 0x00, 0x08, 0x50, 0xdc, 0xe2, 0x00, 0x00,
    0x00, 0x00, 0x38, 0xf6, 0x13, 0xf3, 0x2e, 0x05, 0x38, 0xf3, 0x08, 0x50, 0xdc, 0xe2, 0x2c, 0xf6,
    0x13, 0xf3, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x19, 0x00, 0x17, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Octet ranges (from the start of the set, header included) the specification says to ignore,
/// by capability type; the encoder writes them as zero.
fn ignored(cap_type: u16) -> &'static [(usize, usize)] {
    match cap_type {
        0x0003 => &[(4, 24), (28, 30), (68, 70), (72, 76), (80, 84), (86, 88)],
        0x0009 | 0x000d => &[(6, 8)],
        _ => &[],
    }
}

fn masked(raw: &[u8]) -> Vec<u8> {
    let mut v = raw.to_vec();
    for &(a, b) in ignored(u16::from_le_bytes([raw[0], raw[1]])) {
        v[a..b].fill(0);
    }
    v
}

fn walk() -> Vec<(CapabilitySet, &'static [u8])> {
    let mut rest = &COMBINED[4..];
    let mut v = Vec::new();
    while !rest.is_empty() {
        let (set, used) = CapabilitySet::decode(rest).unwrap();
        v.push((set, &rest[..used]));
        rest = &rest[used..];
    }
    v
}

#[test]
#[allow(clippy::too_many_lines)] // one assertion per annotated set
fn capability_sets_round_trip() {
    let sets = decode_list(&COMBINED).unwrap();
    let types: Vec<u16> = sets.iter().map(CapabilitySet::cap_type).collect();
    assert_eq!(
        types,
        [
            9, 1, 0x14, 0x16, 0x0e, 2, 3, 0x0a, 0x12, 8, 0x0d, 0x17, 0x18
        ]
    );

    // Typed fields, from the annotations in 4.1.12.
    assert_eq!(
        sets[1],
        CapabilitySet::General(General {
            os_major_type: 1,
            os_minor_type: 3,
            protocol_version: 0x0200,
            extra_flags: 0x041d,
            refresh_rect_support: 1,
            suppress_output_support: 1,
        })
    );
    assert_eq!(
        sets[2],
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: 2,
            vc_chunk_size: None
        })
    );
    let CapabilitySet::Bitmap(b) = &sets[5] else {
        panic!("not bitmap")
    };
    assert_eq!(
        (
            b.preferred_bits_per_pixel,
            b.desktop_width,
            b.desktop_height
        ),
        (24, 1280, 1024)
    );
    assert_eq!(
        (b.desktop_resize_flag, b.multiple_rectangle_support),
        (1, 1)
    );
    let CapabilitySet::Order(o) = &sets[6] else {
        panic!("not order")
    };
    assert_eq!(o.order_flags, 0x0022);
    assert_eq!(o.desktop_save_size, 1_000_000);
    assert_eq!(o.desktop_save_y_granularity, 20);
    assert_eq!(o.order_support[0..5], [1; 5]);
    assert_eq!(o.order_support[5..7], [0; 2]);
    assert_eq!(o.order_support[0x1b], 1);
    let CapabilitySet::Input(i) = &sets[10] else {
        panic!("not input")
    };
    assert_eq!(i.input_flags, 0x0035);
    assert_eq!(i.keyboard_layout, 0x06a1);
    assert_eq!(i.ime_file_name[..4], [0x00, 0x90, 0x30, 0xe1]);
    // The 4-octet Font set of the dump (the page calls it a bug) is typed with no flags.
    assert_eq!(
        sets[4],
        CapabilitySet::Font(Font {
            font_support_flags: None
        })
    );
    assert_eq!(sets[0], CapabilitySet::Share(Share { node_id: 0x03ea }));
    assert_eq!(
        sets[3],
        CapabilitySet::DrawGdiPlus(DrawGdiPlus {
            support_level: 0,
            gdip_version: 0xf313_f670,
            cache_level: 1,
            cache_entries: [1, 0, 0x18, 0, 0xf69c],
            cache_chunk_size: [0xf313, 0xa661, 0x8082, 0],
            image_cache: [0, 0x5000, 0xbf91],
        })
    );
    assert_eq!(
        sets[9],
        CapabilitySet::Pointer(Pointer {
            color_pointer_flag: 1,
            color_pointer_cache_size: 25,
            pointer_cache_size: Some(25),
        })
    );
    assert_eq!(
        sets[7],
        CapabilitySet::ColorCache(ColorCache {
            color_table_cache_size: 6
        })
    );
    assert_eq!(
        sets[8],
        CapabilitySet::BitmapCacheHostSupport(BitmapCacheHostSupport { cache_version: 1 })
    );
    // RAIL and Window List are MS-RDPERP sets, not typed here.
    assert!(matches!(
        sets[11],
        CapabilitySet::Unknown { cap_type: 0x17, .. }
    ));
    assert!(matches!(
        sets[12],
        CapabilitySet::Unknown { cap_type: 0x18, .. }
    ));

    // Byte-exact once the fields the specification says to ignore are zeroed.
    for (set, raw) in walk() {
        let mut out = Vec::new();
        set.encode(&mut out).unwrap();
        assert_eq!(out, masked(raw), "type {}", set.cap_type());
        assert_eq!(CapabilitySet::decode(&out).unwrap().0, set);
    }

    // The list as a whole survives encode then decode.
    let again = encode_list(&sets).unwrap();
    assert_eq!(decode_list(&again).unwrap(), sets);
}

#[test]
fn unknown_set_round_trips_opaque() {
    let set = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![1, 2, 3],
    };
    let mut out = Vec::new();
    set.encode(&mut out).unwrap();
    assert_eq!(out, [0x77, 0x77, 7, 0, 1, 2, 3]);
    assert_eq!(CapabilitySet::decode(&out).unwrap(), (set, 7));
}

#[test]
fn virtual_channel_with_chunk_size() {
    let set = CapabilitySet::VirtualChannel(VirtualChannel {
        flags: 1,
        vc_chunk_size: Some(1600),
    });
    let mut out = Vec::new();
    set.encode(&mut out).unwrap();
    assert_eq!(out, [0x14, 0, 12, 0, 1, 0, 0, 0, 0x40, 0x06, 0, 0]);
    assert_eq!(CapabilitySet::decode(&out).unwrap().0, set);
}

#[test]
fn input_and_bitmap_are_constructible() {
    // Public fields can be built without the decoder; ime_file_name is raw.
    let i = Input {
        input_flags: 1,
        keyboard_layout: 0x409,
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: [0; 64],
    };
    let mut out = Vec::new();
    CapabilitySet::Input(i).encode(&mut out).unwrap();
    assert_eq!(out.len(), 88);
    assert_eq!(&out[..4], [0x0d, 0, 0x58, 0]);
    let _ = Bitmap {
        preferred_bits_per_pixel: 32,
        receive_1_bit_per_pixel: 1,
        receive_4_bits_per_pixel: 1,
        receive_8_bits_per_pixel: 1,
        desktop_width: 1,
        desktop_height: 1,
        desktop_resize_flag: 0,
        bitmap_compression_flag: 1,
        high_color_flags: 0,
        drawing_flags: 0,
        multiple_rectangle_support: 1,
    };
}

#[test]
fn length_shorter_than_header_is_invalid() {
    for len in [0u8, 3] {
        assert_eq!(
            CapabilitySet::decode(&[1, 0, len, 0, 0, 0]),
            Err(Error::Invalid("capability set length"))
        );
    }
}

#[test]
fn length_past_buffer_is_truncated() {
    assert_eq!(
        CapabilitySet::decode(&[0x14, 0, 8, 0, 2, 0, 0]),
        Err(Error::Truncated)
    );
    assert_eq!(CapabilitySet::decode(&[1, 0, 4]), Err(Error::Truncated));
}

#[test]
fn truncated_typed_body_is_rejected() {
    // Every proper prefix of the General set (24 octets) fails; the full set decodes.
    let (_, raw) = &walk()[1];
    for n in 0..raw.len() {
        assert!(CapabilitySet::decode(&raw[..n]).is_err(), "prefix {n}");
    }
    // A header that claims a short General set is invalid, not a short read.
    assert_eq!(
        CapabilitySet::decode(&[1, 0, 8, 0, 0, 0, 0, 0]),
        Err(Error::Invalid("general capability set length"))
    );
}

#[test]
fn list_errors() {
    assert_eq!(decode_list(&[1, 0]), Err(Error::Truncated));
    // Count says two sets, one present.
    assert_eq!(
        decode_list(&[2, 0, 0, 0, 0x0e, 0, 4, 0]),
        Err(Error::Truncated)
    );
    // Octets after the last set.
    assert_eq!(
        decode_list(&[1, 0, 0, 0, 0x0e, 0, 4, 0, 0]),
        Err(Error::Invalid("octets after the last capability set"))
    );
}

#[test]
fn oversized_unknown_is_too_long() {
    let set = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![0; 65532],
    };
    let mut out = Vec::new();
    assert_eq!(set.encode(&mut out), Err(Error::TooLong("capability set")));
    assert_eq!(out.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// Sets typed in the second round. Vectors marked 4.1.13 are the annotated sets of the Client
// Confirm Active dump (MS-RDPBCGR 4.1.13), copied octet for octet; vectors marked DERIVED are
// built from the field layouts and are not from a specification example or a capture.

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn enc(set: &CapabilitySet) -> Vec<u8> {
    let mut out = Vec::new();
    set.encode(&mut out).unwrap();
    out
}

/// The 18 sets of 4.1.13, in order.
fn confirm_active_sets() -> Vec<Vec<u8>> {
    vec![
        hex("01 00 18 00 01 00 03 00 00 02 00 00 00 00 1d 04 00 00 00 00 00 00 00 00"),
        hex("02 00 1c 00 18 00 01 00 01 00 01 00 00 05 00 04 00 00 01 00 01 00 00 00 01 00 00 00"),
        hex("03 00 58 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 14 00 00 00 01 00
             00 00 2a 00 01 01 01 01 01 00 00 01 01 01 00 01 00 00 00 01 01 01 01 01 01 01 01 00 01 01 01 00
             00 00 00 00 a1 06 00 00 00 00 00 00 00 84 03 00 00 00 00 00 e4 04 00 00"),
        hex("13 00 28 00 03 00 00 03 78 00 00 00 78 00 00 00 fb 09 00 80 00 00 00 00 00 00 00 00 00 00 00 00
             00 00 00 00 00 00 00 00"),
        hex("0a 00 08 00 06 00 00 00"),
        hex("07 00 0c 00 00 00 00 00 00 00 00 00"),
        hex("05 00 0c 00 00 00 00 00 02 00 02 00"),
        hex("08 00 0a 00 01 00 14 00 15 00"),
        hex("09 00 08 00 00 00 00 00"),
        {
            // imeFileName is 64 zero octets in the dump.
            let mut v = hex("0d 00 58 00 15 00 20 00 09 04 00 00 04 00 00 00 00 00 00 00 0c 00 00 00");
            v.resize(88, 0);
            v
        },
        hex("0c 00 08 00 01 00 00 00"),
        hex("0e 00 08 00 01 00 00 00"),
        hex("10 00 34 00 fe 00 04 00 fe 00 04 00 fe 00 08 00 fe 00 08 00 fe 00 10 00 fe 00 20 00 fe 00 40 00
             fe 00 80 00 fe 00 00 01 40 00 00 08 00 01 00 01 03 00 00 00"),
        hex("0f 00 08 00 01 00 00 00"),
        hex("11 00 0c 00 01 00 00 00 00 1e 64 00"),
        hex("14 00 08 00 01 00 00 00"),
        hex("15 00 0c 00 02 00 00 00 00 0a 00 01"),
        hex("16 00 28 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
             00 00 00 00 00 00 00 00"),
    ]
}

#[test]
#[allow(clippy::too_many_lines)] // one assertion per annotated set
fn confirm_active_dump_4_1_13_round_trips() {
    let raws = confirm_active_sets();
    assert_eq!(raws.len(), 18);
    // lengthCapability of each set matches its octets, and the dump's lengthCombinedCapabilities
    // (470 = 4 octets of count and pad, plus the sets) is reproduced.
    let mut total = 4;
    for r in &raws {
        assert_eq!(usize::from(u16::from_le_bytes([r[2], r[3]])), r.len());
        total += r.len();
    }
    assert_eq!(total, 470);

    let mut list = vec![18, 0, 0, 0];
    for r in &raws {
        list.extend_from_slice(r);
    }
    let sets = decode_list(&list).unwrap();
    assert_eq!(sets.len(), 18);
    // RAIL and Window List are absent from this dump, so every set is typed.
    assert!(
        sets.iter()
            .all(|s| !matches!(s, CapabilitySet::Unknown { .. }))
    );
    assert_eq!(encode_list(&sets).unwrap().len(), 470);

    for (set, raw) in sets.iter().zip(&raws) {
        assert_eq!(enc(set), masked(raw), "type {}", set.cap_type());
        assert_eq!(CapabilitySet::decode(&enc(set)).unwrap().0, *set);
    }

    let CapabilitySet::BitmapCacheRev2(c) = &sets[3] else {
        panic!("not rev2")
    };
    assert_eq!(c.cache_flags, 3);
    assert_eq!(
        c.cells,
        [
            CellCacheInfo {
                num_entries: 120,
                persistent: false
            },
            CellCacheInfo {
                num_entries: 120,
                persistent: false
            },
            CellCacheInfo {
                num_entries: 2555,
                persistent: true
            },
        ]
    );
    assert_eq!(
        sets[5],
        CapabilitySet::WindowActivation(WindowActivation {
            help_key_flag: 0,
            help_key_index_flag: 0,
            help_extended_key_flag: 0,
            window_manager_key_flag: 0
        })
    );
    assert_eq!(
        sets[6],
        CapabilitySet::Control(Control {
            control_flags: 0,
            remote_detach_flag: 0,
            control_interest: 2,
            detach_interest: 2
        })
    );
    assert_eq!(
        sets[7],
        CapabilitySet::Pointer(Pointer {
            color_pointer_flag: 1,
            color_pointer_cache_size: 20,
            pointer_cache_size: Some(21)
        })
    );
    assert_eq!(sets[8], CapabilitySet::Share(Share { node_id: 0 }));
    let CapabilitySet::Input(i) = &sets[9] else {
        panic!("not input")
    };
    assert_eq!(i.input_flags, 0x0015);
    assert_eq!(
        (i.keyboard_layout, i.keyboard_type, i.keyboard_function_key),
        (0x409, 4, 12)
    );
    assert_eq!(sets[10], CapabilitySet::Sound(Sound { sound_flags: 1 }));
    assert_eq!(
        sets[11],
        CapabilitySet::Font(Font {
            font_support_flags: Some(1)
        })
    );
    let CapabilitySet::GlyphCache(g) = &sets[12] else {
        panic!("not glyph")
    };
    let def = |entries, max_cell_size| CacheDefinition {
        entries,
        max_cell_size,
    };
    assert_eq!(g.glyph_cache[0], def(254, 4));
    assert_eq!(g.glyph_cache[8], def(254, 256));
    assert_eq!(g.glyph_cache[9], def(64, 2048));
    assert_eq!(g.frag_cache, def(256, 256));
    assert_eq!(g.glyph_support_level, 3);
    assert_eq!(
        sets[13],
        CapabilitySet::Brush(Brush {
            brush_support_level: 1
        })
    );
    assert_eq!(
        sets[14],
        CapabilitySet::OffscreenCache(OffscreenCache {
            offscreen_support_level: 1,
            offscreen_cache_size: 7680,
            offscreen_cache_entries: 100
        })
    );
    assert_eq!(
        sets[16],
        CapabilitySet::DrawNineGrid(DrawNineGrid {
            support_level: 2,
            cache_size: 2560,
            cache_entries: 256
        })
    );
}

#[test]
fn input_flag_0x0010_is_one_bit_with_two_names() {
    // The 2.2.7.1.6 table names 0x0010 INPUT_FLAG_UNICODE; the 4.1.12 and 4.1.13 annotations call
    // the same bit INPUT_FLAG_VKPACKET. The values decompose as the annotations say.
    assert_eq!(INPUT_FLAG_UNICODE, 0x0010);
    assert_eq!(
        INPUT_FLAG_FASTPATH_INPUT2 | INPUT_FLAG_UNICODE | INPUT_FLAG_MOUSEX | INPUT_FLAG_SCANCODES,
        0x0035
    );
    assert_eq!(
        INPUT_FLAG_UNICODE | INPUT_FLAG_MOUSEX | INPUT_FLAG_SCANCODES,
        0x0015
    );
}

#[test]
fn derived_simple_sets() {
    // DERIVED: Revision 1 bitmap cache, 6 pad words then three (entries, cell size) pairs.
    let mut v = hex("04 00 28 00");
    v.extend_from_slice(&[0xaa; 24]); // ignored padding, arbitrary
    v.extend(hex("c8 00 00 02 58 02 00 08 ff ff 00 20"));
    let (set, used) = CapabilitySet::decode(&v).unwrap();
    assert_eq!(used, 40);
    assert_eq!(
        set,
        CapabilitySet::BitmapCacheRev1(BitmapCacheRev1 {
            caches: [
                CacheDefinition {
                    entries: 200,
                    max_cell_size: 0x200
                },
                CacheDefinition {
                    entries: 600,
                    max_cell_size: 0x800
                },
                CacheDefinition {
                    entries: 65535,
                    max_cell_size: 0x2000
                },
            ]
        })
    );
    let out = enc(&set);
    assert_eq!(out[4..28], [0; 24]);
    assert_eq!(out[28..], v[28..]);

    // DERIVED, one per set, from the layout of each section.
    let cases: Vec<(CapabilitySet, Vec<u8>)> = vec![
        (
            CapabilitySet::LargePointer(LargePointer { flags: 3 }),
            hex("1b 00 06 00 03 00"),
        ),
        (
            CapabilitySet::SurfaceCommands(SurfaceCommands { cmd_flags: 0x52 }),
            hex("1c 00 0c 00 52 00 00 00 00 00 00 00"),
        ),
        (
            CapabilitySet::MultifragmentUpdate(MultifragmentUpdate {
                max_request_size: 608_299,
            }),
            hex("1a 00 08 00 2b 48 09 00"),
        ),
        (
            CapabilitySet::CompDesk(CompDesk {
                comp_desk_support_level: 1,
            }),
            hex("19 00 06 00 01 00"),
        ),
        (
            CapabilitySet::FrameAcknowledge(FrameAcknowledge {
                max_unacknowledged_frame_count: 2,
            }),
            hex("1e 00 08 00 02 00 00 00"),
        ),
        (
            CapabilitySet::Pointer(Pointer {
                color_pointer_flag: 1,
                color_pointer_cache_size: 25,
                pointer_cache_size: None,
            }),
            hex("08 00 08 00 01 00 19 00"),
        ),
    ];
    for (set, raw) in cases {
        assert_eq!(enc(&set), raw);
        assert_eq!(CapabilitySet::decode(&raw).unwrap(), (set, raw.len()));
    }
}

#[test]
fn bitmap_codecs_round_trip_and_guid_wire_order() {
    // DERIVED. The GUID {0xCA8D1BB9, 0x000F, 0x154F, 0x58, 0x9F, ...} is written with its first
    // three components little-endian, the remaining eight octets as listed (2.2.7.2.10.1.1.1).
    let nsc = hex("b9 1b 8d ca 0f 00 4f 15 58 9f ae 2d 1a 87 e2 d6");
    assert_eq!(CodecGuid::NSCODEC.to_bytes().to_vec(), nsc);
    let rfx = hex("12 2f 77 76 72 bd 63 44 af b3 b7 3c 9c 6f 78 86");
    assert_eq!(CodecGuid::REMOTEFX.to_bytes().to_vec(), rfx);
    assert_eq!(
        CodecGuid::IMAGE_REMOTEFX.to_bytes().to_vec(),
        hex("d4 cc 44 27 8a 9d 74 4e 80 3c 0e cb ee a1 9c 54")
    );
    assert_eq!(
        CodecGuid::IGNORE.to_bytes().to_vec(),
        hex("a6 51 43 9c 35 35 ae 42 91 0c cd fc e5 76 0b 58")
    );

    let mut raw = hex("1d 00 00 00 02");
    raw.extend(&nsc);
    raw.extend(hex("01 03 00 aa bb cc"));
    raw.extend(&rfx);
    raw.extend(hex("00 00 00"));
    let n = u16::try_from(raw.len()).unwrap();
    raw[2..4].copy_from_slice(&n.to_le_bytes());
    let (set, used) = CapabilitySet::decode(&raw).unwrap();
    assert_eq!(used, raw.len());
    assert_eq!(
        set,
        CapabilitySet::BitmapCodecs(BitmapCodecs {
            codecs: vec![
                BitmapCodec {
                    guid: CodecGuid::NSCODEC,
                    codec_id: 1,
                    properties: vec![0xaa, 0xbb, 0xcc]
                },
                BitmapCodec {
                    guid: CodecGuid::REMOTEFX,
                    codec_id: 0,
                    properties: vec![]
                },
            ]
        })
    );
    assert_eq!(enc(&set), raw);

    // Zero codecs is one octet of count.
    assert_eq!(
        CapabilitySet::decode(&hex("1d 00 05 00 00")).unwrap().0,
        CapabilitySet::BitmapCodecs(BitmapCodecs { codecs: vec![] })
    );

    // A count that outruns the data, trailing octets and an empty body are rejected.
    for bad in [
        "1d 00 05 00 01",
        "1d 00 05 00 ff",
        "1d 00 04 00",
        "1d 00 06 00 00 00",
    ] {
        assert!(
            matches!(CapabilitySet::decode(&hex(bad)), Err(Error::Invalid(_))),
            "{bad}"
        );
    }
    // A property length that outruns the set.
    let mut over = raw.clone();
    over[5 + 16 + 1] = 0xff;
    assert!(matches!(
        CapabilitySet::decode(&over),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn bitmap_codecs_encode_limits() {
    let codec = BitmapCodec {
        guid: CodecGuid::IGNORE,
        codec_id: 0,
        properties: vec![],
    };
    let too_many = CapabilitySet::BitmapCodecs(BitmapCodecs {
        codecs: vec![codec.clone(); 256],
    });
    assert_eq!(
        too_many.encode(&mut Vec::new()),
        Err(Error::TooLong("bitmap codec count"))
    );
    let big = BitmapCodec {
        properties: vec![0; 65536],
        ..codec
    };
    let mut out = vec![9];
    assert_eq!(
        CapabilitySet::BitmapCodecs(BitmapCodecs { codecs: vec![big] }).encode(&mut out),
        Err(Error::TooLong("codec properties"))
    );
    assert_eq!(out, [9]);
}

#[test]
fn fixed_layouts_reject_other_lengths() {
    // For every fixed-size typed set, a length one octet shorter or longer, with a body of that
    // length, is invalid; nothing is read past the declared length.
    let sizes = [
        (0x0004u16, 40usize),
        (0x0005, 12),
        (0x0007, 12),
        (0x0009, 8),
        (0x000a, 8),
        (0x000c, 8),
        (0x000f, 8),
        (0x0010, 52),
        (0x0011, 12),
        (0x0012, 8),
        (0x0013, 40),
        (0x0015, 12),
        (0x0016, 40),
        (0x0019, 6),
        (0x001a, 8),
        (0x001b, 6),
        (0x001c, 12),
        (0x001e, 8),
        (0x0001, 24),
        (0x0002, 28),
        (0x0003, 88),
        (0x000d, 88),
    ];
    for (t, n) in sizes {
        for bad in [n - 1, n + 1] {
            let mut v = t.to_le_bytes().to_vec();
            v.extend_from_slice(&u16::try_from(bad).unwrap().to_le_bytes());
            v.resize(bad, 0);
            assert!(
                matches!(CapabilitySet::decode(&v), Err(Error::Invalid(_))),
                "type {t:#x} length {bad}"
            );
        }
    }
    // Pointer takes 8 or 10 octets and Font 4 or 8; others are invalid.
    for (t, ok, bad) in [(0x0008u16, [8usize, 10], 9usize), (0x000e, [4, 8], 6)] {
        for n in ok {
            let mut v = t.to_le_bytes().to_vec();
            v.extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
            v.resize(n, 0);
            assert!(CapabilitySet::decode(&v).is_ok());
        }
        let mut v = t.to_le_bytes().to_vec();
        v.extend_from_slice(&u16::try_from(bad).unwrap().to_le_bytes());
        v.resize(bad, 0);
        assert!(matches!(CapabilitySet::decode(&v), Err(Error::Invalid(_))));
    }
}

#[test]
fn rev2_cell_counts_and_limits() {
    let mut raw = confirm_active_sets()[3].clone();
    raw[7] = 6; // NumCellCaches above the maximum of 5
    assert_eq!(
        CapabilitySet::decode(&raw),
        Err(Error::Invalid("bitmap cache revision 2 cell count"))
    );
    // Cells past NumCellCaches are not kept and are written as zero.
    raw[7] = 1;
    let (set, _) = CapabilitySet::decode(&raw).unwrap();
    let CapabilitySet::BitmapCacheRev2(c) = &set else {
        panic!()
    };
    assert_eq!(c.cells.len(), 1);
    assert_eq!(enc(&set)[12..28], [0; 16]);

    let five = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0,
        cells: (1..=5)
            .map(|n| CellCacheInfo {
                num_entries: n,
                persistent: n == 5,
            })
            .collect(),
    });
    assert_eq!(CapabilitySet::decode(&enc(&five)).unwrap().0, five);
    let six = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0,
        cells: vec![
            CellCacheInfo {
                num_entries: 1,
                persistent: false
            };
            6
        ],
    });
    assert!(six.encode(&mut Vec::new()).is_err());
    let wide = CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
        cache_flags: 0,
        cells: vec![CellCacheInfo {
            num_entries: 1 << 31,
            persistent: false,
        }],
    });
    assert_eq!(
        wide.encode(&mut Vec::new()),
        Err(Error::Invalid("bitmap cache entry count"))
    );
}

#[test]
fn no_prefix_or_bit_flip_of_any_set_panics() {
    // Every proper prefix of each dump set fails; flipping each octet and rewriting the length
    // field never panics.
    let mut all = confirm_active_sets();
    all.extend(walk().into_iter().map(|(_, r)| r.to_vec()));
    for raw in all {
        for n in 0..raw.len() {
            assert!(CapabilitySet::decode(&raw[..n]).is_err(), "prefix {n}");
        }
        for i in 0..raw.len() {
            let mut m = raw.clone();
            m[i] ^= 0xff;
            let _ = CapabilitySet::decode(&m);
        }
        for len in 0..=u16::try_from(raw.len() + 3).unwrap() {
            let mut m = raw.clone();
            m[2..4].copy_from_slice(&len.to_le_bytes());
            let _ = CapabilitySet::decode(&m);
        }
    }
}

/// MS-RDPEGDI 2.2.1.3 and 2.2.1.3.1 to 2.2.1.3.3 were read: the three substructures are all
/// 16-bit fields (10, 8 and 6 octets), in the order the pages draw them. Distinct values make a
/// swapped or widened field visible.
#[test]
fn draw_gdiplus_substructure_widths_and_order() {
    let set = CapabilitySet::DrawGdiPlus(DrawGdiPlus {
        support_level: 1,
        gdip_version: 0x0A0B_0C0D,
        cache_level: 1,
        cache_entries: [10, 5, 5, 10, 2],
        cache_chunk_size: [512, 2048, 1024, 64],
        image_cache: [4096, 256, 128],
    });
    let out = enc(&set);
    assert_eq!(out.len(), 40);
    assert_eq!(out[..4], hex("16 00 28 00"));
    assert_eq!(out[4..16], hex("01 00 00 00 0d 0c 0b 0a 01 00 00 00"));
    // GdipCacheEntries: graphics, brush, pen, image, image attributes.
    assert_eq!(out[16..26], hex("0a 00 05 00 05 00 0a 00 02 00"));
    // GdipCacheChunkSize: graphics, brush, pen, image attributes.
    assert_eq!(out[26..34], hex("00 02 00 08 00 04 40 00"));
    // GdipImageCacheProperties: chunk size, total size, maximum size.
    assert_eq!(out[34..40], hex("00 10 00 01 80 00"));
    assert_eq!(CapabilitySet::decode(&out), Ok((set, 40)));
}

/// `TS_CACHE_DEFINITION` (2.2.7.1.8.1, read): `CacheEntries` then `CacheMaximumCellSize`, both
/// 16-bit. The glyph set of the 4.1.13 dump carries ten of them and the fragment cache.
#[test]
fn cache_definition_is_entries_then_cell_size() {
    let c = CacheDefinition {
        entries: 254,
        max_cell_size: 2048,
    };
    let set = CapabilitySet::GlyphCache(rdpkit::caps::GlyphCache {
        glyph_cache: [c; 10],
        frag_cache: c,
        glyph_support_level: 0,
    });
    let out = enc(&set);
    assert_eq!(out.len(), 52);
    assert_eq!(out[4..8], hex("fe 00 00 08"));
    assert_eq!(out[44..48], hex("fe 00 00 08"));
}

/// Large Pointer (2.2.7.2.7): no dump of this set exists in 4.1.12, 4.1.13 or any other page of
/// MS-RDPBCGR read (the one `1b 00` in 4.1.3 is GCC data), so the width of
/// `largePointerSupportFlags` is 2 octets: the text, and the bit diagram of 2.2.7.2.7 (bits 0 to 15
/// of row 2). A 32-bit form is rejected.
#[test]
fn large_pointer_is_six_octets_by_the_text() {
    let set = CapabilitySet::LargePointer(LargePointer { flags: 2 });
    assert_eq!(enc(&set), hex("1b 00 06 00 02 00"));
    assert!(CapabilitySet::decode(&hex("1b 00 08 00 02 00 00 00")).is_err());
}

// ---- codec property structures (MS-RDPNSC 2.2.1, MS-RDPRFX 2.2.1.1) ----------------------------

/// MS-RDPRFX 4.2.1: the annotated `TS_RFX_CLNT_CAPS_CONTAINER` capture, 49 octets, verbatim.
const RFX_CAPTURE: &str = "31 00 00 00 01 00 00 00 25 00 00 00 c0 cb 08 00
     00 00 01 00 c1 cb 1d 00 00 00 01 c0 cf 02 00 08
     00 00 01 40 00 00 01 01 01 00 01 40 00 00 01 01
     04";

#[test]
fn rfx_caps_container_matches_the_4_2_1_capture() {
    let raw = hex(RFX_CAPTURE);
    assert_eq!(raw.len(), 49);
    let parsed = RfxCapsContainer::decode(&raw).unwrap();
    assert_eq!(parsed, RfxCapsContainer::rlgr1_and_rlgr3());
    assert_eq!(parsed.capture_flags, 1);
    assert_eq!(
        parsed.icaps,
        [
            RfxIcap {
                flags: 0,
                entropy: RfxEntropy::Rlgr1
            },
            RfxIcap {
                flags: 0,
                entropy: RfxEntropy::Rlgr3
            }
        ]
    );
    assert_eq!(parsed.encode().unwrap(), raw);
}

#[test]
fn rfx_caps_container_lengths_follow_the_icap_count() {
    // DERIVED from the layout: one image-mode-only RLGR3 icap is 12 + 8 + 13 + 8 = 41 octets.
    let one = RfxCapsContainer {
        capture_flags: 0,
        icaps: vec![RfxIcap {
            flags: 0x02,
            entropy: RfxEntropy::Rlgr3,
        }],
    };
    let raw = one.encode().unwrap();
    assert_eq!(raw.len(), 41);
    assert_eq!(&raw[..4], &41u32.to_le_bytes());
    assert_eq!(&raw[8..12], &29u32.to_le_bytes(), "capsLength");
    assert_eq!(&raw[22..26], &21u32.to_le_bytes(), "TS_RFX_CAPSET blockLen");
    assert_eq!(&raw[raw.len() - 8..], hex("00 01 40 00 02 01 01 04"));
    assert_eq!(RfxCapsContainer::decode(&raw).unwrap(), one);
    assert!(
        RfxCapsContainer {
            capture_flags: 0,
            icaps: vec![]
        }
        .encode()
        .is_err()
    );
}

#[test]
fn rfx_caps_container_rejects_what_the_specification_forbids() {
    let good = hex(RFX_CAPTURE);
    // (offset, replacement) pairs: each breaks one MUST of 2.2.1.1 to 2.2.1.1.1.1.1.
    let breaks: [(usize, u8); 12] = [
        (0, 0x30),  // length
        (8, 0x24),  // capsLength
        (12, 0xc1), // TS_RFX_CAPS blockType
        (14, 0x09), // TS_RFX_CAPS blockLen
        (18, 0x02), // numCapsets
        (20, 0xc0), // TS_RFX_CAPSET blockType
        (22, 0x1e), // TS_RFX_CAPSET blockLen
        (26, 0x02), // codecId
        (27, 0xc1), // capsetType
        (31, 0x07), // icapLen
        (33, 0x02), // ICAP version
        (48, 0x02), // entropyBits
    ];
    for (at, v) in breaks {
        let mut bad = good.clone();
        bad[at] = v;
        assert!(
            matches!(RfxCapsContainer::decode(&bad), Err(Error::Invalid(_))),
            "offset {at}"
        );
    }
    assert!(RfxCapsContainer::decode(&good[..48]).is_err());
    let mut longer = good.clone();
    longer.push(0);
    assert!(RfxCapsContainer::decode(&longer).is_err());
}

#[test]
fn nscodec_properties_are_three_octets_in_the_field_order() {
    // DERIVED from the field table of MS-RDPNSC 2.2.1 (the specification has no dump of it).
    let p = NsCodecProperties {
        allow_dynamic_fidelity: true,
        allow_subsampling: false,
        color_loss_level: 7,
    };
    assert_eq!(p.encode().unwrap(), hex("01 00 07"));
    assert_eq!(NsCodecProperties::decode(&hex("01 00 07")).unwrap(), p);
    assert_eq!(
        NsCodecProperties::LOSSLESS.encode().unwrap(),
        hex("00 00 01")
    );
    for bad in [
        "00 00 00",
        "00 00 08",
        "02 00 01",
        "00 02 01",
        "00 00",
        "00 00 01 00",
    ] {
        assert!(NsCodecProperties::decode(&hex(bad)).is_err(), "{bad}");
    }
    let low = NsCodecProperties {
        color_loss_level: 0,
        ..p
    };
    assert!(low.encode().is_err());
}

#[test]
fn typed_codec_entries_carry_their_guid_id_and_properties() {
    let ns = BitmapCodec::nscodec(&NsCodecProperties::LOSSLESS).unwrap();
    assert_eq!((ns.guid, ns.codec_id), (CodecGuid::NSCODEC, 1));
    assert_eq!(
        ns.nscodec_properties().unwrap(),
        NsCodecProperties::LOSSLESS
    );
    assert!(ns.rfx_properties().is_err());
    let rfx = BitmapCodec::remotefx(3, &RfxCapsContainer::rlgr1_and_rlgr3()).unwrap();
    assert_eq!((rfx.guid, rfx.codec_id), (CodecGuid::REMOTEFX, 3));
    assert_eq!(rfx.properties, hex(RFX_CAPTURE));
    assert_eq!(
        rfx.rfx_properties().unwrap(),
        RfxCapsContainer::rlgr1_and_rlgr3()
    );
    assert!(rfx.nscodec_properties().is_err());
    // codecID 1 belongs to NSCodec alone (MS-RDPBCGR 2.2.7.2.10.1.1).
    assert!(BitmapCodec::remotefx(1, &RfxCapsContainer::rlgr1_and_rlgr3()).is_err());
    // A server's container is zero octets and is not a client container.
    let server = BitmapCodec {
        guid: CodecGuid::REMOTEFX,
        codec_id: 0,
        properties: vec![0; 16],
    };
    assert!(server.rfx_properties().is_err());
}

#[test]
fn order_supporting_sets_exactly_the_named_indices() {
    let o = Order::supporting(&[0x00, 0x02, 0x1f, 0xff]);
    for (i, b) in o.order_support.iter().enumerate() {
        assert_eq!(*b, u8::from(matches!(i, 0 | 2 | 0x1f)), "index {i}");
    }
    let set = CapabilitySet::Order(o);
    assert_eq!(CapabilitySet::decode(&enc(&set)).unwrap().0, set);
}
