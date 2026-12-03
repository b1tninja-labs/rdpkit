//! Row `rdp.orders`. Vectors are the annotated dumps of MS-RDPEGDI section 4 (marked SPEC) unless a
//! test says DERIVED: hand-built from the layouts, with expected values worked out on paper.
//!
//! Several annotated primary orders depend on state left by earlier orders the page does not show
//! (LineTo, FastIndex 2, DrawNineGrid, MultiDrawNineGrid, EllipseSC, EllipseCB, PolygonSC,
//! Polyline). Those tests first send a DERIVED priming order that sets exactly the history the
//! annotation quotes, then decode the SPEC bytes.

#![allow(clippy::many_single_char_names, clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::orders::{
    Bounds, CacheGlyphV1, Color, DeltaRect, FastGlyphData, Order, OrderDecoder, PrimaryOrder,
    decode_delta_points, decode_delta_rects, read_four_byte_unsigned, read_two_byte_signed,
    read_two_byte_unsigned,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn primary(dec: &mut OrderDecoder, bytes: &[u8]) -> (Option<Bounds>, PrimaryOrder, usize) {
    let (o, n) = dec.decode_order(bytes).unwrap();
    match o {
        Order::Primary { bounds, order } => (bounds, order, n),
        other => panic!("not a primary order: {other:?}"),
    }
}

/// DERIVED: a DstBlt with no fields that sets all four bounds absolutely (and the last type).
fn prime_bounds(dec: &mut OrderDecoder, l: i16, t: i16, r: i16, b: i16) {
    let mut v = vec![0x0d, 0x00, 0x00, 0x0f];
    for x in [l, t, r, b] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    let (_, _, n) = primary(dec, &v);
    assert_eq!(n, v.len());
}

fn rect(left: i16, top: i16, width: i16, height: i16) -> DeltaRect {
    DeltaRect {
        left,
        top,
        width,
        height,
    }
}

/// Every strict prefix of an order is an error, never a panic and never a short success.
fn prefixes_fail(dec: &OrderDecoder, bytes: &[u8]) {
    for k in 0..bytes.len() {
        let mut d = dec.clone();
        assert!(
            d.decode_order(&bytes[..k]).is_err(),
            "prefix {k} of {} decoded",
            bytes.len()
        );
    }
}

#[test]
fn variable_length_encodings_match_spec_examples() {
    // 2.2.2.2.1.2.1.2 to .4 give these examples.
    assert_eq!(read_two_byte_unsigned(&[0x9A, 0x1B]).unwrap(), (0x1A1B, 2));
    assert_eq!(read_two_byte_unsigned(&[0x7F]).unwrap(), (0x7F, 1));
    assert_eq!(read_two_byte_signed(&[0xDA, 0x1B]).unwrap(), (-0x1A1B, 2));
    assert_eq!(read_two_byte_signed(&[0x42]).unwrap(), (-2, 1));
    assert_eq!(
        read_four_byte_unsigned(&[0x9A, 0x1B, 0x1C]).unwrap(),
        (0x001A_1B1C, 3)
    );
    // DERIVED: the other widths.
    assert_eq!(read_four_byte_unsigned(&[0x05]).unwrap(), (5, 1));
    assert_eq!(read_four_byte_unsigned(&[0x40, 0xDC]).unwrap(), (0xDC, 2));
    assert_eq!(
        read_four_byte_unsigned(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap(),
        (0x3FFF_FFFF, 4)
    );
    assert_eq!(read_two_byte_unsigned(&[0x80]), Err(Error::Truncated));
    assert_eq!(
        read_four_byte_unsigned(&[0xC0, 1, 2]),
        Err(Error::Truncated)
    );
}

#[test]
fn dst_blt_example() {
    // SPEC 4.1.1.
    let b = hex("09 00 0c 48 00 37 01");
    let mut d = OrderDecoder::new();
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!((bounds, n), (None, 7));
    let PrimaryOrder::DstBlt(x) = o else { panic!() };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop),
        (0, 0, 72, 311, 0)
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn multi_dst_blt_example() {
    // SPEC 4.1.2.
    let b =
        hex("09 0f 7f 12 01 2d 01 a0 00 0c 00 55 02 0d 00 04 81 12 81 2d 80 58 0c 80 60 80 40 0c");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::MultiDstBlt(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop, x.delta_entries),
        (274, 301, 160, 12, 0x55, 2)
    );
    // Rectangle 2 has its top flagged zero; its width is not cumulative.
    assert_eq!(
        x.rects().unwrap(),
        [rect(274, 301, 88, 12), rect(370, 301, 64, 12)]
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn pat_blt_example() {
    // SPEC 4.1.3: two field-flag octets, a cached brush style, colours as three octets.
    let b = hex("09 01 7f 02 1a 00 c3 01 0d 00 0d 00 f0 ff ff 00 5b ef 00 81");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop),
        (26, 451, 13, 13, 0xf0)
    );
    assert_eq!(
        x.back,
        Color {
            red_or_index: 0xff,
            green: 0xff,
            blue: 0
        }
    );
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0x5b,
            green: 0xef,
            blue: 0
        }
    );
    assert_eq!(x.brush.style, 0x81);
    assert_eq!((x.brush.org_x, x.brush.hatch), (0, 0));
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn multi_pat_blt_example() {
    // SPEC 4.1.4: brush origins are signed octets; four rectangles, two with a zero left or top.
    let b = hex(
        "09 10 df 31 e4 00 b7 00 0e 02 c5 01 5a ff ff 00 ae b2 04 19 00 08 40 80 e4 80 b7 82 0e 1b 1b 81 \
         07 32 81 39 80 d5 32 fe c7 32 82 0e 81 78",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::MultiPatBlt(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop),
        (228, 183, 526, 453, 0x5a)
    );
    assert_eq!(x.back, Color::default());
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0xff,
            green: 0xff,
            blue: 0
        }
    );
    assert_eq!((x.brush.org_x, x.brush.org_y), (-82, -78));
    assert_eq!(
        x.rects().unwrap(),
        [
            rect(228, 183, 526, 27),
            rect(228, 210, 263, 50),
            rect(541, 210, 213, 50),
            rect(228, 260, 526, 376)
        ]
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn opaque_rect_and_multi_opaque_rect_examples() {
    // SPEC 4.1.5. The annotation says fields 3-6 are present (flags 0x3c: width, height, red, green) yet
    // lists red 0x74 and blue 0x06; the dump has 0x73 0x02 0x06 after the height. Read by its flags the
    // order ends after green and the last octet is left over; with the flag byte corrected to 0x7c
    // (field 7, blue, present) it consumes all ten octets.
    let b = hex("09 0a 3c 00 04 00 03 73 02 06");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, 9);
    let PrimaryOrder::OpaqueRect(x) = o else {
        panic!()
    };
    assert_eq!((x.width, x.height), (1024, 768));
    assert_eq!(
        x.color,
        Color {
            red_or_index: 0x73,
            green: 0x02,
            blue: 0
        }
    );
    let b = hex("09 0a 7c 00 04 00 03 73 02 06");
    let (_, o, n) = primary(&mut OrderDecoder::new(), &b);
    assert_eq!(n, 10);
    let PrimaryOrder::OpaqueRect(x) = o else {
        panic!()
    };
    assert_eq!(
        x.color,
        Color {
            red_or_index: 0x73,
            green: 0x02,
            blue: 0x06
        }
    );

    // SPEC 4.1.6: the colour is three separate fields; blue is absent and stays zero.
    let b = hex(
        "09 12 bf 01 87 01 1c 01 f1 00 12 00 5c ef 04 16 00 08 40 81 87 81 1c 80 f1 01 01 01 10 80 f0 01 \
         10 ff 10 10 80 f1 01",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::MultiOpaqueRect(x) = o else {
        panic!()
    };
    assert_eq!((x.left, x.top, x.width, x.height), (391, 284, 241, 18));
    assert_eq!(
        x.color,
        Color {
            red_or_index: 0x5c,
            green: 0xef,
            blue: 0
        }
    );
    assert_eq!(
        x.rects().unwrap(),
        [
            rect(391, 284, 241, 1),
            rect(391, 285, 1, 16),
            rect(631, 285, 1, 16),
            rect(391, 301, 241, 1)
        ]
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn scr_blt_and_multi_scr_blt_examples() {
    // SPEC 4.1.7.
    let b = hex("09 02 7d 07 00 a1 01 f1 00 cc 2f 01 8e");
    // The dump ends at 0x8e where the annotation prints "8e 00" for nYSrc: the page's dump is one octet
    // short, so the dump as printed is truncated and with the missing octet restored it decodes.
    assert_eq!(OrderDecoder::new().decode_order(&b), Err(Error::Truncated));
    let b = hex("09 02 7d 07 00 a1 01 f1 00 cc 2f 01 8e 00");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::ScrBlt(x) = o else { panic!() };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop, x.x_src, x.y_src),
        (7, 0, 417, 241, 0xcc, 303, 142)
    );

    // SPEC 4.1.8: sixteen rectangles, zeroBits all clear, one-octet deltas with -1 as 0x7f.
    let b = hex(
        "09 11 ff 01 2d 03 4e 01 10 00 10 00 cc 2d 03 05 01 10 4a 00 00 00 00 00 00 00 00 00 83 2d 81 5d \
         10 01 01 7f 0f 01 01 7f 0e 01 01 7f 0d 01 01 7f 0c 01 01 7f 0b 01 01 7f 0a 01 01 7f 09 01 01 7f \
         08 01 01 7f 07 01 01 7f 06 01 01 7f 05 01 01 7f 04 01 01 7f 03 01 01 7f 02 01 01 7f 01 01",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::MultiScrBlt(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.x_src, x.y_src),
        (813, 334, 16, 16, 813, 261)
    );
    let r = x.rects().unwrap();
    assert_eq!(r.len(), 16);
    assert_eq!(r[0], rect(813, 349, 16, 1));
    assert_eq!(r[1], rect(814, 348, 15, 1));
    assert_eq!(r[15], rect(828, 334, 1, 1));
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn mem_blt_example_with_a_zero_field_byte() {
    // SPEC 4.1.9: control 0x49 carries TS_ZERO_FIELD_BYTE_BIT0, so one of the two flag octets is absent.
    let b = hex("49 0d 97 ff 00 02 00 06 01 15 00 15 00");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::MemBlt(x) = o else { panic!() };
    assert_eq!(x.cache_id, 0x00ff); // colour table 0, cache id 0xff (TS_BITMAPCACHE_SCREEN_ID)
    assert_eq!((x.left, x.top, x.width, x.height), (2, 262, 0, 21));
    assert_eq!((x.rop, x.x_src, x.y_src, x.cache_index), (0, 0, 21, 0));
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn mem3_blt_example_with_three_flag_octets() {
    // SPEC 4.1.10 (the dump runs on into the next order; these are the order's own 22 octets).
    let b = hex("49 0e 3f 8e 01 00 3c 01 1f 01 40 00 0c 00 b8 ff ff 00 3b 1e ff 7f");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, 22);
    let PrimaryOrder::Mem3Blt(x) = o else {
        panic!()
    };
    assert_eq!(x.cache_id, 1);
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop),
        (316, 287, 64, 12, 0xb8)
    );
    assert_eq!(x.back, Color::default());
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0xff,
            green: 0xff,
            blue: 0
        }
    );
    assert_eq!((x.brush.org_x, x.brush.org_y, x.brush.style), (59, 30, 0));
    assert_eq!(x.cache_index, 0x7fff);
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn line_to_example_with_delta_coordinates_and_bounds() {
    // SPEC 4.1.11 quotes the history: nXStart 0x33a, nYStart 0x15e, nXEnd 0x33d, nYEnd 0x15b and the
    // last bounds top 0xe7, bottom 0xf3. DERIVED priming sets that history with absolute fields.
    let mut d = OrderDecoder::new();
    let prime = hex("0d 09 1e 00 0f 01 00 e7 00 02 00 f3 00 3a 03 5e 01 3d 03 5b 01");
    let (_, _, n) = primary(&mut d, &prime);
    assert_eq!(n, prime.len());
    let b = hex("1d 09 1e 02 a5 3d 03 1a 4a 03 1b 03 b1 0e a6 5b ef 00");
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 829,
            top: 257,
            right: 842,
            bottom: 270
        })
    );
    let PrimaryOrder::LineTo(x) = o else { panic!() };
    assert_eq!(
        (x.x_start, x.y_start, x.x_end, x.y_end),
        (829, 271, 843, 257)
    );
    assert_eq!(
        x.pen_color,
        Color {
            red_or_index: 0x5b,
            green: 0xef,
            blue: 0
        }
    );
    assert_eq!(d.bounds(), bounds.unwrap());
    let mut d0 = OrderDecoder::new();
    primary(&mut d0, &prime);
    prefixes_fail(&d0, &b);
}

#[test]
fn save_bitmap_example() {
    // SPEC 4.1.12.
    let b = hex("19 0b 1b 74 45 00 00 79 70 10");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::SaveBitmap(x) = o else {
        panic!()
    };
    assert_eq!(x.saved_bitmap_position, 0x4574);
    assert_eq!(
        (x.left, x.top, x.right, x.bottom, x.operation),
        (121, 0, 112, 16, 0)
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn glyph_index_examples() {
    // SPEC 4.1.13.1: BkRight is a plain 16-bit field even though TS_DELTA_COORDINATES is set.
    let b = hex(
        "19 1b 00 01 20 6a 02 27 38 00 39 07 3a 06 3b 07 3c 06 3d 06 18 04 1f 06 17 02 14 04 1b 06 19 06 \
         45 05 18 06 1f 06 1f 02 14 02 46 06 ff 15 24",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::GlyphIndex(x) = o else {
        panic!()
    };
    assert_eq!(x.bk_right, 618);
    assert_eq!(x.variable_bytes.len(), 39);
    assert_eq!(&x.variable_bytes[..4], [0x38, 0x00, 0x39, 0x07]);
    assert_eq!(&x.variable_bytes[36..], [0xff, 0x15, 0x24]);
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.1.13.2.
    let b = hex(
        "19 1b e8 3f 38 00 ff ff ff 0c 02 6e 01 4d 02 7b 01 09 02 6e 01 f6 02 7b 01 0c 02 79 01 03 fe 04 00",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::GlyphIndex(x) = o else {
        panic!()
    };
    assert_eq!(x.op_redundant, 0);
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0xff,
            green: 0xff,
            blue: 0xff
        }
    );
    assert_eq!(
        (x.bk_left, x.bk_top, x.bk_right, x.bk_bottom),
        (524, 366, 589, 379)
    );
    assert_eq!(
        (x.op_left, x.op_top, x.op_right, x.op_bottom),
        (521, 366, 758, 379)
    );
    assert_eq!((x.x, x.y), (524, 377));
    assert_eq!(x.variable_bytes, [0xfe, 0x04, 0x00]);
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn fast_index_examples() {
    // SPEC 4.1.14.1: fDrawing octets are ulCharInc then flAccel; X = -32768 means "same as BkLeft".
    let b = hex(
        "09 13 ff 70 07 00 03 ff ff 00 74 3b 00 0e 00 71 00 42 00 7e 00 00 80 7c 00 15 00 00 01 06 02 04 \
         03 08 05 09 06 06 06 06 07 06 08 02 ff 00 12",
    );
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::FastIndex(x) = o else {
        panic!()
    };
    assert_eq!((x.cache_id, x.f_drawing), (7, 0x0300));
    assert_eq!(
        x.back,
        Color {
            red_or_index: 0xff,
            green: 0xff,
            blue: 0
        }
    );
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0x74,
            green: 0x3b,
            blue: 0
        }
    );
    assert_eq!(
        (x.bk_left, x.bk_top, x.bk_right, x.bk_bottom),
        (14, 113, 66, 126)
    );
    assert_eq!((x.x, x.y), (i16::MIN, 124));
    assert_eq!(x.origin(), (14, 124));
    assert_eq!(x.variable_bytes.len(), 21);
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.1.14.2 quotes BkTop 0x159, BkRight 0x161, BkBottom 0x166, Y 0x164 as history.
    // DERIVED priming sets them (fields 6, 7, 8 and 14, absolute).
    let mut d = OrderDecoder::new();
    let prime = hex("09 13 e0 20 59 01 61 01 66 01 64 01");
    primary(&mut d, &prime);
    let b = hex("19 13 e0 60 e2 d5 e2 e2 03 fe 1c 00");
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::FastIndex(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.bk_top, x.bk_right, x.bk_bottom, x.y),
        (315, 310, 328, 326)
    );
    assert_eq!(x.variable_bytes, [0xfe, 0x1c, 0x00]);
}

#[test]
fn fast_glyph_example_with_bounds_and_opaque_rect_flags() {
    // SPEC 4.1.15 (the annotation prints the control byte 0x0d as 0x80|0x04|0x01; the bits are 0x08|0x04|0x01).
    let b = hex(
        "0d 18 fb 7e 0f 8b 00 b1 00 2c 04 bd 00 06 00 03 ff ff 00 8b 00 b1 00 93 00 be 00 0d 00 fe 7f 00 \
         80 00 80 bb 00 13 00 01 4a 06 0a 80 80 80 b8 c4 84 84 84 84 84 00 00 68 00",
    );
    let mut d = OrderDecoder::new();
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 139,
            top: 177,
            right: 1068,
            bottom: 189
        })
    );
    let PrimaryOrder::FastGlyph(x) = o else {
        panic!()
    };
    assert_eq!((x.cache_id, x.f_drawing), (6, 0x0300));
    assert_eq!(x.back, Color::default());
    assert_eq!(
        (x.op_top, x.op_right, x.op_bottom),
        (0x0d, 0x7ffe, i16::MIN)
    );
    assert_eq!(x.opaque_rect(), (139, 177, 32766, 190));
    assert_eq!(x.origin(), (139, 187));
    let FastGlyphData::Glyph { glyph, unicode } = x.fast_glyph_data().unwrap() else {
        panic!()
    };
    assert_eq!(
        (glyph.cache_index, glyph.x, glyph.y, glyph.cx, glyph.cy),
        (0, 1, -10, 6, 10)
    );
    assert_eq!(glyph.aj, hex("80 80 80 b8 c4 84 84 84 84 84 00 00"));
    assert_eq!(unicode, 0x68);
    prefixes_fail(&OrderDecoder::new(), &b);
}

const POLYGON_SC: &str = "0d 14 7f 43 ae 00 b2 00 5c 36 02 0d 03 0d 01 20 ba 00 36 d0 00 00 00 00 00 00 00 00 00 00 00 00 \
    00 00 80 c0 76 80 b5 4a 80 9f ff a1 80 81 ff 7d 80 5d ff 5f 33 ff 4c 08 ff 3f 5c ff 3e ff b1 ff 46 ff 8a \
    ff 59 ff 6b ff 73 ff 52 ff 96 ff 42 ff be ff 3e 69 ff 41 15 ff 51 80 40 ff 68 80 69 ff 87 80 8b ff ad 80 \
    a7 58 80 b9 03 80 c2 2f 80 c1 80 59 80 b5 80 7e 80 a1 80 9d 80 85 80 b1 80 60 80 c0 38 80 c3 0c 80 bb 60 \
    80 ab ff b5 80 91 ff 8e 80 70 ff 6e 80 49 ff 54 1e ff 44 71 ff 3d 46 ff 41 ff 9d ff 4f ff 7a ff 65 ff 5d \
    ff 83 ff 49 ff aa ff 3f 53 ff 3e 7f ff 49 2b ff 5b 80 55 ff 76 80 7b ff 9a 80 99 41 80 b1 6e 80 bf 19 80 \
    c3 80 45 80 bc 80 6c 80 ad 80 8e 80 94 80 a8 80 73 81 7d 80 6f";

#[test]
fn polygon_sc_example_decodes_all_fifty_four_points() {
    // SPEC 4.1.16: the right bound is a delta from 0x2f3, so DERIVED priming sets the history.
    let mut d = OrderDecoder::new();
    prime_bounds(&mut d, 0, 0, 0x2f3, 0);
    let b = hex(POLYGON_SC);
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 174,
            top: 178,
            right: 847,
            bottom: 0
        })
    );
    let PrimaryOrder::PolygonSc(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.x_start, x.y_start, x.rop2, x.fill_mode),
        (566, 781, 0x0d, 1)
    );
    assert_eq!(
        x.brush_color,
        Color {
            red_or_index: 0x20,
            green: 0xba,
            blue: 0
        }
    );
    assert_eq!((x.num_delta_entries, x.coded_delta_list.len()), (54, 208));
    let p = x.points().unwrap();
    assert_eq!(p.len(), 54);
    // "Actual point" lines of the annotation.
    assert_eq!(p[0], (758, 771));
    assert_eq!(p[6], (1379, -43));
    assert_eq!(p[16], (-79, -736));
    assert_eq!(p[52], (185, 670));
    assert_eq!(p[53], (566, 781));
    let mut d0 = OrderDecoder::new();
    prime_bounds(&mut d0, 0, 0, 0x2f3, 0);
    prefixes_fail(&d0, &b);
}

#[test]
fn polygon_cb_example() {
    // SPEC 4.1.17: zeroBits 0x88 flags the X deltas of points 1 and 3.
    let b = hex("09 15 ef 1b ea 00 46 01 0d 01 08 00 00 04 03 81 08 03 05 88 09 26 09 77");
    let mut d = OrderDecoder::new();
    let (_, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    let PrimaryOrder::PolygonCb(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.x_start, x.y_start, x.rop2, x.fill_mode),
        (234, 326, 0x0d, 1)
    );
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 8,
            green: 0,
            blue: 0
        }
    );
    assert_eq!(
        (x.brush.org_x, x.brush.org_y, x.brush.style, x.brush.hatch),
        (4, 3, 0x81, 8)
    );
    assert_eq!(x.points().unwrap(), [(234, 335), (272, 344), (272, 335)]);
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn polyline_example_reuses_the_previous_bounds() {
    // SPEC 4.1.18: TS_BOUNDS | TS_ZERO_BOUNDS_DELTAS. DERIVED priming sets the bounds in force.
    let mut d = OrderDecoder::new();
    prime_bounds(&mut d, 1, 2, 3, 4);
    let b = hex(
        "2d 16 73 f8 01 b8 02 00 c0 00 20 6c 00 00 00 00 00 04 00 00 ff 7e 76 ff 41 6c ff 24 62 ff 2b 59 \
         ff 55 51 ff 9c 49 73 43 80 4d ff be 80 99 ff ba 80 cd ff b7 80 de ff b6 80 ca ff b6 80 96 ff b7 \
         80 48 ff ba 6f ff be ff 97 43 ff 52 4a ff 2b 51 ff 24 59 ff 44 63 ff 81 6c 56 76 2f 80 82 0a 80 \
         bf 14 80 dd 1e 80 d4 27 80 ab 2f 80 64 37 0d 3d ff b3 80 42 ff 67 80 46",
    );
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4
        })
    );
    let PrimaryOrder::Polyline(x) = o else {
        panic!()
    };
    assert_eq!((x.x_start, x.y_start), (504, 696));
    assert_eq!(
        x.pen_color,
        Color {
            red_or_index: 0,
            green: 0xc0,
            blue: 0
        }
    );
    let p = x.points().unwrap();
    assert_eq!(p.len(), 32);
    assert_eq!(p[0], (374, 686));
    // Point 23 has its Y zero bit set.
    assert_eq!((p[21], p[22]), ((-539, -392), (-492, -392)));
    assert_eq!(p[31], (316, 6));
}

#[test]
fn ellipse_examples() {
    // SPEC 4.1.19: bounds left and bottom absolute, top a delta from 0x14c (DERIVED priming).
    let mut d = OrderDecoder::new();
    prime_bounds(&mut d, 0, 0x14c, 0x400, 0);
    let b = hex("0d 19 7f 29 ca 00 fb 3c 02 ca 00 47 01 eb 03 3c 02 0d 02 c0 21 00");
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 202,
            top: 327,
            right: 0x400,
            bottom: 572
        })
    );
    let PrimaryOrder::EllipseSc(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.left, x.top, x.right, x.bottom, x.rop2, x.fill_mode),
        (202, 327, 1003, 572, 0x0d, 2)
    );
    assert_eq!(
        x.color,
        Color {
            red_or_index: 0xc0,
            green: 0x21,
            blue: 0
        }
    );

    // SPEC 4.1.20: three delta bounds from (0x2e, 0x89, ?, 0xad) (DERIVED priming).
    let mut d = OrderDecoder::new();
    prime_bounds(&mut d, 0x2e, 0x89, 0x500, 0xad);
    let b = hex("0d 1a ff 0c b0 03 b9 c9 09 00 8e fe 10 01 5e 02 0d 01 ff ff 00 60 30 00 02 05");
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 49,
            top: 66,
            right: 0x500,
            bottom: 118
        })
    );
    let PrimaryOrder::EllipseCb(x) = o else {
        panic!()
    };
    assert_eq!((x.left, x.top, x.right, x.bottom), (9, -370, 272, 606));
    assert_eq!((x.rop2, x.fill_mode), (0x0d, 1));
    assert_eq!(
        x.fore,
        Color {
            red_or_index: 0x60,
            green: 0x30,
            blue: 0
        }
    );
    assert_eq!((x.brush.style, x.brush.hatch), (2, 5));
}

#[test]
fn nine_grid_examples() {
    // SPEC 4.1.21 quotes srcRight 0x26, srcBottom 0x28, last bottom bound 0x11e (DERIVED priming).
    // The annotation prints the left bound as 0x0393 = 925 for the octets 39 03 (0x0339 = 825) and
    // the bottom as 0x9b = 155 for 0x11e + 0x7d (= 0x19b = 411); the decoder follows the octets.
    let mut d = OrderDecoder::new();
    primary(
        &mut d,
        &hex("0d 07 0c 0f 00 00 00 00 00 00 1e 01 26 00 28 00"),
    );
    // The dump ends "fb f9 0d" with a one-octet bitmapId although the field is two octets: as printed it is
    // truncated; with the missing 00 restored it decodes.
    let printed = hex("1d 07 1c 87 39 03 86 00 4e 03 7d fb f9 0d");
    assert_eq!(d.clone().decode_order(&printed), Err(Error::Truncated));
    let b = hex("1d 07 1c 87 39 03 86 00 4e 03 7d fb f9 0d 00");
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 825,
            top: 134,
            right: 846,
            bottom: 411
        })
    );
    let PrimaryOrder::DrawNineGrid(x) = o else {
        panic!()
    };
    assert_eq!(
        (
            x.src_left,
            x.src_top,
            x.src_right,
            x.src_bottom,
            x.bitmap_id
        ),
        (0, 0, 33, 33, 13)
    );

    // SPEC 4.1.22 quotes srcRight 2, srcBottom 1 (DERIVED priming). The annotation prints the top bound
    // as 0xfec7 for the octets 7c fe, which are -388.
    let mut d = OrderDecoder::new();
    primary(&mut d, &hex("09 08 0c 02 00 01 00"));
    let b = hex("1d 08 7c 03 9b 00 7c fe 03 02 a4 00 01 05 00 40 80 9b 05 1a");
    let (bounds, o, n) = primary(&mut d, &b);
    assert_eq!(n, b.len());
    assert_eq!(
        bounds,
        Some(Bounds {
            left: 155,
            top: -388,
            right: 0,
            bottom: 0
        })
    );
    let PrimaryOrder::MultiDrawNineGrid(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.src_right, x.src_bottom, x.bitmap_id, x.delta_entries),
        (5, 3, 0xa4, 1)
    );
    assert_eq!(x.rects().unwrap(), [rect(155, 0, 5, 26)]);
}

#[test]
fn history_persists_between_orders() {
    // DERIVED. Two PatBlts: the second names only the width and relies on the first for the rest,
    // and carries no TS_TYPE_CHANGE, so the type is the previous one (control 0x41: one flag octet dropped).
    let mut d = OrderDecoder::new();
    primary(
        &mut d,
        &hex("09 01 7f 02 1a 00 c3 01 0d 00 0d 00 f0 ff ff 00 5b ef 00 81"),
    );
    assert_eq!(d.last_order_type(), 1);
    let (_, o, n) = primary(&mut d, &hex("41 04 20 00"));
    assert_eq!(n, 4);
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!(
        (x.left, x.top, x.width, x.height, x.rop),
        (26, 451, 32, 13, 0xf0)
    );
    assert_eq!(x.fore.red_or_index, 0x5b);
    // A different type in between does not disturb the PatBlt history.
    primary(&mut d, &hex("09 00 08 11 00"));
    assert_eq!(d.last_order_type(), 0);
    let (_, o, _) = primary(&mut d, &hex("49 01 02 05 00"));
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!((x.left, x.top, x.width), (26, 5, 32));
    // Delta coordinates accumulate on that history: +3 and -1 as one-octet deltas.
    let (_, o, _) = primary(&mut d, &hex("51 03 03 ff"));
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!((x.left, x.top, x.width), (29, 4, 32));
}

#[test]
fn bounds_encoding_rules() {
    // DERIVED. PatBlt left=100, top=200, then left += 3, top += -1 as one-octet deltas.
    let mut d = OrderDecoder::new();
    primary(&mut d, &hex("49 01 03 64 00 c8 00"));
    let (_, o, _) = primary(&mut d, &hex("51 03 03 ff"));
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!((x.left, x.top), (103, 199));
    // Bounds: where both the absolute and the delta flag are set for a component the delta wins
    // (left, 0x01 | 0x10); a component with neither flag is unchanged (right, bottom).
    let mut d = OrderDecoder::new();
    prime_bounds(&mut d, 10, 20, 30, 40);
    let (b, _, _) = primary(&mut d, &hex("05 00 31 05 fe"));
    assert_eq!(
        b,
        Some(Bounds {
            left: 15,
            top: 18,
            right: 30,
            bottom: 40
        })
    );
    // TS_BOUNDS absent: nothing is reported and the history is kept; TS_ZERO_BOUNDS_DELTAS alone is ignored.
    let (b, _, _) = primary(&mut d, &hex("21 00"));
    assert_eq!(b, None);
    assert_eq!(
        d.bounds(),
        Bounds {
            left: 15,
            top: 18,
            right: 30,
            bottom: 40
        }
    );
}

#[test]
fn malformed_primary_orders_are_rejected() {
    let mut d = OrderDecoder::new();
    // A control byte whose class bits are zero.
    assert_eq!(
        d.decode_order(&[0x00]),
        Err(Error::Invalid("drawing order class"))
    );
    assert_eq!(d.decode_order(&[]), Err(Error::Truncated));
    // An unassigned order type (0x03).
    assert!(matches!(
        d.decode_order(&[0x09, 0x03, 0x00]),
        Err(Error::Unsupported(_))
    ));
    // Three zero-field-byte flags on a one-octet-flag order.
    let mut d = OrderDecoder::new();
    assert_eq!(
        d.decode_order(&[0xC9, 0x00]),
        Err(Error::Invalid("zero field byte count"))
    );
    // More than 45 delta rectangles.
    let mut d = OrderDecoder::new();
    assert_eq!(
        d.decode_order(&hex("09 0f 60 2e 01 00 00")),
        Err(Error::Invalid("more than 45 delta rectangles"))
    );
    assert_eq!(
        decode_delta_rects(&[], 46),
        Err(Error::Invalid("more than 45 delta rectangles"))
    );
    // Delta list shorter than its zeroBits or its values, or longer than its count says.
    assert_eq!(decode_delta_rects(&[0x00], 4), Err(Error::Truncated));
    assert_eq!(
        decode_delta_rects(&[0x00, 1, 1, 1], 1),
        Err(Error::Truncated)
    );
    assert!(decode_delta_rects(&[0x00, 1, 1, 1, 1, 9], 1).is_err());
    assert_eq!(
        decode_delta_points(&[0x00, 0x80], 1, (0, 0)),
        Err(Error::Truncated)
    );
    assert!(decode_delta_points(&[0x00, 1, 1, 9], 1, (0, 0)).is_err());
    // DERIVED: all-zero deltas (every zero bit set) need no values.
    assert_eq!(
        decode_delta_points(&[0xFF], 4, (5, 6)).unwrap(),
        [(5, 6); 4]
    );
}

#[test]
fn cache_bitmap_revision_1_example() {
    // SPEC 4.2.1.
    let b = hex("03 03 00 00 04 02 00 00 10 01 08 01 00 00 00 10");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 16);
    let Order::CacheBitmapV1(x) = o else { panic!() };
    assert!(x.compressed);
    assert_eq!(
        (
            x.cache_id,
            x.width,
            x.height,
            x.bits_per_pixel,
            x.cache_index
        ),
        (0, 16, 1, 8, 0)
    );
    assert_eq!((x.compr_hdr, x.data), (None, vec![0x10]));
    prefixes_fail(&OrderDecoder::new(), &b);
    // bitmapLength must match what is left.
    let mut bad = b.clone();
    bad[11] = 2;
    assert!(OrderDecoder::new().decode_order(&bad).is_err());
}

#[test]
fn cache_bitmap_revision_2_example() {
    // SPEC 4.2.2: the header and the first five body octets are the dump's; the 220 data octets are
    // DERIVED filler (the compressed stream is opaque here). orderLength 0xda + 13 = 231 total.
    let mut b = hex("03 da 00 a1 0c 05 20 40 dc ff ff");
    b.extend(std::iter::repeat_n(0xAB, 220));
    assert_eq!(b.len(), 231);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 231);
    let Order::CacheBitmapV2(x) = o else { panic!() };
    assert!(x.compressed);
    // extraFlags 0x0ca1: cacheId 1, bitsPerPixelId 4 (16 bpp), flags 0x19.
    assert_eq!((x.cache_id, x.bits_per_pixel_id, x.flags), (1, 4, 0x19));
    assert_eq!(
        (x.width, x.height, x.cache_index, x.persistent_key),
        (32, 32, 0x7fff, None)
    );
    assert_eq!((x.compr_hdr, x.data.len()), (None, 220));
    prefixes_fail(&OrderDecoder::new(), &b);

    // DERIVED: persistent key, explicit height, compression header present (flags 0x02).
    let mut b = hex("03 00 00 00 01 05");
    let mut body = hex("78 56 34 12 f0 de bc 9a 05 06 09 03");
    body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    b.extend_from_slice(&body);
    let len = i16::try_from(b.len() - 13).unwrap();
    b[1..3].copy_from_slice(&len.to_le_bytes());
    let (o, _) = OrderDecoder::new().decode_order(&b).unwrap();
    let Order::CacheBitmapV2(x) = o else { panic!() };
    assert_eq!(x.persistent_key, Some((0x1234_5678, 0x9abc_def0)));
    assert_eq!((x.width, x.height, x.cache_index), (5, 6, 3));
    assert_eq!(x.compr_hdr, Some([1, 2, 3, 4, 5, 6, 7, 8]));
    assert_eq!(x.data, [9]);
}

#[test]
fn cache_color_table_example() {
    // SPEC 4.2.3: header and the first four colours are the dump's; the other 252 entries are DERIVED filler.
    let mut b = hex("03 fc 03 00 00 01 00 00 01 00 00 00 00 00 00 80 00 00 80 00 00 00 80 80 00");
    b.extend(std::iter::repeat_n(0x11, 252 * 4));
    assert_eq!(b.len(), 1033);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 1033);
    let Order::CacheColorTable(x) = o else {
        panic!()
    };
    assert_eq!((x.cache_index, x.colors.len()), (0, 256));
    // TS_COLOR_QUAD is blue, green, red: the dump's second entry (00 00 80 00) is red 0x80.
    assert_eq!(
        (x.colors[1].blue, x.colors[1].green, x.colors[1].red),
        (0, 0, 0x80)
    );
    assert_eq!(
        (x.colors[2].blue, x.colors[2].green, x.colors[2].red),
        (0, 0x80, 0)
    );
    prefixes_fail(&OrderDecoder::new(), &b);
    // A count other than 256 and a cache index above 5 are refused.
    let mut bad = b.clone();
    bad[8] = 0;
    assert!(OrderDecoder::new().decode_order(&bad).is_err());
    let mut bad = b;
    bad[6] = 6;
    assert!(OrderDecoder::new().decode_order(&bad).is_err());
}

#[test]
fn cache_glyph_examples() {
    // SPEC 4.2.4 (Revision 1, three glyphs, Unicode string "LgO").
    let b = hex(
        "03 37 00 10 00 03 07 03 31 00 00 00 f8 ff 05 00 08 00 c0 c0 c0 c0 c0 c0 c0 f8 32 00 00 00 fa ff \
         06 00 08 00 7c cc cc cc cc 7c 0c 78 33 00 00 00 f8 ff 07 00 08 00 7c c6 c6 c6 c6 c6 c6 7c 4c 00 \
         67 00 4f 00",
    );
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 68);
    let Order::CacheGlyphV1(x) = o else { panic!() };
    assert_eq!((x.cache_id, x.glyphs.len(), x.extra_flags), (7, 3, 0x0010));
    assert_eq!(
        (
            x.glyphs[0].cache_index,
            x.glyphs[0].y,
            x.glyphs[0].cx,
            x.glyphs[0].cy
        ),
        (49, -8, 5, 8)
    );
    assert_eq!(x.glyphs[0].aj, hex("c0 c0 c0 c0 c0 c0 c0 f8"));
    assert_eq!(x.glyphs[1].aj, hex("7c cc cc cc cc 7c 0c 78"));
    assert_eq!(x.unicode, Some(vec![0x4c, 0x67, 0x4f]));
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.2.5 (Revision 2: one 3x3 glyph padded to four octets, then the Unicode quote mark).
    let b = hex("03 04 00 37 01 03 34 00 49 03 03 a0 a0 a0 00 22 00");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 17);
    let Order::CacheGlyphV2(x) = o else { panic!() };
    assert_eq!(
        (x.cache_id, x.glyphs.len(), x.unicode.clone()),
        (7, 1, Some(vec![0x22]))
    );
    let g = &x.glyphs[0];
    assert_eq!((g.cache_index, g.x, g.y, g.cx, g.cy), (0x34, 0, -9, 3, 3));
    assert_eq!(g.aj, [0xa0, 0xa0, 0xa0, 0x00]);
    prefixes_fail(&OrderDecoder::new(), &b);

    // DERIVED: Revision 1 without the string, and with a string of the wrong length.
    let mut b =
        hex("03 00 00 00 00 03 01 01 05 00 00 00 00 00 08 00 08 00 ff ff ff ff ff ff ff ff");
    let len = i16::try_from(b.len() - 13).unwrap();
    b[1..3].copy_from_slice(&len.to_le_bytes());
    let (o, _) = OrderDecoder::new().decode_order(&b).unwrap();
    assert!(matches!(
        o,
        Order::CacheGlyphV1(CacheGlyphV1 { unicode: None, .. })
    ));
    b.push(0);
    let len = i16::try_from(b.len() - 13).unwrap();
    b[1..3].copy_from_slice(&len.to_le_bytes());
    assert!(OrderDecoder::new().decode_order(&b).is_err());
}

#[test]
fn cache_brush_example() {
    // SPEC 4.2.6.
    let b = hex("03 07 00 00 00 07 00 01 08 08 81 08 aa 55 aa 55 aa 55 aa 55");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 20);
    let Order::CacheBrush(x) = o else { panic!() };
    assert_eq!(
        (x.cache_entry, x.bitmap_format, x.cx, x.cy, x.style),
        (0, 1, 8, 8, 0x81)
    );
    assert_eq!(x.brush_data, hex("aa 55 aa 55 aa 55 aa 55"));
    prefixes_fail(&OrderDecoder::new(), &b);
    let mut bad = b.clone();
    bad[7] = 2; // iBitmapFormat 2 is not in the table
    assert!(OrderDecoder::new().decode_order(&bad).is_err());
    let mut bad = b;
    bad[6] = 64; // cacheEntry above 63
    assert!(OrderDecoder::new().decode_order(&bad).is_err());
}

#[test]
fn secondary_framing_rules() {
    // DERIVED: an unknown secondary type is skipped by length and its body kept.
    let b = hex("03 01 00 34 12 06 aa bb 99 99 99 99 99 99 99 99");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 14);
    assert_eq!(
        o,
        Order::SecondaryUnknown {
            order_type: 6,
            extra_flags: 0x1234,
            body: hex("aa bb 99 99 99 99 99 99")
        }
    );
    // Revision 3: header-level fields typed, the extended bitmap data opaque.
    let mut b = hex("03 00 00 a1 0c 08 03 00 11 11 11 11 22 22 22 22 de ad");
    let len = i16::try_from(b.len() - 13).unwrap();
    b[1..3].copy_from_slice(&len.to_le_bytes());
    let (o, _) = OrderDecoder::new().decode_order(&b).unwrap();
    let Order::CacheBitmapV3(x) = o else { panic!() };
    assert_eq!(
        (x.cache_id, x.bits_per_pixel_id, x.flags, x.cache_index),
        (1, 4, 0x19, 3)
    );
    assert_eq!(
        (x.key1, x.key2, x.bitmap_data),
        (0x1111_1111, 0x2222_2222, vec![0xde, 0xad])
    );
    // A length that claims more than is there, or less than the header, is refused.
    assert_eq!(
        OrderDecoder::new().decode_order(&hex("03 ff 7f 00 00 01")),
        Err(Error::Truncated)
    );
    assert!(
        OrderDecoder::new()
            .decode_order(&hex("03 f0 ff 00 00 01 00 00"))
            .is_err()
    );
    assert_eq!(
        OrderDecoder::new().decode_order(&hex("03 00")),
        Err(Error::Truncated)
    );
}

#[test]
fn alternate_secondary_examples() {
    // SPEC 4.3.1: id 0 with the delete list present, one index.
    let b = hex("06 00 80 60 01 10 00 01 00 02 00");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 11);
    let Order::CreateOffscreenBitmap(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.offscreen_bitmap_id, x.cx, x.cy, x.delete_list),
        (0, 352, 16, Some(vec![2]))
    );
    prefixes_fail(&OrderDecoder::new(), &b);
    // A count that outruns the data is refused before anything is allocated.
    assert_eq!(
        OrderDecoder::new().decode_order(&hex("06 00 80 60 01 10 00 ff ff 02 00")),
        Err(Error::Truncated)
    );
    // SPEC 4.3.2.
    let b = hex("02 ff ff");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!((o, n), (Order::SwitchSurface { bitmap_id: 0xFFFF }, 3));
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn alternate_secondary_orders_without_spec_vectors() {
    // DERIVED from the field layouts of 2.2.2.2.1.3.3 to 2.2.2.2.1.3.7; the section 4.3.3 to 4.3.11
    // annotated dumps were not read.
    let mut d = OrderDecoder::new();
    // Frame marker: control 0x0d << 2 | 2 = 0x36.
    assert_eq!(
        d.decode_order(&hex("36 01 00 00 00")).unwrap(),
        (Order::FrameMarker { action: 1 }, 5)
    );
    // Create NineGrid Bitmap (0x04 << 2 | 2 = 0x12).
    let b = hex("12 20 05 00 40 00 30 00 05 00 00 00 08 00 07 00 02 00 03 00 ff 00 00 00");
    let (o, n) = d.decode_order(&b).unwrap();
    assert_eq!(n, 24);
    let Order::CreateNineGridBitmap(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.bitmap_bpp, x.bitmap_id, x.cx, x.cy, x.fl_flags),
        (32, 5, 64, 48, 5)
    );
    assert_eq!(
        (x.left_width, x.right_width, x.top_height, x.bottom_height),
        (8, 7, 2, 3)
    );
    assert_eq!(x.cr_transparent, 0xff);
    // Stream Bitmap First, revision 2 size field (0x02 << 2 | 2 = 0x0a), single block marked END.
    let b = hex("0a 05 20 01 00 10 00 08 00 03 00 00 00 03 00 aa bb cc");
    let (o, n) = d.decode_order(&b).unwrap();
    assert_eq!(n, b.len());
    let Order::StreamBitmapFirst(x) = o else {
        panic!()
    };
    assert_eq!(
        (
            x.bitmap_flags,
            x.bitmap_type,
            x.width,
            x.height,
            x.bitmap_size
        ),
        (5, 1, 16, 8, 3)
    );
    assert_eq!(x.block, [0xaa, 0xbb, 0xcc]);
    // END set but the block is smaller than the bitmap size.
    assert!(
        d.decode_order(&hex(
            "0a 05 20 01 00 10 00 08 00 04 00 00 00 03 00 aa bb cc"
        ))
        .is_err()
    );
    // Stream Bitmap Next (0x03 << 2 | 2 = 0x0e).
    let (o, _) = d.decode_order(&hex("0e 01 01 00 02 00 aa bb")).unwrap();
    assert_eq!(
        o,
        Order::StreamBitmapNext(rdpkit::orders::StreamBitmapNext {
            bitmap_flags: 1,
            bitmap_type: 1,
            block: vec![0xaa, 0xbb]
        })
    );
    // GDI+ First (0x05 << 2 | 2 = 0x16) and Next (0x06 << 2 | 2 = 0x1a), cache First (0x08 << 2 | 2 = 0x22).
    let (o, _) = d
        .decode_order(&hex("16 00 02 00 0a 00 00 00 14 00 00 00 de ad"))
        .unwrap();
    let Order::GdiPlusDraw(x) = o else { panic!() };
    assert_eq!(
        (x.order_type, x.total_size, x.total_emf_size, x.emf_records),
        (5, Some(10), Some(20), vec![0xde, 0xad])
    );
    let (o, _) = d.decode_order(&hex("1a 00 01 00 de")).unwrap();
    let Order::GdiPlusDraw(x) = o else { panic!() };
    assert_eq!((x.order_type, x.total_size), (6, None));
    let (o, _) = d
        .decode_order(&hex("22 01 04 00 07 00 01 00 09 00 00 00 de"))
        .unwrap();
    let Order::GdiPlusCache(x) = o else { panic!() };
    assert_eq!(
        (x.flags, x.cache_type, x.cache_index, x.total_size),
        (1, 4, 7, Some(9))
    );
    // Windowing (0x0b) and desktop composition (0x0c) orders are in other documents.
    assert!(matches!(
        d.decode_order(&[0x2e, 0, 0]),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        d.decode_order(&[0x32, 0, 0]),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn orders_update_framing() {
    // DERIVED: two SPEC orders (4.1.1 DstBlt, 4.1.5 OpaqueRect) in each wrapper.
    let orders = [
        hex("09 00 0c 48 00 37 01"),
        hex("09 0a 7c 00 04 00 03 73 02 06"),
    ]
    .concat();
    let mut fast = vec![0x02, 0x00];
    fast.extend_from_slice(&orders);
    let v = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    assert_eq!(v.len(), 2);
    assert!(matches!(
        &v[1],
        Order::Primary {
            order: PrimaryOrder::OpaqueRect(_),
            ..
        }
    ));

    // Slow path: updateType 0, arbitrary pad octets, numberOrders, pad.
    let mut slow = hex("00 00 ee ee 02 00 dd dd");
    slow.extend_from_slice(&orders);
    assert_eq!(
        OrderDecoder::new().decode_slow_path_update(&slow).unwrap(),
        v
    );
    slow[0] = 1; // UPDATETYPE_BITMAP is not an orders update
    assert!(OrderDecoder::new().decode_slow_path_update(&slow).is_err());

    // Count larger than the octets that follow is refused up front; so is trailing data.
    assert_eq!(
        OrderDecoder::new().decode_fast_path_update(&hex("ff ff 09 00 0c 48 00 37 01")),
        Err(Error::Invalid("order count exceeds data"))
    );
    let mut extra = fast.clone();
    extra.push(0);
    assert!(OrderDecoder::new().decode_fast_path_update(&extra).is_err());
    fast[0] = 3;
    assert!(OrderDecoder::new().decode_fast_path_update(&fast).is_err());
    assert_eq!(
        OrderDecoder::new().decode_fast_path_update(&[]),
        Err(Error::Truncated)
    );
}

#[test]
fn arbitrary_bytes_never_panic() {
    // DERIVED: a sweep of every control/type pair followed by a run of 0xFF, and of short random-ish inputs.
    for ctrl in 0..=255u8 {
        for ty in 0..0x20u8 {
            let mut v = vec![ctrl, ty];
            v.extend(std::iter::repeat_n(0xFF, 40));
            let mut d = OrderDecoder::new();
            let _ = d.decode_order(&v);
            let _ = d.decode_order(&v[..4]);
        }
    }
    let mut seed = 0x1234_5678u32;
    for _ in 0..2000 {
        let mut v = Vec::new();
        for _ in 0..(seed % 48) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            v.push((seed >> 24) as u8);
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut d = OrderDecoder::new();
        let _ = d.decode_order(&v);
        let _ = d.decode_fast_path_update(&v);
        let _ = d.decode_slow_path_update(&v);
    }
}

/// MS-RDPEGDI 2.2.2.2.1.1.2.7, .5 and .21 (read) state the maximum encoded field length of the
/// order: ScrBlt 13, OpaqueRect 11, DrawNineGrid 10 octets. With every field present and absolute
/// coordinates the decoder must consume exactly the header (control, type, one field-flag octet)
/// plus that many octets. This is what shows the printed 4.1.7 and 4.1.21 dumps one octet short
/// (the last field is a two-octet field) and not a field the decoder misses.
#[test]
fn field_lengths_match_the_stated_maximum_encoded_length() {
    // ScrBlt: 4 Coords (2), bRop (1), 2 Coords (2) = 13.
    let b = hex("09 02 7f 01 00 02 00 03 00 04 00 cc 05 00 06 00");
    let mut d = OrderDecoder::new();
    let (_, _, n) = primary(&mut d, &b);
    assert_eq!(n, 3 + 13);
    // OpaqueRect: 4 Coords, 3 colour octets = 11.
    let b = hex("09 0a 7f 01 00 02 00 03 00 04 00 05 06 07");
    let mut d = OrderDecoder::new();
    let (_, _, n) = primary(&mut d, &b);
    assert_eq!(n, 3 + 11);
    // DrawNineGrid: 4 Coords, 16-bit bitmapId = 10.
    let b = hex("09 07 1f 01 00 02 00 03 00 04 00 05 00");
    let mut d = OrderDecoder::new();
    let (_, _, n) = primary(&mut d, &b);
    assert_eq!(n, 3 + 10);
}
