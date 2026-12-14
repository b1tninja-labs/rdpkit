//! Row `rdp.orders`. Vectors are the annotated dumps of MS-RDPEGDI section 4 (marked SPEC) unless a
//! test says DERIVED: hand-built from the layouts, with expected values worked out on paper.
//!
//! Several annotated primary orders depend on state left by earlier orders the page does not show
//! (LineTo, FastIndex 2, DrawNineGrid, MultiDrawNineGrid, EllipseSC, EllipseCB, PolygonSC,
//! Polyline). Those tests first send a DERIVED priming order that sets exactly the history the
//! annotation quotes, then decode the SPEC bytes.

#![allow(
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty
)]

use rdpkit::Error;
use rdpkit::orders::{
    BC_ERR_FLUSH_CACHE, BC_ERR_NEWNUMENTRIES_VALID, BITMAPCACHE_WAITING_LIST_INDEX,
    BitmapCacheErrorInfo, Bounds, BrushData, CBR3_DO_NOT_CACHE, CBR3_IGNORABLE_FLAG, CacheBitmapV3,
    CacheGlyphV1, ClientErrorPdu, Color, CompressedColorBrush, DeltaRect, EllipseFillMode,
    EncodeOptions, ExBitmapDataHeader, ExtendedBitmapData, FastGlyphData, FillMode, Order,
    OrderDecoder, OrderEncoder, OrderSupport, PDUTYPE2_BITMAPCACHE_ERROR,
    PDUTYPE2_DRAWGDIPLUS_ERROR, PDUTYPE2_DRAWNINEGRID_ERROR, PDUTYPE2_OFFSCRCACHE_ERROR,
    PrimaryOrder, Rop2, Support, decode_delta_points, decode_delta_rects, encode_delta_points,
    encode_delta_rects, negotiation_index, order_flags, paired_negotiation_index, primary_type,
    read_four_byte_unsigned, read_two_byte_signed, read_two_byte_unsigned, rop3, save_bitmap_area,
    save_bitmap_position_xy,
};
use rdpkit::share::{DataBody, DataPdu};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// Every combination of the encoder's three choices.
fn all_options() -> Vec<EncodeOptions> {
    (0..8u8)
        .map(|bits| EncodeOptions {
            delta_coordinates: bits & 1 != 0,
            delta_bounds: bits & 2 != 0,
            zero_bounds_deltas: bits & 4 != 0,
        })
        .collect()
}

/// The encoder is the inverse of the decoder under every option set: from the decoder state
/// `before`, whatever the decoder returned for an order is encoded and decoded back to the same
/// order, and both ends end in the same bounds and last-type state.
fn semantic_round_trip(before: &OrderDecoder, bounds: Option<Bounds>, order: &PrimaryOrder) {
    for opts in all_options() {
        let mut enc = OrderEncoder::resume(before, opts);
        let mut out = Vec::new();
        enc.encode(bounds, order, &mut out).unwrap();
        let mut d = before.clone();
        let (o2, n2) = d.decode_order(&out).unwrap();
        assert_eq!(n2, out.len(), "{opts:?}");
        assert_eq!(
            o2,
            Order::Primary {
                bounds,
                order: order.clone()
            },
            "{opts:?}"
        );
        assert_eq!(enc.bounds(), d.bounds(), "{opts:?}");
        assert_eq!(enc.last_order_type(), d.last_order_type(), "{opts:?}");
    }
}

/// Decodes a primary order and, on the way, proves the encoder inverts the decoder for it.
fn primary(dec: &mut OrderDecoder, bytes: &[u8]) -> (Option<Bounds>, PrimaryOrder, usize) {
    let before = dec.clone();
    let (o, n) = dec.decode_order(bytes).unwrap();
    match o {
        Order::Primary { bounds, order } => {
            semantic_round_trip(&before, bounds, &order);
            (bounds, order, n)
        }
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

#[test]
fn a_zero_flagged_delta_rectangle_width_and_height_keep_the_previous_values() {
    // MS-RDPEGDI 2.2.2.2.1.1.1.5: a set zero bit leaves the component "unchanged from the previous
    // corresponding left, top, width, or height value", and the first rectangle starts from
    // (0, 0, 0, 0). zeroBits 0x03: the first rectangle has all four components, the second has
    // width and height flagged zero (0x2 | 0x1) and only left and top deltas on the wire.
    let data = [0x03, 0x0A, 0x14, 0x05, 0x06, 0x01, 0x02];
    assert_eq!(
        decode_delta_rects(&data, 2).unwrap(),
        vec![rect(10, 20, 5, 6), rect(11, 22, 5, 6)]
    );
    // A flagged width on the very first rectangle is the implicit 0.
    assert_eq!(
        decode_delta_rects(&[0x20, 0x01, 0x02, 0x03], 1).unwrap(),
        vec![rect(1, 2, 0, 3)]
    );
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
    assert_eq!(x.opaque_rect_checked(), Some((139, 177, 32766, 190)));
    // A flag combination the page does not define leaves a coordinate with no wire value: the
    // placeholder is 0 in `opaque_rect`, and `opaque_rect_checked` says so.
    let mut y = x.clone();
    y.op_top = 0x09; // left and bottom absent, top present but carried nowhere
    assert_eq!(y.opaque_rect().1, 0);
    assert_eq!(y.opaque_rect_checked(), None);
    y.op_top = 0x0F;
    assert_eq!(
        y.opaque_rect_checked(),
        Some((y.bk_left, y.bk_top, y.bk_right, y.bk_bottom))
    );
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
    // Revision 3, DERIVED: header-level fields typed; this body is not valid extended bitmap data
    // (the SPEC 4.2.7 vector is `cache_bitmap_revision_3_example`).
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
    // DERIVED from the field layouts of 2.2.2.2.1.3.3 to 2.2.2.2.1.3.7. The section 4.3.3 to 4.3.11
    // annotated dumps are the tests `annotated_alternate_secondary_*` further down.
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
    // Windowing (0x0b) orders are routed to `rail` (a cut one is refused there) and desktop composition (0x0c) to `rdpedc`.
    assert_eq!(d.decode_order(&[0x2e, 0, 0]), Err(Error::Truncated));
    // Desktop composition orders are routed to `rdpedc` (see `rdpedc::orders_update_routes_compdesk_orders`):
    // three octets are less than its four-octet header.
    assert_eq!(d.decode_order(&[0x32, 0, 0]), Err(Error::Truncated));
}

#[test]
fn windowing_orders_are_routed_to_rail_and_do_not_fail_the_update() {
    // A Windows Server 2025 RemoteApp session sends windowing orders (alternate secondary class, `orderType` 0x0B, control
    // octet 0x2E) in the same orders updates as drawing orders. Until 2026-12-05 the decoder refused them, which failed the
    // whole update. SPEC 4.1.1.6 (a non-monitored desktop order) between two SPEC drawing orders (4.1.1 DstBlt, 4.1.5
    // OpaqueRect).
    let window = hex("2e 07 00 01 00 00 04");
    let orders = [
        hex("09 00 0c 48 00 37 01"),
        window.clone(),
        hex("09 0a 7c 00 04 00 03 73 02 06"),
    ]
    .concat();
    let mut fast = vec![0x03, 0x00];
    fast.extend_from_slice(&orders);
    let v = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    assert_eq!(v.len(), 3);
    assert_eq!(
        v[1],
        Order::Window(rdpkit::rail::WindowOrder::NonMonitoredDesktop)
    );
    // The window order carries no field history: the primary order after it still decodes against the one before.
    assert!(matches!(
        &v[2],
        Order::Primary {
            order: PrimaryOrder::OpaqueRect(_),
            ..
        }
    ));
    let mut out = Vec::new();
    OrderEncoder::new().encode_order(&v[1], &mut out).unwrap();
    assert_eq!(out, window);
    // A cut-off windowing order is truncated, not unsupported.
    assert_eq!(
        OrderDecoder::new().decode_order(&window[..5]),
        Err(Error::Truncated)
    );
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

// ---------------------------------------------------------------------------------------------
// The encoder
// ---------------------------------------------------------------------------------------------

/// One annotated primary-order dump of MS-RDPEGDI section 4.1 with the DERIVED priming orders
/// that set the history the annotation quotes.
struct Scenario {
    name: &'static str,
    prime: &'static [&'static str],
    dump: &'static str,
}

/// DERIVED: an empty DstBlt, so that the order after the priming differs in type from the one
/// that set its history (the dump's real predecessor is not shown by the page).
const P_OTHER_TYPE: &str = "09 00 00";
const P_BOUNDS_0_0_2F3_0: &str = "0d 00 00 0f 00 00 00 00 f3 02 00 00";
const P_BOUNDS_1_2_3_4: &str = "0d 00 00 0f 01 00 02 00 03 00 04 00";
const P_BOUNDS_0_14C_400_0: &str = "0d 00 00 0f 00 00 4c 01 00 04 00 00";
const P_BOUNDS_2E_89_500_AD: &str = "0d 00 00 0f 2e 00 89 00 00 05 ad 00";

#[rustfmt::skip]
fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario { name: "4.1.1 DstBlt", prime: &[], dump: "09 00 0c 48 00 37 01" },
        Scenario { name: "4.1.2 MultiDstBlt", prime: &[], dump: "09 0f 7f 12 01 2d 01 a0 00 0c 00 55 02 0d 00 04 81 12 81 2d 80 58 0c 80 60 80 40 0c" },
        Scenario { name: "4.1.3 PatBlt", prime: &[], dump: "09 01 7f 02 1a 00 c3 01 0d 00 0d 00 f0 ff ff 00 5b ef 00 81" },
        Scenario { name: "4.1.4 MultiPatBlt", prime: &[], dump: "09 10 df 31 e4 00 b7 00 0e 02 c5 01 5a ff ff 00 ae b2 04 19 00 08 40 80 e4 80 b7 82 0e 1b 1b 81 07 32 81 39 80 d5 32 fe c7 32 82 0e 81 78" },
        Scenario { name: "4.1.5 OpaqueRect (flags 0x7c reading)", prime: &[], dump: "09 0a 7c 00 04 00 03 73 02 06" },
        Scenario { name: "4.1.6 MultiOpaqueRect", prime: &[], dump: "09 12 bf 01 87 01 1c 01 f1 00 12 00 5c ef 04 16 00 08 40 81 87 81 1c 80 f1 01 01 01 10 80 f0 01 10 ff 10 10 80 f1 01" },
        Scenario { name: "4.1.7 ScrBlt (octet restored)", prime: &[], dump: "09 02 7d 07 00 a1 01 f1 00 cc 2f 01 8e 00" },
        Scenario { name: "4.1.8 MultiScrBlt", prime: &[], dump: "09 11 ff 01 2d 03 4e 01 10 00 10 00 cc 2d 03 05 01 10 4a 00 00 00 00 00 00 00 00 00 83 2d 81 5d 10 01 01 7f 0f 01 01 7f 0e 01 01 7f 0d 01 01 7f 0c 01 01 7f 0b 01 01 7f 0a 01 01 7f 09 01 01 7f 08 01 01 7f 07 01 01 7f 06 01 01 7f 05 01 01 7f 04 01 01 7f 03 01 01 7f 02 01 01 7f 01 01" },
        Scenario { name: "4.1.9 MemBlt", prime: &[], dump: "49 0d 97 ff 00 02 00 06 01 15 00 15 00" },
        Scenario { name: "4.1.10 Mem3Blt", prime: &[], dump: "49 0e 3f 8e 01 00 3c 01 1f 01 40 00 0c 00 b8 ff ff 00 3b 1e ff 7f" },
        Scenario { name: "4.1.11 LineTo", prime: &["0d 09 1e 00 0f 01 00 e7 00 02 00 f3 00 3a 03 5e 01 3d 03 5b 01", P_OTHER_TYPE], dump: "1d 09 1e 02 a5 3d 03 1a 4a 03 1b 03 b1 0e a6 5b ef 00" },
        Scenario { name: "4.1.12 SaveBitmap", prime: &[], dump: "19 0b 1b 74 45 00 00 79 70 10" },
        Scenario { name: "4.1.13.1 GlyphIndex", prime: &[], dump: "19 1b 00 01 20 6a 02 27 38 00 39 07 3a 06 3b 07 3c 06 3d 06 18 04 1f 06 17 02 14 04 1b 06 19 06 45 05 18 06 1f 06 1f 02 14 02 46 06 ff 15 24" },
        Scenario { name: "4.1.13.2 GlyphIndex", prime: &[], dump: "19 1b e8 3f 38 00 ff ff ff 0c 02 6e 01 4d 02 7b 01 09 02 6e 01 f6 02 7b 01 0c 02 79 01 03 fe 04 00" },
        Scenario { name: "4.1.14.1 FastIndex", prime: &[], dump: "09 13 ff 70 07 00 03 ff ff 00 74 3b 00 0e 00 71 00 42 00 7e 00 00 80 7c 00 15 00 00 01 06 02 04 03 08 05 09 06 06 06 06 07 06 08 02 ff 00 12" },
        Scenario { name: "4.1.14.2 FastIndex", prime: &["09 13 e0 20 59 01 61 01 66 01 64 01", P_OTHER_TYPE], dump: "19 13 e0 60 e2 d5 e2 e2 03 fe 1c 00" },
        Scenario { name: "4.1.15 FastGlyph", prime: &[], dump: "0d 18 fb 7e 0f 8b 00 b1 00 2c 04 bd 00 06 00 03 ff ff 00 8b 00 b1 00 93 00 be 00 0d 00 fe 7f 00 80 00 80 bb 00 13 00 01 4a 06 0a 80 80 80 b8 c4 84 84 84 84 84 00 00 68 00" },
        Scenario { name: "4.1.16 PolygonSC", prime: &[P_BOUNDS_0_0_2F3_0], dump: POLYGON_SC },
        Scenario { name: "4.1.17 PolygonCB", prime: &[], dump: "09 15 ef 1b ea 00 46 01 0d 01 08 00 00 04 03 81 08 03 05 88 09 26 09 77" },
        Scenario { name: "4.1.18 Polyline", prime: &[P_BOUNDS_1_2_3_4], dump: "2d 16 73 f8 01 b8 02 00 c0 00 20 6c 00 00 00 00 00 04 00 00 ff 7e 76 ff 41 6c ff 24 62 ff 2b 59 ff 55 51 ff 9c 49 73 43 80 4d ff be 80 99 ff ba 80 cd ff b7 80 de ff b6 80 ca ff b6 80 96 ff b7 80 48 ff ba 6f ff be ff 97 43 ff 52 4a ff 2b 51 ff 24 59 ff 44 63 ff 81 6c 56 76 2f 80 82 0a 80 bf 14 80 dd 1e 80 d4 27 80 ab 2f 80 64 37 0d 3d ff b3 80 42 ff 67 80 46" },
        Scenario { name: "4.1.19 EllipseSC", prime: &[P_BOUNDS_0_14C_400_0], dump: "0d 19 7f 29 ca 00 fb 3c 02 ca 00 47 01 eb 03 3c 02 0d 02 c0 21 00" },
        Scenario { name: "4.1.20 EllipseCB", prime: &[P_BOUNDS_2E_89_500_AD], dump: "0d 1a ff 0c b0 03 b9 c9 09 00 8e fe 10 01 5e 02 0d 01 ff ff 00 60 30 00 02 05" },
        Scenario { name: "4.1.21 DrawNineGrid (octet restored)", prime: &["0d 07 0c 0f 00 00 00 00 00 00 1e 01 26 00 28 00", P_OTHER_TYPE], dump: "1d 07 1c 87 39 03 86 00 4e 03 7d fb f9 0d 00" },
        Scenario { name: "4.1.22 MultiDrawNineGrid", prime: &["09 08 0c 02 00 01 00", P_OTHER_TYPE], dump: "1d 08 7c 03 9b 00 7c fe 03 02 a4 00 01 05 00 40 80 9b 05 1a" },
    ]
}

/// The dumps whose bytes the encoder cannot reproduce under any option set, with the reason. A
/// dump that is a valid but non-minimal (or differently chosen) encoding is checked for the
/// weaker property: the encoder's output decodes to the same order and is no longer.
///
/// The third element turns the encoder's output into the dump, so each difference is exactly the
/// one stated.
type Fixup = fn(&[u8]) -> Vec<u8>;

/// The control octet gains `TS_TYPE_CHANGE` and the type octet follows it.
fn add_type_change_to_patblt(out: &[u8]) -> Vec<u8> {
    let mut v = vec![out[0] | 0x08, primary_type::PATBLT];
    v.extend_from_slice(&out[1..]);
    v
}

/// The control octet gains `TS_DELTA_COORDINATES`.
fn add_delta_flag(out: &[u8]) -> Vec<u8> {
    let mut v = out.to_vec();
    v[0] |= 0x10;
    v
}

/// Field 4 (`OpRedundant`) is named and written as 0x00 although the history already holds 0.
fn add_redundant_op_redundant(out: &[u8]) -> Vec<u8> {
    // control, type, three field-flag octets, then the field octets.
    let mut v = add_delta_flag(out);
    v[2] |= 0x08;
    v.insert(5, 0x00);
    v
}

const NON_CANONICAL: &[(&str, &str, Fixup)] = &[
    (
        "4.1.3 PatBlt",
        "the dump names TS_TYPE_CHANGE (control 0x09, orderType 0x01) although PatBlt is already \
         the initial type (3.2.1.1), so the sender repeats a type the receiver holds; the order \
         is otherwise byte-identical",
        add_type_change_to_patblt,
    ),
    (
        "4.1.13.1 GlyphIndex",
        "the dump sets TS_DELTA_COORDINATES (control 0x19) although GlyphIndex has no Coord \
         field, so the flag is a no-op; the order is otherwise byte-identical",
        add_delta_flag,
    ),
    (
        "4.1.13.2 GlyphIndex",
        "as 4.1.13.1 (TS_DELTA_COORDINATES on an order without Coord fields), and field 4 \
         (OpRedundant, flag bit 0x08 of the first field-flag octet) is written as 0x00 although \
         the history already holds 0, so one field octet and one flag bit are redundant",
        add_redundant_op_redundant,
    ),
];

#[test]
fn reencoding_the_annotated_primary_dumps_reproduces_their_bytes() {
    for sc in scenarios() {
        let mut dec = OrderDecoder::new();
        for p in sc.prime {
            let (_, n) = dec.decode_order(&hex(p)).unwrap();
            assert_eq!(n, hex(p).len(), "{}", sc.name);
        }
        let dump = hex(sc.dump);
        let mut after = dec.clone();
        let (o, n) = after.decode_order(&dump).unwrap();
        assert_eq!(n, dump.len(), "{}", sc.name);
        let Order::Primary { bounds, order } = o else {
            panic!("{}", sc.name)
        };
        let mut enc = OrderEncoder::resume(&dec, EncodeOptions::default());
        let mut out = Vec::new();
        enc.encode(bounds, &order, &mut out).unwrap();
        let why = NON_CANONICAL.iter().find(|(n, _, _)| *n == sc.name);
        match why {
            None => assert_eq!(out, dump, "{}: re-encoded bytes differ", sc.name),
            Some((_, _, fixup)) => {
                assert!(out.len() <= dump.len(), "{}", sc.name);
                assert_eq!(fixup(&out), dump, "{}", sc.name);
                let mut d2 = dec.clone();
                assert_eq!(
                    d2.decode_order(&out).unwrap().0,
                    Order::Primary {
                        bounds,
                        order: order.clone()
                    },
                    "{}",
                    sc.name
                );
            }
        }
        // The encoder's history is now the decoder's: the same order again names no field, so it
        // is the control octet alone (the type is unchanged, the bounds repeat by the
        // zero-deltas flag, and every field-flag octet is dropped through the control octet).
        let mut again = Vec::new();
        enc.encode(bounds, &order, &mut again).unwrap();
        let want = if bounds.is_some() { 0x05 | 0x20 } else { 0x01 };
        let flag_octets_left = again.len() - 1;
        assert_eq!(again[0] & 0x3f, want, "{}: {again:02x?}", sc.name);
        assert_eq!(flag_octets_left, 0, "{}: {again:02x?}", sc.name);
        assert_eq!(after.bounds(), enc.bounds(), "{}", sc.name);
    }
}

/// The decoded order of a named scenario (and the bounds it carries).
fn decoded(name: &str) -> (Option<Bounds>, PrimaryOrder) {
    let sc = scenarios()
        .into_iter()
        .find(|s| s.name.starts_with(name))
        .unwrap();
    let mut dec = OrderDecoder::new();
    for p in sc.prime {
        dec.decode_order(&hex(p)).unwrap();
    }
    let (_, o, _) = primary(&mut dec, &hex(sc.dump));
    (None, o)
}

#[test]
fn delta_list_encoders_reproduce_the_annotated_lists() {
    // The four rectangle lists of 4.1.2, 4.1.4, 4.1.6 and 4.1.8 and the three point lists of 4.1.16,
    // 4.1.17 and 4.1.18, re-encoded from what the decoder read, are the dumps' own octets.
    for name in ["4.1.2 ", "4.1.4 ", "4.1.6 ", "4.1.8 "] {
        let (_, o) = decoded(name);
        let (n, list, rects) = match o {
            PrimaryOrder::MultiDstBlt(x) => {
                (x.delta_entries, x.coded_delta_list.clone(), x.rects())
            }
            PrimaryOrder::MultiPatBlt(x) => {
                (x.delta_entries, x.coded_delta_list.clone(), x.rects())
            }
            PrimaryOrder::MultiOpaqueRect(x) => {
                (x.delta_entries, x.coded_delta_list.clone(), x.rects())
            }
            PrimaryOrder::MultiScrBlt(x) => {
                (x.delta_entries, x.coded_delta_list.clone(), x.rects())
            }
            other => panic!("{other:?}"),
        };
        let rects = rects.unwrap();
        assert_eq!(
            encode_delta_rects(&rects).unwrap(),
            (n, list),
            "{name}: {rects:?}"
        );
    }
    for name in ["4.1.16 ", "4.1.17 ", "4.1.18 "] {
        let (_, o) = decoded(name);
        let (start, n, list, pts) = match o {
            PrimaryOrder::PolygonSc(x) => (
                (x.x_start, x.y_start),
                x.num_delta_entries,
                x.coded_delta_list.clone(),
                x.points(),
            ),
            PrimaryOrder::PolygonCb(x) => (
                (x.x_start, x.y_start),
                x.num_delta_entries,
                x.coded_delta_list.clone(),
                x.points(),
            ),
            PrimaryOrder::Polyline(x) => (
                (x.x_start, x.y_start),
                x.num_delta_entries,
                x.coded_delta_list.clone(),
                x.points(),
            ),
            other => panic!("{other:?}"),
        };
        let pts = pts.unwrap();
        assert_eq!(
            encode_delta_points(start, &pts).unwrap(),
            (n, list),
            "{name}"
        );
    }
}

#[test]
fn delta_list_encoders_invert_the_decoders_over_a_range_of_values() {
    // DERIVED: one-octet (-64..=63) and two-octet (-16384..=16383) packed values, the edges, zero
    // deltas in every position, and the 45-rectangle limit.
    // Successive lefts and tops differ by at most 16383 either way; widths and heights are
    // absolute values of the same 15-bit range.
    let lefts = [0, 1, -1, 63, -64, 64, -65, 8000, -8000, 8000, 0, -16384, -1];
    let tops = [5, 5, 4, 4, 3, -61, -62, -63, 0, 0, 63, 64, 64];
    let sizes = [0, 1, -1, 63, -64, 64, -65, 16383, -16384, 1000, -1000, 7, 0];
    let mut rects = Vec::new();
    for i in 0..lefts.len() {
        rects.push(rect(
            lefts[i],
            tops[i],
            sizes[i],
            sizes[(i + 4) % sizes.len()],
        ));
    }
    rects.push(rect(rects[0].left, rects[0].top, 7, 9));
    let (n, data) = encode_delta_rects(&rects).unwrap();
    assert_eq!(usize::from(n), rects.len());
    assert_eq!(decode_delta_rects(&data, n).unwrap(), rects);
    let many: Vec<_> = (0..45).map(|i| rect(i * 3, 5, 10, 10)).collect();
    let (n, data) = encode_delta_rects(&many).unwrap();
    assert_eq!(decode_delta_rects(&data, n).unwrap(), many);
    assert_eq!(
        encode_delta_rects(&[DeltaRect::default(); 46]),
        Err(Error::Invalid("more than 45 delta rectangles"))
    );
    // Out of the 15-bit range.
    assert_eq!(
        encode_delta_rects(&[rect(16384, 0, 1, 1)]),
        Err(Error::Invalid("delta value out of range"))
    );
    assert_eq!(
        encode_delta_rects(&[rect(0, 0, -16385, 1)]),
        Err(Error::Invalid("delta value out of range"))
    );

    let start = (100, -100);
    let pts: Vec<(i16, i16)> = (0..40)
        .map(|i| match i % 5 {
            0 => (100, -100),
            1 => (100 + 63, -100 - 64),
            2 => (100 + 63, 5000),
            3 => (-3000, 5000),
            _ => (10000, -9000),
        })
        .collect();
    let (n, data) = encode_delta_points(start, &pts).unwrap();
    assert_eq!(decode_delta_points(&data, n, start).unwrap(), pts);
    // The two extreme absolute points are further than 15 bits apart.
    assert_eq!(
        encode_delta_points((i16::MIN, 0), &[(i16::MAX, 0)]),
        Err(Error::Invalid("delta value out of range"))
    );
    assert_eq!(
        encode_delta_points((0, 0), &[(0, 0); 256]),
        Err(Error::Invalid("too many points"))
    );
    assert_eq!(
        decode_delta_points(
            &encode_delta_points((0, 0), &[(0, 0); 255]).unwrap().1,
            255,
            (0, 0)
        )
        .unwrap(),
        vec![(0, 0); 255]
    );
}

#[test]
fn the_encoder_follows_the_state_rules() {
    // DERIVED. Sequence of PatBlts built field by field, checked octet by octet.
    let mut enc = OrderEncoder::new();
    let mut out = Vec::new();
    let mut pat = rdpkit::orders::PatBlt {
        left: 100,
        top: 200,
        width: 10,
        height: 10,
        rop: 0xf0,
        ..Default::default()
    };
    // First order: type already PatBlt (no TS_TYPE_CHANGE); fields 1-5 differ from zero; the
    // coordinates 200 and ... do not all fit a delta (200 > 127), so absolute. One flag octet is
    // enough for flags 0x1f, so the high octet (fields 9-12 and the "+1" bit) is dropped: 0x40.
    enc.encode(None, &PrimaryOrder::PatBlt(pat.clone()), &mut out)
        .unwrap();
    assert_eq!(out, hex("41 1f 64 00 c8 00 0a 00 0a 00 f0"));
    // Second: only left += 3 and top -= 1: both fit, so TS_DELTA_COORDINATES; flags 0b11.
    pat.left = 103;
    pat.top = 199;
    out.clear();
    enc.encode(None, &PrimaryOrder::PatBlt(pat.clone()), &mut out)
        .unwrap();
    assert_eq!(out, hex("51 03 03 ff"));
    // Third: identical: control octet only (both flag octets dropped through the count of 2).
    out.clear();
    enc.encode(None, &PrimaryOrder::PatBlt(pat.clone()), &mut out)
        .unwrap();
    assert_eq!(out, hex("81"));
    // A DstBlt in between changes the type (TS_TYPE_CHANGE) and leaves the PatBlt history alone.
    out.clear();
    let dst = rdpkit::orders::DstBlt {
        left: 1,
        ..Default::default()
    };
    enc.encode(None, &PrimaryOrder::DstBlt(dst), &mut out)
        .unwrap();
    assert_eq!(out, hex("19 00 01 01"));
    assert_eq!(enc.last_order_type(), primary_type::DSTBLT);
    // Back to PatBlt with a width that moves 300: not a delta, so absolute; type change again.
    pat.width = 310;
    out.clear();
    enc.encode(None, &PrimaryOrder::PatBlt(pat), &mut out)
        .unwrap();
    assert_eq!(out, hex("49 01 04 36 01"));

    // Bounds: the first rectangle is absolute where a delta does not fit (left 300) and a delta
    // where it does (top 5); the same rectangle again is TS_ZERO_BOUNDS_DELTAS; without the
    // option it is an all-zero description octet.
    let b = Bounds {
        left: 300,
        top: 5,
        right: 0,
        bottom: 0,
    };
    let sb = rdpkit::orders::SaveBitmap::default();
    let mut enc = OrderEncoder::new();
    out.clear();
    enc.encode(Some(b), &PrimaryOrder::SaveBitmap(sb.clone()), &mut out)
        .unwrap();
    // Control: standard, type change, bounds (0x0d) plus 0x40 for the one dropped flag octet.
    assert_eq!(out, hex("4d 0b 21 2c 01 05"));
    out.clear();
    enc.encode(Some(b), &PrimaryOrder::SaveBitmap(sb.clone()), &mut out)
        .unwrap();
    assert_eq!(out, hex("65"));
    let mut enc = OrderEncoder::with_options(EncodeOptions {
        zero_bounds_deltas: false,
        ..EncodeOptions::default()
    });
    out.clear();
    enc.encode(Some(b), &PrimaryOrder::SaveBitmap(sb.clone()), &mut out)
        .unwrap();
    out.clear();
    enc.encode(Some(b), &PrimaryOrder::SaveBitmap(sb), &mut out)
        .unwrap();
    assert_eq!(out, hex("45 00"));
}

#[test]
fn the_encoder_rejects_what_it_cannot_write_and_keeps_its_state() {
    let mut enc = OrderEncoder::new();
    let mut out = Vec::new();
    // An oversize VARIABLE1_FIELD (255 octets is the most) and VARIABLE2_FIELD.
    let long = rdpkit::orders::GlyphIndex {
        variable_bytes: vec![0; 256],
        ..Default::default()
    };
    assert_eq!(
        enc.encode(None, &PrimaryOrder::GlyphIndex(long), &mut out),
        Err(Error::Invalid("variable field longer than 255"))
    );
    let ok = rdpkit::orders::GlyphIndex {
        variable_bytes: vec![0; 255],
        ..Default::default()
    };
    enc.encode(None, &PrimaryOrder::GlyphIndex(ok.clone()), &mut out)
        .unwrap();
    out.clear();
    let long = rdpkit::orders::MultiOpaqueRect {
        delta_entries: 1,
        coded_delta_list: vec![0; 70_000],
        ..Default::default()
    };
    assert_eq!(
        enc.encode(None, &PrimaryOrder::MultiOpaqueRect(long), &mut out),
        Err(Error::Invalid("variable field longer than 65535"))
    );
    // A count that disagrees with the list, and an unterminated list.
    for (entries, list) in [
        (2u8, vec![0x00, 1, 1, 1, 1]),
        (1, vec![0x00, 1, 1, 1]),
        (1, vec![0x00, 1, 1, 1, 1, 9]),
    ] {
        let bad = rdpkit::orders::MultiDstBlt {
            delta_entries: entries,
            coded_delta_list: list,
            ..Default::default()
        };
        assert!(
            enc.encode(None, &PrimaryOrder::MultiDstBlt(bad), &mut out)
                .is_err()
        );
    }
    let bad = rdpkit::orders::PolygonSc {
        num_delta_entries: 3,
        coded_delta_list: vec![0],
        ..Default::default()
    };
    assert!(
        enc.encode(None, &PrimaryOrder::PolygonSc(bad), &mut out)
            .is_err()
    );
    assert!(out.is_empty(), "a failed encode appends nothing");
    // Only primary orders are encoded.
    assert!(matches!(
        enc.encode_order(&Order::SwitchSurface { bitmap_id: 1 }, &mut out),
        Err(Error::Unsupported(_))
    ));
    assert!(out.is_empty());
    // The failures left the history untouched: the encoder still writes what a fresh encoder
    // that saw only the one good order writes.
    let mut fresh = OrderEncoder::new();
    let mut a = Vec::new();
    fresh
        .encode(None, &PrimaryOrder::GlyphIndex(ok.clone()), &mut a)
        .unwrap();
    let next = rdpkit::orders::GlyphIndex { cache_id: 4, ..ok };
    let mut x = Vec::new();
    let mut y = Vec::new();
    enc.encode(None, &PrimaryOrder::GlyphIndex(next.clone()), &mut x)
        .unwrap();
    fresh
        .encode(None, &PrimaryOrder::GlyphIndex(next), &mut y)
        .unwrap();
    assert_eq!(x, y);
    // encode_order accepts a decoded primary order.
    let mut d = OrderDecoder::new();
    let (o, _) = d.decode_order(&hex("09 00 0c 48 00 37 01")).unwrap();
    let mut e = OrderEncoder::new();
    out.clear();
    e.encode_order(&o, &mut out).unwrap();
    assert_eq!(out, hex("09 00 0c 48 00 37 01"));
}

#[test]
fn decoded_arbitrary_bytes_always_re_encode_or_are_refused() {
    // DERIVED: for every control/type pair followed by filler, and for pseudo-random inputs, an
    // order the decoder accepts is either encoded and decoded back to itself, or refused with a
    // crate Error (the decoder is lenient where the encoder is strict: it does not check a
    // coded list against a count when only the count was sent). Never a panic.
    let mut accepted = 0usize;
    let mut check = |v: &[u8]| {
        let before = OrderDecoder::new();
        let mut d = before.clone();
        if let Ok((Order::Primary { bounds, order }, _)) = d.decode_order(v) {
            let mut enc = OrderEncoder::resume(&before, EncodeOptions::default());
            let mut out = Vec::new();
            match enc.encode(bounds, &order, &mut out) {
                Ok(()) => {
                    let mut d2 = before.clone();
                    let (o2, n2) = d2.decode_order(&out).unwrap_or_else(|e| {
                        panic!("{e:?}: input {v:02x?} order {order:?} out {out:02x?}")
                    });
                    assert_eq!(n2, out.len());
                    assert_eq!(o2, Order::Primary { bounds, order });
                    accepted += 1;
                }
                Err(e) => assert!(matches!(e, Error::Invalid(_) | Error::Truncated), "{e:?}"),
            }
        }
    };
    for ctrl in 0..=255u8 {
        for ty in 0..0x20u8 {
            for fill in [0x00u8, 0x7f, 0xff, 0x55] {
                let mut v = vec![ctrl, ty];
                v.extend(std::iter::repeat_n(fill, 60));
                check(&v);
            }
        }
    }
    let mut seed = 0xdead_beefu32;
    for _ in 0..20_000 {
        let mut v = vec![0x09 | ((seed >> 5) as u8 & 0xf0), (seed >> 13) as u8 & 0x1f];
        for _ in 0..(seed % 40) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            v.push((seed >> 24) as u8);
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        check(&v);
    }
    assert!(
        accepted > 1000,
        "only {accepted} inputs reached the encoder"
    );
}

// ---------------------------------------------------------------------------------------------
// ROP2, ROP3, fill mode
// ---------------------------------------------------------------------------------------------

/// Evaluates a Reverse Polish Notation function bitwise on the given operand patterns.
fn rpn(expr: &str, operands: &[(char, u8)]) -> u8 {
    let mut st: Vec<u8> = Vec::new();
    for c in expr.chars() {
        match c {
            '0' => st.push(0),
            '1' => st.push(0xff),
            'n' => {
                let a = st.pop().unwrap();
                st.push(!a);
            }
            'a' | 'o' | 'x' => {
                let b = st.pop().unwrap();
                let a = st.pop().unwrap();
                st.push(match c {
                    'a' => a & b,
                    'o' => a | b,
                    _ => a ^ b,
                });
            }
            _ => st.push(operands.iter().find(|(n, _)| *n == c).unwrap().1),
        }
    }
    assert_eq!(st.len(), 1, "{expr}");
    st[0]
}

#[test]
fn rop2_values_names_and_functions() {
    // MS-RDPEGDI 2.2.2.2.1.1.1.6: sixteen values 0x01 to 0x10.
    assert_eq!(Rop2::ALL.len(), 16);
    for (i, r) in Rop2::ALL.iter().enumerate() {
        assert_eq!(usize::from(r.value()), i + 1);
        assert_eq!(Rop2::from_u8(r.value()), Some(*r));
        assert_eq!(Rop2::try_from(r.value()), Ok(*r));
        // Independent check of the transcribed RPN: for the pen P and destination D the value
        // minus one is the truth table of the function over (P, D) with the index 2P + D, which
        // holds for every R2_* constant of GDI. P = 0b1100 and D = 0b1010 enumerate the cases.
        let table = rpn(r.rpn(), &[('P', 0b1100), ('D', 0b1010)]) & 0x0f;
        assert_eq!(table, r.value() - 1, "{}", r.name());
        assert!(r.name().starts_with("R2_"));
    }
    assert_eq!(Rop2::from_u8(0), None);
    assert_eq!(Rop2::from_u8(0x11), None);
    assert_eq!(Rop2::from_u8(0xff), None);
    assert_eq!(Rop2::try_from(0), Err(Error::Invalid("ROP2 operation")));
    // The page's own examples and a few rows by name.
    assert_eq!(Rop2::from_u8(0x0f), Some(Rop2::MergePen));
    assert_eq!(Rop2::MergePen.name(), "R2_MERGEPEN");
    assert_eq!(Rop2::MergePen.rpn(), "PDo");
    assert_eq!(Rop2::Black.rpn(), "0");
    assert_eq!(Rop2::White.rpn(), "1");
    assert_eq!(Rop2::CopyPen.value(), 0x0d);
    assert_eq!(Rop2::XorPen.name(), "R2_XORPEN");
    // The ROP2 octets of decoded orders map to the enumeration: 4.1.17 PolygonCB, 4.1.19
    // EllipseSC and 4.1.20 EllipseCB all carry 0x0d. (The 4.1.11 LineTo dump names no bRop2, so
    // its history value 0 is not a ROP2.)
    let (_, o) = decoded("4.1.17 ");
    let PrimaryOrder::PolygonCb(x) = o else {
        panic!()
    };
    assert_eq!(Rop2::from_u8(x.rop2).map(Rop2::name), Some("R2_COPYPEN"));
    let (_, o) = decoded("4.1.11 ");
    let PrimaryOrder::LineTo(x) = o else { panic!() };
    assert_eq!(Rop2::from_u8(x.rop2), None);
    let (_, o) = decoded("4.1.19 ");
    let PrimaryOrder::EllipseSc(x) = o else {
        panic!()
    };
    assert_eq!(Rop2::from_u8(x.rop2), Some(Rop2::CopyPen));
}

#[test]
fn fill_mode_values() {
    // MS-RDPEGDI 2.2.2.2.1.1.1.9.
    assert_eq!(FillMode::from_u8(1), Some(FillMode::Alternate));
    assert_eq!(FillMode::from_u8(2), Some(FillMode::Winding));
    // FILL_MODE itself lists two values; NOFILL 0x00 belongs to EllipseSC only (see
    // `ellipse_sc_fill_mode_accepts_nofill`).
    assert_eq!(FillMode::from_u8(0), None);
    assert_eq!(FillMode::from_u8(3), None);
    assert_eq!(FillMode::try_from(3), Err(Error::Invalid("fill mode")));
    assert_eq!(FillMode::Winding.value(), 2);
    assert_eq!(FillMode::Alternate.name(), "ALTERNATE");
    assert_eq!(FillMode::Winding.name(), "WINDING");
    // The dumps: 4.1.16 PolygonSC fill mode 1, 4.1.19 EllipseSC fill mode 2.
    let (_, o) = decoded("4.1.16 ");
    let PrimaryOrder::PolygonSc(x) = o else {
        panic!()
    };
    assert_eq!(FillMode::from_u8(x.fill_mode), Some(FillMode::Alternate));
    let (_, o) = decoded("4.1.19 ");
    let PrimaryOrder::EllipseSc(x) = o else {
        panic!()
    };
    assert_eq!(FillMode::from_u8(x.fill_mode), Some(FillMode::Winding));
}

#[test]
fn ellipse_sc_fill_mode_accepts_nofill() {
    // MS-RDPEGDI 2.2.2.2.1.1.2.19 lists NOFILL 0x00, ALTERNATE 0x01 and WINDING 0x02.
    assert_eq!(EllipseFillMode::from_u8(0), Some(EllipseFillMode::NoFill));
    assert_eq!(
        EllipseFillMode::from_u8(1),
        Some(EllipseFillMode::Alternate)
    );
    assert_eq!(EllipseFillMode::from_u8(2), Some(EllipseFillMode::Winding));
    assert_eq!(EllipseFillMode::from_u8(3), None);
    assert_eq!(
        EllipseFillMode::try_from(3),
        Err(Error::Invalid("ellipse fill mode"))
    );
    assert_eq!(EllipseFillMode::NoFill.value(), 0);
    assert_eq!(EllipseFillMode::NoFill.name(), "NOFILL");
    assert_eq!(EllipseFillMode::NoFill.fill_mode(), None);
    assert_eq!(
        EllipseFillMode::Winding.fill_mode(),
        Some(FillMode::Winding)
    );
    // The 4.1.19 dump is WINDING.
    let (_, o) = decoded("4.1.19 ");
    let PrimaryOrder::EllipseSc(x) = o else {
        panic!()
    };
    assert_eq!(
        EllipseFillMode::from_u8(x.fill_mode),
        Some(EllipseFillMode::Winding)
    );
}

#[test]
fn rop3_table_is_consistent_for_all_256_indices() {
    // MS-RDPEGDI 2.2.2.2.1.1.1.7. The index is the truth table of the function over the operand
    // patterns D = 0xAA, P = 0xF0, S = 0xCC, so evaluating the transcribed RPN must give the
    // index back, and the high word of every listed code carries the index too.
    let mut names = 0;
    for i in 0..=255u8 {
        assert_eq!(
            rpn(rop3::rpn(i), &[('D', 0xaa), ('P', 0xf0), ('S', 0xcc)]),
            i,
            "RPN of {i:#04x}: {}",
            rop3::rpn(i)
        );
        assert_eq!(rop3::eval(i, 0xaa, 0xf0, 0xcc), i);
        assert_eq!(rop3::code(i) >> 16, u32::from(i));
        assert_eq!(rop3::index_of_code(rop3::code(i)), Some(i));
        if let Some(n) = rop3::name(i) {
            names += 1;
            assert_eq!(rop3::index_of_name(n), Some(i));
        }
    }
    assert_eq!(names, 15);
    // The bitwise evaluation holds for other operand patterns too.
    for (d, p, s) in [(0x0f, 0x33, 0x55), (0xff, 0x00, 0x81), (0x12, 0x34, 0x56)] {
        assert_eq!(rop3::eval(0xcc, d, p, s), s);
        assert_eq!(rop3::eval(0xf0, d, p, s), p);
        assert_eq!(rop3::eval(0xaa, d, p, s), d);
        assert_eq!(rop3::eval(0x5a, d, p, s), d ^ p);
        assert_eq!(rop3::eval(0x66, d, p, s), d ^ s);
        assert_eq!(rop3::eval(0x88, d, p, s), d & s);
        assert_eq!(rop3::eval(0xee, d, p, s), d | s);
        assert_eq!(rop3::eval(0x00, d, p, s), 0);
        assert_eq!(rop3::eval(0xff, d, p, s), 0xff);
    }
}

#[test]
fn rop3_codes_and_names_from_the_page() {
    // Rows of the page's table, as printed.
    for (i, code, name, rpn) in [
        (0x00u8, 0x0000_0042u32, Some("BLACKNESS"), "0"),
        (0x01, 0x0001_0289, None, "DPSoon"),
        (0x11, 0x0011_00A6, Some("NOTSRCERASE"), "DSon"),
        (0x33, 0x0033_0008, Some("NOTSRCCOPY"), "Sn"),
        (0x44, 0x0044_0328, Some("SRCERASE"), "SDna"),
        (0x55, 0x0055_0009, Some("DSTINVERT"), "Dn"),
        (0x5a, 0x005A_0049, Some("PATINVERT"), "DPx"),
        (0x66, 0x0066_0046, Some("SRCINVERT"), "DSx"),
        (0x88, 0x0088_00C6, Some("SRCAND"), "DSa"),
        (0xbb, 0x00BB_0226, Some("MERGEPAINT"), "DSno"),
        (0xc0, 0x00C0_00CA, Some("MERGECOPY"), "PSa"),
        (0xcc, 0x00CC_0020, Some("SRCCOPY"), "S"),
        (0xee, 0x00EE_0086, Some("SRCPAINT"), "DSo"),
        (0xf0, 0x00F0_0021, Some("PATCOPY"), "P"),
        (0xfb, 0x00FB_0A09, Some("PATPAINT"), "DPSnoo"),
        (0xff, 0x00FF_0062, Some("WHITENESS"), "1"),
        (0x16, 0x0016_5CCA, None, "PSDPSanaxx"),
        (0xe9, 0x00E9_5CE6, None, "DSPDSanaxxn"),
    ] {
        assert_eq!(rop3::code(i), code, "{i:#04x}");
        assert_eq!(rop3::name(i), name, "{i:#04x}");
        assert_eq!(rop3::rpn(i), rpn, "{i:#04x}");
    }
    assert_eq!(rop3::index_of_code(0x00CC_0021), None);
    assert_eq!(rop3::index_of_code(0x01CC_0020), None);
    assert_eq!(rop3::index_of_name("SRCCOPY"), Some(0xcc));
    assert_eq!(rop3::index_of_name("NOPE"), None);
    // The ROP octets of the annotated orders: 4.1.7 ScrBlt 0xcc (SRCCOPY), 4.1.3 PatBlt 0xf0
    // (PATCOPY), 4.1.4 MultiPatBlt 0x5a (PATINVERT), 4.1.10 Mem3Blt 0xb8.
    let (_, o) = decoded("4.1.7 ");
    let PrimaryOrder::ScrBlt(x) = o else { panic!() };
    assert_eq!(rop3::name(x.rop), Some("SRCCOPY"));
    let (_, o) = decoded("4.1.3 ");
    let PrimaryOrder::PatBlt(x) = o else { panic!() };
    assert_eq!(rop3::name(x.rop), Some("PATCOPY"));
    let (_, o) = decoded("4.1.4 ");
    let PrimaryOrder::MultiPatBlt(x) = o else {
        panic!()
    };
    assert_eq!(rop3::name(x.rop), Some("PATINVERT"));
    let (_, o) = decoded("4.1.10 ");
    let PrimaryOrder::Mem3Blt(x) = o else {
        panic!()
    };
    assert_eq!((rop3::name(x.rop), rop3::rpn(x.rop)), (None, "PSDPxax"));
}

// ---------------------------------------------------------------------------------------------
// The Order Capability Set mapping
// ---------------------------------------------------------------------------------------------

fn caps_with(flags: u16, set: &[u8], ex: u16) -> rdpkit::caps::Order {
    let mut order_support = [0u8; 32];
    for i in set {
        order_support[usize::from(*i)] = 1;
    }
    rdpkit::caps::Order {
        desktop_save_x_granularity: 1,
        desktop_save_y_granularity: 20,
        maximum_order_level: 1,
        number_fonts: 0,
        order_flags: flags,
        order_support,
        order_support_ex_flags: ex,
        desktop_save_size: 230_400,
        text_ansi_code_page: 0,
    }
}

/// One decoded order of every primary type (the annotated dumps, one per type).
fn one_of_each_type() -> Vec<PrimaryOrder> {
    [
        "4.1.1 ",
        "4.1.2 ",
        "4.1.3 ",
        "4.1.4 ",
        "4.1.5 ",
        "4.1.6 ",
        "4.1.7 ",
        "4.1.8 ",
        "4.1.9 ",
        "4.1.10 ",
        "4.1.11 ",
        "4.1.12 ",
        "4.1.13.1 ",
        "4.1.14.1 ",
        "4.1.15 ",
        "4.1.16 ",
        "4.1.17 ",
        "4.1.18 ",
        "4.1.19 ",
        "4.1.20 ",
        "4.1.21 ",
        "4.1.22 ",
    ]
    .iter()
    .map(|n| decoded(n).1)
    .collect()
}

#[test]
fn negotiation_indices_follow_the_order_capability_table() {
    // MS-RDPBCGR 2.2.7.1.3 lists the TS_NEG_*_INDEX values; the order pages of MS-RDPEGDI give each
    // order's "Negotiation order number". Both agree: the number differs from the encoding order
    // number for OpaqueRect (1, shared with PatBlt), MemBlt (3), Mem3Blt (4), LineTo (8) and
    // MultiDrawNineGrid (9).
    use primary_type as t;
    for (ty, index) in [
        (t::DSTBLT, 0x00),
        (t::PATBLT, 0x01),
        (t::OPAQUERECT, 0x01),
        (t::SCRBLT, 0x02),
        (t::MEMBLT, 0x03),
        (t::MEM3BLT, 0x04),
        (t::DRAWNINEGRID, 0x07),
        (t::LINETO, 0x08),
        (t::MULTI_DRAWNINEGRID, 0x09),
        (t::SAVEBITMAP, 0x0b),
        (t::MULTIDSTBLT, 0x0f),
        (t::MULTIPATBLT, 0x10),
        (t::MULTISCRBLT, 0x11),
        (t::MULTIOPAQUERECT, 0x12),
        (t::FAST_INDEX, 0x13),
        (t::POLYGON_SC, 0x14),
        (t::POLYGON_CB, 0x15),
        (t::POLYLINE, 0x16),
        (t::FAST_GLYPH, 0x18),
        (t::ELLIPSE_SC, 0x19),
        (t::ELLIPSE_CB, 0x1a),
        (t::INDEX, 0x1b),
    ] {
        assert_eq!(negotiation_index(ty), Some(index), "type {ty:#04x}");
    }
    // The unassigned encoding numbers have no index.
    for ty in [0x03, 0x04, 0x05, 0x06, 0x0c, 0x17, 0x1c, 0x1f, 0xff] {
        assert_eq!(negotiation_index(ty), None, "type {ty:#04x}");
    }
}

#[test]
fn order_support_answers_is_this_order_allowed() {
    let all = one_of_each_type();
    assert_eq!(all.len(), 22);
    let flags = order_flags::NEGOTIATEORDERSUPPORT | order_flags::ZEROBOUNDSDELTASSUPPORT;
    // Nothing negotiated: nothing allowed.
    let none = OrderSupport::from_caps(&caps_with(flags, &[], 0));
    for o in &all {
        assert!(!none.primary_allowed(o));
        assert_eq!(
            none.check(&Order::Primary {
                bounds: None,
                order: o.clone()
            }),
            Support::Denied
        );
    }
    // One index at a time: exactly the orders that name that negotiation index are allowed, and
    // for the two pairs the Order Capability Set table lists at both indices (0x14 and 0x15,
    // 0x19 and 0x1A) the other order of the pair as well (MS-RDPBCGR 2.2.7.1.3).
    for index in 0..32u8 {
        let s = OrderSupport::from_caps(&caps_with(flags, &[index], 0));
        let allowed: Vec<u8> = all
            .iter()
            .filter(|o| s.primary_allowed(o))
            .map(PrimaryOrder::order_type)
            .collect();
        let expect: Vec<u8> = all
            .iter()
            .map(PrimaryOrder::order_type)
            .filter(|t| {
                let i = negotiation_index(*t).unwrap();
                i == index || paired_negotiation_index(i) == Some(index)
            })
            .collect();
        assert_eq!(allowed, expect, "index {index:#04x}");
    }
    // PatBlt and OpaqueRect rise and fall together (index 1), and either index of a listed pair
    // allows both orders of the pair.
    let s = OrderSupport::from_caps(&caps_with(flags, &[1], 0));
    assert_eq!(s.primary_type_allowed(primary_type::PATBLT), Some(true));
    assert_eq!(s.primary_type_allowed(primary_type::OPAQUERECT), Some(true));
    for (index, pair) in [
        (0x14, [primary_type::POLYGON_SC, primary_type::POLYGON_CB]),
        (0x15, [primary_type::POLYGON_SC, primary_type::POLYGON_CB]),
        (0x19, [primary_type::ELLIPSE_SC, primary_type::ELLIPSE_CB]),
        (0x1A, [primary_type::ELLIPSE_SC, primary_type::ELLIPSE_CB]),
    ] {
        let s = OrderSupport::from_caps(&caps_with(flags, &[index], 0));
        for t in pair {
            assert_eq!(
                s.primary_type_allowed(t),
                Some(true),
                "{index:#04x} {t:#04x}"
            );
        }
    }
    // The pairs do not leak into each other.
    let s = OrderSupport::from_caps(&caps_with(flags, &[0x14], 0));
    assert_eq!(
        s.primary_type_allowed(primary_type::ELLIPSE_SC),
        Some(false)
    );
    // The bytes at the unused indices and a value other than 0x01 do not allow anything.
    let mut c = caps_with(flags, &[], 0);
    for i in [
        0x05, 0x06, 0x0a, 0x0c, 0x0d, 0x0e, 0x17, 0x1c, 0x1d, 0x1e, 0x1f,
    ] {
        c.order_support[i] = 1;
    }
    c.order_support[0] = 2;
    let s = OrderSupport::from_caps(&c);
    assert!(all.iter().all(|o| !s.primary_allowed(o)));
    assert_eq!(s.primary_type_allowed(0x03), None);
    assert!(s.index_set(0x05));
    assert!(!s.index_set(0x20));
    // Option bits.
    let s = OrderSupport::from_caps(&caps_with(
        order_flags::COLORINDEXSUPPORT | order_flags::SOLIDPATTERNBRUSHONLY,
        &[],
        0,
    ));
    assert!(s.color_index() && s.solid_pattern_brush_only() && !s.zero_bounds_deltas());
    assert!(OrderSupport::from_caps(&caps_with(flags, &[], 0)).zero_bounds_deltas());
    assert_eq!(
        OrderSupport::from_raw(flags, [1; 32], 0),
        OrderSupport::from_caps(&caps_with(flags, &(0..32).collect::<Vec<_>>(), 0))
    );
}

#[test]
fn order_support_gates_the_secondary_orders_the_set_governs() {
    let v3 = Order::CacheBitmapV3(CacheBitmapV3 {
        cache_id: 0,
        bits_per_pixel_id: 6,
        flags: 0,
        cache_index: 0,
        key1: 0,
        key2: 0,
        bitmap_data: Vec::new(),
    });
    let frame = Order::FrameMarker { action: 0 };
    let extra = order_flags::ORDERFLAGS_EXTRA_FLAGS;
    let both =
        order_flags::EX_CACHE_BITMAP_REV3_SUPPORT | order_flags::EX_ALTSEC_FRAME_MARKER_SUPPORT;
    // The extended flags count only when ORDERFLAGS_EXTRA_FLAGS says they are valid.
    let s = OrderSupport::from_caps(&caps_with(0, &[], both));
    assert_eq!(
        (s.check(&v3), s.check(&frame)),
        (Support::Denied, Support::Denied)
    );
    let s = OrderSupport::from_caps(&caps_with(extra, &[], both));
    assert_eq!(
        (s.check(&v3), s.check(&frame)),
        (Support::Allowed, Support::Allowed)
    );
    let s = OrderSupport::from_caps(&caps_with(
        extra,
        &[],
        order_flags::EX_ALTSEC_FRAME_MARKER_SUPPORT,
    ));
    assert_eq!(
        (s.check(&v3), s.check(&frame)),
        (Support::Denied, Support::Allowed)
    );
    let s = OrderSupport::from_caps(&caps_with(
        extra,
        &[],
        order_flags::EX_CACHE_BITMAP_REV3_SUPPORT,
    ));
    assert_eq!(
        (s.check(&v3), s.check(&frame)),
        (Support::Allowed, Support::Denied)
    );
    // Cache and the other alternate secondary orders are negotiated by other capability sets.
    for o in [
        Order::SwitchSurface { bitmap_id: 0 },
        Order::SecondaryUnknown {
            order_type: 9,
            extra_flags: 0,
            body: Vec::new(),
        },
    ] {
        assert_eq!(s.check(&o), Support::NotNegotiatedHere);
    }
}

#[test]
fn an_encoder_with_support_refuses_orders_the_peer_did_not_negotiate() {
    let flags = order_flags::NEGOTIATEORDERSUPPORT;
    let (b, o) = decoded("4.1.1 ");
    let mut out = Vec::new();
    // No ZEROBOUNDSDELTASSUPPORT: repeated bounds are written out, never with TS_ZERO_BOUNDS_DELTAS.
    let s = OrderSupport::from_caps(&caps_with(flags, &[0], 0));
    let mut enc = OrderEncoder::new().with_support(s);
    assert_eq!(b, None);
    enc.encode(None, &o, &mut out).unwrap();
    let bounds = Bounds {
        left: 1,
        top: 1,
        right: 2,
        bottom: 2,
    };
    out.clear();
    enc.encode(Some(bounds), &o, &mut out).unwrap();
    out.clear();
    enc.encode(Some(bounds), &o, &mut out).unwrap();
    assert_eq!(
        out,
        hex("45 00"),
        "bounds repeated by an all-zero description octet"
    );
    // With it the repetition is one flag.
    let s = OrderSupport::from_caps(&caps_with(
        flags | order_flags::ZEROBOUNDSDELTASSUPPORT,
        &[0],
        0,
    ));
    let mut enc = OrderEncoder::new().with_support(s);
    out.clear();
    enc.encode(Some(bounds), &o, &mut out).unwrap();
    out.clear();
    enc.encode(Some(bounds), &o, &mut out).unwrap();
    assert_eq!(out, hex("65"));
    // A type that is not allowed is refused and nothing is appended.
    out.clear();
    let (_, other) = decoded("4.1.7 ");
    assert_eq!(
        enc.encode(None, &other, &mut out),
        Err(Error::Invalid("order not allowed by the capability set"))
    );
    assert!(out.is_empty());
}

#[test]
fn an_encoder_accepts_either_index_of_a_listed_pair() {
    // MS-RDPBCGR 2.2.7.1.3 lists PolygonSC and PolygonCB at both 0x14 and 0x15, EllipseSC and
    // EllipseCB at both 0x19 and 0x1A.
    let flags = order_flags::NEGOTIATEORDERSUPPORT;
    for (index, dump) in [
        (0x15, "4.1.16 "),
        (0x14, "4.1.16 "),
        (0x1A, "4.1.19 "),
        (0x19, "4.1.19 "),
    ] {
        let (_, o) = decoded(dump);
        let s = OrderSupport::from_caps(&caps_with(flags, &[index], 0));
        let mut out = Vec::new();
        OrderEncoder::new()
            .with_support(s)
            .encode(None, &o, &mut out)
            .unwrap_or_else(|e| panic!("{index:#04x}: {e:?}"));
        assert!(!out.is_empty());
    }
    // The other pair's index does not help.
    let (_, o) = decoded("4.1.16 ");
    let s = OrderSupport::from_caps(&caps_with(flags, &[0x19], 0));
    assert!(
        OrderEncoder::new()
            .with_support(s)
            .encode(None, &o, &mut Vec::new())
            .is_err()
    );
}

// ---------------------------------------------------------------------------------------------
// Annotated secondary and alternate secondary dumps (4.2.7, 4.3.3 to 4.3.11)
// ---------------------------------------------------------------------------------------------

/// A header followed by `n` filler octets standing for the EMF+ records, bitmap block or other
/// opaque data the page describes but does not print in full.
fn with_filler(header: &str, n: usize) -> Vec<u8> {
    let mut v = hex(header);
    v.extend((0..n).map(|i| (i % 251) as u8));
    v
}

const CACHE_BITMAP_REV3: &str = "03 37 00 30 0c 08 ff 7f 35 50 ec bc 74 52 65 b7 20 00 00 00 05 00 02 00 \
     28 00 00 00 5b 4f 45 ff 5b 4f 45 ff 5b 4f 45 ff 5b 4f 45 ff 5b 4f 45 ff 5b 50 45 ff 5b 50 45 ff \
     5b 50 45 ff 5b 50 45 ff 5b 50 45 ff";

#[test]
fn cache_bitmap_revision_3_example() {
    // SPEC 4.2.7, verbatim: 68 octets; orderLength 0x37 + 13.
    let b = hex(CACHE_BITMAP_REV3);
    assert_eq!(b.len(), 68);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 68);
    let Order::CacheBitmapV3(x) = o else { panic!() };
    // extraFlags 0x0c30: cacheId 0, bitsPerPixelId 6 (32 bpp), flags 0x18.
    assert_eq!((x.cache_id, x.bits_per_pixel_id, x.flags), (0, 6, 0x18));
    assert_eq!(x.bits_per_pixel(), Some(32));
    assert_eq!(x.flags, CBR3_DO_NOT_CACHE | CBR3_IGNORABLE_FLAG);
    assert!(x.do_not_cache());
    // CBR3_DO_NOT_CACHE: the cacheIndex is the waiting-list index 32767.
    assert_eq!(x.cache_index, BITMAPCACHE_WAITING_LIST_INDEX);
    assert_eq!((x.key1, x.key2), (0xbcec_5035, 0xb765_5274));
    assert_eq!(x.bitmap_data.len(), 52);
    let e = x.extended_bitmap_data().unwrap();
    assert_eq!((e.bpp, e.flags, e.reserved, e.codec_id), (32, 0, 0, 0));
    assert_eq!((e.width, e.height, e.header), (5, 2, None));
    assert_eq!(e.data.len(), 40);
    // 5 x 2 pixels at 32 bpp uncompressed is the 40 octets bitmapDataLength states.
    assert_eq!(
        e.data.len(),
        usize::from(e.width) * usize::from(e.height) * 4
    );
    assert_eq!(e.data[..4], [0x5b, 0x4f, 0x45, 0xff]);
    assert_eq!(e.data[36..], [0x5b, 0x50, 0x45, 0xff]);
    assert_eq!(e.to_bytes().unwrap(), x.bitmap_data);
    prefixes_fail(&OrderDecoder::new(), &b);
    // Every strict prefix of the extended bitmap data is refused as well.
    for k in 0..x.bitmap_data.len() {
        assert!(
            ExtendedBitmapData::parse(&x.bitmap_data[..k]).is_err(),
            "prefix {k}"
        );
    }
    // A bitmapDataLength that disagrees with the octets present, either way, is refused.
    let mut bad = x.bitmap_data.clone();
    bad[8] = 41;
    assert_eq!(
        ExtendedBitmapData::parse(&bad),
        Err(Error::Invalid("extended bitmap data length"))
    );
    bad[8] = 39;
    assert!(ExtendedBitmapData::parse(&bad).is_err());
    // A length of nearly 4 GiB allocates nothing.
    bad[8..12].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(ExtendedBitmapData::parse(&bad).is_err());
}

#[test]
fn extended_bitmap_data_with_the_compressed_bitmap_header() {
    // DERIVED from the layouts of MS-RDPBCGR 2.2.9.2.1.1 and 2.2.9.2.1.1.1: EX_COMPRESSED_BITMAP_HEADER_PRESENT
    // (flags 0x01) puts a 24-octet header (high id, low id, milliseconds, seconds) before the data.
    let mut b = hex("18 01 00 02 04 00 03 00 03 00 00 00");
    b.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    b.extend_from_slice(&0x5566_7788u32.to_le_bytes());
    b.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    b.extend_from_slice(&0x1112_1314_1516_1718u64.to_le_bytes());
    b.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    let e = ExtendedBitmapData::parse(&b).unwrap();
    assert_eq!(
        (e.bpp, e.flags, e.codec_id, e.width, e.height),
        (24, 1, 2, 4, 3)
    );
    assert_eq!(
        e.header,
        Some(ExBitmapDataHeader {
            high_unique_id: 0x1122_3344,
            low_unique_id: 0x5566_7788,
            tm_milliseconds: 0x0102_0304_0506_0708,
            tm_seconds: 0x1112_1314_1516_1718,
        })
    );
    assert_eq!(e.data, [0xaa, 0xbb, 0xcc]);
    assert_eq!(e.to_bytes().unwrap(), b);
    // The flag follows the header on writing, whatever `flags` says.
    let mut e2 = e.clone();
    e2.flags = 0;
    assert_eq!(e2.to_bytes().unwrap(), b);
    e2.header = None;
    let plain = e2.to_bytes().unwrap();
    assert_eq!(plain.len(), 12 + 3);
    assert_eq!(plain[1], 0);
    assert_eq!(ExtendedBitmapData::parse(&plain).unwrap().header, None);
    // A header cut short.
    assert_eq!(ExtendedBitmapData::parse(&b[..20]), Err(Error::Truncated));
}

#[test]
fn annotated_alternate_secondary_create_ninegrid_stream_bitmap_first() {
    // SPEC 4.3.3, verbatim (24 octets).
    let b = hex("12 20 41 00 08 00 ab 01 05 00 00 00 00 00 07 00 07 00 02 00 01 00 00 00");
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 24);
    let Order::CreateNineGridBitmap(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.bitmap_bpp, x.bitmap_id, x.cx, x.cy, x.fl_flags),
        (32, 0x41, 8, 427, 5)
    );
    assert_eq!(
        x.fl_flags,
        rdpkit::orders::dsdng::STRETCH | rdpkit::orders::dsdng::PERPIXELALPHA
    );
    assert_eq!(
        (x.left_width, x.right_width, x.top_height, x.bottom_height),
        (0, 7, 7, 2)
    );
    assert_eq!(x.cr_transparent, 1);
    // TS_COLORREF: red 1, green 0, blue 0, zeroPad 0.
    assert_eq!(x.transparent_color(), (1, 0, 0));
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.3.4, verbatim (15 header octets and the 378-octet compressed block): the dump's
    // last row ends "4b dc 28 e7 02".
    let b = hex("0a 07 20 01 00 04 00 1e 00 7a 01 00 00 7a 01 \
         02 1c df 60 02 90 df 60 02 fc 19 f5 6c 8f 6a 9a 02 \
         5f 07 00 00 88 df 60 02 02 00 00 00 a8 e6 8d 02 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 01 00 00 00 01 00 00 00 84 df 60 02 \
         6f e3 28 e7 08 00 00 00 05 40 00 80 00 00 00 00 \
         ee 71 9a 02 a8 e0 60 02 e3 57 ec 6c 02 00 00 00 \
         8f 6a 9a 02 5f 07 00 00 90 e0 60 02 04 00 00 00 \
         05 73 9a 02 1f e7 99 02 1e 00 00 00 01 00 00 00 \
         a8 e6 8d 02 01 00 00 00 d0 df 60 02 02 00 00 00 \
         fc c3 38 00 ff 17 00 00 10 2f 99 02 0f 73 9a 02 \
         00 00 00 00 f0 2e 99 02 ba ed 7c 02 00 00 00 01 \
         8d 6a 9a 02 ff ff 00 00 00 00 00 00 00 2f 99 02 \
         48 52 f8 00 0d 00 00 00 00 00 00 00 04 00 00 00 \
         ba ed 7c 02 00 00 00 00 0a 00 00 00 00 01 00 00 \
         0a 00 00 00 10 33 99 02 ee 71 9a 02 10 73 99 02 \
         ff 1f 00 00 ff ff 00 00 ff ff 00 00 68 e0 60 02 \
         1a 4c ed 6c d0 ec 7c 02 ea 00 00 00 00 00 00 00 \
         b8 e1 60 02 a8 e1 60 02 f0 2e 99 02 02 00 00 00 \
         02 00 00 00 04 00 00 00 87 dc 28 e7 b0 e0 60 02 \
         01 62 e5 6c 08 00 00 00 04 00 00 00 00 00 00 00 \
         08 00 00 00 8f 6a 9a 02 8f 6a 9a 02 5f 07 00 00 \
         00 00 00 00 c8 d8 7a 02 ee 71 9a 02 00 00 00 00 \
         00 00 00 00 4b dc 28 e7 02");
    assert_eq!(b.len(), 0x189);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 0x189);
    let Order::StreamBitmapFirst(x) = o else {
        panic!()
    };
    assert_eq!(
        x.bitmap_flags,
        rdpkit::orders::STREAM_BITMAP_END
            | rdpkit::orders::STREAM_BITMAP_COMPRESSED
            | rdpkit::orders::STREAM_BITMAP_REV2
    );
    assert_eq!(
        (
            x.bitmap_bpp,
            x.bitmap_type,
            x.width,
            x.height,
            x.bitmap_size
        ),
        (
            32,
            rdpkit::orders::TS_DRAW_NINEGRID_BITMAP_CACHE,
            4,
            30,
            378
        )
    );
    assert_eq!(x.block.len(), 378);
    assert_eq!(x.block[0], 0x02);
    assert_eq!(x.block[373..], [0x4b, 0xdc, 0x28, 0xe7, 0x02]);
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn annotated_alternate_secondary_stream_bitmap_next() {
    // SPEC 4.3.5: the header octets and the first ten block octets are the dump's; the page
    // prints the first 70 and last 22 of the 4096 block octets, the rest here is DERIVED filler.
    let mut b = hex("0e 02 01 00 00 10 ff 03 71 f8 f8 f8 ff 03 c0 01");
    b.extend((b.len()..6 + 4096).map(|i| (i % 251) as u8));
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 6 + 4096);
    let Order::StreamBitmapNext(x) = o else {
        panic!()
    };
    assert_eq!(
        (x.bitmap_flags, x.bitmap_type),
        (
            rdpkit::orders::STREAM_BITMAP_COMPRESSED,
            rdpkit::orders::TS_DRAW_NINEGRID_BITMAP_CACHE
        )
    );
    assert_eq!(x.block.len(), 4096);
    assert_eq!(
        x.block[..10],
        [0xff, 0x03, 0x71, 0xf8, 0xf8, 0xf8, 0xff, 0x03, 0xc0, 0x01]
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn annotated_alternate_secondary_gdi_plus_cache_orders() {
    use rdpkit::orders::gdip_cache_type as ct;
    // SPEC 4.3.6.1: Draw GDI+ Cache First, header verbatim, 4096 EMF+ octets (filler).
    let b = with_filler("22 00 04 00 00 00 00 10 1c 22 00 00", 4096);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 12 + 4096);
    let Order::GdiPlusCache(x) = o else { panic!() };
    assert_eq!(
        (
            x.order_type,
            x.flags,
            x.cache_type,
            x.cache_index,
            x.total_size
        ),
        (8, 0, ct::OBJECT_IMAGE, 0, Some(8732))
    );
    assert_eq!(x.emf_records.len(), 4096);
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.3.6.2, verbatim in full (12 header octets and 40 EMF+ octets).
    let b = hex("22 00 01 00 08 00 28 00 28 00 00 00 \
         00 00 00 00 00 00 00 01 00 00 00 00 04 00 03 03 00 00 80 3f \
         00 00 00 00 00 00 00 00 00 00 80 3f 00 00 20 43 00 00 00 00");
    assert_eq!(b.len(), 52);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 52);
    let Order::GdiPlusCache(x) = o else { panic!() };
    assert_eq!(
        (x.order_type, x.cache_type, x.cache_index, x.total_size),
        (8, ct::GRAPHICS_DATA, 8, Some(40))
    );
    assert_eq!(x.emf_records, b[12..]);
    assert_eq!(x.emf_records[7], 0x01);
    assert_eq!(x.emf_records[32..36], [0x00, 0x00, 0x20, 0x43]);
    prefixes_fail(&OrderDecoder::new(), &b);

    // SPEC 4.3.7: Cache Next, header verbatim (no total size), 4096 octets.
    let b = with_filler("26 00 04 00 00 00 00 10", 4096);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 8 + 4096);
    let Order::GdiPlusCache(x) = o else { panic!() };
    assert_eq!(
        (x.order_type, x.cache_type, x.cache_index, x.total_size),
        (9, ct::OBJECT_IMAGE, 0, None)
    );
    assert_eq!(x.emf_records.len(), 4096);

    // SPEC 4.3.8: Cache End, header verbatim, 540 octets, total 8732.
    let b = with_filler("2a 00 04 00 00 00 1c 02 1c 22 00 00", 540);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 12 + 540);
    let Order::GdiPlusCache(x) = o else { panic!() };
    assert_eq!(
        (x.order_type, x.cache_type, x.cache_index, x.total_size),
        (10, ct::OBJECT_IMAGE, 0, Some(8732))
    );
    assert_eq!(x.emf_records.len(), 540);
    prefixes_fail(&OrderDecoder::new(), &b);
}

#[test]
fn annotated_alternate_secondary_gdi_plus_draw_orders() {
    // SPEC 4.3.9: Draw GDI+ First, header verbatim (pad 0x24, cbSize 4096, cbTotalSize and
    // cbTotalEmfSize 8740), 4096 filler octets.
    let b = with_filler("16 24 00 10 24 22 00 00 24 22 00 00", 4096);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 12 + 4096);
    let Order::GdiPlusDraw(x) = o else { panic!() };
    assert_eq!(
        (
            x.order_type,
            x.total_size,
            x.total_emf_size,
            x.emf_records.len()
        ),
        (5, Some(8740), Some(8740), 4096)
    );
    prefixes_fail(&OrderDecoder::new(), &b);
    // SPEC 4.3.10: Draw GDI+ Next, header verbatim (pad 0xef, cbSize 4096, no totals).
    let b = with_filler("1a ef 00 10", 4096);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 4 + 4096);
    let Order::GdiPlusDraw(x) = o else { panic!() };
    assert_eq!(
        (
            x.order_type,
            x.total_size,
            x.total_emf_size,
            x.emf_records.len()
        ),
        (6, None, None, 4096)
    );
    // SPEC 4.3.11: Draw GDI+ End, header verbatim (pad 0xe7, cbSize 548, totals 8740).
    let b = with_filler("1e e7 24 02 24 22 00 00 24 22 00 00", 548);
    let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
    assert_eq!(n, 12 + 548);
    let Order::GdiPlusDraw(x) = o else { panic!() };
    assert_eq!(
        (
            x.order_type,
            x.total_size,
            x.total_emf_size,
            x.emf_records.len()
        ),
        (7, Some(8740), Some(8740), 548)
    );
    prefixes_fail(&OrderDecoder::new(), &b);
}

// ---------------------------------------------------------------------------------------------
// Cache Brush data, Save Bitmap arithmetic (4.5), glyph images (4.6)
// ---------------------------------------------------------------------------------------------

#[test]
fn cache_brush_data_is_typed() {
    // SPEC 4.2.6: a mono brush. The rows are stored bottom row first and the page prints octet
    // 0xaa as "1 0 1 0 1 0 1 0" (column 0 is the most significant bit).
    let b = hex("03 07 00 00 00 07 00 01 08 08 81 08 aa 55 aa 55 aa 55 aa 55");
    let (o, _) = OrderDecoder::new().decode_order(&b).unwrap();
    let Order::CacheBrush(x) = o else { panic!() };
    let BrushData::Mono(rows) = x.data().unwrap() else {
        panic!()
    };
    assert_eq!(rows, [0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55]);
    // The top row (y = 0) is the last octet, 0x55: 0 1 0 1 ...
    assert!(!BrushData::mono_pixel(&rows, 0, 0) && BrushData::mono_pixel(&rows, 1, 0));
    assert!(BrushData::mono_pixel(&rows, 0, 1) && !BrushData::mono_pixel(&rows, 1, 1));
    assert!(!BrushData::mono_pixel(&rows, 8, 0) && !BrushData::mono_pixel(&rows, 0, 8));
    // A mono brush of another length, an unknown format.
    let mut bad = x.clone();
    bad.brush_data.pop();
    assert_eq!(bad.data(), Err(Error::Invalid("mono brush length")));
    let mut bad = x.clone();
    bad.bitmap_format = 2;
    assert_eq!(bad.data(), Err(Error::Invalid("brush bitmap format")));

    // DERIVED from 2.2.2.2.1.2.7 and 2.2.2.2.1.2.7.1: the compressed colour brush is 16 pixel
    // octets and four colour entries; iBytes is 20, 24, 28 and 32 for 8, 16, 24 and 32 bpp.
    for (format, size, ibytes) in [(3u8, 1usize, 20usize), (4, 2, 24), (5, 3, 28), (6, 4, 32)] {
        let mut data: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(17)).collect();
        for c in 0..4u8 {
            for k in 0..size {
                data.push(0x10 * (c + 1) + k as u8);
            }
        }
        assert_eq!(data.len(), ibytes);
        let br = CompressedColorBrush::parse(format, &data).unwrap();
        assert_eq!(br.color_size, size);
        assert_eq!(br.pixels[..4], [0, 17, 34, 51]);
        // Entry 0 is the octets 0x10, 0x11, 0x12, 0x13 (as many as the size), little-endian.
        let first: u32 = (0..size).map(|k| (0x10 + k as u32) << (8 * k)).sum();
        assert_eq!(br.colors[0], first);
        assert_eq!(br.to_bytes(), data);
        let cb = rdpkit::orders::CacheBrush {
            cache_entry: 1,
            bitmap_format: format,
            cx: 8,
            cy: 8,
            style: 0,
            brush_data: data.clone(),
        };
        assert_eq!(cb.data().unwrap(), BrushData::Compressed(br));
        // One octet short or long is not a compressed brush: the parser refuses, and Cache Brush
        // data of another length is the uncompressed copy.
        assert_eq!(
            CompressedColorBrush::parse(format, &data[1..]),
            Err(Error::Invalid("compressed brush length"))
        );
        let mut raw = data.clone();
        raw.push(0);
        let cb = rdpkit::orders::CacheBrush {
            brush_data: raw.clone(),
            ..cb
        };
        assert_eq!(cb.data().unwrap(), BrushData::Raw(raw));
    }
    assert_eq!(
        CompressedColorBrush::parse(1, &[0; 20]),
        Err(Error::Invalid("compressed brush colour format"))
    );
}

#[test]
fn save_bitmap_arithmetic_from_the_page() {
    // SPEC 4.5: a 127 x 134 rectangle, X granularity 1, Y granularity 20.
    assert_eq!(save_bitmap_area(127, 134, 1, 20), Ok(17_780));
    assert_eq!(save_bitmap_position_xy(17_780, 20), Ok((409, 20)));
    // The area rounds each side up to its granularity.
    assert_eq!(save_bitmap_area(1, 1, 1, 20), Ok(20));
    assert_eq!(save_bitmap_area(21, 20, 10, 20), Ok(30 * 20));
    assert_eq!(save_bitmap_position_xy(0, 20), Ok((0, 0)));
    // The 4.1.12 dump's SavedBitmapPosition 0x4574 = 17780 is the same position.
    let (_, o) = decoded("4.1.12 ");
    let PrimaryOrder::SaveBitmap(x) = o else {
        panic!()
    };
    assert_eq!(x.saved_bitmap_position, 17_780);
    assert_eq!(
        save_bitmap_position_xy(x.saved_bitmap_position, 20),
        Ok((409, 20))
    );
    // A zero granularity and an area that does not fit 32 bits.
    assert_eq!(
        save_bitmap_area(1, 1, 0, 20),
        Err(Error::Invalid("save bitmap granularity"))
    );
    assert_eq!(
        save_bitmap_position_xy(1, 0),
        Err(Error::Invalid("save bitmap granularity"))
    );
    assert_eq!(
        save_bitmap_area(u16::MAX, u16::MAX, u16::MAX - 1, u16::MAX - 1),
        Err(Error::Invalid("save bitmap area"))
    );
    assert_eq!(
        save_bitmap_area(u16::MAX, u16::MAX, 1, 1),
        Ok(4_294_836_225)
    );
    // Operation values.
    assert_eq!(
        (rdpkit::orders::SV_SAVEBITS, rdpkit::orders::SV_RESTOREBITS),
        (0, 1)
    );
    assert_eq!(x.operation, rdpkit::orders::SV_SAVEBITS);
}

#[test]
fn glyph_images_of_the_page_fit_the_cache_glyph_revision_2_layout() {
    // SPEC 4.6.1 and 4.6.2 give the 1 bpp bitmaps of "d" (5 x 9, origin (0, -9)) and "p" (5 x 8,
    // origin (0, -6)); the Cache Glyph (Revision 2) wrapper here is DERIVED. The bitmap is padded
    // to a multiple of four octets: 9 octets become 12, 8 stay 8.
    for (cx, cy, y, bitmap, padded) in [
        (
            5u8,
            9u8,
            0x49u8,
            vec![0x08, 0x08, 0x08, 0x78, 0x88, 0x88, 0x88, 0x88, 0x78],
            12usize,
        ),
        (
            5,
            8,
            0x46,
            vec![0xF0, 0x88, 0x88, 0x88, 0x88, 0xF0, 0x80, 0x80],
            8,
        ),
    ] {
        // y: TWO_BYTE_SIGNED_ENCODING of -9 is 0x49 and of -6 is 0x46 (sign bit 0x40).
        let mut body = vec![0x01, 0x00, y, cx, cy];
        let mut aj = bitmap.clone();
        aj.resize(padded, 0);
        body.extend_from_slice(&aj);
        let mut b = vec![0x03, 0, 0, 0x20, 0x01, 0x03];
        b.extend_from_slice(&body);
        let len = i16::try_from(b.len() - 13).unwrap();
        b[1..3].copy_from_slice(&len.to_le_bytes());
        let (o, n) = OrderDecoder::new().decode_order(&b).unwrap();
        assert_eq!(n, b.len());
        let Order::CacheGlyphV2(x) = o else { panic!() };
        let g = &x.glyphs[0];
        assert_eq!(
            (
                g.x,
                g.y,
                u8::try_from(g.cx).unwrap(),
                u8::try_from(g.cy).unwrap()
            ),
            (0, -i16::from(y & 0x3f), cx, cy)
        );
        assert_eq!(g.aj.len(), padded);
        assert_eq!(g.aj[..bitmap.len()], bitmap[..]);
        prefixes_fail(&OrderDecoder::new(), &b);
    }
}

// ---- Client error PDUs (MS-RDPEGDI 2.2.2.3) --------------------------------------------------

/// The decrypted PDUs of MS-RDPEGDI 4.8.1 to 4.8.4 (SPEC), with their uninitialised
/// `uncompressedLength` of 0xC0C0.
const BITMAP_CACHE_ERROR: &str = "1e 00 17 00 ef 03 ea 03 01 00 00 01 c0 c0 2c 00 00 00 \
     01 00 00 00 02 01 00 00 00 00 00 00";
const OFFSCREEN_ERROR: &str = "16 00 17 00 ef 03 ea 03 01 00 00 01 c0 c0 2e 00 00 00 01 00 00 00";
const NINEGRID_ERROR: &str = "16 00 17 00 ef 03 ea 03 01 00 00 01 c0 c0 30 00 00 00 01 00 00 00";
const GDIPLUS_ERROR: &str = "16 00 17 00 ef 03 ea 03 01 00 00 01 c0 c0 31 00 00 00 01 00 00 00";

fn error_dumps() -> [(&'static str, ClientErrorPdu); 4] {
    [
        (
            BITMAP_CACHE_ERROR,
            ClientErrorPdu::BitmapCache(vec![BitmapCacheErrorInfo {
                cache_id: 2,
                flags: BC_ERR_FLUSH_CACHE,
                new_num_entries: 0,
            }]),
        ),
        (OFFSCREEN_ERROR, ClientErrorPdu::OffscreenCache),
        (NINEGRID_ERROR, ClientErrorPdu::DrawNineGrid),
        (GDIPLUS_ERROR, ClientErrorPdu::GdiPlus),
    ]
}

#[test]
fn client_error_pdu_dumps_decode_and_re_encode() {
    for (dump, expected) in error_dumps() {
        let wire = hex(dump);
        let pdu = DataPdu::decode(&wire).unwrap();
        let DataBody::Other { pdu_type2, data } = &pdu.body else {
            panic!("{:?}", pdu.body)
        };
        assert_eq!(
            ClientErrorPdu::decode(*pdu_type2, data),
            Ok(expected.clone())
        );
        let built = DataPdu {
            body: DataBody::Other {
                pdu_type2: expected.pdu_type2(),
                data: expected.encode().unwrap(),
            },
            ..pdu
        };
        assert_eq!(built.encode().unwrap(), wire, "{expected:?}");
    }
}

#[test]
fn a_bitmap_cache_error_with_two_blocks_keeps_every_field() {
    // DERIVED from 2.2.2.3.1.1 and 2.2.2.3.1.1.1; pads are ignored on receipt.
    let error = ClientErrorPdu::BitmapCache(vec![
        BitmapCacheErrorInfo {
            cache_id: 0,
            flags: BC_ERR_NEWNUMENTRIES_VALID,
            new_num_entries: 0x0102_0304,
        },
        BitmapCacheErrorInfo {
            cache_id: 4,
            flags: BC_ERR_FLUSH_CACHE | BC_ERR_NEWNUMENTRIES_VALID,
            new_num_entries: 5,
        },
    ]);
    let body = hex("02 00 00 00 00 02 00 00 04 03 02 01 04 03 00 00 05 00 00 00");
    assert_eq!(error.encode().unwrap(), body);
    let mut padded = body.clone();
    for i in [1, 2, 3, 6, 7, 14, 15] {
        padded[i] = 0xaa;
    }
    assert_eq!(
        ClientErrorPdu::decode(PDUTYPE2_BITMAPCACHE_ERROR, &padded),
        Ok(error)
    );
}

#[test]
fn client_error_pdus_refuse_hostile_input() {
    for (dump, error) in error_dumps() {
        let body = &hex(dump)[18..];
        let kind = error.pdu_type2();
        for len in 0..body.len() {
            assert_eq!(
                ClientErrorPdu::decode(kind, &body[..len]),
                Err(Error::Truncated),
                "{kind:#x} {len}"
            );
        }
        let mut long = body.to_vec();
        long.push(0);
        assert!(matches!(
            ClientErrorPdu::decode(kind, &long),
            Err(Error::Invalid(_))
        ));
    }
    // NumInfoBlocks above and below the data.
    let mut body = hex(BITMAP_CACHE_ERROR)[18..].to_vec();
    body[0] = 255;
    assert_eq!(
        ClientErrorPdu::decode(PDUTYPE2_BITMAPCACHE_ERROR, &body),
        Err(Error::Truncated)
    );
    body[0] = 0;
    assert!(matches!(
        ClientErrorPdu::decode(PDUTYPE2_BITMAPCACHE_ERROR, &body),
        Err(Error::Invalid(_))
    ));
    // The flags of the other three MUST be 1.
    for kind in [
        PDUTYPE2_OFFSCRCACHE_ERROR,
        PDUTYPE2_DRAWNINEGRID_ERROR,
        PDUTYPE2_DRAWGDIPLUS_ERROR,
    ] {
        for flags in [0u32, 2, 3, 0x0100_0000] {
            assert!(matches!(
                ClientErrorPdu::decode(kind, &flags.to_le_bytes()),
                Err(Error::Invalid(_))
            ));
        }
    }
    assert!(matches!(
        ClientErrorPdu::decode(0x2f, &[1, 0, 0, 0]),
        Err(Error::Unsupported(_))
    ));
    let info = BitmapCacheErrorInfo {
        cache_id: 0,
        flags: 0,
        new_num_entries: 0,
    };
    assert!(
        ClientErrorPdu::BitmapCache(vec![info; 255])
            .encode()
            .is_ok()
    );
    assert!(matches!(
        ClientErrorPdu::BitmapCache(vec![info; 256]).encode(),
        Err(Error::TooLong(_))
    ));
}
