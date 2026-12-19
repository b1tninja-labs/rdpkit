//! Row `rdp.screen.glyph`: `Screen::apply_orders` paints the glyph orders.
//!
//! The glyph bitmaps are the specification's own: the "d" of MS-RDPEGDI 4.6.1 and the "h" of the
//! `FastGlyph` dump in 4.1.15. Every expected pixel is derived by hand from the field rules and
//! the readings recorded in `docs/notes/screen.md` ("Glyph orders"); no server session is used.

#![allow(clippy::cast_possible_wrap, clippy::many_single_char_names)]

use rdpkit::caps::{Bitmap, CapabilitySet};
use rdpkit::orders::{
    Bounds, CacheGlyphV1, CacheGlyphV2, Color, FastText, GlyphIndex, GlyphRev1, GlyphRev2, Order,
    PrimaryOrder,
};
use rdpkit::screen::{OrderLimits, Screen, Unsupported};
use rdpkit::session::Event;

fn screen(w: u16, h: u16) -> Screen {
    let mut s = Screen::new();
    s.on_event(&Event::ServerCapabilities {
        capabilities: vec![CapabilitySet::Bitmap(Bitmap {
            preferred_bits_per_pixel: 24,
            receive_1_bit_per_pixel: 1,
            receive_4_bits_per_pixel: 1,
            receive_8_bits_per_pixel: 1,
            desktop_width: w,
            desktop_height: h,
            desktop_resize_flag: 1,
            bitmap_compression_flag: 1,
            high_color_flags: 0,
            drawing_flags: 0,
            multiple_rectangle_support: 1,
        })],
        session_id: 0,
    })
    .unwrap();
    // A tag colour everywhere, so an untouched pixel is told from a painted black one.
    s.apply_orders(&[Order::Primary {
        bounds: None,
        order: PrimaryOrder::OpaqueRect(rdpkit::orders::OpaqueRect {
            left: 0,
            top: 0,
            width: w as i16,
            height: h as i16,
            color: rgb(TAG),
        }),
    }]);
    s.take_dirty();
    s
}

const TAG: u32 = 0x12_3456;
const RED: u32 = 0xFF_0000;
const GREEN: u32 = 0x00_FF00;
const YELLOW: u32 = 0xFF_FF00;
const BLACK: u32 = 0;

fn clean(s: &Screen) {
    assert_eq!(s.unsupported(), vec![]);
    assert_eq!(s.unrendered_orders(), 0);
}

fn rgb(c: u32) -> Color {
    let [b, g, r, _] = c.to_le_bytes();
    Color {
        red_or_index: r,
        green: g,
        blue: b,
    }
}

fn px(s: &Screen, x: usize, y: usize) -> u32 {
    let (w, _) = s.size().unwrap();
    let at = (y * w + x) * 4;
    let p = &s.bgra().unwrap()[at..at + 4];
    u32::from_le_bytes([p[0], p[1], p[2], 0])
}

/// The "d" of MS-RDPEGDI 4.6.1: 5 by 9, origin (0, -9), padded to 12 octets.
fn d_glyph(index: u8) -> GlyphRev2 {
    let mut aj = vec![0x08, 0x08, 0x08, 0x78, 0x88, 0x88, 0x88, 0x88, 0x78];
    aj.resize(12, 0);
    GlyphRev2 {
        cache_index: index,
        x: 0,
        y: -9,
        cx: 5,
        cy: 9,
        aj,
    }
}

/// A 2 by 2 glyph with the top left and bottom right pixels set, origin (0, 0).
fn dots(index: u8) -> GlyphRev2 {
    GlyphRev2 {
        cache_index: index,
        x: 0,
        y: 0,
        cx: 2,
        cy: 2,
        aj: vec![0x80, 0x40, 0, 0],
    }
}

fn cache_v2(cache_id: u8, glyphs: Vec<GlyphRev2>) -> Order {
    Order::CacheGlyphV2(CacheGlyphV2 {
        cache_id,
        glyphs,
        unicode: None,
    })
}

fn primary(order: PrimaryOrder) -> Order {
    Order::Primary {
        bounds: None,
        order,
    }
}

fn index_order(cache_id: u8, accel: u8, inc: u8, at: (i16, i16), bytes: &[u8]) -> GlyphIndex {
    GlyphIndex {
        cache_id,
        fl_accel: accel,
        char_inc: inc,
        op_redundant: 1,
        back: rgb(RED),
        fore: rgb(GREEN),
        x: at.0,
        y: at.1,
        variable_bytes: bytes.to_vec(),
        ..GlyphIndex::default()
    }
}

fn fast(cache_id: u8, accel: u8, inc: u8, at: (i16, i16), bytes: &[u8]) -> FastText {
    FastText {
        cache_id,
        f_drawing: u16::from_be_bytes([accel, inc]),
        back: rgb(RED),
        fore: rgb(GREEN),
        // Opaque rectangle absent: OPRECT_*_ABSENT flags 0x0F with bottom -32768.
        op_top: 0x0F,
        op_bottom: i16::MIN,
        bk_left: 0,
        bk_top: 0,
        bk_right: 0,
        bk_bottom: 0,
        x: at.0,
        y: at.1,
        variable_bytes: bytes.to_vec(),
        ..FastText::default()
    }
}

/// The set pixels of the "d" at its top left corner `(left, top)`, as `(x, y)` offsets.
fn d_pixels() -> Vec<(usize, usize)> {
    let rows = [0x08u8, 0x08, 0x08, 0x78, 0x88, 0x88, 0x88, 0x88, 0x78];
    let mut v = vec![];
    for (y, r) in rows.iter().enumerate() {
        for x in 0..5 {
            if r & (0x80 >> x) != 0 {
                v.push((x, y));
            }
        }
    }
    v
}

fn assert_d(s: &Screen, left: usize, top: usize, ink: u32) {
    let set = d_pixels();
    for y in 0..9 {
        for x in 0..5 {
            let want = if set.contains(&(x, y)) { ink } else { TAG };
            assert_eq!(px(s, left + x, top + y), want, "pixel {x},{y} of the d");
        }
    }
}

#[test]
fn glyph_index_places_glyphs_by_their_deltas_and_origin() {
    let mut s = screen(80, 40);
    // Glyphs 0 ("d") and 1 (dots) in cache 3; deltas 0 then 8 (SO_HORIZONTAL | DEFAULT).
    s.apply_orders(&[
        cache_v2(3, vec![d_glyph(0), dots(1)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            3,
            0x03,
            0,
            (10, 20),
            &[0, 0, 1, 8],
        ))),
    ]);
    assert_eq!(s.unrendered_orders(), 0);
    clean(&s);
    // "d": origin (10, 20), glyph y = -9, so its top left is (10, 11).
    assert_d(&s, 10, 11, RED);
    // dots at the origin + 8: (18, 20) and (19, 21).
    assert_eq!(px(&s, 18, 20), RED);
    assert_eq!(px(&s, 19, 21), RED);
    assert_eq!(px(&s, 19, 20), TAG);
    assert_eq!(px(&s, 18, 21), TAG);
}

#[test]
fn the_opaque_rectangle_is_filled_with_forecolor_unless_redundant() {
    let mut s = screen(40, 20);
    let mut o = index_order(0, 0x03, 0, (5, 5), &[0, 0]);
    o.op_redundant = 0;
    o.op_left = 2;
    o.op_top = 3;
    o.op_right = 8;
    o.op_bottom = 6;
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(o.clone())),
    ]);
    clean(&s);
    // Right and bottom are exclusive (a chosen reading): x 2..8, y 3..6.
    assert_eq!(px(&s, 2, 3), GREEN);
    assert_eq!(px(&s, 7, 5), GREEN);
    assert_eq!(px(&s, 8, 5), TAG);
    assert_eq!(px(&s, 7, 6), TAG);
    assert_eq!(px(&s, 1, 3), TAG);
    // The glyph is drawn over the rectangle, in BackColor.
    assert_eq!(px(&s, 5, 5), RED);
    assert_eq!(px(&s, 6, 6), RED);
    // A redundant rectangle is not filled.
    let mut s = screen(40, 20);
    o.op_redundant = 1;
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(o)),
    ]);
    assert_eq!(px(&s, 2, 3), TAG);
    assert_eq!(px(&s, 5, 5), RED);
}

#[test]
fn a_fixed_pitch_font_has_no_delta_bytes() {
    let mut s = screen(60, 20);
    // ulCharInc 7: three glyphs, no delta bytes.
    s.apply_orders(&[
        cache_v2(1, vec![dots(0), dots(1), dots(2)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            1,
            0x03,
            7,
            (4, 4),
            &[0, 1, 2],
        ))),
    ]);
    clean(&s);
    for x in [4, 11, 18] {
        assert_eq!(px(&s, x, 4), RED, "dot at {x}");
        assert_eq!(px(&s, x + 1, 5), RED);
    }
    assert_eq!(px(&s, 8, 4), TAG);
}

#[test]
fn a_delta_above_127_is_three_octets_and_the_direction_follows_the_flags() {
    let mut s = screen(200, 80);
    // 0x80 then 300 (0x012C) little endian: the second glyph is 300 away, off this screen, so
    // use 150 (0x0096) to stay inside.
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (10, 10),
            &[0, 0, 0, 0x80, 0x96, 0x00],
        ))),
    ]);
    clean(&s);
    assert_eq!(px(&s, 10, 10), RED);
    assert_eq!(px(&s, 160, 10), RED);
    // Vertical (SO_VERTICAL | SO_REVERSED): the delta moves up the y axis.
    let mut s = screen(40, 60);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x01 | 0x04 | 0x08,
            0,
            (10, 40),
            &[0, 0, 0, 12],
        ))),
    ]);
    clean(&s);
    assert_eq!(px(&s, 10, 40), RED);
    assert_eq!(px(&s, 10, 28), RED);
    assert_eq!(px(&s, 22, 40), TAG);
}

#[test]
fn add_stores_a_fragment_and_use_replays_it() {
    let mut s = screen(100, 20);
    // Three glyphs (deltas 0, 4, 4) then ADD to fragment 9 with the 6 octets of them.
    let add = [0, 0, 0, 4, 0, 4, 0xFF, 9, 6];
    // USE fragment 9 at delta 30 from the order's origin: glyphs at 30, 34, 38 from x 5.
    let replay = [0xFE, 9, 30];
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (5, 2),
            &add,
        ))),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (5, 10),
            &replay,
        ))),
    ]);
    clean(&s);
    for x in [5, 9, 13] {
        assert_eq!(px(&s, x, 2), RED, "added glyph at {x}");
    }
    for x in [35, 39, 43] {
        assert_eq!(px(&s, x, 10), RED, "replayed glyph at {x}");
    }
    assert_eq!(px(&s, 17, 2), TAG);
    assert_eq!(px(&s, 47, 10), TAG);
}

#[test]
fn fast_glyph_paints_the_specification_dump_and_caches_the_glyph() {
    // MS-RDPEGDI 4.1.15: cache 6, bounds (139,177)-(1068,189), BkRect (139,177,147,190),
    // OpTop 0x0D (flags: left, top, bottom absent), OpRight 32766, X absent, Y 187, and the
    // "h" glyph; BackColor absent (black), ForeColor 0xFFFF00 (RGB).
    let mut s = screen(1100, 200);
    let mut o = fast(
        6,
        0x03,
        0,
        (i16::MIN, 187),
        &[
            0x00, 0x01, 0x4a, 0x06, 0x0a, 0x80, 0x80, 0x80, 0xb8, 0xc4, 0x84, 0x84, 0x84, 0x84,
            0x84, 0x00, 0x00, 0x68, 0x00,
        ],
    );
    o.back = rgb(BLACK);
    o.fore = rgb(YELLOW);
    (o.bk_left, o.bk_top, o.bk_right, o.bk_bottom) = (139, 177, 147, 190);
    (o.op_left, o.op_top, o.op_right, o.op_bottom) = (0, 0x0D, 32766, i16::MIN);
    let order = Order::Primary {
        bounds: Some(Bounds {
            left: 139,
            top: 177,
            right: 1068,
            bottom: 189,
        }),
        order: PrimaryOrder::FastGlyph(o),
    };
    s.apply_orders(&[order]);
    clean(&s);
    // The opaque rectangle: x from 139, y 177..190 exclusive, cut by the inclusive bounds to
    // x 139..=1068, y 177..=189.
    assert_eq!(px(&s, 139, 177), YELLOW);
    assert_eq!(px(&s, 1068, 189), YELLOW);
    assert_eq!(px(&s, 1069, 189), TAG);
    assert_eq!(px(&s, 139, 190), TAG);
    assert_eq!(px(&s, 138, 177), TAG);
    // The "h": origin (139, 187), glyph (1, -10), so its top left is (140, 177).
    let rows = [0x80u8, 0x80, 0x80, 0xb8, 0xc4, 0x84, 0x84, 0x84, 0x84, 0x84];
    for (y, r) in rows.iter().enumerate() {
        for x in 0..6 {
            let want = if r & (0x80 >> x) != 0 { BLACK } else { YELLOW };
            assert_eq!(px(&s, 140 + x, 177 + y), want, "h pixel {x},{y}");
        }
    }
    // The glyph is now in cache 6, entry 0: a one-octet FastGlyph draws it again, elsewhere.
    let mut again = fast(6, 0x03, 0, (300, 100), &[0x00]);
    again.back = rgb(RED);
    s.apply_orders(&[primary(PrimaryOrder::FastGlyph(again))]);
    clean(&s);
    assert_eq!(px(&s, 301, 90), RED);
    assert_eq!(px(&s, 302, 90), TAG);
}

#[test]
fn fast_index_resolves_the_absent_origin_and_rectangle() {
    let mut s = screen(60, 30);
    let mut o = fast(2, 0x03, 0, (i16::MIN, 20), &[0, 0, 0, 6]);
    (o.bk_left, o.bk_top, o.bk_right, o.bk_bottom) = (10, 12, 30, 24);
    o.op_top = 0x0F; // all four coordinates are the background rectangle's
    s.apply_orders(&[
        cache_v2(2, vec![dots(0)]),
        primary(PrimaryOrder::FastIndex(o)),
    ]);
    clean(&s);
    assert_eq!(px(&s, 10, 12), GREEN);
    assert_eq!(px(&s, 29, 23), GREEN);
    assert_eq!(px(&s, 30, 23), TAG);
    // X is BkLeft: the glyphs are at 10 and 16, on y 20 (the glyph y is 0).
    assert_eq!(px(&s, 10, 20), RED);
    assert_eq!(px(&s, 16, 20), RED);
    assert_eq!(px(&s, 17, 21), RED);
}

#[test]
fn revision_1_cache_glyph_fills_the_same_cache() {
    let mut s = screen(30, 20);
    s.apply_orders(&[
        Order::CacheGlyphV1(CacheGlyphV1 {
            extra_flags: 0,
            cache_id: 4,
            glyphs: vec![GlyphRev1 {
                cache_index: 3,
                x: 0,
                y: 0,
                cx: 2,
                cy: 2,
                aj: vec![0x80, 0x40, 0, 0],
            }],
            unicode: None,
        }),
        primary(PrimaryOrder::GlyphIndex(index_order(
            4,
            0x03,
            0,
            (3, 3),
            &[3, 0],
        ))),
    ]);
    clean(&s);
    assert_eq!(px(&s, 3, 3), RED);
}

#[test]
fn bounds_clip_the_glyphs_and_the_canvas_edge_does_not_panic() {
    let mut s = screen(20, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        Order::Primary {
            bounds: Some(Bounds {
                left: 0,
                top: 0,
                right: 5,
                bottom: 5,
            }),
            order: PrimaryOrder::GlyphIndex(index_order(0, 0x03, 0, (5, 5), &[0, 0, 0, 10])),
        },
        // Half off the left and bottom edges.
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (-1, 19),
            &[0, 0],
        ))),
    ]);
    clean(&s);
    // Bounds are inclusive: x 5 is inside, x 6 is not; the glyph at (5,5) shows pixel (5,5) only.
    assert_eq!(px(&s, 5, 5), RED);
    assert_eq!(px(&s, 6, 6), TAG);
    assert_eq!(px(&s, 15, 5), TAG);
    // The glyph at (-1, 19): its bottom right pixel (0, 20) is below the canvas; the top left
    // (-1, 19) is left of it. Nothing visible, nothing panics.
    assert_eq!(px(&s, 0, 19), TAG);
}

#[test]
fn what_the_specification_does_not_state_is_counted_not_guessed() {
    // A glyph that was never cached.
    let mut s = screen(20, 20);
    s.apply_orders(&[primary(PrimaryOrder::GlyphIndex(index_order(
        0,
        0x03,
        0,
        (2, 2),
        &[5, 0],
    )))]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    // A USE of a fragment that was never added.
    let mut s = screen(20, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (2, 2),
            &[0xFE, 7, 0],
        ))),
    ]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    // SO_CHAR_INC_EQUAL_BM_BASE with ulCharInc 0: no delta bytes and no stated advance, so a
    // second glyph has no position; the first is still drawn.
    let mut s = screen(20, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x23,
            0,
            (2, 2),
            &[0, 0],
        ))),
    ]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    assert_eq!(px(&s, 2, 2), RED);
    // An opaque rectangle the order leaves undetermined (flags 0x0B: top present, no value).
    let mut s = screen(20, 20);
    let mut o = fast(0, 0x03, 0, (2, 2), &[0, 0]);
    o.op_top = 0x0B;
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::FastIndex(o)),
    ]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    // A cache id above 9.
    let mut s = screen(20, 20);
    s.apply_orders(&[cache_v2(10, vec![dots(0)])]);
    assert_eq!(s.unsupported(), vec![(Unsupported::CacheOrder, 1)]);
}

#[test]
fn glyph_memory_stays_inside_the_limit_the_caller_sets() {
    let mut s = screen(20, 20);
    s.set_order_limits(OrderLimits {
        bitmap_cache_bytes: 60,
        offscreen_bytes: 1 << 20,
    });
    // One entry costs its octets plus a fixed overhead, which is more than 60.
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (2, 2),
            &[0, 0],
        ))),
    ]);
    assert_eq!(
        s.unsupported(),
        vec![(Unsupported::PrimaryOrder, 1), (Unsupported::CacheOrder, 1)]
    );
    assert_eq!(px(&s, 2, 2), TAG);
}

#[test]
fn a_glyph_replaced_in_its_slot_draws_the_new_bitmap() {
    let mut s = screen(20, 20);
    let mut full = dots(0);
    full.aj = vec![0xC0, 0xC0, 0, 0];
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        cache_v2(0, vec![full]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            0,
            (2, 2),
            &[0, 0],
        ))),
    ]);
    clean(&s);
    assert_eq!(px(&s, 3, 2), RED);
    assert_eq!(px(&s, 2, 3), RED);
}

#[test]
fn a_fixed_pitch_fragment_replays_at_the_pitch_and_a_bad_add_is_counted() {
    let mut s = screen(80, 20);
    // Glyphs at 0 and 7, stored as fragment 2 (two octets); then a replay and one more glyph:
    // the fragment at 40 and 47, the glyph at 54.
    s.apply_orders(&[
        cache_v2(0, vec![dots(0), dots(1)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            7,
            (0, 2),
            &[0, 1, 0xFF, 2, 2],
        ))),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            7,
            (40, 10),
            &[0xFE, 2, 0, 0],
        ))),
    ]);
    clean(&s);
    for x in [0, 7, 40, 47, 54] {
        assert_eq!(px(&s, x, if x < 40 { 2 } else { 10 }), RED, "glyph at {x}");
    }
    assert_eq!(px(&s, 33, 10), TAG);
    // A fragment size larger than the octets before the ADD byte, and an ADD that is not last.
    let mut s = screen(20, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            7,
            (0, 2),
            &[0, 0xFF, 1, 2],
        ))),
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            7,
            (0, 2),
            &[0xFF, 1, 0, 0],
        ))),
    ]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
}

/// Row of the screen at `y` as the x positions that are not the background.
fn inked(s: &Screen, y: usize, width: usize) -> Vec<usize> {
    (0..width).filter(|&x| px(s, x, y) != TAG).collect()
}

fn add_fragment(cache: u8, at: (i16, i16), bytes: &[u8]) -> Order {
    primary(PrimaryOrder::GlyphIndex(index_order(
        cache, 0x03, 0, at, bytes,
    )))
}

#[test]
fn nested_fragments_stop_at_the_work_budget_instead_of_growing_without_bound() {
    // B: 126 glyph/delta-0 pairs; C: 83 USE of B; D: 83 USE of C; E: 83 USE of D; the last order
    // uses E 83 times. Walked in full that is 83^4 * 126 placements from five 255-octet orders.
    let mut b: Vec<u8> = (0..126).flat_map(|_| [0u8, 0]).collect();
    b.extend([0xFF, 0, 252]);
    let layer = |inner: u8, store: Option<u8>| -> Vec<u8> {
        let mut v: Vec<u8> = (0..83).flat_map(|_| [0xFEu8, inner, 0]).collect();
        if let Some(to) = store {
            v.extend([0xFF, to, 249]);
        }
        v
    };
    let mut s = screen(40, 20);
    s.apply_orders(&[cache_v2(0, vec![dots(0)])]);
    // One call per order: the work budget is per call.
    for (i, bytes) in [b, layer(0, Some(1)), layer(1, Some(2))].iter().enumerate() {
        s.apply_orders(&[add_fragment(0, (5, 5), bytes)]);
        // B, C and D (83 * 83 * 126 placements of four pixels) fit the budget of 2^22.
        assert_eq!(s.unsupported(), vec![], "order {i}");
    }
    // E would place 83^3 * 126 glyphs and the last order 83^4 * 126: both stop at the budget
    // and are counted, and nothing is stored or drawn past it.
    s.apply_orders(&[add_fragment(0, (5, 5), &layer(2, Some(3)))]);
    s.apply_orders(&[add_fragment(0, (5, 5), &layer(3, None))]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
    // Every placement is at the origin: the only pixels touched are the two dots there.
    for y in 0..20 {
        let want: Vec<usize> = match y {
            5 => vec![5],
            6 => vec![6],
            _ => vec![],
        };
        assert_eq!(inked(&s, y, 40), want, "row {y}");
    }
}

#[test]
fn the_work_budget_charges_every_placement_below_the_use_cap() {
    // A 4 by 4 glyph: 126 of them per use of B, 83 * 83 uses of B in D, which is about 13.9
    // million pixels against a budget of 2^22, with far fewer expansions than the use cap.
    let mut four = dots(0);
    four.cx = 4;
    four.cy = 4;
    four.aj = vec![0xF0; 4];
    let mut b: Vec<u8> = (0..126).flat_map(|_| [0u8, 0]).collect();
    b.extend([0xFF, 0, 252]);
    let layer = |inner: u8, to: Option<u8>| -> Vec<u8> {
        let mut v: Vec<u8> = (0..83).flat_map(|_| [0xFEu8, inner, 0]).collect();
        if let Some(to) = to {
            v.extend([0xFF, to, 249]);
        }
        v
    };
    let mut s = screen(40, 20);
    s.apply_orders(&[cache_v2(0, vec![four]), add_fragment(0, (5, 5), &b)]);
    s.apply_orders(&[add_fragment(0, (5, 5), &layer(0, Some(1)))]);
    clean(&s);
    s.apply_orders(&[add_fragment(0, (5, 5), &layer(1, None))]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
}

#[test]
fn the_use_delta_is_measured_from_the_beginning_of_one_fragment_to_the_next() {
    // MS-RDPEGDI 2.2.2.2.1.1.2.13: the distance between consecutive fragments, from the
    // beginning of the first to the beginning of the next. F is two glyphs six apart.
    let mut s = screen(80, 30);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        add_fragment(0, (0, 2), &[0, 0, 0, 6, 0xFF, 1, 4]),
        add_fragment(0, (0, 10), &[0xFE, 1, 0, 0xFE, 1, 20]),
        // A glyph after a fragment is also measured from the beginning of the fragment.
        add_fragment(0, (0, 18), &[0xFE, 1, 0, 0, 9]),
    ]);
    clean(&s);
    assert_eq!(inked(&s, 2, 80), vec![0, 6]);
    assert_eq!(inked(&s, 10, 80), vec![0, 6, 20, 26]);
    assert_eq!(inked(&s, 18, 80), vec![0, 6, 9]);
}

#[test]
fn the_first_delta_of_a_fragment_added_mid_order_is_not_applied_on_replay() {
    // The fragment is the last two glyphs of the order: [dots 0, delta 5][dots 0, delta 7]; the
    // 5 was the distance from the glyph before it. Replayed, its first glyph is at the USE.
    let mut s = screen(60, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        add_fragment(0, (0, 2), &[0, 0, 0, 5, 0, 7, 0xFF, 3, 4]),
        add_fragment(0, (30, 10), &[0xFE, 3, 0]),
    ]);
    clean(&s);
    assert_eq!(inked(&s, 2, 60), vec![0, 5, 12]);
    assert_eq!(inked(&s, 10, 60), vec![30, 37]);
}

#[test]
fn an_empty_fragment_still_counts_as_the_first_item_of_a_fixed_pitch_walk() {
    let mut s = screen(40, 20);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        // ADD fragment 4 with size 0.
        add_fragment(0, (0, 2), &[0xFF, 4, 0]),
        // Fixed pitch 7: the USE is at 0, so the glyph after it is at 7.
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x03,
            7,
            (0, 10),
            &[0xFE, 4, 0],
        ))),
    ]);
    clean(&s);
    assert_eq!(inked(&s, 10, 40), vec![7]);
}

#[test]
fn a_fragment_is_the_size_octets_before_the_add_byte_not_the_whole_field() {
    // Two glyphs, then ADD with a size of 2: only the second glyph (and its delta) is stored.
    let mut s = screen(40, 30);
    let mut full = dots(1);
    full.aj = vec![0xC0, 0xC0, 0, 0];
    s.apply_orders(&[
        cache_v2(0, vec![dots(0), full]),
        add_fragment(0, (0, 2), &[0, 0, 1, 6, 0xFF, 5, 2]),
        add_fragment(0, (10, 10), &[0xFE, 5, 0]),
    ]);
    clean(&s);
    assert_eq!(inked(&s, 10, 40), vec![10, 11]);
    assert_eq!(inked(&s, 11, 40), vec![10, 11]);
}

#[test]
fn a_glyph_wider_than_eight_pixels_uses_a_row_stride_of_two_octets() {
    let mut s = screen(30, 10);
    let wide = GlyphRev2 {
        cache_index: 0,
        x: 0,
        y: 0,
        cx: 12,
        cy: 2,
        // Row 0: pixels 0 and 11; row 1: pixel 8.
        aj: vec![0x80, 0x10, 0x00, 0x80],
    };
    s.apply_orders(&[cache_v2(0, vec![wide]), add_fragment(0, (4, 3), &[0, 0])]);
    clean(&s);
    assert_eq!(inked(&s, 3, 30), vec![4, 15]);
    assert_eq!(inked(&s, 4, 30), vec![12]);
}

#[test]
fn reversed_horizontal_text_moves_left_and_vertical_text_down_without_the_flag() {
    let mut s = screen(40, 40);
    s.apply_orders(&[
        cache_v2(0, vec![dots(0)]),
        // SO_HORIZONTAL | SO_REVERSED: right to left.
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x01 | 0x02 | 0x08,
            0,
            (30, 3),
            &[0, 0, 0, 5],
        ))),
        // SO_VERTICAL alone: top to bottom.
        primary(PrimaryOrder::GlyphIndex(index_order(
            0,
            0x01 | 0x04,
            0,
            (5, 10),
            &[0, 0, 0, 7],
        ))),
    ]);
    clean(&s);
    assert_eq!(inked(&s, 3, 40), vec![25, 30]);
    assert_eq!(px(&s, 5, 10), RED);
    assert_eq!(px(&s, 5, 17), RED);
    assert_eq!(px(&s, 12, 10), TAG);
    assert_eq!(px(&s, 5, 3), TAG);
}
