//! Row `rdp.screen.orders`: `Screen::apply_orders` paints the drawing orders.
//!
//! Every expected pixel is DERIVED by hand from the MS-RDPEGDI field rules and Rec. ITU-T T.128
//! (06/2008) 8.16; the one brush taken from a specification is the worked 45-degree example of
//! MS-RDPEGDI 2.2.2.2.1.1.2.3. No recorded server session is used here.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::many_single_char_names
)]

use rdpkit::caps::{Bitmap, CapabilitySet};
use rdpkit::orders::{
    Bounds, Brush, CacheBitmapV1, CacheBitmapV2, CacheBitmapV3, CacheBrush, CacheColorTable, Color,
    ColorQuad, CreateOffscreenBitmap, DstBlt, LineTo, Mem3Blt, MemBlt, MultiDstBlt,
    MultiOpaqueRect, MultiPatBlt, MultiScrBlt, OpaqueRect, Order, PatBlt, PrimaryOrder, SaveBitmap,
    ScrBlt, rop3,
};
use rdpkit::screen::{OrderLimits, Screen, Unsupported};
use rdpkit::session::Event;

fn screen_at(w: u16, h: u16, depth: u16) -> Screen {
    let mut s = Screen::new();
    s.on_event(&Event::ServerCapabilities {
        capabilities: vec![CapabilitySet::Bitmap(Bitmap {
            preferred_bits_per_pixel: depth,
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
    s.take_dirty();
    s
}

fn screen(w: u16, h: u16) -> Screen {
    screen_at(w, h, 24)
}

/// The canvas pixel as `0xRRGGBB`.
fn px(s: &Screen, x: usize, y: usize) -> u32 {
    let (w, _) = s.size().unwrap();
    let at = (y * w + x) * 4;
    let p = &s.bgra().unwrap()[at..at + 4];
    assert_eq!(p[3], 0xFF, "alpha");
    u32::from_le_bytes([p[0], p[1], p[2], 0])
}

fn rgb(c: u32) -> Color {
    let [b, g, r, _] = c.to_le_bytes();
    Color {
        red_or_index: r,
        green: g,
        blue: b,
    }
}

fn primary(order: PrimaryOrder) -> Order {
    Order::Primary {
        bounds: None,
        order,
    }
}

fn bounded(order: PrimaryOrder, left: i16, top: i16, right: i16, bottom: i16) -> Order {
    Order::Primary {
        bounds: Some(Bounds {
            left,
            top,
            right,
            bottom,
        }),
        order,
    }
}

fn fill(left: i16, top: i16, width: i16, height: i16, colour: u32) -> Order {
    primary(PrimaryOrder::OpaqueRect(OpaqueRect {
        left,
        top,
        width,
        height,
        color: rgb(colour),
    }))
}

/// A colour that names the position: red the column, green the row.
fn tag(x: usize, y: usize) -> u32 {
    ((x as u32 + 1) << 16) | ((y as u32 + 1) << 8) | 7
}

/// Fill every pixel of the `w` by `h` corner with its own [`tag`].
fn tagged(s: &mut Screen, w: usize, h: usize) {
    let mut orders = Vec::new();
    for y in 0..h {
        for x in 0..w {
            orders.push(fill(x as i16, y as i16, 1, 1, tag(x, y)));
        }
    }
    s.apply_orders(&orders);
}

fn clean(s: &Screen) {
    assert_eq!(s.unsupported(), vec![]);
    assert_eq!(s.unrendered_orders(), 0);
}

/// A `DELTA_RECTS_FIELD` with every component present in the two-octet form, from rectangles
/// `(left, top, width, height)` given in absolute coordinates.
fn delta(rects: &[(i16, i16, i16, i16)]) -> Vec<u8> {
    let mut v = vec![0u8; rects.len().div_ceil(2)];
    let (mut left, mut top) = (0, 0);
    for &(l, t, w, h) in rects {
        for n in [l - left, t - top, w, h] {
            let [lo, hi] = n.to_le_bytes();
            v.push((hi & 0x7F) | 0x80);
            v.push(lo);
        }
        (left, top) = (l, t);
    }
    v
}

fn pat(left: i16, top: i16, size: i16, rop: u8, brush: Brush) -> PatBlt {
    PatBlt {
        left,
        top,
        width: size,
        height: size,
        rop,
        back: rgb(0x0000FF),
        fore: rgb(0xFF0000),
        brush,
    }
}

fn scr(left: i16, top: i16, width: i16, height: i16, x_src: i16, y_src: i16) -> Order {
    primary(PrimaryOrder::ScrBlt(ScrBlt {
        left,
        top,
        width,
        height,
        rop: 0xCC,
        x_src,
        y_src,
    }))
}

/// An uncompressed Cache Bitmap Revision 2 order for a `w` by `h` bitmap of 24 bpp whose pixel
/// `(x, y)`, top down, is `f(x, y)`.
fn bitmap24(cache_id: u8, index: u16, w: u16, h: u16, f: impl Fn(usize, usize) -> u32) -> Order {
    let stride = (usize::from(w) * 3).next_multiple_of(4);
    let mut data = vec![0; stride * usize::from(h)];
    for y in 0..usize::from(h) {
        // Rows are sent bottom up.
        let row = usize::from(h) - 1 - y;
        for x in 0..usize::from(w) {
            data[row * stride + x * 3..][..3].copy_from_slice(&f(x, y).to_le_bytes()[..3]);
        }
    }
    v2(cache_id, index, w, h, 5, data)
}

fn v2(cache_id: u8, index: u16, w: u16, h: u16, id: u8, data: Vec<u8>) -> Order {
    Order::CacheBitmapV2(CacheBitmapV2 {
        compressed: false,
        cache_id,
        bits_per_pixel_id: id,
        flags: 0,
        persistent_key: None,
        width: w,
        height: h,
        cache_index: index,
        compr_hdr: None,
        data,
    })
}

#[allow(clippy::too_many_arguments)]
fn mem(
    cache_id: u16,
    index: u16,
    left: i16,
    top: i16,
    width: i16,
    height: i16,
    x_src: i16,
    y_src: i16,
) -> Order {
    primary(PrimaryOrder::MemBlt(MemBlt {
        cache_id,
        left,
        top,
        width,
        height,
        rop: 0xCC,
        x_src,
        y_src,
        cache_index: index,
    }))
}

fn offscreen(id: u16, cx: u16, cy: u16, delete: Option<Vec<u16>>) -> Order {
    Order::CreateOffscreenBitmap(CreateOffscreenBitmap {
        offscreen_bitmap_id: id,
        cx,
        cy,
        delete_list: delete,
    })
}

fn switch(id: u16) -> Order {
    Order::SwitchSurface { bitmap_id: id }
}

#[test]
fn opaque_rect_clips_to_the_desktop_and_the_inclusive_bounds() {
    let mut s = screen(8, 8);
    s.apply_orders(&[fill(-2, 6, 4, 100, 0x123456)]);
    for y in 0..8 {
        for x in 0..8 {
            let inside = x < 2 && y >= 6;
            assert_eq!(px(&s, x, y), if inside { 0x123456 } else { 0 }, "{x},{y}");
        }
    }
    let d = s.take_dirty().unwrap();
    assert_eq!((d.left, d.top, d.right, d.bottom), (0, 6, 2, 8));
    let mut s = screen(8, 8);
    let r = PrimaryOrder::OpaqueRect(OpaqueRect {
        left: 0,
        top: 0,
        width: 8,
        height: 8,
        color: rgb(0xFFFFFF),
    });
    s.apply_orders(&[bounded(r, 2, 3, 4, 3)]);
    for y in 0..8 {
        for x in 0..8 {
            let inside = (2..=4).contains(&x) && y == 3;
            assert_eq!(px(&s, x, y), if inside { 0xFF_FFFF } else { 0 }, "{x},{y}");
        }
    }
    clean(&s);
}

#[test]
fn the_word_form_of_every_rop3_code_is_the_rpn_of_the_table() {
    let (d, p, s) = (0xAAu8, 0xF0u8, 0xCCu8);
    for index in 0..=255u8 {
        for (d, p, s) in [(d, p, s), (!d, p, s), (0x5A, 0x3C, 0x96)] {
            let want = rop3::eval(index, d, p, s);
            let got = rop3::apply(index, d.into(), p.into(), s.into()) & 0xFF;
            assert_eq!(got as u8, want, "{index:#04x}");
        }
        // A code depends on an operand exactly when flipping that operand can change it.
        let flips = |f: &dyn Fn(u8) -> (u8, u8, u8)| {
            let a = f(0);
            let b = f(0xFF);
            rop3::eval(index, a.0, a.1, a.2) != rop3::eval(index, b.0, b.1, b.2)
        };
        // The other two operands run through all their combinations in one octet.
        let on_d = flips(&|v| (v, 0xF0, 0xCC));
        let on_p = flips(&|v| (0xAA, v, 0xCC));
        let on_s = flips(&|v| (0xAA, 0xF0, v));
        assert_eq!(rop3::depends_on_destination(index), on_d, "{index:#04x}");
        assert_eq!(rop3::depends_on_pattern(index), on_p, "{index:#04x}");
        assert_eq!(rop3::depends_on_source(index), on_s, "{index:#04x}");
    }
}

#[test]
fn every_two_operand_code_combines_the_destination_and_the_solid_brush() {
    let solid = Brush::default();
    for rop in 0..=255u8 {
        if rop3::depends_on_source(rop) {
            continue;
        }
        let mut s = screen(2, 1);
        s.apply_orders(&[
            fill(0, 0, 2, 1, 0x0F_33_55),
            primary(PrimaryOrder::PatBlt(pat(0, 0, 1, rop, solid))),
        ]);
        let mut want = [0; 3];
        for (i, (d, p)) in [(0x55, 0x00), (0x33, 0x00), (0x0F, 0xFF)]
            .iter()
            .enumerate()
        {
            want[i] = rop3::eval(rop, *d, *p, 0);
        }
        assert_eq!(px(&s, 0, 0).to_le_bytes()[..3], want, "{rop:#04x}");
        assert_eq!(px(&s, 1, 0), 0x0F_33_55);
        clean(&s);
    }
}

#[test]
fn dst_blt_inverts_and_a_code_it_cannot_evaluate_is_counted() {
    let mut s = screen(4, 4);
    let dst = |rop| {
        primary(PrimaryOrder::DstBlt(DstBlt {
            left: 1,
            top: 1,
            width: 2,
            height: 2,
            rop,
        }))
    };
    s.apply_orders(&[fill(0, 0, 4, 4, 0x102030), dst(0x55)]);
    assert_eq!(px(&s, 1, 1), 0xEFDFCF);
    assert_eq!(px(&s, 2, 2), 0xEFDFCF);
    assert_eq!(px(&s, 3, 2), 0x102030);
    clean(&s);
    // SRCCOPY has no source in a DstBlt.
    s.apply_orders(&[dst(0xCC)]);
    assert_eq!(px(&s, 1, 1), 0xEFDFCF);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
}

#[test]
fn pattern_brush_has_the_specified_rows_origin_and_colours() {
    // MS-RDPEGDI 2.2.2.2.1.1.2.3: this is a line sloping downwards at 45 degrees. Its one bits
    // take the background colour and its zero bits the foreground colour (T.128 8.16.22.1).
    let brush = Brush {
        org_x: 2,
        org_y: 1,
        style: 0x03,
        hatch: 0x01,
        extra: [0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80],
    };
    let mut s = screen(20, 20);
    s.apply_orders(&[primary(PrimaryOrder::PatBlt(pat(3, 3, 14, 0xF0, brush)))]);
    for y in 0..20usize {
        for x in 0..20usize {
            let want = if !(3..17).contains(&x) || !(3..17).contains(&y) {
                0
            } else if (x + 8 - 2) % 8 == (y + 8 - 1) % 8 {
                0x0000FF
            } else {
                0xFF0000
            };
            assert_eq!(px(&s, x, y), want, "{x},{y}");
        }
    }
    clean(&s);
}

#[test]
fn cached_mono_brush_paints_and_unbuilt_brushes_are_counted() {
    let cache = |entry, format, data: Vec<u8>| {
        Order::CacheBrush(CacheBrush {
            cache_entry: entry,
            bitmap_format: format,
            cx: 8,
            cy: 8,
            style: 0,
            brush_data: data,
        })
    };
    let cached = |index| Brush {
        style: 0x81,
        hatch: index,
        ..Brush::default()
    };
    // Bottom row first: only the bottom row (y = 7) has one bits, in the left half.
    let mut s = screen(8, 8);
    s.apply_orders(&[
        cache(5, 1, vec![0xF0, 0, 0, 0, 0, 0, 0, 0]),
        primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xF0, cached(5)))),
    ]);
    clean(&s);
    assert_eq!(px(&s, 0, 7), 0x0000FF);
    assert_eq!(px(&s, 3, 7), 0x0000FF);
    assert_eq!(px(&s, 4, 7), 0xFF0000);
    assert_eq!(px(&s, 0, 0), 0xFF0000);
    // The null brush paints nothing and is not a failure.
    let null = Brush {
        style: 0x01,
        ..Brush::default()
    };
    s.apply_orders(&[primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xF0, null)))]);
    clean(&s);
    // A brush not held, a hatched brush, a colour brush and a source code are not painted.
    let hatched = Brush {
        style: 0x02,
        ..Brush::default()
    };
    let colour = Brush {
        style: 0x83,
        hatch: 5,
        ..Brush::default()
    };
    s.apply_orders(&[
        primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xF0, cached(6)))),
        primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xF0, hatched))),
        primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xF0, colour))),
        primary(PrimaryOrder::PatBlt(pat(0, 0, 8, 0xCC, Brush::default()))),
        cache(7, 3, vec![0; 64]),
    ]);
    assert_eq!(
        s.unsupported(),
        vec![(Unsupported::PrimaryOrder, 4), (Unsupported::CacheOrder, 1)]
    );
    assert_eq!(px(&s, 0, 0), 0xFF0000);
}

#[test]
fn multi_orders_paint_each_rectangle_inside_the_order_rectangle() {
    let rects = [(0, 0, 3, 1), (4, 2, 2, 2), (6, 6, 9, 9)];
    let inside = |x: usize, y: usize| {
        (x < 3 && y == 0 && x >= 1)
            || ((4..6).contains(&x) && (2..4).contains(&y))
            || (x == 6 && y == 6)
    };
    // The order rectangle is (1, 0) 6 by 7.
    let mut s = screen(8, 8);
    s.apply_orders(&[primary(PrimaryOrder::MultiOpaqueRect(MultiOpaqueRect {
        left: 1,
        top: 0,
        width: 6,
        height: 7,
        color: rgb(0x00FF00),
        delta_entries: 3,
        coded_delta_list: delta(&rects),
    }))]);
    let paint = |s: &Screen, colour: u32| {
        for y in 0..8 {
            for x in 0..8 {
                assert_eq!(
                    px(s, x, y),
                    if inside(x, y) { colour } else { 0 },
                    "{x},{y}"
                );
            }
        }
    };
    paint(&s, 0x00FF00);
    clean(&s);
    let mut s = screen(8, 8);
    s.apply_orders(&[primary(PrimaryOrder::MultiDstBlt(MultiDstBlt {
        left: 1,
        top: 0,
        width: 6,
        height: 7,
        rop: 0xFF,
        delta_entries: 3,
        coded_delta_list: delta(&rects),
    }))]);
    paint(&s, 0xFF_FFFF);
    clean(&s);
    let mut s = screen(8, 8);
    s.apply_orders(&[primary(PrimaryOrder::MultiPatBlt(MultiPatBlt {
        left: 1,
        top: 0,
        width: 6,
        height: 7,
        rop: 0xF0,
        back: rgb(0),
        fore: rgb(0xABCDEF),
        brush: Brush::default(),
        delta_entries: 3,
        coded_delta_list: delta(&rects),
    }))]);
    paint(&s, 0xABCDEF);
    clean(&s);
}

#[test]
fn scr_blt_copies_overlapping_blocks_as_they_were() {
    for (x_src, y_src, left, top) in [(0, 0, 2, 1), (2, 1, 0, 0), (0, 0, 0, 2)] {
        let mut s = screen(8, 8);
        tagged(&mut s, 8, 8);
        s.apply_orders(&[scr(left, top, 5, 5, x_src, y_src)]);
        for y in 0..5 {
            for x in 0..5 {
                assert_eq!(
                    px(&s, left as usize + x, top as usize + y),
                    tag(x_src as usize + x, y_src as usize + y),
                    "from {x_src},{y_src} to {left},{top}"
                );
            }
        }
        clean(&s);
    }
    // A source off the screen: the pixels that have one are copied and the order is counted.
    let mut s = screen(4, 1);
    tagged(&mut s, 4, 1);
    s.apply_orders(&[scr(0, 0, 4, 1, 2, 0)]);
    let row: Vec<u32> = (0..4).map(|x| px(&s, x, 0)).collect();
    assert_eq!(row, [tag(2, 0), tag(3, 0), tag(2, 0), tag(3, 0)]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
}

#[test]
fn multi_scr_blt_reads_the_screen_as_it_was_before_the_order() {
    let mut s = screen(8, 1);
    tagged(&mut s, 8, 1);
    // A scroll right by two, cut to two rectangles; the second reads what the first writes.
    s.apply_orders(&[primary(PrimaryOrder::MultiScrBlt(MultiScrBlt {
        left: 2,
        top: 0,
        width: 6,
        height: 1,
        rop: 0xCC,
        x_src: 0,
        y_src: 0,
        delta_entries: 2,
        coded_delta_list: delta(&[(2, 0, 2, 1), (4, 0, 2, 1)]),
    }))]);
    let row: Vec<u32> = (0..8).map(|x| px(&s, x, 0)).collect();
    let want: Vec<u32> = [0, 1, 0, 1, 2, 3, 6, 7].map(|x| tag(x, 0)).to_vec();
    assert_eq!(row, want);
    clean(&s);
}

#[test]
fn mem_blt_draws_a_cached_bitmap_with_its_source_offset() {
    let f = |x, y| 0x100000 + tag(x, y);
    let mut s = screen(10, 10);
    s.apply_orders(&[
        bitmap24(1, 7, 5, 4, f),
        mem(1, 7, 2, 3, 5, 4, 0, 0),
        // A 2 by 2 part whose top left is column 3, row 1 of the bitmap.
        mem(1, 7, 8, 0, 2, 2, 3, 1),
        // The waiting list index is an entry like any other.
        bitmap24(2, 32767, 1, 1, |_, _| 0x445566),
        mem(2, 32767, 0, 0, 1, 1, 0, 0),
    ]);
    clean(&s);
    for y in 0..4 {
        for x in 0..5 {
            assert_eq!(px(&s, 2 + x, 3 + y), f(x, y), "{x},{y}");
        }
    }
    for y in 0..2 {
        for x in 0..2 {
            assert_eq!(px(&s, 8 + x, y), f(3 + x, 1 + y), "part {x},{y}");
        }
    }
    assert_eq!(px(&s, 0, 0), 0x445566);
    // No such entry; a block larger than the bitmap is drawn as far as the bitmap goes.
    s.apply_orders(&[mem(1, 8, 0, 0, 5, 4, 0, 0)]);
    assert_eq!(px(&s, 0, 0), 0x445566);
    s.apply_orders(&[mem(2, 32767, 6, 9, 3, 1, 0, 0)]);
    assert_eq!(px(&s, 6, 9), 0x445566);
    assert_eq!(px(&s, 7, 9), 0);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
}

#[test]
fn cache_bitmap_revision_1_at_16_bpp_expands_565() {
    let mut s = screen_at(4, 4, 16);
    // Bottom row red, green; top row blue, white.
    let data = vec![0x00, 0xF8, 0xE0, 0x07, 0x1F, 0x00, 0xFF, 0xFF];
    s.apply_orders(&[
        Order::CacheBitmapV1(CacheBitmapV1 {
            compressed: false,
            extra_flags: 0,
            cache_id: 0,
            width: 2,
            height: 2,
            bits_per_pixel: 16,
            cache_index: 3,
            compr_hdr: None,
            data,
        }),
        mem(0, 3, 0, 0, 2, 2, 0, 0),
    ]);
    clean(&s);
    let got = [px(&s, 0, 0), px(&s, 1, 0), px(&s, 0, 1), px(&s, 1, 1)];
    assert_eq!(got, [0x0000FF, 0xFF_FFFF, 0xFF0000, 0x00FF00]);
}

#[test]
fn a_palettized_session_resolves_colours_and_colour_tables() {
    let mut s = screen_at(4, 2, 8);
    let mut body = vec![2, 0, 0, 0, 0, 1, 0, 0];
    let mut palette = vec![0u8; 768];
    palette[..3].copy_from_slice(&[9, 8, 7]);
    palette[3 * 4..3 * 5].copy_from_slice(&[1, 2, 3]);
    body.extend(palette);
    s.apply_palette_update(&body).unwrap();
    let table = |index, colour: ColorQuad| {
        let mut colors = vec![ColorQuad::default(); 256];
        colors[200] = colour;
        Order::CacheColorTable(CacheColorTable {
            cache_index: index,
            colors,
        })
    };
    let blue = ColorQuad {
        blue: 0xAA,
        green: 0,
        red: 0,
    };
    let red = ColorQuad {
        blue: 0,
        green: 0,
        red: 0xBB,
    };
    let index4 = Color {
        red_or_index: 4,
        green: 99,
        blue: 99,
    };
    s.apply_orders(&[
        primary(PrimaryOrder::OpaqueRect(OpaqueRect {
            left: 0,
            top: 0,
            width: 4,
            height: 2,
            color: index4,
        })),
        table(0, blue),
        table(5, red),
        v2(0, 0, 1, 1, 3, vec![200, 0, 0, 0]),
        mem(0x0000, 0, 0, 0, 1, 1, 0, 0),
        mem(0x0500, 0, 1, 0, 1, 1, 0, 0),
        // BLACKNESS writes index 0, which need not be black.
        primary(PrimaryOrder::DstBlt(DstBlt {
            left: 2,
            top: 0,
            width: 1,
            height: 1,
            rop: 0x00,
        })),
    ]);
    clean(&s);
    let got: Vec<u32> = (0..4).map(|x| px(&s, x, 0)).collect();
    assert_eq!(got, [0x0000AA, 0xBB0000, 0x090807, 0x010203]);
    // A code that needs arithmetic on indices, and a table that was never sent.
    s.apply_orders(&[
        primary(PrimaryOrder::DstBlt(DstBlt {
            left: 3,
            top: 0,
            width: 1,
            height: 1,
            rop: 0x55,
        })),
        mem(0x0100, 0, 3, 0, 1, 1, 0, 0),
    ]);
    assert_eq!(px(&s, 3, 0), 0x010203);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
}

#[test]
fn mem3_blt_combines_source_brush_and_destination() {
    let mut s = screen(4, 4);
    let order = |rop, brush| {
        primary(PrimaryOrder::Mem3Blt(Mem3Blt {
            cache_id: 0,
            left: 1,
            top: 1,
            width: 2,
            height: 2,
            rop,
            x_src: 0,
            y_src: 0,
            back: rgb(0),
            fore: rgb(0x0FF0F0),
            brush,
            cache_index: 0,
        }))
    };
    s.apply_orders(&[
        bitmap24(0, 0, 2, 2, |x, y| {
            [[0xFF00FF, 0x123456], [0x777777, 0]][y][x]
        }),
        // MERGECOPY, 0xC0: P and S.
        order(0xC0, Brush::default()),
    ]);
    clean(&s);
    assert_eq!(px(&s, 1, 1), 0x0F00F0);
    assert_eq!(px(&s, 2, 1), 0x123456 & 0x0FF0F0);
    assert_eq!(px(&s, 1, 2), 0x777777 & 0x0FF0F0);
    // 0xB8, ((P ^ D) & S) ^ P.
    s.apply_orders(&[fill(0, 0, 4, 4, 0x0000FF), order(0xB8, Brush::default())]);
    let (d, p) = (0x0000FFu32, 0x0FF0F0u32);
    assert_eq!(px(&s, 1, 1), ((p ^ d) & 0xFF00FF) ^ p);
    assert_eq!(px(&s, 3, 3), d);
    clean(&s);
}

#[test]
fn offscreen_surfaces_take_drawing_and_are_a_mem_blt_source() {
    let mut s = screen(8, 8);
    s.apply_orders(&[
        offscreen(3, 4, 4, None),
        switch(3),
        fill(0, 0, 100, 100, 0x0000FF),
        fill(1, 1, 2, 2, 0x00FF00),
        // A screen source is the primary surface even while drawing offscreen.
        scr(3, 3, 1, 1, 0, 0),
        switch(0xFFFF),
    ]);
    clean(&s);
    assert_eq!(s.take_dirty(), None, "nothing on the screen yet");
    assert_eq!(px(&s, 1, 1), 0);
    s.apply_orders(&[mem(0x00FF, 3, 2, 2, 4, 4, 0, 0)]);
    clean(&s);
    assert_eq!(px(&s, 2, 2), 0x0000FF);
    assert_eq!(px(&s, 3, 3), 0x00FF00);
    assert_eq!(px(&s, 4, 4), 0x00FF00);
    assert_eq!(px(&s, 5, 5), 0, "copied from the screen, which was black");
    assert_eq!(px(&s, 1, 1), 0);
    // Deleting the current surface leaves nowhere to draw until the next switch.
    s.apply_orders(&[
        switch(3),
        offscreen(4, 2, 2, Some(vec![3])),
        fill(0, 0, 8, 8, 0xFF_FFFF),
        mem(0x00FF, 3, 0, 0, 1, 1, 0, 0),
        switch(3),
        fill(0, 0, 8, 8, 0xFF_FFFF),
        switch(0xFFFF),
        mem(0x00FF, 3, 0, 0, 1, 1, 0, 0),
    ]);
    assert_eq!(px(&s, 0, 0), 0);
    assert_eq!(
        s.unsupported(),
        vec![
            (Unsupported::PrimaryOrder, 4),
            (Unsupported::OffscreenOrder, 1)
        ]
    );
}

#[test]
fn save_bitmap_restores_a_saved_rectangle() {
    let save = |position, left, top, right, bottom, operation| {
        primary(PrimaryOrder::SaveBitmap(SaveBitmap {
            saved_bitmap_position: position,
            left,
            top,
            right,
            bottom,
            operation,
        }))
    };
    let mut s = screen(8, 8);
    tagged(&mut s, 8, 8);
    s.apply_orders(&[
        save(0, 1, 1, 3, 2, 0),
        save(40, 4, 4, 5, 5, 0),
        fill(0, 0, 8, 8, 0),
        save(40, 4, 4, 5, 5, 1),
        save(0, 1, 1, 3, 2, 1),
    ]);
    clean(&s);
    for y in 0..8 {
        for x in 0..8 {
            let saved = ((1..=3).contains(&x) && (1..=2).contains(&y))
                || ((4..=5).contains(&x) && (4..=5).contains(&y));
            assert_eq!(px(&s, x, y), if saved { tag(x, y) } else { 0 }, "{x},{y}");
        }
    }
    // A save at position 0 drops what was saved beyond it; another size is not that rectangle.
    s.apply_orders(&[
        save(0, 0, 0, 0, 0, 0),
        save(40, 4, 4, 5, 5, 1),
        save(0, 0, 0, 1, 1, 1),
    ]);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
}

#[test]
fn cache_bitmap_revision_3_without_a_codec_is_counted_and_empties_its_slot() {
    // The layout of unencoded data (codec 0) is not stated, so it is counted and nothing is drawn
    // from the slot it named. The two codecs are in `tests/screen.rs`.
    let ext = |codec_id: u8| {
        let mut v = vec![32, 0, 0, codec_id, 1, 0, 1, 0, 4, 0, 0, 0];
        v.extend([1, 2, 3, 4]);
        Order::CacheBitmapV3(CacheBitmapV3 {
            cache_id: 0,
            bits_per_pixel_id: 6,
            flags: 0,
            cache_index: 0,
            key1: 0,
            key2: 0,
            bitmap_data: v,
        })
    };
    let mut s = screen(2, 2);
    s.apply_orders(&[
        bitmap24(0, 0, 1, 1, |_, _| 0x112233),
        ext(0),
        mem(0, 0, 0, 0, 1, 1, 0, 0),
    ]);
    assert_eq!(px(&s, 0, 0), 0);
    assert_eq!(
        s.unsupported(),
        vec![(Unsupported::PrimaryOrder, 1), (Unsupported::CacheOrder, 1)]
    );
}

#[test]
fn caches_stay_inside_the_limits_the_caller_sets() {
    let mut s = screen(16, 16);
    // One 4 by 4 bitmap of four octets a pixel and its overhead, not two.
    s.set_order_limits(OrderLimits {
        bitmap_cache_bytes: 150,
        offscreen_bytes: 150,
    });
    let white = |_, _| 0xFF_FFFF;
    s.apply_orders(&[bitmap24(0, 0, 4, 4, white), bitmap24(0, 1, 4, 4, white)]);
    assert_eq!(s.unsupported(), vec![(Unsupported::CacheOrder, 1)]);
    s.apply_orders(&[mem(0, 0, 0, 0, 4, 4, 0, 0), mem(0, 1, 4, 0, 4, 4, 0, 0)]);
    assert_eq!((px(&s, 0, 0), px(&s, 4, 0)), (0xFF_FFFF, 0));
    // Replacing an entry frees what it held; an entry too large leaves its slot empty.
    s.apply_orders(&[
        bitmap24(0, 0, 4, 4, |_, _| 0x0000FF),
        mem(0, 0, 8, 0, 1, 1, 0, 0),
        bitmap24(0, 0, 8, 8, white),
        mem(0, 0, 9, 0, 1, 1, 0, 0),
    ]);
    assert_eq!((px(&s, 8, 0), px(&s, 9, 0)), (0x0000FF, 0));
    s.apply_orders(&[offscreen(0, 4, 4, None), offscreen(1, 4, 4, None)]);
    assert_eq!(
        s.unsupported(),
        vec![
            (Unsupported::PrimaryOrder, 2),
            (Unsupported::OffscreenOrder, 1),
            (Unsupported::CacheOrder, 2)
        ]
    );
}

#[test]
fn nothing_is_painted_without_a_depth_and_lines_stay_counted() {
    let mut s = Screen::new();
    s.set_desktop_size(4, 4).unwrap();
    s.apply_orders(&[fill(0, 0, 4, 4, 0xFF_FFFF)]);
    assert_eq!(px(&s, 0, 0), 0);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    let mut s = screen(4, 4);
    s.apply_orders(&[primary(PrimaryOrder::LineTo(LineTo {
        x_end: 3,
        y_end: 3,
        rop2: 16,
        ..LineTo::default()
    }))]);
    assert_eq!(px(&s, 0, 0), 0);
    assert_eq!(s.unrendered_orders(), 1);
}

#[test]
fn one_update_cannot_buy_unbounded_painting() {
    let mut s = screen(64, 64);
    // Every one of these covers the whole canvas; the budget of a call is finite.
    let n = 100_000;
    s.apply_orders(&vec![fill(0, 0, i16::MAX, i16::MAX, 1); n]);
    let painted = n as u64 - s.unrendered_orders();
    assert_eq!(painted, (1 << 22) / (64 * 64));
    // The next call has its own budget.
    s.apply_orders(&[fill(0, 0, 64, 64, 2)]);
    assert_eq!(px(&s, 63, 63), 2);
    // Surfaces that could not be held are refused rather than allocated.
    s.apply_orders(&[
        offscreen(0, u16::MAX, u16::MAX, None),
        offscreen(1, 0, 0, None),
    ]);
    assert_eq!(s.unsupported()[0].0, Unsupported::PrimaryOrder);
    assert_eq!(s.unsupported()[1], (Unsupported::OffscreenOrder, 2));
}

/// Orders with arbitrary field values, from a fixed generator.
#[test]
fn arbitrary_field_values_do_not_panic() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for depth in [8, 16, 24] {
        let mut s = screen_at(33, 17, depth);
        for _ in 0..3000 {
            let n = next();
            // Small values most of the time, the extremes often enough.
            let mut c = || {
                let v = next();
                match v % 8 {
                    0 => i16::MIN,
                    1 => i16::MAX,
                    _ => i16::from((v >> 8) as i8) / 3,
                }
            };
            let (left, top, width, height, x_src, y_src) = (c(), c(), c(), c(), c(), c());
            let rop = if n % 3 == 0 { 0xCC } else { (n >> 8) as u8 };
            let brush = Brush {
                org_x: (n >> 16) as i8,
                org_y: (n >> 24) as i8,
                style: [0, 1, 2, 3, 0x81, 0x83][(n >> 32) as usize % 6],
                hatch: (n >> 40) as u8 % 4,
                extra: [(n >> 48) as u8; 7],
            };
            let id = (n >> 50) as u16 % 3;
            let index = (n >> 53) as u16 % 3;
            let list = delta(&[(left / 2, top / 2, width / 2, height / 2), (0, 0, 40, 40)]);
            let order = match n % 14 {
                0 => fill(left, top, width, height, n as u32 & 0xFF_FFFF),
                1 => scr(left, top, width, height, x_src, y_src),
                2 => mem(id, index, left, top, width, height, x_src, y_src),
                3 => mem(
                    0xFF | (id << 8),
                    index,
                    left,
                    top,
                    width,
                    height,
                    x_src,
                    y_src,
                ),
                4 => bounded(
                    PrimaryOrder::PatBlt(pat(left, top, width, rop, brush)),
                    x_src,
                    y_src,
                    width,
                    height,
                ),
                5 => primary(PrimaryOrder::Mem3Blt(Mem3Blt {
                    cache_id: id,
                    left,
                    top,
                    width,
                    height,
                    rop,
                    x_src,
                    y_src,
                    brush,
                    cache_index: index,
                    ..Mem3Blt::default()
                })),
                6 => primary(PrimaryOrder::MultiScrBlt(MultiScrBlt {
                    left,
                    top,
                    width,
                    height,
                    rop,
                    x_src,
                    y_src,
                    delta_entries: 2,
                    coded_delta_list: list,
                })),
                7 => primary(PrimaryOrder::SaveBitmap(SaveBitmap {
                    saved_bitmap_position: u32::from(index),
                    left,
                    top,
                    right: width,
                    bottom: height,
                    operation: (n >> 20) as u8 % 3,
                })),
                8 => bitmap24(id as u8, index, (n >> 8) as u16 % 9, 3, tag),
                9 => v2(id as u8, index, 4, 4, 3 + (n >> 8) as u8 % 5, list),
                10 => offscreen(index, width as u16 % 70, height as u16 % 70, Some(vec![id])),
                11 => switch(if n & 0x100 == 0 { 0xFFFF } else { index }),
                12 => Order::CacheBrush(CacheBrush {
                    cache_entry: (n >> 8) as u8,
                    bitmap_format: (n >> 16) as u8 % 7,
                    cx: 8,
                    cy: 8,
                    style: 0,
                    brush_data: vec![0x55; (n >> 24) as usize % 20],
                }),
                _ => primary(PrimaryOrder::DstBlt(DstBlt {
                    left,
                    top,
                    width,
                    height,
                    rop,
                })),
            };
            s.apply_orders(&[order]);
            if let Some(d) = s.take_dirty() {
                assert!(d.left < d.right && d.right <= 33 && d.top < d.bottom && d.bottom <= 17);
            }
        }
        assert_eq!(s.bgra().unwrap().len(), 33 * 17 * 4);
    }
}

#[test]
#[ignore = "not implemented: lines, polygons, ellipses, NineGrid, GDI+ and stream bitmap orders; hatched and colour brushes (glyph orders: tests/screen_glyph.rs)"]
fn the_orders_that_are_only_counted_are_painted() {}
