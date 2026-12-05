//! A minimal drawing-order renderer for measurement (`--render-orders`): Cache Bitmap Revision 2 (and 1) orders fill a
//! bitmap cache and a `MemBlt` with the `SRCCOPY` raster operation copies from it onto the screen; every other order
//! is counted and not drawn. It exists to compare what the orders decoder reads from a real server with the real
//! screen, not as a renderer: the library holds no order renderer by design (`rdpkit::screen`).

// Rectangle geometry reads best with the names of the specification's fields (left, top, right, bottom, width, height).
#![allow(clippy::many_single_char_names)]

use std::collections::BTreeMap;

use rdpkit::display::{
    BITMAP_COMPRESSION, BitmapRect, Framebuffer, NO_BITMAP_COMPRESSION_HDR, encode_bitmap_update,
};
use rdpkit::orders::{Order, PrimaryOrder};
use rdpkit::screen::Screen;

/// What the renderer did, counts only.
#[derive(Debug, Clone, Default)]
pub struct DrawReport {
    /// Cache Bitmap orders stored.
    pub cached: u64,
    /// Cache Bitmap orders that failed to decode into a bitmap.
    pub cache_failures: u64,
    /// `MemBlt` orders drawn.
    pub drawn: u64,
    /// `MemBlt` orders not drawn: a raster operation other than `SRCCOPY`, an empty cache cell, or a rectangle outside
    /// the cached bitmap.
    pub skipped: u64,
}

/// The cache and the counters.
#[derive(Default)]
pub struct OrderDraw {
    cache: BTreeMap<(u8, u16), Framebuffer>,
    /// Counters.
    pub report: DrawReport,
}

impl OrderDraw {
    /// Apply the orders of one update to `screen`.
    pub fn apply(&mut self, orders: &[Order], screen: &mut Screen) {
        for o in orders {
            match o {
                Order::CacheBitmapV2(c) => {
                    let bpp = match c.bits_per_pixel_id {
                        3 => 8,
                        4 => 16,
                        5 => 24,
                        6 => 32,
                        _ => {
                            self.report.cache_failures += 1;
                            continue;
                        }
                    };
                    let mut data = Vec::new();
                    let mut flags = 0;
                    if c.compressed {
                        flags |= BITMAP_COMPRESSION;
                        match &c.compr_hdr {
                            Some(h) => data.extend_from_slice(h),
                            None => flags |= NO_BITMAP_COMPRESSION_HDR,
                        }
                    }
                    data.extend_from_slice(&c.data);
                    let (w, h) = (c.width, c.height);
                    let rect = BitmapRect {
                        dest_left: 0,
                        dest_top: 0,
                        dest_right: w.saturating_sub(1),
                        dest_bottom: h.saturating_sub(1),
                        width: w,
                        height: h,
                        bits_per_pixel: bpp,
                        flags,
                        data: &data,
                    };
                    match Framebuffer::new(w, h, bpp)
                        .and_then(|mut f| f.apply_rect(&rect).map(|()| f))
                    {
                        Ok(f) => {
                            self.cache.insert((c.cache_id, c.cache_index), f);
                            self.report.cached += 1;
                        }
                        Err(_) => self.report.cache_failures += 1,
                    }
                }
                Order::Primary {
                    bounds,
                    order: PrimaryOrder::MemBlt(m),
                } => self.mem_blt(m, bounds.as_ref(), screen),
                Order::Primary {
                    bounds,
                    order: PrimaryOrder::ScrBlt(m),
                } => self.scr_blt(m, bounds.as_ref(), screen),
                _ => {}
            }
        }
    }

    fn mem_blt(
        &mut self,
        m: &rdpkit::orders::MemBlt,
        bounds: Option<&rdpkit::orders::Bounds>,
        screen: &mut Screen,
    ) {
        let key = (u8::try_from(m.cache_id & 0xFF).unwrap_or(0), m.cache_index);
        let Some(fb) = self.cache.get(&key) else {
            self.report.skipped += 1;
            return;
        };
        if m.rop != 0xCC {
            self.report.skipped += 1;
            return;
        }
        let (bw, bh, bpp) = (
            i32::from(fb.width()),
            i32::from(fb.height()),
            fb.bits_per_pixel(),
        );
        let geo = Geometry {
            left: i32::from(m.left),
            top: i32::from(m.top),
            width: i32::from(m.width),
            height: i32::from(m.height),
            x_src: i32::from(m.x_src),
            y_src: i32::from(m.y_src),
        };
        let fetch = |x: i32, y: i32| {
            fb.pixel(u16::try_from(x).unwrap_or(0), u16::try_from(y).unwrap_or(0))
                .unwrap_or(0)
        };
        if paint(&geo, bounds, (bw, bh), bpp, &fetch, screen) {
            self.report.drawn += 1;
        } else {
            self.report.skipped += 1;
        }
    }

    fn scr_blt(
        &mut self,
        m: &rdpkit::orders::ScrBlt,
        bounds: Option<&rdpkit::orders::Bounds>,
        screen: &mut Screen,
    ) {
        let (Some((cw, ch)), Some(depth), Some(src)) =
            (screen.size(), screen.server_depth(), screen.bgra())
        else {
            self.report.skipped += 1;
            return;
        };
        if m.rop != 0xCC || ![16, 24, 32].contains(&depth) {
            self.report.skipped += 1;
            return;
        }
        let src = src.to_vec();
        let geo = Geometry {
            left: i32::from(m.left),
            top: i32::from(m.top),
            width: i32::from(m.width),
            height: i32::from(m.height),
            x_src: i32::from(m.x_src),
            y_src: i32::from(m.y_src),
        };
        let fetch = |x: i32, y: i32| {
            let o = (usize::try_from(y).unwrap_or(0) * cw + usize::try_from(x).unwrap_or(0)) * 4;
            let (b, g, r) = (
                u32::from(src[o]),
                u32::from(src[o + 1]),
                u32::from(src[o + 2]),
            );
            if depth == 16 {
                ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
            } else {
                (r << 16) | (g << 8) | b
            }
        };
        let dims = (
            i32::try_from(cw).unwrap_or(0),
            i32::try_from(ch).unwrap_or(0),
        );
        if paint(&geo, bounds, dims, depth, &fetch, screen) {
            self.report.drawn += 1;
        } else {
            self.report.skipped += 1;
        }
    }
}

struct Geometry {
    left: i32,
    top: i32,
    width: i32,
    height: i32,
    x_src: i32,
    y_src: i32,
}

/// Clip `geo` to the bounds and the desktop, read the pixels with `fetch` (raw values of `bpp` bits) and draw them as an
/// uncompressed bitmap update. `src_size` is the size of the source bitmap.
fn paint(
    geo: &Geometry,
    bounds: Option<&rdpkit::orders::Bounds>,
    src_size: (i32, i32),
    bpp: u16,
    fetch: &dyn Fn(i32, i32) -> u32,
    screen: &mut Screen,
) -> bool {
    let Some((cw, ch)) = screen.size() else {
        return false;
    };
    let (mut l, mut t) = (geo.left, geo.top);
    let (mut r, mut b) = (l + geo.width, t + geo.height);
    let (mut sx, mut sy) = (geo.x_src, geo.y_src);
    let mut clip = |lo_l: i32, lo_t: i32, hi_r: i32, hi_b: i32| {
        if l < lo_l {
            sx += lo_l - l;
            l = lo_l;
        }
        if t < lo_t {
            sy += lo_t - t;
            t = lo_t;
        }
        r = r.min(hi_r);
        b = b.min(hi_b);
    };
    if let Some(bd) = bounds {
        // Bounds are inclusive.
        clip(
            i32::from(bd.left),
            i32::from(bd.top),
            i32::from(bd.right) + 1,
            i32::from(bd.bottom) + 1,
        );
    }
    clip(
        0,
        0,
        i32::try_from(cw).unwrap_or(0),
        i32::try_from(ch).unwrap_or(0),
    );
    if r <= l || b <= t || sx < 0 || sy < 0 {
        return false;
    }
    let (w, h) = (r - l, b - t);
    if sx + w > src_size.0 || sy + h > src_size.1 {
        return false;
    }
    let bytes = usize::from(bpp.div_ceil(8));
    let stride = (usize::try_from(w).unwrap_or(0) * bytes).next_multiple_of(4);
    let mut data = vec![0u8; stride * usize::try_from(h).unwrap_or(0)];
    // Uncompressed bitmap data is bottom-up.
    for row in 0..h {
        let dst_row = usize::try_from(h - 1 - row).unwrap_or(0);
        for col in 0..w {
            let v = fetch(sx + col, sy + row);
            let at = dst_row * stride + usize::try_from(col).unwrap_or(0) * bytes;
            data[at..at + bytes].copy_from_slice(&v.to_le_bytes()[..bytes]);
        }
    }
    if data.len() > usize::from(u16::MAX) {
        return false;
    }
    let rect = BitmapRect {
        dest_left: u16::try_from(l).unwrap_or(0),
        dest_top: u16::try_from(t).unwrap_or(0),
        dest_right: u16::try_from(r - 1).unwrap_or(0),
        dest_bottom: u16::try_from(b - 1).unwrap_or(0),
        width: u16::try_from(w).unwrap_or(0),
        height: u16::try_from(h).unwrap_or(0),
        bits_per_pixel: bpp,
        flags: 0,
        data: &data,
    };
    matches!(encode_bitmap_update(&[rect]), Ok(buf) if screen.apply_bitmap_update(&buf).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::orders::{Bounds, CacheBitmapV2, MemBlt, ScrBlt};

    fn screen(w: u16, h: u16) -> Screen {
        let mut s = Screen::new();
        s.set_desktop_size(w, h).unwrap();
        s
    }

    /// An uncompressed 16 bpp 2 by 2 bitmap in cache cell (1, 5). Rows are bottom-up on the wire, so the first two
    /// values are the bottom row: 565 values red and green below, blue and white above.
    fn cache_order() -> Order {
        let mut data = Vec::new();
        for v in [0xF800u16, 0x07E0, 0x001F, 0xFFFF] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        Order::CacheBitmapV2(CacheBitmapV2 {
            compressed: false,
            cache_id: 1,
            bits_per_pixel_id: 4,
            flags: 0,
            persistent_key: None,
            width: 2,
            height: 2,
            cache_index: 5,
            compr_hdr: None,
            data,
        })
    }

    fn mem_blt(left: i16, top: i16, rop: u8, bounds: Option<Bounds>) -> Order {
        Order::Primary {
            bounds,
            order: PrimaryOrder::MemBlt(MemBlt {
                cache_id: 1,
                left,
                top,
                width: 2,
                height: 2,
                rop,
                x_src: 0,
                y_src: 0,
                cache_index: 5,
            }),
        }
    }

    fn rgba(s: &Screen, x: usize, y: usize) -> [u8; 4] {
        let (w, _) = s.size().unwrap();
        let p = s.rgba8888().unwrap();
        p[(y * w + x) * 4..(y * w + x) * 4 + 4].try_into().unwrap()
    }

    #[test]
    fn a_memblt_copies_the_cached_bitmap_top_down() {
        let mut s = screen(8, 8);
        let mut d = OrderDraw::default();
        d.apply(&[cache_order(), mem_blt(3, 2, 0xCC, None)], &mut s);
        assert_eq!(d.report.cached, 1);
        assert_eq!(d.report.drawn, 1);
        // The top row of the picture is the last row on the wire: blue, white.
        assert_eq!(rgba(&s, 3, 2), [0, 0, 255, 255]);
        assert_eq!(rgba(&s, 4, 2), [255, 255, 255, 255]);
        assert_eq!(rgba(&s, 3, 3), [255, 0, 0, 255]);
        assert_eq!(rgba(&s, 4, 3), [0, 255, 0, 255]);
        assert_eq!(rgba(&s, 2, 2), [0, 0, 0, 255], "outside the rectangle");
    }

    #[test]
    fn other_raster_operations_and_missing_cells_are_counted_and_not_drawn() {
        let mut s = screen(8, 8);
        let mut d = OrderDraw::default();
        d.apply(&[mem_blt(0, 0, 0xCC, None)], &mut s);
        d.apply(&[cache_order(), mem_blt(0, 0, 0x66, None)], &mut s);
        assert_eq!((d.report.drawn, d.report.skipped), (0, 2));
        assert_eq!(rgba(&s, 0, 0), [0, 0, 0, 255]);
    }

    #[test]
    fn bounds_clip_the_rectangle_and_move_the_source() {
        let mut s = screen(8, 8);
        let mut d = OrderDraw::default();
        let bounds = Bounds {
            left: 4,
            top: 0,
            right: 7,
            bottom: 7,
        };
        d.apply(&[cache_order(), mem_blt(3, 2, 0xCC, Some(bounds))], &mut s);
        assert_eq!(rgba(&s, 3, 2), [0, 0, 0, 255], "clipped away");
        assert_eq!(
            rgba(&s, 4, 2),
            [255, 255, 255, 255],
            "the source column moved with the clip"
        );
        assert_eq!(rgba(&s, 4, 3), [0, 255, 0, 255]);
    }

    #[test]
    fn a_scrblt_copies_the_screen_as_it_is_now() {
        let mut s = screen(8, 8);
        let mut d = OrderDraw::default();
        // The renderer needs the server's depth, which arrives with the capabilities.
        s.on_event(&rdpkit::session::Event::ServerCapabilities {
            capabilities: vec![rdpkit::caps::CapabilitySet::Bitmap(rdpkit::caps::Bitmap {
                preferred_bits_per_pixel: 16,
                receive_1_bit_per_pixel: 1,
                receive_4_bits_per_pixel: 1,
                receive_8_bits_per_pixel: 1,
                desktop_width: 8,
                desktop_height: 8,
                desktop_resize_flag: 1,
                bitmap_compression_flag: 1,
                high_color_flags: 0,
                drawing_flags: 0,
                multiple_rectangle_support: 1,
            })],
            session_id: 0,
        })
        .unwrap();
        d.apply(&[cache_order(), mem_blt(0, 0, 0xCC, None)], &mut s);
        let copy = Order::Primary {
            bounds: None,
            order: PrimaryOrder::ScrBlt(ScrBlt {
                left: 5,
                top: 5,
                width: 2,
                height: 2,
                rop: 0xCC,
                x_src: 0,
                y_src: 0,
            }),
        };
        d.apply(&[copy], &mut s);
        assert_eq!(rgba(&s, 5, 5), [0, 0, 255, 255]);
        assert_eq!(rgba(&s, 6, 5), [255, 255, 255, 255]);
        assert_eq!(rgba(&s, 5, 6), [255, 0, 0, 255]);
        assert_eq!(rgba(&s, 6, 6), [0, 255, 0, 255]);
    }
}
