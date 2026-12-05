//! The synthetic desktop: a test pattern that moves, as a function of the frame number.
//!
//! [`render`] is pure: the same size and frame number give the same pixels, so a test (or a person with a screenshot)
//! can say exactly what a client should have drawn. The picture:
//!
//! * a one-pixel grey border;
//! * colour bars across the upper two thirds (white, yellow, cyan, green, magenta, red, blue, black);
//! * a horizontal grey ramp below them;
//! * a strip along the bottom whose sixteen cells are the bits of the frame number, most significant first (light is
//!   one), so the frame a client shows can be read off the picture;
//! * an orange square with a black outline that bounces inside the bars area, one step per frame.
//!
//! Pixels are four octets, B, G, R, 0xFF: the layout of `rdpkit::screen::Screen` and of an EGFX `XRGB_8888` surface.

/// The colour bars, left to right, as R, G, B.
const BARS: [[u8; 3]; 8] = [
    [235, 235, 235],
    [235, 235, 16],
    [16, 235, 235],
    [16, 235, 16],
    [235, 16, 235],
    [235, 16, 16],
    [16, 16, 235],
    [16, 16, 16],
];

/// The smallest size [`render`] accepts: below it the strips have no room.
pub const MIN_SIDE: u16 = 64;

/// A rectangle of the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Left edge.
    pub x: u16,
    /// Top edge.
    pub y: u16,
    /// Width in pixels.
    pub w: u16,
    /// Height in pixels.
    pub h: u16,
}

/// Where the bars end and the ramp begins, and where the counter strip begins, for a height `h`.
#[must_use]
pub fn bands(h: u16) -> (usize, usize) {
    let h = usize::from(h);
    let bars_end = h * 2 / 3;
    let strip = (h / 12).clamp(8, 32);
    (bars_end, h - strip)
}

/// The side of the moving square.
#[must_use]
pub fn square_side(w: u16, h: u16) -> usize {
    (usize::from(w.min(h)) / 8).clamp(8, 96)
}

fn bounce(t: usize, range: usize) -> usize {
    if range == 0 {
        return 0;
    }
    let p = t % (2 * range);
    if p <= range { p } else { 2 * range - p }
}

/// The top-left corner of the square in frame `n`.
#[must_use]
pub fn square_origin(w: u16, h: u16, n: u32) -> (usize, usize) {
    let side = square_side(w, h);
    let (bars_end, _) = bands(h);
    let n = n as usize;
    let x_range = usize::from(w).saturating_sub(side + 2);
    let y_range = bars_end.saturating_sub(side + 2);
    (1 + bounce(n * 7, x_range), 1 + bounce(n * 4, y_range))
}

/// The octets of the pixel at (`x`, `y`) in frame `n`, B, G, R, 0xFF.
#[must_use]
pub fn pixel(w: u16, h: u16, n: u32, x: usize, y: usize) -> [u8; 4] {
    let (wu, hu) = (usize::from(w), usize::from(h));
    let (bars_end, strip_top) = bands(h);
    let rgb: [u8; 3] = if x == 0 || y == 0 || x == wu - 1 || y == hu - 1 {
        [128, 128, 128]
    } else {
        let side = square_side(w, h);
        let (sx, sy) = square_origin(w, h, n);
        if x >= sx && x < sx + side && y >= sy && y < sy + side {
            if x == sx || y == sy || x == sx + side - 1 || y == sy + side - 1 {
                [0, 0, 0]
            } else {
                [255, 128, 0]
            }
        } else if y < bars_end {
            BARS[x * BARS.len() / wu]
        } else if y < strip_top {
            let g = u8::try_from(x * 255 / (wu - 1)).unwrap_or(255);
            [g, g, g]
        } else {
            let cell = x * 16 / wu;
            let bit = (n >> (15 - cell)) & 1;
            if bit == 1 {
                [230, 230, 230]
            } else {
                [40, 40, 40]
            }
        }
    };
    [rgb[2], rgb[1], rgb[0], 0xff]
}

/// Frame `n` of a `w` by `h` desktop, rows top-down, four octets a pixel.
///
/// # Panics
/// Never for sizes of at least [`MIN_SIDE`]; the callers check.
#[must_use]
pub fn render(w: u16, h: u16, n: u32) -> Vec<u8> {
    assert!(
        w >= MIN_SIDE && h >= MIN_SIDE,
        "desktop below the minimum size"
    );
    let mut out = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
    for y in 0..usize::from(h) {
        for x in 0..usize::from(w) {
            out.extend_from_slice(&pixel(w, h, n, x, y));
        }
    }
    out
}

/// The `tile` by `tile` rectangles (clipped at the edges) in which `next` differs from `prev`, left to right then top to
/// bottom. Both are `w` by `h`, four octets a pixel.
#[must_use]
pub fn changed_tiles(prev: &[u8], next: &[u8], w: u16, h: u16, tile: u16) -> Vec<Rect> {
    let (wu, hu, t) = (usize::from(w), usize::from(h), usize::from(tile));
    let mut out = Vec::new();
    let mut y = 0;
    while y < hu {
        let th = t.min(hu - y);
        let mut x = 0;
        while x < wu {
            let tw = t.min(wu - x);
            let differs = (y..y + th).any(|r| {
                let a = (r * wu + x) * 4;
                prev[a..a + tw * 4] != next[a..a + tw * 4]
            });
            if differs {
                out.push(Rect {
                    x: u16::try_from(x).unwrap_or(0),
                    y: u16::try_from(y).unwrap_or(0),
                    w: u16::try_from(tw).unwrap_or(0),
                    h: u16::try_from(th).unwrap_or(0),
                });
            }
            x += tw;
        }
        y += th;
    }
    out
}

/// The pixels of `r` out of a full frame, four octets a pixel.
#[must_use]
pub fn crop(frame: &[u8], w: u16, r: Rect) -> Vec<u8> {
    let wu = usize::from(w);
    let mut out = Vec::with_capacity(usize::from(r.w) * usize::from(r.h) * 4);
    for row in usize::from(r.y)..usize::from(r.y) + usize::from(r.h) {
        let a = (row * wu + usize::from(r.x)) * 4;
        out.extend_from_slice(&frame[a..a + usize::from(r.w) * 4]);
    }
    out
}

/// Four-octet pixels to the wire form of a Bitmap Update at `bits_per_pixel` (16 is RGB565, 24 is B, G, R): the octets
/// `rdpkit::update_server::bitmap_rect` takes, rows top-down.
///
/// # Panics
/// For a depth other than 16, 24 and 32 (32 is B, G, R and an opaque alpha).
#[must_use]
pub fn to_depth(bgrx: &[u8], bits_per_pixel: u16) -> Vec<u8> {
    match bits_per_pixel {
        32 => bgrx
            .chunks_exact(4)
            .flat_map(|p| [p[0], p[1], p[2], 0xFF])
            .collect(),
        24 => bgrx
            .chunks_exact(4)
            .flat_map(|p| [p[0], p[1], p[2]])
            .collect(),
        16 => bgrx
            .chunks_exact(4)
            .flat_map(|p| {
                let v = (u16::from(p[2] >> 3) << 11)
                    | (u16::from(p[1] >> 2) << 5)
                    | u16::from(p[0] >> 3);
                v.to_le_bytes()
            })
            .collect(),
        _ => panic!("depth {bits_per_pixel} is not 16, 24 or 32"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_deterministic_and_the_right_size() {
        let a = render(128, 96, 5);
        assert_eq!(a.len(), 128 * 96 * 4);
        assert_eq!(a, render(128, 96, 5));
        assert_ne!(a, render(128, 96, 6), "the square moves each frame");
    }

    #[test]
    fn the_counter_strip_shows_the_frame_number() {
        let (w, h) = (256u16, 192u16);
        let (_, strip) = bands(h);
        for n in [0u32, 1, 0xA5C3, 0xFFFF] {
            let f = render(w, h, n);
            let mut bits = 0u32;
            for cell in 0..16usize {
                let x = cell * usize::from(w) / 16 + 2;
                let at = (((strip + 2) * usize::from(w)) + x) * 4;
                bits = (bits << 1) | u32::from(f[at] > 128);
            }
            assert_eq!(bits, n & 0xFFFF);
        }
    }

    #[test]
    fn the_square_stays_inside_the_bars() {
        for (w, h) in [(64u16, 64u16), (256, 192), (1024, 768)] {
            let side = square_side(w, h);
            let (bars_end, _) = bands(h);
            for n in 0..4000u32 {
                let (x, y) = square_origin(w, h, n);
                assert!(
                    x >= 1 && x + side < usize::from(w),
                    "{w}x{h} frame {n}: x {x}"
                );
                assert!(
                    y >= 1 && y + side <= bars_end + 1,
                    "{w}x{h} frame {n}: y {y}"
                );
            }
        }
    }

    #[test]
    fn changed_tiles_find_exactly_the_tiles_that_differ() {
        let (w, h) = (200u16, 100u16);
        let a = render(w, h, 0);
        assert!(changed_tiles(&a, &a, w, h, 64).is_empty());
        let b = render(w, h, 1);
        let tiles = changed_tiles(&a, &b, w, h, 64);
        assert!(!tiles.is_empty());
        // Applying only the changed tiles to the old frame gives the new one.
        let mut c = a.clone();
        for t in &tiles {
            let piece = crop(&b, w, *t);
            for (i, row) in (usize::from(t.y)..usize::from(t.y) + usize::from(t.h)).enumerate() {
                let at = (row * usize::from(w) + usize::from(t.x)) * 4;
                let n = usize::from(t.w) * 4;
                c[at..at + n].copy_from_slice(&piece[i * n..(i + 1) * n]);
            }
        }
        assert_eq!(c, b);
        // The edge tiles are clipped.
        assert!(tiles.iter().all(|t| t.x + t.w <= w && t.y + t.h <= h));
    }

    #[test]
    fn depth_conversion_keeps_the_channels() {
        let p = [0x10u8, 0x80, 0xF8, 0xFF, 0, 0, 0, 0xFF];
        assert_eq!(to_depth(&p, 24), [0x10, 0x80, 0xF8, 0, 0, 0]);
        let v = to_depth(&p, 16);
        assert_eq!(
            u16::from_le_bytes([v[0], v[1]]),
            (0x1F << 11) | (0x20 << 5) | 0x02
        );
        assert_eq!(&v[2..], [0, 0]);
    }
}
