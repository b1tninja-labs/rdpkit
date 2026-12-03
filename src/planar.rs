//! The RDP 6.0 Bitmap Compression codec ("planar", MS-RDPEGDI 2.2.2.5.1 and 3.1.9): [`decode`] turns an
//! `RDP6_BITMAP_STREAM` into 32 bpp pixels and [`decode_rle_plane`] decodes one `RDP6_RLE_SEGMENTS` plane.
//!
//! The decoder was private to [`display`](crate::display) and moved here unchanged so that the graphics pipeline
//! driver ([`egfx_client`](crate::egfx_client)) can paint `RDPGFX_CODECID_PLANAR` payloads (MS-RDPEGFX 2.2.2.1).
//! [`display`](crate::display) still re-exports [`decode_rle_plane`].
//!
//! Output rows are in stream order. Whether the first stream row is the top or the bottom of the bitmap is not
//! stated by the specification for this codec; the Bitmap Update path and the graphics pipeline both treat it as the
//! bottom (a live-peer question, `docs/notes/display.md`), and the caller does the flip.

use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::display::MAX_FRAMEBUFFER_PIXELS;

// RDP 6.0 Bitmap Compression (MS-RDPEGDI 2.2.2.5.1, 3.1.9).
//
// FormatHeader bits, low to high: CLL (3), CS (1), RLE (1), NA (1), reserved (2). The bit order
// is read off the spec's own vectors: the segment control byte 0x13 is cRawBytes 1, nRunLength 3,
// and the diagram lists nRunLength first, so the diagram's left end is the low-order end.
const PLANAR_CLL_MASK: u8 = 0x07;
const PLANAR_CS: u8 = 0x08;
const PLANAR_RLE: u8 = 0x10;
const PLANAR_NA: u8 = 0x20;

/// The widest expansion one RLE segment octet can cause: an `nRunLength` of 2 with `cRawBytes`
/// of 15 is 47 values from a single control byte.
const PLANAR_MAX_VALUES_PER_OCTET: usize = 47;

/// Decode one RDP 6.0 RLE color plane (`RDP6_RLE_SEGMENTS`, 3.1.9.2) of `width` by `height` octets.
///
/// Returns the plane, first scanline first, and the number of octets of `src` it used. The first
/// scanline holds absolute values; every later one holds deltas against the scanline above,
/// folded as 3.1.9.2.3 describes. A segment never crosses a scanline.
///
/// A RUN repeats the last value of its segment; a segment with no RAW values repeats the last
/// value decoded on the current scanline, or zero at the start of one (the spec says "assumed
/// zero" and shows a 47-long RUN continuing a run of `A`, which this satisfies).
///
/// # Errors
///
/// [`Error::Truncated`] if `src` ends before the plane is full; [`Error::Invalid`] for a zero
/// control byte or a segment that runs past the end of its scanline.
pub fn decode_rle_plane(
    src: &[u8],
    width: usize,
    height: usize,
) -> Result<(Vec<u8>, usize), Error> {
    let total = width
        .checked_mul(height)
        .ok_or(Error::Invalid("planar plane size"))?;
    if total.div_ceil(PLANAR_MAX_VALUES_PER_OCTET) > src.len() {
        return Err(Error::Truncated);
    }
    if total > MAX_FRAMEBUFFER_PIXELS {
        return Err(Error::TooLong("planar plane"));
    }
    if total == 0 {
        // No sample is read; without this a zero width and a huge height spin through every row.
        return Ok((Vec::new(), 0));
    }
    let mut plane = vec![0u8; total];
    let mut at = 0;
    for y in 0..height {
        let mut x = 0;
        let mut last = 0u8;
        while x < width {
            let control = *src.get(at).ok_or(Error::Truncated)?;
            at += 1;
            if control == 0 {
                return Err(Error::Invalid("RDP 6.0 RLE zero control byte"));
            }
            let extra = usize::from(control >> 4);
            let (raw, run) = match control & 0x0F {
                1 => (0, 16 + extra),
                2 => (0, 32 + extra),
                n => (extra, usize::from(n)),
            };
            if x + raw + run > width {
                return Err(Error::Invalid("RDP 6.0 RLE segment crosses a scanline"));
            }
            let raws = src.get(at..at + raw).ok_or(Error::Truncated)?;
            at += raw;
            for &e in raws {
                put_plane(&mut plane, width, x, y, e);
                x += 1;
                last = e;
            }
            for _ in 0..run {
                put_plane(&mut plane, width, x, y, last);
                x += 1;
            }
        }
    }
    Ok((plane, at))
}

/// Store the encoded value `e` at `(x, y)`: absolute on the first scanline, else a delta against
/// the value above, in one-octet wrapping arithmetic.
fn put_plane(plane: &mut [u8], width: usize, x: usize, y: usize, e: u8) {
    let i = y * width + x;
    plane[i] = if y == 0 {
        e
    } else {
        let delta = if e & 1 == 1 { 255 - (e >> 1) } else { e >> 1 };
        plane[i - width].wrapping_add(delta)
    };
}

/// The 3.1.9.1.2 inverse matrix, the halves taken as a floor on the sum, clamped to 0..=255, then
/// red and blue swapped as the same section requires of a client decoder.
fn ycocg_to_rgb(luma: i32, co: i32, cg: i32) -> [u8; 3] {
    let r = clamp_u8((2 * luma + co - cg) >> 1);
    let g = clamp_u8((2 * luma + cg) >> 1);
    let b = clamp_u8((2 * luma - co - cg) >> 1);
    [b, g, r]
}

/// Undo colour loss reduction (MS-RDPEGDI 3.1.9.1.4): the stored octet is the 9-bit two's
/// complement chroma value (3.1.9.1.2) moved toward zero with zeros in the high-order bits, so
/// the value comes back by shifting left by `cll` and reading the low nine bits as a signed
/// number. Reading the octet as a signed 8-bit value first is wrong for negative chroma at a
/// level of 2 or more; the `NSCodec` worked example (MS-RDPNSC 4, same section) needs the 9-bit
/// reading.
fn recover_chroma(stored: u8, cll: u32) -> i32 {
    let nine = (i32::from(stored) << cll) & 0x1FF;
    if nine >= 0x100 { nine - 0x200 } else { nine }
}

fn clamp_u8(v: i32) -> u8 {
    u8::try_from(v.clamp(0, 255)).unwrap_or(u8::MAX)
}

/// Decode an `RDP6_BITMAP_STREAM` (starting at its `FormatHeader`) into 32 bpp pixels of `width` by
/// `height`, scanlines in stream order, each pixel the octets blue, green, red, alpha (the little-endian form of `0xAARRGGBB`).
///
/// Alpha is 0xFF when the stream has no alpha plane. With a color loss level above zero the
/// planes are `AYCoCg`: chroma is shifted back up by the level, chroma planes are super-sampled
/// from `ceil(width/2)` by `ceil(height/2)` when subsampling is flagged, and red and blue are
/// swapped after the inverse transform as 3.1.9.1.2 requires.
///
/// # Errors
///
/// [`Error::Truncated`] if the stream ends early; [`Error::Invalid`] for chroma subsampling without color
/// loss or octets after the planes; [`Error::TooLong`] above [`MAX_FRAMEBUFFER_PIXELS`] pixels.
pub fn decode(data: &[u8], width: usize, height: usize) -> Result<Vec<u8>, Error> {
    let (&format, rest) = data.split_first().ok_or(Error::Truncated)?;
    let cll = u32::from(format & PLANAR_CLL_MASK);
    let subsampled = format & PLANAR_CS != 0;
    let rle = format & PLANAR_RLE != 0;
    let alpha = format & PLANAR_NA == 0;
    if subsampled && cll == 0 {
        return Err(Error::Invalid(
            "planar chroma subsampling without color loss",
        ));
    }
    let (cw, ch) = if subsampled {
        (width.div_ceil(2), height.div_ceil(2))
    } else {
        (width, height)
    };
    if width
        .checked_mul(height)
        .is_none_or(|n| n > MAX_FRAMEBUFFER_PIXELS)
    {
        return Err(Error::TooLong("planar bitmap"));
    }
    let mut dims = Vec::with_capacity(4);
    if alpha {
        dims.push((width, height));
    }
    dims.push((width, height));
    dims.push((cw, ch));
    dims.push((cw, ch));

    let mut at = 0;
    let mut planes: Vec<Vec<u8>> = Vec::with_capacity(4);
    for &(w, h) in &dims {
        let tail = &rest[at..];
        if rle {
            let (plane, used) = decode_rle_plane(tail, w, h)?;
            at += used;
            planes.push(plane);
        } else {
            let n = w * h;
            planes.push(tail.get(..n).ok_or(Error::Truncated)?.to_vec());
            at += n;
        }
    }
    // Uncompressed planes are followed by one pad octet; RLE planes by nothing.
    let trailer = usize::from(!rle);
    if rest.len() < at + trailer {
        return Err(Error::Truncated);
    }
    if rest.len() != at + trailer {
        return Err(Error::Invalid("octets after the planar color planes"));
    }

    let base = usize::from(alpha);
    let mut out = vec![0u8; width * height * 4];
    for row in 0..height {
        for col in 0..width {
            let at = row * width + col;
            let alpha_value = if alpha { planes[0][at] } else { 0xFF };
            let [red, green, blue] = if cll == 0 {
                [planes[base][at], planes[base + 1][at], planes[base + 2][at]]
            } else {
                let chroma = if subsampled {
                    (row / 2) * cw + col / 2
                } else {
                    at
                };
                let co = recover_chroma(planes[base + 1][chroma], cll);
                let cg = recover_chroma(planes[base + 2][chroma], cll);
                ycocg_to_rgb(i32::from(planes[base][at]), co, cg)
            };
            out[at * 4..at * 4 + 4].copy_from_slice(&[blue, green, red, alpha_value]);
        }
    }
    Ok(out)
}
