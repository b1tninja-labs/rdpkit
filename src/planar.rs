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
//!
//! # Encoder
//!
//! [`encode`] inverts [`decode`]: it takes `width * height * 4` octets, one pixel as blue, green, red, alpha,
//! rows in **stream order** (the convention [`decode`] returns: the first row passed is the first row
//! written to the stream, which the Bitmap Update path treats as the bottom of the bitmap, so a caller
//! holding a top-down image reverses its rows first). [`encode_rle_plane`] is the scan-line compressor of
//! MS-RDPEGDI 3.1.9.2. Encoding is deterministic, bounded by [`MAX_FRAMEBUFFER_PIXELS`] and never panics.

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

/// What [`encode`] does to the pixels (the `FormatHeader` of MS-RDPEGDI 2.2.2.5.1).
///
/// With a colour loss level of 0 the planes are the colour channels (ARGB) and the round trip is exact. Above 0
/// the planes are `AYCoCg` and chroma loses `color_loss_level` bits (MS-RDPEGDI 3.1.9.1.4), so a round trip
/// returns the source only where the chroma values are multiples of `2^color_loss_level` and the luma is exact
/// (grey pixels always are). The luma is the floor of `(R + 2G + B) / 4`; rounding is the encoder's choice, not
/// specified (unverified against a real decoder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeParams {
    /// `CLL`, 0 (ARGB) or 1 to 7 (`AYCoCg`).
    pub color_loss_level: u8,
    /// `CS`: average chroma over 2 by 2 blocks; requires a colour loss level above 0.
    pub chroma_subsampling: bool,
    /// `RLE`: compress every plane with the scan-line compressor; otherwise raw planes and one pad octet.
    pub rle: bool,
    /// Carry an alpha plane; when false the `NA` bit is set and a decoder yields 0xFF.
    pub alpha: bool,
}

/// The delta fold of 3.1.9.2.3 inverted: a wrapped difference `d` becomes the octet whose decoding gives `d`.
fn fold_delta(d: u8) -> u8 {
    if d < 128 {
        d << 1
    } else {
        ((255 - d) << 1) | 1
    }
}

/// Length of the run of equal values at the head of `v`.
fn run_at(v: &[u8]) -> usize {
    match v.first() {
        Some(&f) => v.iter().take_while(|&&b| b == f).count(),
        None => 0,
    }
}

/// Append run-only segments for `run` repeats (at least 3) of the previous value: `nRunLength` 1 and 2 carry
/// 16 to 47 with the extra in `cRawBytes`, 3 to 15 carry themselves (3.1.9.2, 2.2.2.5.1.2).
fn push_run_only(out: &mut Vec<u8>, mut run: usize) {
    while run > 0 {
        // A remainder of 1 or 2 could not be encoded (a RUN is at least three values), so leave 3.
        let take = match run {
            0..=47 => run,
            48 | 49 => run - 3,
            _ => 47,
        };
        let t = u8::try_from(take).unwrap_or(15);
        match take {
            3..=15 => out.push(t),
            16..=31 => out.push(((t - 16) << 4) | 1),
            _ => out.push(((t - 32) << 4) | 2),
        }
        run -= take;
    }
}

/// Compress one plane of `width` by `height` octets with the RDP 6.0 scan-line RLE (MS-RDPEGDI 3.1.9.2): the
/// first scan line holds absolute values, every later one the folded delta against the line above (3.1.9.2.3).
/// A segment holds up to 15 RAW values and a RUN of the last one repeated at least three times; longer runs
/// continue in run-only segments (`nRunLength` 1 and 2, up to 47 values). A run-only segment at the start of
/// a scan line is used only for a value that encodes as zero (the base the decoder assumes there, 3.1.9.2).
///
/// # Errors
///
/// [`Error::Invalid`] if `plane.len() != width * height`, [`Error::TooLong`] above [`MAX_FRAMEBUFFER_PIXELS`].
pub fn encode_rle_plane(plane: &[u8], width: usize, height: usize) -> Result<Vec<u8>, Error> {
    let total = width
        .checked_mul(height)
        .ok_or(Error::Invalid("planar plane size"))?;
    if total > MAX_FRAMEBUFFER_PIXELS {
        return Err(Error::TooLong("planar plane"));
    }
    if plane.len() != total {
        return Err(Error::Invalid("planar plane length"));
    }
    let mut out = Vec::new();
    if width == 0 {
        return Ok(out);
    }
    let mut line = vec![0u8; width];
    for y in 0..height {
        for (x, e) in line.iter_mut().enumerate() {
            let cur = plane[y * width + x];
            *e = if y == 0 {
                cur
            } else {
                fold_delta(cur.wrapping_sub(plane[(y - 1) * width + x]))
            };
        }
        let mut i = 0;
        while i < width {
            let run_here = run_at(&line[i..]);
            if i == 0 && line[0] == 0 && run_here >= 3 {
                push_run_only(&mut out, run_here);
                i += run_here;
                continue;
            }
            // Up to 15 RAW values, ending at the first value that starts four equal values (that value
            // is the last RAW value and the rest are the RUN).
            let mut j = i;
            let mut run = 0;
            while j < width && j - i < 15 {
                let r = run_at(&line[j..]);
                j += 1;
                if r >= 4 {
                    run = r - 1;
                    break;
                }
            }
            // This segment's RUN is at most 15; a remainder of 1 or 2 is not encodable, so leave 3.
            let mut first = run.min(15);
            if matches!(run - first, 1 | 2) {
                first = run - 3;
            }
            out.push((u8::try_from(j - i).unwrap_or(15) << 4) | u8::try_from(first).unwrap_or(0));
            out.extend_from_slice(&line[i..j]);
            i = j + first;
            if run > first {
                push_run_only(&mut out, run - first);
                i += run - first;
            }
        }
    }
    Ok(out)
}

/// Colour loss reduction of one chroma value (MS-RDPEGDI 3.1.9.1.4): the nine-bit two's complement value moved
/// toward zero by `cll` bits with zeros in the high-order bits, kept as one octet (the form the `NSCodec` stream
/// of MS-RDPNSC 4 uses, which this codec shares).
fn reduce(v: i32, cll: u32) -> u8 {
    u8::try_from((v & 0x1FF) >> cll).unwrap_or(0)
}

/// Rounded 2 by 2 block average (half up) of a `w` by `h` plane into `cw` by `ch` samples; edge blocks repeat
/// the last row and column.
fn average_blocks(plane: &[i32], w: usize, h: usize, cw: usize, ch: usize) -> Vec<i32> {
    let at = |x: usize, y: usize| plane[y.min(h - 1) * w + x.min(w - 1)];
    let mut out = Vec::with_capacity(cw * ch);
    for cy in 0..ch {
        for cx in 0..cw {
            let sum = at(2 * cx, 2 * cy)
                + at(2 * cx + 1, 2 * cy)
                + at(2 * cx, 2 * cy + 1)
                + at(2 * cx + 1, 2 * cy + 1);
            out.push((sum + 2) >> 2);
        }
    }
    out
}

/// Encode `width` by `height` pixels (`width * height * 4` octets, blue, green, red, alpha, rows in stream
/// order) as an `RDP6_BITMAP_STREAM` (MS-RDPEGDI 2.2.2.5.1), `FormatHeader` first.
///
/// With chroma subsampling the chroma planes are `ceil(width / 2)` by `ceil(height / 2)`, each octet the rounded
/// average of a 2 by 2 block (an edge block repeats its last row or column, which is the 2 by 1 and 1 by 2
/// averaging of 3.1.9.1.3). Uncompressed planes are followed by one zero pad octet.
///
/// # Errors
///
/// [`Error::Invalid`] for a zero size, a pixel buffer of the wrong length, a colour loss level above 7, or
/// chroma subsampling without colour loss; [`Error::TooLong`] above [`MAX_FRAMEBUFFER_PIXELS`] pixels.
pub fn encode(
    bgra: &[u8],
    width: usize,
    height: usize,
    params: &EncodeParams,
) -> Result<Vec<u8>, Error> {
    let n = width
        .checked_mul(height)
        .ok_or(Error::Invalid("planar bitmap size"))?;
    if n > MAX_FRAMEBUFFER_PIXELS {
        return Err(Error::TooLong("planar bitmap"));
    }
    if n == 0 || bgra.len() != n * 4 {
        return Err(Error::Invalid("planar pixel buffer length"));
    }
    if params.color_loss_level > 7 {
        return Err(Error::Invalid("planar color loss level"));
    }
    let cll = u32::from(params.color_loss_level);
    if params.chroma_subsampling && cll == 0 {
        return Err(Error::Invalid(
            "planar chroma subsampling without color loss",
        ));
    }
    let to_u8 = |v: i32| u8::try_from(v & 0xFF).unwrap_or(0);
    let (cw, ch) = if params.chroma_subsampling {
        (width.div_ceil(2), height.div_ceil(2))
    } else {
        (width, height)
    };

    let mut planes: Vec<(Vec<u8>, usize, usize)> = Vec::with_capacity(4);
    if params.alpha {
        planes.push((bgra.chunks_exact(4).map(|p| p[3]).collect(), width, height));
    }
    if cll == 0 {
        // ARGB: the planes are red, green and blue.
        for c in [2usize, 1, 0] {
            planes.push((bgra.chunks_exact(4).map(|p| p[c]).collect(), width, height));
        }
    } else {
        // Forward AYCoCg (3.1.9.1.2); the decoder swaps R and B after the inverse, so the matrix red is
        // the first octet and the matrix blue the third. Cg is kept doubled until the final shift.
        let mut luma = Vec::with_capacity(n);
        let mut co = Vec::with_capacity(n);
        let mut cg2 = Vec::with_capacity(n);
        for p in bgra.chunks_exact(4) {
            let (r, g, b) = (i32::from(p[0]), i32::from(p[1]), i32::from(p[2]));
            luma.push(to_u8((r + 2 * g + b) >> 2));
            co.push(r - b);
            cg2.push(2 * g - r - b);
        }
        if params.chroma_subsampling {
            co = average_blocks(&co, width, height, cw, ch);
            cg2 = average_blocks(&cg2, width, height, cw, ch);
        }
        planes.push((luma, width, height));
        planes.push((co.iter().map(|&v| reduce(v, cll)).collect(), cw, ch));
        planes.push((cg2.iter().map(|&v| reduce(v >> 1, cll)).collect(), cw, ch));
    }

    let mut out = vec![
        params.color_loss_level
            | if params.chroma_subsampling {
                PLANAR_CS
            } else {
                0
            }
            | if params.rle { PLANAR_RLE } else { 0 }
            | if params.alpha { 0 } else { PLANAR_NA },
    ];
    for (plane, w, h) in &planes {
        if params.rle {
            out.extend_from_slice(&encode_rle_plane(plane, *w, *h)?);
        } else {
            out.extend_from_slice(plane);
        }
    }
    if !params.rle {
        out.push(0);
    }
    Ok(out)
}
