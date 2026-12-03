//! `NSCodec` (MS-RDPNSC): decoder for the `NSCODEC_BITMAP_STREAM`.
//!
//! Layouts: MS-RDPNSC 2.2.2 (the stream), 2.2.2.1 (`NSCODEC_RLE_SEGMENTS`), 2.2.2.2.1 (run
//! segment) and 2.2.2.2.2 (literal segment); the decode order of 3.1.8.4; the plane geometry of
//! 2.2.2 and 3.1.8.2; the colour steps of MS-RDPEGDI 3.1.9.1.1 to 3.1.9.1.4. The stream is
//! carried inside an Extended Bitmap Data structure (MS-RDPBCGR 2.2.9.2.1.1) which supplies the
//! width and height; stripping that wrapper is the caller's job, and so is the capability set
//! (2.2.1, `caps.rs` business).
//!
//! # Output byte order
//!
//! [`decode`] returns `width * height * 4` octets, row 0 first (top-down), left to right, four
//! octets per pixel in **R, G, B, A** order. MS-RDPEGDI 3.1.9.1.2 requires a client to swap the
//! computed B and R after the inverse transform (Microsoft servers convert wrongly when colour
//! loss reduction is in effect); this decoder applies that swap, so the first octet of a pixel is
//! the swapped value. The worked example of MS-RDPNSC section 4 lists the same octets.
//!
//! # Limits
//!
//! Width and height must be non-zero and `width * height` at most [`MAX_PIXELS`]. A run in the
//! stream is checked against the plane size before any octet is written, so the output of
//! [`decode`] never exceeds the declared dimensions whatever the stream claims.
//!
//! Not built: encoding, the capability set (2.2.1).

use alloc::vec::Vec;

use crate::Error;

/// Octets in the fixed header: four `u32` byte counts, `ColorLossLevel`, `ChromaSubsamplingLevel`
/// and two reserved octets (2.2.2).
pub const HEADER_LEN: usize = 20;

/// Largest accepted `width * height`. Not from the specification: it bounds the allocation a
/// malformed stream can cause (4096 by 4096 pixels, 64 MiB of output).
pub const MAX_PIXELS: usize = 1 << 24;

/// The fixed part of an `NSCODEC_BITMAP_STREAM` (2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `LumaPlaneByteCount`.
    pub luma_len: u32,
    /// `OrangeChromaPlaneByteCount`.
    pub orange_len: u32,
    /// `GreenChromaPlaneByteCount`.
    pub green_len: u32,
    /// `AlphaPlaneByteCount`; zero means the alpha plane is absent.
    pub alpha_len: u32,
    /// `ColorLossLevel`, 1 to 7.
    pub color_loss_level: u8,
    /// `ChromaSubsamplingLevel` as a boolean.
    pub chroma_subsampling: bool,
}

fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl Header {
    /// Parse the first [`HEADER_LEN`] octets of a stream.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if fewer than [`HEADER_LEN`] octets are given, [`Error::Invalid`] for
    /// a zero luma or chroma byte count, a colour loss level outside 1 to 7, or a subsampling
    /// level other than 0 or 1.
    pub fn parse(stream: &[u8]) -> Result<Self, Error> {
        if stream.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let h = Self {
            luma_len: u32_le(&stream[0..4]),
            orange_len: u32_le(&stream[4..8]),
            green_len: u32_le(&stream[8..12]),
            alpha_len: u32_le(&stream[12..16]),
            color_loss_level: stream[16],
            chroma_subsampling: match stream[17] {
                0 => false,
                1 => true,
                _ => return Err(Error::Invalid("nscodec ChromaSubsamplingLevel")),
            },
        };
        if h.luma_len == 0 || h.orange_len == 0 || h.green_len == 0 {
            return Err(Error::Invalid("nscodec plane byte count"));
        }
        if !(1..=7).contains(&h.color_loss_level) {
            return Err(Error::Invalid("nscodec ColorLossLevel"));
        }
        Ok(h)
    }
}

fn round_up(v: usize, to: usize) -> usize {
    v.div_ceil(to) * to
}

/// Decode one plane (2.2.2, 2.2.2.1): raw when `data` is exactly the expected size, otherwise
/// RLE segments followed by the four `EndData` octets.
fn decode_plane(data: &[u8], expected: usize) -> Result<Vec<u8>, Error> {
    if data.len() == expected {
        return Ok(data.to_vec());
    }
    if data.len() > expected {
        return Err(Error::Invalid("nscodec plane byte count"));
    }
    // Compressed: the segments cover all but the last four octets, which are EndData, so a plane
    // of four octets or fewer cannot be compressed.
    if expected <= 4 {
        return Err(Error::Invalid("nscodec plane byte count"));
    }
    let body = expected - 4;
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0;
    while out.len() < body {
        let value = *data.get(pos).ok_or(Error::Truncated)?;
        pos += 1;
        let remaining = body - out.len();
        // A run needs at least two output octets; with one left the octet is a literal even if
        // the first octet of EndData happens to equal it.
        if remaining >= 2 && data.get(pos) == Some(&value) {
            pos += 1;
            let f1 = *data.get(pos).ok_or(Error::Truncated)?;
            pos += 1;
            let run = if f1 < 0xFF {
                usize::from(f1) + 2
            } else {
                let f2 = data.get(pos..pos + 4).ok_or(Error::Truncated)?;
                pos += 4;
                usize::try_from(u32_le(f2)).map_err(|_| Error::Invalid("nscodec run length"))?
            };
            if run > remaining {
                return Err(Error::Invalid("nscodec run length"));
            }
            out.resize(out.len() + run, value);
        } else {
            out.push(value);
        }
    }
    let end = data.get(pos..pos + 4).ok_or(Error::Truncated)?;
    if pos + 4 != data.len() {
        return Err(Error::Invalid("nscodec plane byte count"));
    }
    out.extend_from_slice(end);
    Ok(out)
}

fn clamp(v: i16) -> u8 {
    u8::try_from(v.clamp(0, 255)).unwrap_or(u8::MAX)
}

/// Undo colour loss reduction (MS-RDPEGDI 3.1.9.1.4) and return half the chroma value.
///
/// The stored octet shifted left by the level is a 9-bit two's complement chroma value
/// (MS-RDPEGDI 3.1.9.1.2); the inverse matrix uses half of it, which is exact because the low
/// `level` bits are zero. Halving first keeps the value in 8 bits.
fn half_chroma(stored: u8, level: u8) -> i16 {
    let shifted = (u16::from(stored) << (level - 1)) & 0xFF;
    let byte = u8::try_from(shifted).unwrap_or(0);
    i16::from(i8::from_le_bytes([byte]))
}

/// Decode an `NSCODEC_BITMAP_STREAM` of an image `width` by `height` pixels.
///
/// Returns `width * height * 4` octets, top-down, R, G, B, A per pixel (see the module notes). A
/// zero `AlphaPlaneByteCount` yields alpha 0xFF. Trailing octets after the last plane are
/// ignored (the specification does not say; unverified against real streams).
///
/// # Errors
///
/// [`Error::Invalid`] for zero or oversized dimensions, a bad header field, a plane byte count
/// larger than the plane, or an RLE plane whose runs do not fill it exactly;
/// [`Error::Truncated`] when the stream is shorter than the header and byte counts say.
pub fn decode(stream: &[u8], width: u16, height: u16) -> Result<Vec<u8>, Error> {
    let (w, h) = (usize::from(width), usize::from(height));
    if w == 0 || h == 0 || w * h > MAX_PIXELS {
        return Err(Error::Invalid("nscodec dimensions"));
    }
    let hdr = Header::parse(stream)?;
    let lens = [hdr.luma_len, hdr.orange_len, hdr.green_len, hdr.alpha_len];
    let mut at = HEADER_LEN;
    let mut slices: [&[u8]; 4] = [&[]; 4];
    for (slot, len) in slices.iter_mut().zip(lens) {
        let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
        let end = at.checked_add(len).ok_or(Error::Truncated)?;
        *slot = stream.get(at..end).ok_or(Error::Truncated)?;
        at = end;
    }

    // Plane geometry (2.2.2): strides and sizes.
    let (luma_stride, chroma_stride, chroma_rows) = if hdr.chroma_subsampling {
        let s = round_up(w, 8);
        (s, s / 2, round_up(h, 2) / 2)
    } else {
        (w, w, h)
    };
    let luma_plane = decode_plane(slices[0], luma_stride * h)?;
    let orange_plane = decode_plane(slices[1], chroma_stride * chroma_rows)?;
    let green_plane = decode_plane(slices[2], chroma_stride * chroma_rows)?;
    let a_plane = if hdr.alpha_len == 0 {
        None
    } else {
        Some(decode_plane(slices[3], w * h)?)
    };

    let level = hdr.color_loss_level;
    let mut out = Vec::with_capacity(w * h * 4);
    for row in 0..h {
        for col in 0..w {
            let luma = i16::from(luma_plane[row * luma_stride + col]);
            let ci = if hdr.chroma_subsampling {
                (row / 2) * chroma_stride + col / 2
            } else {
                row * chroma_stride + col
            };
            let orange = half_chroma(orange_plane[ci], level);
            let green_c = half_chroma(green_plane[ci], level);
            let red = clamp(luma + orange - green_c);
            let green = clamp(luma + green_c);
            let blue = clamp(luma - orange - green_c);
            let alpha = a_plane.as_ref().map_or(0xFF, |p| p[row * w + col]);
            // MS-RDPEGDI 3.1.9.1.2: swap B and R after the inverse transform.
            out.extend_from_slice(&[blue, green, red, alpha]);
        }
    }
    Ok(out)
}
