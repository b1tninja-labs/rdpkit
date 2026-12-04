//! Display updates: the Bitmap Update (slow-path and fast-path share one payload) and a
//! [`Framebuffer`] that applies it.
//!
//! Layouts: MS-RDPBCGR 2.2.9.1.1.3.1.2 (`TS_UPDATE_BITMAP`), 2.2.9.1.1.3.1.2.1
//! (`TS_UPDATE_BITMAP_DATA`), 2.2.9.1.1.3.1.2.2 (`TS_BITMAP_DATA`), 2.2.9.1.1.3.1.2.3
//! (`TS_CD_HEADER`), 2.2.9.1.1.3.1.2.4 (`RLE_BITMAP_STREAM`) and the decompression pseudo-code in
//! 3.1.9. The fast-path variant (2.2.9.1.2.1.2) is stated to carry the same
//! `TS_UPDATE_BITMAP_DATA`, so both paths enter at [`parse_bitmap_update`], which takes the
//! octets from `updateType` on; the share data header, fast-path header and any fast-path
//! compression are the caller's.
//!
//! Built: uncompressed bitmaps at 8, 15, 16, 24 and 32 bits per pixel; Interleaved RLE at 8, 15,
//! 16 and 24; RDP 6.0 Bitmap Compression (the planar codec, MS-RDPEGDI 2.2.2.5.1 and 3.1.9) for
//! compressed 32 bpp, including its RLE planes, `AYCoCg` with color loss reduction and chroma
//! subsampling; and the Palette Update (MS-RDPBCGR 2.2.9.1.1.3.1.1.1) for 8 bpp. Not built:
//! RDPNSC, RDPRFX and RDPEGFX. See `docs/notes/display.md`.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::planar;

pub use crate::planar::decode_rle_plane;

/// `UPDATETYPE_BITMAP` (2.2.9.1.1.3.1).
pub const UPDATETYPE_BITMAP: u16 = 0x0001;
/// `UPDATETYPE_PALETTE` (2.2.9.1.1.3.1.1.1).
pub const UPDATETYPE_PALETTE: u16 = 0x0002;
/// `BITMAP_COMPRESSION` flag of `TS_BITMAP_DATA` (2.2.9.1.1.3.1.2.2).
pub const BITMAP_COMPRESSION: u16 = 0x0001;
/// `NO_BITMAP_COMPRESSION_HDR` flag of `TS_BITMAP_DATA` (2.2.9.1.1.3.1.2.2).
pub const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

/// The default ceiling on the octets a [`Framebuffer`] may hold (256 MiB), the same figure as
/// `screen::MAX_CANVAS_BYTES`. A server chooses the desktop size, so a caller that sizes a
/// framebuffer from it must not be able to ask for 65535 x 65535 x 4 octets (about 17 GiB).
pub const MAX_FRAMEBUFFER_BYTES: usize = 256 << 20;
/// The ceiling on the pixels of one planar color plane decode: [`MAX_FRAMEBUFFER_BYTES`] at the
/// four octets per pixel a decoded 32 bpp bitmap occupies.
pub const MAX_FRAMEBUFFER_PIXELS: usize = MAX_FRAMEBUFFER_BYTES / 4;

const COMPRESSED_HEADER_LEN: usize = 8;
const PALETTE_ENTRIES: usize = 256;

/// One `TS_BITMAP_DATA` rectangle, borrowing its octets from the update.
#[derive(Clone, PartialEq, Eq)]
pub struct BitmapRect<'a> {
    /// `destLeft`.
    pub dest_left: u16,
    /// `destTop`.
    pub dest_top: u16,
    /// `destRight`, inclusive.
    pub dest_right: u16,
    /// `destBottom`, inclusive.
    pub dest_bottom: u16,
    /// `width` of the bitmap data.
    pub width: u16,
    /// `height` of the bitmap data.
    pub height: u16,
    /// `bitsPerPixel`.
    pub bits_per_pixel: u16,
    /// `flags`.
    pub flags: u16,
    /// The `bitmapComprHdr` and `bitmapDataStream` octets, `bitmapLength` of them.
    pub data: &'a [u8],
}

impl fmt::Debug for BitmapRect<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitmapRect")
            .field("dest_left", &self.dest_left)
            .field("dest_top", &self.dest_top)
            .field("dest_right", &self.dest_right)
            .field("dest_bottom", &self.dest_bottom)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bits_per_pixel", &self.bits_per_pixel)
            .field("flags", &self.flags)
            .field("data_len", &self.data.len())
            .finish()
    }
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    let s = b.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

/// Parse `TS_UPDATE_BITMAP_DATA` (from `updateType` on) into its rectangles.
///
/// # Errors
///
/// [`Error::Invalid`] if `updateType` is not `UPDATETYPE_BITMAP` or octets trail the last
/// rectangle; [`Error::Truncated`] if the buffer ends inside a rectangle.
pub fn parse_bitmap_update(buf: &[u8]) -> Result<Vec<BitmapRect<'_>>, Error> {
    if u16_at(buf, 0)? != UPDATETYPE_BITMAP {
        return Err(Error::Invalid("bitmap update type"));
    }
    let count = usize::from(u16_at(buf, 2)?);
    let mut at = 4;
    let mut rects = Vec::with_capacity(count.min(buf.len() / 18));
    for _ in 0..count {
        let len = usize::from(u16_at(buf, at + 16)?);
        let data = buf.get(at + 18..at + 18 + len).ok_or(Error::Truncated)?;
        rects.push(BitmapRect {
            dest_left: u16_at(buf, at)?,
            dest_top: u16_at(buf, at + 2)?,
            dest_right: u16_at(buf, at + 4)?,
            dest_bottom: u16_at(buf, at + 6)?,
            width: u16_at(buf, at + 8)?,
            height: u16_at(buf, at + 10)?,
            bits_per_pixel: u16_at(buf, at + 12)?,
            flags: u16_at(buf, at + 14)?,
            data,
        });
        at += 18 + len;
    }
    if at != buf.len() {
        return Err(Error::Invalid("octets after the last bitmap rectangle"));
    }
    Ok(rects)
}

/// Octets per pixel for a color depth, or `None` when this crate does not decode it.
fn pixel_size(bits_per_pixel: u16) -> Option<usize> {
    match bits_per_pixel {
        8 => Some(1),
        15 | 16 => Some(2),
        24 => Some(3),
        32 => Some(4),
        _ => None,
    }
}

/// A client-side copy of the screen, built by applying bitmap updates.
///
/// Rows are stored top-down, tightly packed, each pixel in the little-endian octets the server
/// sent; the crate does not convert color formats.
#[derive(Clone, PartialEq, Eq)]
pub struct Framebuffer {
    width: u16,
    height: u16,
    bits_per_pixel: u16,
    bytes_per_pixel: usize,
    pixels: Vec<u8>,
    /// The global palette; 256 entries at 8 bpp, empty otherwise.
    palette: Vec<[u8; 3]>,
}

impl fmt::Debug for Framebuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Framebuffer")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bits_per_pixel", &self.bits_per_pixel)
            .finish_non_exhaustive()
    }
}

impl Framebuffer {
    /// A black framebuffer of at most [`MAX_FRAMEBUFFER_BYTES`] octets.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a depth other than 8, 15, 16, 24 or 32; [`Error::Invalid`] for a
    /// zero dimension; [`Error::TooLong`] when the pixels would exceed [`MAX_FRAMEBUFFER_BYTES`].
    pub fn new(width: u16, height: u16, bits_per_pixel: u16) -> Result<Self, Error> {
        Self::with_limit(width, height, bits_per_pixel, MAX_FRAMEBUFFER_BYTES)
    }

    /// A black framebuffer of at most `max_bytes` octets, checked before anything is allocated.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], with `max_bytes` in place of [`MAX_FRAMEBUFFER_BYTES`].
    pub fn with_limit(
        width: u16,
        height: u16,
        bits_per_pixel: u16,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        let bytes_per_pixel =
            pixel_size(bits_per_pixel).ok_or(Error::Unsupported("framebuffer color depth"))?;
        if width == 0 || height == 0 {
            return Err(Error::Invalid("framebuffer size"));
        }
        let bytes = usize::from(width)
            .checked_mul(usize::from(height))
            .and_then(|n| n.checked_mul(bytes_per_pixel))
            .filter(|&n| n <= max_bytes)
            .ok_or(Error::TooLong("framebuffer"))?;
        Ok(Self {
            width,
            height,
            bits_per_pixel,
            bytes_per_pixel,
            pixels: vec![0; bytes],
            palette: if bits_per_pixel == 8 {
                vec![[0; 3]; PALETTE_ENTRIES]
            } else {
                Vec::new()
            },
        })
    }

    /// The palette (red, green, blue per entry): 256 entries, all black until a Palette Update
    /// arrives, at 8 bpp; empty at any other depth.
    #[must_use]
    pub fn palette(&self) -> &[[u8; 3]] {
        &self.palette
    }

    /// The palette color of the pixel at `(x, y)`, or `None` outside the framebuffer or at a
    /// depth other than 8 bpp.
    #[must_use]
    pub fn palette_rgb(&self, x: u16, y: u16) -> Option<[u8; 3]> {
        if self.bits_per_pixel != 8 {
            return None;
        }
        let index = self.pixel(x, y)?;
        self.palette.get(usize::try_from(index).ok()?).copied()
    }

    /// Apply one `TS_UPDATE_PALETTE_DATA` (from `updateType` on; the share data header or
    /// fast-path header is the caller's). The palette is global, so it recolors every pixel.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] unless the framebuffer is 8 bpp; [`Error::Invalid`] for another
    /// `updateType`, a `numberColors` other than 256, or octets after the entries;
    /// [`Error::Truncated`] if the entries are cut short. Nothing is changed on error.
    pub fn apply_palette_update(&mut self, buf: &[u8]) -> Result<(), Error> {
        if self.bits_per_pixel != 8 {
            return Err(Error::Unsupported("palette update below 8 bpp depth"));
        }
        if u16_at(buf, 0)? != UPDATETYPE_PALETTE {
            return Err(Error::Invalid("palette update type"));
        }
        let n = buf.get(4..8).ok_or(Error::Truncated)?;
        if u32::from_le_bytes([n[0], n[1], n[2], n[3]]) != 256 {
            return Err(Error::Invalid("palette numberColors"));
        }
        let entries = buf
            .get(8..8 + PALETTE_ENTRIES * 3)
            .ok_or(Error::Truncated)?;
        if buf.len() != 8 + PALETTE_ENTRIES * 3 {
            return Err(Error::Invalid("octets after the palette entries"));
        }
        for (slot, e) in self.palette.iter_mut().zip(entries.chunks_exact(3)) {
            *slot = [e[0], e[1], e[2]];
        }
        Ok(())
    }

    /// Width in pixels.
    #[must_use]
    pub fn width(&self) -> u16 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub fn height(&self) -> u16 {
        self.height
    }

    /// Color depth in bits per pixel.
    #[must_use]
    pub fn bits_per_pixel(&self) -> u16 {
        self.bits_per_pixel
    }

    /// All octets, top row first, no row padding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    /// The pixel at `(x, y)` as a little-endian integer, or `None` outside the framebuffer.
    #[must_use]
    pub fn pixel(&self, x: u16, y: u16) -> Option<u32> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at = (usize::from(y) * usize::from(self.width) + usize::from(x)) * self.bytes_per_pixel;
        Some(read_pixel(&self.pixels[at..], self.bytes_per_pixel))
    }

    /// Apply every rectangle of one `TS_UPDATE_BITMAP_DATA`. Nothing is written if any
    /// rectangle fails to decode. Returns the number of rectangles applied.
    ///
    /// # Errors
    ///
    /// Anything [`parse_bitmap_update`] or [`Self::apply_rect`] returns for a rectangle.
    pub fn apply_bitmap_update(&mut self, buf: &[u8]) -> Result<usize, Error> {
        let rects = parse_bitmap_update(buf)?;
        let mut decoded = Vec::with_capacity(rects.len());
        for r in &rects {
            decoded.push(self.decode_rect(r)?);
        }
        for d in &decoded {
            self.blit(d);
        }
        Ok(decoded.len())
    }

    /// Apply one rectangle.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an inconsistent rectangle, a rectangle outside the framebuffer or a
    /// malformed compressed stream; [`Error::Truncated`] when a stream ends early;
    /// [`Error::Unsupported`] for a depth that differs from the framebuffer's.
    pub fn apply_rect(&mut self, rect: &BitmapRect<'_>) -> Result<(), Error> {
        let d = self.decode_rect(rect)?;
        self.blit(&d);
        Ok(())
    }

    fn decode_rect(&self, r: &BitmapRect<'_>) -> Result<Decoded, Error> {
        if r.bits_per_pixel != self.bits_per_pixel {
            return Err(if pixel_size(r.bits_per_pixel).is_none() {
                Error::Unsupported("bitmap color depth")
            } else {
                Error::Unsupported("bitmap depth differs from the framebuffer")
            });
        }
        let bpp = self.bytes_per_pixel;
        if r.width == 0 || r.height == 0 {
            return Err(Error::Invalid("bitmap size"));
        }
        if r.dest_right < r.dest_left || r.dest_bottom < r.dest_top {
            return Err(Error::Invalid("bitmap destination"));
        }
        if r.dest_right >= self.width || r.dest_bottom >= self.height {
            return Err(Error::Invalid("bitmap outside the framebuffer"));
        }
        let (w, h) = (usize::from(r.width), usize::from(r.height));
        let row_bytes = w * bpp;
        let (stream, stride) = if r.flags & BITMAP_COMPRESSION == 0 {
            let stride = row_bytes.next_multiple_of(4);
            if r.data.len() != stride * h {
                return Err(Error::Invalid("uncompressed bitmap length"));
            }
            (r.data.to_vec(), stride)
        } else {
            // A compressed bitmap is decoded into a buffer sized by its own header fields, so
            // bound that by the screen it must land on.
            if w * h > usize::from(self.width) * usize::from(self.height) {
                return Err(Error::Invalid(
                    "compressed bitmap larger than the framebuffer",
                ));
            }
            let body = if r.flags & NO_BITMAP_COMPRESSION_HDR == 0 {
                let hdr = r
                    .data
                    .get(..COMPRESSED_HEADER_LEN)
                    .ok_or(Error::Truncated)?;
                let first = u16_at(hdr, 0)?;
                let main = usize::from(u16_at(hdr, 2)?);
                let scan = u16_at(hdr, 4)?;
                let uncompressed = usize::from(u16_at(hdr, 6)?);
                let body = &r.data[COMPRESSED_HEADER_LEN..];
                if first != 0 {
                    return Err(Error::Invalid("cbCompFirstRowSize"));
                }
                if main != body.len() {
                    return Err(Error::Invalid("cbCompMainBodySize"));
                }
                if scan != r.width {
                    return Err(Error::Unsupported("cbScanWidth differs from width"));
                }
                if uncompressed != row_bytes * h {
                    return Err(Error::Invalid("cbUncompressedSize"));
                }
                body
            } else {
                r.data
            };
            let out = if self.bits_per_pixel == 32 {
                planar::decode(body, w, h)?
            } else {
                let mut out = vec![0; row_bytes * h];
                rle_decompress(body, &mut out, row_bytes, bpp, self.bits_per_pixel)?;
                out
            };
            (out, row_bytes)
        };
        let cols = w.min(usize::from(r.dest_right - r.dest_left) + 1);
        let rows = h.min(usize::from(r.dest_bottom - r.dest_top) + 1);
        // Stream row 0 is the bottom of the bitmap; flip into top-down order.
        let mut pixels = Vec::with_capacity(cols * rows * bpp);
        for top_row in 0..rows {
            let src_row = h - 1 - top_row;
            let from = src_row * stride;
            pixels.extend_from_slice(&stream[from..from + cols * bpp]);
        }
        Ok(Decoded {
            left: usize::from(r.dest_left),
            top: usize::from(r.dest_top),
            cols,
            rows,
            pixels,
        })
    }

    fn blit(&mut self, d: &Decoded) {
        let bpp = self.bytes_per_pixel;
        for row in 0..d.rows {
            let to = ((d.top + row) * usize::from(self.width) + d.left) * bpp;
            let from = row * d.cols * bpp;
            self.pixels[to..to + d.cols * bpp]
                .copy_from_slice(&d.pixels[from..from + d.cols * bpp]);
        }
    }
}

struct Decoded {
    left: usize,
    top: usize,
    cols: usize,
    rows: usize,
    pixels: Vec<u8>,
}

fn read_pixel(b: &[u8], n: usize) -> u32 {
    b[..n]
        .iter()
        .enumerate()
        .fold(0, |acc, (i, &v)| acc | (u32::from(v) << (8 * i)))
}

// Order codes (2.2.9.1.1.3.1.2.4). Regular and lite codes are the high bits of the header; the
// MEGA_MEGA and single-octet codes are the whole octet.
const REGULAR_BG_RUN: u8 = 0x0;
const REGULAR_FG_RUN: u8 = 0x1;
const REGULAR_FGBG_IMAGE: u8 = 0x2;
const REGULAR_COLOR_RUN: u8 = 0x3;
const REGULAR_COLOR_IMAGE: u8 = 0x4;
const LITE_SET_FG_FG_RUN: u8 = 0xC;
const LITE_SET_FG_FGBG_IMAGE: u8 = 0xD;
const LITE_DITHERED_RUN: u8 = 0xE;
const MEGA_MEGA_BG_RUN: u8 = 0xF0;
const MEGA_MEGA_FG_RUN: u8 = 0xF1;
const MEGA_MEGA_FGBG_IMAGE: u8 = 0xF2;
const MEGA_MEGA_COLOR_RUN: u8 = 0xF3;
const MEGA_MEGA_COLOR_IMAGE: u8 = 0xF4;
const MEGA_MEGA_SET_FG_RUN: u8 = 0xF6;
const MEGA_MEGA_SET_FGBG_IMAGE: u8 = 0xF7;
const MEGA_MEGA_DITHERED_RUN: u8 = 0xF8;
const SPECIAL_FGBG_1: u8 = 0xF9;
const SPECIAL_FGBG_2: u8 = 0xFA;
const WHITE: u8 = 0xFD;
const BLACK: u8 = 0xFE;

const MASK_SPECIAL_FGBG_1: u8 = 0x03;
const MASK_SPECIAL_FGBG_2: u8 = 0x05;

/// The code identifier of an order header octet. The spec gives the identifiers but not
/// `ExtractCodeId`; this follows from them (regular codes 0 to 4 occupy 0x00..0x9F, lite codes
/// 0xC to 0xE occupy 0xC0..0xEF, the rest are whole octets).
fn code_id(b: u8) -> Result<u8, Error> {
    if b >= 0xF0 {
        Ok(b)
    } else if b >= 0xC0 {
        Ok(b >> 4)
    } else if b < 0xA0 {
        Ok(b >> 5)
    } else {
        Err(Error::Invalid("RLE order code"))
    }
}

struct Rle<'a> {
    src: &'a [u8],
    s: usize,
    dest: &'a mut [u8],
    d: usize,
    row_delta: usize,
    px: usize,
}

impl Rle<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let v = *self.src.get(self.s).ok_or(Error::Truncated)?;
        self.s += 1;
        Ok(v)
    }

    fn src_pixel(&mut self) -> Result<u32, Error> {
        let end = self.s + self.px;
        let v = read_pixel(self.src.get(self.s..end).ok_or(Error::Truncated)?, self.px);
        self.s = end;
        Ok(v)
    }

    fn put(&mut self, v: u32) -> Result<(), Error> {
        let end = self.d + self.px;
        let out = self
            .dest
            .get_mut(self.d..end)
            .ok_or(Error::Invalid("RLE output overrun"))?;
        for (i, o) in out.iter_mut().enumerate() {
            *o = v.to_le_bytes()[i];
        }
        self.d = end;
        Ok(())
    }

    /// The pixel one scanline above the write position.
    fn above(&self) -> Result<u32, Error> {
        let at = self
            .d
            .checked_sub(self.row_delta)
            .ok_or(Error::Invalid("RLE reference before the first line"))?;
        Ok(read_pixel(&self.dest[at..], self.px))
    }

    /// The run length of the order whose header octet is `head`, reading any extension octets.
    /// Zero for the single-octet orders.
    fn run_length(&mut self, head: u8, code: u8) -> Result<usize, Error> {
        Ok(match code {
            REGULAR_FGBG_IMAGE | LITE_SET_FG_FGBG_IMAGE => {
                let mask = if code == REGULAR_FGBG_IMAGE {
                    0x1F
                } else {
                    0x0F
                };
                let low = usize::from(head & mask);
                if low == 0 {
                    usize::from(self.byte()?) + 1
                } else {
                    low * 8
                }
            }
            REGULAR_BG_RUN | REGULAR_FG_RUN | REGULAR_COLOR_RUN | REGULAR_COLOR_IMAGE => {
                let low = usize::from(head & 0x1F);
                if low == 0 {
                    usize::from(self.byte()?) + 32
                } else {
                    low
                }
            }
            LITE_SET_FG_FG_RUN | LITE_DITHERED_RUN => {
                let low = usize::from(head & 0x0F);
                if low == 0 {
                    usize::from(self.byte()?) + 16
                } else {
                    low
                }
            }
            MEGA_MEGA_BG_RUN
            | MEGA_MEGA_FG_RUN
            | MEGA_MEGA_FGBG_IMAGE
            | MEGA_MEGA_COLOR_RUN
            | MEGA_MEGA_COLOR_IMAGE
            | MEGA_MEGA_SET_FG_RUN
            | MEGA_MEGA_SET_FGBG_IMAGE
            | MEGA_MEGA_DITHERED_RUN => {
                let lo = usize::from(self.byte()?);
                lo | usize::from(self.byte()?) << 8
            }
            SPECIAL_FGBG_1 | SPECIAL_FGBG_2 | WHITE | BLACK => 0,
            _ => return Err(Error::Invalid("RLE order code")),
        })
    }

    /// Copy `run` literal pixels from the stream to the output.
    fn copy_pixels(&mut self, run: usize) -> Result<(), Error> {
        // The pseudo-code multiplies by `GetColorDepth()`, which it also defines in bits;
        // the run is in pixels, so the octet count is `run * px`.
        let n = run
            .checked_mul(self.px)
            .ok_or(Error::Invalid("RLE color image length"))?;
        let chunk = self.src.get(self.s..self.s + n).ok_or(Error::Truncated)?;
        let to = self
            .dest
            .get_mut(self.d..self.d + n)
            .ok_or(Error::Invalid("RLE output overrun"))?;
        to.copy_from_slice(chunk);
        self.s += n;
        self.d += n;
        Ok(())
    }

    fn put_fgbg(&mut self, mask: u8, fg: u32, bits: usize, first_line: bool) -> Result<(), Error> {
        for i in 0..bits {
            let set = mask >> i & 1 == 1;
            let v = match (first_line, set) {
                (true, true) => fg,
                (true, false) => 0,
                (false, true) => self.above()? ^ fg,
                (false, false) => self.above()?,
            };
            self.put(v)?;
        }
        Ok(())
    }
}

/// The interleaved RLE decoder of 3.1.9, over octets, with every read and write bounds-checked.
///
/// `dest` is the bitmap in stream order (first scanline first) and must be filled exactly.
fn rle_decompress(
    src: &[u8],
    dest: &mut [u8],
    row_delta: usize,
    px: usize,
    bits_per_pixel: u16,
) -> Result<(), Error> {
    let white: u32 = match bits_per_pixel {
        8 => 0xFF,
        15 => 0x7FFF,
        16 => 0xFFFF,
        _ => 0x00FF_FFFF,
    };
    let total = dest.len();
    let mut r = Rle {
        src,
        s: 0,
        dest,
        d: 0,
        row_delta,
        px,
    };
    let mut fg = white;
    let mut insert_fg = false;
    let mut first_line = true;
    while r.s < r.src.len() {
        if first_line && r.d >= row_delta {
            first_line = false;
            insert_fg = false;
        }
        let head = r.byte()?;
        let code = code_id(head)?;
        let run = r.run_length(head, code)?;
        match code {
            REGULAR_BG_RUN | MEGA_MEGA_BG_RUN => {
                let mut run = run;
                if insert_fg {
                    run = run
                        .checked_sub(1)
                        .ok_or(Error::Invalid("empty RLE background run"))?;
                    let v = if first_line { fg } else { r.above()? ^ fg };
                    r.put(v)?;
                }
                for _ in 0..run {
                    let v = if first_line { 0 } else { r.above()? };
                    r.put(v)?;
                }
                insert_fg = true;
                continue;
            }
            _ => insert_fg = false,
        }
        match code {
            REGULAR_FG_RUN | MEGA_MEGA_FG_RUN | LITE_SET_FG_FG_RUN | MEGA_MEGA_SET_FG_RUN => {
                if code == LITE_SET_FG_FG_RUN || code == MEGA_MEGA_SET_FG_RUN {
                    fg = r.src_pixel()?;
                }
                for _ in 0..run {
                    let v = if first_line { fg } else { r.above()? ^ fg };
                    r.put(v)?;
                }
            }
            LITE_DITHERED_RUN | MEGA_MEGA_DITHERED_RUN => {
                let a = r.src_pixel()?;
                let b = r.src_pixel()?;
                for _ in 0..run {
                    r.put(a)?;
                    r.put(b)?;
                }
            }
            REGULAR_COLOR_RUN | MEGA_MEGA_COLOR_RUN => {
                let a = r.src_pixel()?;
                for _ in 0..run {
                    r.put(a)?;
                }
            }
            REGULAR_FGBG_IMAGE
            | MEGA_MEGA_FGBG_IMAGE
            | LITE_SET_FG_FGBG_IMAGE
            | MEGA_MEGA_SET_FGBG_IMAGE => {
                if code == LITE_SET_FG_FGBG_IMAGE || code == MEGA_MEGA_SET_FGBG_IMAGE {
                    fg = r.src_pixel()?;
                }
                let mut left = run;
                while left > 0 {
                    let mask = r.byte()?;
                    let bits = left.min(8);
                    r.put_fgbg(mask, fg, bits, first_line)?;
                    left -= bits;
                }
            }
            REGULAR_COLOR_IMAGE | MEGA_MEGA_COLOR_IMAGE => r.copy_pixels(run)?,
            SPECIAL_FGBG_1 => r.put_fgbg(MASK_SPECIAL_FGBG_1, fg, 8, first_line)?,
            SPECIAL_FGBG_2 => r.put_fgbg(MASK_SPECIAL_FGBG_2, fg, 8, first_line)?,
            WHITE => r.put(white)?,
            BLACK => r.put(0)?,
            _ => return Err(Error::Invalid("RLE order code")),
        }
    }
    if r.d != total {
        return Err(Error::Invalid("RLE stream does not fill the bitmap"));
    }
    Ok(())
}

// ---- Encoding (server side) ------------------------------------------------------------------

/// Serialise `TS_UPDATE_BITMAP_DATA` (from `updateType` on): the inverse of
/// [`parse_bitmap_update`]. The share data header or fast-path header is the caller's.
///
/// # Errors
///
/// [`Error::TooLong`] for more than 65535 rectangles or a rectangle whose `bitmapComprHdr` and
/// `bitmapDataStream` exceed the 16-bit `bitmapLength`.
pub fn encode_bitmap_update(rects: &[BitmapRect<'_>]) -> Result<Vec<u8>, Error> {
    let count =
        u16::try_from(rects.len()).map_err(|_| Error::TooLong("bitmap update rectangles"))?;
    let mut out = Vec::with_capacity(4 + rects.iter().map(|r| 18 + r.data.len()).sum::<usize>());
    out.extend_from_slice(&UPDATETYPE_BITMAP.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for r in rects {
        let len = u16::try_from(r.data.len()).map_err(|_| Error::TooLong("bitmapLength"))?;
        for v in [
            r.dest_left,
            r.dest_top,
            r.dest_right,
            r.dest_bottom,
            r.width,
            r.height,
            r.bits_per_pixel,
            r.flags,
            len,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(r.data);
    }
    Ok(out)
}

/// Serialise `TS_UPDATE_PALETTE_DATA` (from `updateType` on) for the 256 entries the decoder
/// requires: the inverse of [`Framebuffer::apply_palette_update`].
#[must_use]
pub fn encode_palette_update(palette: &[[u8; 3]; PALETTE_ENTRIES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + PALETTE_ENTRIES * 3);
    out.extend_from_slice(&UPDATETYPE_PALETTE.to_le_bytes());
    out.extend_from_slice(&[0, 0]); // pad2Octets
    out.extend_from_slice(&256u32.to_le_bytes());
    for e in palette {
        out.extend_from_slice(e);
    }
    out
}

/// The 8-octet `TS_CD_HEADER` (2.2.9.1.1.3.1.2.3) for a stream of `main_body` octets that
/// decompresses to `uncompressed` octets at scan width `width`.
///
/// # Errors
///
/// [`Error::TooLong`] if a size does not fit 16 bits; [`Error::Invalid`] if `width` is not
/// divisible by 4 (the specification says `cbScanWidth` MUST be).
pub fn compressed_data_header(
    main_body: usize,
    width: u16,
    uncompressed: usize,
) -> Result<[u8; COMPRESSED_HEADER_LEN], Error> {
    if width % 4 != 0 {
        return Err(Error::Invalid("cbScanWidth not divisible by 4"));
    }
    let main = u16::try_from(main_body).map_err(|_| Error::TooLong("cbCompMainBodySize"))?;
    let un = u16::try_from(uncompressed).map_err(|_| Error::TooLong("cbUncompressedSize"))?;
    let mut h = [0u8; COMPRESSED_HEADER_LEN];
    // cbCompFirstRowSize MUST be zero.
    h[2..4].copy_from_slice(&main.to_le_bytes());
    h[4..6].copy_from_slice(&width.to_le_bytes());
    h[6..8].copy_from_slice(&un.to_le_bytes());
    Ok(h)
}

/// Largest run any order can carry (the `MEGA_MEGA` forms store 16 bits).
const MAX_RUN: usize = 0xFFFF;

/// A size as `isize` (every size here is far below the limit).
fn signed(n: usize) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}

/// A run length known to fit a byte by the branch that calls this.
fn octet(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// A run length known to fit 16 bits (runs are capped at [`MAX_RUN`]).
fn short(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// What one order writes, as the encoder plans it.
#[derive(Clone, Copy)]
enum Plan {
    Bg,
    Fg { set: Option<u32> },
    Color(u32),
    Dither(u32, u32),
    FgBg { set: Option<u32> },
    Special(u8),
    White,
    Black,
}

#[derive(Clone, Copy)]
struct Cand {
    /// Pixels the order produces.
    n: usize,
    /// Octets saved against sending the pixels raw.
    benefit: isize,
    plan: Plan,
}

/// Octets of an order header with the optional run length for a regular form (code in the high
/// three bits): one up to 31, two up to 287, else the three-octet `MEGA_MEGA` form.
fn regular_len(n: usize) -> usize {
    if n <= 31 {
        1
    } else if n <= 287 {
        2
    } else {
        3
    }
}

/// The same for a lite form (four-bit length, extension up to 271).
fn lite_len(n: usize) -> usize {
    if n <= 15 {
        1
    } else if n <= 271 {
        2
    } else {
        3
    }
}

/// Header octets of an FGBG image of `n` pixels (`lite` for the set variant).
fn fgbg_head_len(n: usize, lite: bool) -> usize {
    let max_units = if lite { 15 } else { 31 };
    if n % 8 == 0 && n / 8 <= max_units {
        1
    } else if n <= 256 {
        2
    } else {
        3
    }
}

struct RleEnc<'a> {
    pix: &'a [u32],
    w: usize,
    px: usize,
    white: u32,
    fg: u32,
    out: Vec<u8>,
}

impl RleEnc<'_> {
    /// The pixel a background run writes at `i`.
    fn bg(&self, i: usize) -> u32 {
        if i < self.w { 0 } else { self.pix[i - self.w] }
    }

    /// The pixel a foreground run of colour `fg` writes at `i`.
    fn fgp(&self, i: usize, fg: u32) -> u32 {
        if i < self.w {
            fg
        } else {
            self.pix[i - self.w] ^ fg
        }
    }

    /// Where an order that starts at `i` and depends on the scan line above must stop: orders
    /// that start on the first line stay on it, so the decoder's first-line state is the same
    /// for every pixel of the order.
    fn limit(&self, i: usize) -> usize {
        if i < self.w { self.w } else { self.pix.len() }
    }

    fn count(i: usize, end: usize, ok: impl Fn(usize) -> bool) -> usize {
        let end = end.min(i + MAX_RUN);
        let mut j = i;
        while j < end && ok(j) {
            j += 1;
        }
        j - i
    }

    /// The bit mask of `n` pixels from `i`: a bit is set where the pixel is not the background.
    fn mask_of(&self, i: usize, n: usize) -> Vec<u8> {
        let mut m = vec![0u8; n.div_ceil(8)];
        for k in 0..n {
            if self.pix[i + k] != self.bg(i + k) {
                m[k / 8] |= 1 << (k % 8);
            }
        }
        m
    }

    fn fgbg_len(&self, i: usize, fg: u32) -> usize {
        Self::count(i, self.limit(i), |j| {
            let p = self.pix[j];
            p == self.bg(j) || p == self.fgp(j, fg)
        })
    }

    /// The best order for position `i`, or `None` when nothing saves an octet. `prev_bg` says the
    /// last order written was a background run, which forbids another one here (the decoder
    /// would insert a foreground pixel).
    fn best(&self, i: usize, prev_bg: bool) -> Option<Cand> {
        let n_all = self.pix.len();
        let px = signed(self.px);
        let p = self.pix[i];
        let mut best: Option<Cand> = None;
        let mut offer = |n: usize, cost: usize, plan: Plan| {
            let benefit = signed(n) * px - signed(cost);
            if benefit > 0 && best.is_none_or(|b| benefit > b.benefit) {
                best = Some(Cand { n, benefit, plan });
            }
        };
        if !prev_bg {
            let n = Self::count(i, self.limit(i), |j| self.pix[j] == self.bg(j));
            if n > 0 {
                offer(n, regular_len(n), Plan::Bg);
            }
        }
        if p == self.white {
            offer(1, 1, Plan::White);
        }
        if p == 0 {
            offer(1, 1, Plan::Black);
        }
        // Special single-octet orders: eight pixels under the current foreground.
        if i + 8 <= self.limit(i) && self.fgbg_len(i, self.fg) >= 8 {
            let m = self.mask_of(i, 8)[0];
            if m == MASK_SPECIAL_FGBG_1 {
                offer(8, 1, Plan::Special(SPECIAL_FGBG_1));
            } else if m == MASK_SPECIAL_FGBG_2 {
                offer(8, 1, Plan::Special(SPECIAL_FGBG_2));
            }
        }
        let n = Self::count(i, n_all, |j| self.pix[j] == p);
        offer(n, regular_len(n) + self.px, Plan::Color(p));
        if i + 1 < n_all && self.pix[i + 1] != p {
            let q = self.pix[i + 1];
            let mut pairs = 0;
            while pairs < MAX_RUN
                && i + 2 * pairs + 1 < n_all
                && self.pix[i + 2 * pairs] == p
                && self.pix[i + 2 * pairs + 1] == q
            {
                pairs += 1;
            }
            offer(2 * pairs, lite_len(pairs) + 2 * self.px, Plan::Dither(p, q));
        }
        // Foreground orders under the current colour, then under a colour taken from the
        // first pixel that differs from the background.
        let new_fg = (i..(i + 8).min(self.limit(i)))
            .find(|&j| self.pix[j] != self.bg(j))
            .map(|j| self.pix[j] ^ self.bg(j));
        let mut try_fg = |fg: u32, set: bool| {
            let set_opt = if set { Some(fg) } else { None };
            let extra = if set { self.px } else { 0 };
            let n = Self::count(i, self.limit(i), |j| self.pix[j] == self.fgp(j, fg));
            if n > 0 {
                let head = if set { lite_len(n) } else { regular_len(n) };
                offer(n, head + extra, Plan::Fg { set: set_opt });
            }
            let n = self.fgbg_len(i, fg);
            if n > 0 {
                offer(
                    n,
                    fgbg_head_len(n, set) + extra + n.div_ceil(8),
                    Plan::FgBg { set: set_opt },
                );
            }
        };
        try_fg(self.fg, false);
        if let Some(nf) = new_fg {
            if nf != self.fg && nf != 0 {
                try_fg(nf, true);
            }
        }
        best
    }

    fn pixel(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes()[..self.px]);
    }

    fn mega(&mut self, code: u8, n: usize) {
        self.out.push(code);
        self.out.extend_from_slice(&short(n).to_le_bytes());
    }

    /// A regular-form order header: code in the high three bits, mega code for long runs.
    fn regular_head(&mut self, code: u8, mega: u8, n: usize) {
        if n <= 31 {
            self.out.push(code << 5 | octet(n));
        } else if n <= 287 {
            self.out.push(code << 5);
            self.out.push(octet(n - 32));
        } else {
            self.mega(mega, n);
        }
    }

    fn lite_head(&mut self, code: u8, mega: u8, n: usize) {
        if n <= 15 {
            self.out.push(code << 4 | octet(n));
        } else if n <= 271 {
            self.out.push(code << 4);
            self.out.push(octet(n - 16));
        } else {
            self.mega(mega, n);
        }
    }

    fn fgbg_head(&mut self, n: usize, set: bool) {
        let (code, mega, max_units) = if set {
            (LITE_SET_FG_FGBG_IMAGE << 4, MEGA_MEGA_SET_FGBG_IMAGE, 15)
        } else {
            (REGULAR_FGBG_IMAGE << 5, MEGA_MEGA_FGBG_IMAGE, 31)
        };
        if n % 8 == 0 && n / 8 <= max_units {
            self.out.push(code | octet(n / 8));
        } else if n <= 256 {
            self.out.push(code);
            self.out.push(octet(n - 1));
        } else {
            self.mega(mega, n);
        }
    }

    /// Write the order of `c` at `i`.
    fn emit(&mut self, i: usize, c: Cand) {
        match c.plan {
            Plan::Bg => self.regular_head(REGULAR_BG_RUN, MEGA_MEGA_BG_RUN, c.n),
            Plan::Fg { set: None } => self.regular_head(REGULAR_FG_RUN, MEGA_MEGA_FG_RUN, c.n),
            Plan::Fg { set: Some(fg) } => {
                self.lite_head(LITE_SET_FG_FG_RUN, MEGA_MEGA_SET_FG_RUN, c.n);
                self.pixel(fg);
                self.fg = fg;
            }
            Plan::Color(p) => {
                self.regular_head(REGULAR_COLOR_RUN, MEGA_MEGA_COLOR_RUN, c.n);
                self.pixel(p);
            }
            Plan::Dither(a, b) => {
                self.lite_head(LITE_DITHERED_RUN, MEGA_MEGA_DITHERED_RUN, c.n / 2);
                self.pixel(a);
                self.pixel(b);
            }
            Plan::FgBg { set } => {
                self.fgbg_head(c.n, set.is_some());
                if let Some(fg) = set {
                    self.pixel(fg);
                    self.fg = fg;
                }
                let m = self.mask_of(i, c.n);
                self.out.extend_from_slice(&m);
            }
            Plan::Special(b) => self.out.push(b),
            Plan::White => self.out.push(WHITE),
            Plan::Black => self.out.push(BLACK),
        }
    }
}

/// Interleaved RLE compression (MS-RDPBCGR 2.2.9.1.1.3.1.2.4): the inverse of the decoder of
/// 3.1.9 for 8, 15, 16 and 24 bits per pixel.
///
/// `stream` is the bitmap as it goes on the wire: scan lines bottom-up, each exactly
/// `width * pixel size` octets with no padding. The result is the `rleCompressedBitmapStream`
/// (no `TS_CD_HEADER`; see [`compressed_data_header`]). The choice of orders is this crate's
/// (the specification says a bitmap has many valid representations): background, foreground,
/// colour, dithered and foreground/background image orders with the special and single-pixel
/// forms, and literal colour images between them. Orders that depend on the scan line above stop
/// at the end of the first line when they start on it, and a background run never follows a
/// background run, so the decoder's insert-a-foreground-pixel rule is never triggered.
/// Deterministic; the output is at most the input plus three octets per 65535 literal pixels.
///
/// # Errors
///
/// [`Error::Unsupported`] for 32 bits per pixel (that depth uses the planar codec) or an unknown
/// depth; [`Error::Invalid`] for a zero size or a `stream` of the wrong length;
/// [`Error::TooLong`] above [`MAX_FRAMEBUFFER_PIXELS`] pixels.
pub fn rle_compress(
    stream: &[u8],
    width: usize,
    height: usize,
    bits_per_pixel: u16,
) -> Result<Vec<u8>, Error> {
    let px = match bits_per_pixel {
        8 | 15 | 16 | 24 => pixel_size(bits_per_pixel).unwrap_or(1),
        32 => return Err(Error::Unsupported("RLE at 32 bits per pixel")),
        _ => return Err(Error::Unsupported("bitmap color depth")),
    };
    if width == 0 || height == 0 {
        return Err(Error::Invalid("bitmap size"));
    }
    let n = width
        .checked_mul(height)
        .filter(|&n| n <= MAX_FRAMEBUFFER_PIXELS)
        .ok_or(Error::TooLong("RLE bitmap"))?;
    if stream.len() != n * px {
        return Err(Error::Invalid("RLE input length"));
    }
    let pix: Vec<u32> = stream.chunks_exact(px).map(|c| read_pixel(c, px)).collect();
    let white = match bits_per_pixel {
        8 => 0xFF,
        15 => 0x7FFF,
        16 => 0xFFFF,
        _ => 0x00FF_FFFF,
    };
    let mut e = RleEnc {
        pix: &pix,
        w: width,
        px,
        white,
        fg: white,
        out: Vec::new(),
    };
    let mut i = 0;
    let mut prev_bg = false;
    while i < n {
        if let Some(c) = e.best(i, prev_bg) {
            e.emit(i, c);
            prev_bg = matches!(c.plan, Plan::Bg);
            i += c.n;
            continue;
        }
        // A literal run, extended until an order that is worth the break appears.
        let start = i;
        i += 1;
        while i < n && i - start < MAX_RUN && e.best(i, false).is_none_or(|c| c.benefit < 3) {
            i += 1;
        }
        let run = i - start;
        e.regular_head(REGULAR_COLOR_IMAGE, MEGA_MEGA_COLOR_IMAGE, run);
        e.out.extend_from_slice(&stream[start * px..i * px]);
        prev_bg = false;
    }
    Ok(e.out)
}
