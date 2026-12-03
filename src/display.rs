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
                planar_decompress(body, w, h)?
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

/// Decode an `RDP6_BITMAP_STREAM` into 32 bpp pixels of `width` by `height`, scanlines in stream
/// order, each pixel the octets blue, green, red, alpha (the little-endian form of `0xAARRGGBB`).
///
/// Alpha is 0xFF when the stream has no alpha plane. With a color loss level above zero the
/// planes are `AYCoCg`: chroma is shifted back up by the level, chroma planes are super-sampled
/// from `ceil(width/2)` by `ceil(height/2)` when subsampling is flagged, and red and blue are
/// swapped after the inverse transform as 3.1.9.1.2 requires.
fn planar_decompress(data: &[u8], width: usize, height: usize) -> Result<Vec<u8>, Error> {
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
