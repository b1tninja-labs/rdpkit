//! `ClearCodec` bitmap decoder (MS-RDPEGFX 2.2.4.1 and its children, 3.3.1.9 to 3.3.1.13, 3.3.8.1).
//!
//! A [`ClearCodec`] holds the state the specification keeps per connection: the glyph storage, the V-Bar
//! and Short V-Bar storages with their cursors, and the expected sequence number. [`ClearCodec::decode`]
//! takes one `CLEARCODEC_BITMAP_STREAM` and the size of the destination rectangle (the stream does not
//! carry it; 4.1.1.5) and returns pixels.
//!
//! Output: `width * height * 4` octets, top-down, one pixel as B, G, R, A with A = 0xFF. Every colour the
//! stream carries is a B, G, R triplet (2.2.4.1.1.2.1.1, 2.2.4.1.1.3.1, 2.2.4.1.1.3.1.1.1), so this keeps
//! the wire order. The destination format is the `pixelFormat` of the carrying
//! `RDPGFX_WIRE_TO_SURFACE_PDU_1` (2.2.2.1): `PIXEL_FORMAT_XRGB_8888` or `ARGB_8888` (2.2.1.4), 32 bits per
//! pixel. 2.2.1.4 does not state the octet order of those names; read as a little-endian 32-bit word, the
//! convention of `RDPGFX_COLOR32` (2.2.1.3, octets B, G, R, XA), it is B, G, R, X/A in memory, which is
//! this output (unverified for the names alone). `ClearCodec` carries no alpha, so A = 0xFF is opaque for
//! `ARGB_8888` and ignored for `XRGB_8888`. A consumer that wants R, G, B, A octets calls
//! [`bgra_to_rgba`]. This differs from [`crate::nscodec::decode`], which returns R, G, B, A (its output is
//! swapped before it enters a `ClearCodec` bitmap).
//!
//! Sequence number (2.2.4.1): the first stream MUST carry 0 and each later one the previous plus one,
//! wrapping after 0xFF. The four dumps of 4.1.1 carry 195, 13, 223 and 11, which cannot be consecutive
//! messages of one session nor first messages. They are read as mid-session captures, so a new decoder
//! accepts any first value and enforces the +1 rule from then on; [`ClearCodec::set_strict_start`] turns
//! on the literal "first MUST be 0" reading. Whether a reset-graphics PDU restarts the counter is not
//! stated in the pages read; this decoder does not restart it.
//!
//! Layers (3.3.8.1): residual (run-length coded), bands (V-Bars with caches), subcodecs (raw, `NSCodec`,
//! RLEX), drawn in that order, later layers overwriting earlier ones. Pixels no layer covers stay zero
//! (black); the specification does not say what they hold (unverified).
//!
//! The bit positions of the three V-Bar header forms are read as least-significant-bit first in a
//! little-endian `u16`: the first-listed field is the low bits. The other reading cannot tell the three
//! forms apart, and the dumps of 4.1.1.3 and 4.1.1.4 confirm this one for the V-Bar hit and the Short
//! V-Bar miss. The Short V-Bar hit (top bits `01`) has no dump: DERIVED by elimination.

use alloc::vec;
use alloc::vec::Vec;

use crate::Error;

/// Reorder B, G, R, A pixels (the output of [`ClearCodec::decode`]) to R, G, B, A in place. A trailing
/// partial pixel is left alone.
pub fn bgra_to_rgba(pixels: &mut [u8]) {
    for p in pixels.chunks_exact_mut(4) {
        p.swap(0, 2);
    }
}

/// Slots in the glyph storage (3.3.1.9).
pub const GLYPH_SLOTS: usize = 4000;
/// Largest bitmap a glyph slot can hold: 1,024 pixels (3.3.1.9).
pub const GLYPH_MAX_PIXELS: usize = 1024;
/// Entries in the V-Bar storage (3.3.1.10); the cursor wraps at this value.
pub const VBAR_SLOTS: usize = 32_768;
/// Entries in the Short V-Bar storage (3.3.1.12); the cursor wraps at this value.
pub const SHORT_VBAR_SLOTS: usize = 16_384;
/// Largest band height (2.2.4.1.1.2.1).
pub const MAX_BAND_HEIGHT: usize = 52;
/// Default bound on `width * height` of a decoded bitmap. The wire format allows 65,535 by 65,535; this
/// bounds the allocation. Raise it with [`ClearCodec::set_max_pixels`].
pub const DEFAULT_MAX_PIXELS: usize = 1 << 24;

const FLAG_GLYPH_INDEX: u8 = 0x01;
const FLAG_GLYPH_HIT: u8 = 0x02;
const FLAG_CACHE_RESET: u8 = 0x04;

/// A reader over one layer; every take is bounds-checked.
struct Cur<'a> {
    b: &'a [u8],
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Truncated);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let t = self.take(2)?;
        Ok(u16::from_le_bytes([t[0], t[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let t = self.take(4)?;
        Ok(u32::from_le_bytes([t[0], t[1], t[2], t[3]]))
    }

    fn is_empty(&self) -> bool {
        self.b.is_empty()
    }

    /// Run length of a residual or RLEX segment: factor 1, then 2, then 3 (2.2.4.1.1.1.1).
    fn run_length(&mut self) -> Result<usize, Error> {
        let f1 = self.u8()?;
        if f1 < 0xFF {
            return Ok(usize::from(f1));
        }
        let f2 = self.u16()?;
        if f2 < 0xFFFF {
            return Ok(usize::from(f2));
        }
        usize::try_from(self.u32()?).map_err(|_| Error::Invalid("run length"))
    }
}

/// The decoder state of one connection.
///
/// After an [`Error`] the caches may hold part of the failed stream; the specification gives no
/// recovery, so the caller should drop the channel.
#[derive(Debug, Clone)]
pub struct ClearCodec {
    glyphs: Vec<Option<Vec<u8>>>,
    vbars: Vec<Option<Vec<u8>>>,
    short_vbars: Vec<Option<Vec<u8>>>,
    vbar_cursor: usize,
    short_cursor: usize,
    /// `None` until the first stream (or [`ClearCodec::set_expected_seq`]) fixes the counter.
    next_seq: Option<u8>,
    strict_start: bool,
    max_pixels: usize,
}

impl Default for ClearCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl ClearCodec {
    /// Empty caches, both cursors at zero. The first stream fixes the sequence counter; every later
    /// one must carry the previous value plus one (2.2.4.1). See [`ClearCodec::set_strict_start`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            glyphs: vec![None; GLYPH_SLOTS],
            vbars: vec![None; VBAR_SLOTS],
            short_vbars: vec![None; SHORT_VBAR_SLOTS],
            vbar_cursor: 0,
            short_cursor: 0,
            next_seq: None,
            strict_start: false,
            max_pixels: DEFAULT_MAX_PIXELS,
        }
    }

    /// Bound `width * height` of decoded bitmaps.
    pub fn set_max_pixels(&mut self, max_pixels: usize) {
        self.max_pixels = max_pixels;
    }

    /// The `seqNumber` the next stream must carry.
    pub fn set_expected_seq(&mut self, seq: u8) {
        self.next_seq = Some(seq);
    }

    /// Require the very first stream to carry `seqNumber` 0, as 2.2.4.1 words it ("for the first
    /// `ClearCodec` message in the remote session, this value MUST be 0x00"). Off by default: the
    /// four network dumps of 4.1.1 start at 195, 13, 223 and 11, so they are mid-session captures
    /// and a decoder that insisted on 0 could not decode the specification's own examples. Has no
    /// effect once a stream was decoded or [`ClearCodec::set_expected_seq`] was called.
    pub fn set_strict_start(&mut self, strict: bool) {
        self.strict_start = strict;
    }

    /// The `seqNumber` the next stream must carry; 0 before the first stream when the counter is not
    /// yet fixed (any value is accepted then unless [`ClearCodec::set_strict_start`] was set).
    #[must_use]
    pub fn expected_seq(&self) -> u8 {
        self.next_seq.unwrap_or(0)
    }

    /// Store BGR pixel octets at a V-Bar storage position, as a previous stream would have.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an index of [`VBAR_SLOTS`] or more, or a length that is not a multiple of 3.
    pub fn store_vbar(&mut self, index: usize, bgr: &[u8]) -> Result<(), Error> {
        if index >= VBAR_SLOTS || bgr.len() % 3 != 0 {
            return Err(Error::Invalid("v-bar store"));
        }
        self.vbars[index] = Some(bgr.to_vec());
        Ok(())
    }

    /// Store the BGR pixel octets of a glyph, as a previous stream would have.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an index of [`GLYPH_SLOTS`] or more, or a length that is not a multiple of 3.
    pub fn store_glyph(&mut self, index: usize, bgr: &[u8]) -> Result<(), Error> {
        if index >= GLYPH_SLOTS || bgr.len() % 3 != 0 {
            return Err(Error::Invalid("glyph store"));
        }
        self.glyphs[index] = Some(bgr.to_vec());
        Ok(())
    }

    /// The BGR octets in a glyph slot.
    #[must_use]
    pub fn glyph(&self, index: usize) -> Option<&[u8]> {
        self.glyphs.get(index)?.as_deref()
    }

    /// The BGR octets in a V-Bar storage slot.
    #[must_use]
    pub fn vbar(&self, index: usize) -> Option<&[u8]> {
        self.vbars.get(index)?.as_deref()
    }

    /// Where the next V-Bar will be stored (3.3.1.11).
    #[must_use]
    pub fn vbar_cursor(&self) -> usize {
        self.vbar_cursor
    }

    /// Where the next Short V-Bar will be stored (3.3.1.13).
    #[must_use]
    pub fn short_vbar_cursor(&self) -> usize {
        self.short_cursor
    }

    /// Decode one `CLEARCODEC_BITMAP_STREAM` for a `width` by `height` destination rectangle.
    ///
    /// Returns `width * height * 4` octets, B, G, R, A per pixel (A = 0xFF). A glyph hit copies the
    /// pixels of the slot, which must hold exactly `width * height` pixels (4.1.1.5: any rectangle shape
    /// with that area).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a layer ends inside a structure; [`Error::Invalid`] for a zero or
    /// oversized rectangle, a wrong `seqNumber`, `GLYPH_HIT` without `GLYPH_INDEX`, a glyph index of
    /// 4000 or more, a glyph flag on a bitmap over 1,024 pixels, a layer byte count that disagrees
    /// with the stream, a run, band, V-Bar or subcodec that leaves the bitmap, an empty cache entry or
    /// one of the wrong height, a zero residual run length, or octets left over after a layer;
    /// [`Error::Unsupported`] for a `subCodecId` other than 0, 1 and 2.
    pub fn decode(&mut self, stream: &[u8], width: u16, height: u16) -> Result<Vec<u8>, Error> {
        let (w, h) = (usize::from(width), usize::from(height));
        let pixels = w * h;
        if pixels == 0 || pixels > self.max_pixels {
            return Err(Error::Invalid("clearcodec dimensions"));
        }
        let mut c = Cur { b: stream };
        let flags = c.u8()?;
        let seq = c.u8()?;
        let expected = match self.next_seq {
            Some(e) => Some(e),
            None if self.strict_start => Some(0),
            None => None,
        };
        if expected.is_some_and(|e| e != seq) {
            return Err(Error::Invalid("clearcodec seqNumber"));
        }
        self.next_seq = Some(seq.wrapping_add(1));
        let has_index = flags & FLAG_GLYPH_INDEX != 0;
        let hit = flags & FLAG_GLYPH_HIT != 0;
        if hit && !has_index {
            return Err(Error::Invalid("GLYPH_HIT without GLYPH_INDEX"));
        }
        let glyph_index = if has_index {
            let i = usize::from(c.u16()?);
            if i >= GLYPH_SLOTS {
                return Err(Error::Invalid("glyphIndex"));
            }
            if pixels > GLYPH_MAX_PIXELS {
                return Err(Error::Invalid("glyph larger than 1024 pixels"));
            }
            Some(i)
        } else {
            None
        };
        if flags & FLAG_CACHE_RESET != 0 {
            self.vbar_cursor = 0;
            self.short_cursor = 0;
        }

        let bgr = if hit {
            if !c.is_empty() {
                return Err(Error::Invalid("payload after a glyph hit"));
            }
            let slot = glyph_index.and_then(|i| self.glyphs[i].as_ref());
            let g = slot.ok_or(Error::Invalid("empty glyph slot"))?;
            if g.len() != pixels * 3 {
                return Err(Error::Invalid("glyph size"));
            }
            g.clone()
        } else {
            let bgr = self.composite(&mut c, w, h)?;
            if let Some(i) = glyph_index {
                self.glyphs[i] = Some(bgr.clone());
            }
            bgr
        };
        let mut out = Vec::with_capacity(pixels * 4);
        for px in bgr.chunks_exact(3) {
            out.extend_from_slice(&[px[0], px[1], px[2], 0xFF]);
        }
        Ok(out)
    }

    fn composite(&mut self, c: &mut Cur<'_>, w: usize, h: usize) -> Result<Vec<u8>, Error> {
        let residual_len = c.u32()? as usize;
        let bands_len = c.u32()? as usize;
        let sub_len = c.u32()? as usize;
        let mut residual = Cur {
            b: c.take(residual_len)?,
        };
        let mut bands = Cur {
            b: c.take(bands_len)?,
        };
        let mut sub = Cur {
            b: c.take(sub_len)?,
        };
        if !c.is_empty() {
            return Err(Error::Invalid("octets after the composite payload"));
        }
        let mut img = vec![0u8; w * h * 3];
        Self::residual_layer(&mut residual, &mut img)?;
        self.bands_layer(&mut bands, &mut img, w, h)?;
        Self::subcodec_layer(&mut sub, &mut img, w, h)?;
        Ok(img)
    }

    /// 2.2.4.1.1.1: runs of one colour, left to right, top to bottom.
    fn residual_layer(c: &mut Cur<'_>, img: &mut [u8]) -> Result<(), Error> {
        let total = img.len() / 3;
        let mut at = 0usize;
        while !c.is_empty() {
            let px = c.take(3)?;
            let run = c.run_length()?;
            if run == 0 {
                return Err(Error::Invalid("residual run length"));
            }
            if run > total - at {
                return Err(Error::Invalid("residual runs exceed the bitmap"));
            }
            for p in img[at * 3..(at + run) * 3].chunks_exact_mut(3) {
                p.copy_from_slice(px);
            }
            at += run;
        }
        Ok(())
    }

    /// 2.2.4.1.1.2: bands of V-Bars.
    fn bands_layer(
        &mut self,
        c: &mut Cur<'_>,
        img: &mut [u8],
        w: usize,
        h: usize,
    ) -> Result<(), Error> {
        while !c.is_empty() {
            let x_start = usize::from(c.u16()?);
            let x_end = usize::from(c.u16()?);
            let y_start = usize::from(c.u16()?);
            let y_end = usize::from(c.u16()?);
            let bg: [u8; 3] = c.take(3)?.try_into().map_err(|_| Error::Truncated)?;
            if x_start > x_end || x_end >= w || y_start > y_end || y_end >= h {
                return Err(Error::Invalid("band outside the bitmap"));
            }
            let bh = y_end - y_start + 1;
            if bh > MAX_BAND_HEIGHT {
                return Err(Error::Invalid("band taller than 52 pixels"));
            }
            for x in x_start..=x_end {
                let col = self.read_vbar(c, bh, bg)?;
                for (row, px) in col.chunks_exact(3).enumerate() {
                    let at = ((y_start + row) * w + x) * 3;
                    img[at..at + 3].copy_from_slice(px);
                }
            }
        }
        Ok(())
    }

    /// One `CLEARCODEC_VBAR` (2.2.4.1.1.2.1.1): the column of `bh` pixels, with the cache bookkeeping.
    fn read_vbar(&mut self, c: &mut Cur<'_>, bh: usize, bg: [u8; 3]) -> Result<Vec<u8>, Error> {
        let header = c.u16()?;
        if header & 0x8000 != 0 {
            // VBAR_CACHE_HIT: 15-bit index, top bit set.
            let col = self.vbars[usize::from(header & 0x7FFF)]
                .as_ref()
                .ok_or(Error::Invalid("empty v-bar slot"))?;
            if col.len() != bh * 3 {
                return Err(Error::Invalid("cached v-bar height"));
            }
            return Ok(col.clone());
        }
        let (short, y_on) = if header & 0x4000 != 0 {
            // SHORT_VBAR_CACHE_HIT: 14-bit index, top bits 01, then shortVBarYOn.
            let y_on = usize::from(c.u8()?);
            let s = self.short_vbars[usize::from(header & 0x3FFF)]
                .clone()
                .ok_or(Error::Invalid("empty short v-bar slot"))?;
            (s, y_on)
        } else {
            // SHORT_VBAR_CACHE_MISS: YOn in bits 0-7, YOff in bits 8-13, top bits 00.
            let y_on = usize::from(header & 0xFF);
            let y_off = usize::from((header >> 8) & 0x3F);
            if y_off < y_on {
                return Err(Error::Invalid("shortVBarYOff below shortVBarYOn"));
            }
            let s = c.take((y_off - y_on) * 3)?.to_vec();
            self.short_vbars[self.short_cursor] = Some(s.clone());
            self.short_cursor = (self.short_cursor + 1) % SHORT_VBAR_SLOTS;
            (s, y_on)
        };
        let count = short.len() / 3;
        if y_on + count > bh {
            return Err(Error::Invalid("short v-bar taller than its band"));
        }
        let mut col = Vec::with_capacity(bh * 3);
        for _ in 0..y_on {
            col.extend_from_slice(&bg);
        }
        col.extend_from_slice(&short);
        for _ in y_on + count..bh {
            col.extend_from_slice(&bg);
        }
        self.vbars[self.vbar_cursor] = Some(col.clone());
        self.vbar_cursor = (self.vbar_cursor + 1) % VBAR_SLOTS;
        Ok(col)
    }

    /// 2.2.4.1.1.3: rectangles of raw, `NSCodec` or RLEX pixels.
    #[allow(clippy::many_single_char_names)]
    fn subcodec_layer(c: &mut Cur<'_>, img: &mut [u8], w: usize, h: usize) -> Result<(), Error> {
        while !c.is_empty() {
            let x = usize::from(c.u16()?);
            let y = usize::from(c.u16()?);
            let sw = usize::from(c.u16()?);
            let sh = usize::from(c.u16()?);
            let n = c.u32()? as usize;
            let id = c.u8()?;
            let data = c.take(n)?;
            let area = sw * sh;
            if area == 0 || x + sw > w || y + sh > h {
                return Err(Error::Invalid("subcodec outside the bitmap"));
            }
            if n > 3 * area {
                return Err(Error::Invalid("bitmapDataByteCount"));
            }
            let px: Vec<u8> = match id {
                0x00 => {
                    if n != 3 * area {
                        return Err(Error::Invalid("raw subcodec size"));
                    }
                    data.to_vec()
                }
                0x01 => {
                    let ns_wide =
                        u16::try_from(sw).map_err(|_| Error::Invalid("subcodec width"))?;
                    let ns_high =
                        u16::try_from(sh).map_err(|_| Error::Invalid("subcodec height"))?;
                    let rgba = crate::nscodec::decode(data, ns_wide, ns_high)?;
                    let mut bgr = Vec::with_capacity(area * 3);
                    for p in rgba.chunks_exact(4) {
                        bgr.extend_from_slice(&[p[2], p[1], p[0]]);
                    }
                    bgr
                }
                0x02 => Self::rlex(data, area)?,
                _ => return Err(Error::Unsupported("clearcodec subCodecId")),
            };
            for row in 0..sh {
                let dst = ((y + row) * w + x) * 3;
                img[dst..dst + sw * 3].copy_from_slice(&px[row * sw * 3..(row + 1) * sw * 3]);
            }
        }
        Ok(())
    }

    /// `CLEARCODEC_SUBCODEC_RLEX` (2.2.4.1.1.3.1.1) into exactly `area` BGR pixels.
    ///
    /// Each segment is a run of the start colour followed by the suite `startIndex..=stopIndex` (the
    /// dump of 4.1.1.2 fixes that the suite includes both ends: stop 1, depth 1, run 4 gives five
    /// zeros then a one).
    fn rlex(data: &[u8], area: usize) -> Result<Vec<u8>, Error> {
        let mut c = Cur { b: data };
        let count = usize::from(c.u8()?);
        if count == 0 || count > 0x7F {
            return Err(Error::Invalid("RLEX paletteCount"));
        }
        let palette = c.take(count * 3)?;
        // floor(log2(paletteCount - 1)) + 1 is the number of bits that hold the largest index,
        // `paletteCount - 1`. For one entry that index is 0, which needs no bits (the formula's
        // logarithm of zero is undefined); suiteDepth then takes all eight (its stated maximum).
        // Either width accepts only the segment octet 0x00 for a one-entry palette.
        let stop_bits = usize::BITS - (count - 1).leading_zeros();
        let mut out = Vec::with_capacity(area * 3);
        let put = |out: &mut Vec<u8>, idx: usize, n: usize| -> Result<(), Error> {
            if out.len() / 3 + n > area {
                return Err(Error::Invalid("RLEX pixels exceed the rectangle"));
            }
            let px = &palette[idx * 3..idx * 3 + 3];
            for _ in 0..n {
                out.extend_from_slice(px);
            }
            Ok(())
        };
        while !c.is_empty() {
            let b = c.u8()?;
            let stop = usize::from(b & ((1u8 << stop_bits) - 1));
            let depth = usize::from(b >> stop_bits);
            if stop >= count || depth > stop {
                return Err(Error::Invalid("RLEX stopIndex or suiteDepth"));
            }
            let start = stop - depth;
            let run = c.run_length()?;
            put(&mut out, start, run)?;
            for idx in start..=stop {
                put(&mut out, idx, 1)?;
            }
        }
        if out.len() != area * 3 {
            return Err(Error::Invalid("RLEX pixels do not fill the rectangle"));
        }
        Ok(out)
    }
}
