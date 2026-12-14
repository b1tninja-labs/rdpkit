//! MS-RDPEGDI drawing orders: the Orders Update framing, the stateful primary-order decoder,
//! typed secondary orders and the alternate secondary orders.
//!
//! Layouts: MS-RDPEGDI 2.2.2.1 and 2.2.2.2 (the slow-path and fast-path update wrappers),
//! 2.2.2.2.1 (`DRAWING_ORDER`), 2.2.2.2.1.1.1 (coordinate, variable-field, delta-point and
//! delta-rectangle types), 2.2.2.2.1.1.2.1 to .22 (the primary orders), 2.2.2.2.1.2.x
//! (secondary) and 2.2.2.2.1.3.x (alternate secondary). Everything is little-endian. The
//! per-order state a primary order needs (the last value of every field, the last order type and
//! the last bounding rectangle) is held by [`OrderDecoder`]. [`OrderEncoder`] is its inverse for
//! the primary orders and keeps the same history. Bitmap data, glyph bitmaps and EMF+ records are
//! opaque octets; the Rev3 extended bitmap data and the cache-brush data have typed views. ROP2,
//! ROP3 and fill-mode values are typed, and [`OrderSupport`] maps the Order Capability Set's
//! `orderSupport` array to the typed orders. [`ClientErrorPdu`] is the client's side of 2.2.2.3:
//! the bitmap cache, offscreen bitmap cache, `DrawNineGrid` cache and GDI+ error PDUs. See
//! `docs/notes/orders.md` for what was read, what was not, and the inconsistencies found.
//!
//! After a decode error the [`OrderDecoder`] state may be half updated: the order stream is
//! desynchronised and the decoder must be dropped. [`OrderEncoder::encode`] updates its history
//! only when the whole order was encoded.

#![allow(missing_docs)] // field names are the specification's own
#![allow(
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::match_same_arms,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::struct_field_names
)]

use alloc::vec::Vec;

use crate::Error;

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// `TS_STANDARD`: the order is a primary order (and, with [`TS_SECONDARY`], a secondary one).
pub const TS_STANDARD: u8 = 0x01;
/// `TS_SECONDARY`: alone it marks an alternate secondary order.
pub const TS_SECONDARY: u8 = 0x02;
/// `TS_BOUNDS`: the primary order carries (or reuses) a bounding rectangle.
pub const TS_BOUNDS: u8 = 0x04;
/// `TS_TYPE_CHANGE`: the `orderType` octet is present.
pub const TS_TYPE_CHANGE: u8 = 0x08;
/// `TS_DELTA_COORDINATES`: every coordinate field is a one-octet signed delta.
pub const TS_DELTA_COORDINATES: u8 = 0x10;
/// `TS_ZERO_BOUNDS_DELTAS`: reuse the previous bounding rectangle.
pub const TS_ZERO_BOUNDS_DELTAS: u8 = 0x20;

/// `UPDATETYPE_ORDERS`, the `updateType` of the slow-path wrapper.
pub const UPDATETYPE_ORDERS: u16 = 0x0000;

/// Primary order type identifiers (`orderType`, MS-RDPEGDI 2.2.2.2.1.1.2).
pub mod primary_type {
    pub const DSTBLT: u8 = 0x00;
    pub const PATBLT: u8 = 0x01;
    pub const SCRBLT: u8 = 0x02;
    pub const DRAWNINEGRID: u8 = 0x07;
    pub const MULTI_DRAWNINEGRID: u8 = 0x08;
    pub const LINETO: u8 = 0x09;
    pub const OPAQUERECT: u8 = 0x0A;
    pub const SAVEBITMAP: u8 = 0x0B;
    pub const MEMBLT: u8 = 0x0D;
    pub const MEM3BLT: u8 = 0x0E;
    pub const MULTIDSTBLT: u8 = 0x0F;
    pub const MULTIPATBLT: u8 = 0x10;
    pub const MULTISCRBLT: u8 = 0x11;
    pub const MULTIOPAQUERECT: u8 = 0x12;
    pub const FAST_INDEX: u8 = 0x13;
    pub const POLYGON_SC: u8 = 0x14;
    pub const POLYGON_CB: u8 = 0x15;
    pub const POLYLINE: u8 = 0x16;
    pub const FAST_GLYPH: u8 = 0x18;
    pub const ELLIPSE_SC: u8 = 0x19;
    pub const ELLIPSE_CB: u8 = 0x1A;
    pub const INDEX: u8 = 0x1B;
}

/// Secondary order type identifiers (MS-RDPEGDI 2.2.2.2.1.2.1.1).
pub mod secondary_type {
    pub const CACHE_BITMAP_UNCOMPRESSED: u8 = 0x00;
    pub const CACHE_COLOR_TABLE: u8 = 0x01;
    pub const CACHE_BITMAP_COMPRESSED: u8 = 0x02;
    pub const CACHE_GLYPH: u8 = 0x03;
    pub const CACHE_BITMAP_UNCOMPRESSED_REV2: u8 = 0x04;
    pub const CACHE_BITMAP_COMPRESSED_REV2: u8 = 0x05;
    pub const CACHE_BRUSH: u8 = 0x07;
    pub const CACHE_BITMAP_COMPRESSED_REV3: u8 = 0x08;
}

/// Alternate secondary order type identifiers (MS-RDPEGDI 2.2.2.2.1.3.1.1).
pub mod altsec_type {
    pub const SWITCH_SURFACE: u8 = 0x00;
    pub const CREATE_OFFSCR_BITMAP: u8 = 0x01;
    pub const STREAM_BITMAP_FIRST: u8 = 0x02;
    pub const STREAM_BITMAP_NEXT: u8 = 0x03;
    pub const CREATE_NINEGRID_BITMAP: u8 = 0x04;
    pub const GDIP_FIRST: u8 = 0x05;
    pub const GDIP_NEXT: u8 = 0x06;
    pub const GDIP_END: u8 = 0x07;
    pub const GDIP_CACHE_FIRST: u8 = 0x08;
    pub const GDIP_CACHE_NEXT: u8 = 0x09;
    pub const GDIP_CACHE_END: u8 = 0x0A;
    /// MS-RDPERP windowing order, decoded by [`crate::rail::WindowOrder`].
    pub const WINDOW: u8 = 0x0B;
    /// MS-RDPEDC desktop composition order; not decoded.
    pub const COMPDESK_FIRST: u8 = 0x0C;
    pub const FRAME_MARKER: u8 = 0x0D;
}

/// `SCREEN_BITMAP_SURFACE`, the Switch Surface target meaning the primary surface.
pub const SCREEN_BITMAP_SURFACE: u16 = 0xFFFF;
/// `NO_BITMAP_COMPRESSION_HDR` in a Cache Bitmap Revision 1 `extraFlags`.
pub const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;
/// The most rectangles one `DELTA_RECTS_FIELD` can hold.
pub const MAX_DELTA_RECTS: usize = 45;

// ---------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    fn remaining(&self) -> usize {
        self.buf.len()
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn i16(&mut self) -> Result<i16, Error> {
        let b = self.take(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing octets in order"))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Variable-length integer encodings (MS-RDPEGDI 2.2.2.2.1.2.1.2 to .4)
// ---------------------------------------------------------------------------------------------

/// Reads a `TWO_BYTE_UNSIGNED_ENCODING` (0 to 0x7FFF); returns the value and octets used.
pub fn read_two_byte_unsigned(buf: &[u8]) -> Result<(u16, usize), Error> {
    let b0 = *buf.first().ok_or(Error::Truncated)?;
    if b0 & 0x80 == 0 {
        Ok((u16::from(b0), 1))
    } else {
        let b1 = *buf.get(1).ok_or(Error::Truncated)?;
        Ok(((u16::from(b0 & 0x7F) << 8) | u16::from(b1), 2))
    }
}

/// Reads a `TWO_BYTE_SIGNED_ENCODING` (-0x3FFF to 0x3FFF); returns the value and octets used.
pub fn read_two_byte_signed(buf: &[u8]) -> Result<(i16, usize), Error> {
    let b0 = *buf.first().ok_or(Error::Truncated)?;
    let (mag, used) = if b0 & 0x80 == 0 {
        (i16::from(b0 & 0x3F), 1)
    } else {
        let b1 = *buf.get(1).ok_or(Error::Truncated)?;
        ((i16::from(b0 & 0x3F) << 8) | i16::from(b1), 2)
    };
    Ok((if b0 & 0x40 == 0 { mag } else { -mag }, used))
}

/// Reads a `FOUR_BYTE_UNSIGNED_ENCODING` (0 to 0x3FFFFFFF); returns the value and octets used.
pub fn read_four_byte_unsigned(buf: &[u8]) -> Result<(u32, usize), Error> {
    let b0 = *buf.first().ok_or(Error::Truncated)?;
    let extra = usize::from(b0 >> 6);
    let rest = buf.get(1..=extra).ok_or(Error::Truncated)?;
    let mut v = u32::from(b0 & 0x3F);
    for b in rest {
        v = (v << 8) | u32::from(*b);
    }
    Ok((v, 1 + extra))
}

fn two_unsigned(r: &mut Reader<'_>) -> Result<u16, Error> {
    let (v, n) = read_two_byte_unsigned(r.buf)?;
    r.take(n)?;
    Ok(v)
}
fn two_signed(r: &mut Reader<'_>) -> Result<i16, Error> {
    let (v, n) = read_two_byte_signed(r.buf)?;
    r.take(n)?;
    Ok(v)
}
fn four_unsigned(r: &mut Reader<'_>) -> Result<u32, Error> {
    let (v, n) = read_four_byte_unsigned(r.buf)?;
    r.take(n)?;
    Ok(v)
}

// ---------------------------------------------------------------------------------------------
// Delta-encoded points and rectangles (MS-RDPEGDI 2.2.2.2.1.1.1.4 and .5)
// ---------------------------------------------------------------------------------------------

/// One packed signed value: 7 bits in one octet, or 15 bits in two (high bit set on the first).
fn packed_signed(r: &mut Reader<'_>) -> Result<i16, Error> {
    let b0 = r.u8()?;
    if b0 & 0x80 == 0 {
        // 7-bit two's complement: shift the sign bit (0x40) up to the octet's sign position.
        Ok(i16::from(((b0 << 1) as i8) >> 1))
    } else {
        let v = (u16::from(b0 & 0x7F) << 8) | u16::from(r.u8()?);
        // 15-bit two's complement.
        Ok(((v << 1) as i16) >> 1)
    }
}

/// A rectangle of a `DELTA_RECTS_FIELD`, as (left, top, width, height).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaRect {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
}

/// Decodes `count` rectangles from the octets of a `DELTA_RECTS_FIELD`.
///
/// `left` and `top` accumulate; `width` and `height` are absolute (the 4.1.2, 4.1.4, 4.1.6 and
/// 4.1.8 annotations show this). A zero-flagged component keeps the previous rectangle's value
/// (the page's wording; no annotated example exercises it for width or height).
pub fn decode_delta_rects(data: &[u8], count: u8) -> Result<Vec<DeltaRect>, Error> {
    let n = usize::from(count);
    if n > MAX_DELTA_RECTS {
        return Err(Error::Invalid("more than 45 delta rectangles"));
    }
    let zb = n.div_ceil(2);
    if data.len() < zb {
        return Err(Error::Truncated);
    }
    let (zero, rest) = data.split_at(zb);
    let mut r = Reader::new(rest);
    let mut cur = DeltaRect::default();
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let nib = if k % 2 == 0 {
            zero[k / 2] >> 4
        } else {
            zero[k / 2] & 0x0F
        };
        if nib & 0x8 == 0 {
            cur.left = cur.left.wrapping_add(packed_signed(&mut r)?);
        }
        if nib & 0x4 == 0 {
            cur.top = cur.top.wrapping_add(packed_signed(&mut r)?);
        }
        if nib & 0x2 == 0 {
            cur.width = packed_signed(&mut r)?;
        }
        if nib & 0x1 == 0 {
            cur.height = packed_signed(&mut r)?;
        }
        out.push(cur);
    }
    r.finish()?;
    Ok(out)
}

/// Decodes `count` points from the octets of a `DELTA_PTS_FIELD`, as absolute points: the first
/// delta is relative to `start` (the order's own base point).
pub fn decode_delta_points(
    data: &[u8],
    count: u8,
    start: (i16, i16),
) -> Result<Vec<(i16, i16)>, Error> {
    let n = usize::from(count);
    let zb = n.div_ceil(4);
    if data.len() < zb {
        return Err(Error::Truncated);
    }
    let (zero, rest) = data.split_at(zb);
    let mut r = Reader::new(rest);
    let (mut x, mut y) = start;
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let sh = 2 * (k % 4);
        let byte = zero[k / 4];
        if byte & (0x80 >> sh) == 0 {
            x = x.wrapping_add(packed_signed(&mut r)?);
        }
        if byte & (0x40 >> sh) == 0 {
            y = y.wrapping_add(packed_signed(&mut r)?);
        }
        out.push((x, y));
    }
    r.finish()?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Common field types
// ---------------------------------------------------------------------------------------------

/// The current bounding rectangle (left, top, right, bottom), kept across all primary orders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bounds {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
}

/// `TS_COLOR`: three octets, a palette index in the first when the session is palettized.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Color {
    pub red_or_index: u8,
    pub green: u8,
    pub blue: u8,
}

/// The five brush fields shared by `PatBlt`, `Mem3Blt`, `GlyphIndex`, `PolygonCB`, `EllipseCB`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Brush {
    pub org_x: i8,
    pub org_y: i8,
    /// `BrushStyle`; bit 0x80 is `TS_CACHED_BRUSH`.
    pub style: u8,
    pub hatch: u8,
    pub extra: [u8; 7],
}

/// The field-reading context of one primary order.
struct Fields<'a, 'b> {
    r: &'b mut Reader<'a>,
    flags: u32,
    delta: bool,
}

impl Fields<'_, '_> {
    /// Field numbers are 1-based, as in the specification's field lists.
    fn has(&self, n: u32) -> bool {
        (self.flags >> (n - 1)) & 1 == 1
    }
    fn coord(&mut self, n: u32, v: &mut i16) -> Result<(), Error> {
        if self.has(n) {
            if self.delta {
                let d = self.r.u8()? as i8;
                *v = v.wrapping_add(i16::from(d));
            } else {
                *v = self.r.i16()?;
            }
        }
        Ok(())
    }
    fn byte(&mut self, n: u32, v: &mut u8) -> Result<(), Error> {
        if self.has(n) {
            *v = self.r.u8()?;
        }
        Ok(())
    }
    fn sbyte(&mut self, n: u32, v: &mut i8) -> Result<(), Error> {
        if self.has(n) {
            *v = self.r.u8()? as i8;
        }
        Ok(())
    }
    fn word(&mut self, n: u32, v: &mut u16) -> Result<(), Error> {
        if self.has(n) {
            *v = self.r.u16()?;
        }
        Ok(())
    }
    fn sword(&mut self, n: u32, v: &mut i16) -> Result<(), Error> {
        if self.has(n) {
            *v = self.r.i16()?;
        }
        Ok(())
    }
    fn dword(&mut self, n: u32, v: &mut u32) -> Result<(), Error> {
        if self.has(n) {
            *v = self.r.u32()?;
        }
        Ok(())
    }
    fn color(&mut self, n: u32, v: &mut Color) -> Result<(), Error> {
        if self.has(n) {
            let b = self.r.take(3)?;
            *v = Color {
                red_or_index: b[0],
                green: b[1],
                blue: b[2],
            };
        }
        Ok(())
    }
    /// Five consecutive fields: org x, org y, style, hatch, extra.
    fn brush(&mut self, n: u32, v: &mut Brush) -> Result<(), Error> {
        self.sbyte(n, &mut v.org_x)?;
        self.sbyte(n + 1, &mut v.org_y)?;
        self.byte(n + 2, &mut v.style)?;
        self.byte(n + 3, &mut v.hatch)?;
        if self.has(n + 4) {
            v.extra.copy_from_slice(self.r.take(7)?);
        }
        Ok(())
    }
    /// A `VARIABLE1_FIELD` (one-octet length).
    fn var1(&mut self, n: u32, v: &mut Vec<u8>) -> Result<(), Error> {
        if self.has(n) {
            let len = usize::from(self.r.u8()?);
            let d = self.r.take(len)?;
            v.clear();
            v.extend_from_slice(d);
        }
        Ok(())
    }
    /// A `VARIABLE2_FIELD` (two-octet length).
    fn var2(&mut self, n: u32, v: &mut Vec<u8>) -> Result<(), Error> {
        if self.has(n) {
            let len = usize::from(self.r.u16()?);
            let d = self.r.take(len)?;
            v.clear();
            v.extend_from_slice(d);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Primary orders
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DstBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiDstBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub delta_entries: u8,
    /// The `rgbData` of the `CodedDeltaList`; see [`MultiDstBlt::rects`].
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub back: Color,
    pub fore: Color,
    pub brush: Brush,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiPatBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub back: Color,
    pub fore: Color,
    pub brush: Brush,
    pub delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpaqueRect {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub color: Color,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiOpaqueRect {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub color: Color,
    pub delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub x_src: i16,
    pub y_src: i16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiScrBlt {
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub x_src: i16,
    pub y_src: i16,
    pub delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemBlt {
    /// Low octet: bitmap cache id; high octet: colour table index.
    pub cache_id: u16,
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub x_src: i16,
    /// The inverted source y (see the specification's `ActualYSrc` formula).
    pub y_src: i16,
    pub cache_index: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mem3Blt {
    pub cache_id: u16,
    pub left: i16,
    pub top: i16,
    pub width: i16,
    pub height: i16,
    pub rop: u8,
    pub x_src: i16,
    pub y_src: i16,
    pub back: Color,
    pub fore: Color,
    pub brush: Brush,
    pub cache_index: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineTo {
    pub back_mode: u16,
    pub x_start: i16,
    pub y_start: i16,
    pub x_end: i16,
    pub y_end: i16,
    pub back_color: Color,
    pub rop2: u8,
    pub pen_style: u8,
    pub pen_width: u8,
    pub pen_color: Color,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveBitmap {
    pub saved_bitmap_position: u32,
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
    pub operation: u8,
}

/// `GlyphIndex`: the background and opaque rectangles are plain 16-bit fields, not Coord fields
/// (the 4.1.13.1 annotation reads `BkRight` as two octets under `TS_DELTA_COORDINATES`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlyphIndex {
    pub cache_id: u8,
    pub fl_accel: u8,
    pub char_inc: u8,
    pub op_redundant: u8,
    pub back: Color,
    pub fore: Color,
    pub bk_left: i16,
    pub bk_top: i16,
    pub bk_right: i16,
    pub bk_bottom: i16,
    pub op_left: i16,
    pub op_top: i16,
    pub op_right: i16,
    pub op_bottom: i16,
    pub brush: Brush,
    pub x: i16,
    pub y: i16,
    /// The `VARIABLE1_FIELD` octets: glyph indices, `USE` (0xFE) and `ADD` (0xFF) operations.
    pub variable_bytes: Vec<u8>,
}

/// The shared layout of `FastIndex` and `FastGlyph`. The rectangle fields are Coord fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FastText {
    pub cache_id: u8,
    /// `fDrawing`: `flAccel` in the high octet, `ulCharInc` in the low.
    pub f_drawing: u16,
    pub back: Color,
    pub fore: Color,
    pub bk_left: i16,
    pub bk_top: i16,
    pub bk_right: i16,
    pub bk_bottom: i16,
    pub op_left: i16,
    pub op_top: i16,
    pub op_right: i16,
    pub op_bottom: i16,
    pub x: i16,
    pub y: i16,
    pub variable_bytes: Vec<u8>,
}

impl FastText {
    /// The glyph origin; -32768 stands for "same as `BkLeft`" / "same as `BkTop`".
    #[must_use]
    pub fn origin(&self) -> (i16, i16) {
        (
            if self.x == i16::MIN {
                self.bk_left
            } else {
                self.x
            },
            if self.y == i16::MIN {
                self.bk_top
            } else {
                self.y
            },
        )
    }

    /// The opaque rectangle (left, top, right, bottom), resolving the `OPRECT_*_ABSENT` flags
    /// that `OpTop` carries when `OpBottom` is -32768.
    ///
    /// When `OpBottom` is -32768 `OpTop` holds the flags, so the page gives no value for a top
    /// (or bottom) coordinate whose flag is clear; only the combinations 0x0F and 0x0D are
    /// defined. For such an undefined coordinate this returns 0, a placeholder the specification
    /// does not give. Use [`FastText::opaque_rect_checked`] to learn whether the rectangle is
    /// fully determined.
    #[must_use]
    pub fn opaque_rect(&self) -> (i16, i16, i16, i16) {
        if self.op_bottom != i16::MIN {
            return (self.op_left, self.op_top, self.op_right, self.op_bottom);
        }
        let f = self.op_top & 0x0F;
        (
            if f & 0x08 != 0 {
                self.bk_left
            } else {
                self.op_left
            },
            if f & 0x04 != 0 { self.bk_top } else { 0 },
            if f & 0x02 != 0 {
                self.bk_right
            } else {
                self.op_right
            },
            if f & 0x01 != 0 { self.bk_bottom } else { 0 },
        )
    }

    /// Like [`FastText::opaque_rect`], but `None` when the rectangle is not determined by the
    /// order: `OpBottom` is -32768 (so `OpTop` holds flags) and the top flag (0x04) or the bottom
    /// flag (0x01) is clear, which leaves no wire value for that coordinate.
    #[must_use]
    pub fn opaque_rect_checked(&self) -> Option<(i16, i16, i16, i16)> {
        if self.op_bottom != i16::MIN {
            return Some((self.op_left, self.op_top, self.op_right, self.op_bottom));
        }
        let f = self.op_top & 0x0F;
        if f & 0x05 != 0x05 {
            return None;
        }
        Some(self.opaque_rect())
    }

    /// For a `FastGlyph`: the `VariableBytes` as either a bare cache index or glyph data.
    pub fn fast_glyph_data(&self) -> Result<FastGlyphData, Error> {
        let v = &self.variable_bytes;
        if v.len() == 1 {
            return Ok(FastGlyphData::CacheIndex(v[0]));
        }
        let mut r = Reader::new(v);
        let glyph = read_glyph_rev2(&mut r)?;
        let b = r
            .take(2)
            .map_err(|_| Error::Invalid("fast glyph padding"))?;
        r.finish()?;
        Ok(FastGlyphData::Glyph {
            glyph,
            unicode: u16::from_le_bytes([b[0], b[1]]),
        })
    }
}

/// The two forms of the `FastGlyph` `VariableBytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastGlyphData {
    CacheIndex(u8),
    /// Glyph data, then two octets that may hold the glyph's Unicode character.
    Glyph {
        glyph: GlyphRev2,
        unicode: u16,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolygonSc {
    pub x_start: i16,
    pub y_start: i16,
    pub rop2: u8,
    pub fill_mode: u8,
    pub brush_color: Color,
    pub num_delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolygonCb {
    pub x_start: i16,
    pub y_start: i16,
    /// Low 5 bits the ROP2, bit 0x80 the background mode.
    pub rop2: u8,
    pub fill_mode: u8,
    pub back: Color,
    pub fore: Color,
    pub brush: Brush,
    pub num_delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Polyline {
    pub x_start: i16,
    pub y_start: i16,
    pub rop2: u8,
    pub brush_cache_entry: u16,
    pub pen_color: Color,
    pub num_delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EllipseSc {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
    pub rop2: u8,
    pub fill_mode: u8,
    pub color: Color,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EllipseCb {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
    pub rop2: u8,
    pub fill_mode: u8,
    pub back: Color,
    pub fore: Color,
    pub brush: Brush,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrawNineGrid {
    pub src_left: i16,
    pub src_top: i16,
    pub src_right: i16,
    pub src_bottom: i16,
    pub bitmap_id: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiDrawNineGrid {
    pub src_left: i16,
    pub src_top: i16,
    pub src_right: i16,
    pub src_bottom: i16,
    pub bitmap_id: u16,
    pub delta_entries: u8,
    pub coded_delta_list: Vec<u8>,
}

macro_rules! rect_list {
    ($t:ty, $count:ident) => {
        impl $t {
            /// The decoded bounding rectangles of the `CodedDeltaList`.
            pub fn rects(&self) -> Result<Vec<DeltaRect>, Error> {
                decode_delta_rects(&self.coded_delta_list, self.$count)
            }
        }
    };
}
rect_list!(MultiDstBlt, delta_entries);
rect_list!(MultiPatBlt, delta_entries);
rect_list!(MultiOpaqueRect, delta_entries);
rect_list!(MultiScrBlt, delta_entries);
rect_list!(MultiDrawNineGrid, delta_entries);

macro_rules! point_list {
    ($t:ty) => {
        impl $t {
            /// The path points, absolute, starting from (`x_start`, `y_start`).
            pub fn points(&self) -> Result<Vec<(i16, i16)>, Error> {
                decode_delta_points(
                    &self.coded_delta_list,
                    self.num_delta_entries,
                    (self.x_start, self.y_start),
                )
            }
        }
    };
}
point_list!(PolygonSc);
point_list!(PolygonCb);
point_list!(Polyline);

impl DstBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)
    }
}

impl MultiDstBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)?;
        f.byte(6, &mut self.delta_entries)?;
        f.var2(7, &mut self.coded_delta_list)?;
        if f.has(7) {
            self.rects()?;
        }
        Ok(())
    }
}

impl PatBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)?;
        f.color(6, &mut self.back)?;
        f.color(7, &mut self.fore)?;
        f.brush(8, &mut self.brush)
    }
}

impl MultiPatBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)?;
        f.color(6, &mut self.back)?;
        f.color(7, &mut self.fore)?;
        f.brush(8, &mut self.brush)?;
        f.byte(13, &mut self.delta_entries)?;
        f.var2(14, &mut self.coded_delta_list)?;
        if f.has(14) {
            self.rects()?;
        }
        Ok(())
    }
}

impl OpaqueRect {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.color.red_or_index)?;
        f.byte(6, &mut self.color.green)?;
        f.byte(7, &mut self.color.blue)
    }
}

impl MultiOpaqueRect {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.color.red_or_index)?;
        f.byte(6, &mut self.color.green)?;
        f.byte(7, &mut self.color.blue)?;
        f.byte(8, &mut self.delta_entries)?;
        f.var2(9, &mut self.coded_delta_list)?;
        if f.has(9) {
            self.rects()?;
        }
        Ok(())
    }
}

impl ScrBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)?;
        f.coord(6, &mut self.x_src)?;
        f.coord(7, &mut self.y_src)
    }
}

impl MultiScrBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.width)?;
        f.coord(4, &mut self.height)?;
        f.byte(5, &mut self.rop)?;
        f.coord(6, &mut self.x_src)?;
        f.coord(7, &mut self.y_src)?;
        f.byte(8, &mut self.delta_entries)?;
        f.var2(9, &mut self.coded_delta_list)?;
        if f.has(9) {
            self.rects()?;
        }
        Ok(())
    }
}

impl MemBlt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.word(1, &mut self.cache_id)?;
        f.coord(2, &mut self.left)?;
        f.coord(3, &mut self.top)?;
        f.coord(4, &mut self.width)?;
        f.coord(5, &mut self.height)?;
        f.byte(6, &mut self.rop)?;
        f.coord(7, &mut self.x_src)?;
        f.coord(8, &mut self.y_src)?;
        f.word(9, &mut self.cache_index)
    }
}

impl Mem3Blt {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.word(1, &mut self.cache_id)?;
        f.coord(2, &mut self.left)?;
        f.coord(3, &mut self.top)?;
        f.coord(4, &mut self.width)?;
        f.coord(5, &mut self.height)?;
        f.byte(6, &mut self.rop)?;
        f.coord(7, &mut self.x_src)?;
        f.coord(8, &mut self.y_src)?;
        f.color(9, &mut self.back)?;
        f.color(10, &mut self.fore)?;
        f.brush(11, &mut self.brush)?;
        f.word(16, &mut self.cache_index)
    }
}

impl LineTo {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.word(1, &mut self.back_mode)?;
        f.coord(2, &mut self.x_start)?;
        f.coord(3, &mut self.y_start)?;
        f.coord(4, &mut self.x_end)?;
        f.coord(5, &mut self.y_end)?;
        f.color(6, &mut self.back_color)?;
        f.byte(7, &mut self.rop2)?;
        f.byte(8, &mut self.pen_style)?;
        f.byte(9, &mut self.pen_width)?;
        f.color(10, &mut self.pen_color)
    }
}

impl SaveBitmap {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.dword(1, &mut self.saved_bitmap_position)?;
        f.coord(2, &mut self.left)?;
        f.coord(3, &mut self.top)?;
        f.coord(4, &mut self.right)?;
        f.coord(5, &mut self.bottom)?;
        f.byte(6, &mut self.operation)
    }
}

impl GlyphIndex {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.byte(1, &mut self.cache_id)?;
        f.byte(2, &mut self.fl_accel)?;
        f.byte(3, &mut self.char_inc)?;
        f.byte(4, &mut self.op_redundant)?;
        f.color(5, &mut self.back)?;
        f.color(6, &mut self.fore)?;
        f.sword(7, &mut self.bk_left)?;
        f.sword(8, &mut self.bk_top)?;
        f.sword(9, &mut self.bk_right)?;
        f.sword(10, &mut self.bk_bottom)?;
        f.sword(11, &mut self.op_left)?;
        f.sword(12, &mut self.op_top)?;
        f.sword(13, &mut self.op_right)?;
        f.sword(14, &mut self.op_bottom)?;
        f.brush(15, &mut self.brush)?;
        f.sword(20, &mut self.x)?;
        f.sword(21, &mut self.y)?;
        f.var1(22, &mut self.variable_bytes)
    }
}

impl FastText {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.byte(1, &mut self.cache_id)?;
        f.word(2, &mut self.f_drawing)?;
        f.color(3, &mut self.back)?;
        f.color(4, &mut self.fore)?;
        f.coord(5, &mut self.bk_left)?;
        f.coord(6, &mut self.bk_top)?;
        f.coord(7, &mut self.bk_right)?;
        f.coord(8, &mut self.bk_bottom)?;
        f.coord(9, &mut self.op_left)?;
        f.coord(10, &mut self.op_top)?;
        f.coord(11, &mut self.op_right)?;
        f.coord(12, &mut self.op_bottom)?;
        f.coord(13, &mut self.x)?;
        f.coord(14, &mut self.y)?;
        f.var1(15, &mut self.variable_bytes)
    }
}

impl PolygonSc {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.x_start)?;
        f.coord(2, &mut self.y_start)?;
        f.byte(3, &mut self.rop2)?;
        f.byte(4, &mut self.fill_mode)?;
        f.color(5, &mut self.brush_color)?;
        f.byte(6, &mut self.num_delta_entries)?;
        f.var1(7, &mut self.coded_delta_list)?;
        if f.has(7) {
            self.points()?;
        }
        Ok(())
    }
}

impl PolygonCb {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.x_start)?;
        f.coord(2, &mut self.y_start)?;
        f.byte(3, &mut self.rop2)?;
        f.byte(4, &mut self.fill_mode)?;
        f.color(5, &mut self.back)?;
        f.color(6, &mut self.fore)?;
        f.brush(7, &mut self.brush)?;
        f.byte(12, &mut self.num_delta_entries)?;
        f.var1(13, &mut self.coded_delta_list)?;
        if f.has(13) {
            self.points()?;
        }
        Ok(())
    }
}

impl Polyline {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.x_start)?;
        f.coord(2, &mut self.y_start)?;
        f.byte(3, &mut self.rop2)?;
        f.word(4, &mut self.brush_cache_entry)?;
        f.color(5, &mut self.pen_color)?;
        f.byte(6, &mut self.num_delta_entries)?;
        f.var1(7, &mut self.coded_delta_list)?;
        if f.has(7) {
            self.points()?;
        }
        Ok(())
    }
}

impl EllipseSc {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.right)?;
        f.coord(4, &mut self.bottom)?;
        f.byte(5, &mut self.rop2)?;
        f.byte(6, &mut self.fill_mode)?;
        f.color(7, &mut self.color)
    }
}

impl EllipseCb {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.left)?;
        f.coord(2, &mut self.top)?;
        f.coord(3, &mut self.right)?;
        f.coord(4, &mut self.bottom)?;
        f.byte(5, &mut self.rop2)?;
        f.byte(6, &mut self.fill_mode)?;
        f.color(7, &mut self.back)?;
        f.color(8, &mut self.fore)?;
        f.brush(9, &mut self.brush)
    }
}

impl DrawNineGrid {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.src_left)?;
        f.coord(2, &mut self.src_top)?;
        f.coord(3, &mut self.src_right)?;
        f.coord(4, &mut self.src_bottom)?;
        f.word(5, &mut self.bitmap_id)
    }
}

impl MultiDrawNineGrid {
    fn read(&mut self, f: &mut Fields<'_, '_>) -> Result<(), Error> {
        f.coord(1, &mut self.src_left)?;
        f.coord(2, &mut self.src_top)?;
        f.coord(3, &mut self.src_right)?;
        f.coord(4, &mut self.src_bottom)?;
        f.word(5, &mut self.bitmap_id)?;
        f.byte(6, &mut self.delta_entries)?;
        f.var2(7, &mut self.coded_delta_list)?;
        if f.has(7) {
            self.rects()?;
        }
        Ok(())
    }
}

/// A decoded primary order, with every field resolved against the decoder's history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum PrimaryOrder {
    DstBlt(DstBlt),
    MultiDstBlt(MultiDstBlt),
    PatBlt(PatBlt),
    MultiPatBlt(MultiPatBlt),
    OpaqueRect(OpaqueRect),
    MultiOpaqueRect(MultiOpaqueRect),
    ScrBlt(ScrBlt),
    MultiScrBlt(MultiScrBlt),
    MemBlt(MemBlt),
    Mem3Blt(Mem3Blt),
    LineTo(LineTo),
    SaveBitmap(SaveBitmap),
    GlyphIndex(GlyphIndex),
    FastIndex(FastText),
    FastGlyph(FastText),
    PolygonSc(PolygonSc),
    PolygonCb(PolygonCb),
    Polyline(Polyline),
    EllipseSc(EllipseSc),
    EllipseCb(EllipseCb),
    DrawNineGrid(DrawNineGrid),
    MultiDrawNineGrid(MultiDrawNineGrid),
}

/// The number of fields of a primary order type (the "Number of fields" lines of 2.2.2.2.1.1.2.x).
fn field_count(order_type: u8) -> Option<u32> {
    use primary_type as t;
    Some(match order_type {
        t::DSTBLT => 5,
        t::PATBLT => 12,
        t::SCRBLT
        | t::OPAQUERECT
        | t::MULTIDSTBLT
        | t::POLYGON_SC
        | t::POLYLINE
        | t::ELLIPSE_SC => 7,
        t::DRAWNINEGRID => 5,
        t::MULTI_DRAWNINEGRID => 7,
        t::LINETO => 10,
        t::SAVEBITMAP => 6,
        t::MEMBLT | t::MULTIOPAQUERECT | t::MULTISCRBLT => 9,
        t::MEM3BLT => 16,
        t::MULTIPATBLT => 14,
        t::FAST_INDEX | t::FAST_GLYPH => 15,
        t::POLYGON_CB | t::ELLIPSE_CB => 13,
        t::INDEX => 22,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Secondary orders
// ---------------------------------------------------------------------------------------------

/// `CACHE_BITMAP_ORDER` (Revision 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmapV1 {
    pub compressed: bool,
    pub extra_flags: u16,
    pub cache_id: u8,
    pub width: u8,
    pub height: u8,
    pub bits_per_pixel: u8,
    pub cache_index: u16,
    /// The 8-octet compressed data header, when present.
    pub compr_hdr: Option<[u8; 8]>,
    /// The bitmap data stream, opaque (MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
    pub data: Vec<u8>,
}

/// `CACHE_BITMAP_REV2_ORDER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmapV2 {
    pub compressed: bool,
    pub cache_id: u8,
    pub bits_per_pixel_id: u8,
    /// The 9-bit `flags` of the header's `extraFlags`.
    pub flags: u16,
    /// (`key1`, `key2`) when `CBR2_PERSISTENT_KEY_PRESENT`.
    pub persistent_key: Option<(u32, u32)>,
    pub width: u16,
    pub height: u16,
    pub cache_index: u16,
    pub compr_hdr: Option<[u8; 8]>,
    pub data: Vec<u8>,
}

/// `CACHE_BITMAP_REV3_ORDER`; the extended bitmap data (MS-RDPBCGR 2.2.9.2.1.1, not read) is opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmapV3 {
    pub cache_id: u8,
    pub bits_per_pixel_id: u8,
    pub flags: u16,
    pub cache_index: u16,
    pub key1: u32,
    pub key2: u32,
    pub bitmap_data: Vec<u8>,
}

/// One `TS_COLOR_QUAD`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ColorQuad {
    pub blue: u8,
    pub green: u8,
    pub red: u8,
}

/// `CACHE_COLOR_TABLE_ORDER`: always 256 entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheColorTable {
    pub cache_index: u8,
    pub colors: Vec<ColorQuad>,
}

/// `TS_CACHE_GLYPH_DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlyphRev1 {
    pub cache_index: u16,
    pub x: i16,
    pub y: i16,
    pub cx: u16,
    pub cy: u16,
    /// The 1 bpp bitmap, padded to a multiple of four octets.
    pub aj: Vec<u8>,
}

/// `TS_CACHE_GLYPH_DATA_REV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlyphRev2 {
    pub cache_index: u8,
    pub x: i16,
    pub y: i16,
    pub cx: u16,
    pub cy: u16,
    pub aj: Vec<u8>,
}

/// `CACHE_GLYPH_ORDER` (Revision 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGlyphV1 {
    pub extra_flags: u16,
    pub cache_id: u8,
    pub glyphs: Vec<GlyphRev1>,
    /// The diagnostic Unicode characters, when present (one per glyph).
    pub unicode: Option<Vec<u16>>,
}

/// `CACHE_GLYPH_REV2_ORDER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGlyphV2 {
    pub cache_id: u8,
    pub glyphs: Vec<GlyphRev2>,
    pub unicode: Option<Vec<u16>>,
}

/// `CACHE_BRUSH_ORDER`; the brush data (mono or compressed colour) is opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBrush {
    pub cache_entry: u8,
    pub bitmap_format: u8,
    pub cx: u8,
    pub cy: u8,
    pub style: u8,
    pub brush_data: Vec<u8>,
}

/// The glyph aj size: rows of `ceil(cx / 8)` octets, `cy` rows, rounded up to four.
fn glyph_aj_len(cx: u16, cy: u16) -> usize {
    let raw = usize::from(cx).div_ceil(8) * usize::from(cy);
    raw.div_ceil(4) * 4
}

fn read_glyph_rev2(r: &mut Reader<'_>) -> Result<GlyphRev2, Error> {
    let cache_index = r.u8()?;
    let x = two_signed(r)?;
    let y = two_signed(r)?;
    let cx = two_unsigned(r)?;
    let cy = two_unsigned(r)?;
    let aj = r.take(glyph_aj_len(cx, cy))?.to_vec();
    Ok(GlyphRev2 {
        cache_index,
        x,
        y,
        cx,
        cy,
        aj,
    })
}

fn read_unicode(r: &mut Reader<'_>, n: usize) -> Result<Vec<u16>, Error> {
    let b = r.take(n * 2)?;
    Ok(b.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect())
}

fn compr_hdr(r: &mut Reader<'_>) -> Result<[u8; 8], Error> {
    let mut h = [0u8; 8];
    h.copy_from_slice(r.take(8)?);
    Ok(h)
}

fn decode_cache_bitmap_v1(extra: u16, compressed: bool, body: &[u8]) -> Result<Order, Error> {
    let mut r = Reader::new(body);
    let cache_id = r.u8()?;
    let _pad = r.u8()?;
    let width = r.u8()?;
    let height = r.u8()?;
    let bits_per_pixel = r.u8()?;
    let len = usize::from(r.u16()?);
    let cache_index = r.u16()?;
    if len != r.remaining() {
        return Err(Error::Invalid("cache bitmap length"));
    }
    let hdr = if compressed && extra & NO_BITMAP_COMPRESSION_HDR == 0 {
        Some(compr_hdr(&mut r)?)
    } else {
        None
    };
    let data = r.take(r.remaining())?.to_vec();
    Ok(Order::CacheBitmapV1(CacheBitmapV1 {
        compressed,
        extra_flags: extra,
        cache_id,
        width,
        height,
        bits_per_pixel,
        cache_index,
        compr_hdr: hdr,
        data,
    }))
}

fn decode_cache_bitmap_v2(extra: u16, compressed: bool, body: &[u8]) -> Result<Order, Error> {
    let cache_id = (extra & 0x7) as u8;
    let bits_per_pixel_id = ((extra >> 3) & 0xF) as u8;
    let flags = extra >> 7;
    let mut r = Reader::new(body);
    let persistent_key = if flags & 0x02 != 0 {
        Some((r.u32()?, r.u32()?))
    } else {
        None
    };
    let width = two_unsigned(&mut r)?;
    let height = if flags & 0x01 != 0 {
        width
    } else {
        two_unsigned(&mut r)?
    };
    let len = four_unsigned(&mut r)? as usize;
    let cache_index = two_unsigned(&mut r)?;
    if len != r.remaining() {
        return Err(Error::Invalid("cache bitmap length"));
    }
    let hdr = if compressed && flags & 0x08 == 0 {
        Some(compr_hdr(&mut r)?)
    } else {
        None
    };
    let data = r.take(r.remaining())?.to_vec();
    Ok(Order::CacheBitmapV2(CacheBitmapV2 {
        compressed,
        cache_id,
        bits_per_pixel_id,
        flags,
        persistent_key,
        width,
        height,
        cache_index,
        compr_hdr: hdr,
        data,
    }))
}

fn decode_cache_bitmap_v3(extra: u16, body: &[u8]) -> Result<Order, Error> {
    let mut r = Reader::new(body);
    let cache_index = r.u16()?;
    let key1 = r.u32()?;
    let key2 = r.u32()?;
    let bitmap_data = r.take(r.remaining())?.to_vec();
    Ok(Order::CacheBitmapV3(CacheBitmapV3 {
        cache_id: (extra & 0x7) as u8,
        bits_per_pixel_id: ((extra >> 3) & 0xF) as u8,
        flags: extra >> 7,
        cache_index,
        key1,
        key2,
        bitmap_data,
    }))
}

fn decode_color_table(body: &[u8]) -> Result<Order, Error> {
    let mut r = Reader::new(body);
    let cache_index = r.u8()?;
    if cache_index > 5 {
        return Err(Error::Invalid("color table cache index"));
    }
    let n = usize::from(r.u16()?);
    if n != 256 {
        return Err(Error::Invalid("color table entry count"));
    }
    let raw = r.take(n * 4)?;
    r.finish()?;
    let colors = raw
        .chunks_exact(4)
        .map(|c| ColorQuad {
            blue: c[0],
            green: c[1],
            red: c[2],
        })
        .collect();
    Ok(Order::CacheColorTable(CacheColorTable {
        cache_index,
        colors,
    }))
}

fn decode_cache_glyph(extra: u16, body: &[u8]) -> Result<Order, Error> {
    let mut r = Reader::new(body);
    if (extra >> 4) & 0x2 != 0 {
        // Revision 2: cacheId (4 bits), flags (4 bits), cGlyphs (8 bits) in extraFlags.
        let cache_id = (extra & 0xF) as u8;
        let flags = (extra >> 4) & 0xF;
        let n = usize::from(extra >> 8);
        let mut glyphs = Vec::with_capacity(n.min(r.remaining()));
        for _ in 0..n {
            glyphs.push(read_glyph_rev2(&mut r)?);
        }
        let unicode = if flags & 0x1 != 0 {
            Some(read_unicode(&mut r, n)?)
        } else {
            None
        };
        r.finish()?;
        return Ok(Order::CacheGlyphV2(CacheGlyphV2 {
            cache_id,
            glyphs,
            unicode,
        }));
    }
    let cache_id = r.u8()?;
    let n = usize::from(r.u8()?);
    let mut glyphs = Vec::with_capacity(n);
    for _ in 0..n {
        let cache_index = r.u16()?;
        let x = r.i16()?;
        let y = r.i16()?;
        let cx = r.u16()?;
        let cy = r.u16()?;
        let aj = r.take(glyph_aj_len(cx, cy))?.to_vec();
        glyphs.push(GlyphRev1 {
            cache_index,
            x,
            y,
            cx,
            cy,
            aj,
        });
    }
    // The flag that announces the Unicode string is 0x0100 on the field page but 0x0010 in the
    // annotated example (see docs/notes/orders.md), so the octets that remain decide.
    let unicode = match r.remaining() {
        0 => None,
        m if m == n * 2 => Some(read_unicode(&mut r, n)?),
        _ => return Err(Error::Invalid("cache glyph trailing octets")),
    };
    Ok(Order::CacheGlyphV1(CacheGlyphV1 {
        extra_flags: extra,
        cache_id,
        glyphs,
        unicode,
    }))
}

fn decode_cache_brush(body: &[u8]) -> Result<Order, Error> {
    let mut r = Reader::new(body);
    let cache_entry = r.u8()?;
    let bitmap_format = r.u8()?;
    let cx = r.u8()?;
    let cy = r.u8()?;
    let style = r.u8()?;
    let n = usize::from(r.u8()?);
    if cache_entry > 63 {
        return Err(Error::Invalid("brush cache entry"));
    }
    if !matches!(bitmap_format, 0x01 | 0x03..=0x06) {
        return Err(Error::Invalid("brush bitmap format"));
    }
    let brush_data = r.take(n)?.to_vec();
    r.finish()?;
    Ok(Order::CacheBrush(CacheBrush {
        cache_entry,
        bitmap_format,
        cx,
        cy,
        style,
        brush_data,
    }))
}

// ---------------------------------------------------------------------------------------------
// Alternate secondary orders
// ---------------------------------------------------------------------------------------------

/// `CREATE_OFFSCR_BITMAP_ORDER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOffscreenBitmap {
    /// The low 15 bits of `flags`.
    pub offscreen_bitmap_id: u16,
    pub cx: u16,
    pub cy: u16,
    /// The `OFFSCR_DELETE_LIST` indices, when the `d` bit is set.
    pub delete_list: Option<Vec<u16>>,
}

/// `STREAM_BITMAP_FIRST_ORDER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBitmapFirst {
    /// `STREAM_BITMAP_END` 0x01, `COMPRESSED` 0x02, `REV2` 0x04.
    pub bitmap_flags: u8,
    pub bitmap_bpp: u8,
    pub bitmap_type: u16,
    pub width: u16,
    pub height: u16,
    pub bitmap_size: u32,
    pub block: Vec<u8>,
}

/// `STREAM_BITMAP_NEXT_ORDER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBitmapNext {
    pub bitmap_flags: u8,
    pub bitmap_type: u16,
    pub block: Vec<u8>,
}

/// `CREATE_NINEGRID_BITMAP_ORDER` with its `NINEGRID_BITMAP_INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateNineGridBitmap {
    pub bitmap_bpp: u8,
    pub bitmap_id: u16,
    pub cx: u16,
    pub cy: u16,
    pub fl_flags: u32,
    pub left_width: u16,
    pub right_width: u16,
    pub top_height: u16,
    pub bottom_height: u16,
    /// `crTransparent` as the raw 32-bit `TS_COLORREF` (its layout was not read).
    pub cr_transparent: u32,
}

/// The Draw GDI+ First, Next and End orders; the EMF+ records are opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdiPlusDraw {
    /// `TS_ALTSEC_GDIP_FIRST`, `_NEXT` or `_END`.
    pub order_type: u8,
    pub total_size: Option<u32>,
    pub total_emf_size: Option<u32>,
    pub emf_records: Vec<u8>,
}

/// The Draw GDI+ Cache First, Next and End orders; the EMF+ records are opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdiPlusCache {
    /// `TS_ALTSEC_GDIP_CACHE_FIRST`, `_NEXT` or `_END`.
    pub order_type: u8,
    /// `GDIP_REMOVE_CACHEENTRY` is 0x01.
    pub flags: u8,
    pub cache_type: u16,
    pub cache_index: u16,
    pub total_size: Option<u32>,
    pub emf_records: Vec<u8>,
}

fn decode_altsec(ty: u8, rest: &[u8]) -> Result<(Order, usize), Error> {
    use altsec_type as a;
    let mut r = Reader::new(rest);
    let order = match ty {
        a::SWITCH_SURFACE => Order::SwitchSurface {
            bitmap_id: r.u16()?,
        },
        a::CREATE_OFFSCR_BITMAP => {
            let flags = r.u16()?;
            let cx = r.u16()?;
            let cy = r.u16()?;
            let delete_list = if flags & 0x8000 != 0 {
                let n = usize::from(r.u16()?);
                let b = r.take(n * 2)?;
                Some(
                    b.chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect(),
                )
            } else {
                None
            };
            Order::CreateOffscreenBitmap(CreateOffscreenBitmap {
                offscreen_bitmap_id: flags & 0x7FFF,
                cx,
                cy,
                delete_list,
            })
        }
        a::STREAM_BITMAP_FIRST => {
            let bitmap_flags = r.u8()?;
            let bitmap_bpp = r.u8()?;
            let bitmap_type = r.u16()?;
            let width = r.u16()?;
            let height = r.u16()?;
            let bitmap_size = if bitmap_flags & 0x04 != 0 {
                r.u32()?
            } else {
                u32::from(r.u16()?)
            };
            let n = usize::from(r.u16()?);
            if n as u64 > u64::from(bitmap_size)
                || (bitmap_flags & 0x01 != 0 && n as u64 != u64::from(bitmap_size))
            {
                return Err(Error::Invalid("stream bitmap block size"));
            }
            let block = r.take(n)?.to_vec();
            Order::StreamBitmapFirst(StreamBitmapFirst {
                bitmap_flags,
                bitmap_bpp,
                bitmap_type,
                width,
                height,
                bitmap_size,
                block,
            })
        }
        a::STREAM_BITMAP_NEXT => {
            let bitmap_flags = r.u8()?;
            let bitmap_type = r.u16()?;
            let n = usize::from(r.u16()?);
            let block = r.take(n)?.to_vec();
            Order::StreamBitmapNext(StreamBitmapNext {
                bitmap_flags,
                bitmap_type,
                block,
            })
        }
        a::CREATE_NINEGRID_BITMAP => Order::CreateNineGridBitmap(CreateNineGridBitmap {
            bitmap_bpp: r.u8()?,
            bitmap_id: r.u16()?,
            cx: r.u16()?,
            cy: r.u16()?,
            fl_flags: r.u32()?,
            left_width: r.u16()?,
            right_width: r.u16()?,
            top_height: r.u16()?,
            bottom_height: r.u16()?,
            cr_transparent: r.u32()?,
        }),
        a::GDIP_FIRST | a::GDIP_NEXT | a::GDIP_END => {
            let _pad = r.u8()?;
            let n = usize::from(r.u16()?);
            let (total_size, total_emf_size) = if ty == a::GDIP_NEXT {
                (None, None)
            } else {
                (Some(r.u32()?), Some(r.u32()?))
            };
            let emf_records = r.take(n)?.to_vec();
            Order::GdiPlusDraw(GdiPlusDraw {
                order_type: ty,
                total_size,
                total_emf_size,
                emf_records,
            })
        }
        a::GDIP_CACHE_FIRST | a::GDIP_CACHE_NEXT | a::GDIP_CACHE_END => {
            let flags = r.u8()?;
            let cache_type = r.u16()?;
            let cache_index = r.u16()?;
            let n = usize::from(r.u16()?);
            let total_size = if ty == a::GDIP_CACHE_NEXT {
                None
            } else {
                Some(r.u32()?)
            };
            let emf_records = r.take(n)?.to_vec();
            Order::GdiPlusCache(GdiPlusCache {
                order_type: ty,
                flags,
                cache_type,
                cache_index,
                total_size,
                emf_records,
            })
        }
        a::FRAME_MARKER => Order::FrameMarker { action: r.u32()? },
        // `COMPDESK_FIRST` never reaches here: `decode_order` hands those to `rdpedc`, whose
        // decoder reads the header byte this function is not given.
        // `WINDOW` and `COMPDESK_FIRST` never reach here: `decode_order` hands them to `rail` and
        // `rdpedc`, whose decoders read the header byte this function is not given.
        a::WINDOW | a::COMPDESK_FIRST => {
            return Err(Error::Unsupported("windowing order"));
        }
        _ => return Err(Error::Unsupported("alternate secondary order type")),
    };
    Ok((order, rest.len() - r.remaining()))
}

// ---------------------------------------------------------------------------------------------
// The decoder
// ---------------------------------------------------------------------------------------------

/// One decoded drawing order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Order {
    /// A primary order. `bounds` is the clipping rectangle in force when `TS_BOUNDS` was set.
    Primary {
        bounds: Option<Bounds>,
        order: PrimaryOrder,
    },
    CacheBitmapV1(CacheBitmapV1),
    CacheBitmapV2(CacheBitmapV2),
    CacheBitmapV3(CacheBitmapV3),
    CacheColorTable(CacheColorTable),
    CacheGlyphV1(CacheGlyphV1),
    CacheGlyphV2(CacheGlyphV2),
    CacheBrush(CacheBrush),
    /// A secondary order whose `orderType` this module does not type; the body is kept.
    SecondaryUnknown {
        order_type: u8,
        extra_flags: u16,
        body: Vec<u8>,
    },
    SwitchSurface {
        bitmap_id: u16,
    },
    CreateOffscreenBitmap(CreateOffscreenBitmap),
    StreamBitmapFirst(StreamBitmapFirst),
    StreamBitmapNext(StreamBitmapNext),
    CreateNineGridBitmap(CreateNineGridBitmap),
    GdiPlusDraw(GdiPlusDraw),
    GdiPlusCache(GdiPlusCache),
    /// `TS_FRAME_START` is 0, `TS_FRAME_END` is 1.
    FrameMarker {
        action: u32,
    },
    /// A desktop composition alternate secondary order (`TS_ALTSEC_COMPDESK_FIRST`, MS-RDPEDC); the
    /// bytes are decoded and encoded by [`crate::rdpedc::Order`].
    CompDesk(crate::rdpedc::Order),
    /// A windowing alternate secondary order (`TS_ALTSEC_WINDOW`, MS-RDPERP 2.2.1.3); decoded and encoded by
    /// [`crate::rail::WindowOrder`]. Before 2026-12-05 the decoder refused these, which failed a whole update that
    /// carried one.
    Window(crate::rail::WindowOrder),
}

// ---------------------------------------------------------------------------------------------
// Client error PDUs (MS-RDPEGDI 2.2.2.3)
// ---------------------------------------------------------------------------------------------

/// `PDUTYPE2_BITMAPCACHE_ERROR_PDU` (2.2.2.3.1.1).
pub const PDUTYPE2_BITMAPCACHE_ERROR: u8 = 0x2C;
/// `PDUTYPE2_OFFSCRCACHE_ERROR_PDU` (2.2.2.3.2.1).
pub const PDUTYPE2_OFFSCRCACHE_ERROR: u8 = 0x2E;
/// `PDUTYPE2_DRAWNINEGRID_ERROR_PDU` (2.2.2.3.3.1).
pub const PDUTYPE2_DRAWNINEGRID_ERROR: u8 = 0x30;
/// `PDUTYPE2_DRAWGDIPLUS_ERROR_PDU` (2.2.2.3.4.1).
pub const PDUTYPE2_DRAWGDIPLUS_ERROR: u8 = 0x31;

/// `BC_ERR_FLUSH_CACHE` of `bBitField` (2.2.2.3.1.1.1).
pub const BC_ERR_FLUSH_CACHE: u8 = 0x01;
/// `BC_ERR_NEWNUMENTRIES_VALID` of `bBitField` (2.2.2.3.1.1.1).
pub const BC_ERR_NEWNUMENTRIES_VALID: u8 = 0x02;

/// The one value of the `flags` field of the offscreen, `DrawNineGrid` and GDI+ error PDUs:
/// flush and disable (2.2.2.3.2.1, 2.2.2.3.3.1, 2.2.2.3.4.1).
const ERR_FLUSH_AND_DISABLE: u32 = 0x0000_0001;
/// `NumInfoBlocks`, `Pad1` and `Pad2`.
const CACHE_ERROR_FIXED_LEN: usize = 4;
/// Octets of one `TS_BITMAP_CACHE_ERROR_INFO`.
const CACHE_ERROR_INFO_LEN: usize = 8;

/// What to do with one bitmap cache (`TS_BITMAP_CACHE_ERROR_INFO`, 2.2.2.3.1.1.1). `Pad` is
/// written as zero and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapCacheErrorInfo {
    /// `CacheID`.
    pub cache_id: u8,
    /// `bBitField`: [`BC_ERR_FLUSH_CACHE`], [`BC_ERR_NEWNUMENTRIES_VALID`].
    pub flags: u8,
    /// `NewNumEntries`, meaningful with [`BC_ERR_NEWNUMENTRIES_VALID`].
    pub new_num_entries: u32,
}

/// A client drawing-order error PDU after its Share Data Header. [`ClientErrorPdu::pdu_type2`]
/// and [`ClientErrorPdu::encode`] are the `pduType2` and body of the Data PDU
/// ([`crate::share::DataBody::Other`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientErrorPdu {
    /// Bitmap Cache Error PDU (`TS_BITMAP_CACHE_ERROR_PDU`, 2.2.2.3.1.1).
    BitmapCache(Vec<BitmapCacheErrorInfo>),
    /// Offscreen Bitmap Cache Error PDU (`TS_OFFSCRCACHE_ERROR_PDU`, 2.2.2.3.2.1): flush the
    /// offscreen cache and disable offscreen caching.
    OffscreenCache,
    /// `DrawNineGrid` Cache Error PDU (`TS_DRAWNINEGRID_ERROR_PDU`, 2.2.2.3.3.1): flush the
    /// `NineGrid` cache and disable `NineGrid` caching.
    DrawNineGrid,
    /// GDI+ Error PDU (`TS_DRAWGDIPLUS_ERROR_PDU`, 2.2.2.3.4.1): flush and disable GDI+
    /// drawing.
    GdiPlus,
}

impl ClientErrorPdu {
    /// The `pduType2` of the Data PDU that carries this error.
    #[must_use]
    pub fn pdu_type2(&self) -> u8 {
        match self {
            Self::BitmapCache(_) => PDUTYPE2_BITMAPCACHE_ERROR,
            Self::OffscreenCache => PDUTYPE2_OFFSCRCACHE_ERROR,
            Self::DrawNineGrid => PDUTYPE2_DRAWNINEGRID_ERROR,
            Self::GdiPlus => PDUTYPE2_DRAWGDIPLUS_ERROR,
        }
    }

    /// Encode the octets after the Share Data Header.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than 255 cache error blocks.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let Self::BitmapCache(infos) = self else {
            return Ok(ERR_FLUSH_AND_DISABLE.to_le_bytes().to_vec());
        };
        let count = u8::try_from(infos.len()).map_err(|_| Error::TooLong("NumInfoBlocks"))?;
        let mut out = alloc::vec![count, 0, 0, 0]; // NumInfoBlocks, Pad1, Pad2
        for i in infos {
            out.extend_from_slice(&[i.cache_id, i.flags, 0, 0]); // and Pad
            out.extend_from_slice(&i.new_num_entries.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode the octets after the Share Data Header of a Data PDU whose `pduType2` is
    /// `pdu_type2`.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for a `pdu_type2` that is not one of the four; [`Error::Truncated`]
    /// for a short body; [`Error::Invalid`] for octets after it or a `flags` value other than
    /// the one the specification requires.
    pub fn decode(pdu_type2: u8, body: &[u8]) -> Result<Self, Error> {
        let fixed = match pdu_type2 {
            PDUTYPE2_BITMAPCACHE_ERROR => return decode_cache_errors(body),
            PDUTYPE2_OFFSCRCACHE_ERROR => Self::OffscreenCache,
            PDUTYPE2_DRAWNINEGRID_ERROR => Self::DrawNineGrid,
            PDUTYPE2_DRAWGDIPLUS_ERROR => Self::GdiPlus,
            _ => return Err(Error::Unsupported("not a client drawing-order error PDU")),
        };
        let (flags, rest) = body.split_first_chunk::<4>().ok_or(Error::Truncated)?;
        if !rest.is_empty() {
            return Err(Error::Invalid("octets after the error PDU"));
        }
        if u32::from_le_bytes(*flags) != ERR_FLUSH_AND_DISABLE {
            return Err(Error::Invalid("error PDU flags"));
        }
        Ok(fixed)
    }
}

fn decode_cache_errors(body: &[u8]) -> Result<ClientErrorPdu, Error> {
    let (head, rest) = body
        .split_first_chunk::<CACHE_ERROR_FIXED_LEN>()
        .ok_or(Error::Truncated)?;
    let len = usize::from(head[0]) * CACHE_ERROR_INFO_LEN;
    if rest.len() < len {
        return Err(Error::Truncated);
    }
    if rest.len() > len {
        return Err(Error::Invalid("octets after the cache error blocks"));
    }
    Ok(ClientErrorPdu::BitmapCache(
        rest.chunks_exact(CACHE_ERROR_INFO_LEN)
            .map(|e| BitmapCacheErrorInfo {
                cache_id: e[0],
                flags: e[1],
                new_num_entries: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            })
            .collect(),
    ))
}

/// The stateful decoder: the last value of every field of every primary order, the last primary
/// order type and the last bounding rectangle (MS-RDPEGDI 3.2.1.1).
#[derive(Debug, Clone)]
pub struct OrderDecoder {
    last_type: u8,
    bounds: Bounds,
    dst_blt: DstBlt,
    multi_dst_blt: MultiDstBlt,
    pat_blt: PatBlt,
    multi_pat_blt: MultiPatBlt,
    opaque_rect: OpaqueRect,
    multi_opaque_rect: MultiOpaqueRect,
    scr_blt: ScrBlt,
    multi_scr_blt: MultiScrBlt,
    mem_blt: MemBlt,
    mem3_blt: Mem3Blt,
    line_to: LineTo,
    save_bitmap: SaveBitmap,
    glyph_index: GlyphIndex,
    fast_index: FastText,
    fast_glyph: FastText,
    polygon_sc: PolygonSc,
    polygon_cb: PolygonCb,
    polyline: Polyline,
    ellipse_sc: EllipseSc,
    ellipse_cb: EllipseCb,
    draw_nine_grid: DrawNineGrid,
    multi_draw_nine_grid: MultiDrawNineGrid,
}

impl Default for OrderDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OrderDecoder {
    /// A decoder in the initial state: order type `PatBlt`, zero bounds, all fields zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_type: primary_type::PATBLT,
            bounds: Bounds::default(),
            dst_blt: DstBlt::default(),
            multi_dst_blt: MultiDstBlt::default(),
            pat_blt: PatBlt::default(),
            multi_pat_blt: MultiPatBlt::default(),
            opaque_rect: OpaqueRect::default(),
            multi_opaque_rect: MultiOpaqueRect::default(),
            scr_blt: ScrBlt::default(),
            multi_scr_blt: MultiScrBlt::default(),
            mem_blt: MemBlt::default(),
            mem3_blt: Mem3Blt::default(),
            line_to: LineTo::default(),
            save_bitmap: SaveBitmap::default(),
            glyph_index: GlyphIndex::default(),
            fast_index: FastText::default(),
            fast_glyph: FastText::default(),
            polygon_sc: PolygonSc::default(),
            polygon_cb: PolygonCb::default(),
            polyline: Polyline::default(),
            ellipse_sc: EllipseSc::default(),
            ellipse_cb: EllipseCb::default(),
            draw_nine_grid: DrawNineGrid::default(),
            multi_draw_nine_grid: MultiDrawNineGrid::default(),
        }
    }

    /// The bounding rectangle currently in force.
    #[must_use]
    pub fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// The `orderType` the next order uses when it does not carry `TS_TYPE_CHANGE`.
    #[must_use]
    pub fn last_order_type(&self) -> u8 {
        self.last_type
    }

    /// Decodes a slow-path `TS_UPDATE_ORDERS_PDU_DATA` from `updateType`; the Share Data Header
    /// is the caller's. The orders must fill the input exactly.
    pub fn decode_slow_path_update(&mut self, input: &[u8]) -> Result<Vec<Order>, Error> {
        let mut r = Reader::new(input);
        if r.u16()? != UPDATETYPE_ORDERS {
            return Err(Error::Invalid("orders update type"));
        }
        let _pad_a = r.u16()?;
        let n = usize::from(r.u16()?);
        let _pad_b = r.u16()?;
        self.decode_orders(n, r.buf)
    }

    /// Decodes the body of a fast-path `TS_FP_UPDATE_ORDERS` from `numberOrders`; the update
    /// header, compression flags and size are the caller's.
    pub fn decode_fast_path_update(&mut self, input: &[u8]) -> Result<Vec<Order>, Error> {
        let mut r = Reader::new(input);
        let n = usize::from(r.u16()?);
        self.decode_orders(n, r.buf)
    }

    fn decode_orders(&mut self, n: usize, mut data: &[u8]) -> Result<Vec<Order>, Error> {
        // Every order is at least one octet, so a larger count cannot be honest.
        if n > data.len() {
            return Err(Error::Invalid("order count exceeds data"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let (o, used) = self.decode_order(data)?;
            out.push(o);
            data = &data[used..];
        }
        if !data.is_empty() {
            return Err(Error::Invalid("trailing octets after orders"));
        }
        Ok(out)
    }

    /// Decodes one `DRAWING_ORDER` from the start of `input`; returns it and the octets used.
    pub fn decode_order(&mut self, input: &[u8]) -> Result<(Order, usize), Error> {
        let ctrl = *input.first().ok_or(Error::Truncated)?;
        match ctrl & (TS_STANDARD | TS_SECONDARY) {
            TS_STANDARD => self.decode_primary(input),
            3 => decode_secondary(input),
            // MS-RDPEDC 1.3.2: the composition orders are alternate secondary orders of
            // `TS_ALTSEC_COMPDESK_FIRST`; `rdpedc::Order::decode` reads from the header byte.
            TS_SECONDARY if ctrl >> 2 == altsec_type::COMPDESK_FIRST => {
                crate::rdpedc::Order::decode(input).map(|(o, n)| (Order::CompDesk(o), n))
            }
            // MS-RDPERP 2.2.1.3: the windowing orders are alternate secondary orders of `TS_ALTSEC_WINDOW`.
            TS_SECONDARY if ctrl >> 2 == altsec_type::WINDOW => {
                crate::rail::WindowOrder::decode(input).map(|(o, n)| (Order::Window(o), n))
            }
            TS_SECONDARY => decode_altsec(ctrl >> 2, &input[1..]).map(|(o, n)| (o, n + 1)),
            _ => Err(Error::Invalid("drawing order class")),
        }
    }

    fn decode_primary(&mut self, input: &[u8]) -> Result<(Order, usize), Error> {
        use primary_type as t;
        let mut r = Reader::new(input);
        let ctrl = r.u8()?;
        if ctrl & TS_TYPE_CHANGE != 0 {
            self.last_type = r.u8()?;
        }
        let ty = self.last_type;
        let n = field_count(ty).ok_or(Error::Unsupported("primary order type"))?;
        let flag_bytes = ((n + 8) / 8) as usize;
        let zero = usize::from(ctrl >> 6);
        if zero > flag_bytes {
            return Err(Error::Invalid("zero field byte count"));
        }
        let mut flags = 0u32;
        for (i, b) in r.take(flag_bytes - zero)?.iter().enumerate() {
            flags |= u32::from(*b) << (8 * i);
        }
        // Bit n (the "+ 1" of the size formula) and above name no field; they are ignored.
        flags &= (1u32 << n) - 1;

        let mut bounds = None;
        if ctrl & TS_BOUNDS != 0 {
            if ctrl & TS_ZERO_BOUNDS_DELTAS == 0 {
                let d = r.u8()?;
                let b = &mut self.bounds;
                for (abs, delta, v) in [
                    (0x01, 0x10, &mut b.left),
                    (0x02, 0x20, &mut b.top),
                    (0x04, 0x40, &mut b.right),
                    (0x08, 0x80, &mut b.bottom),
                ] {
                    if d & delta != 0 {
                        *v = v.wrapping_add(i16::from(r.u8()? as i8));
                    } else if d & abs != 0 {
                        *v = r.i16()?;
                    }
                }
            }
            bounds = Some(self.bounds);
        }

        let mut f = Fields {
            r: &mut r,
            flags,
            delta: ctrl & TS_DELTA_COORDINATES != 0,
        };
        let order = match ty {
            t::DSTBLT => {
                self.dst_blt.read(&mut f)?;
                PrimaryOrder::DstBlt(self.dst_blt.clone())
            }
            t::MULTIDSTBLT => {
                self.multi_dst_blt.read(&mut f)?;
                PrimaryOrder::MultiDstBlt(self.multi_dst_blt.clone())
            }
            t::PATBLT => {
                self.pat_blt.read(&mut f)?;
                PrimaryOrder::PatBlt(self.pat_blt.clone())
            }
            t::MULTIPATBLT => {
                self.multi_pat_blt.read(&mut f)?;
                PrimaryOrder::MultiPatBlt(self.multi_pat_blt.clone())
            }
            t::OPAQUERECT => {
                self.opaque_rect.read(&mut f)?;
                PrimaryOrder::OpaqueRect(self.opaque_rect.clone())
            }
            t::MULTIOPAQUERECT => {
                self.multi_opaque_rect.read(&mut f)?;
                PrimaryOrder::MultiOpaqueRect(self.multi_opaque_rect.clone())
            }
            t::SCRBLT => {
                self.scr_blt.read(&mut f)?;
                PrimaryOrder::ScrBlt(self.scr_blt.clone())
            }
            t::MULTISCRBLT => {
                self.multi_scr_blt.read(&mut f)?;
                PrimaryOrder::MultiScrBlt(self.multi_scr_blt.clone())
            }
            t::MEMBLT => {
                self.mem_blt.read(&mut f)?;
                PrimaryOrder::MemBlt(self.mem_blt.clone())
            }
            t::MEM3BLT => {
                self.mem3_blt.read(&mut f)?;
                PrimaryOrder::Mem3Blt(self.mem3_blt.clone())
            }
            t::LINETO => {
                self.line_to.read(&mut f)?;
                PrimaryOrder::LineTo(self.line_to.clone())
            }
            t::SAVEBITMAP => {
                self.save_bitmap.read(&mut f)?;
                PrimaryOrder::SaveBitmap(self.save_bitmap.clone())
            }
            t::INDEX => {
                self.glyph_index.read(&mut f)?;
                PrimaryOrder::GlyphIndex(self.glyph_index.clone())
            }
            t::FAST_INDEX => {
                self.fast_index.read(&mut f)?;
                PrimaryOrder::FastIndex(self.fast_index.clone())
            }
            t::FAST_GLYPH => {
                self.fast_glyph.read(&mut f)?;
                PrimaryOrder::FastGlyph(self.fast_glyph.clone())
            }
            t::POLYGON_SC => {
                self.polygon_sc.read(&mut f)?;
                PrimaryOrder::PolygonSc(self.polygon_sc.clone())
            }
            t::POLYGON_CB => {
                self.polygon_cb.read(&mut f)?;
                PrimaryOrder::PolygonCb(self.polygon_cb.clone())
            }
            t::POLYLINE => {
                self.polyline.read(&mut f)?;
                PrimaryOrder::Polyline(self.polyline.clone())
            }
            t::ELLIPSE_SC => {
                self.ellipse_sc.read(&mut f)?;
                PrimaryOrder::EllipseSc(self.ellipse_sc.clone())
            }
            t::ELLIPSE_CB => {
                self.ellipse_cb.read(&mut f)?;
                PrimaryOrder::EllipseCb(self.ellipse_cb.clone())
            }
            t::DRAWNINEGRID => {
                self.draw_nine_grid.read(&mut f)?;
                PrimaryOrder::DrawNineGrid(self.draw_nine_grid.clone())
            }
            t::MULTI_DRAWNINEGRID => {
                self.multi_draw_nine_grid.read(&mut f)?;
                PrimaryOrder::MultiDrawNineGrid(self.multi_draw_nine_grid.clone())
            }
            _ => return Err(Error::Unsupported("primary order type")),
        };
        Ok((
            Order::Primary { bounds, order },
            input.len() - r.remaining(),
        ))
    }
}

fn decode_secondary(input: &[u8]) -> Result<(Order, usize), Error> {
    use secondary_type as s;
    if input.len() < 6 {
        return Err(Error::Truncated);
    }
    // orderLength is a signed 16-bit count that is 13 less than the whole order.
    let total = i32::from(i16::from_le_bytes([input[1], input[2]])) + 13;
    let total = usize::try_from(total)
        .ok()
        .filter(|t| *t >= 6)
        .ok_or(Error::Invalid("secondary order length"))?;
    if total > input.len() {
        return Err(Error::Truncated);
    }
    let extra = u16::from_le_bytes([input[3], input[4]]);
    let ty = input[5];
    let body = &input[6..total];
    let order = match ty {
        s::CACHE_BITMAP_UNCOMPRESSED | s::CACHE_BITMAP_COMPRESSED => {
            decode_cache_bitmap_v1(extra, ty == s::CACHE_BITMAP_COMPRESSED, body)?
        }
        s::CACHE_BITMAP_UNCOMPRESSED_REV2 | s::CACHE_BITMAP_COMPRESSED_REV2 => {
            decode_cache_bitmap_v2(extra, ty == s::CACHE_BITMAP_COMPRESSED_REV2, body)?
        }
        s::CACHE_BITMAP_COMPRESSED_REV3 => decode_cache_bitmap_v3(extra, body)?,
        s::CACHE_COLOR_TABLE => decode_color_table(body)?,
        s::CACHE_GLYPH => decode_cache_glyph(extra, body)?,
        s::CACHE_BRUSH => decode_cache_brush(body)?,
        _ => Order::SecondaryUnknown {
            order_type: ty,
            extra_flags: extra,
            body: body.to_vec(),
        },
    };
    Ok((order, total))
}

// ---------------------------------------------------------------------------------------------
// ROP2, ROP3 and fill mode (MS-RDPEGDI 2.2.2.2.1.1.1.6, .7 and .9)
// ---------------------------------------------------------------------------------------------

/// `ROP2_OPERATION` (2.2.2.2.1.1.1.6): a binary raster operation on the destination (D) and the
/// selected brush or pen (P). The discriminants are the wire values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Rop2 {
    Black = 0x01,
    NotMergePen = 0x02,
    MaskNotPen = 0x03,
    NotCopyPen = 0x04,
    MaskPenNot = 0x05,
    Not = 0x06,
    XorPen = 0x07,
    NotMaskPen = 0x08,
    MaskPen = 0x09,
    NotXorPen = 0x0A,
    Nop = 0x0B,
    MergeNotPen = 0x0C,
    CopyPen = 0x0D,
    MergePenNot = 0x0E,
    MergePen = 0x0F,
    White = 0x10,
}

impl Rop2 {
    /// Every defined value, in wire order.
    pub const ALL: [Rop2; 16] = [
        Rop2::Black,
        Rop2::NotMergePen,
        Rop2::MaskNotPen,
        Rop2::NotCopyPen,
        Rop2::MaskPenNot,
        Rop2::Not,
        Rop2::XorPen,
        Rop2::NotMaskPen,
        Rop2::MaskPen,
        Rop2::NotXorPen,
        Rop2::Nop,
        Rop2::MergeNotPen,
        Rop2::CopyPen,
        Rop2::MergePenNot,
        Rop2::MergePen,
        Rop2::White,
    ];

    /// The typed value of a `rop2Operation` octet; `None` outside 0x01 to 0x10.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        let i = usize::from(v).checked_sub(1)?;
        Self::ALL.get(i).copied()
    }

    /// The wire value.
    #[must_use]
    pub fn value(self) -> u8 {
        self as u8
    }

    /// The specification's constant name, for example `R2_COPYPEN`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Rop2::Black => "R2_BLACK",
            Rop2::NotMergePen => "R2_NOTMERGEPEN",
            Rop2::MaskNotPen => "R2_MASKNOTPEN",
            Rop2::NotCopyPen => "R2_NOTCOPYPEN",
            Rop2::MaskPenNot => "R2_MASKPENNOT",
            Rop2::Not => "R2_NOT",
            Rop2::XorPen => "R2_XORPEN",
            Rop2::NotMaskPen => "R2_NOTMASKPEN",
            Rop2::MaskPen => "R2_MASKPEN",
            Rop2::NotXorPen => "R2_NOTXORPEN",
            Rop2::Nop => "R2_NOP",
            Rop2::MergeNotPen => "R2_MERGENOTPEN",
            Rop2::CopyPen => "R2_COPYPEN",
            Rop2::MergePenNot => "R2_MERGEPENNOT",
            Rop2::MergePen => "R2_MERGEPEN",
            Rop2::White => "R2_WHITE",
        }
    }

    /// The Boolean function in Reverse Polish Notation as the page prints it (`DPx`, `0`, `1`).
    #[must_use]
    pub fn rpn(self) -> &'static str {
        match self {
            Rop2::Black => "0",
            Rop2::NotMergePen => "DPon",
            Rop2::MaskNotPen => "DPna",
            Rop2::NotCopyPen => "Pn",
            Rop2::MaskPenNot => "PDna",
            Rop2::Not => "Dn",
            Rop2::XorPen => "DPx",
            Rop2::NotMaskPen => "DPan",
            Rop2::MaskPen => "DPa",
            Rop2::NotXorPen => "DPxn",
            Rop2::Nop => "D",
            Rop2::MergeNotPen => "DPno",
            Rop2::CopyPen => "P",
            Rop2::MergePenNot => "PDno",
            Rop2::MergePen => "PDo",
            Rop2::White => "1",
        }
    }
}

impl TryFrom<u8> for Rop2 {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self, Error> {
        Self::from_u8(v).ok_or(Error::Invalid("ROP2 operation"))
    }
}

/// `FILL_MODE` (2.2.2.2.1.1.1.9): the polygon containment rule. The discriminants are the wire
/// values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FillMode {
    Alternate = 0x01,
    Winding = 0x02,
}

impl FillMode {
    /// The typed value of a `FillMode` octet; `None` for anything but 0x01 and 0x02.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(FillMode::Alternate),
            0x02 => Some(FillMode::Winding),
            _ => None,
        }
    }

    /// The wire value.
    #[must_use]
    pub fn value(self) -> u8 {
        self as u8
    }

    /// The specification's constant name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            FillMode::Alternate => "ALTERNATE",
            FillMode::Winding => "WINDING",
        }
    }
}

impl TryFrom<u8> for FillMode {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self, Error> {
        Self::from_u8(v).ok_or(Error::Invalid("fill mode"))
    }
}

/// The `FillMode` octet of EllipseSC (2.2.2.2.1.1.2.19), which lists NOFILL 0x00 (the page spells
/// it `NOFILLL`) besides the two values of `FILL_MODE` (2.2.2.2.1.1.1.9). [`FillMode`] stays the
/// two-valued structure of 2.2.2.2.1.1.1.9; this is the order-specific view. EllipseCB points at
/// `FILL_MODE` only, so for it and for the polygons the zero value is not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EllipseFillMode {
    /// A polyline ellipse (not filled) is drawn.
    NoFill = 0x00,
    Alternate = 0x01,
    Winding = 0x02,
}

impl EllipseFillMode {
    /// The typed value of an EllipseSC `FillMode` octet; `None` for anything above 0x02.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(EllipseFillMode::NoFill),
            0x01 => Some(EllipseFillMode::Alternate),
            0x02 => Some(EllipseFillMode::Winding),
            _ => None,
        }
    }

    /// The wire value.
    #[must_use]
    pub fn value(self) -> u8 {
        self as u8
    }

    /// The specification's constant name (`NOFILL` for the page's `NOFILLL`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            EllipseFillMode::NoFill => "NOFILL",
            EllipseFillMode::Alternate => "ALTERNATE",
            EllipseFillMode::Winding => "WINDING",
        }
    }

    /// The `FILL_MODE` value, `None` for NOFILL.
    #[must_use]
    pub fn fill_mode(self) -> Option<FillMode> {
        FillMode::from_u8(self as u8)
    }
}

impl TryFrom<u8> for EllipseFillMode {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self, Error> {
        Self::from_u8(v).ok_or(Error::Invalid("ellipse fill mode"))
    }
}

/// The low 16 bits of the ROP3 code and the RPN of each `rop3Index` (2.2.2.2.1.1.1.7). The high
/// 16 bits of the code are the index itself in the low octet of the high word (the page lists
/// `0x00F00021` for index 0xF0), so the table stores only the low word.
#[rustfmt::skip]
const ROP3_TABLE: [(u16, &str); 256] = [
    (0x0042, "0"), (0x0289, "DPSoon"),
    (0x0C89, "DPSona"), (0x00AA, "PSon"),
    (0x0C88, "SDPona"), (0x00A9, "DPon"),
    (0x0865, "PDSxnon"), (0x02C5, "PDSaon"),
    (0x0F08, "SDPnaa"), (0x0245, "PDSxon"),
    (0x0329, "DPna"), (0x0B2A, "PSDnaon"),
    (0x0324, "SPna"), (0x0B25, "PDSnaon"),
    (0x08A5, "PDSonon"), (0x0001, "Pn"),
    (0x0C85, "PDSona"), (0x00A6, "DSon"),
    (0x0868, "SDPxnon"), (0x02C8, "SDPaon"),
    (0x0869, "DPSxnon"), (0x02C9, "DPSaon"),
    (0x5CCA, "PSDPSanaxx"), (0x1D54, "SSPxDSxaxn"),
    (0x0D59, "SPxPDxa"), (0x1CC8, "SDPSanaxn"),
    (0x06C5, "PDSPaox"), (0x0768, "SDPSxaxn"),
    (0x06CA, "PSDPaox"), (0x0766, "DSPDxaxn"),
    (0x01A5, "PDSox"), (0x0385, "PDSoan"),
    (0x0F09, "DPSnaa"), (0x0248, "SDPxon"),
    (0x0326, "DSna"), (0x0B24, "SPDnaon"),
    (0x0D55, "SPxDSxa"), (0x1CC5, "PDSPanaxn"),
    (0x06C8, "SDPSaox"), (0x1868, "SDPSxnox"),
    (0x0369, "DPSxa"), (0x16CA, "PSDPSaoxxn"),
    (0x0CC9, "DPSana"), (0x1D58, "SSPxPDxaxn"),
    (0x0784, "SPDSoax"), (0x060A, "PSDnox"),
    (0x064A, "PSDPxox"), (0x0E2A, "PSDnoan"),
    (0x032A, "PSna"), (0x0B28, "SDPnaon"),
    (0x0688, "SDPSoox"), (0x0008, "Sn"),
    (0x06C4, "SPDSaox"), (0x1864, "SPDSxnox"),
    (0x01A8, "SDPox"), (0x0388, "SDPoan"),
    (0x078A, "PSDPoax"), (0x0604, "SPDnox"),
    (0x0644, "SPDSxox"), (0x0E24, "SPDnoan"),
    (0x004A, "PSx"), (0x18A4, "SPDSonox"),
    (0x1B24, "SPDSnaox"), (0x00EA, "PSan"),
    (0x0F0A, "PSDnaa"), (0x0249, "DPSxon"),
    (0x0D5D, "SDxPDxa"), (0x1CC4, "SPDSanaxn"),
    (0x0328, "SDna"), (0x0B29, "DPSnaon"),
    (0x06C6, "DSPDaox"), (0x076A, "PSDPxaxn"),
    (0x0368, "SDPxa"), (0x16C5, "PDSPDaoxxn"),
    (0x0789, "DPSDoax"), (0x0605, "PDSnox"),
    (0x0CC8, "SDPana"), (0x1954, "SSPxDSxoxn"),
    (0x0645, "PDSPxox"), (0x0E25, "PDSnoan"),
    (0x0325, "PDna"), (0x0B26, "DSPnaon"),
    (0x06C9, "DPSDaox"), (0x0764, "SPDSxaxn"),
    (0x08A9, "DPSonon"), (0x0009, "Dn"),
    (0x01A9, "DPSox"), (0x0389, "DPSoan"),
    (0x0785, "PDSPoax"), (0x0609, "DPSnox"),
    (0x0049, "DPx"), (0x18A9, "DPSDonox"),
    (0x0649, "DPSDxox"), (0x0E29, "DPSnoan"),
    (0x1B29, "DPSDnaox"), (0x00E9, "DPan"),
    (0x0365, "PDSxa"), (0x16C6, "DSPDSaoxxn"),
    (0x0786, "DSPDoax"), (0x0608, "SDPnox"),
    (0x0788, "SDPSoax"), (0x0606, "DSPnox"),
    (0x0046, "DSx"), (0x18A8, "SDPSonox"),
    (0x58A6, "DSPDSonoxxn"), (0x0145, "PDSxxn"),
    (0x01E9, "DPSax"), (0x178A, "PSDPSoaxxn"),
    (0x01E8, "SDPax"), (0x1785, "PDSPDoaxxn"),
    (0x1E28, "SDPSnoax"), (0x0C65, "PDSxnan"),
    (0x0CC5, "PDSana"), (0x1D5C, "SSDxPDxaxn"),
    (0x0648, "SDPSxox"), (0x0E28, "SDPnoan"),
    (0x0646, "DSPDxox"), (0x0E26, "DSPnoan"),
    (0x1B28, "SDPSnaox"), (0x00E6, "DSan"),
    (0x01E5, "PDSax"), (0x1786, "DSPDSoaxxn"),
    (0x1E29, "DPSDnoax"), (0x0C68, "SDPxnan"),
    (0x1E24, "SPDSnoax"), (0x0C69, "DPSxnan"),
    (0x0955, "SPxDSxo"), (0x03C9, "DPSaan"),
    (0x03E9, "DPSaa"), (0x0975, "SPxDSxon"),
    (0x0C49, "DPSxna"), (0x1E04, "SPDSnoaxn"),
    (0x0C48, "SDPxna"), (0x1E05, "PDSPnoaxn"),
    (0x17A6, "DSPDSoaxx"), (0x01C5, "PDSaxn"),
    (0x00C6, "DSa"), (0x1B08, "SDPSnaoxn"),
    (0x0E06, "DSPnoa"), (0x0666, "DSPDxoxn"),
    (0x0E08, "SDPnoa"), (0x0668, "SDPSxoxn"),
    (0x1D7C, "SSDxPDxax"), (0x0CE5, "PDSanan"),
    (0x0C45, "PDSxna"), (0x1E08, "SDPSnoaxn"),
    (0x17A9, "DPSDPoaxx"), (0x01C4, "SPDaxn"),
    (0x17AA, "PSDPSoaxx"), (0x01C9, "DPSaxn"),
    (0x0169, "DPSxx"), (0x588A, "PSDPSonoxx"),
    (0x1888, "SDPSonoxn"), (0x0066, "DSxn"),
    (0x0709, "DPSnax"), (0x07A8, "SDPSoaxn"),
    (0x0704, "SPDnax"), (0x07A6, "DSPDoaxn"),
    (0x16E6, "DSPDSaoxx"), (0x0345, "PDSxan"),
    (0x00C9, "DPa"), (0x1B05, "PDSPnaoxn"),
    (0x0E09, "DPSnoa"), (0x0669, "DPSDxoxn"),
    (0x1885, "PDSPonoxn"), (0x0065, "PDxn"),
    (0x0706, "DSPnax"), (0x07A5, "PDSPoaxn"),
    (0x03A9, "DPSoa"), (0x0189, "DPSoxn"),
    (0x0029, "D"), (0x0889, "DPSono"),
    (0x0744, "SPDSxax"), (0x06E9, "DPSDaoxn"),
    (0x0B06, "DSPnao"), (0x0229, "DPno"),
    (0x0E05, "PDSnoa"), (0x0665, "PDSPxoxn"),
    (0x1974, "SSPxDSxox"), (0x0CE8, "SDPanan"),
    (0x070A, "PSDnax"), (0x07A9, "DPSDoaxn"),
    (0x16E9, "DPSDPaoxx"), (0x0348, "SDPxan"),
    (0x074A, "PSDPxax"), (0x06E6, "DSPDaoxn"),
    (0x0B09, "DPSnao"), (0x0226, "DSno"),
    (0x1CE4, "SPDSanax"), (0x0D7D, "SDxPDxan"),
    (0x0269, "DPSxo"), (0x08C9, "DPSano"),
    (0x00CA, "PSa"), (0x1B04, "SPDSnaoxn"),
    (0x1884, "SPDSonoxn"), (0x006A, "PSxn"),
    (0x0E04, "SPDnoa"), (0x0664, "SPDSxoxn"),
    (0x0708, "SDPnax"), (0x07AA, "PSDPoaxn"),
    (0x03A8, "SDPoa"), (0x0184, "SPDoxn"),
    (0x0749, "DPSDxax"), (0x06E4, "SPDSaoxn"),
    (0x0020, "S"), (0x0888, "SDPono"),
    (0x0B08, "SDPnao"), (0x0224, "SPno"),
    (0x0E0A, "PSDnoa"), (0x066A, "PSDPxoxn"),
    (0x0705, "PDSnax"), (0x07A4, "SPDSoaxn"),
    (0x1D78, "SSPxPDxax"), (0x0CE9, "DPSanan"),
    (0x16EA, "PSDPSaoxx"), (0x0349, "DPSxan"),
    (0x0745, "PDSPxax"), (0x06E8, "SDPSaoxn"),
    (0x1CE9, "DPSDanax"), (0x0D75, "SPxDSxan"),
    (0x0B04, "SPDnao"), (0x0228, "SDno"),
    (0x0268, "SDPxo"), (0x08C8, "SDPano"),
    (0x03A5, "PDSoa"), (0x0185, "PDSoxn"),
    (0x0746, "DSPDxax"), (0x06EA, "PSDPaoxn"),
    (0x0748, "SDPSxax"), (0x06E5, "PDSPaoxn"),
    (0x1CE8, "SDPSanax"), (0x0D79, "SPxPDxan"),
    (0x1D74, "SSPxDSxax"), (0x5CE6, "DSPDSanaxxn"),
    (0x02E9, "DPSao"), (0x0849, "DPSxno"),
    (0x02E8, "SDPao"), (0x0848, "SDPxno"),
    (0x0086, "DSo"), (0x0A08, "SDPnoo"),
    (0x0021, "P"), (0x0885, "PDSono"),
    (0x0B05, "PDSnao"), (0x022A, "PSno"),
    (0x0B0A, "PSDnao"), (0x0225, "PDno"),
    (0x0265, "PDSxo"), (0x08C5, "PDSano"),
    (0x02E5, "PDSao"), (0x0845, "PDSxno"),
    (0x0089, "DPo"), (0x0A09, "DPSnoo"),
    (0x008A, "PSo"), (0x0A0A, "PSDnoo"),
    (0x02A9, "DPSoo"), (0x0062, "1"),
];

/// The `ROP3_OPERATION_INDEX` table of MS-RDPEGDI 2.2.2.2.1.1.1.7: every octet is a valid index.
pub mod rop3 {
    use super::ROP3_TABLE;

    /// The 32-bit raster-operation code the page lists for `index` (for example `0x00CC0020`
    /// for `0xCC`).
    #[must_use]
    pub fn code(index: u8) -> u32 {
        (u32::from(index) << 16) | u32::from(ROP3_TABLE[usize::from(index)].0)
    }

    /// The Boolean function in Reverse Polish Notation (`D` destination, `P` pattern, `S` source,
    /// `a` AND, `o` OR, `x` XOR, `n` NOT; `0` and `1` for the constant functions).
    #[must_use]
    pub fn rpn(index: u8) -> &'static str {
        ROP3_TABLE[usize::from(index)].1
    }

    /// The index whose listed code is `code`, if any.
    #[must_use]
    pub fn index_of_code(code: u32) -> Option<u8> {
        let index = u8::try_from((code >> 16) & 0xFFFF).ok()?;
        (self::code(index) == code).then_some(index)
    }

    /// The GDI name the page prints in parentheses after the code (`SRCCOPY`, `PATCOPY`, ...),
    /// for the fifteen indices that have one.
    #[must_use]
    pub fn name(index: u8) -> Option<&'static str> {
        Some(match index {
            0x00 => "BLACKNESS",
            0x11 => "NOTSRCERASE",
            0x33 => "NOTSRCCOPY",
            0x44 => "SRCERASE",
            0x55 => "DSTINVERT",
            0x5A => "PATINVERT",
            0x66 => "SRCINVERT",
            0x88 => "SRCAND",
            0xBB => "MERGEPAINT",
            0xC0 => "MERGECOPY",
            0xCC => "SRCCOPY",
            0xEE => "SRCPAINT",
            0xF0 => "PATCOPY",
            0xFB => "PATPAINT",
            0xFF => "WHITENESS",
            _ => return None,
        })
    }

    /// The index of a GDI name from [`name`].
    #[must_use]
    pub fn index_of_name(name: &str) -> Option<u8> {
        (0..=u8::MAX).find(|i| self::name(*i) == Some(name))
    }

    /// Whether the result of `index` depends on the destination bits (Rec. ITU-T T.128 (06/2008)
    /// 8.16.20 gives the test on the code's bit pairs).
    #[must_use]
    pub fn depends_on_destination(index: u8) -> bool {
        (index >> 1) & 0x55 != index & 0x55
    }

    /// Whether the result of `index` depends on the source bits.
    #[must_use]
    pub fn depends_on_source(index: u8) -> bool {
        (index >> 2) & 0x33 != index & 0x33
    }

    /// Whether the result of `index` depends on the pattern (brush) bits.
    #[must_use]
    pub fn depends_on_pattern(index: u8) -> bool {
        index >> 4 != index & 0x0F
    }

    /// Applies `index` to whole words, bit by bit: the result bit is bit `4P + 2S + D` of the
    /// index. Equal to [`eval`] on every octet, without parsing the RPN.
    #[must_use]
    pub fn apply(index: u8, d: u32, p: u32, s: u32) -> u32 {
        let mut out = 0;
        for k in 0..8u8 {
            if (index >> k) & 1 != 0 {
                out |= (if k & 4 != 0 { p } else { !p })
                    & (if k & 2 != 0 { s } else { !s })
                    & (if k & 1 != 0 { d } else { !d });
            }
        }
        out
    }

    /// Evaluates the RPN of `index` on the three operand bit patterns, bitwise. The 8-bit truth
    /// table with D = 0xAA, P = 0xF0, S = 0xCC is the index itself.
    #[must_use]
    pub fn eval(index: u8, d: u8, p: u8, s: u8) -> u8 {
        let rpn = rpn(index);
        if rpn == "0" {
            return 0;
        }
        if rpn == "1" {
            return 0xFF;
        }
        let mut stack = [0u8; 16];
        let mut sp = 0usize;
        for c in rpn.bytes() {
            match c {
                b'D' | b'P' | b'S' => {
                    stack[sp] = match c {
                        b'D' => d,
                        b'P' => p,
                        _ => s,
                    };
                    sp += 1;
                }
                b'n' => stack[sp - 1] = !stack[sp - 1],
                _ => {
                    let b = stack[sp - 1];
                    let a = stack[sp - 2];
                    sp -= 1;
                    stack[sp - 1] = match c {
                        b'a' => a & b,
                        b'o' => a | b,
                        _ => a ^ b,
                    };
                }
            }
        }
        stack[0]
    }
}

// ---------------------------------------------------------------------------------------------
// Order Capability Set mapping (MS-RDPBCGR 2.2.7.1.3)
// ---------------------------------------------------------------------------------------------

/// `orderFlags` bits of the Order Capability Set (MS-RDPBCGR 2.2.7.1.3).
pub mod order_flags {
    pub const NEGOTIATEORDERSUPPORT: u16 = 0x0002;
    pub const ZEROBOUNDSDELTASSUPPORT: u16 = 0x0008;
    pub const COLORINDEXSUPPORT: u16 = 0x0020;
    pub const SOLIDPATTERNBRUSHONLY: u16 = 0x0040;
    pub const ORDERFLAGS_EXTRA_FLAGS: u16 = 0x0080;
    /// `orderSupportExFlags`: `ORDERFLAGS_EX_CACHE_BITMAP_REV3_SUPPORT`.
    pub const EX_CACHE_BITMAP_REV3_SUPPORT: u16 = 0x0002;
    /// `orderSupportExFlags`: `ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT`.
    pub const EX_ALTSEC_FRAME_MARKER_SUPPORT: u16 = 0x0004;
}

/// Negotiation indices (`TS_NEG_*_INDEX`) of the `orderSupport` array. They differ from the
/// encoding order numbers for OpaqueRect (1, shared with PatBlt), MemBlt, Mem3Blt, LineTo and
/// MultiDrawNineGrid.
pub mod neg_index {
    pub const DSTBLT: u8 = 0x00;
    pub const PATBLT: u8 = 0x01;
    pub const SCRBLT: u8 = 0x02;
    pub const MEMBLT: u8 = 0x03;
    pub const MEM3BLT: u8 = 0x04;
    pub const DRAWNINEGRID: u8 = 0x07;
    pub const LINETO: u8 = 0x08;
    pub const MULTI_DRAWNINEGRID: u8 = 0x09;
    pub const SAVEBITMAP: u8 = 0x0B;
    pub const MULTIDSTBLT: u8 = 0x0F;
    pub const MULTIPATBLT: u8 = 0x10;
    pub const MULTISCRBLT: u8 = 0x11;
    pub const MULTIOPAQUERECT: u8 = 0x12;
    pub const FAST_INDEX: u8 = 0x13;
    pub const POLYGON_SC: u8 = 0x14;
    pub const POLYGON_CB: u8 = 0x15;
    pub const POLYLINE: u8 = 0x16;
    pub const FAST_GLYPH: u8 = 0x18;
    pub const ELLIPSE_SC: u8 = 0x19;
    pub const ELLIPSE_CB: u8 = 0x1A;
    pub const INDEX: u8 = 0x1B;
}

/// The negotiation index (position in `orderSupport`) of a primary order type, from the
/// "Negotiation order number" line of each order's page; `None` for an unknown type.
#[must_use]
pub fn negotiation_index(order_type: u8) -> Option<u8> {
    use primary_type as t;
    Some(match order_type {
        t::DSTBLT => neg_index::DSTBLT,
        t::PATBLT | t::OPAQUERECT => neg_index::PATBLT,
        t::SCRBLT => neg_index::SCRBLT,
        t::MEMBLT => neg_index::MEMBLT,
        t::MEM3BLT => neg_index::MEM3BLT,
        t::DRAWNINEGRID => neg_index::DRAWNINEGRID,
        t::LINETO => neg_index::LINETO,
        t::MULTI_DRAWNINEGRID => neg_index::MULTI_DRAWNINEGRID,
        t::SAVEBITMAP => neg_index::SAVEBITMAP,
        t::MULTIDSTBLT => neg_index::MULTIDSTBLT,
        t::MULTIPATBLT => neg_index::MULTIPATBLT,
        t::MULTISCRBLT => neg_index::MULTISCRBLT,
        t::MULTIOPAQUERECT => neg_index::MULTIOPAQUERECT,
        t::FAST_INDEX => neg_index::FAST_INDEX,
        t::POLYGON_SC => neg_index::POLYGON_SC,
        t::POLYGON_CB => neg_index::POLYGON_CB,
        t::POLYLINE => neg_index::POLYLINE,
        t::FAST_GLYPH => neg_index::FAST_GLYPH,
        t::ELLIPSE_SC => neg_index::ELLIPSE_SC,
        t::ELLIPSE_CB => neg_index::ELLIPSE_CB,
        t::INDEX => neg_index::INDEX,
        _ => return None,
    })
}

/// The other index of a pair that the Order Capability Set table (MS-RDPBCGR 2.2.7.1.3) lists
/// for both orders: 0x14 and 0x15 (PolygonSC, PolygonCB), 0x19 and 0x1A (EllipseSC, EllipseCB).
#[must_use]
pub fn paired_negotiation_index(index: u8) -> Option<u8> {
    match index {
        neg_index::POLYGON_SC => Some(neg_index::POLYGON_CB),
        neg_index::POLYGON_CB => Some(neg_index::POLYGON_SC),
        neg_index::ELLIPSE_SC => Some(neg_index::ELLIPSE_CB),
        neg_index::ELLIPSE_CB => Some(neg_index::ELLIPSE_SC),
        _ => None,
    }
}

/// Whether an order is allowed by the Order Capability Set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    Allowed,
    Denied,
    /// The order is not governed by the Order Capability Set's `orderSupport` or
    /// `orderSupportExFlags` (cache orders and most alternate secondary orders are negotiated
    /// by other capability sets).
    NotNegotiatedHere,
}

/// The primary-order permissions of an Order Capability Set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderSupport {
    order_flags: u16,
    order_support: [u8; crate::caps::ORDER_SUPPORT_LEN],
    order_support_ex_flags: u16,
}

impl OrderSupport {
    /// Takes the three fields from a parsed capability set.
    #[must_use]
    pub fn from_caps(c: &crate::caps::Order) -> Self {
        Self {
            order_flags: c.order_flags,
            order_support: c.order_support,
            order_support_ex_flags: c.order_support_ex_flags,
        }
    }

    /// Builds the permissions from the raw fields.
    #[must_use]
    pub fn from_raw(
        order_flags: u16,
        order_support: [u8; crate::caps::ORDER_SUPPORT_LEN],
        order_support_ex_flags: u16,
    ) -> Self {
        Self {
            order_flags,
            order_support,
            order_support_ex_flags,
        }
    }

    /// Whether `ZEROBOUNDSDELTASSUPPORT` is set.
    #[must_use]
    pub fn zero_bounds_deltas(&self) -> bool {
        self.order_flags & order_flags::ZEROBOUNDSDELTASSUPPORT != 0
    }

    /// Whether `COLORINDEXSUPPORT` is set.
    #[must_use]
    pub fn color_index(&self) -> bool {
        self.order_flags & order_flags::COLORINDEXSUPPORT != 0
    }

    /// Whether `SOLIDPATTERNBRUSHONLY` is set.
    #[must_use]
    pub fn solid_pattern_brush_only(&self) -> bool {
        self.order_flags & order_flags::SOLIDPATTERNBRUSHONLY != 0
    }

    /// Whether the byte at a negotiation index is 0x01, the value the page requires for a
    /// supported order.
    #[must_use]
    pub fn index_set(&self, index: u8) -> bool {
        self.order_support.get(usize::from(index)) == Some(&1)
    }

    /// Whether the primary order type (an `orderType`, not a negotiation index) is allowed;
    /// `None` for a type this module does not know.
    ///
    /// The table of MS-RDPBCGR 2.2.7.1.3 lists PolygonSC and PolygonCB at both 0x14 and 0x15,
    /// and EllipseSC and EllipseCB at both 0x19 and 0x1A, each row naming the pair. Each
    /// order's own page gives only its own index as its negotiation number. The table is read
    /// as the wider rule: a byte set at either index of a pair allows both orders of the pair,
    /// so a peer that sets only one of the two is not refused the other order. This is a reading
    /// of an inconsistency between two pages, not a stated rule.
    #[must_use]
    pub fn primary_type_allowed(&self, order_type: u8) -> Option<bool> {
        negotiation_index(order_type).map(|i| {
            self.index_set(i) || paired_negotiation_index(i).is_some_and(|j| self.index_set(j))
        })
    }

    /// Whether a decoded primary order is allowed.
    #[must_use]
    pub fn primary_allowed(&self, order: &PrimaryOrder) -> bool {
        self.primary_type_allowed(order.order_type()) == Some(true)
    }

    /// Whether the extended flags are valid (`ORDERFLAGS_EXTRA_FLAGS`) and `flag` is set in them.
    #[must_use]
    pub fn ex_flag(&self, flag: u16) -> bool {
        self.order_flags & order_flags::ORDERFLAGS_EXTRA_FLAGS != 0
            && self.order_support_ex_flags & flag != 0
    }

    /// Whether an order may be sent: primary orders by `orderSupport`, Cache Bitmap Revision 3
    /// and Frame Marker by `orderSupportExFlags`, everything else is not decided here.
    #[must_use]
    pub fn check(&self, order: &Order) -> Support {
        let gate = |allowed: bool| {
            if allowed {
                Support::Allowed
            } else {
                Support::Denied
            }
        };
        match order {
            Order::Primary { order, .. } => gate(self.primary_allowed(order)),
            Order::CacheBitmapV3(_) => {
                gate(self.ex_flag(order_flags::EX_CACHE_BITMAP_REV3_SUPPORT))
            }
            Order::FrameMarker { .. } => {
                gate(self.ex_flag(order_flags::EX_ALTSEC_FRAME_MARKER_SUPPORT))
            }
            _ => Support::NotNegotiatedHere,
        }
    }
}

impl PrimaryOrder {
    /// The `orderType` of this order.
    #[must_use]
    pub fn order_type(&self) -> u8 {
        use primary_type as t;
        match self {
            PrimaryOrder::DstBlt(_) => t::DSTBLT,
            PrimaryOrder::MultiDstBlt(_) => t::MULTIDSTBLT,
            PrimaryOrder::PatBlt(_) => t::PATBLT,
            PrimaryOrder::MultiPatBlt(_) => t::MULTIPATBLT,
            PrimaryOrder::OpaqueRect(_) => t::OPAQUERECT,
            PrimaryOrder::MultiOpaqueRect(_) => t::MULTIOPAQUERECT,
            PrimaryOrder::ScrBlt(_) => t::SCRBLT,
            PrimaryOrder::MultiScrBlt(_) => t::MULTISCRBLT,
            PrimaryOrder::MemBlt(_) => t::MEMBLT,
            PrimaryOrder::Mem3Blt(_) => t::MEM3BLT,
            PrimaryOrder::LineTo(_) => t::LINETO,
            PrimaryOrder::SaveBitmap(_) => t::SAVEBITMAP,
            PrimaryOrder::GlyphIndex(_) => t::INDEX,
            PrimaryOrder::FastIndex(_) => t::FAST_INDEX,
            PrimaryOrder::FastGlyph(_) => t::FAST_GLYPH,
            PrimaryOrder::PolygonSc(_) => t::POLYGON_SC,
            PrimaryOrder::PolygonCb(_) => t::POLYGON_CB,
            PrimaryOrder::Polyline(_) => t::POLYLINE,
            PrimaryOrder::EllipseSc(_) => t::ELLIPSE_SC,
            PrimaryOrder::EllipseCb(_) => t::ELLIPSE_CB,
            PrimaryOrder::DrawNineGrid(_) => t::DRAWNINEGRID,
            PrimaryOrder::MultiDrawNineGrid(_) => t::MULTI_DRAWNINEGRID,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Typed views of opaque order data
// ---------------------------------------------------------------------------------------------

/// `CBR3_IGNORABLE_FLAG` in the Cache Bitmap Revision 3 `flags` (MS-RDPEGDI 2.2.2.2.1.2.8).
pub const CBR3_IGNORABLE_FLAG: u16 = 0x08;
/// `CBR3_DO_NOT_CACHE`: `cacheIndex` is ignored and the bitmap goes to the last cache entry.
pub const CBR3_DO_NOT_CACHE: u16 = 0x10;
/// `BITMAPCACHE_WAITING_LIST_INDEX`: the `cacheIndex` the page requires with `CBR3_DO_NOT_CACHE`.
pub const BITMAPCACHE_WAITING_LIST_INDEX: u16 = 32767;
/// `EX_COMPRESSED_BITMAP_HEADER_PRESENT` in the extended bitmap data `flags`.
pub const EX_COMPRESSED_BITMAP_HEADER_PRESENT: u8 = 0x01;

/// `TS_COMPRESSED_BITMAP_HEADER_EX` (MS-RDPBCGR 2.2.9.2.1.1.1): 24 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExBitmapDataHeader {
    pub high_unique_id: u32,
    pub low_unique_id: u32,
    pub tm_milliseconds: u64,
    pub tm_seconds: u64,
}

/// `TS_BITMAP_DATA_EX` (MS-RDPBCGR 2.2.9.2.1.1), the `bitmapData` of a Cache Bitmap Revision 3.
///
/// `bitmapDataLength` is derived from `data` on writing. `codec_id` 0 means the data is not
/// encoded; any other value names a client-assigned codec (MS-RDPBCGR 2.2.7.2.10), and the data
/// stays opaque here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedBitmapData {
    pub bpp: u8,
    /// Only bit 0 (`EX_COMPRESSED_BITMAP_HEADER_PRESENT`) is defined; it is derived from
    /// `header` on writing.
    pub flags: u8,
    /// The `reserved` octet (the page says it MUST be zero; the 4.2.7 dump labels the two
    /// octets after `bpp` `reserved1` and `reserved2`).
    pub reserved: u8,
    pub codec_id: u8,
    pub width: u16,
    pub height: u16,
    pub header: Option<ExBitmapDataHeader>,
    pub data: Vec<u8>,
}

impl ExtendedBitmapData {
    /// The fixed part: bpp, flags, reserved, codecID, width, height, bitmapDataLength.
    const FIXED: usize = 12;

    /// Parses the structure; `buf` must be exactly the structure (the length field must agree
    /// with the octets left).
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let bpp = r.u8()?;
        let flags = r.u8()?;
        let reserved = r.u8()?;
        let codec_id = r.u8()?;
        let width = r.u16()?;
        let height = r.u16()?;
        let len = r.u32()? as usize;
        let header = if flags & EX_COMPRESSED_BITMAP_HEADER_PRESENT != 0 {
            let high_unique_id = r.u32()?;
            let low_unique_id = r.u32()?;
            let ms = r.take(8)?;
            let s = r.take(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(ms);
            let mut b = [0u8; 8];
            b.copy_from_slice(s);
            Some(ExBitmapDataHeader {
                high_unique_id,
                low_unique_id,
                tm_milliseconds: u64::from_le_bytes(a),
                tm_seconds: u64::from_le_bytes(b),
            })
        } else {
            None
        };
        if len != r.remaining() {
            return Err(Error::Invalid("extended bitmap data length"));
        }
        let data = r.take(len)?.to_vec();
        Ok(Self {
            bpp,
            flags,
            reserved,
            codec_id,
            width,
            height,
            header,
            data,
        })
    }

    /// Serialises the structure. Fails when the data does not fit the 32-bit length.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(self.data.len())
            .map_err(|_| Error::Invalid("extended bitmap data too long"))?;
        let flags = if self.header.is_some() {
            self.flags | EX_COMPRESSED_BITMAP_HEADER_PRESENT
        } else {
            self.flags & !EX_COMPRESSED_BITMAP_HEADER_PRESENT
        };
        let mut out = Vec::with_capacity(Self::FIXED + 24 + self.data.len());
        out.extend_from_slice(&[self.bpp, flags, self.reserved, self.codec_id]);
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        if let Some(h) = &self.header {
            out.extend_from_slice(&h.high_unique_id.to_le_bytes());
            out.extend_from_slice(&h.low_unique_id.to_le_bytes());
            out.extend_from_slice(&h.tm_milliseconds.to_le_bytes());
            out.extend_from_slice(&h.tm_seconds.to_le_bytes());
        }
        out.extend_from_slice(&self.data);
        Ok(out)
    }
}

impl CacheBitmapV3 {
    /// The typed `bitmapData`.
    pub fn extended_bitmap_data(&self) -> Result<ExtendedBitmapData, Error> {
        ExtendedBitmapData::parse(&self.bitmap_data)
    }

    /// Whether `CBR3_DO_NOT_CACHE` is set.
    #[must_use]
    pub fn do_not_cache(&self) -> bool {
        self.flags & CBR3_DO_NOT_CACHE != 0
    }

    /// The colour depth named by `bitsPerPixelId` (`CBR23_8BPP` 0x3 to `CBR23_32BPP` 0x6).
    #[must_use]
    pub fn bits_per_pixel(&self) -> Option<u8> {
        match self.bits_per_pixel_id {
            3 => Some(8),
            4 => Some(16),
            5 => Some(24),
            6 => Some(32),
            _ => None,
        }
    }
}

/// `iBitmapFormat` of a Cache Brush order.
pub mod brush_format {
    pub const BMF_1BPP: u8 = 0x01;
    pub const BMF_8BPP: u8 = 0x03;
    /// 15 or 16 bits per pixel.
    pub const BMF_16BPP: u8 = 0x04;
    pub const BMF_24BPP: u8 = 0x05;
    pub const BMF_32BPP: u8 = 0x06;
}

/// `COMPRESSED_COLOR_BRUSH` (2.2.2.2.1.2.7.1): sixteen octets holding 64 two-bit indices
/// (`P1` to `P64`), then four colour entries. The page does not say which bits of an octet hold
/// `P1`, so the indices stay packed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedColorBrush {
    /// The pixel octets, as on the wire.
    pub pixels: [u8; 16],
    /// How many octets each colour entry takes: 1 (8 bpp), 2 (15/16 bpp), 3 (24 bpp) or, from
    /// the `iBytes` value 32 the Cache Brush page gives, 4 (32 bpp).
    pub color_size: usize,
    /// The four entries, each assembled little-endian from its wire octets.
    pub colors: [u32; 4],
}

impl CompressedColorBrush {
    /// The octets one colour entry takes for a Cache Brush `iBitmapFormat`; `None` for 1 bpp and
    /// unknown formats.
    #[must_use]
    pub fn color_size_for(bitmap_format: u8) -> Option<usize> {
        match bitmap_format {
            brush_format::BMF_8BPP => Some(1),
            brush_format::BMF_16BPP => Some(2),
            brush_format::BMF_24BPP => Some(3),
            brush_format::BMF_32BPP => Some(4),
            _ => None,
        }
    }

    /// Parses `brushData` of a Cache Brush with colour format `bitmap_format`; the length must be
    /// 16 plus four entries (the `iBytes` values 20, 24, 28 and 32).
    pub fn parse(bitmap_format: u8, data: &[u8]) -> Result<Self, Error> {
        let color_size = Self::color_size_for(bitmap_format)
            .ok_or(Error::Invalid("compressed brush colour format"))?;
        if data.len() != 16 + 4 * color_size {
            return Err(Error::Invalid("compressed brush length"));
        }
        let mut pixels = [0u8; 16];
        pixels.copy_from_slice(&data[..16]);
        let mut colors = [0u32; 4];
        for (c, chunk) in colors.iter_mut().zip(data[16..].chunks_exact(color_size)) {
            for (i, b) in chunk.iter().enumerate() {
                *c |= u32::from(*b) << (8 * i);
            }
        }
        Ok(Self {
            pixels,
            color_size,
            colors,
        })
    }

    /// The `brushData` octets.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 4 * self.color_size);
        out.extend_from_slice(&self.pixels);
        for c in self.colors {
            out.extend_from_slice(&c.to_le_bytes()[..self.color_size.min(4)]);
        }
        out
    }
}

/// The typed `brushData` of a Cache Brush order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrushData {
    /// 1 bpp: eight octets, one per row, the bottom row first (the page: "the rows are encoded
    /// in reverse order").
    Mono([u8; 8]),
    Compressed(CompressedColorBrush),
    /// More than four colours: the page says the data is copied uncompressed.
    Raw(Vec<u8>),
}

impl BrushData {
    /// For [`BrushData::Mono`]: the pixel at column `x` (0 left) of row `y` (0 top). The 4.2.6
    /// annotation prints octet 0xAA as `1 0 1 0 1 0 1 0`, so column 0 is the most significant
    /// bit.
    #[must_use]
    pub fn mono_pixel(rows: &[u8; 8], x: usize, y: usize) -> bool {
        x < 8 && y < 8 && (rows[7 - y] >> (7 - x)) & 1 == 1
    }
}

impl CacheBrush {
    /// Interprets `brush_data` by `bitmap_format` and the data size.
    pub fn data(&self) -> Result<BrushData, Error> {
        if self.bitmap_format == brush_format::BMF_1BPP {
            let mut rows = [0u8; 8];
            if self.brush_data.len() != 8 {
                return Err(Error::Invalid("mono brush length"));
            }
            rows.copy_from_slice(&self.brush_data);
            return Ok(BrushData::Mono(rows));
        }
        match CompressedColorBrush::color_size_for(self.bitmap_format) {
            Some(size) if self.brush_data.len() == 16 + 4 * size => Ok(BrushData::Compressed(
                CompressedColorBrush::parse(self.bitmap_format, &self.brush_data)?,
            )),
            Some(_) => Ok(BrushData::Raw(self.brush_data.clone())),
            None => Err(Error::Invalid("brush bitmap format")),
        }
    }
}

/// `NINEGRID_BITMAP_INFO::flFlags` (MS-RDPEGDI 2.2.2.2.1.3.4.1).
pub mod dsdng {
    pub const STRETCH: u32 = 0x0000_0001;
    pub const TILE: u32 = 0x0000_0002;
    pub const PERPIXELALPHA: u32 = 0x0000_0004;
    pub const TRANSPARENT: u32 = 0x0000_0008;
    pub const MUSTFLIP: u32 = 0x0000_0010;
    pub const TRUESIZE: u32 = 0x0000_0020;
}

impl CreateNineGridBitmap {
    /// `crTransparent` as `TS_COLORREF`: red, green, blue, then a pad octet (the 4.3.3
    /// annotation labels the four octets in this order).
    #[must_use]
    pub fn transparent_color(&self) -> (u8, u8, u8) {
        let b = self.cr_transparent.to_le_bytes();
        (b[0], b[1], b[2])
    }
}

/// `STREAM_BITMAP_END` in a Stream Bitmap `bitmapFlags`.
pub const STREAM_BITMAP_END: u8 = 0x01;
/// `STREAM_BITMAP_COMPRESSED`.
pub const STREAM_BITMAP_COMPRESSED: u8 = 0x02;
/// `STREAM_BITMAP_REV2`: the bitmap size is a 32-bit field.
pub const STREAM_BITMAP_REV2: u8 = 0x04;
/// `TS_DRAW_NINEGRID_BITMAP_CACHE`, the `bitmapType` the 4.3.4 and 4.3.5 dumps use.
pub const TS_DRAW_NINEGRID_BITMAP_CACHE: u16 = 0x0001;

/// `DRAW_GDIPLUS_CACHE_TYPE` values (MS-RDPEGDI 2.2.2.2.1.3.6.1.1).
pub mod gdip_cache_type {
    pub const GRAPHICS_DATA: u16 = 0x0001;
    pub const OBJECT_BRUSH: u16 = 0x0002;
    pub const OBJECT_PEN: u16 = 0x0003;
    pub const OBJECT_IMAGE: u16 = 0x0004;
    pub const OBJECT_IMAGEATTRIBUTES: u16 = 0x0005;
}

/// `SV_SAVEBITS`: the SaveBitmap `Operation` that saves.
pub const SV_SAVEBITS: u8 = 0x00;
/// `SV_RESTOREBITS`: the SaveBitmap `Operation` that restores.
pub const SV_RESTOREBITS: u8 = 0x01;
/// The width in pixels of the client-side Save Bitmap (the page: 480 x 480).
pub const SAVE_BITMAP_WIDTH: u32 = 480;

/// The area a `width` by `height` rectangle occupies in the Save Bitmap (2.2.2.2.1.1.2.12): each
/// dimension is rounded up to its granularity.
pub fn save_bitmap_area(
    width: u16,
    height: u16,
    x_granularity: u16,
    y_granularity: u16,
) -> Result<u32, Error> {
    if x_granularity == 0 || y_granularity == 0 {
        return Err(Error::Invalid("save bitmap granularity"));
    }
    let round = |v: u16, g: u16| u32::from(v).div_ceil(u32::from(g)) * u32::from(g);
    round(width, x_granularity)
        .checked_mul(round(height, y_granularity))
        .ok_or(Error::Invalid("save bitmap area"))
}

/// The (X, Y) position in the Save Bitmap of a `SavedBitmapPosition` (2.2.2.2.1.1.2.12 and 4.5).
pub fn save_bitmap_position_xy(position: u32, y_granularity: u16) -> Result<(u32, u32), Error> {
    if y_granularity == 0 {
        return Err(Error::Invalid("save bitmap granularity"));
    }
    let g = u32::from(y_granularity);
    let y = (position / (SAVE_BITMAP_WIDTH * g)) * g;
    let x = (position - y * SAVE_BITMAP_WIDTH) / g;
    Ok((x, y))
}

// ---------------------------------------------------------------------------------------------
// Delta-list encoders (the inverse of decode_delta_rects and decode_delta_points)
// ---------------------------------------------------------------------------------------------

/// Appends one packed signed value: one octet for -64 to 63, else two for -16384 to 16383.
fn put_packed_signed(out: &mut Vec<u8>, v: i32) -> Result<(), Error> {
    if (-64..=63).contains(&v) {
        out.push((v & 0x7F) as u8);
    } else if (-16384..=16383).contains(&v) {
        let u = (v & 0x7FFF) as u16;
        out.push(0x80 | (u >> 8) as u8);
        out.push((u & 0xFF) as u8);
    } else {
        return Err(Error::Invalid("delta value out of range"));
    }
    Ok(())
}

/// Encodes rectangles as a `DELTA_RECTS_FIELD`; returns the count and the octets. `left` and
/// `top` are deltas from the previous rectangle (flagged zero when unchanged); `width` and
/// `height` are always written, which every reading of the page accepts.
pub fn encode_delta_rects(rects: &[DeltaRect]) -> Result<(u8, Vec<u8>), Error> {
    if rects.len() > MAX_DELTA_RECTS {
        return Err(Error::Invalid("more than 45 delta rectangles"));
    }
    let mut zero = alloc::vec![0u8; rects.len().div_ceil(2)];
    let mut body = Vec::new();
    let (mut left, mut top) = (0i32, 0i32);
    for (k, r) in rects.iter().enumerate() {
        let mut nib = 0u8;
        let dl = i32::from(r.left) - left;
        let dt = i32::from(r.top) - top;
        if dl == 0 {
            nib |= 0x8;
        } else {
            put_packed_signed(&mut body, dl)?;
        }
        if dt == 0 {
            nib |= 0x4;
        } else {
            put_packed_signed(&mut body, dt)?;
        }
        put_packed_signed(&mut body, i32::from(r.width))?;
        put_packed_signed(&mut body, i32::from(r.height))?;
        zero[k / 2] |= if k % 2 == 0 { nib << 4 } else { nib };
        left = i32::from(r.left);
        top = i32::from(r.top);
    }
    zero.extend_from_slice(&body);
    Ok((rects.len() as u8, zero))
}

/// Encodes absolute points as a `DELTA_PTS_FIELD` starting from `start`; returns the count and
/// the octets. A zero delta is flagged and omitted.
pub fn encode_delta_points(
    start: (i16, i16),
    points: &[(i16, i16)],
) -> Result<(u8, Vec<u8>), Error> {
    let count = u8::try_from(points.len()).map_err(|_| Error::Invalid("too many points"))?;
    let mut zero = alloc::vec![0u8; points.len().div_ceil(4)];
    let mut body = Vec::new();
    let (mut x, mut y) = (i32::from(start.0), i32::from(start.1));
    for (k, p) in points.iter().enumerate() {
        let sh = 2 * (k % 4);
        let (dx, dy) = (i32::from(p.0) - x, i32::from(p.1) - y);
        if dx == 0 {
            zero[k / 4] |= 0x80 >> sh;
        } else {
            put_packed_signed(&mut body, dx)?;
        }
        if dy == 0 {
            zero[k / 4] |= 0x40 >> sh;
        } else {
            put_packed_signed(&mut body, dy)?;
        }
        x = i32::from(p.0);
        y = i32::from(p.1);
    }
    zero.extend_from_slice(&body);
    Ok((count, zero))
}

// ---------------------------------------------------------------------------------------------
// The primary-order encoder
// ---------------------------------------------------------------------------------------------

/// Choices the encoder makes where the wire format offers several encodings of one order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Set `TS_DELTA_COORDINATES` when every Coord field that changed moved by -128 to 127.
    pub delta_coordinates: bool,
    /// Write a bounds component as a one-octet delta when its change fits one (otherwise as an
    /// absolute 16-bit value). The annotated dumps of MS-RDPEGDI 4.1 follow this rule.
    pub delta_bounds: bool,
    /// Set `TS_ZERO_BOUNDS_DELTAS` when the bounds equal the previous ones (needs the peer's
    /// `ZEROBOUNDSDELTASSUPPORT`).
    pub zero_bounds_deltas: bool,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            delta_coordinates: true,
            delta_bounds: true,
            zero_bounds_deltas: true,
        }
    }
}

/// Accumulates the field-flag bits and field octets of one primary order against its history.
struct FieldWriter {
    flags: u32,
    out: Vec<u8>,
    delta: bool,
    /// Every changed Coord moved by an `i8`.
    fit: bool,
    any_coord: bool,
    err: Option<Error>,
}

impl FieldWriter {
    fn new(delta: bool) -> Self {
        Self {
            flags: 0,
            out: Vec::new(),
            delta,
            fit: true,
            any_coord: false,
            err: None,
        }
    }
    fn mark(&mut self, n: u32) {
        self.flags |= 1 << (n - 1);
    }
    fn coord(&mut self, n: u32, prev: i16, new: i16) {
        if new == prev {
            return;
        }
        self.mark(n);
        self.any_coord = true;
        let d = i32::from(new) - i32::from(prev);
        if !(-128..=127).contains(&d) {
            self.fit = false;
        }
        if self.delta {
            self.out.push(d as i8 as u8);
        } else {
            self.out.extend_from_slice(&new.to_le_bytes());
        }
    }
    fn byte(&mut self, n: u32, prev: u8, new: u8) {
        if new != prev {
            self.mark(n);
            self.out.push(new);
        }
    }
    fn sbyte(&mut self, n: u32, prev: i8, new: i8) {
        self.byte(n, prev as u8, new as u8);
    }
    fn word(&mut self, n: u32, prev: u16, new: u16) {
        if new != prev {
            self.mark(n);
            self.out.extend_from_slice(&new.to_le_bytes());
        }
    }
    fn sword(&mut self, n: u32, prev: i16, new: i16) {
        self.word(n, prev as u16, new as u16);
    }
    fn dword(&mut self, n: u32, prev: u32, new: u32) {
        if new != prev {
            self.mark(n);
            self.out.extend_from_slice(&new.to_le_bytes());
        }
    }
    fn color(&mut self, n: u32, prev: Color, new: Color) {
        if new != prev {
            self.mark(n);
            self.out
                .extend_from_slice(&[new.red_or_index, new.green, new.blue]);
        }
    }
    fn brush(&mut self, n: u32, prev: &Brush, new: &Brush) {
        self.sbyte(n, prev.org_x, new.org_x);
        self.sbyte(n + 1, prev.org_y, new.org_y);
        self.byte(n + 2, prev.style, new.style);
        self.byte(n + 3, prev.hatch, new.hatch);
        if new.extra != prev.extra {
            self.mark(n + 4);
            self.out.extend_from_slice(&new.extra);
        }
    }
    fn var1(&mut self, n: u32, prev: &[u8], new: &[u8]) {
        if new != prev {
            match u8::try_from(new.len()) {
                Ok(len) => {
                    self.mark(n);
                    self.out.push(len);
                    self.out.extend_from_slice(new);
                }
                Err(_) => self.err = Some(Error::Invalid("variable field longer than 255")),
            }
        }
    }
    fn var2(&mut self, n: u32, prev: &[u8], new: &[u8]) {
        if new != prev {
            match u16::try_from(new.len()) {
                Ok(len) => {
                    self.mark(n);
                    self.out.extend_from_slice(&len.to_le_bytes());
                    self.out.extend_from_slice(new);
                }
                Err(_) => self.err = Some(Error::Invalid("variable field longer than 65535")),
            }
        }
    }
}

impl DstBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
    }
}

impl MultiDstBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
        w.byte(6, p.delta_entries, self.delta_entries);
        w.var2(7, &p.coded_delta_list, &self.coded_delta_list);
        self.rects().map(|_| ())
    }
}

impl PatBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
        w.color(6, p.back, self.back);
        w.color(7, p.fore, self.fore);
        w.brush(8, &p.brush, &self.brush);
    }
}

impl MultiPatBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
        w.color(6, p.back, self.back);
        w.color(7, p.fore, self.fore);
        w.brush(8, &p.brush, &self.brush);
        w.byte(13, p.delta_entries, self.delta_entries);
        w.var2(14, &p.coded_delta_list, &self.coded_delta_list);
        self.rects().map(|_| ())
    }
}

impl OpaqueRect {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.color.red_or_index, self.color.red_or_index);
        w.byte(6, p.color.green, self.color.green);
        w.byte(7, p.color.blue, self.color.blue);
    }
}

impl MultiOpaqueRect {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.color.red_or_index, self.color.red_or_index);
        w.byte(6, p.color.green, self.color.green);
        w.byte(7, p.color.blue, self.color.blue);
        w.byte(8, p.delta_entries, self.delta_entries);
        w.var2(9, &p.coded_delta_list, &self.coded_delta_list);
        self.rects().map(|_| ())
    }
}

impl ScrBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
        w.coord(6, p.x_src, self.x_src);
        w.coord(7, p.y_src, self.y_src);
    }
}

impl MultiScrBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.width, self.width);
        w.coord(4, p.height, self.height);
        w.byte(5, p.rop, self.rop);
        w.coord(6, p.x_src, self.x_src);
        w.coord(7, p.y_src, self.y_src);
        w.byte(8, p.delta_entries, self.delta_entries);
        w.var2(9, &p.coded_delta_list, &self.coded_delta_list);
        self.rects().map(|_| ())
    }
}

impl MemBlt {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.word(1, p.cache_id, self.cache_id);
        w.coord(2, p.left, self.left);
        w.coord(3, p.top, self.top);
        w.coord(4, p.width, self.width);
        w.coord(5, p.height, self.height);
        w.byte(6, p.rop, self.rop);
        w.coord(7, p.x_src, self.x_src);
        w.coord(8, p.y_src, self.y_src);
        w.word(9, p.cache_index, self.cache_index);
    }
}

impl Mem3Blt {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.word(1, p.cache_id, self.cache_id);
        w.coord(2, p.left, self.left);
        w.coord(3, p.top, self.top);
        w.coord(4, p.width, self.width);
        w.coord(5, p.height, self.height);
        w.byte(6, p.rop, self.rop);
        w.coord(7, p.x_src, self.x_src);
        w.coord(8, p.y_src, self.y_src);
        w.color(9, p.back, self.back);
        w.color(10, p.fore, self.fore);
        w.brush(11, &p.brush, &self.brush);
        w.word(16, p.cache_index, self.cache_index);
    }
}

impl LineTo {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.word(1, p.back_mode, self.back_mode);
        w.coord(2, p.x_start, self.x_start);
        w.coord(3, p.y_start, self.y_start);
        w.coord(4, p.x_end, self.x_end);
        w.coord(5, p.y_end, self.y_end);
        w.color(6, p.back_color, self.back_color);
        w.byte(7, p.rop2, self.rop2);
        w.byte(8, p.pen_style, self.pen_style);
        w.byte(9, p.pen_width, self.pen_width);
        w.color(10, p.pen_color, self.pen_color);
    }
}

impl SaveBitmap {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.dword(1, p.saved_bitmap_position, self.saved_bitmap_position);
        w.coord(2, p.left, self.left);
        w.coord(3, p.top, self.top);
        w.coord(4, p.right, self.right);
        w.coord(5, p.bottom, self.bottom);
        w.byte(6, p.operation, self.operation);
    }
}

impl GlyphIndex {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.byte(1, p.cache_id, self.cache_id);
        w.byte(2, p.fl_accel, self.fl_accel);
        w.byte(3, p.char_inc, self.char_inc);
        w.byte(4, p.op_redundant, self.op_redundant);
        w.color(5, p.back, self.back);
        w.color(6, p.fore, self.fore);
        w.sword(7, p.bk_left, self.bk_left);
        w.sword(8, p.bk_top, self.bk_top);
        w.sword(9, p.bk_right, self.bk_right);
        w.sword(10, p.bk_bottom, self.bk_bottom);
        w.sword(11, p.op_left, self.op_left);
        w.sword(12, p.op_top, self.op_top);
        w.sword(13, p.op_right, self.op_right);
        w.sword(14, p.op_bottom, self.op_bottom);
        w.brush(15, &p.brush, &self.brush);
        w.sword(20, p.x, self.x);
        w.sword(21, p.y, self.y);
        w.var1(22, &p.variable_bytes, &self.variable_bytes);
    }
}

impl FastText {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.byte(1, p.cache_id, self.cache_id);
        w.word(2, p.f_drawing, self.f_drawing);
        w.color(3, p.back, self.back);
        w.color(4, p.fore, self.fore);
        w.coord(5, p.bk_left, self.bk_left);
        w.coord(6, p.bk_top, self.bk_top);
        w.coord(7, p.bk_right, self.bk_right);
        w.coord(8, p.bk_bottom, self.bk_bottom);
        w.coord(9, p.op_left, self.op_left);
        w.coord(10, p.op_top, self.op_top);
        w.coord(11, p.op_right, self.op_right);
        w.coord(12, p.op_bottom, self.op_bottom);
        w.coord(13, p.x, self.x);
        w.coord(14, p.y, self.y);
        w.var1(15, &p.variable_bytes, &self.variable_bytes);
    }
}

impl PolygonSc {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.x_start, self.x_start);
        w.coord(2, p.y_start, self.y_start);
        w.byte(3, p.rop2, self.rop2);
        w.byte(4, p.fill_mode, self.fill_mode);
        w.color(5, p.brush_color, self.brush_color);
        w.byte(6, p.num_delta_entries, self.num_delta_entries);
        w.var1(7, &p.coded_delta_list, &self.coded_delta_list);
        self.points().map(|_| ())
    }
}

impl PolygonCb {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.x_start, self.x_start);
        w.coord(2, p.y_start, self.y_start);
        w.byte(3, p.rop2, self.rop2);
        w.byte(4, p.fill_mode, self.fill_mode);
        w.color(5, p.back, self.back);
        w.color(6, p.fore, self.fore);
        w.brush(7, &p.brush, &self.brush);
        w.byte(12, p.num_delta_entries, self.num_delta_entries);
        w.var1(13, &p.coded_delta_list, &self.coded_delta_list);
        self.points().map(|_| ())
    }
}

impl Polyline {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.x_start, self.x_start);
        w.coord(2, p.y_start, self.y_start);
        w.byte(3, p.rop2, self.rop2);
        w.word(4, p.brush_cache_entry, self.brush_cache_entry);
        w.color(5, p.pen_color, self.pen_color);
        w.byte(6, p.num_delta_entries, self.num_delta_entries);
        w.var1(7, &p.coded_delta_list, &self.coded_delta_list);
        self.points().map(|_| ())
    }
}

impl EllipseSc {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.right, self.right);
        w.coord(4, p.bottom, self.bottom);
        w.byte(5, p.rop2, self.rop2);
        w.byte(6, p.fill_mode, self.fill_mode);
        w.color(7, p.color, self.color);
    }
}

impl EllipseCb {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.left, self.left);
        w.coord(2, p.top, self.top);
        w.coord(3, p.right, self.right);
        w.coord(4, p.bottom, self.bottom);
        w.byte(5, p.rop2, self.rop2);
        w.byte(6, p.fill_mode, self.fill_mode);
        w.color(7, p.back, self.back);
        w.color(8, p.fore, self.fore);
        w.brush(9, &p.brush, &self.brush);
    }
}

impl DrawNineGrid {
    fn write(&self, p: &Self, w: &mut FieldWriter) {
        w.coord(1, p.src_left, self.src_left);
        w.coord(2, p.src_top, self.src_top);
        w.coord(3, p.src_right, self.src_right);
        w.coord(4, p.src_bottom, self.src_bottom);
        w.word(5, p.bitmap_id, self.bitmap_id);
    }
}

impl MultiDrawNineGrid {
    fn write(&self, p: &Self, w: &mut FieldWriter) -> Result<(), Error> {
        w.coord(1, p.src_left, self.src_left);
        w.coord(2, p.src_top, self.src_top);
        w.coord(3, p.src_right, self.src_right);
        w.coord(4, p.src_bottom, self.src_bottom);
        w.word(5, p.bitmap_id, self.bitmap_id);
        w.byte(6, p.delta_entries, self.delta_entries);
        w.var2(7, &p.coded_delta_list, &self.coded_delta_list);
        self.rects().map(|_| ())
    }
}

/// The stateful primary-order encoder: the inverse of [`OrderDecoder`], with the same history
/// (last order type, bounds, and the last value of every field of every type).
///
/// A field is written only when it differs from its previous value, so the field-flag octets
/// are the minimum for the order; trailing zero flag octets are dropped through the two-bit
/// count in the control octet. Orders are given with every field resolved, as the decoder
/// returns them.
#[derive(Debug, Clone)]
pub struct OrderEncoder {
    hist: OrderDecoder,
    options: EncodeOptions,
    support: Option<OrderSupport>,
}

impl Default for OrderEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OrderEncoder {
    /// An encoder in the initial history state with the default [`EncodeOptions`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            hist: OrderDecoder::new(),
            options: EncodeOptions::default(),
            support: None,
        }
    }

    /// An encoder with explicit options.
    #[must_use]
    pub fn with_options(options: EncodeOptions) -> Self {
        Self {
            options,
            ..Self::new()
        }
    }

    /// An encoder whose history is the current state of `peer`, the decoder at the other end
    /// (for a stream whose earlier orders this encoder did not write).
    #[must_use]
    pub fn resume(peer: &OrderDecoder, options: EncodeOptions) -> Self {
        Self {
            hist: peer.clone(),
            options,
            support: None,
        }
    }

    /// Restricts the encoder to the orders the peer's Order Capability Set allows and takes
    /// `zero_bounds_deltas` from `ZEROBOUNDSDELTASSUPPORT`.
    #[must_use]
    pub fn with_support(mut self, support: OrderSupport) -> Self {
        self.options.zero_bounds_deltas &= support.zero_bounds_deltas();
        self.support = Some(support);
        self
    }

    /// The bounding rectangle the peer currently holds.
    #[must_use]
    pub fn bounds(&self) -> Bounds {
        self.hist.bounds
    }

    /// The `orderType` the peer would assume for an order without `TS_TYPE_CHANGE`.
    #[must_use]
    pub fn last_order_type(&self) -> u8 {
        self.hist.last_type
    }

    /// Encodes any [`Order`]; only primary orders and desktop composition orders are supported.
    /// A composition order carries no history, so it neither reads nor changes the primary state.
    pub fn encode_order(&mut self, order: &Order, out: &mut Vec<u8>) -> Result<(), Error> {
        match order {
            Order::Primary { bounds, order } => self.encode(*bounds, order, out),
            Order::CompDesk(c) => {
                out.extend_from_slice(&c.encode()?);
                Ok(())
            }
            Order::Window(w) => {
                out.extend_from_slice(&w.encode()?);
                Ok(())
            }
            _ => Err(Error::Unsupported("encoding non-primary orders")),
        }
    }

    /// Encodes one primary order, with the clipping rectangle `bounds` when given, and appends
    /// the `DRAWING_ORDER` octets to `out`. On error nothing is appended and the history is
    /// unchanged.
    pub fn encode(
        &mut self,
        bounds: Option<Bounds>,
        order: &PrimaryOrder,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let ty = order.order_type();
        let n = field_count(ty).ok_or(Error::Unsupported("primary order type"))?;
        if let Some(s) = &self.support {
            if !s.primary_allowed(order) {
                return Err(Error::Invalid("order not allowed by the capability set"));
            }
        }
        let h = &self.hist;
        let pass = |delta: bool| -> Result<FieldWriter, Error> {
            use PrimaryOrder as P;
            let mut w = FieldWriter::new(delta);
            // The list-carrying orders check their coded list against its count; a field that
            // cannot be written (too long) is reported before that check.
            let checked: Result<(), Error> = match order {
                P::DstBlt(x) => {
                    x.write(&h.dst_blt, &mut w);
                    Ok(())
                }
                P::MultiDstBlt(x) => x.write(&h.multi_dst_blt, &mut w),
                P::PatBlt(x) => {
                    x.write(&h.pat_blt, &mut w);
                    Ok(())
                }
                P::MultiPatBlt(x) => x.write(&h.multi_pat_blt, &mut w),
                P::OpaqueRect(x) => {
                    x.write(&h.opaque_rect, &mut w);
                    Ok(())
                }
                P::MultiOpaqueRect(x) => x.write(&h.multi_opaque_rect, &mut w),
                P::ScrBlt(x) => {
                    x.write(&h.scr_blt, &mut w);
                    Ok(())
                }
                P::MultiScrBlt(x) => x.write(&h.multi_scr_blt, &mut w),
                P::MemBlt(x) => {
                    x.write(&h.mem_blt, &mut w);
                    Ok(())
                }
                P::Mem3Blt(x) => {
                    x.write(&h.mem3_blt, &mut w);
                    Ok(())
                }
                P::LineTo(x) => {
                    x.write(&h.line_to, &mut w);
                    Ok(())
                }
                P::SaveBitmap(x) => {
                    x.write(&h.save_bitmap, &mut w);
                    Ok(())
                }
                P::GlyphIndex(x) => {
                    x.write(&h.glyph_index, &mut w);
                    Ok(())
                }
                P::FastIndex(x) => {
                    x.write(&h.fast_index, &mut w);
                    Ok(())
                }
                P::FastGlyph(x) => {
                    x.write(&h.fast_glyph, &mut w);
                    Ok(())
                }
                P::PolygonSc(x) => x.write(&h.polygon_sc, &mut w),
                P::PolygonCb(x) => x.write(&h.polygon_cb, &mut w),
                P::Polyline(x) => x.write(&h.polyline, &mut w),
                P::EllipseSc(x) => {
                    x.write(&h.ellipse_sc, &mut w);
                    Ok(())
                }
                P::EllipseCb(x) => {
                    x.write(&h.ellipse_cb, &mut w);
                    Ok(())
                }
                P::DrawNineGrid(x) => {
                    x.write(&h.draw_nine_grid, &mut w);
                    Ok(())
                }
                P::MultiDrawNineGrid(x) => x.write(&h.multi_draw_nine_grid, &mut w),
            };
            if let Some(e) = w.err.take() {
                return Err(e);
            }
            checked.map(|()| w)
        };
        let probe = pass(false)?;
        let delta = self.options.delta_coordinates && probe.any_coord && probe.fit;
        let w = if delta { pass(true)? } else { probe };

        let mut ctrl = TS_STANDARD;
        let mut buf = Vec::new();
        if ty != self.hist.last_type {
            ctrl |= TS_TYPE_CHANGE;
            buf.push(ty);
        }
        // Field-flag octets: `ceil((n + 1) / 8)`, the top zero ones dropped (at most three).
        let flag_bytes = ((n + 8) / 8) as usize;
        let mut keep = flag_bytes;
        while keep > 0 && flag_bytes - keep < 3 && (w.flags >> (8 * (keep - 1))) as u8 == 0 {
            keep -= 1;
        }
        ctrl |= ((flag_bytes - keep) as u8) << 6;
        for i in 0..keep {
            buf.push((w.flags >> (8 * i)) as u8);
        }
        let mut new_bounds = self.hist.bounds;
        if let Some(b) = bounds {
            ctrl |= TS_BOUNDS;
            if b == self.hist.bounds && self.options.zero_bounds_deltas {
                ctrl |= TS_ZERO_BOUNDS_DELTAS;
            } else {
                let p = self.hist.bounds;
                let mut desc = 0u8;
                let mut data = Vec::new();
                for (k, (old, new)) in [
                    (p.left, b.left),
                    (p.top, b.top),
                    (p.right, b.right),
                    (p.bottom, b.bottom),
                ]
                .into_iter()
                .enumerate()
                {
                    if old == new {
                        continue;
                    }
                    let d = i32::from(new) - i32::from(old);
                    if self.options.delta_bounds && (-128..=127).contains(&d) {
                        desc |= 0x10 << k;
                        data.push(d as i8 as u8);
                    } else {
                        desc |= 1 << k;
                        data.extend_from_slice(&new.to_le_bytes());
                    }
                }
                buf.push(desc);
                buf.extend_from_slice(&data);
            }
            new_bounds = b;
        }
        if delta {
            ctrl |= TS_DELTA_COORDINATES;
        }
        buf.extend_from_slice(&w.out);

        out.push(ctrl);
        out.extend_from_slice(&buf);
        // Commit: the order's fields become the history of its type.
        let h = &mut self.hist;
        h.last_type = ty;
        h.bounds = new_bounds;
        match order {
            PrimaryOrder::DstBlt(x) => h.dst_blt = x.clone(),
            PrimaryOrder::MultiDstBlt(x) => h.multi_dst_blt = x.clone(),
            PrimaryOrder::PatBlt(x) => h.pat_blt = x.clone(),
            PrimaryOrder::MultiPatBlt(x) => h.multi_pat_blt = x.clone(),
            PrimaryOrder::OpaqueRect(x) => h.opaque_rect = x.clone(),
            PrimaryOrder::MultiOpaqueRect(x) => h.multi_opaque_rect = x.clone(),
            PrimaryOrder::ScrBlt(x) => h.scr_blt = x.clone(),
            PrimaryOrder::MultiScrBlt(x) => h.multi_scr_blt = x.clone(),
            PrimaryOrder::MemBlt(x) => h.mem_blt = x.clone(),
            PrimaryOrder::Mem3Blt(x) => h.mem3_blt = x.clone(),
            PrimaryOrder::LineTo(x) => h.line_to = x.clone(),
            PrimaryOrder::SaveBitmap(x) => h.save_bitmap = x.clone(),
            PrimaryOrder::GlyphIndex(x) => h.glyph_index = x.clone(),
            PrimaryOrder::FastIndex(x) => h.fast_index = x.clone(),
            PrimaryOrder::FastGlyph(x) => h.fast_glyph = x.clone(),
            PrimaryOrder::PolygonSc(x) => h.polygon_sc = x.clone(),
            PrimaryOrder::PolygonCb(x) => h.polygon_cb = x.clone(),
            PrimaryOrder::Polyline(x) => h.polyline = x.clone(),
            PrimaryOrder::EllipseSc(x) => h.ellipse_sc = x.clone(),
            PrimaryOrder::EllipseCb(x) => h.ellipse_cb = x.clone(),
            PrimaryOrder::DrawNineGrid(x) => h.draw_nine_grid = x.clone(),
            PrimaryOrder::MultiDrawNineGrid(x) => h.multi_draw_nine_grid = x.clone(),
        }
        Ok(())
    }
}

// ---- Orders Update framing (server side) -----------------------------------------------------

/// The slow-path `TS_UPDATE_ORDERS_PDU_DATA` (MS-RDPEGDI 2.2.2.1) around `number` encoded
/// orders: `updateType`, two pad octets, `numberOrders`, two pad octets (all written as zero),
/// then the orders. The Share Data Header is the caller's. The inverse of
/// [`OrderDecoder::decode_slow_path_update`].
#[must_use]
pub fn frame_slow_path_update(number: u16, orders: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + orders.len());
    out.extend_from_slice(&UPDATETYPE_ORDERS.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&number.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(orders);
    out
}

/// The body of a fast-path `TS_FP_UPDATE_ORDERS` (MS-RDPEGDI 2.2.2.2): `numberOrders` then the
/// orders; the update header, compression flags and size are the fast-path builder's. The inverse
/// of [`OrderDecoder::decode_fast_path_update`].
#[must_use]
pub fn frame_fast_path_update(number: u16, orders: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + orders.len());
    out.extend_from_slice(&number.to_le_bytes());
    out.extend_from_slice(orders);
    out
}

impl OrderEncoder {
    /// Encode `orders` in sequence and return their count and concatenated octets. All or
    /// nothing: on error the history is as it was before the call.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for more than 65535 orders, plus any error of [`Self::encode_order`].
    pub fn encode_orders(&mut self, orders: &[Order]) -> Result<(u16, Vec<u8>), Error> {
        let number = u16::try_from(orders.len()).map_err(|_| Error::TooLong("order count"))?;
        let mut trial = self.clone();
        let mut out = Vec::new();
        for o in orders {
            trial.encode_order(o, &mut out)?;
        }
        *self = trial;
        Ok((number, out))
    }

    /// [`Self::encode_orders`] in the slow-path wrapper ([`frame_slow_path_update`]).
    ///
    /// # Errors
    ///
    /// As [`Self::encode_orders`].
    pub fn encode_slow_path_update(&mut self, orders: &[Order]) -> Result<Vec<u8>, Error> {
        let (n, data) = self.encode_orders(orders)?;
        Ok(frame_slow_path_update(n, &data))
    }

    /// [`Self::encode_orders`] in the fast-path body ([`frame_fast_path_update`]).
    ///
    /// # Errors
    ///
    /// As [`Self::encode_orders`].
    pub fn encode_fast_path_update(&mut self, orders: &[Order]) -> Result<Vec<u8>, Error> {
        let (n, data) = self.encode_orders(orders)?;
        Ok(frame_fast_path_update(n, &data))
    }
}
