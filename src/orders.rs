//! MS-RDPEGDI drawing orders: the Orders Update framing, the stateful primary-order decoder,
//! typed secondary orders and the alternate secondary orders.
//!
//! Layouts: MS-RDPEGDI 2.2.2.1 and 2.2.2.2 (the slow-path and fast-path update wrappers),
//! 2.2.2.2.1 (`DRAWING_ORDER`), 2.2.2.2.1.1.1 (coordinate, variable-field, delta-point and
//! delta-rectangle types), 2.2.2.2.1.1.2.1 to .22 (the primary orders), 2.2.2.2.1.2.x
//! (secondary) and 2.2.2.2.1.3.x (alternate secondary). Everything is little-endian. The
//! per-order state a primary order needs (the last value of every field, the last order type and
//! the last bounding rectangle) is held by [`OrderDecoder`]. This module only decodes; there is
//! no encoder. Bitmap data, glyph bitmaps, EMF+ records and brush data are opaque octets. See
//! `docs/notes/orders.md` for what was read, what was not, and the inconsistencies found.
//!
//! After a decode error the [`OrderDecoder`] state may be half updated: the order stream is
//! desynchronised and the decoder must be dropped.

#![allow(missing_docs)] // field names are the specification's own
#![allow(
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::match_same_arms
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
    /// MS-RDPERP windowing order; not decoded (layout is in another document).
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
        a::WINDOW | a::COMPDESK_FIRST => {
            return Err(Error::Unsupported("windowing or desktop composition order"));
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
