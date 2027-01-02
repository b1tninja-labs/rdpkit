//! Screen assembly: the typed events of a [`crate::session::Session`] become one picture of the
//! remote desktop, a pointer shape store and an honest account of what was not drawn.
//!
//! [`Screen`] is sans-I/O and clock-free. Feed it [`Event`]s with [`Screen::on_event`] (or the
//! lower-level `apply_*` methods) and call [`Screen::snapshot`] when a screenshot is wanted. The
//! design decisions and the verification status of each rule are in `docs/notes/screen.md`.
//!
//! # Pixel format
//!
//! The canvas is always 32 bits per pixel, top-down, tightly packed, left to right, four octets
//! per pixel in the order **B, G, R, A**, with A always `0xFF` (alpha is never composited). That is
//! the little-endian form of `0xAARRGGBB` and the same octet order as a 32 bpp
//! [`crate::display::Framebuffer`]. [`Screen::rgba8888`] and [`bgra_to_rgba8888`] give R, G, B, A.
//!
//! # Colour depth rule
//!
//! [`crate::display::Framebuffer::apply_rect`] refuses a rectangle whose depth differs from the
//! framebuffer's, so a framebuffer would have to be created from the depth the server really
//! sends, which is unknown until the first update. The screen avoids the problem: the canvas is
//! always 32 bpp and every bitmap rectangle is decoded at the depth it carries (8, 15, 16, 24 or
//! 32) and converted. The depth of the Demand Active ([`Screen::server_depth`]) and of the last
//! rectangle ([`Screen::last_bitmap_depth`]) are recorded for the caller but never gate a draw.
//!
//! # What is drawn
//!
//! Bitmap Updates (every decoder of [`crate::display`]), Palette Updates (for pixels drawn after
//! them), Surface Commands carrying `NSCodec` or `RemoteFX` payloads, and the graphics pipeline
//! commands create surface, delete surface, reset graphics, map surface to output, solid fill,
//! surface to surface, surface to cache, cache to surface, evict, and wire to surface with the
//! uncompressed, `ClearCodec` and `RemoteFX` codecs.
//!
//! # Drawing orders
//!
//! [`Screen::apply_orders`] executes the MS-RDPEGDI drawing orders whose pixel results the
//! specifications read state: `DstBlt`, `PatBlt`, `OpaqueRect`, `ScrBlt`, `MemBlt`, `Mem3Blt`,
//! their multi-rectangle forms and `SaveBitmap`, every ROP3 code, the bounding rectangle, solid
//! and monochrome pattern brushes (inline or cached), the Cache Bitmap (revisions 1, 2 and 3
//! with `NSCodec` or `RemoteFX`), Cache Color Table and Cache Brush orders, and the offscreen
//! bitmap cache with Switch Surface. The caches are bounded by [`OrderLimits`] and the pixels
//! one call may touch by [`ORDER_WORK_FACTOR`]. The readings are in `docs/notes/screen.md`.
//!
//! Primary orders are executed only once the server's colour depth is known
//! ([`Event::ServerCapabilities`]), because a colour is a palette index at 8 bpp and below and
//! an RGB triple otherwise. In a palettized session only the codes `0x00`, `0xCC`, `0xF0` and
//! `0xFF` are executed (a bitwise operation on indices cannot be done on an RGB canvas).
//!
//! # What is not drawn
//!
//! Lines, polylines, polygons and ellipses (which pixels they cover is not stated),
//! `NineGrid`, GDI+ and stream bitmap orders, hatched brushes (the figures do not give
//! the 8 by 8 tile) and colour brushes (the pixel order is not stated) are counted (see
//! [`Screen::unrendered_orders`]), as is every order that names a cache entry or surface that
//! is not held, or that could not be drawn whole. So are progressive, AVC, planar and alpha
//! EGFX codecs on the screen's own graphics pipeline route, a Set Surface Bits payload whose
//! codec is neither of the two configured ids, and the rest listed in [`Unsupported`]. A
//! [`Capture`] carries those counters so a consumer knows the picture may be incomplete.
//!
//! # The driver route
//!
//! A session that runs an [`EgfxClient`] gets planar and `RemoteFX` Progressive content decoded by the
//! driver, and `AVC420` content when the driver was given a decoder ([`crate::avc420`]); the screen's own route has
//! none. [`Screen::apply_egfx_client`] copies the driver's output buffer and damage onto the same
//! canvas and dirty rectangle the Bitmap Update path uses, and [`Screen::count_egfx_events`] counts
//! what the driver reported it did not draw (AVC, alpha, a progressive tile it could not convert), so
//! nothing the driver paints is counted as unrendered.

// Coordinates and colour channels are short names by convention.
#![allow(clippy::many_single_char_names)]

mod glyph;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::bulk::Rdp8Decompressor;
use crate::caps::{CODEC_ID_NSCODEC, CODEC_ID_REMOTEFX, CapabilitySet};
use crate::clearcodec::ClearCodec;
use crate::display::{
    BITMAP_COMPRESSION, BitmapRect, Framebuffer, NO_BITMAP_COMPRESSION_HDR, parse_bitmap_update,
};
use crate::dvc::DvcPdu;
use crate::egfx::{self, CodecId, Pdu};
use crate::egfx_client::{self, EgfxClient, EgfxLimits};
use crate::orders::{
    Brush, BrushData, CacheBitmapV2, CacheBitmapV3, CacheBrush, Color, DeltaRect, Order,
    PrimaryOrder, SCREEN_BITMAP_SURFACE, SV_RESTOREBITS, SV_SAVEBITS, SaveBitmap, brush_format,
    rop3,
};
use crate::provenance::{Pixels, Provenance, Screenshot};
use crate::rdpedc::CompositionClient;
use crate::session::Event;
use crate::update::{
    ColorPointer, ExBitmapData, LargePointer, MAX_LARGE_POINTER_DIM, MAX_POINTER_DIM,
    PointerUpdate, SurfaceBits, SurfaceCommand, and_mask_stride, xor_mask_stride,
};
use crate::{Error, nscodec, progressive, rfx};

/// Largest desktop or surface edge accepted, in pixels: the 32766 that MS-RDPEGFX 2.2.2.14 gives as
/// the maximum width and height of the graphics output buffer. The byte caps below, not this edge,
/// bound the allocation a hostile peer can cause (a canvas of 32766 x 32766 is refused).
pub const MAX_DIMENSION: u16 = 32766;
/// Largest canvas in octets (64 Mi pixels at four octets).
pub const MAX_CANVAS_BYTES: usize = 256 << 20;
/// Largest total of all EGFX surfaces in octets.
pub const MAX_SURFACE_BYTES: usize = 256 << 20;
/// Largest total of the EGFX bitmap cache in octets.
pub const MAX_CACHE_BYTES: usize = 64 << 20;
/// Most EGFX surfaces held at once.
pub const MAX_SURFACES: usize = 1024;
/// Pointer cache entries held; an index at or past this is counted and not stored.
pub const MAX_POINTER_CACHE: u16 = 256;
/// The `codecID` this screen expects for `NSCodec` Surface Bits by default
/// ([`crate::caps::CODEC_ID_NSCODEC`], the value MS-RDPBCGR 2.2.7.2.10.1.1 requires).
pub const DEFAULT_NSCODEC_ID: u8 = CODEC_ID_NSCODEC;
/// The `codecID` this screen expects for `RemoteFX` Surface Bits by default. It is the id
/// [`crate::session::CapabilityProfile::with_bitmap_codecs`] advertises
/// ([`crate::caps::CODEC_ID_REMOTEFX`], 3, this crate's own choice), so a default session and a
/// default screen agree; a caller that advertised another id calls
/// [`Screen::set_surface_codec_ids`].
pub const DEFAULT_RFX_CODEC_ID: u8 = CODEC_ID_REMOTEFX;
/// A Bitmap Update may decode at most this many canvases' worth of pixels in total (the sum of its
/// rectangles' `width x height`), counted before any rectangle is decoded. Two, not one, because
/// rectangle widths are padded and a full-screen update may be sent twice over; the number is not
/// from a specification. It bounds the pixels held until the update is drawn (it must stay
/// atomic) to `UPDATE_CANVAS_FACTOR` times the canvas.
pub const UPDATE_CANVAS_FACTOR: usize = 2;
/// The work budget of one graphics pipeline message (or of one direct [`Screen::apply_egfx`]
/// call), as a multiple of the larger of the canvas and the biggest surface, in pixels touched by
/// solid fills, surface copies and cache copies. Not from a specification.
pub const EGFX_WORK_FACTOR: u64 = 4;
/// Most rectangles or destination points one graphics pipeline command may carry. Not from a
/// specification (the wire counts are 16 bits); a real server sends tens.
pub const MAX_EGFX_RECTS: usize = 8192;
/// The work budget of one [`Screen::apply_orders`] call, as a multiple of the larger of the
/// canvas and the biggest offscreen surface, in pixels painted, decoded or allocated (never less
/// than [`MIN_ORDER_WORK`]). An order past the budget is counted and not executed. Not from a
/// specification.
pub const ORDER_WORK_FACTOR: u64 = 32;
/// The smallest work budget of one [`Screen::apply_orders`] call, in pixels.
pub const MIN_ORDER_WORK: u64 = 1 << 22;
/// Octets charged against [`OrderLimits`] for each cache entry on top of its pixels.
const ENTRY_OVERHEAD: usize = 64;
/// Bitmap caches a Revision 2 Bitmap Cache capability set can describe.
const BITMAP_CACHES: u8 = 5;
/// Entries of the mono brush cache (MS-RDPEGDI 3.1.1.1.4).
const BRUSH_ENTRIES: u8 = 64;
/// The Save Bitmap is 480 by 480 pixels (MS-RDPEGDI 2.2.2.2.1.1.2.12).
const SAVE_BITMAP_PIXELS: usize = 480 * 480;
/// Most rectangles the Save Bitmap holds here.
const MAX_SAVED: usize = 4096;

/// Memory the drawing-order caches of a [`Screen`] may hold. Each entry costs its stored pixels
/// (four octets each, one for an 8 bpp bitmap) and a small fixed overhead. An entry that does
/// not fit is not stored, the order is counted, and the slot it named is left empty, so that a
/// later order cannot paint the bitmap it replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderLimits {
    /// All bitmap cache entries together.
    pub bitmap_cache_bytes: usize,
    /// All offscreen surfaces together.
    pub offscreen_bytes: usize,
}

impl Default for OrderLimits {
    fn default() -> Self {
        Self {
            bitmap_cache_bytes: 64 << 20,
            offscreen_bytes: 32 << 20,
        }
    }
}

/// The `flags` of a bitmap stream that came in a Cache Bitmap order.
fn stream_flags(compressed: bool, header: bool) -> u16 {
    match (compressed, header) {
        (false, _) => 0,
        (true, true) => BITMAP_COMPRESSION,
        (true, false) => BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
    }
}

/// `w x h x 4`, or `None` when it does not fit `usize` (a 32-bit target).
fn px_bytes(w: usize, h: usize) -> Option<usize> {
    w.checked_mul(h)?.checked_mul(4)
}

/// Something this screen did not draw or did not apply, counted by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unsupported {
    /// A primary drawing order that was not painted, or not painted whole.
    PrimaryOrder,
    /// An offscreen, switch-surface or stream-bitmap order that was not carried out.
    OffscreenOrder,
    /// A nine-grid or GDI+ order (decoded, not rendered).
    NineGridOrGdiPlusOrder,
    /// A cache or unknown secondary order whose entry was not stored (colour brushes, a glyph
    /// that did not fit,
    /// a bitmap that did not decode or did not fit).
    CacheOrder,
    /// Set or Stream Surface Bits whose `codecID` is neither configured id nor zero.
    SurfaceBitsUnknownCodec,
    /// Set or Stream Surface Bits with `codecID` 0 at a depth other than 32 bpp: its row stride is not stated.
    SurfaceBitsUnencoded,
    /// `RemoteFX` Progressive the screen did not draw: `CAPROGRESSIVE` in Wire To Surface 1, or a
    /// Wire To Surface 2 tile with a zero quantisation factor (Wire To Surface 2 is decoded).
    EgfxProgressive,
    /// An EGFX AVC codec payload that was not drawn.
    EgfxAvc,
    /// An EGFX planar or alpha codec payload.
    EgfxPlanarOrAlpha,
    /// An EGFX map-to-window or scaled-output command.
    EgfxMapWindowOrScaled,
    /// An EGFX command naming a surface or cache slot that does not exist.
    EgfxUnknownTarget,
    /// A Palette Update after 8 bpp pixels were drawn: they are not recoloured.
    PaletteAfterDraw,
    /// A pointer cache index at or past [`MAX_POINTER_CACHE`], a Cached Pointer naming an empty
    /// entry, or a pointer image depth that is not converted.
    PointerNotStored,
    /// A pointer with pixels that invert the screen (AND set, XOR non-zero): rendered
    /// transparent, which is not what a real cursor does there.
    PointerInvertPixels,
    /// A desktop composition order the surface manager refused (a table bound, or a `surfaceBpp`
    /// outside 1 to 32); the rest of the update is still processed.
    CompositionOrderRefused,
}

impl Unsupported {
    /// Whether the kind is a drawing operation that was decoded but not rendered, so the picture
    /// differs from the remote screen.
    #[must_use]
    pub fn is_unrendered_order(self) -> bool {
        matches!(
            self,
            Self::PrimaryOrder | Self::OffscreenOrder | Self::NineGridOrGdiPlusOrder
        )
    }
}

/// A rectangle with an exclusive right and bottom edge, in canvas pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// Left edge.
    pub left: u32,
    /// Top edge.
    pub top: u32,
    /// Right edge, not included.
    pub right: u32,
    /// Bottom edge, not included.
    pub bottom: u32,
}

impl Rect {
    fn union(self, o: Self) -> Self {
        Self {
            left: self.left.min(o.left),
            top: self.top.min(o.top),
            right: self.right.max(o.right),
            bottom: self.bottom.max(o.bottom),
        }
    }
}

fn merge(a: Option<Rect>, b: Option<Rect>) -> Option<Rect> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.union(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn to_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

fn to_u32(v: i64) -> u32 {
    u32::try_from(v.max(0)).unwrap_or(u32::MAX)
}

/// `TS_CACHED_BRUSH` in a brush style (MS-RDPEGDI 2.2.2.2.1.1.2.3, with the three styles below).
const TS_CACHED_BRUSH: u8 = 0x80;
const BS_SOLID: u8 = 0x00;
const BS_NULL: u8 = 0x01;
const BS_PATTERN: u8 = 0x03;
const ROP_SRCCOPY: u8 = 0xCC;
const ROP_PATCOPY: u8 = 0xF0;

/// Where drawing orders go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Target {
    #[default]
    Screen,
    Offscreen(u16),
    /// A Switch Surface named a surface that is not held: nothing may be drawn.
    Missing,
}

/// A cached bitmap: top-down, B, G, R, A, or one palette index per pixel.
struct CachedBitmap {
    w: usize,
    h: usize,
    indexed: bool,
    data: Vec<u8>,
}

/// The drawing-order state: caches, the current drawing surface and the Save Bitmap.
#[derive(Default)]
struct DrawState {
    limits: OrderLimits,
    bitmaps: BTreeMap<(u8, u16), CachedBitmap>,
    bitmap_bytes: usize,
    /// Six colour tables of B, G, R entries (MS-RDPEGDI 3.1.1.1.3).
    color_tables: [Option<Vec<[u8; 3]>>; 6],
    /// The mono brush cache: rows bottom first.
    brushes: BTreeMap<u8, [u8; 8]>,
    /// The ten glyph caches and the fragment cache (MS-RDPEGDI 3.1.1.1.2).
    glyphs: glyph::GlyphCache,
    offscreen: BTreeMap<u16, Surface>,
    offscreen_bytes: usize,
    target: Target,
    /// Saved rectangles by `SavedBitmapPosition`.
    saved: BTreeMap<u32, Surface>,
    /// The copy of the screen a `MultiScrBlt` reads while it writes.
    snapshot: Option<Surface>,
    /// Pixels the current call may still touch.
    work: u64,
}

impl DrawState {
    fn charge(&mut self, pixels: usize) -> bool {
        let cost = to_u64(pixels).max(1);
        if cost > self.work {
            return false;
        }
        self.work -= cost;
        true
    }

    fn forget_bitmap(&mut self, key: (u8, u16)) {
        if let Some(b) = self.bitmaps.remove(&key) {
            self.bitmap_bytes -= b.data.len() + ENTRY_OVERHEAD;
        }
    }

    fn forget_offscreen(&mut self, id: u16) {
        if let Some(s) = self.offscreen.remove(&id) {
            self.offscreen_bytes -= s.bytes() + ENTRY_OVERHEAD;
        }
        if self.target == Target::Offscreen(id) {
            self.target = Target::Missing;
        }
    }
}

/// A rectangle with exclusive right and bottom edges, in the coordinates of a drawing surface.
#[derive(Debug, Clone, Copy)]
struct Area {
    x0: i64,
    y0: i64,
    x1: i64,
    y1: i64,
}

impl Area {
    fn sized(left: i16, top: i16, width: i16, height: i16) -> Self {
        let (x0, y0) = (i64::from(left), i64::from(top));
        Self {
            x0,
            y0,
            x1: x0 + i64::from(width),
            y1: y0 + i64::from(height),
        }
    }

    /// Edges that are all included (Rec. ITU-T T.128 (06/2008), clause 5: all rectangles of the
    /// protocol are inclusive).
    fn inclusive(left: i16, top: i16, right: i16, bottom: i16) -> Self {
        Self {
            x0: i64::from(left),
            y0: i64::from(top),
            x1: i64::from(right) + 1,
            y1: i64::from(bottom) + 1,
        }
    }

    fn whole(s: &Surface) -> Self {
        Self {
            x0: 0,
            y0: 0,
            x1: to_i64(s.w),
            y1: to_i64(s.h),
        }
    }

    fn and(self, o: Self) -> Self {
        Self {
            x0: self.x0.max(o.x0),
            y0: self.y0.max(o.y0),
            x1: self.x1.min(o.x1),
            y1: self.y1.min(o.y1),
        }
    }

    fn moved(self, dx: i64, dy: i64) -> Self {
        Self {
            x0: self.x0 + dx,
            y0: self.y0 + dy,
            x1: self.x1 + dx,
            y1: self.y1 + dy,
        }
    }

    fn is_empty(self) -> bool {
        self.x0 >= self.x1 || self.y0 >= self.y1
    }

    fn width(self) -> usize {
        usize::try_from(self.x1 - self.x0).unwrap_or(0)
    }

    fn height(self) -> usize {
        usize::try_from(self.y1 - self.y0).unwrap_or(0)
    }

    fn pixels(self) -> usize {
        if self.is_empty() {
            0
        } else {
            self.width().saturating_mul(self.height())
        }
    }
}

/// The pattern operand of a raster operation; colours are `0x00RRGGBB`.
#[derive(Debug, Clone, Copy)]
enum Pattern {
    Solid(u32),
    /// An 8 by 8 mono brush: rows bottom first, column 0 the most significant bit; a one bit
    /// takes the background colour and a zero bit the foreground colour (Rec. ITU-T T.128
    /// 8.16.22.1), and the top left pixel sits at the origin (8.16.22.2).
    Mono {
        rows: [u8; 8],
        fore: u32,
        back: u32,
        org_x: i64,
        org_y: i64,
    },
}

impl Pattern {
    fn at(&self, x: i64, y: i64) -> u32 {
        match *self {
            Self::Solid(c) => c,
            Self::Mono {
                rows,
                fore,
                back,
                org_x,
                org_y,
            } => {
                let col = usize::try_from((x - org_x).rem_euclid(8)).unwrap_or(0);
                let row = usize::try_from((y - org_y).rem_euclid(8)).unwrap_or(0);
                if BrushData::mono_pixel(&rows, col, row) {
                    back
                } else {
                    fore
                }
            }
        }
    }
}

/// Where the source of a [`Blt`] is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Src {
    Nothing,
    /// The primary drawing surface.
    Screen,
    /// The copy of it in [`DrawState::snapshot`].
    Snapshot,
    /// A bitmap cache entry, or the offscreen surface for cache id `0xFF`.
    Cache {
        id: u8,
        index: u16,
        table: u8,
    },
}

/// What a source block is read from.
#[derive(Clone, Copy)]
enum SourceOf<'a> {
    Surface(&'a Surface),
    Bitmap(&'a CachedBitmap, Option<&'a [[u8; 3]]>),
}

impl SourceOf<'_> {
    fn area(self) -> Area {
        let (w, h) = match self {
            Self::Surface(s) => (s.w, s.h),
            Self::Bitmap(b, _) => (b.w, b.h),
        };
        Area {
            x0: 0,
            y0: 0,
            x1: to_i64(w),
            y1: to_i64(h),
        }
    }

    /// The pixels of `area`, which lies inside the source, row by row as `0x00RRGGBB`.
    fn read(self, area: Area) -> Vec<u32> {
        let mut out = Vec::with_capacity(area.pixels());
        for y in area.y0..area.y1 {
            for x in area.x0..area.x1 {
                out.push(match self {
                    Self::Surface(s) => s.rgb(s.at(x, y)),
                    Self::Bitmap(b, table) => {
                        let i =
                            usize::try_from(y).unwrap_or(0) * b.w + usize::try_from(x).unwrap_or(0);
                        let bgr = if b.indexed {
                            table
                                .and_then(|t| b.data.get(i).and_then(|&v| t.get(usize::from(v))))
                                .copied()
                        } else {
                            b.data.get(i * 4..i * 4 + 3).map(|p| [p[0], p[1], p[2]])
                        };
                        let [blue, green, red] = bgr.unwrap_or([0; 3]);
                        u32::from_le_bytes([blue, green, red, 0])
                    }
                });
            }
        }
        out
    }
}

/// `D = rop(D, P, S)` over `part`, which lies inside the surface; `src` holds the source of
/// `part` row by row and is empty when the code has no source.
fn rop_area(dst: &mut Surface, part: Area, rop: u8, pattern: Option<&Pattern>, src: &[u32]) {
    let mut i = 0;
    for y in part.y0..part.y1 {
        for x in part.x0..part.x1 {
            let at = dst.at(x, y);
            let d = dst.rgb(at);
            let p = pattern.map_or(0, |p| p.at(x, y));
            let s = src.get(i).copied().unwrap_or(0);
            i += 1;
            let [b, g, r, _] = rop3::apply(rop, d, p, s).to_le_bytes();
            dst.data[at..at + 3].copy_from_slice(&[b, g, r]);
        }
    }
}

/// One raster operation over one or more rectangles.
#[derive(Clone, Copy)]
struct Blt {
    rop: u8,
    pattern: Option<Pattern>,
    /// The source of destination pixel `(x, y)` is `(x + dx, y + dy)`.
    dx: i64,
    dy: i64,
    bounds: Option<Area>,
}

/// A 32 bpp B, G, R, A surface.
#[derive(Clone)]
struct Surface {
    w: usize,
    h: usize,
    data: Vec<u8>,
}

impl Surface {
    fn new(w: usize, h: usize) -> Result<Self, Error> {
        let n = px_bytes(w, h).ok_or(Error::Unsupported("surface size above the byte cap"))?;
        let mut data = vec![0u8; n];
        for p in data.chunks_exact_mut(4) {
            p[3] = 0xFF;
        }
        Ok(Self { w, h, data })
    }

    /// The area in pixels of the part of the rectangle inside the surface, at least 1 (an empty or
    /// outside rectangle still costs a step).
    fn clip_area(&self, left: i64, top: i64, w: usize, h: usize) -> u64 {
        self.clip(left, top, w, h).map_or(1, |(x0, y0, x1, y1)| {
            u64::try_from((x1 - x0) * (y1 - y0)).unwrap_or(u64::MAX)
        })
    }

    fn bytes(&self) -> usize {
        self.data.len()
    }

    /// Clip a rectangle at `(left, top)` of `w` by `h` to the surface.
    fn clip(&self, left: i64, top: i64, w: usize, h: usize) -> Option<(i64, i64, i64, i64)> {
        let x0 = left.max(0);
        let y0 = top.max(0);
        let x1 = (left + to_i64(w)).min(to_i64(self.w));
        let y1 = (top + to_i64(h)).min(to_i64(self.h));
        (x0 < x1 && y0 < y1).then_some((x0, y0, x1, y1))
    }

    fn rect_of(x0: i64, y0: i64, x1: i64, y1: i64) -> Rect {
        Rect {
            left: to_u32(x0),
            top: to_u32(y0),
            right: to_u32(x1),
            bottom: to_u32(y1),
        }
    }

    fn at(&self, x: i64, y: i64) -> usize {
        (usize::try_from(y).unwrap_or(0) * self.w + usize::try_from(x).unwrap_or(0)) * 4
    }

    /// The pixel at octet offset `at` as `0x00RRGGBB`.
    fn rgb(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.data[at], self.data[at + 1], self.data[at + 2], 0])
    }

    /// Copy `w` by `h` four-octet pixels (`src`) to `(left, top)`, clipping. `rgba` says the
    /// source order is R, G, B, A rather than B, G, R, A. Alpha is forced opaque.
    fn blit(
        &mut self,
        left: i64,
        top: i64,
        w: usize,
        h: usize,
        src: &[u8],
        rgba: bool,
    ) -> Option<Rect> {
        if src.len() < px_bytes(w, h)? {
            return None;
        }
        let (x0, y0, x1, y1) = self.clip(left, top, w, h)?;
        for y in y0..y1 {
            let sy = usize::try_from(y - top).unwrap_or(0);
            for x in x0..x1 {
                let sx = usize::try_from(x - left).unwrap_or(0);
                let s = (sy * w + sx) * 4;
                let d = self.at(x, y);
                let (b, g, r) = if rgba {
                    (src[s + 2], src[s + 1], src[s])
                } else {
                    (src[s], src[s + 1], src[s + 2])
                };
                self.data[d..d + 4].copy_from_slice(&[b, g, r, 0xFF]);
            }
        }
        Some(Self::rect_of(x0, y0, x1, y1))
    }

    /// As [`Self::blit`] for a `side` by `side` tile of B, G, R, A octets, writing only the pixels
    /// whose `keep` flag is set (the progressive region clip). The returned rectangle is the
    /// clipped tile cut down to `bounds`, the tile-relative bounding box of the kept pixels.
    fn blit_masked(
        &mut self,
        left: i64,
        top: i64,
        side: usize,
        src: &[u8],
        keep: &[bool],
        bounds: (usize, usize, usize, usize),
    ) -> Option<Rect> {
        let (x0, y0, x1, y1) = self.clip(left, top, side, side)?;
        for y in y0..y1 {
            let sy = usize::try_from(y - top).unwrap_or(0);
            for x in x0..x1 {
                let sx = usize::try_from(x - left).unwrap_or(0);
                let i = sy * side + sx;
                if !keep.get(i).copied().unwrap_or(false) {
                    continue;
                }
                let d = self.at(x, y);
                self.data[d..d + 3].copy_from_slice(src.get(i * 4..i * 4 + 3)?);
                self.data[d + 3] = 0xFF;
            }
        }
        let (bl, bt, br, bb) = bounds;
        let (bl, bt, br, bb) = (to_i64(bl), to_i64(bt), to_i64(br), to_i64(bb));
        let (rx0, ry0) = (x0.max(left + bl), y0.max(top + bt));
        let (rx1, ry1) = (x1.min(left + br), y1.min(top + bb));
        (rx0 < rx1 && ry0 < ry1).then(|| Self::rect_of(rx0, ry0, rx1, ry1))
    }

    fn fill(&mut self, left: i64, top: i64, w: usize, h: usize, bgr: [u8; 3]) -> Option<Rect> {
        let (x0, y0, x1, y1) = self.clip(left, top, w, h)?;
        for y in y0..y1 {
            for x in x0..x1 {
                let d = self.at(x, y);
                self.data[d..d + 4].copy_from_slice(&[bgr[0], bgr[1], bgr[2], 0xFF]);
            }
        }
        Some(Self::rect_of(x0, y0, x1, y1))
    }

    /// The pixels of the part of `[left, right) x [top, bottom)` inside the surface:
    /// `(x0, y0, w, h, bgra)`.
    fn extract(
        &self,
        left: u16,
        top: u16,
        right: u16,
        bottom: u16,
    ) -> Option<(i64, i64, usize, usize, Vec<u8>)> {
        let w = usize::from(right.checked_sub(left)?);
        let h = usize::from(bottom.checked_sub(top)?);
        let (x0, y0, x1, y1) = self.clip(i64::from(left), i64::from(top), w, h)?;
        let (cw, ch) = (
            usize::try_from(x1 - x0).unwrap_or(0),
            usize::try_from(y1 - y0).unwrap_or(0),
        );
        let mut out = Vec::with_capacity(px_bytes(cw, ch)?);
        for y in y0..y1 {
            let a = self.at(x0, y);
            out.extend_from_slice(&self.data[a..a + cw * 4]);
        }
        Some((x0, y0, cw, ch, out))
    }
}

/// A pointer image converted to R, G, B, A.
#[derive(Clone, PartialEq, Eq)]
pub struct PointerShape {
    /// Width in pixels.
    pub width: u16,
    /// Height in pixels.
    pub height: u16,
    /// Hot spot x.
    pub hot_x: u16,
    /// Hot spot y.
    pub hot_y: u16,
    /// `width * height * 4` octets, top-down, R, G, B, A.
    pub rgba: Vec<u8>,
}

impl fmt::Debug for PointerShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PointerShape")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("hot_x", &self.hot_x)
            .field("hot_y", &self.hot_y)
            .finish_non_exhaustive()
    }
}

/// Which pointer is current.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerState {
    /// The operating system default pointer (no image supplied).
    Default,
    /// Hidden.
    Hidden,
    /// The image in the pointer cache at this index.
    Shape(u16),
}

/// A screenshot together with what is known about its completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The pixels, 32 bpp B, G, R, A, with provenance and the untrusted marking.
    pub screenshot: Screenshot,
    /// Drawing operations decoded but not rendered since the screen was created.
    pub unrendered_orders: u64,
    /// Every counted kind of unsupported content.
    pub unsupported: Vec<(Unsupported, u64)>,
}

impl Capture {
    /// `true` when nothing was counted as unsupported: the picture is not known to be incomplete.
    /// `false` means it may differ from the remote screen.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.unsupported.is_empty()
    }
}

/// Reorder B, G, R, A pixels to R, G, B, A in place; a trailing partial pixel is left alone.
pub fn bgra_to_rgba8888(pixels: &mut [u8]) {
    for p in pixels.chunks_exact_mut(4) {
        p.swap(0, 2);
    }
}

/// The client's view of the remote screen. See the module documentation.
pub struct Screen {
    canvas: Option<Surface>,
    dirty: Option<Rect>,
    palette: Framebuffer,
    drawn_palettized: bool,
    server_depth: Option<u16>,
    last_depth: Option<u16>,
    awaiting_reactivation: bool,
    nscodec_id: Option<u8>,
    rfx_id: Option<u8>,
    counts: BTreeMap<Unsupported, u64>,
    pointer_cache: BTreeMap<u16, PointerShape>,
    pointer: PointerState,
    pointer_pos: Option<(u16, u16)>,
    surfaces: BTreeMap<u16, Surface>,
    mapped: BTreeMap<u16, (i64, i64)>,
    cache: BTreeMap<u16, Surface>,
    egfx_channel: Option<u32>,
    rdp8: Rdp8Decompressor,
    clear: ClearCodec,
    /// Progressive decoders per `(surface id, codec context id)`, as in the driver.
    contexts: BTreeMap<(u16, u32), progressive::Decoder>,
    work: Work,
    composition: CompositionClient,
    draw: DrawState,
}

/// What one graphics pipeline message may still cost; see [`EGFX_WORK_FACTOR`].
#[derive(Clone, Copy, Default)]
struct Work {
    /// Pixels the fills and copies may still touch.
    fill: u64,
    /// Pixels the surface and canvas allocations may still zero.
    create: u64,
}

impl fmt::Debug for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Screen")
            .field("size", &self.size())
            .field("unsupported", &self.counts)
            .finish_non_exhaustive()
    }
}

impl Default for Screen {
    fn default() -> Self {
        Self::new()
    }
}

fn check_size(w: usize, h: usize, cap: usize) -> Result<(), Error> {
    if w == 0 || h == 0 {
        return Err(Error::Invalid("screen size"));
    }
    if w > usize::from(MAX_DIMENSION) || h > usize::from(MAX_DIMENSION) {
        return Err(Error::Unsupported("screen size above MAX_DIMENSION"));
    }
    if px_bytes(w, h).is_none_or(|n| n > cap) {
        return Err(Error::Unsupported("screen size above the byte cap"));
    }
    Ok(())
}

impl Screen {
    /// A screen with no canvas yet: the desktop size arrives with the server's capabilities
    /// ([`Event::ServerCapabilities`]) or [`Screen::set_desktop_size`].
    ///
    /// `NSCodec` is expected under `codecID` 1, the value MS-RDPBCGR requires for it, and `RemoteFX`
    /// under 3, the id [`crate::session::CapabilityProfile::with_bitmap_codecs`] advertises (see
    /// [`DEFAULT_NSCODEC_ID`], [`DEFAULT_RFX_CODEC_ID`] and [`Screen::set_surface_codec_ids`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            canvas: None,
            dirty: None,
            palette: Framebuffer::new(1, 1, 8).unwrap_or_else(|_| unreachable!()),
            drawn_palettized: false,
            server_depth: None,
            last_depth: None,
            awaiting_reactivation: false,
            nscodec_id: Some(DEFAULT_NSCODEC_ID),
            rfx_id: Some(DEFAULT_RFX_CODEC_ID),
            counts: BTreeMap::new(),
            pointer_cache: BTreeMap::new(),
            pointer: PointerState::Default,
            pointer_pos: None,
            surfaces: BTreeMap::new(),
            mapped: BTreeMap::new(),
            cache: BTreeMap::new(),
            egfx_channel: None,
            rdp8: Rdp8Decompressor::new(),
            clear: ClearCodec::new(),
            contexts: BTreeMap::new(),
            work: Work::default(),
            composition: CompositionClient::new(),
            draw: DrawState::default(),
        }
    }

    /// The desktop composition state: the orders of `TS_ALTSEC_COMPDESK_FIRST` that arrived in
    /// orders updates, applied by [`Self::apply_orders`]. Metadata only (MS-RDPEDC); nothing is
    /// drawn from it.
    #[must_use]
    pub fn composition(&self) -> &CompositionClient {
        &self.composition
    }

    /// Set the `codecID` values the client assigned in its Bitmap Codecs capability set, so that a
    /// Surface Command payload can be told apart. `None` means the codec was not advertised.
    pub fn set_surface_codec_ids(&mut self, nscodec: Option<u8>, remotefx: Option<u8>) {
        self.nscodec_id = nscodec;
        self.rfx_id = remotefx;
    }

    /// Create or resize the canvas, cleared to black. The whole canvas becomes dirty.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a zero edge, [`Error::Unsupported`] above [`MAX_DIMENSION`] or
    /// [`MAX_CANVAS_BYTES`].
    pub fn set_desktop_size(&mut self, width: u16, height: u16) -> Result<(), Error> {
        let (w, h) = (usize::from(width), usize::from(height));
        check_size(w, h, MAX_CANVAS_BYTES)?;
        self.canvas = Some(Surface::new(w, h)?);
        self.dirty = Some(Rect {
            left: 0,
            top: 0,
            right: u32::from(width),
            bottom: u32::from(height),
        });
        self.drawn_palettized = false;
        self.draw.target = Target::Screen;
        self.draw.saved.clear();
        Ok(())
    }

    /// The canvas size, if known.
    #[must_use]
    pub fn size(&self) -> Option<(usize, usize)> {
        self.canvas.as_ref().map(|c| (c.w, c.h))
    }

    /// The canvas: `width * height * 4` octets, B, G, R, A, top-down.
    #[must_use]
    pub fn bgra(&self) -> Option<&[u8]> {
        self.canvas.as_ref().map(|c| c.data.as_slice())
    }

    /// The canvas as R, G, B, A, top-down.
    #[must_use]
    pub fn rgba8888(&self) -> Option<Vec<u8>> {
        let mut v = self.bgra()?.to_vec();
        bgra_to_rgba8888(&mut v);
        Some(v)
    }

    /// The preferred depth of the last Demand Active. Drawing orders read their colours by it.
    #[must_use]
    pub fn server_depth(&self) -> Option<u16> {
        self.server_depth
    }

    /// The depth of the last Bitmap Update rectangle, for information only.
    #[must_use]
    pub fn last_bitmap_depth(&self) -> Option<u16> {
        self.last_depth
    }

    /// `true` between a Deactivate All and the next server capabilities.
    #[must_use]
    pub fn awaiting_reactivation(&self) -> bool {
        self.awaiting_reactivation
    }

    /// The bounding box of everything drawn since the last [`Screen::take_dirty`].
    #[must_use]
    pub fn dirty(&self) -> Option<Rect> {
        self.dirty
    }

    /// Return and clear the dirty rectangle.
    pub fn take_dirty(&mut self) -> Option<Rect> {
        self.dirty.take()
    }

    /// Every kind of unsupported content seen so far, with its count, in kind order.
    #[must_use]
    pub fn unsupported(&self) -> Vec<(Unsupported, u64)> {
        self.counts.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// How many drawing operations were decoded but not rendered (see [`Unsupported`]).
    #[must_use]
    pub fn unrendered_orders(&self) -> u64 {
        self.counts
            .iter()
            .filter(|(k, _)| k.is_unrendered_order())
            .map(|(_, v)| *v)
            .sum()
    }

    /// The current pointer.
    #[must_use]
    pub fn pointer(&self) -> PointerState {
        self.pointer
    }

    /// The image of the current pointer, if a stored shape is current.
    #[must_use]
    pub fn pointer_shape(&self) -> Option<&PointerShape> {
        match self.pointer {
            PointerState::Shape(i) => self.pointer_cache.get(&i),
            _ => None,
        }
    }

    /// A pointer cache entry.
    #[must_use]
    pub fn cached_pointer(&self, index: u16) -> Option<&PointerShape> {
        self.pointer_cache.get(&index)
    }

    /// The last Pointer Position update.
    #[must_use]
    pub fn pointer_position(&self) -> Option<(u16, u16)> {
        self.pointer_pos
    }

    /// Copy the canvas into a screenshot with the caller's provenance (session id and capture
    /// time). The screenshot is 32 bpp, B, G, R, A; the marking is untrusted.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the desktop size is not known yet.
    pub fn snapshot(&self, provenance: Provenance) -> Result<Capture, Error> {
        let c = self
            .canvas
            .as_ref()
            .ok_or(Error::Invalid("no desktop size yet"))?;
        let (w16, h16) = (
            u16::try_from(c.w).map_err(|_| Error::Invalid("screen size"))?,
            u16::try_from(c.h).map_err(|_| Error::Invalid("screen size"))?,
        );
        let mut fb = Framebuffer::new(w16, h16, 32)?;
        // A 32 bpp uncompressed rectangle: bottom-up rows, no padding at four octets a pixel.
        let stride = c.w * 4;
        let mut data = Vec::with_capacity(c.data.len());
        for row in c.data.chunks_exact(stride).rev() {
            data.extend_from_slice(row);
        }
        fb.apply_rect(&BitmapRect {
            dest_left: 0,
            dest_top: 0,
            dest_right: w16 - 1,
            dest_bottom: h16 - 1,
            width: w16,
            height: h16,
            bits_per_pixel: 32,
            flags: 0,
            data: &data,
        })?;
        Ok(Capture {
            screenshot: Screenshot::from_framebuffer(&fb, provenance),
            unrendered_orders: self.unrendered_orders(),
            unsupported: self.unsupported(),
        })
    }

    /// The pixels of a screenshot as R, G, B, A (32 bpp screenshots only).
    #[must_use]
    pub fn screenshot_rgba8888(pixels: &Pixels) -> Option<Vec<u8>> {
        if pixels.bits_per_pixel() != 32 {
            return None;
        }
        let mut v = pixels.data().to_vec();
        bgra_to_rgba8888(&mut v);
        Some(v)
    }

    fn count(&mut self, k: Unsupported) {
        let n = self.counts.entry(k).or_insert(0);
        *n = n.saturating_add(1);
    }

    fn mark(&mut self, r: Option<Rect>) {
        self.dirty = merge(self.dirty, r);
    }

    /// Apply one session event. Events that carry no display content (connection steps, channel
    /// data other than the graphics pipeline, input-related and informational updates) are not
    /// this screen's business and return `Ok(())` without a count.
    ///
    /// The graphics pipeline channel is recognised by its creation request
    /// ([`egfx::CHANNEL_NAME`]) and its reassembled messages are applied as they arrive; the
    /// caller still owns the replies (capabilities, frame acknowledgements).
    ///
    /// # Errors
    ///
    /// Whatever the `apply_*` method for the event returns. The canvas is not changed by a failed
    /// Bitmap Update; other methods say what they leave behind.
    pub fn on_event(&mut self, event: &Event) -> Result<(), Error> {
        match event {
            Event::ServerCapabilities { capabilities, .. } => {
                for c in capabilities {
                    if let CapabilitySet::Bitmap(b) = c {
                        self.on_desktop(
                            b.desktop_width,
                            b.desktop_height,
                            b.preferred_bits_per_pixel,
                        )?;
                    }
                }
                Ok(())
            }
            Event::DeactivateAll => {
                self.awaiting_reactivation = true;
                // Rec. ITU-T T.128 (06/2008) has the desktop save cache reset when sharing ends.
                self.draw.target = Target::Screen;
                self.draw.saved.clear();
                Ok(())
            }
            Event::Bitmap(b) => self.apply_bitmap_update(b),
            Event::Palette(p) => self.apply_palette_update(p),
            Event::Orders(o) => {
                self.apply_orders(o);
                Ok(())
            }
            Event::Pointer(p) => self.apply_pointer(p),
            Event::SurfaceCommands(c) => self.apply_surface_commands(c),
            Event::Dvc(DvcPdu::CreateRequest {
                channel_id, name, ..
            }) if name == egfx::CHANNEL_NAME => {
                self.egfx_channel = Some(*channel_id);
                Ok(())
            }
            Event::Dvc(DvcPdu::Close { channel_id }) if Some(*channel_id) == self.egfx_channel => {
                self.egfx_channel = None;
                Ok(())
            }
            Event::DvcMessage { channel_id, data } if Some(*channel_id) == self.egfx_channel => {
                self.apply_egfx_message(data)
            }
            _ => Ok(()),
        }
    }

    /// A Demand Active's desktop size and depth. The canvas is kept when the size is unchanged
    /// (a reactivation) and replaced by a cleared one otherwise.
    fn on_desktop(&mut self, w: u16, h: u16, depth: u16) -> Result<(), Error> {
        self.awaiting_reactivation = false;
        self.server_depth = Some(depth);
        if self.size() != Some((usize::from(w), usize::from(h))) {
            self.set_desktop_size(w, h)?;
        }
        Ok(())
    }

    /// Set the memory bounds of the drawing-order caches. Every bitmap and offscreen entry held
    /// is dropped, as is every glyph, so call it before the first order.
    pub fn set_order_limits(&mut self, limits: OrderLimits) {
        let d = &mut self.draw;
        d.limits = limits;
        d.bitmaps.clear();
        d.bitmap_bytes = 0;
        d.glyphs = glyph::GlyphCache::default();
        d.offscreen.clear();
        d.offscreen_bytes = 0;
        if d.target != Target::Screen {
            d.target = Target::Missing;
        }
    }

    /// Execute the drawing orders of one update, in order, on the canvas or on the offscreen
    /// surface a Switch Surface selected. What is executed and what is only counted is in the
    /// module documentation. It never fails: an order that is inconsistent, names something not
    /// held or is past the work budget ([`ORDER_WORK_FACTOR`]) is counted and the next one is
    /// processed (MS-RDPEGDI 3.2.5.1.1.1 says an order naming invalid items SHOULD be ignored).
    pub fn apply_orders(&mut self, orders: &[Order]) {
        let canvas = self.canvas.as_ref().map_or(0, |c| c.w * c.h);
        let biggest = self.draw.offscreen.values().map(|s| s.w * s.h).max();
        self.draw.work = ORDER_WORK_FACTOR
            .saturating_mul(to_u64(canvas.max(biggest.unwrap_or(0))))
            .max(MIN_ORDER_WORK);
        for o in orders {
            let (done, kind) = match o {
                Order::Primary { bounds, order } => {
                    let bounds = bounds.map(|b| Area::inclusive(b.left, b.top, b.right, b.bottom));
                    (self.primary(bounds, order), Unsupported::PrimaryOrder)
                }
                Order::SwitchSurface { bitmap_id } => {
                    (self.switch_surface(*bitmap_id), Unsupported::OffscreenOrder)
                }
                Order::CreateOffscreenBitmap(c) => {
                    for &id in c.delete_list.iter().flatten() {
                        self.draw.forget_offscreen(id);
                    }
                    (
                        self.create_offscreen(c.offscreen_bitmap_id, c.cx, c.cy),
                        Unsupported::OffscreenOrder,
                    )
                }
                Order::StreamBitmapFirst(_) | Order::StreamBitmapNext(_) => {
                    (false, Unsupported::OffscreenOrder)
                }
                Order::CreateNineGridBitmap(_) | Order::GdiPlusDraw(_) | Order::GdiPlusCache(_) => {
                    (false, Unsupported::NineGridOrGdiPlusOrder)
                }
                Order::CacheBitmapV1(c) => {
                    let data = c.compr_hdr.iter().flatten().chain(&c.data).copied();
                    let stored = self.cache_bitmap(
                        (c.cache_id, c.cache_index),
                        (u16::from(c.width), u16::from(c.height)),
                        u16::from(c.bits_per_pixel),
                        stream_flags(c.compressed, c.compr_hdr.is_some()),
                        &data.collect::<Vec<u8>>(),
                    );
                    (stored, Unsupported::CacheOrder)
                }
                Order::CacheBitmapV2(c) => (self.cache_bitmap_v2(c), Unsupported::CacheOrder),
                Order::CacheBitmapV3(c) => (self.cache_bitmap_v3(c), Unsupported::CacheOrder),
                Order::CacheColorTable(c) => {
                    let table = c.colors.iter().map(|q| [q.blue, q.green, q.red]).collect();
                    let slot = self.draw.color_tables.get_mut(usize::from(c.cache_index));
                    (
                        slot.map(|s| *s = Some(table)).is_some(),
                        Unsupported::CacheOrder,
                    )
                }
                Order::CacheBrush(c) => (self.cache_brush(c), Unsupported::CacheOrder),
                Order::CacheGlyphV1(c) => (self.cache_glyph_v1(c), Unsupported::CacheOrder),
                Order::CacheGlyphV2(c) => (self.cache_glyph_v2(c), Unsupported::CacheOrder),
                Order::SecondaryUnknown { .. } => (false, Unsupported::CacheOrder),
                // A frame marker draws nothing; a windowing order describes windows, not pixels
                // (a RAIL client applies it to its window table).
                Order::FrameMarker { .. } | Order::Window(_) => continue,
                // Composition orders change the surface manager's state, not the picture.
                Order::CompDesk(c) => {
                    let done = self.composition.process(c).is_ok();
                    (done, Unsupported::CompositionOrderRefused)
                }
            };
            if !done {
                self.count(kind);
            }
        }
    }

    fn switch_surface(&mut self, id: u16) -> bool {
        let d = &mut self.draw;
        d.target = if id == SCREEN_BITMAP_SURFACE {
            Target::Screen
        } else if d.offscreen.contains_key(&id) {
            Target::Offscreen(id)
        } else {
            Target::Missing
        };
        d.target != Target::Missing
    }

    fn create_offscreen(&mut self, id: u16, w: u16, h: u16) -> bool {
        let was_target = self.draw.target == Target::Offscreen(id);
        let d = &mut self.draw;
        d.forget_offscreen(id);
        let (w, h) = (usize::from(w), usize::from(h));
        let room = d.limits.offscreen_bytes.saturating_sub(d.offscreen_bytes);
        if id == SCREEN_BITMAP_SURFACE
            || check_size(w, h, room.saturating_sub(ENTRY_OVERHEAD)).is_err()
            || !d.charge(w * h)
        {
            return false;
        }
        let Ok(s) = Surface::new(w, h) else {
            return false;
        };
        d.offscreen_bytes += s.bytes() + ENTRY_OVERHEAD;
        d.offscreen.insert(id, s);
        if was_target {
            d.target = Target::Offscreen(id);
        }
        true
    }

    fn cache_brush(&mut self, c: &CacheBrush) -> bool {
        if c.bitmap_format != brush_format::BMF_1BPP || c.cache_entry >= BRUSH_ENTRIES {
            return false;
        }
        match c.data() {
            Ok(BrushData::Mono(rows)) if c.cx == 8 && c.cy == 8 => {
                self.draw.brushes.insert(c.cache_entry, rows);
                true
            }
            _ => {
                self.draw.brushes.remove(&c.cache_entry);
                false
            }
        }
    }

    fn cache_bitmap_v2(&mut self, c: &CacheBitmapV2) -> bool {
        let bpp = match c.bits_per_pixel_id {
            3 => 8,
            4 => 16,
            5 => 24,
            6 => 32,
            _ => 0,
        };
        let data = c.compr_hdr.iter().flatten().chain(&c.data).copied();
        // With `CBR2_DO_NOT_CACHE` the cache index is 32767, the index a later order names.
        self.cache_bitmap(
            (c.cache_id, c.cache_index),
            (c.width, c.height),
            bpp,
            stream_flags(c.compressed, c.compr_hdr.is_some()),
            &data.collect::<Vec<u8>>(),
        )
    }

    /// Empty the slot `key` and say whether a bitmap of `w` by `h` pixels of `octets` each may be
    /// decoded into it.
    fn bitmap_room(&mut self, key: (u8, u16), w: usize, h: usize, octets: usize) -> bool {
        let d = &mut self.draw;
        d.forget_bitmap(key);
        let room = (d.limits.bitmap_cache_bytes)
            .saturating_sub(d.bitmap_bytes)
            .saturating_sub(d.glyphs.bytes());
        let fits = w > 0
            && h > 0
            && key.0 < BITMAP_CACHES
            && w.checked_mul(h)
                .and_then(|n| n.checked_mul(octets))
                .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
                .is_some_and(|n| n <= room);
        fits && d.charge(w * h)
    }

    fn keep_bitmap(&mut self, key: (u8, u16), bitmap: CachedBitmap) {
        self.draw.bitmap_bytes += bitmap.data.len() + ENTRY_OVERHEAD;
        self.draw.bitmaps.insert(key, bitmap);
    }

    /// Decode a Cache Bitmap revision 1 or 2 stream (MS-RDPBCGR 2.2.9.1.1.3.1.2.2) and keep it.
    fn cache_bitmap(
        &mut self,
        key: (u8, u16),
        (width, height): (u16, u16),
        bpp: u16,
        flags: u16,
        data: &[u8],
    ) -> bool {
        let (w, h) = (usize::from(width), usize::from(height));
        // A 15 bpp session names its data with the id of 16 bpp.
        let bpp = if bpp == 16 && self.server_depth == Some(15) {
            15
        } else {
            bpp
        };
        let indexed = bpp == 8;
        let octets = if indexed { 1 } else { 4 };
        if !self.bitmap_room(key, w, h, octets) || !matches!(bpp, 8 | 15 | 16 | 24 | 32) {
            return false;
        }
        let rect = BitmapRect {
            dest_left: 0,
            dest_top: 0,
            dest_right: width - 1,
            dest_bottom: height - 1,
            width,
            height,
            bits_per_pixel: bpp,
            flags,
            data,
        };
        let decoded =
            Framebuffer::new(width, height, bpp).and_then(|mut f| f.apply_rect(&rect).map(|()| f));
        let Ok(fb) = decoded else {
            return false;
        };
        let mut px = Vec::with_capacity(w * h * octets);
        for y in 0..height {
            for x in 0..width {
                let v = fb.pixel(x, y).unwrap_or(0);
                if indexed {
                    px.push(u8::try_from(v & 0xFF).unwrap_or(0));
                } else {
                    let [b, g, r] = to_bgr(bpp, v, &[]);
                    px.extend_from_slice(&[b, g, r, 0xFF]);
                }
            }
        }
        let bitmap = CachedBitmap {
            w,
            h,
            indexed,
            data: px,
        };
        self.keep_bitmap(key, bitmap);
        true
    }

    /// Cache Bitmap revision 3: the `NSCodec` and `RemoteFX` payloads the screen already decodes
    /// for Surface Bits. The layout of unencoded data (`codecID` 0) is not stated.
    fn cache_bitmap_v3(&mut self, c: &CacheBitmapV3) -> bool {
        let key = (c.cache_id, c.cache_index);
        let Ok(ext) = c.extended_bitmap_data() else {
            self.draw.forget_bitmap(key);
            return false;
        };
        let (w, h) = (usize::from(ext.width), usize::from(ext.height));
        let id = ext.codec_id;
        if !self.bitmap_room(key, w, h, 4) || id == 0 {
            return false;
        }
        let data = if Some(id) == self.nscodec_id {
            let Ok(mut px) = nscodec::decode(&ext.data, ext.width, ext.height) else {
                return false;
            };
            bgra_to_rgba8888(&mut px);
            px
        } else if Some(id) == self.rfx_id {
            let Ok(mut s) = Surface::new(w, h) else {
                return false;
            };
            if apply_rfx(&mut s, 0, 0, &ext.data).is_err() {
                return false;
            }
            s.data
        } else {
            return false;
        };
        if Some(data.len()) != px_bytes(w, h) {
            return false;
        }
        let bitmap = CachedBitmap {
            w,
            h,
            indexed: false,
            data,
        };
        self.keep_bitmap(key, bitmap);
        true
    }

    fn palettized(&self) -> bool {
        self.server_depth.is_some_and(|d| d <= 8)
    }

    fn palette_colour(&self, index: u8) -> u32 {
        let entry = self.palette.palette().get(usize::from(index)).copied();
        let [r, g, b] = entry.unwrap_or([0; 3]);
        u32::from_le_bytes([b, g, r, 0])
    }

    /// A `TS_COLOR` as `0x00RRGGBB` (MS-RDPEGDI 2.2.2.2.1.1.1.8).
    fn colour(&self, c: Color) -> u32 {
        if self.palettized() {
            self.palette_colour(c.red_or_index)
        } else {
            u32::from_le_bytes([c.blue, c.green, c.red_or_index, 0])
        }
    }

    /// The pattern a brush describes: `Ok(None)` is the null brush, `Err` a brush not painted.
    fn pattern(&self, brush: Brush, fore: Color, back: Color) -> Result<Option<Pattern>, ()> {
        let mono = |rows| {
            Ok(Some(Pattern::Mono {
                rows,
                fore: self.colour(fore),
                back: self.colour(back),
                org_x: i64::from(brush.org_x),
                org_y: i64::from(brush.org_y),
            }))
        };
        if brush.style & TS_CACHED_BRUSH != 0 {
            if brush.style & 0x0F != brush_format::BMF_1BPP {
                return Err(());
            }
            return mono(*self.draw.brushes.get(&brush.hatch).ok_or(())?);
        }
        match brush.style {
            BS_SOLID => Ok(Some(Pattern::Solid(self.colour(fore)))),
            BS_NULL => Ok(None),
            BS_PATTERN => {
                // `BrushHatch` is the bottom row and `BrushExtra` the rest, going up.
                let mut rows = [brush.hatch; 8];
                rows[1..].copy_from_slice(&brush.extra);
                mono(rows)
            }
            _ => Err(()),
        }
    }

    fn drawing_surface(&self) -> Option<&Surface> {
        match self.draw.target {
            Target::Screen => self.canvas.as_ref(),
            Target::Offscreen(id) => self.draw.offscreen.get(&id),
            Target::Missing => None,
        }
    }

    fn source_of(&self, from: Src) -> Option<SourceOf<'_>> {
        match from {
            Src::Nothing => None,
            Src::Screen => self.canvas.as_ref().map(SourceOf::Surface),
            Src::Snapshot => self.draw.snapshot.as_ref().map(SourceOf::Surface),
            Src::Cache {
                id: 0xFF, index, ..
            } => self.draw.offscreen.get(&index).map(SourceOf::Surface),
            Src::Cache { id, index, table } => {
                let bitmap = self.draw.bitmaps.get(&(id, index))?;
                let table = self.draw.color_tables.get(usize::from(table));
                let table = table.and_then(|t| t.as_deref());
                (!bitmap.indexed || table.is_some()).then_some(SourceOf::Bitmap(bitmap, table))
            }
        }
    }

    /// Run `blt` over one rectangle of the drawing surface. `true` when every pixel the order
    /// names on the surface was painted.
    fn blt(&mut self, blt: &Blt, rect: Area, from: Src) -> bool {
        let (mut rop, mut pattern) = (blt.rop, blt.pattern);
        if self.palettized() {
            match rop {
                // All-zero and all-one indices are palette entries, not black and white.
                0x00 | 0xFF => {
                    pattern = Some(Pattern::Solid(self.palette_colour(rop)));
                    rop = ROP_PATCOPY;
                }
                ROP_SRCCOPY | ROP_PATCOPY => {}
                _ => return false,
            }
        }
        let Some(dst) = self.drawing_surface() else {
            return false;
        };
        let mut part = rect.and(Area::whole(dst));
        if let Some(b) = blt.bounds {
            part = part.and(b);
        }
        if part.is_empty() {
            return true;
        }
        let mut whole = true;
        if from != Src::Nothing {
            let Some(source) = self.source_of(from) else {
                return false;
            };
            // Pixels outside the source are unknown: the rest is painted and the order counted.
            let inside = part.and(source.area().moved(-blt.dx, -blt.dy));
            whole = inside.pixels() == part.pixels();
            part = inside;
            if part.is_empty() {
                return whole;
            }
        }
        if !self.draw.charge(part.pixels()) {
            return false;
        }
        // The whole source is read before the first pixel is written, so the two may overlap.
        let src = self
            .source_of(from)
            .map_or_else(Vec::new, |s| s.read(part.moved(blt.dx, blt.dy)));
        self.paint(part, rop, pattern.as_ref(), &src);
        whole
    }

    /// Write `part` of the drawing surface, which lies inside it.
    fn paint(&mut self, part: Area, rop: u8, pattern: Option<&Pattern>, src: &[u32]) {
        let target = self.draw.target;
        let dst = match target {
            Target::Screen => self.canvas.as_mut(),
            Target::Offscreen(id) => self.draw.offscreen.get_mut(&id),
            Target::Missing => None,
        };
        let Some(dst) = dst else {
            return;
        };
        rop_area(dst, part, rop, pattern, src);
        if target == Target::Screen {
            self.mark(Some(Surface::rect_of(part.x0, part.y0, part.x1, part.y1)));
            if self.palettized() {
                self.drawn_palettized = true;
            }
        }
    }

    /// Run `blt` over every rectangle of a list, each cut to the order's own rectangle.
    fn blt_list(
        &mut self,
        blt: &Blt,
        outer: Area,
        rects: Result<Vec<DeltaRect>, Error>,
        from: Src,
    ) -> bool {
        let Ok(rects) = rects else {
            return false;
        };
        let mut done = self.draw.target != Target::Missing;
        for r in rects {
            let area = Area::sized(r.left, r.top, r.width, r.height).and(outer);
            done &= self.blt(blt, area, from);
        }
        done
    }

    /// `MultiScrBlt` is one screen copy cut to a list of rectangles, so every rectangle reads the
    /// screen as it was before the order: a copy of the source area is taken first.
    fn multi_scr_blt(
        &mut self,
        mut blt: Blt,
        outer: Area,
        rects: Result<Vec<DeltaRect>, Error>,
    ) -> bool {
        let Some(canvas) = self.canvas.as_ref() else {
            return false;
        };
        let mut source = outer;
        if let Some(b) = blt.bounds {
            source = source.and(b);
        }
        let source = source.moved(blt.dx, blt.dy).and(Area::whole(canvas));
        if !self.draw.charge(source.pixels()) {
            return false;
        }
        let (w, h) = if source.is_empty() {
            (0, 0)
        } else {
            (source.width(), source.height())
        };
        let mut data = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            let at = canvas.at(source.x0, source.y0 + to_i64(y));
            data.extend_from_slice(&canvas.data[at..at + w * 4]);
        }
        self.draw.snapshot = Some(Surface { w, h, data });
        blt.dx -= source.x0;
        blt.dy -= source.y0;
        let done = self.blt_list(&blt, outer, rects, Src::Snapshot);
        self.draw.snapshot = None;
        done
    }

    /// A blit with a brush: `Err` when the brush is one not painted, `Ok(None)` when the null
    /// brush leaves nothing to paint.
    fn brush_blt(
        &self,
        rop: u8,
        brush: Brush,
        (fore, back): (Color, Color),
        bounds: Option<Area>,
    ) -> Result<Option<Blt>, ()> {
        let pattern = if rop3::depends_on_pattern(rop) {
            match self.pattern(brush, fore, back)? {
                Some(p) => Some(p),
                None => return Ok(None),
            }
        } else {
            None
        };
        Ok(Some(Blt {
            rop,
            pattern,
            dx: 0,
            dy: 0,
            bounds,
        }))
    }

    /// Fill with one colour (`OpaqueRect`): a pattern copy of a solid brush.
    fn fill_blt(&self, colour: Color, bounds: Option<Area>) -> Blt {
        Blt {
            rop: ROP_PATCOPY,
            pattern: Some(Pattern::Solid(self.colour(colour))),
            dx: 0,
            dy: 0,
            bounds,
        }
    }

    /// The source of a `MemBlt` or `Mem3Blt` at `(left, top)`: `cacheId` and `cacheIndex`, and
    /// the offset. `nYSrc` is inverted: MS-RDPEGDI 2.2.2.2.1.1.2.9 gives
    /// `ActualYSrc = (SourceBitmapHeight - nHeight) - nYSrc`, a row counted the way the cached
    /// data is stored, bottom-up, so the top row of the block is `nYSrc` rows below the top of
    /// the bitmap.
    fn memory_source(
        cache_id: u16,
        index: u16,
        (left, top): (i16, i16),
        (x_src, y_src): (i16, i16),
    ) -> (Src, i64, i64) {
        let [id, table] = cache_id.to_le_bytes();
        (
            Src::Cache { id, index, table },
            i64::from(x_src) - i64::from(left),
            i64::from(y_src) - i64::from(top),
        )
    }

    fn save_bitmap(&mut self, o: &SaveBitmap, bounds: Option<Area>) -> bool {
        // The order saves a rectangle of the screen image, not of an offscreen surface.
        if self.draw.target != Target::Screen {
            return false;
        }
        let rect = Area::inclusive(o.left, o.top, o.right, o.bottom);
        let pixels = rect.pixels();
        let Some(canvas) = self.canvas.as_ref() else {
            return false;
        };
        let on_screen = rect.and(Area::whole(canvas));
        match o.operation {
            SV_SAVEBITS => {
                // Saves and restores are a stack (Rec. ITU-T T.128 (06/2008) 8.16.17): what was
                // saved at this position or beyond is gone.
                let saved = &mut self.draw.saved;
                saved.split_off(&o.saved_bitmap_position);
                let held: usize = saved.values().map(|s| s.w * s.h).sum();
                if pixels == 0
                    || on_screen.pixels() != pixels
                    || saved.len() >= MAX_SAVED
                    || held.saturating_add(pixels) > SAVE_BITMAP_PIXELS
                    || !self.draw.charge(pixels)
                {
                    return false;
                }
                let mut data = Vec::with_capacity(pixels * 4);
                for y in rect.y0..rect.y1 {
                    let at = canvas.at(rect.x0, y);
                    data.extend_from_slice(&canvas.data[at..at + rect.width() * 4]);
                }
                let surface = Surface {
                    w: rect.width(),
                    h: rect.height(),
                    data,
                };
                self.draw.saved.insert(o.saved_bitmap_position, surface);
                true
            }
            SV_RESTOREBITS => {
                let part = bounds.map_or(on_screen, |b| on_screen.and(b));
                let saved = self.draw.saved.get(&o.saved_bitmap_position);
                let Some(saved) =
                    saved.filter(|s| s.w == rect.width() && s.h == rect.height() && pixels != 0)
                else {
                    return false;
                };
                if part.is_empty() {
                    return true;
                }
                let src = SourceOf::Surface(saved).read(part.moved(-rect.x0, -rect.y0));
                if !self.draw.charge(part.pixels()) {
                    return false;
                }
                self.paint(part, ROP_SRCCOPY, None, &src);
                true
            }
            _ => false,
        }
    }

    /// Paint one primary order. `false` when it was not painted, or not whole.
    #[allow(clippy::too_many_lines)]
    fn primary(&mut self, bounds: Option<Area>, order: &PrimaryOrder) -> bool {
        if self.server_depth.is_none() || self.drawing_surface().is_none() {
            return false;
        }
        let plain = |rop| Blt {
            rop,
            pattern: None,
            dx: 0,
            dy: 0,
            bounds,
        };
        // A code that reads an operand the order does not carry makes the order inconsistent.
        let only_destination =
            |rop| !rop3::depends_on_source(rop) && !rop3::depends_on_pattern(rop);
        let screen_copy = |rop: u8, (x_src, y_src): (i16, i16), (left, top): (i16, i16)| {
            let blt = Blt {
                dx: i64::from(x_src) - i64::from(left),
                dy: i64::from(y_src) - i64::from(top),
                ..plain(rop)
            };
            (!rop3::depends_on_pattern(rop)).then_some(blt)
        };
        match order {
            PrimaryOrder::DstBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                only_destination(o.rop) && self.blt(&plain(o.rop), area, Src::Nothing)
            }
            PrimaryOrder::MultiDstBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                only_destination(o.rop)
                    && self.blt_list(&plain(o.rop), area, o.rects(), Src::Nothing)
            }
            PrimaryOrder::OpaqueRect(o) => {
                let blt = self.fill_blt(o.color, bounds);
                let area = Area::sized(o.left, o.top, o.width, o.height);
                self.blt(&blt, area, Src::Nothing)
            }
            PrimaryOrder::MultiOpaqueRect(o) => {
                let blt = self.fill_blt(o.color, bounds);
                let area = Area::sized(o.left, o.top, o.width, o.height);
                self.blt_list(&blt, area, o.rects(), Src::Nothing)
            }
            PrimaryOrder::PatBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                match self.brush_blt(o.rop, o.brush, (o.fore, o.back), bounds) {
                    _ if rop3::depends_on_source(o.rop) => false,
                    Ok(Some(blt)) => self.blt(&blt, area, Src::Nothing),
                    other => other.is_ok(),
                }
            }
            PrimaryOrder::MultiPatBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                match self.brush_blt(o.rop, o.brush, (o.fore, o.back), bounds) {
                    _ if rop3::depends_on_source(o.rop) => false,
                    Ok(Some(blt)) => self.blt_list(&blt, area, o.rects(), Src::Nothing),
                    other => other.is_ok(),
                }
            }
            PrimaryOrder::ScrBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                let from = if rop3::depends_on_source(o.rop) {
                    Src::Screen
                } else {
                    Src::Nothing
                };
                screen_copy(o.rop, (o.x_src, o.y_src), (o.left, o.top))
                    .is_some_and(|blt| self.blt(&blt, area, from))
            }
            PrimaryOrder::MultiScrBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                let Some(blt) = screen_copy(o.rop, (o.x_src, o.y_src), (o.left, o.top)) else {
                    return false;
                };
                if rop3::depends_on_source(o.rop) {
                    self.multi_scr_blt(blt, area, o.rects())
                } else {
                    self.blt_list(&blt, area, o.rects(), Src::Nothing)
                }
            }
            PrimaryOrder::MemBlt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                if rop3::depends_on_pattern(o.rop) {
                    return false;
                }
                if !rop3::depends_on_source(o.rop) {
                    return self.blt(&plain(o.rop), area, Src::Nothing);
                }
                let (from, dx, dy) = Self::memory_source(
                    o.cache_id,
                    o.cache_index,
                    (o.left, o.top),
                    (o.x_src, o.y_src),
                );
                self.blt(
                    &Blt {
                        dx,
                        dy,
                        ..plain(o.rop)
                    },
                    area,
                    from,
                )
            }
            PrimaryOrder::Mem3Blt(o) => {
                let area = Area::sized(o.left, o.top, o.width, o.height);
                let mut blt = match self.brush_blt(o.rop, o.brush, (o.fore, o.back), bounds) {
                    Ok(Some(blt)) => blt,
                    other => return other.is_ok(),
                };
                let mut from = Src::Nothing;
                if rop3::depends_on_source(o.rop) {
                    (from, blt.dx, blt.dy) = Self::memory_source(
                        o.cache_id,
                        o.cache_index,
                        (o.left, o.top),
                        (o.x_src, o.y_src),
                    );
                }
                self.blt(&blt, area, from)
            }
            PrimaryOrder::SaveBitmap(o) => self.save_bitmap(o, bounds),
            PrimaryOrder::GlyphIndex(o) => self.glyph_index(o, bounds),
            PrimaryOrder::FastIndex(o) => self.fast_index(o, bounds),
            PrimaryOrder::FastGlyph(o) => self.fast_glyph(o, bounds),
            // Which pixels a line, polygon or ellipse covers is not stated; NineGrid orders are
            // not built.
            _ => false,
        }
    }

    /// Replace the palette from one Palette Update body. Pixels already drawn at 8 bpp keep the
    /// colours they were converted with; if any exist the update is counted
    /// ([`Unsupported::PaletteAfterDraw`]).
    ///
    /// # Errors
    ///
    /// As [`Framebuffer::apply_palette_update`].
    pub fn apply_palette_update(&mut self, buf: &[u8]) -> Result<(), Error> {
        self.palette.apply_palette_update(buf)?;
        if self.drawn_palettized {
            self.count(Unsupported::PaletteAfterDraw);
        }
        Ok(())
    }

    /// Apply a Bitmap Update body (as [`Event::Bitmap`] carries it). Every rectangle is checked
    /// and decoded first; nothing is drawn if any fails.
    ///
    /// The decoded pixels are held until the update is drawn, so the geometry of every rectangle
    /// is validated, and the total of their `width x height` bounded by
    /// [`UPDATE_CANVAS_FACTOR`] times the canvas, before the first one is decoded. Each rectangle
    /// is also no larger than the canvas. A compressed rectangle without the compression header
    /// states no uncompressed size of its own; its decoded size is `width x height` and is bound
    /// by those two caps (the decoder allocates exactly that).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the desktop size is known or for a rectangle outside the canvas
    /// or larger than it; [`Error::TooLong`] when the rectangles together exceed the budget above;
    /// everything [`Framebuffer::apply_rect`] and [`crate::display::parse_bitmap_update`] return.
    pub fn apply_bitmap_update(&mut self, buf: &[u8]) -> Result<(), Error> {
        let (cw, ch) = self.size().ok_or(Error::Invalid(
            "bitmap update before the desktop size is known",
        ))?;
        let rects = parse_bitmap_update(buf)?;
        let canvas_px = cw.saturating_mul(ch);
        let budget = canvas_px.saturating_mul(UPDATE_CANVAS_FACTOR);
        let mut total = 0usize;
        for r in &rects {
            if r.width == 0
                || r.height == 0
                || r.dest_right < r.dest_left
                || r.dest_bottom < r.dest_top
            {
                return Err(Error::Invalid("bitmap rectangle"));
            }
            if usize::from(r.dest_right) >= cw || usize::from(r.dest_bottom) >= ch {
                return Err(Error::Invalid("bitmap outside the desktop"));
            }
            let area = usize::from(r.width) * usize::from(r.height);
            if area > canvas_px {
                return Err(Error::Invalid("bitmap larger than the desktop"));
            }
            total = total.saturating_add(area);
            if total > budget {
                return Err(Error::TooLong("bitmap update decoded size"));
            }
        }
        let mut ready = Vec::with_capacity(rects.len());
        let mut last_depth = None;
        for r in &rects {
            let cols = r.width.min(r.dest_right - r.dest_left + 1);
            let rows = r.height.min(r.dest_bottom - r.dest_top + 1);
            let mut tmp = Framebuffer::new(r.width, r.height, r.bits_per_pixel)?;
            tmp.apply_rect(&BitmapRect {
                dest_left: 0,
                dest_top: 0,
                dest_right: cols - 1,
                dest_bottom: rows - 1,
                width: r.width,
                height: r.height,
                bits_per_pixel: r.bits_per_pixel,
                flags: r.flags,
                data: r.data,
            })?;
            let mut px =
                Vec::with_capacity(px_bytes(usize::from(cols), usize::from(rows)).unwrap_or(0));
            for y in 0..rows {
                for x in 0..cols {
                    let v = tmp.pixel(x, y).unwrap_or(0);
                    let [b, g, rr] = to_bgr(r.bits_per_pixel, v, self.palette.palette());
                    px.extend_from_slice(&[b, g, rr, 0xFF]);
                }
            }
            last_depth = Some(r.bits_per_pixel);
            ready.push((r.dest_left, r.dest_top, cols, rows, px));
        }
        let mut dirty = None;
        if let Some(c) = self.canvas.as_mut() {
            for (l, t, cols, rows, px) in &ready {
                let r = c.blit(
                    i64::from(*l),
                    i64::from(*t),
                    usize::from(*cols),
                    usize::from(*rows),
                    px,
                    false,
                );
                dirty = merge(dirty, r);
            }
        }
        if last_depth == Some(8) {
            self.drawn_palettized = true;
        }
        if last_depth.is_some() {
            self.last_depth = last_depth;
        }
        self.mark(dirty);
        Ok(())
    }

    /// Apply a list of fast-path Surface Commands.
    ///
    /// # Errors
    ///
    /// The first command that fails stops the list; earlier commands stay applied.
    pub fn apply_surface_commands(&mut self, cmds: &[SurfaceCommand]) -> Result<(), Error> {
        for c in cmds {
            match c {
                SurfaceCommand::SetBits(b) | SurfaceCommand::StreamBits(b) => {
                    self.apply_surface_bits(b)?;
                }
                // A frame marker draws nothing.
                SurfaceCommand::FrameMarker { .. } => {}
            }
        }
        Ok(())
    }

    fn apply_surface_bits(&mut self, b: &SurfaceBits) -> Result<(), Error> {
        let id = b.bitmap.codec_id;
        let (left, top) = (i64::from(b.dest_left), i64::from(b.dest_top));
        if self.canvas.is_none() {
            return Err(Error::Invalid(
                "surface bits before the desktop size is known",
            ));
        }
        let dirty = if Some(id) == self.nscodec_id && id != 0 {
            let px = nscodec::decode(&b.bitmap.data, b.bitmap.width, b.bitmap.height)?;
            self.canvas.as_mut().and_then(|c| {
                c.blit(
                    left,
                    top,
                    usize::from(b.bitmap.width),
                    usize::from(b.bitmap.height),
                    &px,
                    true,
                )
            })
        } else if Some(id) == self.rfx_id && id != 0 {
            match self.canvas.as_mut() {
                Some(c) => apply_rfx(c, left, top, &b.bitmap.data)?,
                None => None,
            }
        } else if id == 0 && b.bitmap.bpp == 32 {
            self.blit_unencoded(left, top, &b.bitmap)?
        } else {
            self.count(if id == 0 {
                Unsupported::SurfaceBitsUnencoded
            } else {
                Unsupported::SurfaceBitsUnknownCodec
            });
            None
        };
        self.mark(dirty);
        Ok(())
    }

    /// Draw 32 bpp surface bits with `codecID` 0: four octets a pixel in B, G, R, unused order, no row padding, the
    /// bottom row first. MS-RDPBCGR 2.2.9.2.1.1 only says the data needs no decoding; the pixel and row order are
    /// those of an uncompressed Bitmap Update (2.2.9.1.1.3.1.2.2), a chosen reading (`docs/notes/screen.md`).
    fn blit_unencoded(
        &mut self,
        left: i64,
        top: i64,
        bitmap: &ExBitmapData,
    ) -> Result<Option<Rect>, Error> {
        let (w, h) = (usize::from(bitmap.width), usize::from(bitmap.height));
        if px_bytes(w, h) != Some(bitmap.data.len()) {
            return Err(Error::Invalid("unencoded surface bits length"));
        }
        if bitmap.data.is_empty() {
            return Ok(None);
        }
        let mut top_down = Vec::with_capacity(bitmap.data.len());
        for row in bitmap.data.chunks_exact(w * 4).rev() {
            top_down.extend_from_slice(row);
        }
        Ok(self
            .canvas
            .as_mut()
            .and_then(|c| c.blit(left, top, w, h, &top_down, false)))
    }

    /// Apply a pointer update.
    ///
    /// A Color Pointer or New Pointer image may be at most [`MAX_POINTER_DIM`] (96) pixels each
    /// way and a Large Pointer image [`MAX_LARGE_POINTER_DIM`] (384); the limits are those of
    /// [`crate::update`], which read them from MS-RDPBCGR. The screen checks them itself, before
    /// the masks are converted, because a conversion allocates four octets per pixel from masks
    /// that carry one bit or less (a 65535 x 256 1-bpp pointer would otherwise store 63 MiB).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the mask lengths disagree with the dimensions or a dimension is
    /// above the limit.
    pub fn apply_pointer(&mut self, p: &PointerUpdate) -> Result<(), Error> {
        match p {
            PointerUpdate::Position(pt) => self.pointer_pos = Some((pt.x, pt.y)),
            PointerUpdate::Hidden => self.pointer = PointerState::Hidden,
            PointerUpdate::Default => self.pointer = PointerState::Default,
            PointerUpdate::Color(c) => self.store_pointer(c, 24)?,
            PointerUpdate::New(n) => self.store_pointer(&n.pointer, n.xor_bpp)?,
            PointerUpdate::Large(l) => self.store_large(l)?,
            PointerUpdate::Cached(i) => {
                if self.pointer_cache.contains_key(i) {
                    self.pointer = PointerState::Shape(*i);
                } else {
                    self.count(Unsupported::PointerNotStored);
                }
            }
        }
        Ok(())
    }

    fn store_pointer(&mut self, c: &ColorPointer, xor_bpp: u16) -> Result<(), Error> {
        if c.width > MAX_POINTER_DIM || c.height > MAX_POINTER_DIM {
            return Err(Error::Invalid("pointer dimensions above 96"));
        }
        self.put_pointer(
            c.cache_index,
            c.hot_spot.x,
            c.hot_spot.y,
            (c.width, c.height),
            xor_bpp,
            &c.xor_mask,
            &c.and_mask,
        )
    }

    fn store_large(&mut self, l: &LargePointer) -> Result<(), Error> {
        if l.width > MAX_LARGE_POINTER_DIM || l.height > MAX_LARGE_POINTER_DIM {
            return Err(Error::Invalid("pointer dimensions above 384"));
        }
        self.put_pointer(
            l.cache_index,
            l.hot_spot.x,
            l.hot_spot.y,
            (l.width, l.height),
            l.xor_bpp,
            &l.xor_mask,
            &l.and_mask,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn put_pointer(
        &mut self,
        index: u16,
        hot_x: u16,
        hot_y: u16,
        size: (u16, u16),
        xor_bpp: u16,
        xor: &[u8],
        and: &[u8],
    ) -> Result<(), Error> {
        if index >= MAX_POINTER_CACHE {
            self.count(Unsupported::PointerNotStored);
            return Ok(());
        }
        match pointer_to_rgba(size.0, size.1, xor_bpp, xor, and)? {
            None => self.count(Unsupported::PointerNotStored),
            Some((rgba, invert)) => {
                if invert {
                    self.count(Unsupported::PointerInvertPixels);
                }
                self.pointer_cache.insert(
                    index,
                    PointerShape {
                        width: size.0,
                        height: size.1,
                        hot_x,
                        hot_y,
                        rgba,
                    },
                );
                self.pointer = PointerState::Shape(index);
            }
        }
        Ok(())
    }

    /// Decode a reassembled graphics pipeline channel message (RDP 8.0 bulk decompression with
    /// the screen's own history) and apply its commands in order.
    ///
    /// # Errors
    ///
    /// Decoding errors, then the first command error; earlier commands stay applied.
    pub fn apply_egfx_message(&mut self, data: &[u8]) -> Result<(), Error> {
        let pdus = Pdu::decode_segmented_with(data, &mut self.rdp8)?;
        self.reset_work();
        for p in &pdus {
            self.apply_egfx_pdu(p)?;
        }
        Ok(())
    }

    /// Start a work budget: [`EGFX_WORK_FACTOR`] times the larger of the canvas and the biggest
    /// surface, in pixels, plus an allowance to zero new surfaces and canvases.
    fn reset_work(&mut self) {
        let canvas = self.canvas.as_ref().map_or(0, |c| c.w * c.h);
        let biggest = self.surfaces.values().map(|s| s.w * s.h).max().unwrap_or(0);
        self.work = Work {
            fill: EGFX_WORK_FACTOR.saturating_mul(to_u64(canvas.max(biggest))),
            create: to_u64((MAX_CANVAS_BYTES + MAX_SURFACE_BYTES) / 4),
        };
    }

    /// Spend `cost` pixels of the fill budget, or refuse before anything changed.
    fn charge(&mut self, cost: u64) -> Result<(), Error> {
        if cost > self.work.fill {
            return Err(Error::TooLong("graphics pipeline work budget"));
        }
        self.work.fill -= cost;
        Ok(())
    }

    /// Spend `pixels` of the allocation allowance, and make the fill budget at least
    /// [`EGFX_WORK_FACTOR`] times them (a message that makes a surface may fill it).
    fn charge_create(&mut self, pixels: usize) -> Result<(), Error> {
        let px = to_u64(pixels);
        if px > self.work.create {
            return Err(Error::TooLong("graphics pipeline allocation budget"));
        }
        self.work.create -= px;
        self.work.fill = self.work.fill.max(EGFX_WORK_FACTOR.saturating_mul(px));
        Ok(())
    }

    fn surfaces_bytes(&self) -> usize {
        self.surfaces.values().map(Surface::bytes).sum()
    }

    fn cache_bytes(&self) -> usize {
        self.cache.values().map(Surface::bytes).sum()
    }

    /// Copy the part of a surface that changed to the canvas, if the surface is mapped to the
    /// output.
    fn touch(&mut self, id: u16, r: Option<Rect>) {
        let (Some(r), Some(&(ox, oy))) = (r, self.mapped.get(&id)) else {
            return;
        };
        let Some(s) = self.surfaces.get(&id) else {
            return;
        };
        let (Ok(l), Ok(t), Ok(rr), Ok(b)) = (
            u16::try_from(r.left),
            u16::try_from(r.top),
            u16::try_from(r.right),
            u16::try_from(r.bottom),
        ) else {
            return;
        };
        let Some((x0, y0, w, h, px)) = s.extract(l, t, rr, b) else {
            return;
        };
        // The copy is charged after it was made, so the state stays consistent: the budget may be
        // overdrawn by one surface and the next command then refuses.
        self.work.fill = self.work.fill.saturating_sub(to_u64(w * h));
        let d = self
            .canvas
            .as_mut()
            .and_then(|c| c.blit(ox + x0, oy + y0, w, h, &px, false));
        self.mark(d);
    }

    fn unknown(&mut self) {
        self.count(Unsupported::EgfxUnknownTarget);
    }

    /// Apply one graphics pipeline command (MS-RDPEGFX). Commands with no pixel effect (frame
    /// start and end, capability and cache-import PDUs, delete encoding context, and the
    /// client-to-server PDUs) return `Ok(())` without a count.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a surface or reset above the size bounds, [`Error::Invalid`]
    /// for an inconsistent rectangle or a payload that does not decode, [`Error::TooLong`] for a
    /// command with more than [`MAX_EGFX_RECTS`] rectangles or points, or when the work budget is
    /// spent.
    ///
    /// Work budget: one call to this method, or one reassembled message
    /// ([`Screen::apply_egfx_message`]), may fill and copy at most [`EGFX_WORK_FACTOR`] times the
    /// larger of the canvas and the largest surface, in pixels (every rectangle costs at least
    /// one), and zero new surfaces and canvases up to the byte caps' worth of pixels. A solid
    /// fill, surface copy or cache copy that would exceed it is refused as a whole and changes
    /// nothing; the copy of a changed region to the output is charged after the fact. Without the
    /// budget 20 rectangles of 8192 x 8192 (160 octets) cost about 1.3 billion pixel writes.
    pub fn apply_egfx(&mut self, pdu: &Pdu) -> Result<(), Error> {
        self.reset_work();
        self.apply_egfx_pdu(pdu)
    }

    /// Paint what an [`EgfxClient`] has put in its graphics output buffer onto the canvas, so an
    /// EGFX session and the Bitmap Update path share one canvas, one dirty rectangle
    /// ([`Screen::dirty`]) and one snapshot.
    ///
    /// The driver is the decoder (it keeps the surfaces, the cache and the progressive tile state);
    /// the screen only copies. The canvas is resized to the output buffer when the sizes differ
    /// (a `ResetGraphics`: the canvas is replaced by the output, all of it dirty). Otherwise the
    /// rectangles of [`EgfxClient::take_damage`] are copied, clipped to the output, and each is
    /// marked dirty. Alpha is dropped, as everywhere on the canvas. Call it after the channel's
    /// messages were delivered to the driver, as often as a picture is wanted; with no output yet
    /// (no `ResetGraphics`) it does nothing.
    ///
    /// Use one EGFX route per session: this one, or [`Screen::apply_egfx_message`] and
    /// [`Screen::on_event`], which decode the channel themselves with their own surfaces. Both
    /// draw on the same canvas, but their surfaces and caches are separate.
    ///
    /// What the driver could not draw is in its events: pass them to
    /// [`Screen::count_egfx_events`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] when the output buffer is above this screen's canvas bounds. The
    /// damage list is then left in the driver.
    pub fn apply_egfx_client(&mut self, client: &EgfxClient) -> Result<(), Error> {
        let Some((w, h)) = client.with_output(|o| (o.width, o.height)) else {
            return Ok(());
        };
        let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else {
            return Err(Error::Unsupported("graphics output above MAX_DIMENSION"));
        };
        let (wu, hu) = (usize::from(w16), usize::from(h16));
        let resized = self.size() != Some((wu, hu));
        if resized {
            self.set_desktop_size(w16, h16)?;
        }
        let damage = client.take_damage();
        let area: u64 = damage
            .iter()
            .map(|r| {
                u64::from(r.right.min(w).saturating_sub(r.left))
                    * u64::from(r.bottom.min(h).saturating_sub(r.top))
            })
            .fold(0, u64::saturating_add);
        let everything = Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        let rects: Vec<Rect> = if resized || area >= u64::from(w) * u64::from(h) {
            vec![everything]
        } else {
            damage
                .iter()
                .map(|r| Rect {
                    left: r.left,
                    top: r.top,
                    right: r.right,
                    bottom: r.bottom,
                })
                .collect()
        };
        let Some(canvas) = self.canvas.as_mut() else {
            return Ok(());
        };
        let dirty = client
            .with_output(|o| {
                let mut dirty = None;
                for r in &rects {
                    let (l, t) = (r.left.min(w), r.top.min(h));
                    let (rr, b) = (r.right.min(w), r.bottom.min(h));
                    if l >= rr || t >= b {
                        continue;
                    }
                    let (l, t, rr, b) = (l as usize, t as usize, rr as usize, b as usize);
                    let mut px = Vec::with_capacity((rr - l) * (b - t) * 4);
                    for y in t..b {
                        px.extend_from_slice(&o.bgra[(y * wu + l) * 4..(y * wu + rr) * 4]);
                    }
                    dirty = merge(
                        dirty,
                        canvas.blit(to_i64(l), to_i64(t), rr - l, b - t, &px, false),
                    );
                }
                dirty
            })
            .flatten();
        self.mark(dirty);
        Ok(())
    }

    /// Count what an [`EgfxClient`] reported it did not draw, so a [`Capture`] says so: AVC
    /// payloads it has no decoder for, or could not paint, as [`Unsupported::EgfxAvc`], the alpha codec as [`Unsupported::EgfxPlanarOrAlpha`]
    /// and a progressive tile that could not be turned into pixels as
    /// [`Unsupported::EgfxProgressive`]. Planar and progressive content the driver paints is not
    /// counted. Other events are ignored.
    pub fn count_egfx_events(&mut self, events: &[egfx_client::Event]) {
        for e in events {
            if matches!(e, egfx_client::Event::Avc420Failed { .. }) {
                self.count(Unsupported::EgfxAvc);
                continue;
            }
            let egfx_client::Event::Unsupported { codec, .. } = e else {
                continue;
            };
            let kind = match codec {
                Some(CodecId::Avc420 | CodecId::Avc444 | CodecId::Avc444V2) => Unsupported::EgfxAvc,
                Some(CodecId::Alpha) => Unsupported::EgfxPlanarOrAlpha,
                Some(CodecId::CaProgressive) => Unsupported::EgfxProgressive,
                _ => continue,
            };
            self.count(kind);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_egfx_pdu(&mut self, pdu: &Pdu) -> Result<(), Error> {
        match pdu {
            Pdu::ResetGraphics { width, height, .. } => {
                let (w, h) = (
                    u16::try_from(*width).map_err(|_| Error::Invalid("reset width"))?,
                    u16::try_from(*height).map_err(|_| Error::Invalid("reset height"))?,
                );
                check_size(usize::from(w), usize::from(h), MAX_CANVAS_BYTES)?;
                self.charge_create(usize::from(w) * usize::from(h))?;
                self.set_desktop_size(w, h)?;
                // The output mappings stay; the surfaces' content is copied again as they change.
            }
            Pdu::CreateSurface {
                surface_id,
                width,
                height,
                ..
            } => {
                let (w, h) = (usize::from(*width), usize::from(*height));
                check_size(w, h, MAX_SURFACE_BYTES)?;
                let old = self.surfaces.get(surface_id).map_or(0, Surface::bytes);
                if !self.surfaces.contains_key(surface_id) && self.surfaces.len() >= MAX_SURFACES {
                    return Err(Error::Unsupported("too many surfaces"));
                }
                if self.surfaces_bytes() - old + px_bytes(w, h).unwrap_or(usize::MAX)
                    > MAX_SURFACE_BYTES
                {
                    return Err(Error::Unsupported("surfaces above the byte cap"));
                }
                self.charge_create(w * h)?;
                self.surfaces.insert(*surface_id, Surface::new(w, h)?);
                // A new surface starts with no progressive state, as in the driver.
                self.contexts.retain(|&(s, _), _| s != *surface_id);
            }
            Pdu::DeleteSurface { surface_id } => {
                self.surfaces.remove(surface_id);
                self.mapped.remove(surface_id);
                self.contexts.retain(|&(s, _), _| s != *surface_id);
            }
            Pdu::MapSurfaceToOutput {
                surface_id,
                output_origin_x,
                output_origin_y,
            } => {
                let Some(s) = self.surfaces.get(surface_id) else {
                    self.unknown();
                    return Ok(());
                };
                let full = Rect {
                    left: 0,
                    top: 0,
                    right: u32::try_from(s.w).unwrap_or(u32::MAX),
                    bottom: u32::try_from(s.h).unwrap_or(u32::MAX),
                };
                // Refuse before mapping when the copy could not be afforded; the copy itself
                // charges the area again.
                let area = to_u64(s.w * s.h);
                self.charge(area)?;
                self.work.fill += area;
                self.mapped.insert(
                    *surface_id,
                    (i64::from(*output_origin_x), i64::from(*output_origin_y)),
                );
                self.touch(*surface_id, Some(full));
            }
            Pdu::MapSurfaceToWindow { .. }
            | Pdu::MapSurfaceToScaledOutput { .. }
            | Pdu::MapSurfaceToScaledWindow { .. } => {
                self.count(Unsupported::EgfxMapWindowOrScaled);
            }
            Pdu::SolidFill {
                surface_id,
                fill_pixel,
                rects,
            } => {
                if rects.len() > MAX_EGFX_RECTS {
                    return Err(Error::TooLong("solid fill rectangle count"));
                }
                let Some(s) = self.surfaces.get(surface_id) else {
                    self.unknown();
                    return Ok(());
                };
                let size = |r: &egfx::Rect16| {
                    (
                        usize::from(r.right.saturating_sub(r.left)),
                        usize::from(r.bottom.saturating_sub(r.top)),
                    )
                };
                let cost = rects.iter().fold(0u64, |c, r| {
                    let (w, h) = size(r);
                    c.saturating_add(s.clip_area(i64::from(r.left), i64::from(r.top), w, h))
                });
                self.charge(cost)?;
                let Some(s) = self.surfaces.get_mut(surface_id) else {
                    return Ok(());
                };
                let mut dirty = None;
                for r in rects {
                    let (w, h) = size(r);
                    dirty = merge(
                        dirty,
                        s.fill(
                            i64::from(r.left),
                            i64::from(r.top),
                            w,
                            h,
                            [fill_pixel.b, fill_pixel.g, fill_pixel.r],
                        ),
                    );
                }
                self.touch(*surface_id, dirty);
            }
            Pdu::SurfaceToSurface {
                surface_id_src,
                surface_id_dest,
                rect_src,
                dest_pts,
            } => {
                let Some(src) = self.surfaces.get(surface_id_src) else {
                    self.unknown();
                    return Ok(());
                };
                let Some((x0, y0, w, h, px)) =
                    src.extract(rect_src.left, rect_src.top, rect_src.right, rect_src.bottom)
                else {
                    return Ok(());
                };
                if dest_pts.len() > MAX_EGFX_RECTS {
                    return Err(Error::TooLong("surface copy destination count"));
                }
                if !self.surfaces.contains_key(surface_id_dest) {
                    self.unknown();
                    return Ok(());
                }
                // The extraction above and one blit per destination point.
                self.charge(to_u64(w * h).saturating_mul(to_u64(dest_pts.len()) + 1))?;
                let Some(dst) = self.surfaces.get_mut(surface_id_dest) else {
                    return Ok(());
                };
                let mut dirty = None;
                for p in dest_pts {
                    dirty = merge(
                        dirty,
                        dst.blit(
                            i64::from(p.x) + (x0 - i64::from(rect_src.left)),
                            i64::from(p.y) + (y0 - i64::from(rect_src.top)),
                            w,
                            h,
                            &px,
                            false,
                        ),
                    );
                }
                self.touch(*surface_id_dest, dirty);
            }
            Pdu::SurfaceToCache {
                surface_id,
                cache_slot,
                rect_src,
                ..
            } => {
                let Some(s) = self.surfaces.get(surface_id) else {
                    self.unknown();
                    return Ok(());
                };
                let Some((_, _, w, h, px)) =
                    s.extract(rect_src.left, rect_src.top, rect_src.right, rect_src.bottom)
                else {
                    return Ok(());
                };
                self.charge(to_u64(w * h))?;
                let old = self.cache.get(cache_slot).map_or(0, Surface::bytes);
                if self.cache_bytes() - old + px.len() > MAX_CACHE_BYTES {
                    return Err(Error::Unsupported("bitmap cache above the byte cap"));
                }
                self.cache.insert(*cache_slot, Surface { w, h, data: px });
            }
            Pdu::CacheToSurface {
                cache_slot,
                surface_id,
                dest_pts,
            } => {
                let Some((ew, eh)) = self.cache.get(cache_slot).map(|e| (e.w, e.h)) else {
                    self.unknown();
                    return Ok(());
                };
                if dest_pts.len() > MAX_EGFX_RECTS {
                    return Err(Error::TooLong("cache copy destination count"));
                }
                let Some(dst) = self.surfaces.get(surface_id) else {
                    self.unknown();
                    return Ok(());
                };
                let cost = dest_pts.iter().fold(0u64, |c, p| {
                    c.saturating_add(dst.clip_area(i64::from(p.x), i64::from(p.y), ew, eh))
                });
                self.charge(cost)?;
                let (Some(dst), Some(e)) = (
                    self.surfaces.get_mut(surface_id),
                    self.cache.get(cache_slot),
                ) else {
                    return Ok(());
                };
                let mut dirty = None;
                for p in dest_pts {
                    dirty = merge(
                        dirty,
                        dst.blit(i64::from(p.x), i64::from(p.y), e.w, e.h, &e.data, false),
                    );
                }
                self.touch(*surface_id, dirty);
            }
            Pdu::EvictCacheEntry { cache_slot } => {
                self.cache.remove(cache_slot);
            }
            Pdu::WireToSurface1(w) => self.egfx_wire_to_surface(w)?,
            Pdu::WireToSurface2 {
                surface_id,
                codec_context_id,
                bitmap_data,
                ..
            } => self.egfx_progressive(*surface_id, *codec_context_id, bitmap_data)?,
            Pdu::DeleteEncodingContext {
                surface_id,
                codec_context_id,
            } => {
                self.contexts.remove(&(*surface_id, *codec_context_id));
            }
            // No pixel effect: frame bracketing, capability negotiation, cache import and the
            // client-to-server PDUs.
            Pdu::StartFrame { .. }
            | Pdu::EndFrame { .. }
            | Pdu::FrameAcknowledge { .. }
            | Pdu::CacheImportOffer { .. }
            | Pdu::CacheImportReply { .. }
            | Pdu::CapsAdvertise { .. }
            | Pdu::CapsConfirm { .. }
            | Pdu::QoeFrameAcknowledge { .. } => {}
        }
        Ok(())
    }

    /// `RDPGFX_WIRE_TO_SURFACE_PDU_2` (`RemoteFX` Progressive): the decoder of the surface's codec
    /// context keeps the tile state, and each tile it applied is written clipped to the regions
    /// of the stream. The decoding and clipping are the driver's own
    /// ([`crate::egfx_client::progressive_clip`], [`crate::egfx_client::tile_mask`]), so both
    /// routes paint the same pixels. The work of all tiles is charged before the first is
    /// written; a stream the budget refuses has still advanced the decoder's tile state (as in
    /// the driver). A tile with a zero quantisation factor draws nothing and counts
    /// [`Unsupported::EgfxProgressive`].
    fn egfx_progressive(&mut self, id: u16, ctx: u32, data: &[u8]) -> Result<(), Error> {
        if !self.surfaces.contains_key(&id) {
            self.unknown();
            return Ok(());
        }
        let key = (id, ctx);
        if !self.contexts.contains_key(&key) {
            let limits = EgfxLimits::default();
            if self.contexts.len() >= limits.max_codec_contexts {
                return Err(Error::TooLong("progressive codec contexts"));
            }
            let dec = progressive::Decoder::with_limits(
                progressive::DEFAULT_MAX_TILES_PER_CALL,
                limits.max_progressive_tiles,
            );
            self.contexts.insert(key, dec);
        }
        let Some(dec) = self.contexts.get_mut(&key) else {
            return Ok(());
        };
        let applied = dec.process(data)?.applied;
        let clip = egfx_client::progressive_clip(data);
        let tile_px = to_u64(rfx::TILE_COEFFS);
        let mut plan = Vec::with_capacity(applied.len());
        let mut cost = 0u64;
        for t in &applied {
            let x = i64::from(t.x_idx) * to_i64(rfx::TILE_SIZE);
            let y = i64::from(t.y_idx) * to_i64(rfx::TILE_SIZE);
            let keep = egfx_client::tile_mask(x, y, &clip);
            cost = cost
                .saturating_add(tile_px)
                .saturating_add(to_u64(keep.rows));
            plan.push((t.x_idx, t.y_idx, x, y, keep));
        }
        self.charge(cost)?;
        let mut dirty = None;
        let mut skipped = false;
        for (xi, yi, x, y, keep) in &plan {
            let (Some(bounds), true) = (keep.bounds, keep.any) else {
                continue;
            };
            let Some(state) = self.contexts.get(&key).and_then(|d| d.tile(*xi, *yi)) else {
                continue;
            };
            let Ok(pixels) = state.pixels() else {
                skipped = true;
                continue;
            };
            let px = egfx_client::tile_bgra(&pixels);
            if let Some(s) = self.surfaces.get_mut(&id) {
                let drawn = s.blit_masked(*x, *y, rfx::TILE_SIZE, &px, &keep.mask, bounds);
                dirty = merge(dirty, drawn);
            }
        }
        self.touch(id, dirty);
        if skipped {
            self.count(Unsupported::EgfxProgressive);
        }
        Ok(())
    }

    fn egfx_wire_to_surface(&mut self, w: &egfx::WireToSurface1) -> Result<(), Error> {
        let r = w.dest_rect;
        let (rw, rh) = (
            r.right
                .checked_sub(r.left)
                .ok_or(Error::Invalid("destRect"))?,
            r.bottom
                .checked_sub(r.top)
                .ok_or(Error::Invalid("destRect"))?,
        );
        if rw == 0 || rh == 0 {
            return Err(Error::Invalid("destRect"));
        }
        if !self.surfaces.contains_key(&w.surface_id) {
            self.unknown();
            return Ok(());
        }
        let (left, top) = (i64::from(r.left), i64::from(r.top));
        let dirty = match w.codec {
            CodecId::Uncompressed => {
                let px = w.uncompressed_pixels()?;
                self.surfaces
                    .get_mut(&w.surface_id)
                    .and_then(|s| s.blit(left, top, usize::from(rw), usize::from(rh), px, false))
            }
            CodecId::ClearCodec => {
                let px = self.clear.decode(&w.bitmap_data, rw, rh)?;
                self.surfaces
                    .get_mut(&w.surface_id)
                    .and_then(|s| s.blit(left, top, usize::from(rw), usize::from(rh), &px, false))
            }
            CodecId::CaVideo => match self.surfaces.get_mut(&w.surface_id) {
                Some(s) => apply_rfx(s, left, top, &w.bitmap_data)?,
                None => None,
            },
            CodecId::CaProgressive => {
                self.count(Unsupported::EgfxProgressive);
                None
            }
            CodecId::Avc420 | CodecId::Avc444 | CodecId::Avc444V2 => {
                self.count(Unsupported::EgfxAvc);
                None
            }
            CodecId::Planar | CodecId::Alpha => {
                self.count(Unsupported::EgfxPlanarOrAlpha);
                None
            }
        };
        self.touch(w.surface_id, dirty);
        Ok(())
    }
}

/// Decode a complete `RemoteFX` message sequence and write its tiles into `target` with the tile
/// grid origin at `(ox, oy)`. Each tile is clipped to the rectangles of the preceding region
/// message when it has any (MS-RDPRFX 3.1.8.2.6). All tiles decode before anything is written.
fn apply_rfx(target: &mut Surface, ox: i64, oy: i64, data: &[u8]) -> Result<Option<Rect>, Error> {
    let messages = rfx::parse_messages(data)?;
    let mut rects: Vec<rfx::Rect> = Vec::new();
    let mut work: Vec<(Vec<rfx::Rect>, Vec<rfx::DecodedTile>)> = Vec::new();
    for m in &messages {
        match m {
            rfx::Message::Region(r) => rects.clone_from(&r.rects),
            rfx::Message::TileSet(ts) => {
                let tiles = rfx::decode_tileset(ts)?;
                work.push((rects.clone(), tiles));
            }
            _ => {}
        }
    }
    let mut dirty = None;
    for (clip, tiles) in &work {
        for t in tiles {
            let (tx, ty) = (i64::from(t.x), i64::from(t.y));
            let mut px = Vec::with_capacity(t.pixels.len() * 4);
            for (i, v) in t.pixels.iter().enumerate() {
                let (x, y) = (
                    tx + to_i64(i % rfx::TILE_SIZE),
                    ty + to_i64(i / rfx::TILE_SIZE),
                );
                let inside = clip.is_empty()
                    || clip.iter().any(|r| {
                        x >= i64::from(r.x)
                            && x < i64::from(r.x) + i64::from(r.width)
                            && y >= i64::from(r.y)
                            && y < i64::from(r.y) + i64::from(r.height)
                    });
                let [_, r, g, b] = v.to_be_bytes();
                // Pixels outside the region are written back from the target: collect them as
                // "keep" by reading what is there.
                if inside {
                    px.extend_from_slice(&[b, g, r, 0xFF]);
                } else {
                    let (dx, dy) = (ox + x, oy + y);
                    if dx >= 0 && dy >= 0 && dx < to_i64(target.w) && dy < to_i64(target.h) {
                        let a = target.at(dx, dy);
                        px.extend_from_slice(&target.data[a..a + 4]);
                    } else {
                        px.extend_from_slice(&[0, 0, 0, 0xFF]);
                    }
                }
            }
            dirty = merge(
                dirty,
                target.blit(ox + tx, oy + ty, rfx::TILE_SIZE, rfx::TILE_SIZE, &px, false),
            );
        }
    }
    Ok(dirty)
}

fn expand5(v: u32) -> u8 {
    u8::try_from(((v & 31) << 3) | ((v & 31) >> 2)).unwrap_or(0)
}

fn expand6(v: u32) -> u8 {
    u8::try_from(((v & 63) << 2) | ((v & 63) >> 4)).unwrap_or(0)
}

/// One pixel of a framebuffer at `depth` as B, G, R. 15 and 16 bpp are read as 5-5-5 and 5-6-5
/// with red in the high bits, 24 and 32 as the little-endian `0x00RRGGBB`; both are
/// UNVERIFIED against the specification text (`docs/notes/screen.md`).
fn to_bgr(depth: u16, v: u32, palette: &[[u8; 3]]) -> [u8; 3] {
    let byte = |shift: u32| u8::try_from((v >> shift) & 0xFF).unwrap_or(0);
    match depth {
        8 => {
            let [r, g, b] = usize::try_from(v)
                .ok()
                .and_then(|i| palette.get(i))
                .copied()
                .unwrap_or([0; 3]);
            [b, g, r]
        }
        15 => [expand5(v), expand5(v >> 5), expand5(v >> 10)],
        16 => [expand5(v), expand6(v >> 5), expand5(v >> 11)],
        _ => [byte(0), byte(8), byte(16)],
    }
}

/// Convert a pointer's masks to R, G, B, A, top-down. `None` for an XOR depth that is not
/// converted; the flag says that some pixel inverts the screen.
fn pointer_to_rgba(
    w: u16,
    h: u16,
    xor_bpp: u16,
    xor: &[u8],
    and: &[u8],
) -> Result<Option<(Vec<u8>, bool)>, Error> {
    if !matches!(xor_bpp, 1 | 16 | 24 | 32) {
        return Ok(None);
    }
    let (wu, hu) = (usize::from(w), usize::from(h));
    let xs = xor_mask_stride(w, xor_bpp);
    let ans = and_mask_stride(w);
    if xs.checked_mul(hu) != Some(xor.len()) {
        return Err(Error::Invalid("pointer XOR mask length"));
    }
    if ans.checked_mul(hu) != Some(and.len()) {
        return Err(Error::Invalid("pointer AND mask length"));
    }
    let bit = |row: &[u8], x: usize| (row[x / 8] >> (7 - x % 8)) & 1;
    let has_alpha = xor_bpp == 32 && (0..hu).any(|y| (0..wu).any(|x| xor[y * xs + x * 4 + 3] != 0));
    let mut out = vec![0u8; px_bytes(wu, hu).ok_or(Error::TooLong("pointer size"))?];
    let mut invert = false;
    for y in 0..hu {
        // Masks are bottom-up.
        let sy = hu - 1 - y;
        let xrow = &xor[sy * xs..(sy + 1) * xs];
        let arow = &and[sy * ans..(sy + 1) * ans];
        for x in 0..wu {
            let (r, g, b, a) = match xor_bpp {
                1 => {
                    let c = if bit(xrow, x) == 1 { 255 } else { 0 };
                    (c, c, c, 255)
                }
                16 => {
                    let v = u32::from(xrow[x * 2]) | (u32::from(xrow[x * 2 + 1]) << 8);
                    (expand5(v >> 11), expand6(v >> 5), expand5(v), 255)
                }
                24 => (xrow[x * 3 + 2], xrow[x * 3 + 1], xrow[x * 3], 255),
                _ => (
                    xrow[x * 4 + 2],
                    xrow[x * 4 + 1],
                    xrow[x * 4],
                    xrow[x * 4 + 3],
                ),
            };
            let (a, drawn) = if has_alpha {
                (a, true)
            } else if bit(arow, x) == 0 {
                (255, true)
            } else {
                // AND set: transparent when XOR is zero, otherwise it inverts the screen.
                if r | g | b != 0 {
                    invert = true;
                }
                (0, false)
            };
            let o = (y * wu + x) * 4;
            if drawn {
                out[o..o + 4].copy_from_slice(&[r, g, b, a]);
            }
        }
    }
    Ok(Some((out, invert)))
}
