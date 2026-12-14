//! Server-side update encoders: the output half of MS-RDPBCGR 2.2.9 for a server that sends
//! graphics, pointers and session notices to a client.
//!
//! Every encoder is the inverse of a decoder that already exists in this crate, and the tests
//! are round trips through that decoder:
//!
//! * [`bitmap_rect`], [`tile_bitmap`] and [`pack_bitmap_updates`] turn a top-down pixel image
//!   into `TS_BITMAP_DATA` rectangles (uncompressed, or Interleaved RLE through
//!   [`crate::display::rle_compress`]) and those into `TS_UPDATE_BITMAP_DATA` bodies;
//! * [`check_pointer`], [`color_pointer_from_bgra`] and [`new_pointer_from_bgra`] validate and
//!   build pointer updates (the wire encoding is [`PointerUpdate::encode`]);
//! * [`ServerUpdate`] names every update this module can send, with its slow-path body
//!   ([`ServerUpdate::slow_path`]) and fast-path body ([`ServerUpdate::fast_path`]);
//!   [`SlowPath`] wraps a body in a Share Data PDU and [`FastPathBuilder`] packs, fragments
//!   and optionally compresses fast-path updates into Server Fast-Path Update PDUs;
//! * [`set_surface_bits`], [`stream_surface_bits`] and [`framed_surface_commands`] build
//!   Surface Commands around a codec payload this module never looks into.
//!
//! No I/O, no clock, no random numbers; every size is bounded and checked, and a bad input is an
//! [`Error`], not a panic. [`FastPathBuilder::build`] writes PDUs with no signature (Enhanced RDP
//! Security, where the external protocol protects the PDU); under Standard RDP Security
//! [`FastPathBuilder::build_sealed`] signs and encrypts each PDU with the connection's
//! [`SecurityContext`], after the compression. A slow-path Share Data PDU is returned for the
//! caller's security layer; slow-path compression (`compressedType` of the Share Data Header) is
//! the session's ([`crate::server_session::ServerSession::send_slow_path_update`]), not written
//! here. See `docs/notes/update-server.md`.

use alloc::vec::Vec;

use crate::Error;
use crate::bulk::{MppcCompressor, Rdp6Compressor};
use crate::display::{
    BITMAP_COMPRESSION, BitmapRect, MAX_FRAMEBUFFER_PIXELS, NO_BITMAP_COMPRESSION_HDR,
    compressed_data_header, encode_bitmap_update, encode_palette_update, rle_compress,
};
use crate::fastpath::{
    Fragmentation, MAX_PDU_LENGTH, OutputPdu, Security, Update, UpdateCode, fragment,
};
use crate::orders::{frame_fast_path_update, frame_slow_path_update};
use crate::planar::{self, EncodeParams};
use crate::security::{EncryptionMethod, SecurityContext};
use crate::session::PDUTYPE2_SHUTDOWN_DENIED;
use crate::share::{DataBody, DataPdu, SERVER_CHANNEL_ID, STREAM_LOW};
use crate::update::{
    AutoReconnectStatus, ColorPointer, ErrorInfo, ExBitmapData, ExBitmapHeader, FrameAction,
    MAX_LARGE_POINTER_DIM, MonitorLayout, NewPointer, PDUTYPE2_ARC_STATUS, PDUTYPE2_MONITOR_LAYOUT,
    PDUTYPE2_PLAY_SOUND, PDUTYPE2_POINTER, PDUTYPE2_SAVE_SESSION_INFO, PDUTYPE2_SET_ERROR_INFO,
    PDUTYPE2_SET_KEYBOARD_IME_STATUS, PDUTYPE2_SET_KEYBOARD_INDICATORS, PDUTYPE2_UPDATE, PlaySound,
    Point, PointerUpdate, SaveSessionInfo, SetKeyboardImeStatus, SetKeyboardIndicators,
    SurfaceBits, SurfaceCommand, SynchronizeUpdate, and_mask_stride, xor_mask_stride,
};

/// A fast-path update whose data is longer than this SHOULD be compressed (MS-RDPBCGR 3.3.5.9.3:
/// "if the size of the data payload exceeds 50 bytes").
pub const FASTPATH_COMPRESS_THRESHOLD: usize = 50;

/// `bitmapLength` is 16 bits: the most a rectangle's header-and-stream can hold.
pub const MAX_BITMAP_RECT_DATA: usize = 0xFFFF;

// ---- bitmap rectangles -----------------------------------------------------------------------

/// How [`bitmap_rect`] codes the pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitmapCoding {
    /// Bottom-up rows padded to four octets; any depth of 8, 15, 16, 24 or 32.
    Uncompressed,
    /// Interleaved RLE (8, 15, 16 and 24 bits per pixel), or, at 32 bits per pixel, RDP 6.0
    /// Bitmap Compression (the planar codec of [`crate::planar`], lossless, every plane run-length
    /// coded; whether a client accepts it without a capability is unverified). With `compression_header` the stream
    /// follows a `TS_CD_HEADER`, which makes the width a multiple of four (the encoder repeats
    /// the last column; the destination rectangle keeps the real width); without it the
    /// `NO_BITMAP_COMPRESSION_HDR` flag is set, which a client allows through its General
    /// Capability Set.
    Rle {
        /// Write the `bitmapComprHdr`.
        compression_header: bool,
    },
    /// The compressed form ([`Self::Rle`]) when it is smaller than the uncompressed form and
    /// fits, else uncompressed.
    Auto {
        /// Write the `bitmapComprHdr` when RLE is chosen.
        compression_header: bool,
    },
}

/// One `TS_BITMAP_DATA` rectangle that owns its octets (see [`BitmapRect`], which borrows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBitmapRect {
    /// `destLeft`.
    pub dest_left: u16,
    /// `destTop`.
    pub dest_top: u16,
    /// `destRight`, inclusive.
    pub dest_right: u16,
    /// `destBottom`, inclusive.
    pub dest_bottom: u16,
    /// `width` of the bitmap data (a multiple of four when a `TS_CD_HEADER` is present).
    pub width: u16,
    /// `height`.
    pub height: u16,
    /// `bitsPerPixel`.
    pub bits_per_pixel: u16,
    /// `flags`.
    pub flags: u16,
    /// `bitmapComprHdr` and `bitmapDataStream`.
    pub data: Vec<u8>,
}

impl OwnedBitmapRect {
    /// The borrowed form, which [`encode_bitmap_update`] and the decoders take.
    #[must_use]
    pub fn as_rect(&self) -> BitmapRect<'_> {
        BitmapRect {
            dest_left: self.dest_left,
            dest_top: self.dest_top,
            dest_right: self.dest_right,
            dest_bottom: self.dest_bottom,
            width: self.width,
            height: self.height,
            bits_per_pixel: self.bits_per_pixel,
            flags: self.flags,
            data: &self.data,
        }
    }
}

fn bytes_per_pixel(bits_per_pixel: u16) -> Result<usize, Error> {
    match bits_per_pixel {
        8 => Ok(1),
        15 | 16 => Ok(2),
        24 => Ok(3),
        32 => Ok(4),
        _ => Err(Error::Unsupported("bitmap color depth")),
    }
}

/// Build one `TS_BITMAP_DATA` rectangle from a `width` by `height` image placed at (`left`,
/// `top`). `pixels` is top-down, each row exactly `width * bytes per pixel` octets, pixels in the
/// little-endian octets the client expects (this crate converts no colour format).
///
/// # Errors
///
/// [`Error::Invalid`] for a zero size, a pixel buffer of the wrong length or a rectangle past
/// 65535; [`Error::Unsupported`] for an unknown depth;
/// [`Error::TooLong`] if the data does not fit `bitmapLength` (cut the image into tiles with
/// [`tile_bitmap`]).
pub fn bitmap_rect(
    pixels: &[u8],
    width: u16,
    height: u16,
    bits_per_pixel: u16,
    left: u16,
    top: u16,
    coding: BitmapCoding,
) -> Result<OwnedBitmapRect, Error> {
    let px = bytes_per_pixel(bits_per_pixel)?;
    if width == 0 || height == 0 {
        return Err(Error::Invalid("bitmap size"));
    }
    let (w, h) = (usize::from(width), usize::from(height));
    let row = w * px;
    if row.checked_mul(h) != Some(pixels.len()) {
        return Err(Error::Invalid("bitmap pixel data length"));
    }
    let dest_right = left
        .checked_add(width - 1)
        .ok_or(Error::Invalid("bitmap destination"))?;
    let dest_bottom = top
        .checked_add(height - 1)
        .ok_or(Error::Invalid("bitmap destination"))?;
    let finish = |width: u16, flags: u16, data: Vec<u8>| -> Result<OwnedBitmapRect, Error> {
        if data.len() > MAX_BITMAP_RECT_DATA {
            return Err(Error::TooLong("bitmapLength"));
        }
        Ok(OwnedBitmapRect {
            dest_left: left,
            dest_top: top,
            dest_right,
            dest_bottom,
            width,
            height,
            bits_per_pixel,
            flags,
            data,
        })
    };
    let uncompressed = || -> Result<OwnedBitmapRect, Error> {
        let stride = row.next_multiple_of(4);
        let mut data = Vec::with_capacity(stride * h);
        for y in (0..h).rev() {
            data.extend_from_slice(&pixels[y * row..(y + 1) * row]);
            data.resize(data.len() + (stride - row), 0);
        }
        finish(width, 0, data)
    };
    let rle = |header: bool| -> Result<OwnedBitmapRect, Error> {
        let wp = if header {
            usize::from(width).next_multiple_of(4)
        } else {
            w
        };
        let wp16 = u16::try_from(wp).map_err(|_| Error::TooLong("bitmap width"))?;
        let mut stream = Vec::with_capacity(wp * px * h);
        for y in (0..h).rev() {
            let r = &pixels[y * row..(y + 1) * row];
            stream.extend_from_slice(r);
            for _ in w..wp {
                stream.extend_from_slice(&r[row - px..]);
            }
        }
        let body = if bits_per_pixel == 32 {
            // RDP 6.0 Bitmap Compression (2.2.9.1.1.3.1.2.2): ARGB planes, every plane
            // run-length coded, the alpha plane only when some pixel is not opaque (otherwise the
            // NA bit is set and a decoder yields 0xFF). Lossless.
            let alpha = stream.chunks_exact(4).any(|p| p[3] != 0xFF);
            planar::encode(
                &stream,
                wp,
                h,
                &EncodeParams {
                    color_loss_level: 0,
                    chroma_subsampling: false,
                    rle: true,
                    alpha,
                },
            )?
        } else {
            rle_compress(&stream, wp, h, bits_per_pixel)?
        };
        if header {
            let mut data = compressed_data_header(body.len(), wp16, wp * px * h)?.to_vec();
            data.extend_from_slice(&body);
            finish(wp16, BITMAP_COMPRESSION, data)
        } else {
            finish(wp16, BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR, body)
        }
    };
    match coding {
        BitmapCoding::Uncompressed => uncompressed(),
        BitmapCoding::Rle { compression_header } => rle(compression_header),
        BitmapCoding::Auto { compression_header } => {
            let plain = uncompressed();
            match (rle(compression_header), plain) {
                (Ok(c), Ok(p)) if c.data.len() < p.data.len() => Ok(c),
                (Ok(c), Err(_)) => Ok(c),
                (_, plain) => plain,
            }
        }
    }
}

/// Cut a `width` by `height` image at (`left`, `top`) into rectangles of at most `tile_width` by
/// `tile_height` pixels, left to right then top to bottom, each coded by [`bitmap_rect`]. The
/// pixel layout is that of [`bitmap_rect`].
///
/// # Errors
///
/// As [`bitmap_rect`]; [`Error::Invalid`] for a zero tile size; [`Error::TooLong`] above
/// [`MAX_FRAMEBUFFER_PIXELS`] pixels.
#[allow(clippy::too_many_arguments)]
pub fn tile_bitmap(
    pixels: &[u8],
    width: u16,
    height: u16,
    bits_per_pixel: u16,
    left: u16,
    top: u16,
    tile_width: u16,
    tile_height: u16,
    coding: BitmapCoding,
) -> Result<Vec<OwnedBitmapRect>, Error> {
    let px = bytes_per_pixel(bits_per_pixel)?;
    if width == 0 || height == 0 || tile_width == 0 || tile_height == 0 {
        return Err(Error::Invalid("bitmap size"));
    }
    let (w, h) = (usize::from(width), usize::from(height));
    if w * h > MAX_FRAMEBUFFER_PIXELS {
        return Err(Error::TooLong("bitmap"));
    }
    if pixels.len() != w * h * px {
        return Err(Error::Invalid("bitmap pixel data length"));
    }
    let mut out = Vec::new();
    let mut y = 0;
    while y < h {
        let th = usize::from(tile_height).min(h - y);
        let mut x = 0;
        while x < w {
            let tw = usize::from(tile_width).min(w - x);
            let mut tile = Vec::with_capacity(tw * th * px);
            for r in y..y + th {
                tile.extend_from_slice(&pixels[(r * w + x) * px..(r * w + x + tw) * px]);
            }
            // The offsets are below 65535 because they are below the image size.
            let off = |v: usize| u16::try_from(v).map_err(|_| Error::Invalid("tile offset"));
            out.push(bitmap_rect(
                &tile,
                off(tw)?,
                off(th)?,
                bits_per_pixel,
                left.checked_add(off(x)?)
                    .ok_or(Error::Invalid("bitmap destination"))?,
                top.checked_add(off(y)?)
                    .ok_or(Error::Invalid("bitmap destination"))?,
                coding,
            )?);
            x += tw;
        }
        y += th;
    }
    Ok(out)
}

/// Pack rectangles, in order, into `TS_UPDATE_BITMAP_DATA` bodies of at most `max_body` octets
/// each (so that every body fits one fast-path update, or one Share Data PDU).
///
/// # Errors
///
/// [`Error::TooLong`] if one rectangle alone does not fit in `max_body`.
pub fn pack_bitmap_updates(
    rects: &[OwnedBitmapRect],
    max_body: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut bodies = Vec::new();
    let mut group: Vec<BitmapRect<'_>> = Vec::new();
    let mut size = 4;
    for r in rects {
        let need = 18 + r.data.len();
        if 4 + need > max_body {
            return Err(Error::TooLong("bitmap rectangle larger than the update"));
        }
        if size + need > max_body || group.len() == usize::from(u16::MAX) {
            bodies.push(encode_bitmap_update(&group)?);
            group.clear();
            size = 4;
        }
        group.push(r.as_rect());
        size += need;
    }
    if !group.is_empty() {
        bodies.push(encode_bitmap_update(&group)?);
    }
    Ok(bodies)
}

// ---- pointers --------------------------------------------------------------------------------

/// What a client accepts in a pointer update: the size limit its Large Pointer Capability Set
/// gives (32, or 96 with `LARGE_POINTER_FLAG_96x96`) and the number of pointer cache entries of
/// its Pointer Capability Set. A Large Pointer Update is always limited to 384.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerLimits {
    /// Largest width and height of a Color or New pointer.
    pub max_dim: u16,
    /// Pointer cache entries; `cacheIndex` must be below this.
    pub cache_size: u16,
}

/// Check a pointer update against `limits` and the scan-line rules of 2.2.9.1.1.4.4, which
/// [`PointerUpdate::encode`] does not (a decoder must accept what a peer sends; a server must
/// not send it).
///
/// # Errors
///
/// [`Error::Invalid`] for a pointer that is empty, larger than the limit, has masks of the wrong
/// length for its depth, an unlisted XOR depth, or a cache index at or above the cache size.
pub fn check_pointer(update: &PointerUpdate, limits: &PointerLimits) -> Result<(), Error> {
    let cache = |i: u16| {
        if i < limits.cache_size {
            Ok(())
        } else {
            Err(Error::Invalid("pointer cache index"))
        }
    };
    let size = |w: u16, h: u16, max: u16| {
        if w == 0 || h == 0 {
            Err(Error::Invalid("pointer dimensions"))
        } else if w > max || h > max {
            Err(Error::Invalid("pointer larger than the client allows"))
        } else {
            Ok(())
        }
    };
    let depth = |b: u16| {
        if matches!(b, 1 | 4 | 8 | 16 | 24 | 32) {
            Ok(())
        } else {
            Err(Error::Invalid("pointer xorBpp"))
        }
    };
    match update {
        PointerUpdate::Position(_) | PointerUpdate::Hidden | PointerUpdate::Default => Ok(()),
        PointerUpdate::Cached(i) => cache(*i),
        PointerUpdate::Color(c) => {
            cache(c.cache_index)?;
            size(c.width, c.height, limits.max_dim)?;
            c.check_masks(24)
        }
        PointerUpdate::New(n) => {
            depth(n.xor_bpp)?;
            cache(n.pointer.cache_index)?;
            size(n.pointer.width, n.pointer.height, limits.max_dim)?;
            n.pointer.check_masks(n.xor_bpp)
        }
        PointerUpdate::Large(l) => {
            depth(l.xor_bpp)?;
            cache(l.cache_index)?;
            size(l.width, l.height, MAX_LARGE_POINTER_DIM)?;
            l.check_masks()
        }
    }
}

/// [`check_pointer`] then the slow-path body ([`PointerUpdate::encode`]).
///
/// # Errors
///
/// As [`check_pointer`], and [`Error::Unsupported`] for the Large Pointer (fast path only).
pub fn encode_pointer_checked(
    update: &PointerUpdate,
    limits: &PointerLimits,
) -> Result<Vec<u8>, Error> {
    check_pointer(update, limits)?;
    update.encode()
}

/// The XOR and AND masks of a top-down BGRA image: the XOR mask is bottom-up with `xor_bytes`
/// per pixel (3 for the 24 bpp Color Pointer, 4 for a 32 bpp New Pointer), each row padded to two
/// octets; the AND mask is 1 bpp, bottom-up, each row padded to two octets, the leftmost pixel in
/// the most significant bit. A pixel with alpha below 128 is transparent (AND 1, XOR 0) when
/// `alpha_in_and_mask`; otherwise the AND mask is zero and the XOR carries the pixel as given.
fn pointer_masks(
    width: u16,
    height: u16,
    bgra: &[u8],
    xor_bytes: usize,
    alpha_in_and_mask: bool,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if width == 0 || height == 0 {
        return Err(Error::Invalid("pointer dimensions"));
    }
    let (w, h) = (usize::from(width), usize::from(height));
    if bgra.len() != w * h * 4 {
        return Err(Error::Invalid("pointer pixel data length"));
    }
    let xor_stride = xor_mask_stride(width, u16::try_from(xor_bytes * 8).unwrap_or(0));
    let and_stride = and_mask_stride(width);
    let mut xor = Vec::with_capacity(xor_stride * h);
    let mut and = Vec::with_capacity(and_stride * h);
    for y in (0..h).rev() {
        let row = &bgra[y * w * 4..(y + 1) * w * 4];
        let start = xor.len();
        let mut bits = alloc::vec![0u8; and_stride];
        for (x, p) in row.chunks_exact(4).enumerate() {
            let transparent = alpha_in_and_mask && p[3] < 128;
            if transparent {
                bits[x / 8] |= 0x80 >> (x % 8);
                xor.extend_from_slice(&[0; 4][..xor_bytes]);
            } else {
                xor.extend_from_slice(&p[..xor_bytes]);
            }
        }
        xor.resize(start + xor_stride, 0);
        and.extend_from_slice(&bits);
    }
    Ok((xor, and))
}

/// A Color Pointer Update (24 bpp XOR mask) from a top-down BGRA image; pixels with alpha below
/// 128 become transparent through the AND mask. The mask bit order and the transparency rule
/// (AND 1 with XOR 0 leaves the screen) are the Windows cursor convention, not read from the
/// specification (see `docs/notes/update-server.md`).
///
/// # Errors
///
/// [`Error::Invalid`] for a zero size or a pixel buffer of the wrong length.
pub fn color_pointer_from_bgra(
    cache_index: u16,
    hot_spot: Point,
    width: u16,
    height: u16,
    bgra: &[u8],
) -> Result<ColorPointer, Error> {
    let (xor_mask, and_mask) = pointer_masks(width, height, bgra, 3, true)?;
    Ok(ColorPointer {
        cache_index,
        hot_spot,
        width,
        height,
        xor_mask,
        and_mask,
    })
}

/// A New Pointer Update at 32 bpp from a top-down BGRA image: the XOR mask is the image as given
/// and the AND mask is all zero, so the alpha channel travels in the XOR pixels.
///
/// # Errors
///
/// As [`color_pointer_from_bgra`].
pub fn new_pointer_from_bgra(
    cache_index: u16,
    hot_spot: Point,
    width: u16,
    height: u16,
    bgra: &[u8],
) -> Result<NewPointer, Error> {
    let (xor_mask, and_mask) = pointer_masks(width, height, bgra, 4, false)?;
    Ok(NewPointer {
        xor_bpp: 32,
        pointer: ColorPointer {
            cache_index,
            hot_spot,
            width,
            height,
            xor_mask,
            and_mask,
        },
    })
}

// ---- surface commands ------------------------------------------------------------------------

/// A Set Surface Bits command for `bitmap` placed at (`left`, `top`); the exclusive right and
/// bottom edges are the position plus the bitmap's own size (2.2.9.2.1). The codec payload in
/// `bitmap.data` is opaque.
///
/// # Errors
///
/// [`Error::Invalid`] for a zero-sized bitmap or an edge past 65535.
pub fn set_surface_bits(
    left: u16,
    top: u16,
    bitmap: ExBitmapData,
) -> Result<SurfaceCommand, Error> {
    Ok(SurfaceCommand::SetBits(surface_bits(left, top, bitmap)?))
}

/// A Stream Surface Bits command (2.2.9.2.2), otherwise as [`set_surface_bits`].
///
/// # Errors
///
/// As [`set_surface_bits`].
pub fn stream_surface_bits(
    left: u16,
    top: u16,
    bitmap: ExBitmapData,
) -> Result<SurfaceCommand, Error> {
    Ok(SurfaceCommand::StreamBits(surface_bits(left, top, bitmap)?))
}

fn surface_bits(left: u16, top: u16, bitmap: ExBitmapData) -> Result<SurfaceBits, Error> {
    if bitmap.width == 0 || bitmap.height == 0 {
        return Err(Error::Invalid("surface bitmap size"));
    }
    let dest_right = left
        .checked_add(bitmap.width)
        .ok_or(Error::Invalid("surface destination"))?;
    let dest_bottom = top
        .checked_add(bitmap.height)
        .ok_or(Error::Invalid("surface destination"))?;
    Ok(SurfaceBits {
        dest_left: left,
        dest_top: top,
        dest_right,
        dest_bottom,
        bitmap,
    })
}

/// An Extended Bitmap Data structure (2.2.9.2.1.1) for codec `codec_id` with an opaque payload.
#[must_use]
pub fn ex_bitmap(
    bpp: u8,
    codec_id: u8,
    width: u16,
    height: u16,
    header: Option<ExBitmapHeader>,
    data: Vec<u8>,
) -> ExBitmapData {
    ExBitmapData {
        bpp,
        codec_id,
        width,
        height,
        header,
        data,
    }
}

/// `commands` between a Frame Marker Command that begins frame `frame_id` and one that ends it
/// (2.2.9.2.3).
#[must_use]
pub fn framed_surface_commands(
    frame_id: u32,
    commands: Vec<SurfaceCommand>,
) -> Vec<SurfaceCommand> {
    let mut out = Vec::with_capacity(commands.len() + 2);
    out.push(SurfaceCommand::FrameMarker {
        action: FrameAction::Begin,
        frame_id,
    });
    out.extend(commands);
    out.push(SurfaceCommand::FrameMarker {
        action: FrameAction::End,
        frame_id,
    });
    out
}

// ---- the updates a server sends --------------------------------------------------------------

/// An update a server can send, in the form it is built in; [`Self::slow_path`] and
/// [`Self::fast_path`] give the body for each path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerUpdate {
    /// Drawing orders: `number` orders in `data` (from `OrderEncoder::encode_orders`).
    Orders {
        /// `numberOrders`.
        number: u16,
        /// The concatenated `DRAWING_ORDER` octets.
        data: Vec<u8>,
    },
    /// A Bitmap Update body from `updateType` on ([`pack_bitmap_updates`] or
    /// [`encode_bitmap_update`]).
    Bitmap(Vec<u8>),
    /// A Palette Update body from `updateType` on ([`encode_palette_update`]).
    Palette(Vec<u8>),
    /// The Synchronize Update (2.2.9.1.1.3.1.3).
    Synchronize,
    /// A pointer update (not validated here; see [`check_pointer`]).
    Pointer(PointerUpdate),
    /// Surface Commands (fast path only).
    SurfaceCommands(Vec<SurfaceCommand>),
    /// Set Error Info PDU (slow path only).
    SetErrorInfo(ErrorInfo),
    /// Set Keyboard Indicators PDU (slow path only).
    KeyboardIndicators(SetKeyboardIndicators),
    /// Set Keyboard IME Status PDU (slow path only).
    KeyboardImeStatus(SetKeyboardImeStatus),
    /// Play Sound PDU (slow path only).
    PlaySound(PlaySound),
    /// Save Session Info PDU (slow path only).
    SaveSessionInfo(SaveSessionInfo),
    /// Auto-Reconnect Status PDU (slow path only).
    ArcStatus,
    /// Monitor Layout PDU (slow path only).
    MonitorLayout(MonitorLayout),
}

impl ServerUpdate {
    /// A Bitmap Update from rectangles that fit one body.
    ///
    /// # Errors
    ///
    /// As [`encode_bitmap_update`].
    pub fn bitmap(rects: &[BitmapRect<'_>]) -> Result<Self, Error> {
        Ok(Self::Bitmap(encode_bitmap_update(rects)?))
    }

    /// A Palette Update.
    #[must_use]
    pub fn palette(entries: &[[u8; 3]; 256]) -> Self {
        Self::Palette(encode_palette_update(entries))
    }

    /// The slow-path `pduType2` and the octets after the Share Data Header.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for Surface Commands and the Large Pointer, which have no
    /// slow-path form; the errors of the body encoder otherwise.
    pub fn slow_path(&self) -> Result<(u8, Vec<u8>), Error> {
        Ok(match self {
            Self::Orders { number, data } => {
                (PDUTYPE2_UPDATE, frame_slow_path_update(*number, data))
            }
            Self::Bitmap(b) | Self::Palette(b) => (PDUTYPE2_UPDATE, b.clone()),
            Self::Synchronize => (PDUTYPE2_UPDATE, SynchronizeUpdate.encode()),
            Self::Pointer(p) => (PDUTYPE2_POINTER, p.encode()?),
            Self::SurfaceCommands(_) => {
                return Err(Error::Unsupported("surface commands on the slow path"));
            }
            Self::SetErrorInfo(e) => (PDUTYPE2_SET_ERROR_INFO, e.encode()),
            Self::KeyboardIndicators(k) => (PDUTYPE2_SET_KEYBOARD_INDICATORS, k.encode()),
            Self::KeyboardImeStatus(k) => (PDUTYPE2_SET_KEYBOARD_IME_STATUS, k.encode()),
            Self::PlaySound(p) => (PDUTYPE2_PLAY_SOUND, p.encode()),
            Self::SaveSessionInfo(s) => (PDUTYPE2_SAVE_SESSION_INFO, s.encode()?),
            Self::ArcStatus => (PDUTYPE2_ARC_STATUS, AutoReconnectStatus.encode()),
            Self::MonitorLayout(m) => (PDUTYPE2_MONITOR_LAYOUT, m.encode()?),
        })
    }

    /// The fast-path `updateCode` and `updateData`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for the updates that exist only as Share Data PDUs; the errors of
    /// the body encoder otherwise.
    pub fn fast_path(&self) -> Result<(UpdateCode, Vec<u8>), Error> {
        Ok(match self {
            Self::Orders { number, data } => {
                (UpdateCode::Orders, frame_fast_path_update(*number, data))
            }
            Self::Bitmap(b) => (UpdateCode::Bitmap, b.clone()),
            Self::Palette(b) => (UpdateCode::Palette, b.clone()),
            Self::Synchronize => (UpdateCode::Synchronize, Vec::new()),
            Self::Pointer(p) => (
                UpdateCode::from_value(p.fastpath_update_code())?,
                p.encode_fastpath()?,
            ),
            Self::SurfaceCommands(c) => {
                (UpdateCode::SurfaceCommands, SurfaceCommand::encode_all(c)?)
            }
            _ => return Err(Error::Unsupported("update with no fast-path form")),
        })
    }
}

/// Builds slow-path update PDUs: a Share Control Header, a Share Data Header and the body, with
/// the compression fields zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowPath {
    /// `shareID` of the Share Data Header.
    pub share_id: u32,
    /// `pduSource` of the Share Control Header: the server channel.
    pub pdu_source: u16,
    /// `streamID` (`STREAM_*`).
    pub stream_id: u8,
}

impl SlowPath {
    /// The server channel (1002) as source and the low-priority stream.
    #[must_use]
    pub fn new(share_id: u32) -> Self {
        Self {
            share_id,
            pdu_source: SERVER_CHANNEL_ID,
            stream_id: STREAM_LOW,
        }
    }

    /// One Data PDU for `pdu_type2` and `body`, from the Share Control Header on.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the PDU exceeds 65535 octets.
    pub fn data_pdu(&self, pdu_type2: u8, body: Vec<u8>) -> Result<Vec<u8>, Error> {
        DataPdu {
            pdu_source: self.pdu_source,
            share_id: self.share_id,
            pad1: 0,
            stream_id: self.stream_id,
            uncompressed_length: None,
            body: DataBody::Other {
                pdu_type2,
                data: body,
            },
        }
        .encode_from_server()
    }

    /// The Shutdown Request Denied PDU (2.2.2.2.1): a Data PDU of `PDUTYPE2_SHUTDOWN_DENIED` with
    /// no body, the answer to a client's Shutdown Request PDU (2.2.2.1.1). The client side
    /// decodes it as `Event::ShutdownDenied`.
    ///
    /// # Errors
    ///
    /// As [`Self::data_pdu`] (cannot happen for an empty body).
    pub fn shutdown_denied(&self) -> Result<Vec<u8>, Error> {
        self.data_pdu(PDUTYPE2_SHUTDOWN_DENIED, Vec::new())
    }

    /// The Data PDU for `update`.
    ///
    /// # Errors
    ///
    /// As [`ServerUpdate::slow_path`] and [`Self::data_pdu`].
    pub fn update(&self, update: &ServerUpdate) -> Result<Vec<u8>, Error> {
        let (t, body) = update.slow_path()?;
        self.data_pdu(t, body)
    }
}

// ---- fast-path output ------------------------------------------------------------------------

/// The bulk compressor a [`FastPathBuilder`] runs updates through. The state (history) belongs to
/// the connection, so the caller keeps one builder for the whole output stream.
#[derive(Debug, Clone)]
pub enum OutputCompression {
    /// No compression.
    None,
    /// RDP 4.0 or 5.0 MPPC (MS-RDPBCGR 3.1.8).
    Mppc(MppcCompressor),
    /// RDP 6.0 (MS-RDPEGDI 3.1.8.1).
    Rdp6(Rdp6Compressor),
}

impl OutputCompression {
    fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<u8, Error> {
        match self {
            Self::None => Err(Error::Invalid("no compressor")),
            Self::Mppc(c) => c.compress(data, out),
            Self::Rdp6(c) => c.compress(data, out),
        }
    }

    fn flush(&mut self) {
        match self {
            Self::None => {}
            Self::Mppc(c) => c.flush(),
            Self::Rdp6(c) => c.flush(),
        }
    }

    /// The most input octets whose output is certain to fit `budget`: MPPC takes at most nine
    /// bits per octet, RDP 6.0 at most thirteen (its longest literal code), plus a few octets
    /// of slack.
    fn raw_for(&self, budget: usize) -> usize {
        // An MPPC packet has to be smaller than its history (MS-RDPBCGR 3.1.8.1).
        let (bits, cap) = match self {
            Self::None => return budget,
            Self::Mppc(c) => (9, c.kind().history_size() - 1),
            Self::Rdp6(_) => (13, usize::MAX),
        };
        (budget.saturating_sub(8) * 8 / bits).min(cap)
    }
}

/// Packs updates into Server Fast-Path Update PDUs (MS-RDPBCGR 2.2.9.1.2, 3.3.5.9.3): several
/// small updates share one PDU; one that does not fit is cut into fragments (`First`, `Next`...,
/// `Last`) each in its own PDU, when fragmentation is allowed; data over 50 octets is compressed
/// when a compressor is set.
///
/// Compression runs on each update as it is written, in order, so the receiver's history stays
/// the sender's as long as every returned PDU is sent in order. If `build` fails after it began
/// compressing, the compressor is told to flush, so the next packet restarts the history with
/// `PACKET_FLUSHED` and the receiver never needs the lost one.
#[derive(Debug, Clone)]
pub struct FastPathBuilder {
    max_pdu: usize,
    max_request: Option<usize>,
    compression: OutputCompression,
    /// Octets of the PDU the security fields take (see [`Self::with_protection`]).
    reserve: usize,
}

impl FastPathBuilder {
    /// A builder whose PDUs are at most `max_pdu` octets (the specification says a PDU SHOULD NOT
    /// exceed [`crate::fastpath::RECOMMENDED_MAX_PDU_LENGTH`]), with no fragmentation and no
    /// compression.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] below 64 or above [`MAX_PDU_LENGTH`].
    pub fn new(max_pdu: usize) -> Result<Self, Error> {
        if !(64..=MAX_PDU_LENGTH).contains(&max_pdu) {
            return Err(Error::Invalid("fast-path maximum PDU length"));
        }
        Ok(Self {
            max_pdu,
            max_request: None,
            compression: OutputCompression::None,
            reserve: 0,
        })
    }

    /// Leave room in each PDU for the security fields [`Self::build_sealed`] adds under Standard
    /// RDP Security with `method`, so a sealed PDU is still at most the bound given to
    /// [`Self::new`]. Call it with the method the connection negotiated.
    #[must_use]
    pub fn with_protection(mut self, method: EncryptionMethod) -> Self {
        self.reserve = OutputPdu::protection_overhead(method);
        self
    }

    /// Allow fragmentation, for updates up to `max_request_size` octets (the client's
    /// Multifragment Update `MaxRequestSize`, 2.2.7.2.6).
    #[must_use]
    pub fn with_fragmentation(mut self, max_request_size: usize) -> Self {
        self.max_request = Some(max_request_size);
        self
    }

    /// Compress updates over [`FASTPATH_COMPRESS_THRESHOLD`] octets with `compression`.
    #[must_use]
    pub fn with_compression(mut self, compression: OutputCompression) -> Self {
        self.compression = compression;
        self
    }

    /// The compressor, for the caller that must also flush it (a new history) on request.
    pub fn compression_mut(&mut self) -> &mut OutputCompression {
        &mut self.compression
    }

    /// Build the PDUs for `updates`, in order.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for an update that needs fragmentation when it is not allowed, or is
    /// above the `MaxRequestSize`, or whose compressed form overran its PDU (cannot happen with
    /// the sizes chosen here, but is checked).
    pub fn build(&mut self, updates: &[(UpdateCode, &[u8])]) -> Result<Vec<Vec<u8>>, Error> {
        self.build_arrays(updates)?
            .into_iter()
            .map(Self::frame)
            .collect()
    }

    /// The update arrays (`fpOutputUpdates`) of the PDUs [`Self::build`] would frame, each already
    /// compressed and within the bound; the caller frames them, or hands them to
    /// `ServerSession::send_fast_path_updates` which signs and encrypts them.
    ///
    /// # Errors
    ///
    /// As [`Self::build`].
    pub fn build_arrays(&mut self, updates: &[(UpdateCode, &[u8])]) -> Result<Vec<Vec<u8>>, Error> {
        let mut arrays = Vec::new();
        let mut touched = false;
        let r = self.build_inner(updates, &mut arrays, &mut touched);
        if r.is_err() && touched {
            self.compression.flush();
        }
        r.map(|()| arrays)
    }

    /// [`Self::build`] for a Standard RDP Security connection: each array is compressed, then
    /// signed and encrypted by `ctx` in order and framed ([`OutputPdu::protect`]). Nothing is
    /// protected unless the whole build succeeded, so a failed call leaves the cipher where it was;
    /// if a protection step itself fails (cannot happen with the bound of
    /// [`Self::with_protection`]) the connection is out of step and must be dropped. Use
    /// [`Self::with_protection`] with the connection's method so the PDUs stay within the bound.
    ///
    /// # Errors
    ///
    /// As [`Self::build`], and [`Error::TooLong`] when a protected PDU exceeds the PDU limit.
    pub fn build_sealed(
        &mut self,
        ctx: &mut SecurityContext,
        updates: &[(UpdateCode, &[u8])],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let arrays = self.build_arrays(updates)?;
        let method = ctx.method();
        let mut pdus = Vec::with_capacity(arrays.len());
        for a in &arrays {
            // The sealed PDU is the array, the length field and the security fields.
            if a.len() + 3 + OutputPdu::protection_overhead(method) > self.max_pdu {
                // The arrays were compressed already and none of them will be sent: a new history
                // for the next call, as `build_arrays` does when it fails (a builder that was not
                // told of the protection with `with_protection` gets here).
                self.compression.flush();
                return Err(Error::TooLong("sealed fast-path PDU above the bound"));
            }
        }
        for a in &arrays {
            pdus.push(OutputPdu::protect(ctx, a)?);
        }
        Ok(pdus)
    }

    /// [`Self::build`] for [`ServerUpdate`]s.
    ///
    /// # Errors
    ///
    /// As [`Self::build`] and [`ServerUpdate::fast_path`].
    pub fn build_updates(&mut self, updates: &[ServerUpdate]) -> Result<Vec<Vec<u8>>, Error> {
        let bodies = updates
            .iter()
            .map(ServerUpdate::fast_path)
            .collect::<Result<Vec<_>, _>>()?;
        let refs: Vec<(UpdateCode, &[u8])> =
            bodies.iter().map(|(c, d)| (*c, d.as_slice())).collect();
        self.build(&refs)
    }

    fn build_inner(
        &mut self,
        updates: &[(UpdateCode, &[u8])],
        pdus: &mut Vec<Vec<u8>>,
        touched: &mut bool,
    ) -> Result<(), Error> {
        // Octets of updates one PDU can carry, taking the three-octet length form and the
        // security fields reserved by `with_protection`.
        let body_max = self.max_pdu - 3 - self.reserve;
        let plain_piece = (body_max - 3).min(usize::from(u16::MAX));
        let comp_piece = self
            .compression
            .raw_for(body_max - 4)
            .min(usize::from(u16::MAX));
        let mut acc: Vec<u8> = Vec::new();
        for &(code, data) in updates {
            let compress = self.compression.is_active() && data.len() > FASTPATH_COMPRESS_THRESHOLD;
            let piece = if compress { comp_piece } else { plain_piece };
            if data.len() <= piece {
                let enc = self.encode_one(code, Fragmentation::Single, data, compress, touched)?;
                if acc.len() + enc.len() > body_max {
                    pdus.push(core::mem::take(&mut acc));
                }
                acc.extend_from_slice(&enc);
                continue;
            }
            let max_request = self
                .max_request
                .ok_or(Error::TooLong("fast-path update needs fragmentation"))?;
            if data.len() > max_request {
                return Err(Error::TooLong("fast-path update above MaxRequestSize"));
            }
            if !acc.is_empty() {
                pdus.push(core::mem::take(&mut acc));
            }
            // Every fragment of a sequence carries the same compression field (3.2.5.9.3.1).
            let compress = self.compression.is_active();
            let piece = if compress { comp_piece } else { plain_piece };
            for (frag, chunk) in fragment(data, piece)? {
                let enc = self.encode_one(code, frag, chunk, compress, touched)?;
                pdus.push(enc);
            }
        }
        if !acc.is_empty() {
            pdus.push(acc);
        }
        Ok(())
    }

    fn encode_one(
        &mut self,
        code: UpdateCode,
        fragmentation: Fragmentation,
        data: &[u8],
        compress: bool,
        touched: &mut bool,
    ) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        if compress {
            *touched = true;
            let mut packed = Vec::new();
            let flags = self.compression.compress(data, &mut packed)?;
            Update {
                code,
                fragmentation,
                compression_flags: Some(flags),
                data: &packed,
            }
            .encode_into(&mut out)?;
        } else {
            Update {
                code,
                fragmentation,
                compression_flags: None,
                data,
            }
            .encode_into(&mut out)?;
        }
        if out.len() > self.max_pdu - 3 - self.reserve {
            return Err(Error::TooLong("fast-path update larger than its PDU"));
        }
        Ok(out)
    }

    fn frame(updates: Vec<u8>) -> Result<Vec<u8>, Error> {
        OutputPdu {
            security: Security::default(),
            updates,
        }
        .encode()
    }
}
