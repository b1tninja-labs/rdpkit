//! Update PDU bodies that `display.rs` does not cover: pointer updates, the Synchronize update,
//! Set Error Info, the keyboard PDUs, Play Sound, Save Session Info, Monitor Layout, the
//! Auto-Reconnect Status PDU, Suppress Output, Refresh Rect, Frame Acknowledge and the Surface
//! Commands.
//!
//! Layouts (MS-RDPBCGR unless noted): 2.2.9.1.1.4 to 2.2.9.1.1.4.6 (slow-path pointer),
//! 2.2.9.1.2.1 to 2.2.9.1.2.1.11 (fast-path wrappers and the large pointer), 2.2.9.1.1.3.1.3
//! (Synchronize update), 2.2.5.1.1 (error info codes), 2.2.8.2.1.1, 2.2.8.2.2.1, 2.2.9.1.1.5.1,
//! 2.2.10.1.1 to 2.2.10.1.1.4.1.1 with 2.2.4.2 (session info), 2.2.12.1 with 2.2.1.3.6.1,
//! 2.2.4.1.1, 2.2.11.1 to 2.2.11.3.1, 2.2.9.1.2.1.10.1 and 2.2.9.2.1 to 2.2.9.2.3 (surface
//! commands), and MS-RDPRFX 2.2.3.1 (frame acknowledge; the one layout in another document).
//!
//! # Scope
//!
//! Every type here is a PDU *body*. The Share Control Header and Share Data Header of the slow
//! path live in `share.rs`; the fast-path update header (`updateHeader`, `compressionFlags`,
//! `size`) is the caller's, which is why the fast-path entry points take the update code and the
//! `updateData` octets. The `PDUTYPE2_*` and `FASTPATH_UPDATETYPE_*` constants a caller needs to
//! frame these bodies are defined here. Security headers, MCS and compression are not touched.
//!
//! # Errors
//!
//! Every `encode` returns [`Error::TooLong`] when a count or length does not fit its field, and
//! every `decode` returns [`Error::Truncated`] when the buffer ends inside the structure,
//! [`Error::Invalid`] for a value the specification forbids or octets left over after the
//! structure, and [`Error::Unsupported`] for a discriminator the crate does not know how to
//! frame. Decoders never panic, and no allocation is sized from a length field before that
//! length has been checked against the octets that remain. The functions say so once here
//! instead of repeating an `# Errors` section on each; individual notes follow in
//! `docs/notes/update.md`.
//!
//! # Strictness
//!
//! A field the specification gives a single legal value (`updateType`, `cmdType`, `arcStatus`,
//! the fixed `cbLen`) is checked. A field the specification calls padding or reserved and says
//! to ignore is ignored on decode and written as zero on encode. Fields that carry open sets of
//! values (error info codes, keyboard flags, IME mode bits) are kept as read.
#![allow(clippy::missing_errors_doc)]

use alloc::vec;
use alloc::vec::Vec;

use crate::Error;

// ---- constants -------------------------------------------------------------------------------

/// `PDUTYPE2_UPDATE` (2.2.8.1.1.1.2).
pub const PDUTYPE2_UPDATE: u8 = 0x02;
/// `PDUTYPE2_POINTER` (2.2.8.1.1.1.2).
pub const PDUTYPE2_POINTER: u8 = 0x1B;
/// `PDUTYPE2_REFRESH_RECT` (2.2.8.1.1.1.2).
pub const PDUTYPE2_REFRESH_RECT: u8 = 0x21;
/// `PDUTYPE2_PLAY_SOUND` (2.2.8.1.1.1.2).
pub const PDUTYPE2_PLAY_SOUND: u8 = 0x22;
/// `PDUTYPE2_SUPPRESS_OUTPUT` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SUPPRESS_OUTPUT: u8 = 0x23;
/// `PDUTYPE2_SAVE_SESSION_INFO` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SAVE_SESSION_INFO: u8 = 0x26;
/// `PDUTYPE2_SET_KEYBOARD_INDICATORS` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SET_KEYBOARD_INDICATORS: u8 = 0x29;
/// `PDUTYPE2_SET_KEYBOARD_IME_STATUS` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SET_KEYBOARD_IME_STATUS: u8 = 0x2D;
/// `PDUTYPE2_SET_ERROR_INFO_PDU` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SET_ERROR_INFO: u8 = 0x2F;
/// `PDUTYPE2_ARC_STATUS_PDU` (2.2.8.1.1.1.2).
pub const PDUTYPE2_ARC_STATUS: u8 = 0x32;
/// `PDUTYPE2_MONITOR_LAYOUT_PDU` (2.2.8.1.1.1.2).
pub const PDUTYPE2_MONITOR_LAYOUT: u8 = 0x37;
/// `PDUTYPE2_FRAME_ACKNOWLEDGE`, 0x38 in MS-RDPRFX 2.2.3.1. The MS-RDPBCGR table of 2.2.8.1.1.1.2
/// does not list it.
pub const PDUTYPE2_FRAME_ACKNOWLEDGE: u8 = 0x38;

/// `UPDATETYPE_SYNCHRONIZE` (2.2.9.1.1.3.1.3).
pub const UPDATETYPE_SYNCHRONIZE: u16 = 0x0003;

/// `FASTPATH_UPDATETYPE_SURFCMDS` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_SURFCMDS: u8 = 0x4;
/// `FASTPATH_UPDATETYPE_PTR_NULL` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_PTR_NULL: u8 = 0x5;
/// `FASTPATH_UPDATETYPE_PTR_DEFAULT` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_PTR_DEFAULT: u8 = 0x6;
/// `FASTPATH_UPDATETYPE_PTR_POSITION` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_PTR_POSITION: u8 = 0x8;
/// `FASTPATH_UPDATETYPE_COLOR` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_COLOR: u8 = 0x9;
/// `FASTPATH_UPDATETYPE_CACHED` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_CACHED: u8 = 0xA;
/// `FASTPATH_UPDATETYPE_POINTER` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_POINTER: u8 = 0xB;
/// `FASTPATH_UPDATETYPE_LARGE_POINTER` (2.2.9.1.2.1).
pub const FASTPATH_UPDATETYPE_LARGE_POINTER: u8 = 0xC;

/// `TS_PTRMSGTYPE_SYSTEM` (2.2.9.1.1.4).
pub const TS_PTRMSGTYPE_SYSTEM: u16 = 0x0001;
/// `TS_PTRMSGTYPE_POSITION` (2.2.9.1.1.4).
pub const TS_PTRMSGTYPE_POSITION: u16 = 0x0003;
/// `TS_PTRMSGTYPE_COLOR` (2.2.9.1.1.4).
pub const TS_PTRMSGTYPE_COLOR: u16 = 0x0006;
/// `TS_PTRMSGTYPE_CACHED` (2.2.9.1.1.4).
pub const TS_PTRMSGTYPE_CACHED: u16 = 0x0007;
/// `TS_PTRMSGTYPE_POINTER` (2.2.9.1.1.4).
pub const TS_PTRMSGTYPE_POINTER: u16 = 0x0008;

/// `SYSPTR_NULL` (2.2.9.1.1.4.3): the hidden pointer.
pub const SYSPTR_NULL: u32 = 0x0000_0000;
/// `SYSPTR_DEFAULT` (2.2.9.1.1.4.3): the default system pointer.
pub const SYSPTR_DEFAULT: u32 = 0x0000_7F00;

/// Largest pointer width or height accepted by default for a Color or New Pointer Update: the 96
/// pixels allowed when the client set `LARGE_POINTER_FLAG_96x96` (2.2.9.1.1.4.4). A client that
/// did not set the flag is limited to 32 and passes that to the `*_with_limit` functions.
pub const MAX_POINTER_DIM: u16 = 96;
/// Largest width or height of a Large Pointer Update (2.2.9.1.2.1.11).
pub const MAX_LARGE_POINTER_DIM: u16 = 384;

/// `TS_SYNC_SCROLL_LOCK` (2.2.8.2.1.1).
pub const TS_SYNC_SCROLL_LOCK: u16 = 0x0001;
/// `TS_SYNC_NUM_LOCK` (2.2.8.2.1.1).
pub const TS_SYNC_NUM_LOCK: u16 = 0x0002;
/// `TS_SYNC_CAPS_LOCK` (2.2.8.2.1.1).
pub const TS_SYNC_CAPS_LOCK: u16 = 0x0004;
/// `TS_SYNC_KANA_LOCK` (2.2.8.2.1.1).
pub const TS_SYNC_KANA_LOCK: u16 = 0x0008;

/// `IME_STATE_CLOSED` (2.2.8.2.2.1).
pub const IME_STATE_CLOSED: u32 = 0;
/// `IME_STATE_OPEN` (2.2.8.2.2.1).
pub const IME_STATE_OPEN: u32 = 1;

/// `TS_MONITOR_PRIMARY` (2.2.1.3.6.1).
pub const TS_MONITOR_PRIMARY: u32 = 0x0000_0001;

/// `INFOTYPE_LOGON` (2.2.10.1.1).
pub const INFOTYPE_LOGON: u32 = 0;
/// `INFOTYPE_LOGON_LONG` (2.2.10.1.1).
pub const INFOTYPE_LOGON_LONG: u32 = 1;
/// `INFOTYPE_LOGON_PLAINNOTIFY` (2.2.10.1.1).
pub const INFOTYPE_LOGON_PLAINNOTIFY: u32 = 2;
/// `INFOTYPE_LOGON_EXTENDED_INFO` (2.2.10.1.1).
pub const INFOTYPE_LOGON_EXTENDED_INFO: u32 = 3;

/// `LOGON_EX_AUTORECONNECTCOOKIE` (2.2.10.1.1.4).
pub const LOGON_EX_AUTORECONNECTCOOKIE: u32 = 0x0000_0001;
/// `LOGON_EX_LOGONERRORS` (2.2.10.1.1.4).
pub const LOGON_EX_LOGONERRORS: u32 = 0x0000_0002;

/// `LOGON_MSG_SESSION_BUSY_OPTIONS` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_SESSION_BUSY_OPTIONS: u32 = 0xFFFF_FFF8;
/// `LOGON_MSG_DISCONNECT_REFUSED` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_DISCONNECT_REFUSED: u32 = 0xFFFF_FFF9;
/// `LOGON_MSG_NO_PERMISSION` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_NO_PERMISSION: u32 = 0xFFFF_FFFA;
/// `LOGON_MSG_BUMP_OPTIONS` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_BUMP_OPTIONS: u32 = 0xFFFF_FFFB;
/// `LOGON_MSG_RECONNECT_OPTIONS` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_RECONNECT_OPTIONS: u32 = 0xFFFF_FFFC;
/// `LOGON_MSG_SESSION_TERMINATE` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_SESSION_TERMINATE: u32 = 0xFFFF_FFFD;
/// `LOGON_MSG_SESSION_CONTINUE` (2.2.10.1.1.4.1.1).
pub const LOGON_MSG_SESSION_CONTINUE: u32 = 0xFFFF_FFFE;
/// `ERROR_CODE_ACCESS_DENIED` (2.2.10.1.1.4.1.1).
pub const ERROR_CODE_ACCESS_DENIED: u32 = 0xFFFF_FFFF;

/// `CMDTYPE_SET_SURFACE_BITS` (2.2.9.1.2.1.10.1).
pub const CMDTYPE_SET_SURFACE_BITS: u16 = 0x0001;
/// `CMDTYPE_FRAME_MARKER` (2.2.9.1.2.1.10.1).
pub const CMDTYPE_FRAME_MARKER: u16 = 0x0004;
/// `CMDTYPE_STREAM_SURFACE_BITS` (2.2.9.1.2.1.10.1).
pub const CMDTYPE_STREAM_SURFACE_BITS: u16 = 0x0006;

/// `EX_COMPRESSED_BITMAP_HEADER_PRESENT` (2.2.9.2.1.1).
pub const EX_COMPRESSED_BITMAP_HEADER_PRESENT: u8 = 0x01;

// ---- reading and writing ---------------------------------------------------------------------

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i32(&mut self) -> Result<i32, Error> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn finish(&self, what: &'static str) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid(what))
        }
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

// ---- rectangles and points -------------------------------------------------------------------

/// `TS_POINT16` (2.2.9.1.1.4.1): a point relative to the top-left corner of the desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    /// `xPos`.
    pub x: u16,
    /// `yPos`.
    pub y: u16,
}

impl Point {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            x: r.u16()?,
            y: r.u16()?,
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        put_u16(out, self.x);
        put_u16(out, self.y);
    }
}

/// `TS_RECTANGLE16` (2.2.11.1): a rectangle in inclusive coordinates, the right and bottom
/// edges being part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InclusiveRect {
    /// `left`.
    pub left: u16,
    /// `top`.
    pub top: u16,
    /// `right`, inclusive.
    pub right: u16,
    /// `bottom`, inclusive.
    pub bottom: u16,
}

impl InclusiveRect {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            left: r.u16()?,
            top: r.u16()?,
            right: r.u16()?,
            bottom: r.u16()?,
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        put_u16(out, self.left);
        put_u16(out, self.top);
        put_u16(out, self.right);
        put_u16(out, self.bottom);
    }
}

// ---- Synchronize update ----------------------------------------------------------------------

/// The Synchronize Update (`TS_UPDATE_SYNC`, 2.2.9.1.1.3.1.3): `updateType` and two octets of
/// padding. The specification calls it a T.128 artifact that SHOULD be ignored. The fast-path
/// variant (2.2.9.1.2.1.3) has an empty `updateData`, so there is nothing to encode for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SynchronizeUpdate;

impl SynchronizeUpdate {
    /// The four octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4);
        put_u16(&mut out, UPDATETYPE_SYNCHRONIZE);
        put_u16(&mut out, 0);
        out
    }

    /// Decode the slow-path body: exactly `updateType` (which must be
    /// [`UPDATETYPE_SYNCHRONIZE`]) and `pad2Octets`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        if r.u16()? != UPDATETYPE_SYNCHRONIZE {
            return Err(Error::Invalid("synchronize updateType"));
        }
        r.u16()?;
        r.finish("octets after the synchronize update")?;
        Ok(Self)
    }

    /// Decode the fast-path `updateData`, which must be empty.
    pub fn decode_fastpath(data: &[u8]) -> Result<Self, Error> {
        if data.is_empty() {
            Ok(Self)
        } else {
            Err(Error::Invalid("fast-path synchronize size"))
        }
    }
}

// ---- pointer updates -------------------------------------------------------------------------

/// Octets per scan line of a 1 bpp AND mask: padded to two octets (2.2.9.1.1.4.4).
#[must_use]
pub fn and_mask_stride(width: u16) -> usize {
    usize::from(width).div_ceil(16) * 2
}

/// Octets per scan line of an XOR mask of `bpp` bits per pixel, padded to two octets
/// (2.2.9.1.1.4.4: a 3 pixel wide 24 bpp line takes 10 octets).
#[must_use]
pub fn xor_mask_stride(width: u16, bpp: u16) -> usize {
    (usize::from(width) * usize::from(bpp)).div_ceil(16) * 2
}

/// The pointer image of a Color Pointer Update (`TS_COLORPOINTERATTRIBUTE`, 2.2.9.1.1.4.4). The
/// XOR mask is 24 bpp, the AND mask 1 bpp, both bottom-up with each line padded to two octets;
/// they are carried as the bytes the specification lays out and not interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorPointer {
    /// `cacheIndex`: the pointer cache entry that stores the image.
    pub cache_index: u16,
    /// `hotSpot`.
    pub hot_spot: Point,
    /// `width` in pixels.
    pub width: u16,
    /// `height` in pixels.
    pub height: u16,
    /// `xorMaskData`, `lengthXorMask` octets.
    pub xor_mask: Vec<u8>,
    /// `andMaskData`, `lengthAndMask` octets.
    pub and_mask: Vec<u8>,
}

impl ColorPointer {
    /// Check that the mask lengths are what the scan-line rules of 2.2.9.1.1.4.4 give for the
    /// dimensions and `xor_bpp` (24 for a Color Pointer Update). Decoding does not require this;
    /// servers that disagree with the formula exist in principle and the lengths the PDU states
    /// are the ones that frame it.
    pub fn check_masks(&self, xor_bpp: u16) -> Result<(), Error> {
        check_mask_lengths(
            self.width,
            self.height,
            xor_bpp,
            self.xor_mask.len(),
            self.and_mask.len(),
        )
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len_and =
            u16::try_from(self.and_mask.len()).map_err(|_| Error::TooLong("pointer AND mask"))?;
        let len_xor =
            u16::try_from(self.xor_mask.len()).map_err(|_| Error::TooLong("pointer XOR mask"))?;
        put_u16(out, self.cache_index);
        self.hot_spot.write(out);
        put_u16(out, self.width);
        put_u16(out, self.height);
        put_u16(out, len_and);
        put_u16(out, len_xor);
        out.extend_from_slice(&self.xor_mask);
        out.extend_from_slice(&self.and_mask);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>, max_dim: u16) -> Result<Self, Error> {
        let cache_index = r.u16()?;
        let hot_spot = Point::read(r)?;
        let width = r.u16()?;
        let height = r.u16()?;
        let len_and = usize::from(r.u16()?);
        let len_xor = usize::from(r.u16()?);
        if width > max_dim || height > max_dim {
            return Err(Error::Invalid("pointer dimensions"));
        }
        let xor_mask = r.take(len_xor)?.to_vec();
        let and_mask = r.take(len_and)?.to_vec();
        // `pad` is one optional octet and is ignored; anything beyond it is not the structure.
        if r.0.len() > 1 {
            return Err(Error::Invalid("octets after the pointer masks"));
        }
        Ok(Self {
            cache_index,
            hot_spot,
            width,
            height,
            xor_mask,
            and_mask,
        })
    }
}

fn check_mask_lengths(
    width: u16,
    height: u16,
    xor_bpp: u16,
    xor_len: usize,
    and_len: usize,
) -> Result<(), Error> {
    let h = usize::from(height);
    if xor_len != xor_mask_stride(width, xor_bpp) * h {
        return Err(Error::Invalid("pointer XOR mask length"));
    }
    if and_len != and_mask_stride(width) * h {
        return Err(Error::Invalid("pointer AND mask length"));
    }
    Ok(())
}

/// A New Pointer Update (`TS_POINTERATTRIBUTE`, 2.2.9.1.1.4.5): a Color Pointer Update whose XOR
/// mask has the colour depth `xor_bpp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPointer {
    /// `xorBpp`.
    pub xor_bpp: u16,
    /// `colorPtrAttr`.
    pub pointer: ColorPointer,
}

/// A Large Pointer Update (`TS_FP_LARGEPOINTERATTRIBUTE`, 2.2.9.1.2.1.11), fast path only, with
/// 32-bit mask lengths and a limit of 384 pixels each way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LargePointer {
    /// `xorBpp`.
    pub xor_bpp: u16,
    /// `cacheIndex`.
    pub cache_index: u16,
    /// `hotSpot`.
    pub hot_spot: Point,
    /// `width` in pixels.
    pub width: u16,
    /// `height` in pixels.
    pub height: u16,
    /// `xorMaskData`, `lengthXorMask` octets.
    pub xor_mask: Vec<u8>,
    /// `andMaskData`, `lengthAndMask` octets.
    pub and_mask: Vec<u8>,
}

impl LargePointer {
    /// Check the mask lengths against the scan-line rules, as [`ColorPointer::check_masks`].
    pub fn check_masks(&self) -> Result<(), Error> {
        check_mask_lengths(
            self.width,
            self.height,
            self.xor_bpp,
            self.xor_mask.len(),
            self.and_mask.len(),
        )
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len_and =
            u32::try_from(self.and_mask.len()).map_err(|_| Error::TooLong("pointer AND mask"))?;
        let len_xor =
            u32::try_from(self.xor_mask.len()).map_err(|_| Error::TooLong("pointer XOR mask"))?;
        put_u16(out, self.xor_bpp);
        put_u16(out, self.cache_index);
        self.hot_spot.write(out);
        put_u16(out, self.width);
        put_u16(out, self.height);
        put_u32(out, len_and);
        put_u32(out, len_xor);
        out.extend_from_slice(&self.xor_mask);
        out.extend_from_slice(&self.and_mask);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, Error> {
        let xor_bpp = r.u16()?;
        let cache_index = r.u16()?;
        let hot_spot = Point::read(r)?;
        let width = r.u16()?;
        let height = r.u16()?;
        let len_and = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        let len_xor = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        if width > MAX_LARGE_POINTER_DIM || height > MAX_LARGE_POINTER_DIM {
            return Err(Error::Invalid("large pointer dimensions"));
        }
        let xor_mask = r.take(len_xor)?.to_vec();
        let and_mask = r.take(len_and)?.to_vec();
        if r.0.len() > 1 {
            return Err(Error::Invalid("octets after the pointer masks"));
        }
        Ok(Self {
            xor_bpp,
            cache_index,
            hot_spot,
            width,
            height,
            xor_mask,
            and_mask,
        })
    }
}

/// A pointer update, in either path. Slow-path `messageType` and fast-path `updateCode` select
/// the variant; the bodies are shared (2.2.9.1.2.1.4 to 2.2.9.1.2.1.9 say so), except that the
/// Hidden and Default pointers are one System Pointer Update on the slow path and two codes
/// with an empty body on the fast path, and the Large Pointer exists only on the fast path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointerUpdate {
    /// `TS_POINTERPOSATTRIBUTE` (2.2.9.1.1.4.2).
    Position(Point),
    /// System pointer `SYSPTR_NULL`: hide the pointer (2.2.9.1.1.4.3).
    Hidden,
    /// System pointer `SYSPTR_DEFAULT`: the operating system default (2.2.9.1.1.4.3).
    Default,
    /// `TS_COLORPOINTERATTRIBUTE` (2.2.9.1.1.4.4).
    Color(ColorPointer),
    /// `TS_POINTERATTRIBUTE` (2.2.9.1.1.4.5).
    New(NewPointer),
    /// `TS_CACHEDPOINTERATTRIBUTE` (2.2.9.1.1.4.6): the cache index.
    Cached(u16),
    /// `TS_FP_LARGEPOINTERATTRIBUTE` (2.2.9.1.2.1.11), fast path only.
    Large(LargePointer),
}

impl PointerUpdate {
    /// The fast-path `updateCode` of this update.
    #[must_use]
    pub fn fastpath_update_code(&self) -> u8 {
        match self {
            Self::Position(_) => FASTPATH_UPDATETYPE_PTR_POSITION,
            Self::Hidden => FASTPATH_UPDATETYPE_PTR_NULL,
            Self::Default => FASTPATH_UPDATETYPE_PTR_DEFAULT,
            Self::Color(_) => FASTPATH_UPDATETYPE_COLOR,
            Self::New(_) => FASTPATH_UPDATETYPE_POINTER,
            Self::Cached(_) => FASTPATH_UPDATETYPE_CACHED,
            Self::Large(_) => FASTPATH_UPDATETYPE_LARGE_POINTER,
        }
    }

    /// The slow-path `messageType`, or `None` for the Large Pointer, which has none.
    #[must_use]
    pub fn message_type(&self) -> Option<u16> {
        match self {
            Self::Position(_) => Some(TS_PTRMSGTYPE_POSITION),
            Self::Hidden | Self::Default => Some(TS_PTRMSGTYPE_SYSTEM),
            Self::Color(_) => Some(TS_PTRMSGTYPE_COLOR),
            Self::New(_) => Some(TS_PTRMSGTYPE_POINTER),
            Self::Cached(_) => Some(TS_PTRMSGTYPE_CACHED),
            Self::Large(_) => None,
        }
    }

    /// The slow-path body: `messageType`, `pad2Octets` and `pointerAttributeData` (the octets
    /// after the Share Data Header). [`Error::Unsupported`] for the Large Pointer.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let message_type = self
            .message_type()
            .ok_or(Error::Unsupported("large pointer on the slow path"))?;
        let mut out = Vec::new();
        put_u16(&mut out, message_type);
        put_u16(&mut out, 0);
        match self {
            Self::Hidden => put_u32(&mut out, SYSPTR_NULL),
            Self::Default => put_u32(&mut out, SYSPTR_DEFAULT),
            _ => self.encode_data(&mut out)?,
        }
        Ok(out)
    }

    /// The fast-path `updateData`: the attribute structure without any slow-path framing. Empty
    /// for the Hidden and Default pointers.
    pub fn encode_fastpath(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_data(&mut out)?;
        Ok(out)
    }

    fn encode_data(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Position(p) => p.write(out),
            Self::Hidden | Self::Default => {}
            Self::Color(c) => c.encode_into(out)?,
            Self::New(n) => {
                put_u16(out, n.xor_bpp);
                n.pointer.encode_into(out)?;
            }
            Self::Cached(i) => put_u16(out, *i),
            Self::Large(l) => l.encode_into(out)?,
        }
        Ok(())
    }

    /// Decode the slow-path body with the default dimension limit [`MAX_POINTER_DIM`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        Self::decode_with_limit(buf, MAX_POINTER_DIM)
    }

    /// Decode the slow-path body, refusing a Color or New pointer wider or taller than
    /// `max_dim` (32 unless the client set `LARGE_POINTER_FLAG_96x96`, else 96).
    pub fn decode_with_limit(buf: &[u8], max_dim: u16) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let message_type = r.u16()?;
        r.u16()?;
        match message_type {
            TS_PTRMSGTYPE_SYSTEM => {
                let t = r.u32()?;
                r.finish("octets after the system pointer")?;
                match t {
                    SYSPTR_NULL => Ok(Self::Hidden),
                    SYSPTR_DEFAULT => Ok(Self::Default),
                    _ => Err(Error::Invalid("systemPointerType")),
                }
            }
            TS_PTRMSGTYPE_POSITION => {
                Self::decode_data(FASTPATH_UPDATETYPE_PTR_POSITION, r.0, max_dim)
            }
            TS_PTRMSGTYPE_COLOR => Self::decode_data(FASTPATH_UPDATETYPE_COLOR, r.0, max_dim),
            TS_PTRMSGTYPE_CACHED => Self::decode_data(FASTPATH_UPDATETYPE_CACHED, r.0, max_dim),
            TS_PTRMSGTYPE_POINTER => Self::decode_data(FASTPATH_UPDATETYPE_POINTER, r.0, max_dim),
            _ => Err(Error::Unsupported("pointer messageType")),
        }
    }

    /// Decode a fast-path `updateData` for `update_code` with the default limit.
    pub fn decode_fastpath(update_code: u8, data: &[u8]) -> Result<Self, Error> {
        Self::decode_fastpath_with_limit(update_code, data, MAX_POINTER_DIM)
    }

    /// Decode a fast-path `updateData` for `update_code`. `max_dim` limits Color and New
    /// pointers; a Large pointer is limited to [`MAX_LARGE_POINTER_DIM`].
    pub fn decode_fastpath_with_limit(
        update_code: u8,
        data: &[u8],
        max_dim: u16,
    ) -> Result<Self, Error> {
        Self::decode_data(update_code, data, max_dim)
    }

    fn decode_data(update_code: u8, data: &[u8], max_dim: u16) -> Result<Self, Error> {
        let mut r = Reader(data);
        let update = match update_code {
            FASTPATH_UPDATETYPE_PTR_NULL | FASTPATH_UPDATETYPE_PTR_DEFAULT => {
                r.finish("fast-path system pointer size")?;
                if update_code == FASTPATH_UPDATETYPE_PTR_NULL {
                    Self::Hidden
                } else {
                    Self::Default
                }
            }
            FASTPATH_UPDATETYPE_PTR_POSITION => {
                let p = Point::read(&mut r)?;
                r.finish("octets after the pointer position")?;
                Self::Position(p)
            }
            FASTPATH_UPDATETYPE_COLOR => Self::Color(ColorPointer::decode_from(&mut r, max_dim)?),
            FASTPATH_UPDATETYPE_CACHED => {
                let i = r.u16()?;
                r.finish("octets after the cached pointer")?;
                Self::Cached(i)
            }
            FASTPATH_UPDATETYPE_POINTER => {
                let xor_bpp = r.u16()?;
                Self::New(NewPointer {
                    xor_bpp,
                    pointer: ColorPointer::decode_from(&mut r, max_dim)?,
                })
            }
            FASTPATH_UPDATETYPE_LARGE_POINTER => Self::Large(LargePointer::decode_from(&mut r)?),
            _ => return Err(Error::Unsupported("pointer update code")),
        };
        Ok(update)
    }
}

// ---- Set Error Info --------------------------------------------------------------------------

/// The `errorInfo` code of the Set Error Info PDU (`TS_SET_ERROR_INFO_PDU`, 2.2.5.1.1). Any
/// `u32` is representable: codes the table does not list (newer servers add them) are kept and
/// [`ErrorInfo::name`] returns `None` for them. The associated constants are the table's names
/// without the `ERRINFO_` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorInfo(pub u32);

macro_rules! error_info_codes {
    ($($name:ident = $value:literal,)*) => {
        impl ErrorInfo {
            $(
                #[doc = concat!("`ERRINFO_", stringify!($name), "` (", stringify!($value), ").")]
                pub const $name: Self = Self($value);
            )*

            /// The specification's name of the code (`ERRINFO_...`), or `None` for a code the
            /// table in 2.2.5.1.1 does not list.
            #[must_use]
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(concat!("ERRINFO_", stringify!($name))),)*
                    _ => None,
                }
            }
        }
    };
}

error_info_codes! {
    NONE = 0x0000_0000,
    RPC_INITIATED_DISCONNECT = 0x0000_0001,
    RPC_INITIATED_LOGOFF = 0x0000_0002,
    IDLE_TIMEOUT = 0x0000_0003,
    LOGON_TIMEOUT = 0x0000_0004,
    DISCONNECTED_BY_OTHERCONNECTION = 0x0000_0005,
    OUT_OF_MEMORY = 0x0000_0006,
    SERVER_DENIED_CONNECTION = 0x0000_0007,
    SERVER_INSUFFICIENT_PRIVILEGES = 0x0000_0009,
    SERVER_FRESH_CREDENTIALS_REQUIRED = 0x0000_000A,
    RPC_INITIATED_DISCONNECT_BYUSER = 0x0000_000B,
    LOGOFF_BY_USER = 0x0000_000C,
    CLOSE_STACK_ON_DRIVER_NOT_READY = 0x0000_000F,
    SERVER_DWM_CRASH = 0x0000_0010,
    CLOSE_STACK_ON_DRIVER_FAILURE = 0x0000_0011,
    CLOSE_STACK_ON_DRIVER_IFACE_FAILURE = 0x0000_0012,
    SERVER_WINLOGON_CRASH = 0x0000_0017,
    SERVER_CSRSS_CRASH = 0x0000_0018,
    SERVER_SHUTDOWN = 0x0000_0019,
    SERVER_REBOOT = 0x0000_001A,
    LICENSE_INTERNAL = 0x0000_0100,
    LICENSE_NO_LICENSE_SERVER = 0x0000_0101,
    LICENSE_NO_LICENSE = 0x0000_0102,
    LICENSE_BAD_CLIENT_MSG = 0x0000_0103,
    LICENSE_HWID_DOESNT_MATCH_LICENSE = 0x0000_0104,
    LICENSE_BAD_CLIENT_LICENSE = 0x0000_0105,
    LICENSE_CANT_FINISH_PROTOCOL = 0x0000_0106,
    LICENSE_CLIENT_ENDED_PROTOCOL = 0x0000_0107,
    LICENSE_BAD_CLIENT_ENCRYPTION = 0x0000_0108,
    LICENSE_CANT_UPGRADE_LICENSE = 0x0000_0109,
    LICENSE_NO_REMOTE_CONNECTIONS = 0x0000_010A,
    CB_DESTINATION_NOT_FOUND = 0x0000_0400,
    CB_LOADING_DESTINATION = 0x0000_0402,
    CB_REDIRECTING_TO_DESTINATION = 0x0000_0404,
    CB_SESSION_ONLINE_VM_WAKE = 0x0000_0405,
    CB_SESSION_ONLINE_VM_BOOT = 0x0000_0406,
    CB_SESSION_ONLINE_VM_NO_DNS = 0x0000_0407,
    CB_DESTINATION_POOL_NOT_FREE = 0x0000_0408,
    CB_CONNECTION_CANCELLED = 0x0000_0409,
    CB_CONNECTION_ERROR_INVALID_SETTINGS = 0x0000_0410,
    CB_SESSION_ONLINE_VM_BOOT_TIMEOUT = 0x0000_0411,
    CB_SESSION_ONLINE_VM_SESSMON_FAILED = 0x0000_0412,
    UNKNOWNPDUTYPE2 = 0x0000_10C9,
    UNKNOWNPDUTYPE = 0x0000_10CA,
    DATAPDUSEQUENCE = 0x0000_10CB,
    CONTROLPDUSEQUENCE = 0x0000_10CD,
    INVALIDCONTROLPDUACTION = 0x0000_10CE,
    INVALIDINPUTPDUTYPE = 0x0000_10CF,
    INVALIDINPUTPDUMOUSE = 0x0000_10D0,
    INVALIDREFRESHRECTPDU = 0x0000_10D1,
    CREATEUSERDATAFAILED = 0x0000_10D2,
    CONNECTFAILED = 0x0000_10D3,
    CONFIRMACTIVEWRONGSHAREID = 0x0000_10D4,
    CONFIRMACTIVEWRONGORIGINATOR = 0x0000_10D5,
    PERSISTENTKEYPDUBADLENGTH = 0x0000_10DA,
    PERSISTENTKEYPDUILLEGALFIRST = 0x0000_10DB,
    PERSISTENTKEYPDUTOOMANYTOTALKEYS = 0x0000_10DC,
    PERSISTENTKEYPDUTOOMANYCACHEKEYS = 0x0000_10DD,
    INPUTPDUBADLENGTH = 0x0000_10DE,
    BITMAPCACHEERRORPDUBADLENGTH = 0x0000_10DF,
    SECURITYDATATOOSHORT = 0x0000_10E0,
    VCHANNELDATATOOSHORT = 0x0000_10E1,
    SHAREDATATOOSHORT = 0x0000_10E2,
    BADSUPRESSOUTPUTPDU = 0x0000_10E3,
    CONFIRMACTIVEPDUTOOSHORT = 0x0000_10E5,
    CAPABILITYSETTOOSMALL = 0x0000_10E7,
    CAPABILITYSETTOOLARGE = 0x0000_10E8,
    NOCURSORCACHE = 0x0000_10E9,
    BADCAPABILITIES = 0x0000_10EA,
    VIRTUALCHANNELDECOMPRESSIONERR = 0x0000_10EC,
    INVALIDVCCOMPRESSIONTYPE = 0x0000_10ED,
    INVALIDCHANNELID = 0x0000_10EF,
    VCHANNELSTOOMANY = 0x0000_10F0,
    REMOTEAPPSNOTENABLED = 0x0000_10F3,
    CACHECAPNOTSET = 0x0000_10F4,
    BITMAPCACHEERRORPDUBADLENGTH2 = 0x0000_10F5,
    OFFSCRCACHEERRORPDUBADLENGTH = 0x0000_10F6,
    DNGCACHEERRORPDUBADLENGTH = 0x0000_10F7,
    GDIPLUSPDUBADLENGTH = 0x0000_10F8,
    SECURITYDATATOOSHORT2 = 0x0000_1111,
    SECURITYDATATOOSHORT3 = 0x0000_1112,
    SECURITYDATATOOSHORT4 = 0x0000_1113,
    SECURITYDATATOOSHORT5 = 0x0000_1114,
    SECURITYDATATOOSHORT6 = 0x0000_1115,
    SECURITYDATATOOSHORT7 = 0x0000_1116,
    SECURITYDATATOOSHORT8 = 0x0000_1117,
    SECURITYDATATOOSHORT9 = 0x0000_1118,
    SECURITYDATATOOSHORT10 = 0x0000_1119,
    SECURITYDATATOOSHORT11 = 0x0000_111A,
    SECURITYDATATOOSHORT12 = 0x0000_111B,
    SECURITYDATATOOSHORT13 = 0x0000_111C,
    SECURITYDATATOOSHORT14 = 0x0000_111D,
    SECURITYDATATOOSHORT15 = 0x0000_111E,
    SECURITYDATATOOSHORT16 = 0x0000_111F,
    SECURITYDATATOOSHORT17 = 0x0000_1120,
    SECURITYDATATOOSHORT18 = 0x0000_1121,
    SECURITYDATATOOSHORT19 = 0x0000_1122,
    SECURITYDATATOOSHORT20 = 0x0000_1123,
    SECURITYDATATOOSHORT21 = 0x0000_1124,
    SECURITYDATATOOSHORT22 = 0x0000_1125,
    SECURITYDATATOOSHORT23 = 0x0000_1126,
    BADMONITORDATA = 0x0000_1129,
    VCDECOMPRESSEDREASSEMBLEFAILED = 0x0000_112A,
    VCDATATOOLONG = 0x0000_112B,
    BAD_FRAME_ACK_DATA = 0x0000_112C,
    GRAPHICSMODENOTSUPPORTED = 0x0000_112D,
    GRAPHICSSUBSYSTEMRESETFAILED = 0x0000_112E,
    GRAPHICSSUBSYSTEMFAILED = 0x0000_112F,
    TIMEZONEKEYNAMELENGTHTOOSHORT = 0x0000_1130,
    TIMEZONEKEYNAMELENGTHTOOLONG = 0x0000_1131,
    DYNAMICDSTDISABLEDFIELDMISSING = 0x0000_1132,
    VCDECODINGERROR = 0x0000_1133,
    VIRTUALDESKTOPTOOLARGE = 0x0000_1134,
    MONITORGEOMETRYVALIDATIONFAILED = 0x0000_1135,
    INVALIDMONITORCOUNT = 0x0000_1136,
    UPDATESESSIONKEYFAILED = 0x0000_1191,
    DECRYPTFAILED = 0x0000_1192,
    ENCRYPTFAILED = 0x0000_1193,
    ENCPKGMISMATCH = 0x0000_1194,
    DECRYPTFAILED2 = 0x0000_1195,
}

impl ErrorInfo {
    /// `true` for [`ErrorInfo::NONE`], which the specification says SHOULD be ignored.
    #[must_use]
    pub fn is_none(self) -> bool {
        self.0 == 0
    }

    /// The four octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }

    /// Decode exactly `errorInfo`. Unknown codes are kept.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let v = r.u32()?;
        r.finish("octets after errorInfo")?;
        Ok(Self(v))
    }
}

// ---- keyboard PDUs, Play Sound, Auto-Reconnect Status, Frame Acknowledge --------------------

/// `TS_SET_KEYBOARD_INDICATORS_PDU` (2.2.8.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetKeyboardIndicators {
    /// `UnitId`: hardware related; the client SHOULD ignore it and the server SHOULD send zero.
    pub unit_id: u16,
    /// `LedFlags`: `TS_SYNC_*`, kept as read.
    pub led_flags: u16,
}

impl SetKeyboardIndicators {
    /// The four octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4);
        put_u16(&mut out, self.unit_id);
        put_u16(&mut out, self.led_flags);
        out
    }

    /// Decode exactly `UnitId` and `LedFlags`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let s = Self {
            unit_id: r.u16()?,
            led_flags: r.u16()?,
        };
        r.finish("octets after the keyboard indicators")?;
        Ok(s)
    }
}

/// `TS_SET_KEYBOARD_IME_STATUS_PDU` (2.2.8.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetKeyboardImeStatus {
    /// `UnitId`: the client SHOULD ignore it and the server SHOULD send zero.
    pub unit_id: u16,
    /// `ImeState`: [`IME_STATE_CLOSED`] or [`IME_STATE_OPEN`], kept as read.
    pub ime_state: u32,
    /// `ImeConvMode`: the `IME_CMODE_*` flags, kept as read.
    pub ime_conv_mode: u32,
}

impl SetKeyboardImeStatus {
    /// The ten octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        put_u16(&mut out, self.unit_id);
        put_u32(&mut out, self.ime_state);
        put_u32(&mut out, self.ime_conv_mode);
        out
    }

    /// Decode exactly `UnitId`, `ImeState` and `ImeConvMode`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let s = Self {
            unit_id: r.u16()?,
            ime_state: r.u32()?,
            ime_conv_mode: r.u32()?,
        };
        r.finish("octets after the IME status")?;
        Ok(s)
    }
}

/// `TS_PLAY_SOUND_PDU_DATA` (2.2.9.1.1.5.1). The specification gives no unit for either field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlaySound {
    /// `duration` of the beep.
    pub duration: u32,
    /// `frequency` of the beep.
    pub frequency: u32,
}

impl PlaySound {
    /// The eight octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        put_u32(&mut out, self.duration);
        put_u32(&mut out, self.frequency);
        out
    }

    /// Decode exactly `duration` and `frequency`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let s = Self {
            duration: r.u32()?,
            frequency: r.u32()?,
        };
        r.finish("octets after the play sound PDU")?;
        Ok(s)
    }
}

/// `TS_AUTORECONNECT_STATUS_PDU` (2.2.4.1.1): the Share Data Header and `arcStatus`, which
/// MUST be zero, so the body carries no information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoReconnectStatus;

impl AutoReconnectStatus {
    /// The four octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vec![0; 4]
    }

    /// Decode exactly `arcStatus`, which must be zero.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        if r.u32()? != 0 {
            return Err(Error::Invalid("arcStatus"));
        }
        r.finish("octets after arcStatus")?;
        Ok(Self)
    }
}

/// `TS_FRAME_ACKNOWLEDGE_PDU` (MS-RDPRFX 2.2.3.1), client to server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAcknowledge {
    /// `frameID` of the Frame Marker the client has finished rendering.
    pub frame_id: u32,
}

impl FrameAcknowledge {
    /// The `frameID` 0xFFFFFFFF: the server SHOULD treat every frame in flight as acknowledged.
    pub const ALL_IN_FLIGHT: u32 = 0xFFFF_FFFF;

    /// The four octets that follow the Share Data Header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.frame_id.to_le_bytes().to_vec()
    }

    /// Decode exactly `frameID`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let s = Self { frame_id: r.u32()? };
        r.finish("octets after frameID")?;
        Ok(s)
    }
}

// ---- Suppress Output and Refresh Rect --------------------------------------------------------

/// `TS_SUPPRESS_OUTPUT_PDU` (2.2.11.3.1), client to server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuppressOutput {
    /// `SUPPRESS_DISPLAY_UPDATES` (0): no `desktopRect` follows.
    Suppress,
    /// `ALLOW_DISPLAY_UPDATES` (1) with the `desktopRect` that must follow it.
    Allow(InclusiveRect),
}

impl SuppressOutput {
    /// The octets after the Share Data Header: `allowDisplayUpdates`, three octets of padding
    /// and, for [`SuppressOutput::Allow`], the rectangle.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        match self {
            Self::Suppress => out.extend_from_slice(&[0, 0, 0, 0]),
            Self::Allow(rect) => {
                out.extend_from_slice(&[1, 0, 0, 0]);
                rect.write(&mut out);
            }
        }
        out
    }

    /// Decode the body. `allowDisplayUpdates` other than 0 or 1 is [`Error::Invalid`] (the
    /// specification's `ERRINFO_BADSUPRESSOUTPUTPDU` names it an error), a rectangle after 0 is
    /// [`Error::Invalid`] (it MUST NOT be included) and a missing one after 1 is
    /// [`Error::Truncated`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let allow = r.u8()?;
        r.take(3)?;
        match allow {
            0 => {
                r.finish("desktopRect after SUPPRESS_DISPLAY_UPDATES")?;
                Ok(Self::Suppress)
            }
            1 => {
                let rect = InclusiveRect::read(&mut r)?;
                r.finish("octets after desktopRect")?;
                Ok(Self::Allow(rect))
            }
            _ => Err(Error::Invalid("allowDisplayUpdates")),
        }
    }
}

/// `TS_REFRESH_RECT_PDU` (2.2.11.2.1), client to server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefreshRect {
    /// `areasToRefresh`, at most 255 of them (`numberOfAreas` is one octet).
    pub areas: Vec<InclusiveRect>,
}

impl RefreshRect {
    /// The octets after the Share Data Header: `numberOfAreas`, three octets of padding and the
    /// rectangles.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let n = u8::try_from(self.areas.len()).map_err(|_| Error::TooLong("refresh areas"))?;
        let mut out = Vec::with_capacity(4 + 8 * self.areas.len());
        out.extend_from_slice(&[n, 0, 0, 0]);
        for a in &self.areas {
            a.write(&mut out);
        }
        Ok(out)
    }

    /// Decode the body; the buffer must hold exactly `numberOfAreas` rectangles. Zero areas is
    /// accepted: the specification does not forbid it.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let n = usize::from(r.u8()?);
        r.take(3)?;
        if r.0.len() < n * 8 {
            return Err(Error::Truncated);
        }
        let mut areas = Vec::with_capacity(n);
        for _ in 0..n {
            areas.push(InclusiveRect::read(&mut r)?);
        }
        r.finish("octets after the refresh areas")?;
        Ok(Self { areas })
    }
}

// ---- Monitor Layout --------------------------------------------------------------------------

/// `TS_MONITOR_DEF` (2.2.1.3.6.1). The corners are relative to the upper-left corner of the
/// primary monitor, and `right` and `bottom` are inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorDef {
    /// `left`.
    pub left: i32,
    /// `top`.
    pub top: i32,
    /// `right`, inclusive.
    pub right: i32,
    /// `bottom`, inclusive.
    pub bottom: i32,
    /// `flags`: [`TS_MONITOR_PRIMARY`], kept as read.
    pub flags: u32,
}

const MONITOR_DEF_LEN: usize = 20;

impl MonitorDef {
    /// `true` when `TS_MONITOR_PRIMARY` is set.
    #[must_use]
    pub fn is_primary(&self) -> bool {
        self.flags & TS_MONITOR_PRIMARY != 0
    }
}

/// The Monitor Layout PDU (2.2.12.1), server to client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MonitorLayout {
    /// `monitorDefArray`; `monitorCount` is its length.
    pub monitors: Vec<MonitorDef>,
}

impl MonitorLayout {
    /// The octets after the Share Data Header: `monitorCount` and the definitions.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let n = u32::try_from(self.monitors.len()).map_err(|_| Error::TooLong("monitors"))?;
        let mut out = Vec::with_capacity(4 + MONITOR_DEF_LEN * self.monitors.len());
        put_u32(&mut out, n);
        for m in &self.monitors {
            out.extend_from_slice(&m.left.to_le_bytes());
            out.extend_from_slice(&m.top.to_le_bytes());
            out.extend_from_slice(&m.right.to_le_bytes());
            out.extend_from_slice(&m.bottom.to_le_bytes());
            put_u32(&mut out, m.flags);
        }
        Ok(out)
    }

    /// Decode the body; the buffer must hold exactly `monitorCount` definitions. The count is
    /// checked against the octets present before anything is allocated.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let n = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        let need = n.checked_mul(MONITOR_DEF_LEN).ok_or(Error::Truncated)?;
        if r.0.len() < need {
            return Err(Error::Truncated);
        }
        let mut monitors = Vec::with_capacity(n);
        for _ in 0..n {
            monitors.push(MonitorDef {
                left: r.i32()?,
                top: r.i32()?,
                right: r.i32()?,
                bottom: r.i32()?,
                flags: r.u32()?,
            });
        }
        r.finish("octets after the monitor definitions")?;
        Ok(Self { monitors })
    }
}

// ---- Save Session Info -----------------------------------------------------------------------

/// Octets of `Domain` in `TS_LOGON_INFO` (26 Unicode characters).
const LOGON_V1_DOMAIN_LEN: usize = 52;
/// Octets of `UserName` in `TS_LOGON_INFO` (256 Unicode characters).
const LOGON_V1_USER_LEN: usize = 512;
/// Octets of `Pad` in `TS_LOGON_INFO_VERSION_2`.
const LOGON_V2_PAD_LEN: usize = 558;
/// Octets of `Pad` in `TS_PLAIN_NOTIFY`.
const PLAIN_NOTIFY_PAD_LEN: usize = 576;
/// Octets of `Pad` in `TS_LOGON_INFO_EXTENDED`.
const LOGON_EX_PAD_LEN: usize = 570;
/// The `Size` this crate writes in `TS_LOGON_INFO_VERSION_2`: 18, the value of the annotated
/// dump in 4.3.1 (the fixed fields before `Pad`), not the 576 the field's prose implies.
pub const LOGON_V2_SIZE_FIELD: u32 = 0x12;
/// `ARC_SC_PRIVATE_PACKET::cbLen` (2.2.4.2).
const ARC_SC_PACKET_LEN: u32 = 0x1C;

/// Read a null-terminated UTF-16LE string out of a field whose stated size is `cb` octets.
/// The size includes the mandatory terminator; the terminator is not returned. A size of zero
/// gives an empty string.
fn read_utf16_field(field: &[u8], cb: usize, what: &'static str) -> Result<Vec<u16>, Error> {
    if cb > field.len() || cb % 2 != 0 {
        return Err(Error::Invalid(what));
    }
    let mut units: Vec<u16> = field[..cb]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.pop().is_some_and(|last| last != 0) {
        return Err(Error::Invalid(what));
    }
    Ok(units)
}

/// The octets of `units` followed by a terminating null.
fn utf16_with_null(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity((units.len() + 1) * 2);
    for u in units {
        put_u16(&mut out, *u);
    }
    put_u16(&mut out, 0);
    out
}

/// Encode into a fixed-size field: the string and its terminator, then zeros.
fn fixed_utf16(
    units: &[u16],
    field_len: usize,
    what: &'static str,
) -> Result<(u32, Vec<u8>), Error> {
    let mut bytes = utf16_with_null(units);
    if bytes.len() > field_len {
        return Err(Error::TooLong(what));
    }
    let cb = u32::try_from(bytes.len()).map_err(|_| Error::TooLong(what))?;
    bytes.resize(field_len, 0);
    Ok((cb, bytes))
}

/// Convert UTF-16 code units to a `String`, replacing unpaired surrogates.
#[must_use]
pub fn utf16_to_string_lossy(units: &[u16]) -> alloc::string::String {
    char::decode_utf16(units.iter().copied())
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// `TS_LOGON_INFO` (2.2.10.1.1.1), Logon Info Version 1. The strings are UTF-16 code units
/// without the terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogonInfoV1 {
    /// `Domain`, at most 25 code units.
    pub domain: Vec<u16>,
    /// `UserName`, at most 255 code units.
    pub user_name: Vec<u16>,
    /// `SessionId`; "sent by all RDP servers, except for RDP 4.0 servers", so `None` is a
    /// structure of 572 octets.
    pub session_id: Option<u32>,
}

/// `TS_LOGON_INFO_VERSION_2` (2.2.10.1.1.2). The strings are UTF-16 code units without the
/// terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogonInfoV2 {
    /// `SessionId`.
    pub session_id: u32,
    /// `Domain`.
    pub domain: Vec<u16>,
    /// `UserName`.
    pub user_name: Vec<u16>,
}

/// `ARC_SC_PRIVATE_PACKET` (2.2.4.2): the server's auto-reconnect cookie. `ArcRandomBits` is redacted
/// from `Debug` (AGENTS.md invariant 5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ArcScPrivatePacket {
    /// `Version`: 1 is `AUTO_RECONNECT_VERSION_1`; kept as read.
    pub version: u32,
    /// `LogonId`: the session identifier for reconnection.
    pub logon_id: u32,
    /// `ArcRandomBits`: the 16-octet key for secure reconnection. A secret: never log it.
    pub arc_random_bits: [u8; 16],
}

impl core::fmt::Debug for ArcScPrivatePacket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ArcScPrivatePacket")
            .field("version", &self.version)
            .field("logon_id", &self.logon_id)
            .field("arc_random_bits", &"<redacted>")
            .finish()
    }
}

/// `TS_LOGON_ERRORS_INFO` (2.2.10.1.1.4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogonErrorsInfo {
    /// `ErrorNotificationType`: an NTSTATUS value or one of the `LOGON_MSG_*` values.
    pub error_notification_type: u32,
    /// `ErrorNotificationData`: a session identifier or `LOGON_FAILED_*` (0 to 3).
    pub error_notification_data: u32,
}

/// `TS_LOGON_INFO_EXTENDED` (2.2.10.1.1.4): the two optional fields in their fixed order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogonInfoExtended {
    /// The auto-reconnect cookie (`LOGON_EX_AUTORECONNECTCOOKIE`).
    pub auto_reconnect: Option<ArcScPrivatePacket>,
    /// The logon error notification (`LOGON_EX_LOGONERRORS`).
    pub logon_errors: Option<LogonErrorsInfo>,
}

/// `TS_SAVE_SESSION_INFO_PDU_DATA` (2.2.10.1.1): `infoType` and the structure it selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveSessionInfo {
    /// `INFOTYPE_LOGON`.
    Logon(LogonInfoV1),
    /// `INFOTYPE_LOGON_LONG`.
    LogonLong(LogonInfoV2),
    /// `INFOTYPE_LOGON_PLAINNOTIFY`: 576 octets of padding.
    PlainNotify,
    /// `INFOTYPE_LOGON_EXTENDED_INFO`.
    Extended(LogonInfoExtended),
}

impl SaveSessionInfo {
    /// The octets after the Share Data Header: `infoType` and `infoData`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Logon(v1) => {
                put_u32(&mut out, INFOTYPE_LOGON);
                let (cb_domain, domain) =
                    fixed_utf16(&v1.domain, LOGON_V1_DOMAIN_LEN, "logon domain")?;
                let (cb_user, user) =
                    fixed_utf16(&v1.user_name, LOGON_V1_USER_LEN, "logon user name")?;
                put_u32(&mut out, cb_domain);
                out.extend_from_slice(&domain);
                put_u32(&mut out, cb_user);
                out.extend_from_slice(&user);
                if let Some(id) = v1.session_id {
                    put_u32(&mut out, id);
                }
            }
            Self::LogonLong(v2) => {
                put_u32(&mut out, INFOTYPE_LOGON_LONG);
                let domain = utf16_with_null(&v2.domain);
                let user = utf16_with_null(&v2.user_name);
                put_u16(&mut out, 1); // SAVE_SESSION_PDU_VERSION_ONE
                put_u32(&mut out, LOGON_V2_SIZE_FIELD);
                put_u32(&mut out, v2.session_id);
                put_u32(
                    &mut out,
                    u32::try_from(domain.len()).map_err(|_| Error::TooLong("logon domain"))?,
                );
                put_u32(
                    &mut out,
                    u32::try_from(user.len()).map_err(|_| Error::TooLong("logon user name"))?,
                );
                out.resize(out.len() + LOGON_V2_PAD_LEN, 0);
                out.extend_from_slice(&domain);
                out.extend_from_slice(&user);
            }
            Self::PlainNotify => {
                put_u32(&mut out, INFOTYPE_LOGON_PLAINNOTIFY);
                out.resize(4 + PLAIN_NOTIFY_PAD_LEN, 0);
            }
            Self::Extended(ex) => {
                put_u32(&mut out, INFOTYPE_LOGON_EXTENDED_INFO);
                let mut fields = Vec::new();
                let mut present = 0;
                if let Some(arc) = &ex.auto_reconnect {
                    present |= LOGON_EX_AUTORECONNECTCOOKIE;
                    put_u32(&mut fields, ARC_SC_PACKET_LEN);
                    put_u32(&mut fields, ARC_SC_PACKET_LEN);
                    put_u32(&mut fields, arc.version);
                    put_u32(&mut fields, arc.logon_id);
                    fields.extend_from_slice(&arc.arc_random_bits);
                }
                if let Some(e) = &ex.logon_errors {
                    present |= LOGON_EX_LOGONERRORS;
                    put_u32(&mut fields, 8);
                    put_u32(&mut fields, e.error_notification_type);
                    put_u32(&mut fields, e.error_notification_data);
                }
                let length = u16::try_from(6 + fields.len())
                    .map_err(|_| Error::TooLong("logon extended"))?;
                put_u16(&mut out, length);
                put_u32(&mut out, present);
                out.extend_from_slice(&fields);
                out.resize(out.len() + LOGON_EX_PAD_LEN, 0);
            }
        }
        Ok(out)
    }

    /// Decode the body. The structure must fill the buffer exactly. [`Error::Unsupported`] for
    /// an `infoType` the specification does not list or a `FieldsPresent` bit it does not
    /// define (the position of an unknown field in the sequence cannot be known).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        match r.u32()? {
            INFOTYPE_LOGON => Self::decode_v1(r.0),
            INFOTYPE_LOGON_LONG => Self::decode_v2(&mut r),
            INFOTYPE_LOGON_PLAINNOTIFY => {
                if r.0.len() < PLAIN_NOTIFY_PAD_LEN {
                    return Err(Error::Truncated);
                }
                if r.0.len() > PLAIN_NOTIFY_PAD_LEN {
                    return Err(Error::Invalid("octets after the plain notify pad"));
                }
                Ok(Self::PlainNotify)
            }
            INFOTYPE_LOGON_EXTENDED_INFO => Self::decode_extended(&mut r),
            _ => Err(Error::Unsupported("save session infoType")),
        }
    }

    fn decode_v1(body: &[u8]) -> Result<Self, Error> {
        const FIXED: usize = 4 + LOGON_V1_DOMAIN_LEN + 4 + LOGON_V1_USER_LEN;
        let has_session_id = match body.len() {
            n if n < FIXED => return Err(Error::Truncated),
            FIXED => false,
            n if n == FIXED + 4 => true,
            _ => return Err(Error::Invalid("octets after the logon info")),
        };
        let mut r = Reader(body);
        let cb_domain = usize::try_from(r.u32()?).map_err(|_| Error::Invalid("cbDomain"))?;
        let domain = read_utf16_field(r.take(LOGON_V1_DOMAIN_LEN)?, cb_domain, "cbDomain")?;
        let cb_user = usize::try_from(r.u32()?).map_err(|_| Error::Invalid("cbUserName"))?;
        let user_name = read_utf16_field(r.take(LOGON_V1_USER_LEN)?, cb_user, "cbUserName")?;
        let session_id = if has_session_id { Some(r.u32()?) } else { None };
        Ok(Self::Logon(LogonInfoV1 {
            domain,
            user_name,
            session_id,
        }))
    }

    fn decode_v2(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.u16()? != 1 {
            return Err(Error::Invalid("logon info Version"));
        }
        // `Size` is read and not trusted: the specification's prose and its own dump disagree
        // about what it counts (docs/notes/update.md).
        r.u32()?;
        let session_id = r.u32()?;
        let cb_domain = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        let cb_user = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        r.take(LOGON_V2_PAD_LEN)?;
        let domain = read_utf16_field(r.take(cb_domain)?, cb_domain, "cbDomain")?;
        let user_name = read_utf16_field(r.take(cb_user)?, cb_user, "cbUserName")?;
        // The specification ends the structure at `UserName`. Windows Server 2025 follows it with zero octets (562 of
        // them in a live capture, `docs/notes/live-nla.md`); zeros are accepted, anything else is refused.
        if r.0.iter().any(|&b| b != 0) {
            return Err(Error::Invalid("octets after the logon info"));
        }
        Ok(Self::LogonLong(LogonInfoV2 {
            session_id,
            domain,
            user_name,
        }))
    }

    fn decode_extended(r: &mut Reader<'_>) -> Result<Self, Error> {
        let length = usize::from(r.u16()?);
        let present = r.u32()?;
        if present & !(LOGON_EX_AUTORECONNECTCOOKIE | LOGON_EX_LOGONERRORS) != 0 {
            return Err(Error::Unsupported("logon extended FieldsPresent"));
        }
        let mut ex = LogonInfoExtended::default();
        let mut consumed = 6;
        if present & LOGON_EX_AUTORECONNECTCOOKIE != 0 {
            if r.u32()? != ARC_SC_PACKET_LEN {
                return Err(Error::Invalid("cbFieldData of the auto-reconnect cookie"));
            }
            if r.u32()? != ARC_SC_PACKET_LEN {
                return Err(Error::Invalid("ARC_SC_PRIVATE_PACKET cbLen"));
            }
            let version = r.u32()?;
            let logon_id = r.u32()?;
            let mut arc_random_bits = [0u8; 16];
            arc_random_bits.copy_from_slice(r.take(16)?);
            ex.auto_reconnect = Some(ArcScPrivatePacket {
                version,
                logon_id,
                arc_random_bits,
            });
            consumed += 4 + 28;
        }
        if present & LOGON_EX_LOGONERRORS != 0 {
            if r.u32()? != 8 {
                return Err(Error::Invalid("cbFieldData of the logon errors"));
            }
            ex.logon_errors = Some(LogonErrorsInfo {
                error_notification_type: r.u32()?,
                error_notification_data: r.u32()?,
            });
            consumed += 4 + 8;
        }
        if length != consumed {
            return Err(Error::Invalid("logon extended Length"));
        }
        if r.0.len() < LOGON_EX_PAD_LEN {
            return Err(Error::Truncated);
        }
        if r.0.len() > LOGON_EX_PAD_LEN {
            return Err(Error::Invalid("octets after the logon extended pad"));
        }
        Ok(Self::Extended(ex))
    }
}

// ---- Surface Commands ------------------------------------------------------------------------

/// `TS_COMPRESSED_BITMAP_HEADER_EX` (2.2.9.2.1.1.1): the nonessential identification and
/// timestamp of an Extended Bitmap Data structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExBitmapHeader {
    /// `highUniqueId`.
    pub high_unique_id: u32,
    /// `lowUniqueId`.
    pub low_unique_id: u32,
    /// `tmMilliseconds`.
    pub tm_milliseconds: u64,
    /// `tmSeconds`.
    pub tm_seconds: u64,
}

const EX_BITMAP_FIXED_LEN: usize = 12;

/// `TS_BITMAP_DATA_EX` (2.2.9.2.1.1): encoded bitmap data with its dimensions. The codec
/// payload is opaque here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExBitmapData {
    /// `bpp`.
    pub bpp: u8,
    /// `codecID`: 0 means the data is not encoded; other values name a codec negotiated in the
    /// Bitmap Codecs Capability Set.
    pub codec_id: u8,
    /// `width` of the decoded image.
    pub width: u16,
    /// `height` of the decoded image.
    pub height: u16,
    /// `exBitmapDataHeader`, present exactly when `EX_COMPRESSED_BITMAP_HEADER_PRESENT` is set.
    pub header: Option<ExBitmapHeader>,
    /// `bitmapData`, `bitmapDataLength` octets.
    pub data: Vec<u8>,
}

impl ExBitmapData {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len = u32::try_from(self.data.len()).map_err(|_| Error::TooLong("bitmapData"))?;
        out.push(self.bpp);
        out.push(if self.header.is_some() {
            EX_COMPRESSED_BITMAP_HEADER_PRESENT
        } else {
            0
        });
        out.push(0); // reserved
        out.push(self.codec_id);
        put_u16(out, self.width);
        put_u16(out, self.height);
        put_u32(out, len);
        if let Some(h) = &self.header {
            put_u32(out, h.high_unique_id);
            put_u32(out, h.low_unique_id);
            put_u64(out, h.tm_milliseconds);
            put_u64(out, h.tm_seconds);
        }
        out.extend_from_slice(&self.data);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, Error> {
        let bpp = r.u8()?;
        let flags = r.u8()?;
        r.u8()?; // reserved
        let codec_id = r.u8()?;
        let width = r.u16()?;
        let height = r.u16()?;
        let len = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
        if flags & !EX_COMPRESSED_BITMAP_HEADER_PRESENT != 0 {
            return Err(Error::Invalid("TS_BITMAP_DATA_EX flags"));
        }
        let header = if flags & EX_COMPRESSED_BITMAP_HEADER_PRESENT != 0 {
            Some(ExBitmapHeader {
                high_unique_id: r.u32()?,
                low_unique_id: r.u32()?,
                tm_milliseconds: r.u64()?,
                tm_seconds: r.u64()?,
            })
        } else {
            None
        };
        let data = r.take(len)?.to_vec();
        Ok(Self {
            bpp,
            codec_id,
            width,
            height,
            header,
            data,
        })
    }

    /// Decode one structure that fills `buf` exactly.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let d = Self::decode_from(&mut r)?;
        r.finish("octets after the extended bitmap data")?;
        Ok(d)
    }

    /// Encode one structure.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(EX_BITMAP_FIXED_LEN + self.data.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }
}

/// The destination rectangle and bitmap of `TS_SURFCMD_SET_SURF_BITS` (2.2.9.2.1) and
/// `TS_SURFCMD_STREAM_SURF_BITS` (2.2.9.2.2), which have the same layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceBits {
    /// `destLeft`.
    pub dest_left: u16,
    /// `destTop`.
    pub dest_top: u16,
    /// `destRight`, exclusive. For Set Surface Bits the specification says to ignore it and use
    /// the width in [`ExBitmapData`].
    pub dest_right: u16,
    /// `destBottom`, exclusive; likewise.
    pub dest_bottom: u16,
    /// `bitmapData`.
    pub bitmap: ExBitmapData,
}

/// The action of a Frame Marker Command (2.2.9.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameAction {
    /// `SURFACECMD_FRAMEACTION_BEGIN` (0).
    Begin,
    /// `SURFACECMD_FRAMEACTION_END` (1).
    End,
}

/// One Surface Command (`TS_SURFCMD`, 2.2.9.1.2.1.10.1), as carried in the `surfaceCommands`
/// array of a fast-path Surface Commands update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceCommand {
    /// `TS_SURFCMD_SET_SURF_BITS`.
    SetBits(SurfaceBits),
    /// `TS_SURFCMD_STREAM_SURF_BITS`.
    StreamBits(SurfaceBits),
    /// `TS_FRAME_MARKER`.
    FrameMarker {
        /// `frameAction`.
        action: FrameAction,
        /// `frameId`.
        frame_id: u32,
    },
}

impl SurfaceCommand {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::SetBits(b) | Self::StreamBits(b) => {
                let cmd = if matches!(self, Self::SetBits(_)) {
                    CMDTYPE_SET_SURFACE_BITS
                } else {
                    CMDTYPE_STREAM_SURFACE_BITS
                };
                put_u16(out, cmd);
                put_u16(out, b.dest_left);
                put_u16(out, b.dest_top);
                put_u16(out, b.dest_right);
                put_u16(out, b.dest_bottom);
                b.bitmap.encode_into(out)?;
            }
            Self::FrameMarker { action, frame_id } => {
                put_u16(out, CMDTYPE_FRAME_MARKER);
                put_u16(
                    out,
                    match action {
                        FrameAction::Begin => 0,
                        FrameAction::End => 1,
                    },
                );
                put_u32(out, *frame_id);
            }
        }
        Ok(())
    }

    /// Encode one command, `cmdType` included.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Encode a sequence of commands, the `surfaceCommands` array of 2.2.9.1.2.1.10.
    pub fn encode_all(commands: &[Self]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for c in commands {
            c.encode_into(&mut out)?;
        }
        Ok(out)
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u16()? {
            cmd @ (CMDTYPE_SET_SURFACE_BITS | CMDTYPE_STREAM_SURFACE_BITS) => {
                let bits = SurfaceBits {
                    dest_left: r.u16()?,
                    dest_top: r.u16()?,
                    dest_right: r.u16()?,
                    dest_bottom: r.u16()?,
                    bitmap: ExBitmapData::decode_from(r)?,
                };
                Ok(if cmd == CMDTYPE_SET_SURFACE_BITS {
                    Self::SetBits(bits)
                } else {
                    Self::StreamBits(bits)
                })
            }
            CMDTYPE_FRAME_MARKER => {
                let action = match r.u16()? {
                    0 => FrameAction::Begin,
                    1 => FrameAction::End,
                    _ => return Err(Error::Invalid("frameAction")),
                };
                Ok(Self::FrameMarker {
                    action,
                    frame_id: r.u32()?,
                })
            }
            _ => Err(Error::Unsupported("surface command cmdType")),
        }
    }

    /// Decode the first command in `buf` and return it with the octets after it.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut r = Reader(buf);
        let c = Self::decode_from(&mut r)?;
        Ok((c, r.0))
    }

    /// Decode a whole `surfaceCommands` array. An unknown `cmdType` ends decoding with
    /// [`Error::Unsupported`], because the length of an unknown command cannot be known. The
    /// number of commands is bounded by the input: each takes at least eight octets.
    pub fn decode_all(buf: &[u8]) -> Result<Vec<Self>, Error> {
        let mut r = Reader(buf);
        let mut out = Vec::new();
        while !r.0.is_empty() {
            out.push(Self::decode_from(&mut r)?);
        }
        Ok(out)
    }
}
