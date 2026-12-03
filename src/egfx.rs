//! Graphics pipeline extension PDUs (MS-RDPEGFX), as carried on the dynamic virtual channel named
//! `Microsoft::Windows::RDS::Graphics` (2.1).
//!
//! Layouts: 2.2.1.1 to 2.2.1.6 (common types, header, capability set frame), 2.2.2.1 to 2.2.2.23
//! (graphics messages), 2.2.3.1 to 2.2.3.10 (capability sets), 2.2.5.1 to 2.2.5.3 (segmented data
//! wrapper). All integers are little-endian (derived: no annotated command dump exists in the
//! specification, so only the bulk-compression examples of 4.2.1.1 are verbatim vectors).
//!
//! The input of every decoder here is one *already reassembled* dynamic channel message; the
//! dynamic channel layer lives in [`crate::dvc`]. Server-to-client traffic is wrapped in
//! `RDP_SEGMENTED_DATA` (2.1): use [`SegmentedData`] and [`Pdu::decode_segmented`]. Client-to-server
//! messages are not wrapped.
//!
//! What is *not* decoded:
//!
//! * Codec payloads (`bitmapData`) are carried as opaque bytes together with their [`CodecId`]:
//!   `RemoteFX`, `ClearCodec`, planar, `AVC420`/`444`/`444v2`, alpha and `RemoteFX` Progressive. Only the
//!   uncompressed codec has a defined layout here, and [`WireToSurface1::uncompressed_pixels`]
//!   checks its length.
//! * RDP 8.0 bulk compression (3.1.9.1): the stateless [`SegmentedData::into_bytes`] and
//!   [`Pdu::decode_segmented`] handle unencoded segments and return [`Error::Unsupported`] for a
//!   `PACKET_COMPRESSED` one; [`SegmentedData::into_bytes_with`] and [`Pdu::decode_segmented_with`]
//!   take a caller-held [`Rdp8Decompressor`] and decompress it.
//! * The `timestamp` of the start-frame PDU is kept as the raw `u32`; [`FrameTime`] splits it. The
//!   bitmask diagram of 2.2.2.11 lists milliseconds, seconds, minutes, hours from bit 0 at the
//!   left, and the diagram of 2.2.1.3 (`RDPGFX_COLOR32`) puts the first octet on the wire at
//!   bit 0, so bit 0 is the least significant bit of the little-endian `u32`.

use alloc::vec::Vec;

use crate::Error;
use crate::bulk::Rdp8Decompressor;

/// Dynamic virtual channel name (2.1), without the terminating NUL.
pub const CHANNEL_NAME: &[u8] = b"Microsoft::Windows::RDS::Graphics";
/// Size of `RDPGFX_HEADER` (2.2.1.5).
pub const HEADER_LEN: usize = 8;
/// The size `RDPGFX_RESET_GRAPHICS_PDU` MUST have (2.2.2.14).
pub const RESET_GRAPHICS_PDU_LEN: usize = 340;
/// Maximum `width` / `height` of a reset (2.2.2.14).
pub const MAX_GRAPHICS_DIMENSION: u32 = 32766;
/// Maximum `monitorCount` of a reset (2.2.2.14).
pub const MAX_MONITORS: usize = 16;
/// `cacheEntriesCount` MUST be less than this (2.2.2.16).
pub const CACHE_ENTRIES_LIMIT: u16 = 0x1556;

/// `RDPGFX_CAPS_FLAG_THINCLIENT` (2.2.3.1).
pub const CAPS_FLAG_THINCLIENT: u32 = 0x0000_0001;
/// `RDPGFX_CAPS_FLAG_SMALL_CACHE` (2.2.3.1).
pub const CAPS_FLAG_SMALL_CACHE: u32 = 0x0000_0002;
/// `RDPGFX_CAPS_FLAG_AVC420_ENABLED` (2.2.3.2).
pub const CAPS_FLAG_AVC420_ENABLED: u32 = 0x0000_0010;
/// `RDPGFX_CAPS_FLAG_AVC_DISABLED` (2.2.3.3).
pub const CAPS_FLAG_AVC_DISABLED: u32 = 0x0000_0020;
/// `RDPGFX_CAPS_FLAG_AVC_THINCLIENT` (2.2.3.6).
pub const CAPS_FLAG_AVC_THINCLIENT: u32 = 0x0000_0040;
/// `RDPGFX_CAPS_FLAG_SCALEDMAP_DISABLE` (2.2.3.10).
pub const CAPS_FLAG_SCALEDMAP_DISABLE: u32 = 0x0000_0080;

/// `QUEUE_DEPTH_UNAVAILABLE` (2.2.2.13).
pub const QUEUE_DEPTH_UNAVAILABLE: u32 = 0;
/// `SUSPEND_FRAME_ACKNOWLEDGEMENT` (2.2.2.13).
pub const SUSPEND_FRAME_ACKNOWLEDGEMENT: u32 = 0xFFFF_FFFF;

const CMD_WIRE_TO_SURFACE_1: u16 = 0x0001;
const CMD_WIRE_TO_SURFACE_2: u16 = 0x0002;
const CMD_DELETE_ENCODING_CONTEXT: u16 = 0x0003;
const CMD_SOLID_FILL: u16 = 0x0004;
const CMD_SURFACE_TO_SURFACE: u16 = 0x0005;
const CMD_SURFACE_TO_CACHE: u16 = 0x0006;
const CMD_CACHE_TO_SURFACE: u16 = 0x0007;
const CMD_EVICT_CACHE_ENTRY: u16 = 0x0008;
const CMD_CREATE_SURFACE: u16 = 0x0009;
const CMD_DELETE_SURFACE: u16 = 0x000A;
const CMD_START_FRAME: u16 = 0x000B;
const CMD_END_FRAME: u16 = 0x000C;
const CMD_FRAME_ACKNOWLEDGE: u16 = 0x000D;
const CMD_RESET_GRAPHICS: u16 = 0x000E;
const CMD_MAP_SURFACE_TO_OUTPUT: u16 = 0x000F;
const CMD_CACHE_IMPORT_OFFER: u16 = 0x0010;
const CMD_CACHE_IMPORT_REPLY: u16 = 0x0011;
const CMD_CAPS_ADVERTISE: u16 = 0x0012;
const CMD_CAPS_CONFIRM: u16 = 0x0013;
const CMD_MAP_SURFACE_TO_WINDOW: u16 = 0x0015;
const CMD_QOE_FRAME_ACKNOWLEDGE: u16 = 0x0016;
const CMD_MAP_SURFACE_TO_SCALED_OUTPUT: u16 = 0x0017;
const CMD_MAP_SURFACE_TO_SCALED_WINDOW: u16 = 0x0018;

const SEG_SINGLE: u8 = 0xE0;
const SEG_MULTIPART: u8 = 0xE1;
const BULK_TYPE_MASK: u8 = 0x0F;
const BULK_TYPE_RDP8: u8 = 0x04;
const BULK_PACKET_COMPRESSED: u8 = 0x20;

/// `RDPGFX_POINT16` (2.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point16 {
    /// `x`, signed.
    pub x: i16,
    /// `y`, signed.
    pub y: i16,
}

/// `RDPGFX_RECT16` (2.2.1.2): exclusive right and bottom bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect16 {
    /// `left`.
    pub left: u16,
    /// `top`.
    pub top: u16,
    /// `right` (not included).
    pub right: u16,
    /// `bottom` (not included).
    pub bottom: u16,
}

/// The `timestamp` of `RDPGFX_START_FRAME_PDU` (2.2.2.11) split into its fields: milliseconds in
/// bits 0 to 9, seconds in 10 to 15, minutes in 16 to 21, hours in 22 to 31 of the `u32`
/// (diagram order, bit 0 least significant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTime {
    /// 0 to 999.
    pub milliseconds: u16,
    /// 0 to 59.
    pub seconds: u8,
    /// 0 to 59.
    pub minutes: u8,
    /// 0 to 23.
    pub hours: u16,
}

impl FrameTime {
    /// Split a raw timestamp. No range is enforced; zero means "no timestamp available".
    #[must_use]
    pub fn from_raw(raw: u32) -> Self {
        Self {
            milliseconds: (raw & 0x3FF) as u16,
            seconds: ((raw >> 10) & 0x3F) as u8,
            minutes: ((raw >> 16) & 0x3F) as u8,
            hours: (raw >> 22) as u16,
        }
    }

    /// Pack the fields; each is masked to its width.
    #[must_use]
    pub fn to_raw(self) -> u32 {
        u32::from(self.milliseconds & 0x3FF)
            | u32::from(self.seconds & 0x3F) << 10
            | u32::from(self.minutes & 0x3F) << 16
            | u32::from(self.hours & 0x3FF) << 22
    }
}

/// `RDPGFX_COLOR32` (2.2.1.3), stored in wire order B, G, R, XA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color32 {
    /// Blue.
    pub b: u8,
    /// Green.
    pub g: u8,
    /// Red.
    pub r: u8,
    /// Alpha for ARGB, ignored for XRGB.
    pub xa: u8,
}

/// `RDPGFX_PIXELFORMAT` (2.2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// `PIXEL_FORMAT_XRGB_8888` (0x20).
    Xrgb8888,
    /// `PIXEL_FORMAT_ARGB_8888` (0x21).
    Argb8888,
}

impl PixelFormat {
    fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0x20 => Ok(Self::Xrgb8888),
            0x21 => Ok(Self::Argb8888),
            _ => Err(Error::Invalid("pixel format")),
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Xrgb8888 => 0x20,
            Self::Argb8888 => 0x21,
        }
    }
}

/// `codecId` (2.2.2.1, 2.2.2.2). The payload of every codec except `Uncompressed` is opaque here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecId {
    /// `RDPGFX_CODECID_UNCOMPRESSED` (0x0000).
    Uncompressed,
    /// `RDPGFX_CODECID_CAVIDEO` (0x0003): `RemoteFX` (MS-RDPRFX).
    CaVideo,
    /// `RDPGFX_CODECID_CLEARCODEC` (0x0008).
    ClearCodec,
    /// `RDPGFX_CODECID_CAPROGRESSIVE` (0x0009): only in `WIRE_TO_SURFACE_PDU_2`.
    CaProgressive,
    /// `RDPGFX_CODECID_PLANAR` (0x000A).
    Planar,
    /// `RDPGFX_CODECID_AVC420` (0x000B).
    Avc420,
    /// `RDPGFX_CODECID_ALPHA` (0x000C).
    Alpha,
    /// `RDPGFX_CODECID_AVC444` (0x000E).
    Avc444,
    /// `RDPGFX_CODECID_AVC444V2` (0x000F).
    Avc444V2,
}

impl CodecId {
    /// The wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Uncompressed => 0x0000,
            Self::CaVideo => 0x0003,
            Self::ClearCodec => 0x0008,
            Self::CaProgressive => 0x0009,
            Self::Planar => 0x000A,
            Self::Avc420 => 0x000B,
            Self::Alpha => 0x000C,
            Self::Avc444 => 0x000E,
            Self::Avc444V2 => 0x000F,
        }
    }

    /// Map a wire value; `None` for a value the specification does not list.
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0x0000 => Self::Uncompressed,
            0x0003 => Self::CaVideo,
            0x0008 => Self::ClearCodec,
            0x0009 => Self::CaProgressive,
            0x000A => Self::Planar,
            0x000B => Self::Avc420,
            0x000C => Self::Alpha,
            0x000E => Self::Avc444,
            0x000F => Self::Avc444V2,
            _ => return None,
        })
    }
}

/// `TS_MONITOR_DEF` (MS-RDPBCGR 2.2.1.3.6.1), as carried in the reset PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorDef {
    /// `left`.
    pub left: i32,
    /// `top`.
    pub top: i32,
    /// `right` (inclusive).
    pub right: i32,
    /// `bottom` (inclusive).
    pub bottom: i32,
    /// `flags` (`TS_MONITOR_PRIMARY` is 1).
    pub flags: u32,
}

/// `RDPGFX_CACHE_ENTRY_METADATA` (2.2.2.16.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEntryMetadata {
    /// `cacheKey`.
    pub cache_key: u64,
    /// `bitmapLength`.
    pub bitmap_length: u32,
}

/// An `RDPGFX_CAPSET` (2.2.1.6, 2.2.3.1 to 2.2.3.10). The `u32` is the `flags` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapSet {
    /// `RDPGFX_CAPSET_VERSION8`, version 0x00080004.
    V8(u32),
    /// `RDPGFX_CAPSET_VERSION81`, version 0x00080105.
    V81(u32),
    /// `RDPGFX_CAPSET_VERSION10`, version 0x000A0002.
    V10(u32),
    /// `RDPGFX_CAPSET_VERSION101`, version 0x000A0100: sixteen reserved zero octets, no flags.
    V101,
    /// `RDPGFX_CAPSET_VERSION102`, version 0x000A0200.
    V102(u32),
    /// `RDPGFX_CAPSET_VERSION103`, version 0x000A0301.
    V103(u32),
    /// `RDPGFX_CAPSET_VERSION104`, version 0x000A0400.
    V104(u32),
    /// `RDPGFX_CAPSET_VERSION105`, version 0x000A0502.
    V105(u32),
    /// `RDPGFX_CAPSET_VERSION106`, version 0x000A0600.
    V106(u32),
    /// `RDPGFX_CAPSET_VERSION107`, version 0x000A0701.
    V107(u32),
    /// A version the specification does not list; `capsData` is kept verbatim.
    Unknown {
        /// `version`.
        version: u32,
        /// `capsData`.
        data: Vec<u8>,
    },
}

impl CapSet {
    /// The `version` field.
    #[must_use]
    pub fn version(&self) -> u32 {
        match self {
            Self::V8(_) => 0x0008_0004,
            Self::V81(_) => 0x0008_0105,
            Self::V10(_) => 0x000A_0002,
            Self::V101 => 0x000A_0100,
            Self::V102(_) => 0x000A_0200,
            Self::V103(_) => 0x000A_0301,
            Self::V104(_) => 0x000A_0400,
            Self::V105(_) => 0x000A_0502,
            Self::V106(_) => 0x000A_0600,
            Self::V107(_) => 0x000A_0701,
            Self::Unknown { version, .. } => *version,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(&self.version().to_le_bytes());
        match self {
            Self::V8(f)
            | Self::V81(f)
            | Self::V10(f)
            | Self::V102(f)
            | Self::V103(f)
            | Self::V104(f)
            | Self::V105(f)
            | Self::V106(f)
            | Self::V107(f) => {
                out.extend_from_slice(&4u32.to_le_bytes());
                out.extend_from_slice(&f.to_le_bytes());
            }
            Self::V101 => {
                out.extend_from_slice(&16u32.to_le_bytes());
                out.extend_from_slice(&[0; 16]);
            }
            Self::Unknown { data, .. } => {
                let n = u32::try_from(data.len()).map_err(|_| Error::TooLong("capsData"))?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(data);
            }
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let version = r.u32()?;
        let len = r.u32()?;
        let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
        let data = r.take(len)?;
        let flags = |data: &[u8]| -> Result<u32, Error> {
            let a: [u8; 4] = data
                .try_into()
                .map_err(|_| Error::Invalid("capsDataLength"))?;
            Ok(u32::from_le_bytes(a))
        };
        Ok(match version {
            0x0008_0004 => Self::V8(flags(data)?),
            0x0008_0105 => Self::V81(flags(data)?),
            0x000A_0002 => Self::V10(flags(data)?),
            0x000A_0100 => {
                if data.len() != 16 {
                    return Err(Error::Invalid("capsDataLength"));
                }
                if data.iter().any(|&b| b != 0) {
                    return Err(Error::Invalid("reserved capability octets"));
                }
                Self::V101
            }
            0x000A_0200 => Self::V102(flags(data)?),
            0x000A_0301 => Self::V103(flags(data)?),
            0x000A_0400 => Self::V104(flags(data)?),
            0x000A_0502 => Self::V105(flags(data)?),
            0x000A_0600 => Self::V106(flags(data)?),
            0x000A_0701 => Self::V107(flags(data)?),
            _ => Self::Unknown {
                version,
                data: data.to_vec(),
            },
        })
    }
}

/// `RDPGFX_WIRE_TO_SURFACE_PDU_1` (2.2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireToSurface1 {
    /// `surfaceId`.
    pub surface_id: u16,
    /// `codecId`: not `CaProgressive`.
    pub codec: CodecId,
    /// `pixelFormat` of the decoded bitmap.
    pub pixel_format: PixelFormat,
    /// `destRect`: for the AVC codecs a bounding rectangle.
    pub dest_rect: Rect16,
    /// `bitmapData`, opaque except for [`CodecId::Uncompressed`].
    pub bitmap_data: Vec<u8>,
}

impl WireToSurface1 {
    /// The pixels of an [`CodecId::Uncompressed`] bitmap, row by row from the top left (2.2.2.1).
    ///
    /// The size check (4 octets per pixel, `(right - left) * (bottom - top)` pixels) is derived
    /// from the two 32bpp pixel formats and the exclusive rectangle of 2.2.1.2; the specification
    /// does not state it for this codec, so it is unverified.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for any other codec, [`Error::Invalid`] if the rectangle is
    /// inverted or the data length does not match.
    pub fn uncompressed_pixels(&self) -> Result<&[u8], Error> {
        if self.codec != CodecId::Uncompressed {
            return Err(Error::Unsupported("codec payload"));
        }
        let r = self.dest_rect;
        let w = usize::from(
            r.right
                .checked_sub(r.left)
                .ok_or(Error::Invalid("destRect"))?,
        );
        let h = usize::from(
            r.bottom
                .checked_sub(r.top)
                .ok_or(Error::Invalid("destRect"))?,
        );
        if self.bitmap_data.len() != w * h * 4 {
            return Err(Error::Invalid("uncompressed bitmap length"));
        }
        Ok(&self.bitmap_data)
    }
}

/// A graphics command PDU, header included on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// `RDPGFX_WIRE_TO_SURFACE_PDU_1`, server to client.
    WireToSurface1(WireToSurface1),
    /// `RDPGFX_WIRE_TO_SURFACE_PDU_2` (2.2.2.2); the only codec is `RemoteFX` Progressive.
    WireToSurface2 {
        /// `surfaceId`.
        surface_id: u16,
        /// `codecContextId`.
        codec_context_id: u32,
        /// `pixelFormat`.
        pixel_format: PixelFormat,
        /// `bitmapData`, opaque `RFX_PROGRESSIVE_BITMAP_STREAM`.
        bitmap_data: Vec<u8>,
    },
    /// `RDPGFX_DELETE_ENCODING_CONTEXT_PDU` (2.2.2.3).
    DeleteEncodingContext {
        /// `surfaceId`.
        surface_id: u16,
        /// `codecContextId`.
        codec_context_id: u32,
    },
    /// `RDPGFX_SOLIDFILL_PDU` (2.2.2.4).
    SolidFill {
        /// `surfaceId`.
        surface_id: u16,
        /// `fillPixel`.
        fill_pixel: Color32,
        /// `fillRects`; `fillRectCount` is its length.
        rects: Vec<Rect16>,
    },
    /// `RDPGFX_SURFACE_TO_SURFACE_PDU` (2.2.2.5).
    SurfaceToSurface {
        /// `surfaceIdSrc`.
        surface_id_src: u16,
        /// `surfaceIdDest`.
        surface_id_dest: u16,
        /// `rectSrc`.
        rect_src: Rect16,
        /// `destPts`; `destPtsCount` is its length.
        dest_pts: Vec<Point16>,
    },
    /// `RDPGFX_SURFACE_TO_CACHE_PDU` (2.2.2.6).
    SurfaceToCache {
        /// `surfaceId`.
        surface_id: u16,
        /// `cacheKey`.
        cache_key: u64,
        /// `cacheSlot`.
        cache_slot: u16,
        /// `rectSrc`.
        rect_src: Rect16,
    },
    /// `RDPGFX_CACHE_TO_SURFACE_PDU` (2.2.2.7). `cacheSlot` comes before `surfaceId` here.
    CacheToSurface {
        /// `cacheSlot`.
        cache_slot: u16,
        /// `surfaceId`.
        surface_id: u16,
        /// `destPts`; `destPtsCount` is its length.
        dest_pts: Vec<Point16>,
    },
    /// `RDPGFX_EVICT_CACHE_ENTRY_PDU` (2.2.2.8).
    EvictCacheEntry {
        /// `cacheSlot`.
        cache_slot: u16,
    },
    /// `RDPGFX_CREATE_SURFACE_PDU` (2.2.2.9).
    CreateSurface {
        /// `surfaceId`.
        surface_id: u16,
        /// `width`.
        width: u16,
        /// `height`.
        height: u16,
        /// `pixelFormat`.
        pixel_format: PixelFormat,
    },
    /// `RDPGFX_DELETE_SURFACE_PDU` (2.2.2.10).
    DeleteSurface {
        /// `surfaceId`.
        surface_id: u16,
    },
    /// `RDPGFX_START_FRAME_PDU` (2.2.2.11).
    StartFrame {
        /// `timestamp`, raw (see the module documentation).
        timestamp: u32,
        /// `frameId`.
        frame_id: u32,
    },
    /// `RDPGFX_END_FRAME_PDU` (2.2.2.12).
    EndFrame {
        /// `frameId`.
        frame_id: u32,
    },
    /// `RDPGFX_FRAME_ACKNOWLEDGE_PDU` (2.2.2.13), client to server.
    FrameAcknowledge {
        /// `queueDepth` ([`QUEUE_DEPTH_UNAVAILABLE`], a byte count, or
        /// [`SUSPEND_FRAME_ACKNOWLEDGEMENT`]).
        queue_depth: u32,
        /// `frameId`.
        frame_id: u32,
        /// `totalFramesDecoded`.
        total_frames_decoded: u32,
    },
    /// `RDPGFX_RESET_GRAPHICS_PDU` (2.2.2.14): always 340 octets on the wire; the padding is
    /// written as zero and ignored on input.
    ResetGraphics {
        /// `width`, at most 32766.
        width: u32,
        /// `height`, at most 32766.
        height: u32,
        /// `monitorDefArray`, at most 16.
        monitors: Vec<MonitorDef>,
    },
    /// `RDPGFX_MAP_SURFACE_TO_OUTPUT_PDU` (2.2.2.15).
    MapSurfaceToOutput {
        /// `surfaceId`.
        surface_id: u16,
        /// `outputOriginX`.
        output_origin_x: u32,
        /// `outputOriginY`.
        output_origin_y: u32,
    },
    /// `RDPGFX_CACHE_IMPORT_OFFER_PDU` (2.2.2.16), client to server.
    CacheImportOffer {
        /// `cacheEntries`; fewer than [`CACHE_ENTRIES_LIMIT`].
        entries: Vec<CacheEntryMetadata>,
    },
    /// `RDPGFX_CACHE_IMPORT_REPLY_PDU` (2.2.2.17).
    CacheImportReply {
        /// `cacheSlots`; `importedEntriesCount` is its length.
        cache_slots: Vec<u16>,
    },
    /// `RDPGFX_CAPS_ADVERTISE_PDU` (2.2.2.18), client to server.
    CapsAdvertise {
        /// `capsSets`; `capsSetCount` is its length.
        caps_sets: Vec<CapSet>,
    },
    /// `RDPGFX_CAPS_CONFIRM_PDU` (2.2.2.19), server to client.
    CapsConfirm {
        /// `capsSet`.
        caps_set: CapSet,
    },
    /// `RDPGFX_MAP_SURFACE_TO_WINDOW_PDU` (2.2.2.20).
    MapSurfaceToWindow {
        /// `surfaceId`.
        surface_id: u16,
        /// `windowId`.
        window_id: u64,
        /// `mappedWidth`.
        mapped_width: u32,
        /// `mappedHeight`.
        mapped_height: u32,
    },
    /// `RDPGFX_QOE_FRAME_ACKNOWLEDGE_PDU` (2.2.2.21), client to server.
    QoeFrameAcknowledge {
        /// `frameId`.
        frame_id: u32,
        /// `timestamp`, milliseconds.
        timestamp: u32,
        /// `timeDiffSE`.
        time_diff_se: u16,
        /// `timeDiffEDR`.
        time_diff_edr: u16,
    },
    /// `RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT_PDU` (2.2.2.22).
    MapSurfaceToScaledOutput {
        /// `surfaceId`.
        surface_id: u16,
        /// `outputOriginX`.
        output_origin_x: u32,
        /// `outputOriginY`.
        output_origin_y: u32,
        /// `targetWidth`.
        target_width: u32,
        /// `targetHeight`.
        target_height: u32,
    },
    /// `RDPGFX_MAP_SURFACE_TO_SCALED_WINDOW_PDU` (2.2.2.23).
    MapSurfaceToScaledWindow {
        /// `surfaceId`.
        surface_id: u16,
        /// `windowId`.
        window_id: u64,
        /// `mappedWidth`.
        mapped_width: u32,
        /// `mappedHeight`.
        mapped_height: u32,
        /// `targetWidth`.
        target_width: u32,
        /// `targetHeight`.
        target_height: u32,
    },
}

/// A decoded `RDPGFX_HEADER` (2.2.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `cmdId`.
    pub cmd_id: u16,
    /// `pduLength`, header included.
    pub pdu_length: u32,
}

impl Header {
    /// Decode the header of the PDU at the start of `buf` and check that the whole PDU is present.
    /// A caller that meets an unknown `cmdId` can use `pdu_length` to skip the PDU.
    ///
    /// # Errors
    /// [`Error::Truncated`] if fewer octets than `pduLength` are present; [`Error::Invalid`] for
    /// non-zero `flags` or a `pduLength` below 8.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { buf };
        let cmd_id = r.u16()?;
        let flags = r.u16()?;
        let pdu_length = r.u32()?;
        if flags != 0 {
            return Err(Error::Invalid("header flags"));
        }
        let n = usize::try_from(pdu_length).map_err(|_| Error::Truncated)?;
        if n < HEADER_LEN {
            return Err(Error::Invalid("pduLength"));
        }
        if n > buf.len() {
            return Err(Error::Truncated);
        }
        Ok(Self { cmd_id, pdu_length })
    }
}

impl Pdu {
    /// Encode the PDU with its header.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a reset PDU with too many monitors or a dimension above 32766, a
    /// cache offer with [`CACHE_ENTRIES_LIMIT`] or more entries, or a progressive/AVC codec in the
    /// wrong PDU; [`Error::TooLong`] for a count or length that overflows its field.
    #[allow(clippy::too_many_lines)] // one flat arm per PDU reads better than 23 helpers
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = Vec::new();
        let cmd = match self {
            Self::WireToSurface1(w) => {
                if w.codec == CodecId::CaProgressive {
                    return Err(Error::Invalid("codec id"));
                }
                put16(&mut b, w.surface_id);
                put16(&mut b, w.codec.to_u16());
                b.push(w.pixel_format.to_u8());
                put_rect(&mut b, w.dest_rect);
                put_u32_len(&mut b, w.bitmap_data.len(), "bitmapData")?;
                b.extend_from_slice(&w.bitmap_data);
                CMD_WIRE_TO_SURFACE_1
            }
            Self::WireToSurface2 {
                surface_id,
                codec_context_id,
                pixel_format,
                bitmap_data,
            } => {
                put16(&mut b, *surface_id);
                put16(&mut b, CodecId::CaProgressive.to_u16());
                put32(&mut b, *codec_context_id);
                b.push(pixel_format.to_u8());
                put_u32_len(&mut b, bitmap_data.len(), "bitmapData")?;
                b.extend_from_slice(bitmap_data);
                CMD_WIRE_TO_SURFACE_2
            }
            Self::DeleteEncodingContext {
                surface_id,
                codec_context_id,
            } => {
                put16(&mut b, *surface_id);
                put32(&mut b, *codec_context_id);
                CMD_DELETE_ENCODING_CONTEXT
            }
            Self::SolidFill {
                surface_id,
                fill_pixel,
                rects,
            } => {
                put16(&mut b, *surface_id);
                b.extend_from_slice(&[fill_pixel.b, fill_pixel.g, fill_pixel.r, fill_pixel.xa]);
                put_count16(&mut b, rects.len(), "fillRects")?;
                for r in rects {
                    put_rect(&mut b, *r);
                }
                CMD_SOLID_FILL
            }
            Self::SurfaceToSurface {
                surface_id_src,
                surface_id_dest,
                rect_src,
                dest_pts,
            } => {
                put16(&mut b, *surface_id_src);
                put16(&mut b, *surface_id_dest);
                put_rect(&mut b, *rect_src);
                put_count16(&mut b, dest_pts.len(), "destPts")?;
                for p in dest_pts {
                    put_point(&mut b, *p);
                }
                CMD_SURFACE_TO_SURFACE
            }
            Self::SurfaceToCache {
                surface_id,
                cache_key,
                cache_slot,
                rect_src,
            } => {
                put16(&mut b, *surface_id);
                b.extend_from_slice(&cache_key.to_le_bytes());
                put16(&mut b, *cache_slot);
                put_rect(&mut b, *rect_src);
                CMD_SURFACE_TO_CACHE
            }
            Self::CacheToSurface {
                cache_slot,
                surface_id,
                dest_pts,
            } => {
                put16(&mut b, *cache_slot);
                put16(&mut b, *surface_id);
                put_count16(&mut b, dest_pts.len(), "destPts")?;
                for p in dest_pts {
                    put_point(&mut b, *p);
                }
                CMD_CACHE_TO_SURFACE
            }
            Self::EvictCacheEntry { cache_slot } => {
                put16(&mut b, *cache_slot);
                CMD_EVICT_CACHE_ENTRY
            }
            Self::CreateSurface {
                surface_id,
                width,
                height,
                pixel_format,
            } => {
                put16(&mut b, *surface_id);
                put16(&mut b, *width);
                put16(&mut b, *height);
                b.push(pixel_format.to_u8());
                CMD_CREATE_SURFACE
            }
            Self::DeleteSurface { surface_id } => {
                put16(&mut b, *surface_id);
                CMD_DELETE_SURFACE
            }
            Self::StartFrame {
                timestamp,
                frame_id,
            } => {
                put32(&mut b, *timestamp);
                put32(&mut b, *frame_id);
                CMD_START_FRAME
            }
            Self::EndFrame { frame_id } => {
                put32(&mut b, *frame_id);
                CMD_END_FRAME
            }
            Self::FrameAcknowledge {
                queue_depth,
                frame_id,
                total_frames_decoded,
            } => {
                put32(&mut b, *queue_depth);
                put32(&mut b, *frame_id);
                put32(&mut b, *total_frames_decoded);
                CMD_FRAME_ACKNOWLEDGE
            }
            Self::ResetGraphics {
                width,
                height,
                monitors,
            } => {
                if *width > MAX_GRAPHICS_DIMENSION || *height > MAX_GRAPHICS_DIMENSION {
                    return Err(Error::Invalid("graphics dimension"));
                }
                if monitors.len() > MAX_MONITORS {
                    return Err(Error::Invalid("monitorCount"));
                }
                put32(&mut b, *width);
                put32(&mut b, *height);
                put_u32_len(&mut b, monitors.len(), "monitorCount")?;
                for m in monitors {
                    b.extend_from_slice(&m.left.to_le_bytes());
                    b.extend_from_slice(&m.top.to_le_bytes());
                    b.extend_from_slice(&m.right.to_le_bytes());
                    b.extend_from_slice(&m.bottom.to_le_bytes());
                    put32(&mut b, m.flags);
                }
                b.resize(RESET_GRAPHICS_PDU_LEN - HEADER_LEN, 0);
                CMD_RESET_GRAPHICS
            }
            Self::MapSurfaceToOutput {
                surface_id,
                output_origin_x,
                output_origin_y,
            } => {
                put16(&mut b, *surface_id);
                put16(&mut b, 0);
                put32(&mut b, *output_origin_x);
                put32(&mut b, *output_origin_y);
                CMD_MAP_SURFACE_TO_OUTPUT
            }
            Self::CacheImportOffer { entries } => {
                if entries.len() >= usize::from(CACHE_ENTRIES_LIMIT) {
                    return Err(Error::Invalid("cacheEntriesCount"));
                }
                put_count16(&mut b, entries.len(), "cacheEntries")?;
                for e in entries {
                    b.extend_from_slice(&e.cache_key.to_le_bytes());
                    put32(&mut b, e.bitmap_length);
                }
                CMD_CACHE_IMPORT_OFFER
            }
            Self::CacheImportReply { cache_slots } => {
                put_count16(&mut b, cache_slots.len(), "cacheSlots")?;
                for s in cache_slots {
                    put16(&mut b, *s);
                }
                CMD_CACHE_IMPORT_REPLY
            }
            Self::CapsAdvertise { caps_sets } => {
                put_count16(&mut b, caps_sets.len(), "capsSets")?;
                for c in caps_sets {
                    c.encode(&mut b)?;
                }
                CMD_CAPS_ADVERTISE
            }
            Self::CapsConfirm { caps_set } => {
                caps_set.encode(&mut b)?;
                CMD_CAPS_CONFIRM
            }
            Self::MapSurfaceToWindow {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
            } => {
                put16(&mut b, *surface_id);
                b.extend_from_slice(&window_id.to_le_bytes());
                put32(&mut b, *mapped_width);
                put32(&mut b, *mapped_height);
                CMD_MAP_SURFACE_TO_WINDOW
            }
            Self::QoeFrameAcknowledge {
                frame_id,
                timestamp,
                time_diff_se,
                time_diff_edr,
            } => {
                put32(&mut b, *frame_id);
                put32(&mut b, *timestamp);
                put16(&mut b, *time_diff_se);
                put16(&mut b, *time_diff_edr);
                CMD_QOE_FRAME_ACKNOWLEDGE
            }
            Self::MapSurfaceToScaledOutput {
                surface_id,
                output_origin_x,
                output_origin_y,
                target_width,
                target_height,
            } => {
                put16(&mut b, *surface_id);
                put16(&mut b, 0);
                put32(&mut b, *output_origin_x);
                put32(&mut b, *output_origin_y);
                put32(&mut b, *target_width);
                put32(&mut b, *target_height);
                CMD_MAP_SURFACE_TO_SCALED_OUTPUT
            }
            Self::MapSurfaceToScaledWindow {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
                target_width,
                target_height,
            } => {
                put16(&mut b, *surface_id);
                b.extend_from_slice(&window_id.to_le_bytes());
                put32(&mut b, *mapped_width);
                put32(&mut b, *mapped_height);
                put32(&mut b, *target_width);
                put32(&mut b, *target_height);
                CMD_MAP_SURFACE_TO_SCALED_WINDOW
            }
        };
        let total = u32::try_from(HEADER_LEN + b.len()).map_err(|_| Error::TooLong("PDU"))?;
        let mut out = Vec::with_capacity(HEADER_LEN + b.len());
        out.extend_from_slice(&cmd.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&b);
        Ok(out)
    }

    /// Decode the first PDU of `buf` and return it with the number of octets it occupied
    /// (`pduLength`), so that several PDUs concatenated in one message can be walked.
    ///
    /// Counts are checked against the octets present before anything is allocated.
    ///
    /// # Errors
    /// [`Error::Truncated`] if the buffer ends early; [`Error::Unsupported`] for a `cmdId` the
    /// specification does not define (the receiver may skip it by `pduLength`, see
    /// [`Header::decode`]); [`Error::Invalid`] for non-zero flags or reserved fields, an unknown
    /// pixel format or codec, a reset PDU whose length is not 340, a count over its limit, or a
    /// `pduLength` that does not match the structure.
    #[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one flat arm per PDU
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let h = Header::decode(buf)?;
        let n = usize::try_from(h.pdu_length).map_err(|_| Error::Truncated)?;
        let mut r = Reader {
            buf: &buf[HEADER_LEN..n],
        };
        let pdu = match h.cmd_id {
            CMD_WIRE_TO_SURFACE_1 => {
                let surface_id = r.u16()?;
                let codec = CodecId::from_u16(r.u16()?).ok_or(Error::Invalid("codec id"))?;
                if codec == CodecId::CaProgressive {
                    return Err(Error::Invalid("codec id"));
                }
                let pixel_format = PixelFormat::from_u8(r.u8()?)?;
                let dest_rect = r.rect()?;
                let len = r.u32()?;
                let bitmap_data = r.take_len(len)?.to_vec();
                Self::WireToSurface1(WireToSurface1 {
                    surface_id,
                    codec,
                    pixel_format,
                    dest_rect,
                    bitmap_data,
                })
            }
            CMD_WIRE_TO_SURFACE_2 => {
                let surface_id = r.u16()?;
                if CodecId::from_u16(r.u16()?) != Some(CodecId::CaProgressive) {
                    return Err(Error::Invalid("codec id"));
                }
                let codec_context_id = r.u32()?;
                let pixel_format = PixelFormat::from_u8(r.u8()?)?;
                let len = r.u32()?;
                let bitmap_data = r.take_len(len)?.to_vec();
                Self::WireToSurface2 {
                    surface_id,
                    codec_context_id,
                    pixel_format,
                    bitmap_data,
                }
            }
            CMD_DELETE_ENCODING_CONTEXT => Self::DeleteEncodingContext {
                surface_id: r.u16()?,
                codec_context_id: r.u32()?,
            },
            CMD_SOLID_FILL => {
                let surface_id = r.u16()?;
                let b = r.u8()?;
                let g = r.u8()?;
                let rr = r.u8()?;
                let xa = r.u8()?;
                let count = r.u16()?;
                r.check_count(count, 8)?;
                let mut rects = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    rects.push(r.rect()?);
                }
                Self::SolidFill {
                    surface_id,
                    fill_pixel: Color32 { b, g, r: rr, xa },
                    rects,
                }
            }
            CMD_SURFACE_TO_SURFACE => {
                let surface_id_src = r.u16()?;
                let surface_id_dest = r.u16()?;
                let rect_src = r.rect()?;
                let dest_pts = r.points()?;
                Self::SurfaceToSurface {
                    surface_id_src,
                    surface_id_dest,
                    rect_src,
                    dest_pts,
                }
            }
            CMD_SURFACE_TO_CACHE => Self::SurfaceToCache {
                surface_id: r.u16()?,
                cache_key: r.u64()?,
                cache_slot: r.u16()?,
                rect_src: r.rect()?,
            },
            CMD_CACHE_TO_SURFACE => {
                let cache_slot = r.u16()?;
                let surface_id = r.u16()?;
                let dest_pts = r.points()?;
                Self::CacheToSurface {
                    cache_slot,
                    surface_id,
                    dest_pts,
                }
            }
            CMD_EVICT_CACHE_ENTRY => Self::EvictCacheEntry {
                cache_slot: r.u16()?,
            },
            CMD_CREATE_SURFACE => Self::CreateSurface {
                surface_id: r.u16()?,
                width: r.u16()?,
                height: r.u16()?,
                pixel_format: PixelFormat::from_u8(r.u8()?)?,
            },
            CMD_DELETE_SURFACE => Self::DeleteSurface {
                surface_id: r.u16()?,
            },
            CMD_START_FRAME => Self::StartFrame {
                timestamp: r.u32()?,
                frame_id: r.u32()?,
            },
            CMD_END_FRAME => Self::EndFrame { frame_id: r.u32()? },
            CMD_FRAME_ACKNOWLEDGE => Self::FrameAcknowledge {
                queue_depth: r.u32()?,
                frame_id: r.u32()?,
                total_frames_decoded: r.u32()?,
            },
            CMD_RESET_GRAPHICS => {
                if n != RESET_GRAPHICS_PDU_LEN {
                    return Err(Error::Invalid("reset graphics pduLength"));
                }
                let width = r.u32()?;
                let height = r.u32()?;
                if width > MAX_GRAPHICS_DIMENSION || height > MAX_GRAPHICS_DIMENSION {
                    return Err(Error::Invalid("graphics dimension"));
                }
                let count = r.u32()?;
                let count = usize::try_from(count).map_err(|_| Error::Invalid("monitorCount"))?;
                if count > MAX_MONITORS {
                    return Err(Error::Invalid("monitorCount"));
                }
                let mut monitors = Vec::with_capacity(count);
                for _ in 0..count {
                    monitors.push(MonitorDef {
                        left: r.i32()?,
                        top: r.i32()?,
                        right: r.i32()?,
                        bottom: r.i32()?,
                        flags: r.u32()?,
                    });
                }
                // `pad` is ignored (2.2.2.14).
                r.buf = &[];
                Self::ResetGraphics {
                    width,
                    height,
                    monitors,
                }
            }
            CMD_MAP_SURFACE_TO_OUTPUT => {
                let surface_id = r.u16()?;
                r.reserved_zero()?;
                Self::MapSurfaceToOutput {
                    surface_id,
                    output_origin_x: r.u32()?,
                    output_origin_y: r.u32()?,
                }
            }
            CMD_CACHE_IMPORT_OFFER => {
                let count = r.u16()?;
                if count >= CACHE_ENTRIES_LIMIT {
                    return Err(Error::Invalid("cacheEntriesCount"));
                }
                r.check_count(count, 12)?;
                let mut entries = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    entries.push(CacheEntryMetadata {
                        cache_key: r.u64()?,
                        bitmap_length: r.u32()?,
                    });
                }
                Self::CacheImportOffer { entries }
            }
            CMD_CACHE_IMPORT_REPLY => {
                let count = r.u16()?;
                r.check_count(count, 2)?;
                let mut cache_slots = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    cache_slots.push(r.u16()?);
                }
                Self::CacheImportReply { cache_slots }
            }
            CMD_CAPS_ADVERTISE => {
                let count = r.u16()?;
                r.check_count(count, 8)?;
                let mut caps_sets = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    caps_sets.push(CapSet::decode(&mut r)?);
                }
                Self::CapsAdvertise { caps_sets }
            }
            CMD_CAPS_CONFIRM => Self::CapsConfirm {
                caps_set: CapSet::decode(&mut r)?,
            },
            CMD_MAP_SURFACE_TO_WINDOW => Self::MapSurfaceToWindow {
                surface_id: r.u16()?,
                window_id: r.u64()?,
                mapped_width: r.u32()?,
                mapped_height: r.u32()?,
            },
            CMD_QOE_FRAME_ACKNOWLEDGE => Self::QoeFrameAcknowledge {
                frame_id: r.u32()?,
                timestamp: r.u32()?,
                time_diff_se: r.u16()?,
                time_diff_edr: r.u16()?,
            },
            CMD_MAP_SURFACE_TO_SCALED_OUTPUT => {
                let surface_id = r.u16()?;
                r.reserved_zero()?;
                Self::MapSurfaceToScaledOutput {
                    surface_id,
                    output_origin_x: r.u32()?,
                    output_origin_y: r.u32()?,
                    target_width: r.u32()?,
                    target_height: r.u32()?,
                }
            }
            CMD_MAP_SURFACE_TO_SCALED_WINDOW => Self::MapSurfaceToScaledWindow {
                surface_id: r.u16()?,
                window_id: r.u64()?,
                mapped_width: r.u32()?,
                mapped_height: r.u32()?,
                target_width: r.u32()?,
                target_height: r.u32()?,
            },
            _ => return Err(Error::Unsupported("graphics command id")),
        };
        // The body must be exactly what the structure needs: a mismatch with `pduLength` is the
        // "inconsistent" case of 3.1.5.1.
        if !r.buf.is_empty() {
            return Err(Error::Invalid("pduLength"));
        }
        Ok((pdu, n))
    }

    /// Decode every PDU in `buf` (the decoded content of one `RDP_SEGMENTED_DATA`, or one
    /// client-to-server message).
    ///
    /// # Errors
    /// As [`Pdu::decode`]; one bad PDU fails the whole message.
    pub fn decode_all(mut buf: &[u8]) -> Result<Vec<Self>, Error> {
        let mut out = Vec::new();
        while !buf.is_empty() {
            let (pdu, n) = Self::decode(buf)?;
            out.push(pdu);
            buf = &buf[n..];
        }
        Ok(out)
    }

    /// Unwrap a server-to-client channel message (2.1) and decode the PDUs in it.
    ///
    /// # Errors
    /// As [`SegmentedData::decode`], [`SegmentedData::into_bytes`] and [`Pdu::decode_all`].
    pub fn decode_segmented(buf: &[u8]) -> Result<Vec<Self>, Error> {
        Self::decode_all(&SegmentedData::decode(buf)?.into_bytes()?)
    }

    /// As [`Pdu::decode_segmented`], but a `PACKET_COMPRESSED` segment is decompressed with the
    /// caller's `decompressor`, whose history carries across messages of one channel.
    ///
    /// # Errors
    /// As [`SegmentedData::decode`], [`SegmentedData::into_bytes_with`] and [`Pdu::decode_all`].
    pub fn decode_segmented_with(
        buf: &[u8],
        decompressor: &mut Rdp8Decompressor,
    ) -> Result<Vec<Self>, Error> {
        Self::decode_all(&SegmentedData::decode(buf)?.into_bytes_with(decompressor)?)
    }
}

/// One `RDP_DATA_SEGMENT` payload, an `RDP8_BULK_ENCODED_DATA` (2.2.5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// `PACKET_COMPRESSED` (0x20): `data` is a Huffman bit stream: decode it with [`SegmentedData::into_bytes_with`].
    pub compressed: bool,
    /// `data`: the original bytes when `compressed` is false.
    pub data: Vec<u8>,
}

/// `RDP_SEGMENTED_DATA` (2.2.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentedData {
    /// Descriptor `SINGLE` (0xE0).
    Single(Segment),
    /// Descriptor `MULTIPART` (0xE1).
    Multipart {
        /// `uncompressedSize`: the total after decompression.
        uncompressed_size: u32,
        /// `segmentArray`; `segmentCount` is its length.
        segments: Vec<Segment>,
    },
}

impl SegmentedData {
    /// Encode the wrapper. The reserved header bits are written as zero and the compression type
    /// as 4 (`PACKET_COMPR_TYPE_RDP8`).
    ///
    /// # Errors
    /// [`Error::TooLong`] if the segment count or a segment size overflows its field.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Single(s) => {
                out.push(SEG_SINGLE);
                out.push(s.header());
                out.extend_from_slice(&s.data);
            }
            Self::Multipart {
                uncompressed_size,
                segments,
            } => {
                out.push(SEG_MULTIPART);
                put_count16(&mut out, segments.len(), "segmentCount")?;
                put32(&mut out, *uncompressed_size);
                for s in segments {
                    put_u32_len(&mut out, 1 + s.data.len(), "segment size")?;
                    out.push(s.header());
                    out.extend_from_slice(&s.data);
                }
            }
        }
        Ok(out)
    }

    /// Decode the wrapper (2.2.5.1 to 2.2.5.3, 3.1.9.1.2.1, 3.1.9.1.2.2) without decompressing.
    ///
    /// # Errors
    /// [`Error::Truncated`] if the buffer ends early; [`Error::Invalid`] for an unknown
    /// descriptor, an empty segment, or octets after the last segment; [`Error::Unsupported`] for a
    /// compression type other than 4.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { buf };
        match r.u8()? {
            SEG_SINGLE => {
                let s = Segment::decode(r.rest())?;
                Ok(Self::Single(s))
            }
            SEG_MULTIPART => {
                let count = r.u16()?;
                let uncompressed_size = r.u32()?;
                // Each segment is at least a four-octet size and one header octet.
                r.check_count(count, 5)?;
                let mut segments = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let size = r.u32()?;
                    segments.push(Segment::decode(r.take_len(size)?)?);
                }
                if !r.buf.is_empty() {
                    return Err(Error::Invalid("octets after the last segment"));
                }
                Ok(Self::Multipart {
                    uncompressed_size,
                    segments,
                })
            }
            _ => Err(Error::Invalid("segmented data descriptor")),
        }
    }

    /// The reassembled data, decompressing `PACKET_COMPRESSED` segments with `decompressor`.
    ///
    /// Every segment, flagged or not, is fed through the decompressor so that it enters the history
    /// later matches reach back into (3.1.9.1.2.1, 4.2.1.2). A multipart total is checked against
    /// `uncompressedSize`; a single segment is bounded by [`crate::bulk::MAX_SEGMENT_OUTPUT`].
    ///
    /// # Errors
    /// [`Error::Invalid`] if the segments do not add up to `uncompressedSize`, or any error of
    /// [`Rdp8Decompressor::decompress_segment`]. After an error the history is unspecified; drop
    /// the channel.
    pub fn into_bytes_with(self, decompressor: &mut Rdp8Decompressor) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Single(s) => s.decompress_into(decompressor, &mut out)?,
            Self::Multipart {
                uncompressed_size,
                segments,
            } => {
                let size = uncompressed_size as usize;
                for s in segments {
                    s.decompress_into(decompressor, &mut out)?;
                    if out.len() > size {
                        return Err(Error::Invalid("uncompressedSize"));
                    }
                }
                if out.len() != size {
                    return Err(Error::Invalid("uncompressedSize"));
                }
            }
        }
        Ok(out)
    }

    /// The reassembled data, if no segment is compressed.
    ///
    /// # Errors
    /// [`Error::Unsupported`] if any segment has `PACKET_COMPRESSED` set (RDP 8.0 bulk
    /// decompression is not implemented); [`Error::Invalid`] if the segments of a multipart
    /// message do not add up to `uncompressedSize`.
    pub fn into_bytes(self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Single(s) => s.into_bytes(),
            Self::Multipart {
                uncompressed_size,
                segments,
            } => {
                if segments.iter().any(|s| s.compressed) {
                    return Err(Error::Unsupported("RDP8 bulk decompression"));
                }
                let mut out = Vec::new();
                for s in segments {
                    out.extend_from_slice(&s.data);
                }
                if u32::try_from(out.len()) != Ok(uncompressed_size) {
                    return Err(Error::Invalid("uncompressedSize"));
                }
                Ok(out)
            }
        }
    }
}

impl Segment {
    fn header(&self) -> u8 {
        BULK_TYPE_RDP8
            | if self.compressed {
                BULK_PACKET_COMPRESSED
            } else {
                0
            }
    }

    fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (&h, data) = buf.split_first().ok_or(Error::Invalid("empty segment"))?;
        if h & BULK_TYPE_MASK != BULK_TYPE_RDP8 {
            return Err(Error::Unsupported("bulk compression type"));
        }
        Ok(Self {
            compressed: h & BULK_PACKET_COMPRESSED != 0,
            data: data.to_vec(),
        })
    }

    fn decompress_into(
        &self,
        decompressor: &mut Rdp8Decompressor,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut seg = Vec::with_capacity(1 + self.data.len());
        seg.push(self.header());
        seg.extend_from_slice(&self.data);
        decompressor.decompress_segment(&seg, out)
    }

    fn into_bytes(self) -> Result<Vec<u8>, Error> {
        if self.compressed {
            Err(Error::Unsupported("RDP8 bulk decompression"))
        } else {
            Ok(self.data)
        }
    }
}

fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_count16(b: &mut Vec<u8>, n: usize, what: &'static str) -> Result<(), Error> {
    put16(b, u16::try_from(n).map_err(|_| Error::TooLong(what))?);
    Ok(())
}

fn put_u32_len(b: &mut Vec<u8>, n: usize, what: &'static str) -> Result<(), Error> {
    put32(b, u32::try_from(n).map_err(|_| Error::TooLong(what))?);
    Ok(())
}

fn put_rect(b: &mut Vec<u8>, r: Rect16) {
    for v in [r.left, r.top, r.right, r.bottom] {
        put16(b, v);
    }
}

fn put_point(b: &mut Vec<u8>, p: Point16) {
    b.extend_from_slice(&p.x.to_le_bytes());
    b.extend_from_slice(&p.y.to_le_bytes());
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    fn take_len(&mut self, n: u32) -> Result<&'a [u8], Error> {
        self.take(usize::try_from(n).map_err(|_| Error::Truncated)?)
    }

    fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn i16(&mut self) -> Result<i16, Error> {
        Ok(i16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn rect(&mut self) -> Result<Rect16, Error> {
        Ok(Rect16 {
            left: self.u16()?,
            top: self.u16()?,
            right: self.u16()?,
            bottom: self.u16()?,
        })
    }

    fn points(&mut self) -> Result<Vec<Point16>, Error> {
        let count = self.u16()?;
        self.check_count(count, 4)?;
        let mut v = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            v.push(Point16 {
                x: self.i16()?,
                y: self.i16()?,
            });
        }
        Ok(v)
    }

    fn reserved_zero(&mut self) -> Result<(), Error> {
        if self.u16()? == 0 {
            Ok(())
        } else {
            Err(Error::Invalid("reserved field"))
        }
    }

    /// Fail with `Truncated` before allocating if `count` elements of `size` octets cannot fit.
    fn check_count(&self, count: u16, size: usize) -> Result<(), Error> {
        if usize::from(count) * size > self.buf.len() {
            Err(Error::Truncated)
        } else {
            Ok(())
        }
    }
}
