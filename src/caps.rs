//! Capability sets: the generic `TS_CAPS_SET` framing and the typed sets.
//!
//! Layouts: MS-RDPBCGR 2.2.1.13.1.1.1 (`TS_CAPS_SET`: type, length, data), 2.2.1.13.1.1 (the
//! `numberCapabilities` / `pad2Octets` prefix of the list), 2.2.7.1.1 (General), 2.2.7.1.2
//! (Bitmap), 2.2.7.1.3 (Order), 2.2.7.1.4.1 and 2.2.7.1.4.2 (Bitmap Cache revisions 1 and 2),
//! 2.2.7.1.5 (Pointer), 2.2.7.1.6 (Input), 2.2.7.1.7 (Brush), 2.2.7.1.8 (Glyph Cache), 2.2.7.1.9
//! (Offscreen Cache), 2.2.7.1.10 (Virtual Channel), 2.2.7.1.11 (Sound), 2.2.7.2.1 to 2.2.7.2.10
//! (Bitmap Cache Host Support, Control, Window Activation, Share, Font, Multifragment Update,
//! Large Pointer, Desktop Composition, Surface Commands, Bitmap Codecs), MS-RDPEGDI 2.2.1.1 to
//! 2.2.1.3 (Color Table Cache, `DrawNineGrid`, Draw GDI+) and MS-RDPRFX 2.2.1.3 (Frame
//! Acknowledge), plus the codec property structures carried inside a Bitmap Codecs set:
//! MS-RDPNSC 2.2.1 ([`NsCodecProperties`]) and MS-RDPRFX 2.2.1.1 to 2.2.1.1.1.1.1
//! ([`RfxCapsContainer`]). Every other type, among them Remote Programs and Window List (MS-RDPERP, not
//! readable here), is carried as [`CapabilitySet::Unknown`] and round-trips byte for byte. All
//! multi-octet fields are little-endian, as the 4.1.12 dump shows. Padding and fields the
//! specification says to ignore are written as zero and are not kept on decode, so a typed set
//! re-encodes to the same octets only when those were zero. The Share Control Header and the
//! rest of the Demand/Confirm Active PDUs are not handled here. See `docs/notes/caps.md`.

use alloc::vec::Vec;

use crate::Error;

/// Octets in the type and length fields that start every capability set.
pub const CAPS_HEADER_LEN: usize = 4;

/// `CAPSTYPE_GENERAL`.
pub const CAPSTYPE_GENERAL: u16 = 0x0001;
/// `CAPSTYPE_BITMAP`.
pub const CAPSTYPE_BITMAP: u16 = 0x0002;
/// `CAPSTYPE_ORDER`.
pub const CAPSTYPE_ORDER: u16 = 0x0003;
/// `CAPSTYPE_BITMAPCACHE` (revision 1).
pub const CAPSTYPE_BITMAPCACHE: u16 = 0x0004;
/// `CAPSTYPE_CONTROL`.
pub const CAPSTYPE_CONTROL: u16 = 0x0005;
/// `CAPSTYPE_ACTIVATION`.
pub const CAPSTYPE_ACTIVATION: u16 = 0x0007;
/// `CAPSTYPE_POINTER`.
pub const CAPSTYPE_POINTER: u16 = 0x0008;
/// `CAPSTYPE_SHARE`.
pub const CAPSTYPE_SHARE: u16 = 0x0009;
/// `CAPSTYPE_COLORCACHE`.
pub const CAPSTYPE_COLORCACHE: u16 = 0x000A;
/// `CAPSTYPE_SOUND`.
pub const CAPSTYPE_SOUND: u16 = 0x000C;
/// `CAPSTYPE_INPUT`.
pub const CAPSTYPE_INPUT: u16 = 0x000D;
/// `CAPSTYPE_FONT`.
pub const CAPSTYPE_FONT: u16 = 0x000E;
/// `CAPSTYPE_BRUSH`.
pub const CAPSTYPE_BRUSH: u16 = 0x000F;
/// `CAPSTYPE_GLYPHCACHE`.
pub const CAPSTYPE_GLYPHCACHE: u16 = 0x0010;
/// `CAPSTYPE_OFFSCREENCACHE`.
pub const CAPSTYPE_OFFSCREENCACHE: u16 = 0x0011;
/// `CAPSTYPE_BITMAPCACHE_HOSTSUPPORT`.
pub const CAPSTYPE_BITMAPCACHE_HOSTSUPPORT: u16 = 0x0012;
/// `CAPSTYPE_BITMAPCACHE_REV2`.
pub const CAPSTYPE_BITMAPCACHE_REV2: u16 = 0x0013;
/// `CAPSTYPE_VIRTUALCHANNEL`.
pub const CAPSTYPE_VIRTUALCHANNEL: u16 = 0x0014;
/// `CAPSTYPE_DRAWNINEGRIDCACHE`.
pub const CAPSTYPE_DRAWNINEGRIDCACHE: u16 = 0x0015;
/// `CAPSTYPE_DRAWGDIPLUS`.
pub const CAPSTYPE_DRAWGDIPLUS: u16 = 0x0016;
/// `CAPSTYPE_RAIL` (carried as `Unknown`).
pub const CAPSTYPE_RAIL: u16 = 0x0017;
/// `CAPSTYPE_WINDOW` (carried as `Unknown`).
pub const CAPSTYPE_WINDOW: u16 = 0x0018;
/// `CAPSETTYPE_COMPDESK`.
pub const CAPSETTYPE_COMPDESK: u16 = 0x0019;
/// `CAPSETTYPE_MULTIFRAGMENTUPDATE`.
pub const CAPSETTYPE_MULTIFRAGMENTUPDATE: u16 = 0x001A;
/// `CAPSETTYPE_LARGE_POINTER`.
pub const CAPSETTYPE_LARGE_POINTER: u16 = 0x001B;
/// `CAPSETTYPE_SURFACE_COMMANDS`.
pub const CAPSETTYPE_SURFACE_COMMANDS: u16 = 0x001C;
/// `CAPSETTYPE_BITMAP_CODECS`.
pub const CAPSETTYPE_BITMAP_CODECS: u16 = 0x001D;
/// `CAPSSETTYPE_FRAME_ACKNOWLEDGE`.
pub const CAPSSETTYPE_FRAME_ACKNOWLEDGE: u16 = 0x001E;

/// `INPUT_FLAG_SCANCODES` in `inputFlags`.
pub const INPUT_FLAG_SCANCODES: u16 = 0x0001;
/// `INPUT_FLAG_MOUSEX`.
pub const INPUT_FLAG_MOUSEX: u16 = 0x0004;
/// `INPUT_FLAG_FASTPATH_INPUT` (RDP 5.0 and 5.1 servers).
pub const INPUT_FLAG_FASTPATH_INPUT: u16 = 0x0008;
/// `INPUT_FLAG_UNICODE`, the name in the 2.2.7.1.6 table. The 4.1.12 and 4.1.13 annotations call
/// the same bit `INPUT_FLAG_VKPACKET`.
pub const INPUT_FLAG_UNICODE: u16 = 0x0010;
/// `INPUT_FLAG_FASTPATH_INPUT2`.
pub const INPUT_FLAG_FASTPATH_INPUT2: u16 = 0x0020;
/// `INPUT_FLAG_MOUSE_RELATIVE`.
pub const INPUT_FLAG_MOUSE_RELATIVE: u16 = 0x0080;
/// `TS_INPUT_FLAG_MOUSE_HWHEEL`.
pub const INPUT_FLAG_MOUSE_HWHEEL: u16 = 0x0100;
/// `TS_INPUT_FLAG_QOE_TIMESTAMPS`.
pub const INPUT_FLAG_QOE_TIMESTAMPS: u16 = 0x0200;

const GENERAL_LEN: usize = 24;
const BITMAP_LEN: usize = 28;
const ORDER_LEN: usize = 88;
const INPUT_LEN: usize = 88;
const VC_LEN: usize = 8;
const VC_LEN_WITH_CHUNK: usize = 12;
const POINTER_LEN: usize = 10;
const POINTER_LEN_NO_NEW: usize = 8;
const SHARE_LEN: usize = 8;
const COLORCACHE_LEN: usize = 8;
const SOUND_LEN: usize = 8;
const FONT_LEN: usize = 8;
const FONT_LEN_SHORT: usize = 4;
const GLYPHCACHE_LEN: usize = 52;
const BRUSH_LEN: usize = 8;
const OFFSCREEN_LEN: usize = 12;
const BITMAPCACHE_LEN: usize = 40;
const BITMAPCACHE_REV2_LEN: usize = 40;
const HOSTSUPPORT_LEN: usize = 8;
const CONTROL_LEN: usize = 12;
const ACTIVATION_LEN: usize = 12;
const NINEGRID_LEN: usize = 12;
const GDIPLUS_LEN: usize = 40;
const LARGE_POINTER_LEN: usize = 6;
const SURFCMDS_LEN: usize = 12;
const MULTIFRAG_LEN: usize = 8;
const COMPDESK_LEN: usize = 6;
const FRAMEACK_LEN: usize = 8;

/// Most cell caches a Revision 2 Bitmap Cache set may declare (`NumCellCaches`).
pub const MAX_BITMAP_CELL_CACHES: usize = 5;
/// Glyph caches in a Glyph Cache set (`GlyphCache` array).
pub const GLYPH_CACHES: usize = 10;
/// Octets in a codec GUID.
pub const CODEC_GUID_LEN: usize = 16;

/// Bytes in the `orderSupport` array.
pub const ORDER_SUPPORT_LEN: usize = 32;
/// Bytes in the `imeFileName` field.
pub const IME_FILE_NAME_LEN: usize = 64;

/// The General Capability Set (MS-RDPBCGR 2.2.7.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct General {
    /// `osMajorType`.
    pub os_major_type: u16,
    /// `osMinorType`.
    pub os_minor_type: u16,
    /// `protocolVersion`; the specification requires 0x0200.
    pub protocol_version: u16,
    /// `extraFlags`.
    pub extra_flags: u16,
    /// `refreshRectSupport` (server only).
    pub refresh_rect_support: u8,
    /// `suppressOutputSupport` (server only).
    pub suppress_output_support: u8,
}

/// The Bitmap Capability Set (MS-RDPBCGR 2.2.7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bitmap {
    /// `preferredBitsPerPixel`.
    pub preferred_bits_per_pixel: u16,
    /// `receive1BitPerPixel`.
    pub receive_1_bit_per_pixel: u16,
    /// `receive4BitsPerPixel`.
    pub receive_4_bits_per_pixel: u16,
    /// `receive8BitsPerPixel`.
    pub receive_8_bits_per_pixel: u16,
    /// `desktopWidth`.
    pub desktop_width: u16,
    /// `desktopHeight`.
    pub desktop_height: u16,
    /// `desktopResizeFlag`.
    pub desktop_resize_flag: u16,
    /// `bitmapCompressionFlag`.
    pub bitmap_compression_flag: u16,
    /// `highColorFlags`.
    pub high_color_flags: u8,
    /// `drawingFlags`.
    pub drawing_flags: u8,
    /// `multipleRectangleSupport`.
    pub multiple_rectangle_support: u16,
}

/// The Order Capability Set (MS-RDPBCGR 2.2.7.1.3).
///
/// `terminalDescriptor`, `textFlags` and the padding fields are not kept; they are written as
/// zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Order {
    /// `desktopSaveXGranularity`.
    pub desktop_save_x_granularity: u16,
    /// `desktopSaveYGranularity`.
    pub desktop_save_y_granularity: u16,
    /// `maximumOrderLevel`.
    pub maximum_order_level: u16,
    /// `numberFonts`.
    pub number_fonts: u16,
    /// `orderFlags`.
    pub order_flags: u16,
    /// `orderSupport`, indexed by the negotiation index of each primary order.
    pub order_support: [u8; ORDER_SUPPORT_LEN],
    /// `orderSupportExFlags`.
    pub order_support_ex_flags: u16,
    /// `desktopSaveSize`.
    pub desktop_save_size: u32,
    /// `textANSICodePage`.
    pub text_ansi_code_page: u16,
}

impl Order {
    /// An Order set that advertises the primary orders at the given negotiation indices
    /// ([`crate::orders::neg_index`]) as supported, with the other values of the MS-RDPBCGR 4.1.13
    /// dump (granularity 1 by 20, order level 1, `orderFlags` 0x002a, no extended flags). A
    /// caller that wants Cache Bitmap Revision 3 or the Frame Marker order sets
    /// `ORDERFLAGS_EXTRA_FLAGS` (0x0080) in `order_flags` and the bits in `order_support_ex_flags`
    /// itself. An index outside the array is ignored.
    ///
    /// [`crate::orders::OrderSupport::from_caps`] reads the result back.
    #[must_use]
    pub fn supporting(neg_indices: &[u8]) -> Self {
        let mut order_support = [0; ORDER_SUPPORT_LEN];
        for &i in neg_indices {
            if let Some(b) = order_support.get_mut(usize::from(i)) {
                *b = 1;
            }
        }
        Self {
            desktop_save_x_granularity: 1,
            desktop_save_y_granularity: 20,
            maximum_order_level: 1,
            number_fonts: 0,
            order_flags: 0x002a,
            order_support,
            order_support_ex_flags: 0,
            desktop_save_size: 0,
            text_ansi_code_page: 0,
        }
    }
}

/// The Input Capability Set (MS-RDPBCGR 2.2.7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input {
    /// `inputFlags`.
    pub input_flags: u16,
    /// `keyboardLayout`.
    pub keyboard_layout: u32,
    /// `keyboardType`.
    pub keyboard_type: u32,
    /// `keyboardSubType`.
    pub keyboard_sub_type: u32,
    /// `keyboardFunctionKey`.
    pub keyboard_function_key: u32,
    /// `imeFileName`, the raw 64 octets.
    pub ime_file_name: [u8; IME_FILE_NAME_LEN],
}

/// The Virtual Channel Capability Set (MS-RDPBCGR 2.2.7.1.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualChannel {
    /// `flags`.
    pub flags: u32,
    /// `VCChunkSize`, present only when the set is 12 octets long.
    pub vc_chunk_size: Option<u32>,
}

/// The Pointer Capability Set (MS-RDPBCGR 2.2.7.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pointer {
    /// `colorPointerFlag`; the specification says it is ignored and assumed TRUE.
    pub color_pointer_flag: u16,
    /// `colorPointerCacheSize`.
    pub color_pointer_cache_size: u16,
    /// `pointerCacheSize`; `None` when the set is 8 octets long (the field is absent, so the
    /// server does not use the New Pointer Update).
    pub pointer_cache_size: Option<u16>,
}

/// The Share Capability Set (MS-RDPBCGR 2.2.7.2.4). `pad2octets` is ignored and written as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    /// `nodeID`: zero from a client, the server channel ID (0x03EA) from a server.
    pub node_id: u16,
}

/// The Color Table Cache Capability Set (MS-RDPEGDI 2.2.1.1). `pad2octets` is arbitrary and
/// ignored; it is written as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColorCache {
    /// `colorTableCacheSize`; ignored by the receiver, which assumes 6.
    pub color_table_cache_size: u16,
}

/// The Sound Capability Set (MS-RDPBCGR 2.2.7.1.11). `pad2octetsA` is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sound {
    /// `soundFlags` (`SOUND_FLAG_BEEPS` is 0x0001).
    pub sound_flags: u16,
}

/// The Font Capability Set (MS-RDPBCGR 2.2.7.2.5).
///
/// The 4.1.12 dump carries a 4-octet set the page calls a bug; it decodes with
/// `font_support_flags` `None` and re-encodes to the same 4 octets. A well-formed set is 8
/// octets and `pad2octets` is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Font {
    /// `fontSupportFlags` (`FONTSUPPORT_FONTLIST` is 0x0001), absent in the short form.
    pub font_support_flags: Option<u16>,
}

/// A `TS_CACHE_DEFINITION` (entries and maximum cell size, MS-RDPBCGR 2.2.7.1.8.1 as the 4.1.13
/// annotation shows it), also the layout of each cache of the Revision 1 Bitmap Cache set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheDefinition {
    /// `CacheEntries`.
    pub entries: u16,
    /// `CacheMaximumCellSize`.
    pub max_cell_size: u16,
}

/// The Glyph Cache Capability Set (MS-RDPBCGR 2.2.7.1.8). `pad2octets` is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlyphCache {
    /// `GlyphCache`, caches 0 to 9.
    pub glyph_cache: [CacheDefinition; GLYPH_CACHES],
    /// `FragCache`.
    pub frag_cache: CacheDefinition,
    /// `GlyphSupportLevel`: 0 none, 1 partial, 2 full, 3 encode.
    pub glyph_support_level: u16,
}

/// The Brush Capability Set (MS-RDPBCGR 2.2.7.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Brush {
    /// `brushSupportLevel`: 0 default, 1 color 8x8, 2 color full.
    pub brush_support_level: u32,
}

/// The Offscreen Bitmap Cache Capability Set (MS-RDPBCGR 2.2.7.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffscreenCache {
    /// `offscreenSupportLevel` (0 or 1).
    pub offscreen_support_level: u32,
    /// `offscreenCacheSize`, in kilobytes.
    pub offscreen_cache_size: u16,
    /// `offscreenCacheEntries`.
    pub offscreen_cache_entries: u16,
}

/// The Revision 1 Bitmap Cache Capability Set (MS-RDPBCGR 2.2.7.1.4.1). The six `pad` fields
/// are ignored and written as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapCacheRev1 {
    /// Caches 0, 1 and 2: `CacheNEntries` and `CacheNMaximumCellSize`.
    pub caches: [CacheDefinition; 3],
}

/// A `TS_BITMAPCACHE_CELL_CACHE_INFO` (MS-RDPBCGR 2.2.7.1.4.2.1): 31 bits of entry count and
/// the persistence bit `k` in the most significant bit (0x800009fb in 4.1.13 is 2555 entries,
/// persistent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellCacheInfo {
    /// `NumEntries`; must fit 31 bits to encode.
    pub num_entries: u32,
    /// `k`.
    pub persistent: bool,
}

/// `PERSISTENT_KEYS_EXPECTED_FLAG` of [`BitmapCacheRev2::cache_flags`] (2.2.7.1.4.2): the client
/// will send a Persistent Key List PDU during connection finalization.
pub const PERSISTENT_KEYS_EXPECTED_FLAG: u16 = 0x0001;
/// `ALLOW_CACHE_WAITING_LIST_FLAG` of [`BitmapCacheRev2::cache_flags`] (2.2.7.1.4.2).
pub const ALLOW_CACHE_WAITING_LIST_FLAG: u16 = 0x0002;
/// `TS_BITMAPCACHE_REV2`, the `cacheVersion` of [`BitmapCacheHostSupport`] (2.2.7.2.1).
pub const TS_BITMAPCACHE_REV2: u8 = 0x01;

/// The Revision 2 Bitmap Cache Capability Set (MS-RDPBCGR 2.2.7.1.4.2). `Pad2` and `Pad3` are
/// ignored. Cell infos past `NumCellCaches` are "not valid"; they are written as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapCacheRev2 {
    /// `CacheFlags` (0x0001 persistent keys expected, 0x0002 allow cache waiting list).
    pub cache_flags: u16,
    /// The first `NumCellCaches` cell infos, at most [`MAX_BITMAP_CELL_CACHES`].
    pub cells: Vec<CellCacheInfo>,
}

/// The Bitmap Cache Host Support Capability Set (MS-RDPBCGR 2.2.7.2.1). `pad1` and `pad2` are
/// ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapCacheHostSupport {
    /// `cacheVersion`; the specification requires `TS_BITMAPCACHE_REV2` (0x01).
    pub cache_version: u8,
}

/// The Control Capability Set (MS-RDPBCGR 2.2.7.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    /// `controlFlags` (SHOULD be 0).
    pub control_flags: u16,
    /// `remoteDetachFlag` (SHOULD be 0).
    pub remote_detach_flag: u16,
    /// `controlInterest` (SHOULD be `CONTROLPRIORITY_NEVER`, 2).
    pub control_interest: u16,
    /// `detachInterest` (SHOULD be 2).
    pub detach_interest: u16,
}

/// The Window Activation Capability Set (MS-RDPBCGR 2.2.7.2.3); every field SHOULD be 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowActivation {
    /// `helpKeyFlag`.
    pub help_key_flag: u16,
    /// `helpKeyIndexFlag`.
    pub help_key_index_flag: u16,
    /// `helpExtendedKeyFlag`.
    pub help_extended_key_flag: u16,
    /// `windowManagerKeyFlag`.
    pub window_manager_key_flag: u16,
}

/// The `DrawNineGrid` Cache Capability Set (MS-RDPEGDI 2.2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawNineGrid {
    /// `drawNineGridSupportLevel` (0 none, 1 supported, 2 supported revision 2).
    pub support_level: u32,
    /// `drawNineGridCacheSize`.
    pub cache_size: u16,
    /// `drawNineGridCacheEntries`.
    pub cache_entries: u16,
}

/// The Draw GDI+ Capability Set (MS-RDPEGDI 2.2.1.3).
///
/// The three trailing structures follow MS-RDPEGDI 2.2.1.3.1 to 2.2.1.3.3 (read): five entry
/// counts (10 octets), four chunk sizes (8 octets) and three image cache properties (6 octets),
/// all `u16`. A server leaves them uninitialised, so they are kept verbatim and the set always
/// re-encodes exactly. The pages state maxima (entries 10, 5, 5, 10, 2; chunk sizes 512, 2048,
/// 1024, 64; image chunk 4096, total 256, per entry 128) which are not enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawGdiPlus {
    /// `drawGDIPlusSupportLevel` (0 or 1).
    pub support_level: u32,
    /// `GdipVersion`.
    pub gdip_version: u32,
    /// `drawGdiplusCacheLevel` (0 or 1).
    pub cache_level: u32,
    /// `TS_GDIPLUS_CACHE_ENTRIES`: graphics, brush, pen, image, image attributes.
    pub cache_entries: [u16; 5],
    /// `TS_GDIPLUS_CACHE_CHUNK_SIZE`: graphics, brush, pen, image attributes.
    pub cache_chunk_size: [u16; 4],
    /// `TS_GDIPLUS_IMAGE_CACHE_PROPERTIES`: chunk size, total size, maximum size.
    pub image_cache: [u16; 3],
}

/// The Large Pointer Capability Set (MS-RDPBCGR 2.2.7.2.7).
///
/// `largePointerSupportFlags` is 2 octets: the text says so and the bit diagram of 2.2.7.2.7, as
/// the re-synced `openspecs` collection transcribes it, puts it at bits 0 to 15 of the second row
/// (the earlier reading of a 32-bit box was wrong). The set is 6 octets; another length is
/// rejected. No dump of this set exists in the pages read (4.1.12, 4.1.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LargePointer {
    /// `largePointerSupportFlags` (0x0001 up to 96x96, 0x0002 up to 384x384).
    pub flags: u16,
}

/// The Surface Commands Capability Set (MS-RDPBCGR 2.2.7.2.9). `reserved` MUST be zero and is
/// written as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceCommands {
    /// `cmdFlags` (0x02 Set Surface Bits, 0x10 Frame Marker, 0x40 Stream Surface Bits).
    pub cmd_flags: u32,
}

/// The Multifragment Update Capability Set (MS-RDPBCGR 2.2.7.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultifragmentUpdate {
    /// `MaxRequestSize`.
    pub max_request_size: u32,
}

/// The Desktop Composition Capability Set (MS-RDPBCGR 2.2.7.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompDesk {
    /// `CompDeskSupportLevel` (0 not supported, 1 supported).
    pub comp_desk_support_level: u16,
}

/// The Frame Acknowledge Capability Set (MS-RDPRFX 2.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAcknowledge {
    /// `maxUnacknowledgedFrameCount`.
    pub max_unacknowledged_frame_count: u32,
}

/// A codec GUID (MS-RDPBCGR 2.2.7.2.10.1.1.1): a `u32`, two `u16` and eight octets, the first
/// three little-endian on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecGuid {
    /// `codecGUID1`.
    pub data1: u32,
    /// `codecGUID2`.
    pub data2: u16,
    /// `codecGUID3`.
    pub data3: u16,
    /// `codecGUID4` to `codecGUID11`.
    pub data4: [u8; 8],
}

impl CodecGuid {
    /// `CODEC_GUID_NSCODEC`.
    pub const NSCODEC: Self = Self::new(
        0xCA8D_1BB9,
        0x000F,
        0x154F,
        [0x58, 0x9F, 0xAE, 0x2D, 0x1A, 0x87, 0xE2, 0xD6],
    );
    /// `CODEC_GUID_REMOTEFX`.
    pub const REMOTEFX: Self = Self::new(
        0x7677_2F12,
        0xBD72,
        0x4463,
        [0xAF, 0xB3, 0xB7, 0x3C, 0x9C, 0x6F, 0x78, 0x86],
    );
    /// `CODEC_GUID_IMAGE_REMOTEFX`.
    pub const IMAGE_REMOTEFX: Self = Self::new(
        0x2744_CCD4,
        0x9D8A,
        0x4E74,
        [0x80, 0x3C, 0x0E, 0xCB, 0xEE, 0xA1, 0x9C, 0x54],
    );
    /// `CODEC_GUID_IGNORE`: the structure MUST be ignored.
    pub const IGNORE: Self = Self::new(
        0x9C43_51A6,
        0x3535,
        0x42AE,
        [0x91, 0x0C, 0xCD, 0xFC, 0xE5, 0x76, 0x0B, 0x58],
    );

    /// Build a GUID from its components.
    #[must_use]
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }

    /// The 16 wire octets.
    #[must_use]
    pub fn to_bytes(self) -> [u8; CODEC_GUID_LEN] {
        let mut b = [0; CODEC_GUID_LEN];
        b[0..4].copy_from_slice(&self.data1.to_le_bytes());
        b[4..6].copy_from_slice(&self.data2.to_le_bytes());
        b[6..8].copy_from_slice(&self.data3.to_le_bytes());
        b[8..].copy_from_slice(&self.data4);
        b
    }

    /// Read a GUID from its 16 wire octets.
    #[must_use]
    pub fn from_bytes(b: &[u8; CODEC_GUID_LEN]) -> Self {
        let mut data4 = [0; 8];
        data4.copy_from_slice(&b[8..]);
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4,
        }
    }
}

/// One `TS_BITMAPCODEC` (MS-RDPBCGR 2.2.7.2.10.1.1). `properties` stays the raw octets so any
/// peer's set round-trips; [`BitmapCodec::nscodec`] and [`BitmapCodec::remotefx`] build one
/// whose properties are the typed structures ([`NsCodecProperties`], [`RfxCapsContainer`]), and
/// [`BitmapCodec::nscodec_properties`] and [`BitmapCodec::rfx_properties`] read them back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapCodec {
    /// `codecGUID`.
    pub guid: CodecGuid,
    /// `codecID`; the client chooses it, and it MUST be 0x01 for `NSCodec`.
    pub codec_id: u8,
    /// `codecProperties`, `codecPropertiesLength` octets.
    pub properties: Vec<u8>,
}

/// The `codecID` MS-RDPBCGR 2.2.7.2.10.1.1 requires for `CODEC_GUID_NSCODEC` (and forbids for any
/// other codec).
pub const CODEC_ID_NSCODEC: u8 = 0x01;
/// The `codecID` this crate gives `RemoteFX` when it builds the entry. The client chooses it
/// (2.2.7.2.10.1.1); 1 is taken by `NSCodec`. The value 3 is this crate's arbitrary choice.
pub const CODEC_ID_REMOTEFX: u8 = 0x03;

/// `TS_NSCODEC_CAPABILITYSET` (MS-RDPNSC 2.2.1), the `codecProperties` of the `NSCodec` entry:
/// three octets.
///
/// The example in MS-RDPNSC section 4 is of the bitmap stream, not of this structure, so its
/// layout is tested against the field table only (DERIVED vectors in `tests/caps.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsCodecProperties {
    /// `fAllowDynamicFidelity`: lossy compression by reducing colour fidelity is supported.
    pub allow_dynamic_fidelity: bool,
    /// `fAllowSubsampling`: chroma subsampling is supported.
    pub allow_subsampling: bool,
    /// `colorLossLevel`: the maximum supported Color Loss Level, 1 to 7 inclusive.
    pub color_loss_level: u8,
}

impl NsCodecProperties {
    /// Octets in the structure.
    pub const LEN: usize = 3;
    /// The least the structure can say: no lossy fidelity, no subsampling, level 1 (the lowest
    /// value the specification allows).
    pub const LOSSLESS: Self = Self {
        allow_dynamic_fidelity: false,
        allow_subsampling: false,
        color_loss_level: 1,
    };

    /// Encode the three octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `color_loss_level` is outside 1 to 7.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !(1..=7).contains(&self.color_loss_level) {
            return Err(Error::Invalid("NSCodec colorLossLevel"));
        }
        Ok(alloc::vec![
            u8::from(self.allow_dynamic_fidelity),
            u8::from(self.allow_subsampling),
            self.color_loss_level,
        ])
    }

    /// Decode exactly three octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] for another length, a flag other than 0 or 1, or a level outside 1 to
    /// 7.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let [dynamic, subsampling, level] = *buf else {
            return Err(Error::Invalid("NSCodec capability set length"));
        };
        if dynamic > 1 || subsampling > 1 || !(1..=7).contains(&level) {
            return Err(Error::Invalid("NSCodec capability set value"));
        }
        Ok(Self {
            allow_dynamic_fidelity: dynamic == 1,
            allow_subsampling: subsampling == 1,
            color_loss_level: level,
        })
    }
}

/// `CBY_CAPS` (MS-RDPRFX 2.2.1.1.1): the block type of `TS_RFX_CAPS`.
pub const RFX_CBY_CAPS: u16 = 0xCBC0;
/// `CBY_CAPSET` (MS-RDPRFX 2.2.1.1.1.1): the block type of `TS_RFX_CAPSET`.
pub const RFX_CBY_CAPSET: u16 = 0xCBC1;
/// `CLY_CAPSET` (MS-RDPRFX 2.2.1.1.1.1): the `capsetType` of `TS_RFX_CAPSET`.
pub const RFX_CLY_CAPSET: u16 = 0xCFC0;
/// `CLW_VERSION_1_0` (MS-RDPRFX 2.2.1.1.1.1.1).
pub const RFX_CLW_VERSION_1_0: u16 = 0x0100;
/// `CT_TILE_64x64` (MS-RDPRFX 2.2.1.1.1.1.1).
pub const RFX_CT_TILE_64X64: u16 = 0x0040;
/// `CODEC_MODE` (MS-RDPRFX 2.2.1.1.1.1.1): only image mode is supported by the decoder.
pub const RFX_CODEC_MODE: u8 = 0x02;
/// `CARDP_CAPS_CAPTURE_NON_CAC` (MS-RDPRFX 2.2.1.1): `RemoteFX` data may be mixed with data of
/// other codecs.
pub const RFX_CAPTURE_NON_CAC: u32 = 0x0000_0001;

const RFX_CAPS_BLOCK_LEN: u32 = 8;
const RFX_CAPSET_FIXED_LEN: u32 = 13;
const RFX_ICAP_LEN: u32 = 8;
const RFX_CONTAINER_FIXED_LEN: u32 = 12;

/// The entropy algorithm of a `TS_RFX_ICAP` (`entropyBits`, MS-RDPRFX 2.2.1.1.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfxEntropy {
    /// `CLW_ENTROPY_RLGR1`, 0x01.
    Rlgr1,
    /// `CLW_ENTROPY_RLGR3`, 0x04.
    Rlgr3,
}

impl RfxEntropy {
    fn bits(self) -> u8 {
        match self {
            Self::Rlgr1 => 0x01,
            Self::Rlgr3 => 0x04,
        }
    }
}

/// `TS_RFX_ICAP` (MS-RDPRFX 2.2.1.1.1.1.1), eight octets: the codec properties a decoder supports.
/// `version`, `tileSize`, `colConvBits` and `transformBits` have one legal value each and are not
/// fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfxIcap {
    /// `flags`: [`RFX_CODEC_MODE`] set means only image mode is supported; clear means the decoder
    /// supports image and video mode. The specification defines no other bit; they are kept as
    /// read.
    pub flags: u8,
    /// `entropyBits`.
    pub entropy: RfxEntropy,
}

impl RfxIcap {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&RFX_CLW_VERSION_1_0.to_le_bytes());
        out.extend_from_slice(&RFX_CT_TILE_64X64.to_le_bytes());
        out.extend_from_slice(&[self.flags, 0x01, 0x01, self.entropy.bits()]);
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let [v0, v1, t0, t1, flags, col, xform, ent] = *b else {
            return Err(Error::Invalid("RemoteFX TS_RFX_ICAP length"));
        };
        if u16::from_le_bytes([v0, v1]) != RFX_CLW_VERSION_1_0
            || u16::from_le_bytes([t0, t1]) != RFX_CT_TILE_64X64
            || col != 0x01
            || xform != 0x01
        {
            return Err(Error::Invalid("RemoteFX TS_RFX_ICAP value"));
        }
        let entropy = match ent {
            0x01 => RfxEntropy::Rlgr1,
            0x04 => RfxEntropy::Rlgr3,
            _ => return Err(Error::Invalid("RemoteFX entropyBits")),
        };
        Ok(Self { flags, entropy })
    }
}

/// `TS_RFX_CLNT_CAPS_CONTAINER` (MS-RDPRFX 2.2.1.1) with its `TS_RFX_CAPS` (2.2.1.1.1) and the
/// one `TS_RFX_CAPSET` (2.2.1.1.1.1) that `numCapsets` MUST describe: the `codecProperties` of
/// the `RemoteFX` entry a client sends. Verified byte for byte against the specification's own
/// 49-octet capture (MS-RDPRFX 4.2.1, test `rfx_caps_container_matches_the_4_2_1_capture`).
///
/// The server's counterpart, `TS_RFX_SRVR_CAPS_CONTAINER` (2.2.1.2), is `codecPropertiesLength`
/// zero octets and has no structure to decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfxCapsContainer {
    /// `captureFlags`; see [`RFX_CAPTURE_NON_CAC`].
    pub capture_flags: u32,
    /// The `TS_RFX_ICAP` array: the encoder picks one (3.1.5.1). Must not be empty.
    pub icaps: Vec<RfxIcap>,
}

impl RfxCapsContainer {
    /// Both entropy algorithms, video mode, [`RFX_CAPTURE_NON_CAC`] set: the values of the
    /// MS-RDPRFX 4.2.1 capture.
    #[must_use]
    pub fn rlgr1_and_rlgr3() -> Self {
        Self {
            capture_flags: RFX_CAPTURE_NON_CAC,
            icaps: alloc::vec![
                RfxIcap {
                    flags: 0,
                    entropy: RfxEntropy::Rlgr1
                },
                RfxIcap {
                    flags: 0,
                    entropy: RfxEntropy::Rlgr3
                },
            ],
        }
    }

    /// Encode the container.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty `icaps`; [`Error::TooLong`] if the lengths do not fit
    /// their fields.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.icaps.is_empty() {
            return Err(Error::Invalid("RemoteFX needs one TS_RFX_ICAP"));
        }
        let n = u16::try_from(self.icaps.len()).map_err(|_| Error::TooLong("RemoteFX icaps"))?;
        // At most 65535 * 8 plus a few octets: no overflow in u32.
        let capset_len = RFX_CAPSET_FIXED_LEN + u32::from(n) * RFX_ICAP_LEN;
        let caps_len = RFX_CAPS_BLOCK_LEN + capset_len;
        let length = RFX_CONTAINER_FIXED_LEN + caps_len;
        let mut out = Vec::new();
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&self.capture_flags.to_le_bytes());
        out.extend_from_slice(&caps_len.to_le_bytes());
        out.extend_from_slice(&RFX_CBY_CAPS.to_le_bytes());
        out.extend_from_slice(&RFX_CAPS_BLOCK_LEN.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&RFX_CBY_CAPSET.to_le_bytes());
        out.extend_from_slice(&capset_len.to_le_bytes());
        out.push(0x01);
        out.extend_from_slice(&RFX_CLY_CAPSET.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        for icap in &self.icaps {
            (*icap).encode(&mut out);
        }
        Ok(out)
    }

    /// Decode a client container that is exactly `buf` (the `codecProperties` octets).
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` ends early; [`Error::Invalid`] if a length, block type,
    /// `numCapsets` (MUST be 1), `codecId` (MUST be 1), `capsetType`, `icapLen` (8) or a
    /// `TS_RFX_ICAP` value disagrees with the specification, or octets are left over.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let length = r.u32()?;
        let capture_flags = r.u32()?;
        let caps_len = r.u32()?;
        if usize::try_from(length) != Ok(buf.len())
            || length != RFX_CONTAINER_FIXED_LEN.saturating_add(caps_len)
        {
            return Err(Error::Invalid("RemoteFX container length"));
        }
        if r.u16()? != RFX_CBY_CAPS || r.u32()? != RFX_CAPS_BLOCK_LEN || r.u16()? != 1 {
            return Err(Error::Invalid("RemoteFX TS_RFX_CAPS"));
        }
        if r.u16()? != RFX_CBY_CAPSET {
            return Err(Error::Invalid("RemoteFX TS_RFX_CAPSET block type"));
        }
        let capset_len = r.u32()?;
        if caps_len != RFX_CAPS_BLOCK_LEN.saturating_add(capset_len) {
            return Err(Error::Invalid("RemoteFX capsLength"));
        }
        if r.u8()? != 0x01 || r.u16()? != RFX_CLY_CAPSET {
            return Err(Error::Invalid("RemoteFX TS_RFX_CAPSET codec"));
        }
        let n = r.u16()?;
        if u32::from(r.u16()?) != RFX_ICAP_LEN || n == 0 {
            return Err(Error::Invalid("RemoteFX icapLen or numIcaps"));
        }
        if capset_len != RFX_CAPSET_FIXED_LEN + u32::from(n) * RFX_ICAP_LEN {
            return Err(Error::Invalid("RemoteFX TS_RFX_CAPSET length"));
        }
        let mut icaps = Vec::new();
        for _ in 0..n {
            icaps.push(RfxIcap::decode(r.take(8)?)?);
        }
        Ok(Self {
            capture_flags,
            icaps,
        })
    }
}

impl BitmapCodec {
    /// The `NSCodec` entry: `CODEC_GUID_NSCODEC`, `codecID` 1, the three-octet properties.
    ///
    /// # Errors
    /// As [`NsCodecProperties::encode`].
    pub fn nscodec(props: &NsCodecProperties) -> Result<Self, Error> {
        Ok(Self {
            guid: CodecGuid::NSCODEC,
            codec_id: CODEC_ID_NSCODEC,
            properties: props.encode()?,
        })
    }

    /// The `RemoteFX` entry: `CODEC_GUID_REMOTEFX`, `codec_id` as given (the client chooses it;
    /// not 1), the client capability container.
    ///
    /// # Errors
    /// [`Error::Invalid`] for `codec_id` 1 (reserved for `NSCodec`); otherwise as
    /// [`RfxCapsContainer::encode`].
    pub fn remotefx(codec_id: u8, caps: &RfxCapsContainer) -> Result<Self, Error> {
        if codec_id == CODEC_ID_NSCODEC {
            return Err(Error::Invalid("codecID 1 is NSCodec's"));
        }
        Ok(Self {
            guid: CodecGuid::REMOTEFX,
            codec_id,
            properties: caps.encode()?,
        })
    }

    /// The typed `NSCodec` properties, for an entry with `CODEC_GUID_NSCODEC`.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the GUID is not `NSCodec`'s or the properties do not decode.
    pub fn nscodec_properties(&self) -> Result<NsCodecProperties, Error> {
        if self.guid != CodecGuid::NSCODEC {
            return Err(Error::Invalid("not an NSCodec entry"));
        }
        NsCodecProperties::decode(&self.properties)
    }

    /// The typed client `RemoteFX` container, for an entry with `CODEC_GUID_REMOTEFX` or
    /// `CODEC_GUID_IMAGE_REMOTEFX` sent by a client.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the GUID is neither or the properties do not decode (a server's
    /// `TS_RFX_SRVR_CAPS_CONTAINER` is zero octets and does not).
    pub fn rfx_properties(&self) -> Result<RfxCapsContainer, Error> {
        if self.guid != CodecGuid::REMOTEFX && self.guid != CodecGuid::IMAGE_REMOTEFX {
            return Err(Error::Invalid("not a RemoteFX entry"));
        }
        RfxCapsContainer::decode(&self.properties)
    }
}

/// The Bitmap Codecs Capability Set (MS-RDPBCGR 2.2.7.2.10 and 2.2.7.2.10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapCodecs {
    /// `bitmapCodecArray`; at most 255 entries (`bitmapCodecCount` is one octet).
    pub codecs: Vec<BitmapCodec>,
}

/// One capability set (MS-RDPBCGR 2.2.1.13.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilitySet {
    /// `CAPSTYPE_GENERAL`.
    General(General),
    /// `CAPSTYPE_BITMAP`.
    Bitmap(Bitmap),
    /// `CAPSTYPE_ORDER`.
    Order(Order),
    /// `CAPSTYPE_INPUT`.
    Input(Input),
    /// `CAPSTYPE_VIRTUALCHANNEL`.
    VirtualChannel(VirtualChannel),
    /// `CAPSTYPE_POINTER`.
    Pointer(Pointer),
    /// `CAPSTYPE_SHARE`.
    Share(Share),
    /// `CAPSTYPE_COLORCACHE`.
    ColorCache(ColorCache),
    /// `CAPSTYPE_SOUND`.
    Sound(Sound),
    /// `CAPSTYPE_FONT`.
    Font(Font),
    /// `CAPSTYPE_GLYPHCACHE`.
    GlyphCache(GlyphCache),
    /// `CAPSTYPE_BRUSH`.
    Brush(Brush),
    /// `CAPSTYPE_OFFSCREENCACHE`.
    OffscreenCache(OffscreenCache),
    /// `CAPSTYPE_BITMAPCACHE`.
    BitmapCacheRev1(BitmapCacheRev1),
    /// `CAPSTYPE_BITMAPCACHE_REV2`.
    BitmapCacheRev2(BitmapCacheRev2),
    /// `CAPSTYPE_BITMAPCACHE_HOSTSUPPORT`.
    BitmapCacheHostSupport(BitmapCacheHostSupport),
    /// `CAPSTYPE_CONTROL`.
    Control(Control),
    /// `CAPSTYPE_ACTIVATION`.
    WindowActivation(WindowActivation),
    /// `CAPSTYPE_DRAWNINEGRIDCACHE`.
    DrawNineGrid(DrawNineGrid),
    /// `CAPSTYPE_DRAWGDIPLUS`.
    DrawGdiPlus(DrawGdiPlus),
    /// `CAPSETTYPE_LARGE_POINTER`.
    LargePointer(LargePointer),
    /// `CAPSETTYPE_SURFACE_COMMANDS`.
    SurfaceCommands(SurfaceCommands),
    /// `CAPSETTYPE_MULTIFRAGMENTUPDATE`.
    MultifragmentUpdate(MultifragmentUpdate),
    /// `CAPSETTYPE_COMPDESK`.
    CompDesk(CompDesk),
    /// `CAPSSETTYPE_FRAME_ACKNOWLEDGE`.
    FrameAcknowledge(FrameAcknowledge),
    /// `CAPSETTYPE_BITMAP_CODECS`.
    BitmapCodecs(BitmapCodecs),
    /// Any other type: the type code and the `capabilityData` octets, undecoded.
    Unknown {
        /// `capabilitySetType`.
        cap_type: u16,
        /// `capabilityData`, without the four header octets.
        data: Vec<u8>,
    },
}

struct Writer(Vec<u8>);

impl Writer {
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn zeros(&mut self, n: usize) {
        self.0.resize(self.0.len() + n, 0);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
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
    fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.take(n).map(|_| ())
    }
    fn cache_definition(&mut self) -> Result<CacheDefinition, Error> {
        Ok(CacheDefinition {
            entries: self.u16()?,
            max_cell_size: self.u16()?,
        })
    }
}

/// Decode the `TS_BITMAPCODECS` body; it must consume the whole set.
fn decode_codecs(r: &mut Reader<'_>) -> Result<BitmapCodecs, Error> {
    let count = r.u8()?;
    let mut codecs = Vec::new();
    for _ in 0..count {
        let mut g = [0; CODEC_GUID_LEN];
        g.copy_from_slice(r.take(CODEC_GUID_LEN)?);
        let codec_id = r.u8()?;
        let plen = usize::from(r.u16()?);
        codecs.push(BitmapCodec {
            guid: CodecGuid::from_bytes(&g),
            codec_id,
            properties: r.take(plen)?.to_vec(),
        });
    }
    if r.0.is_empty() {
        Ok(BitmapCodecs { codecs })
    } else {
        Err(Error::Invalid("bitmap codecs trailing octets"))
    }
}

impl CapabilitySet {
    /// The `capabilitySetType` this value encodes as.
    #[must_use]
    pub fn cap_type(&self) -> u16 {
        match self {
            Self::General(_) => CAPSTYPE_GENERAL,
            Self::Bitmap(_) => CAPSTYPE_BITMAP,
            Self::Order(_) => CAPSTYPE_ORDER,
            Self::Input(_) => CAPSTYPE_INPUT,
            Self::VirtualChannel(_) => CAPSTYPE_VIRTUALCHANNEL,
            Self::Pointer(_) => CAPSTYPE_POINTER,
            Self::Share(_) => CAPSTYPE_SHARE,
            Self::ColorCache(_) => CAPSTYPE_COLORCACHE,
            Self::Sound(_) => CAPSTYPE_SOUND,
            Self::Font(_) => CAPSTYPE_FONT,
            Self::GlyphCache(_) => CAPSTYPE_GLYPHCACHE,
            Self::Brush(_) => CAPSTYPE_BRUSH,
            Self::OffscreenCache(_) => CAPSTYPE_OFFSCREENCACHE,
            Self::BitmapCacheRev1(_) => CAPSTYPE_BITMAPCACHE,
            Self::BitmapCacheRev2(_) => CAPSTYPE_BITMAPCACHE_REV2,
            Self::BitmapCacheHostSupport(_) => CAPSTYPE_BITMAPCACHE_HOSTSUPPORT,
            Self::Control(_) => CAPSTYPE_CONTROL,
            Self::WindowActivation(_) => CAPSTYPE_ACTIVATION,
            Self::DrawNineGrid(_) => CAPSTYPE_DRAWNINEGRIDCACHE,
            Self::DrawGdiPlus(_) => CAPSTYPE_DRAWGDIPLUS,
            Self::LargePointer(_) => CAPSETTYPE_LARGE_POINTER,
            Self::SurfaceCommands(_) => CAPSETTYPE_SURFACE_COMMANDS,
            Self::MultifragmentUpdate(_) => CAPSETTYPE_MULTIFRAGMENTUPDATE,
            Self::CompDesk(_) => CAPSETTYPE_COMPDESK,
            Self::FrameAcknowledge(_) => CAPSSETTYPE_FRAME_ACKNOWLEDGE,
            Self::BitmapCodecs(_) => CAPSETTYPE_BITMAP_CODECS,
            Self::Unknown { cap_type, .. } => *cap_type,
        }
    }

    /// Append this capability set, header included, to `out`.
    ///
    /// # Errors
    /// [`Error::TooLong`] if an [`CapabilitySet::Unknown`] body makes the set exceed 65535
    /// octets. On error `out` is unchanged.
    #[allow(clippy::too_many_lines)] // one flat arm per layout
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut w = Writer(Vec::new());
        match self {
            Self::General(g) => {
                w.u16(g.os_major_type);
                w.u16(g.os_minor_type);
                w.u16(g.protocol_version);
                w.zeros(2); // pad2octetsA
                w.zeros(2); // compressionTypes, must be zero
                w.u16(g.extra_flags);
                w.zeros(2); // updateCapabilityFlag
                w.zeros(2); // remoteUnshareFlag
                w.zeros(2); // compressionLevel
                w.0.push(g.refresh_rect_support);
                w.0.push(g.suppress_output_support);
            }
            Self::Bitmap(b) => {
                w.u16(b.preferred_bits_per_pixel);
                w.u16(b.receive_1_bit_per_pixel);
                w.u16(b.receive_4_bits_per_pixel);
                w.u16(b.receive_8_bits_per_pixel);
                w.u16(b.desktop_width);
                w.u16(b.desktop_height);
                w.zeros(2); // pad2octets
                w.u16(b.desktop_resize_flag);
                w.u16(b.bitmap_compression_flag);
                w.0.push(b.high_color_flags);
                w.0.push(b.drawing_flags);
                w.u16(b.multiple_rectangle_support);
                w.zeros(2); // pad2octetsB
            }
            Self::Order(o) => {
                w.zeros(16); // terminalDescriptor
                w.zeros(4); // pad4octetsA
                w.u16(o.desktop_save_x_granularity);
                w.u16(o.desktop_save_y_granularity);
                w.zeros(2); // pad2octetsA
                w.u16(o.maximum_order_level);
                w.u16(o.number_fonts);
                w.u16(o.order_flags);
                w.0.extend_from_slice(&o.order_support);
                w.zeros(2); // textFlags
                w.u16(o.order_support_ex_flags);
                w.zeros(4); // pad4octetsB
                w.u32(o.desktop_save_size);
                w.zeros(2); // pad2octetsC
                w.zeros(2); // pad2octetsD
                w.u16(o.text_ansi_code_page);
                w.zeros(2); // pad2octetsE
            }
            Self::Input(i) => {
                w.u16(i.input_flags);
                w.zeros(2); // pad2octetsA
                w.u32(i.keyboard_layout);
                w.u32(i.keyboard_type);
                w.u32(i.keyboard_sub_type);
                w.u32(i.keyboard_function_key);
                w.0.extend_from_slice(&i.ime_file_name);
            }
            Self::VirtualChannel(v) => {
                w.u32(v.flags);
                if let Some(size) = v.vc_chunk_size {
                    w.u32(size);
                }
            }
            Self::Pointer(p) => {
                w.u16(p.color_pointer_flag);
                w.u16(p.color_pointer_cache_size);
                if let Some(n) = p.pointer_cache_size {
                    w.u16(n);
                }
            }
            Self::Share(v) => {
                w.u16(v.node_id);
                w.zeros(2); // pad2octets
            }
            Self::ColorCache(v) => {
                w.u16(v.color_table_cache_size);
                w.zeros(2); // pad2octets
            }
            Self::Sound(v) => {
                w.u16(v.sound_flags);
                w.zeros(2); // pad2octetsA
            }
            Self::Font(v) => {
                if let Some(flags) = v.font_support_flags {
                    w.u16(flags);
                    w.zeros(2); // pad2octets
                }
            }
            Self::GlyphCache(g) => {
                for c in g.glyph_cache.iter().chain([&g.frag_cache]) {
                    w.u16(c.entries);
                    w.u16(c.max_cell_size);
                }
                w.u16(g.glyph_support_level);
                w.zeros(2); // pad2octets
            }
            Self::Brush(v) => w.u32(v.brush_support_level),
            Self::OffscreenCache(v) => {
                w.u32(v.offscreen_support_level);
                w.u16(v.offscreen_cache_size);
                w.u16(v.offscreen_cache_entries);
            }
            Self::BitmapCacheRev1(v) => {
                w.zeros(24); // pad1 to pad6
                for c in &v.caches {
                    w.u16(c.entries);
                    w.u16(c.max_cell_size);
                }
            }
            Self::BitmapCacheRev2(v) => {
                if v.cells.len() > MAX_BITMAP_CELL_CACHES {
                    return Err(Error::Invalid("bitmap cache revision 2 cell count"));
                }
                w.u16(v.cache_flags);
                w.0.push(0); // Pad2
                w.0.push(u8::try_from(v.cells.len()).map_err(|_| Error::TooLong("cell caches"))?);
                for i in 0..MAX_BITMAP_CELL_CACHES {
                    let raw = match v.cells.get(i) {
                        Some(c) if c.num_entries >= 1 << 31 => {
                            return Err(Error::Invalid("bitmap cache entry count"));
                        }
                        Some(c) => c.num_entries | (u32::from(c.persistent) << 31),
                        None => 0,
                    };
                    w.u32(raw);
                }
                w.zeros(12); // Pad3
            }
            Self::BitmapCacheHostSupport(v) => {
                w.0.push(v.cache_version);
                w.0.push(0); // pad1
                w.zeros(2); // pad2
            }
            Self::Control(v) => {
                w.u16(v.control_flags);
                w.u16(v.remote_detach_flag);
                w.u16(v.control_interest);
                w.u16(v.detach_interest);
            }
            Self::WindowActivation(v) => {
                w.u16(v.help_key_flag);
                w.u16(v.help_key_index_flag);
                w.u16(v.help_extended_key_flag);
                w.u16(v.window_manager_key_flag);
            }
            Self::DrawNineGrid(v) => {
                w.u32(v.support_level);
                w.u16(v.cache_size);
                w.u16(v.cache_entries);
            }
            Self::DrawGdiPlus(v) => {
                w.u32(v.support_level);
                w.u32(v.gdip_version);
                w.u32(v.cache_level);
                for x in v
                    .cache_entries
                    .iter()
                    .chain(&v.cache_chunk_size)
                    .chain(&v.image_cache)
                {
                    w.u16(*x);
                }
            }
            Self::LargePointer(v) => w.u16(v.flags),
            Self::SurfaceCommands(v) => {
                w.u32(v.cmd_flags);
                w.zeros(4); // reserved
            }
            Self::MultifragmentUpdate(v) => w.u32(v.max_request_size),
            Self::CompDesk(v) => w.u16(v.comp_desk_support_level),
            Self::FrameAcknowledge(v) => w.u32(v.max_unacknowledged_frame_count),
            Self::BitmapCodecs(v) => {
                w.0.push(
                    u8::try_from(v.codecs.len())
                        .map_err(|_| Error::TooLong("bitmap codec count"))?,
                );
                for c in &v.codecs {
                    let plen = u16::try_from(c.properties.len())
                        .map_err(|_| Error::TooLong("codec properties"))?;
                    w.0.extend_from_slice(&c.guid.to_bytes());
                    w.0.push(c.codec_id);
                    w.u16(plen);
                    w.0.extend_from_slice(&c.properties);
                }
            }
            Self::Unknown { data, .. } => w.0.extend_from_slice(data),
        }
        let total = u16::try_from(w.0.len() + CAPS_HEADER_LEN)
            .map_err(|_| Error::TooLong("capability set"))?;
        out.extend_from_slice(&self.cap_type().to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&w.0);
        Ok(())
    }

    /// Decode one capability set from the start of `buf`, returning it and the octets consumed
    /// (the set's `lengthCapability`).
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than the header or than `lengthCapability`;
    /// [`Error::Invalid`] if `lengthCapability` is below the 4-octet header, or if a typed set
    /// has a length its layout does not allow.
    #[allow(clippy::too_many_lines)] // one flat arm per layout reads better than five helpers
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let mut head = Reader(buf);
        let cap_type = head.u16()?;
        let len = usize::from(head.u16()?);
        if len < CAPS_HEADER_LEN {
            return Err(Error::Invalid("capability set length"));
        }
        let body = buf.get(CAPS_HEADER_LEN..len).ok_or(Error::Truncated)?;
        let mut r = Reader(body);
        let set = match cap_type {
            CAPSTYPE_GENERAL => {
                fixed(len, GENERAL_LEN, "general capability set length")?;
                let os_major_type = r.u16()?;
                let os_minor_type = r.u16()?;
                let protocol_version = r.u16()?;
                r.skip(2)?;
                r.skip(2)?; // compressionTypes
                let extra_flags = r.u16()?;
                r.skip(6)?; // updateCapabilityFlag, remoteUnshareFlag, compressionLevel
                Self::General(General {
                    os_major_type,
                    os_minor_type,
                    protocol_version,
                    extra_flags,
                    refresh_rect_support: r.u8()?,
                    suppress_output_support: r.u8()?,
                })
            }
            CAPSTYPE_BITMAP => {
                fixed(len, BITMAP_LEN, "bitmap capability set length")?;
                let preferred_bits_per_pixel = r.u16()?;
                let receive_1_bit_per_pixel = r.u16()?;
                let receive_4_bits_per_pixel = r.u16()?;
                let receive_8_bits_per_pixel = r.u16()?;
                let desktop_width = r.u16()?;
                let desktop_height = r.u16()?;
                r.skip(2)?;
                Self::Bitmap(Bitmap {
                    preferred_bits_per_pixel,
                    receive_1_bit_per_pixel,
                    receive_4_bits_per_pixel,
                    receive_8_bits_per_pixel,
                    desktop_width,
                    desktop_height,
                    desktop_resize_flag: r.u16()?,
                    bitmap_compression_flag: r.u16()?,
                    high_color_flags: r.u8()?,
                    drawing_flags: r.u8()?,
                    multiple_rectangle_support: r.u16()?,
                })
            }
            CAPSTYPE_ORDER => {
                fixed(len, ORDER_LEN, "order capability set length")?;
                r.skip(16 + 4)?; // terminalDescriptor, pad4octetsA
                let save_x = r.u16()?;
                let save_y = r.u16()?;
                r.skip(2)?;
                let maximum_order_level = r.u16()?;
                let number_fonts = r.u16()?;
                let order_flags = r.u16()?;
                let mut order_support = [0; ORDER_SUPPORT_LEN];
                order_support.copy_from_slice(r.take(ORDER_SUPPORT_LEN)?);
                r.skip(2)?; // textFlags
                let order_support_ex_flags = r.u16()?;
                r.skip(4)?;
                let desktop_save_size = r.u32()?;
                r.skip(4)?; // pad2octetsC, pad2octetsD
                let text_ansi_code_page = r.u16()?;
                Self::Order(Order {
                    desktop_save_x_granularity: save_x,
                    desktop_save_y_granularity: save_y,
                    maximum_order_level,
                    number_fonts,
                    order_flags,
                    order_support,
                    order_support_ex_flags,
                    desktop_save_size,
                    text_ansi_code_page,
                })
            }
            CAPSTYPE_INPUT => {
                fixed(len, INPUT_LEN, "input capability set length")?;
                let input_flags = r.u16()?;
                r.skip(2)?;
                let keyboard_layout = r.u32()?;
                let keyboard_type = r.u32()?;
                let keyboard_sub_type = r.u32()?;
                let keyboard_function_key = r.u32()?;
                let mut ime_file_name = [0; IME_FILE_NAME_LEN];
                ime_file_name.copy_from_slice(r.take(IME_FILE_NAME_LEN)?);
                Self::Input(Input {
                    input_flags,
                    keyboard_layout,
                    keyboard_type,
                    keyboard_sub_type,
                    keyboard_function_key,
                    ime_file_name,
                })
            }
            CAPSTYPE_VIRTUALCHANNEL => {
                if len != VC_LEN && len != VC_LEN_WITH_CHUNK {
                    return Err(Error::Invalid("virtual channel capability set length"));
                }
                let flags = r.u32()?;
                let vc_chunk_size = if len == VC_LEN_WITH_CHUNK {
                    Some(r.u32()?)
                } else {
                    None
                };
                Self::VirtualChannel(VirtualChannel {
                    flags,
                    vc_chunk_size,
                })
            }
            CAPSTYPE_POINTER => {
                if len != POINTER_LEN && len != POINTER_LEN_NO_NEW {
                    return Err(Error::Invalid("pointer capability set length"));
                }
                let color_pointer_flag = r.u16()?;
                let color_pointer_cache_size = r.u16()?;
                let pointer_cache_size = if len == POINTER_LEN {
                    Some(r.u16()?)
                } else {
                    None
                };
                Self::Pointer(Pointer {
                    color_pointer_flag,
                    color_pointer_cache_size,
                    pointer_cache_size,
                })
            }
            CAPSTYPE_SHARE => {
                fixed(len, SHARE_LEN, "share capability set length")?;
                Self::Share(Share { node_id: r.u16()? })
            }
            CAPSTYPE_COLORCACHE => {
                fixed(len, COLORCACHE_LEN, "color cache capability set length")?;
                Self::ColorCache(ColorCache {
                    color_table_cache_size: r.u16()?,
                })
            }
            CAPSTYPE_SOUND => {
                fixed(len, SOUND_LEN, "sound capability set length")?;
                Self::Sound(Sound {
                    sound_flags: r.u16()?,
                })
            }
            CAPSTYPE_FONT => {
                if len != FONT_LEN && len != FONT_LEN_SHORT {
                    return Err(Error::Invalid("font capability set length"));
                }
                let font_support_flags = if len == FONT_LEN {
                    Some(r.u16()?)
                } else {
                    None
                };
                Self::Font(Font { font_support_flags })
            }
            CAPSTYPE_GLYPHCACHE => {
                fixed(len, GLYPHCACHE_LEN, "glyph cache capability set length")?;
                let mut glyph_cache = [CacheDefinition {
                    entries: 0,
                    max_cell_size: 0,
                }; GLYPH_CACHES];
                for c in &mut glyph_cache {
                    *c = r.cache_definition()?;
                }
                let frag_cache = r.cache_definition()?;
                Self::GlyphCache(GlyphCache {
                    glyph_cache,
                    frag_cache,
                    glyph_support_level: r.u16()?,
                })
            }
            CAPSTYPE_BRUSH => {
                fixed(len, BRUSH_LEN, "brush capability set length")?;
                Self::Brush(Brush {
                    brush_support_level: r.u32()?,
                })
            }
            CAPSTYPE_OFFSCREENCACHE => {
                fixed(len, OFFSCREEN_LEN, "offscreen cache capability set length")?;
                Self::OffscreenCache(OffscreenCache {
                    offscreen_support_level: r.u32()?,
                    offscreen_cache_size: r.u16()?,
                    offscreen_cache_entries: r.u16()?,
                })
            }
            CAPSTYPE_BITMAPCACHE => {
                fixed(len, BITMAPCACHE_LEN, "bitmap cache capability set length")?;
                r.skip(24)?; // pad1 to pad6
                Self::BitmapCacheRev1(BitmapCacheRev1 {
                    caches: [
                        r.cache_definition()?,
                        r.cache_definition()?,
                        r.cache_definition()?,
                    ],
                })
            }
            CAPSTYPE_BITMAPCACHE_REV2 => {
                fixed(
                    len,
                    BITMAPCACHE_REV2_LEN,
                    "bitmap cache revision 2 capability set length",
                )?;
                let cache_flags = r.u16()?;
                r.skip(1)?; // Pad2
                let num = usize::from(r.u8()?);
                if num > MAX_BITMAP_CELL_CACHES {
                    return Err(Error::Invalid("bitmap cache revision 2 cell count"));
                }
                let mut cells = Vec::with_capacity(num);
                for i in 0..MAX_BITMAP_CELL_CACHES {
                    let raw = r.u32()?;
                    if i < num {
                        cells.push(CellCacheInfo {
                            num_entries: raw & 0x7FFF_FFFF,
                            persistent: raw >> 31 == 1,
                        });
                    }
                }
                Self::BitmapCacheRev2(BitmapCacheRev2 { cache_flags, cells })
            }
            CAPSTYPE_BITMAPCACHE_HOSTSUPPORT => {
                fixed(len, HOSTSUPPORT_LEN, "bitmap cache host support length")?;
                Self::BitmapCacheHostSupport(BitmapCacheHostSupport {
                    cache_version: r.u8()?,
                })
            }
            CAPSTYPE_CONTROL => {
                fixed(len, CONTROL_LEN, "control capability set length")?;
                Self::Control(Control {
                    control_flags: r.u16()?,
                    remote_detach_flag: r.u16()?,
                    control_interest: r.u16()?,
                    detach_interest: r.u16()?,
                })
            }
            CAPSTYPE_ACTIVATION => {
                fixed(
                    len,
                    ACTIVATION_LEN,
                    "window activation capability set length",
                )?;
                Self::WindowActivation(WindowActivation {
                    help_key_flag: r.u16()?,
                    help_key_index_flag: r.u16()?,
                    help_extended_key_flag: r.u16()?,
                    window_manager_key_flag: r.u16()?,
                })
            }
            CAPSTYPE_DRAWNINEGRIDCACHE => {
                fixed(len, NINEGRID_LEN, "drawninegrid capability set length")?;
                Self::DrawNineGrid(DrawNineGrid {
                    support_level: r.u32()?,
                    cache_size: r.u16()?,
                    cache_entries: r.u16()?,
                })
            }
            CAPSTYPE_DRAWGDIPLUS => {
                fixed(len, GDIPLUS_LEN, "draw gdi+ capability set length")?;
                let support_level = r.u32()?;
                let gdip_version = r.u32()?;
                let cache_level = r.u32()?;
                let mut cache_entries = [0; 5];
                let mut cache_chunk_size = [0; 4];
                let mut image_cache = [0; 3];
                for x in cache_entries
                    .iter_mut()
                    .chain(&mut cache_chunk_size)
                    .chain(&mut image_cache)
                {
                    *x = r.u16()?;
                }
                Self::DrawGdiPlus(DrawGdiPlus {
                    support_level,
                    gdip_version,
                    cache_level,
                    cache_entries,
                    cache_chunk_size,
                    image_cache,
                })
            }
            CAPSETTYPE_LARGE_POINTER => {
                fixed(
                    len,
                    LARGE_POINTER_LEN,
                    "large pointer capability set length",
                )?;
                Self::LargePointer(LargePointer { flags: r.u16()? })
            }
            CAPSETTYPE_SURFACE_COMMANDS => {
                fixed(len, SURFCMDS_LEN, "surface commands capability set length")?;
                Self::SurfaceCommands(SurfaceCommands {
                    cmd_flags: r.u32()?,
                })
            }
            CAPSETTYPE_MULTIFRAGMENTUPDATE => {
                fixed(
                    len,
                    MULTIFRAG_LEN,
                    "multifragment update capability set length",
                )?;
                Self::MultifragmentUpdate(MultifragmentUpdate {
                    max_request_size: r.u32()?,
                })
            }
            CAPSETTYPE_COMPDESK => {
                fixed(
                    len,
                    COMPDESK_LEN,
                    "desktop composition capability set length",
                )?;
                Self::CompDesk(CompDesk {
                    comp_desk_support_level: r.u16()?,
                })
            }
            CAPSSETTYPE_FRAME_ACKNOWLEDGE => {
                fixed(len, FRAMEACK_LEN, "frame acknowledge capability set length")?;
                Self::FrameAcknowledge(FrameAcknowledge {
                    max_unacknowledged_frame_count: r.u32()?,
                })
            }
            CAPSETTYPE_BITMAP_CODECS => {
                Self::BitmapCodecs(decode_codecs(&mut r).map_err(|e| match e {
                    Error::Truncated => Error::Invalid("bitmap codecs length"),
                    other => other,
                })?)
            }
            _ => Self::Unknown {
                cap_type,
                data: body.to_vec(),
            },
        };
        Ok((set, len))
    }
}

fn fixed(len: usize, want: usize, what: &'static str) -> Result<(), Error> {
    if len == want {
        Ok(())
    } else {
        Err(Error::Invalid(what))
    }
}

/// Encode `numberCapabilities`, `pad2Octets` and the sets (the span that
/// `lengthCombinedCapabilities` of MS-RDPBCGR 2.2.1.13.1.1 counts).
///
/// # Errors
/// [`Error::TooLong`] if there are more than 65535 sets or a set does not fit its length field.
pub fn encode_list(sets: &[CapabilitySet]) -> Result<Vec<u8>, Error> {
    let count = u16::try_from(sets.len()).map_err(|_| Error::TooLong("capability set count"))?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for set in sets {
        set.encode(&mut out)?;
    }
    Ok(out)
}

/// Decode `numberCapabilities`, `pad2Octets` and that many sets. `buf` must be exactly the
/// span `lengthCombinedCapabilities` counts.
///
/// # Errors
/// [`Error::Truncated`] if the buffer ends before the count or a set does;
/// [`Error::Invalid`] for a bad set or for octets left over after the last set.
pub fn decode_list(buf: &[u8]) -> Result<Vec<CapabilitySet>, Error> {
    let mut head = Reader(buf);
    let count = head.u16()?;
    head.skip(2)?;
    let mut rest = head.0;
    let mut sets = Vec::new();
    for _ in 0..count {
        let (set, used) = CapabilitySet::decode(rest)?;
        sets.push(set);
        rest = &rest[used..];
    }
    if rest.is_empty() {
        Ok(sets)
    } else {
        Err(Error::Invalid("octets after the last capability set"))
    }
}
