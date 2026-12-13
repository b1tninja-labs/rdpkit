//! `RemoteFX` (MS-RDPRFX): the encode-message framing and the first half of the tile decoder.
//!
//! Built and verified against the specification's own examples (`docs/notes/rfx.md`):
//!
//! * the block framing: `TS_RFX_BLOCKT` (2.2.2.1.1), `TS_RFX_CODEC_CHANNELT` (2.2.2.1.2),
//!   `TS_RFX_CHANNELT` (2.2.2.1.3), `TS_RFX_CODEC_VERSIONT` (2.2.2.1.4), `TS_RFX_CODEC_QUANT`
//!   (2.2.2.1.5), `TS_RFX_RECT` (2.2.2.1.6), and the messages `TS_RFX_SYNC`,
//!   `TS_RFX_CODEC_VERSIONS`, `TS_RFX_CHANNELS`, `TS_RFX_CONTEXT`, `TS_RFX_FRAME_BEGIN`,
//!   `TS_RFX_FRAME_END`, `TS_RFX_REGION`, `TS_RFX_TILESET` and `TS_RFX_TILE` (2.2.2.2, 2.2.2.3);
//! * the RLGR1 and RLGR3 entropy decoder (3.1.8.1.7.3.1), a bounds-checked port of the
//!   pseudo-code;
//! * sub-band reconstruction (3.1.8.2.2) and dequantisation (3.1.8.2.3), giving the ten sub-bands
//!   of a tile component in 11.5 fixed point.
//!
//! The level-3 inverse DWT (`inverse_dwt_ll2`) is verified against the LL2 dump. Not built: levels 2 and 1, the YCbCr to RGB conversion and the tileset-to-pixels function,
//! because the specification gives their equations only as figures this crate could not read and
//! its worked example could not be reproduced to the last bit. `docs/notes/rfx.md` says what was
//! tried. The capability messages (2.2.1) are not parsed ([`Error::Unsupported`]).
//!
//! The second half of the module is the encoder, the inverse of the decoder: [`rlgr_encode`],
//! [`xrgb_to_ycbcr`], [`forward_dwt`], [`quantize_subbands`], [`encode_tile`] and the message
//! builders ([`build_header_messages`], [`build_frame`] and the pieces under them). Encoding then
//! decoding the sub-bands gives exactly the quantised coefficients; the pixels come back within
//! the rounding of the colour conversion and the odd lifting steps. The roundings are the
//! decoder's own reading and unverified against a peer.

use alloc::vec;
use alloc::vec::Vec;

use crate::Error;

/// `CBT_TILE`, the block type of `TS_RFX_TILE` (2.2.2.1.1).
pub const CBT_TILE: u16 = 0xCAC3;
/// `WBT_SYNC` (2.2.2.1.1).
pub const WBT_SYNC: u16 = 0xCCC0;
/// `WBT_CODEC_VERSIONS` (2.2.2.1.1).
pub const WBT_CODEC_VERSIONS: u16 = 0xCCC1;
/// `WBT_CHANNELS` (2.2.2.1.1).
pub const WBT_CHANNELS: u16 = 0xCCC2;
/// `WBT_CONTEXT` (2.2.2.1.2).
pub const WBT_CONTEXT: u16 = 0xCCC3;
/// `WBT_FRAME_BEGIN` (2.2.2.1.2).
pub const WBT_FRAME_BEGIN: u16 = 0xCCC4;
/// `WBT_FRAME_END` (2.2.2.1.2).
pub const WBT_FRAME_END: u16 = 0xCCC5;
/// `WBT_REGION` (2.2.2.1.2).
pub const WBT_REGION: u16 = 0xCCC6;
/// `WBT_EXTENSION`, the block type of `TS_RFX_TILESET` (2.2.2.1.2).
pub const WBT_EXTENSION: u16 = 0xCCC7;
/// `WF_MAGIC` (2.2.2.2.1).
pub const WF_MAGIC: u32 = 0xCACC_ACCA;
/// `WF_VERSION_1_0` (2.2.2.2.1).
pub const WF_VERSION_1_0: u16 = 0x0100;
/// `CBT_REGION` (2.2.2.3.3).
pub const CBT_REGION: u16 = 0xCAC1;
/// `CBT_TILESET` (2.2.2.3.4).
pub const CBT_TILESET: u16 = 0xCAC2;
/// `CT_TILE_64x64` (2.2.2.2.4).
pub const CT_TILE_64X64: u16 = 0x0040;
/// Width and height of a tile in pixels.
pub const TILE_SIZE: usize = 64;
/// Coefficients per tile component (64 x 64).
pub const TILE_COEFFS: usize = TILE_SIZE * TILE_SIZE;

const BLOCK_HEADER_LEN: usize = 6;
const CODEC_CHANNEL_LEN: usize = 8;
const TILE_HEADER_LEN: usize = 19;

/// The entropy algorithm (`et`, 2.2.2.3.4): RLGR1 is 0x01, RLGR3 is 0x04.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rlgr {
    /// `CLW_ENTROPY_RLGR1`.
    Rlgr1,
    /// `CLW_ENTROPY_RLGR3`.
    Rlgr3,
}

impl Rlgr {
    fn from_et(et: u8) -> Result<Self, Error> {
        match et {
            1 => Ok(Self::Rlgr1),
            4 => Ok(Self::Rlgr3),
            _ => Err(Error::Invalid("RemoteFX entropy algorithm")),
        }
    }
}

/// One `TS_RFX_CHANNELT` (2.2.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Channel {
    /// `channelId`, which MUST be 0.
    pub channel_id: u8,
    /// `width`, signed on the wire.
    pub width: i16,
    /// `height`, signed on the wire.
    pub height: i16,
}

/// `TS_RFX_RECT` (2.2.2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// `x`.
    pub x: u16,
    /// `y`.
    pub y: u16,
    /// `width`.
    pub width: u16,
    /// `height`.
    pub height: u16,
}

/// `TS_RFX_CONTEXT` (2.2.2.2.4), `properties` split into its bit fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context {
    /// `ctxId` (the decoder SHOULD ignore it).
    pub ctx_id: u8,
    /// `tileSize`, which MUST be [`CT_TILE_64X64`].
    pub tile_size: u16,
    /// `flags` (3 bits); 0x02 is `CODEC_MODE` (image mode).
    pub flags: u8,
    /// `cct` (2 bits), 1 is `COL_CONV_ICT`.
    pub cct: u8,
    /// `xft` (4 bits), 1 is `CLW_XFORM_DWT_53_A`.
    pub xft: u8,
    /// `et` (4 bits), the raw entropy code.
    pub et: u8,
    /// `qt` (2 bits), 1 is `SCALAR_QUANTIZATION`.
    pub qt: u8,
}

/// `TS_RFX_CODEC_QUANT` (2.2.2.1.5): one factor per sub-band, each 6 to 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)] // the ten names are the specification's field names
pub struct Quant {
    pub ll3: u8,
    pub lh3: u8,
    pub hl3: u8,
    pub hh3: u8,
    pub lh2: u8,
    pub hl2: u8,
    pub hh2: u8,
    pub lh1: u8,
    pub hl1: u8,
    pub hh1: u8,
}

impl Quant {
    /// Decode the five octets. The first field of each octet is its low nibble: the example in
    /// 4.2.3 packs `66 66 77 88 98` as LL3=6, LH3=6, HL3=6, HH3=6, LH2=7, HL2=7, HH2=8, LH1=8,
    /// HL1=8, HH1=9.
    fn parse(b: [u8; 5]) -> Result<Self, Error> {
        let n = [
            b[0] & 15,
            b[0] >> 4,
            b[1] & 15,
            b[1] >> 4,
            b[2] & 15,
            b[2] >> 4,
            b[3] & 15,
            b[3] >> 4,
            b[4] & 15,
            b[4] >> 4,
        ];
        if n.iter().any(|v| !(6..=15).contains(v)) {
            return Err(Error::Invalid(
                "RemoteFX quantization factor outside 6..=15",
            ));
        }
        Ok(Self {
            ll3: n[0],
            lh3: n[1],
            hl3: n[2],
            hh3: n[3],
            lh2: n[4],
            hl2: n[5],
            hh2: n[6],
            lh1: n[7],
            hl1: n[8],
            hh1: n[9],
        })
    }

    /// The factor of one sub-band.
    #[must_use]
    pub fn factor(&self, band: Band) -> u8 {
        match band {
            Band::Hl1 => self.hl1,
            Band::Lh1 => self.lh1,
            Band::Hh1 => self.hh1,
            Band::Hl2 => self.hl2,
            Band::Lh2 => self.lh2,
            Band::Hh2 => self.hh2,
            Band::Hl3 => self.hl3,
            Band::Lh3 => self.lh3,
            Band::Hh3 => self.hh3,
            Band::Ll3 => self.ll3,
        }
    }
}

/// The ten sub-bands, in the order the entropy decoder writes them (4.2.4.2, 3.1.8.1.6).
///
/// This is not the order of the fields of [`Quant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)] // the names are the specification's
pub enum Band {
    Hl1,
    Lh1,
    Hh1,
    Hl2,
    Lh2,
    Hh2,
    Hl3,
    Lh3,
    Hh3,
    Ll3,
}

impl Band {
    /// The bands in coefficient order.
    pub const ALL: [Band; 10] = [
        Band::Hl1,
        Band::Lh1,
        Band::Hh1,
        Band::Hl2,
        Band::Lh2,
        Band::Hh2,
        Band::Hl3,
        Band::Lh3,
        Band::Hh3,
        Band::Ll3,
    ];

    /// Offset of the band's first coefficient within the 4096 (4.2.4.2).
    #[must_use]
    pub fn offset(self) -> usize {
        match self {
            Band::Hl1 => 0,
            Band::Lh1 => 0x400,
            Band::Hh1 => 0x800,
            Band::Hl2 => 0xC00,
            Band::Lh2 => 0xD00,
            Band::Hh2 => 0xE00,
            Band::Hl3 => 0xF00,
            Band::Lh3 => 0xF40,
            Band::Hh3 => 0xF80,
            Band::Ll3 => 0xFC0,
        }
    }

    /// Side length of the (square) band: 32, 16 or 8.
    #[must_use]
    pub fn side(self) -> usize {
        match self {
            Band::Hl1 | Band::Lh1 | Band::Hh1 => 32,
            Band::Hl2 | Band::Lh2 | Band::Hh2 => 16,
            _ => 8,
        }
    }
}

/// One encode message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// `TS_RFX_SYNC`; the magic and version were checked.
    Sync,
    /// `TS_RFX_CODEC_VERSIONS`: `(codecId, version)` pairs.
    CodecVersions(Vec<(u8, u16)>),
    /// `TS_RFX_CHANNELS`.
    Channels(Vec<Channel>),
    /// `TS_RFX_CONTEXT`.
    Context(Context),
    /// `TS_RFX_FRAME_BEGIN`.
    FrameBegin {
        /// `frameIdx`.
        frame_idx: u32,
        /// `numRegions`, signed on the wire.
        num_regions: i16,
    },
    /// `TS_RFX_FRAME_END`.
    FrameEnd,
    /// `TS_RFX_REGION`.
    Region(Region),
    /// `TS_RFX_TILESET`.
    TileSet(TileSet<'a>),
}

/// `TS_RFX_REGION` (2.2.2.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// `regionFlags`, raw (bit 0 is `lrf`).
    pub region_flags: u8,
    /// The change rectangles. An empty list means the whole channel frame (the caller knows it).
    pub rects: Vec<Rect>,
    /// `numTilesets`, which MUST be 1.
    pub num_tilesets: u16,
}

/// `TS_RFX_TILESET` (2.2.2.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileSet<'a> {
    /// `properties` bit 0, `lt`.
    pub last: bool,
    /// The entropy algorithm of the tiles (the decoder uses this one, not the context's).
    pub entropy: Rlgr,
    /// `numQuant` tables.
    pub quants: Vec<Quant>,
    /// `tilesDataSize`: the octets of the tile blocks, checked against the message length.
    pub tiles_data_size: u32,
    /// The tiles; their blocks fill the rest of the message exactly.
    pub tiles: Vec<Tile<'a>>,
}

/// `TS_RFX_TILE` (2.2.2.3.4.1).
#[derive(Clone, PartialEq, Eq)]
pub struct Tile<'a> {
    /// `quantIdxY`.
    pub quant_idx_y: u8,
    /// `quantIdxCb`.
    pub quant_idx_cb: u8,
    /// `quantIdxCr`.
    pub quant_idx_cr: u8,
    /// `xIdx`: the tile column; the pixel x is `x_idx * 64`.
    pub x_idx: u16,
    /// `yIdx`: the tile row.
    pub y_idx: u16,
    /// `YData`.
    pub y_data: &'a [u8],
    /// `CbData`.
    pub cb_data: &'a [u8],
    /// `CrData`.
    pub cr_data: &'a [u8],
}

impl core::fmt::Debug for Tile<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tile")
            .field("x_idx", &self.x_idx)
            .field("y_idx", &self.y_idx)
            .field("y_len", &self.y_data.len())
            .field("cb_len", &self.cb_data.len())
            .field("cr_len", &self.cr_data.len())
            .finish_non_exhaustive()
    }
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    let s = b.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    let s = b.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u8_at(b: &[u8], at: usize) -> Result<u8, Error> {
    b.get(at).copied().ok_or(Error::Truncated)
}

/// Parse a whole buffer of encode messages (a sequence of blocks, nothing after the last).
///
/// # Errors
///
/// [`Error::Truncated`] when a block runs past the buffer, [`Error::Invalid`] for a field the
/// specification fixes and the octets contradict, [`Error::Unsupported`] for a block type this
/// crate does not decode (the capability blocks of 2.2.1).
pub fn parse_messages(buf: &[u8]) -> Result<Vec<Message<'_>>, Error> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let (m, used) = parse_message(&buf[at..])?;
        out.push(m);
        at += used;
    }
    Ok(out)
}

/// Parse the first block of `buf`; returns it and the octets it used (`blockLen`).
///
/// # Errors
///
/// As [`parse_messages`].
pub fn parse_message(buf: &[u8]) -> Result<(Message<'_>, usize), Error> {
    let block_type = u16_at(buf, 0)?;
    let block_len = usize::try_from(u32_at(buf, 2)?).map_err(|_| Error::Invalid("block length"))?;
    if block_len < BLOCK_HEADER_LEN {
        return Err(Error::Invalid("block shorter than its header"));
    }
    let block = buf.get(..block_len).ok_or(Error::Truncated)?;
    let msg = match block_type {
        WBT_SYNC => {
            if block_len != 12 {
                return Err(Error::Invalid("sync block length"));
            }
            if u32_at(block, 6)? != WF_MAGIC {
                return Err(Error::Invalid("sync magic"));
            }
            if u16_at(block, 10)? != WF_VERSION_1_0 {
                return Err(Error::Invalid("sync version"));
            }
            Message::Sync
        }
        WBT_CODEC_VERSIONS => parse_codec_versions(block)?,
        WBT_CHANNELS => parse_channels(block)?,
        WBT_CONTEXT => parse_context(block)?,
        WBT_FRAME_BEGIN => {
            check_codec_channel(block, 0x00)?;
            if block_len != 14 {
                return Err(Error::Invalid("frame begin block length"));
            }
            Message::FrameBegin {
                frame_idx: u32_at(block, 8)?,
                num_regions: i16::from_le_bytes(u16_at(block, 12)?.to_le_bytes()),
            }
        }
        WBT_FRAME_END => {
            check_codec_channel(block, 0x00)?;
            if block_len != CODEC_CHANNEL_LEN {
                return Err(Error::Invalid("frame end block length"));
            }
            Message::FrameEnd
        }
        WBT_REGION => parse_region(block)?,
        WBT_EXTENSION => parse_tileset(block)?,
        _ => return Err(Error::Unsupported("RemoteFX block type")),
    };
    Ok((msg, block_len))
}

/// Check `TS_RFX_CODEC_CHANNELT`: `codecId` 1 and the channel the block type requires.
fn check_codec_channel(block: &[u8], channel: u8) -> Result<(), Error> {
    if u8_at(block, 6)? != 0x01 {
        return Err(Error::Invalid("RemoteFX codec id"));
    }
    if u8_at(block, 7)? != channel {
        return Err(Error::Invalid("RemoteFX channel id"));
    }
    Ok(())
}

fn parse_codec_versions(block: &[u8]) -> Result<Message<'_>, Error> {
    let n = usize::from(u8_at(block, 6)?);
    if block.len() != 7 + 3 * n {
        return Err(Error::Invalid("codec versions block length"));
    }
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        v.push((u8_at(block, 7 + 3 * i)?, u16_at(block, 8 + 3 * i)?));
    }
    Ok(Message::CodecVersions(v))
}

fn parse_channels(block: &[u8]) -> Result<Message<'_>, Error> {
    let n = usize::from(u8_at(block, 6)?);
    if block.len() != 7 + 5 * n {
        return Err(Error::Invalid("channels block length"));
    }
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        let at = 7 + 5 * i;
        v.push(Channel {
            channel_id: u8_at(block, at)?,
            width: i16::from_le_bytes(u16_at(block, at + 1)?.to_le_bytes()),
            height: i16::from_le_bytes(u16_at(block, at + 3)?.to_le_bytes()),
        });
    }
    Ok(Message::Channels(v))
}

fn parse_context(block: &[u8]) -> Result<Message<'_>, Error> {
    check_codec_channel(block, 0xFF)?;
    if block.len() != 13 {
        return Err(Error::Invalid("context block length"));
    }
    let tile_size = u16_at(block, 9)?;
    if tile_size != CT_TILE_64X64 {
        return Err(Error::Invalid("context tile size"));
    }
    // The bit fields are packed from the least significant bit of the little-endian word; the
    // example in 4.2.2 (`28 a8`) decodes this way and not from the most significant bit.
    let p = u16_at(block, 11)?;
    Ok(Message::Context(Context {
        ctx_id: u8_at(block, 8)?,
        tile_size,
        flags: (p & 7) as u8,
        cct: ((p >> 3) & 3) as u8,
        xft: ((p >> 5) & 15) as u8,
        et: ((p >> 9) & 15) as u8,
        qt: ((p >> 13) & 3) as u8,
    }))
}

fn parse_region(block: &[u8]) -> Result<Message<'_>, Error> {
    check_codec_channel(block, 0x00)?;
    let region_flags = u8_at(block, 8)?;
    let n = usize::from(u16_at(block, 9)?);
    if block.len() != 11 + 8 * n + 4 {
        return Err(Error::Invalid("region block length"));
    }
    let mut rects = Vec::with_capacity(n);
    for i in 0..n {
        let at = 11 + 8 * i;
        rects.push(Rect {
            x: u16_at(block, at)?,
            y: u16_at(block, at + 2)?,
            width: u16_at(block, at + 4)?,
            height: u16_at(block, at + 6)?,
        });
    }
    let tail = 11 + 8 * n;
    if u16_at(block, tail)? != CBT_REGION {
        return Err(Error::Invalid("region type"));
    }
    let num_tilesets = u16_at(block, tail + 2)?;
    if num_tilesets != 1 {
        return Err(Error::Invalid("region tileset count"));
    }
    Ok(Message::Region(Region {
        region_flags,
        rects,
        num_tilesets,
    }))
}

fn parse_tileset(block: &[u8]) -> Result<Message<'_>, Error> {
    check_codec_channel(block, 0x00)?;
    if u16_at(block, 8)? != CBT_TILESET {
        return Err(Error::Invalid("tileset subtype"));
    }
    // idx (10..12) is ignored by the decoder.
    let p = u16_at(block, 12)?;
    let last = p & 1 == 1;
    let entropy = Rlgr::from_et(((p >> 10) & 15) as u8)?;
    let num_quant = usize::from(u8_at(block, 14)?);
    // tileSize (15) SHOULD be ignored.
    let num_tiles = usize::from(u16_at(block, 16)?);
    let tiles_data_size = u32_at(block, 18)?;
    let mut at = 22;
    let mut quants = Vec::with_capacity(num_quant);
    for _ in 0..num_quant {
        let q: [u8; 5] = block
            .get(at..at + 5)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_| Error::Truncated)?;
        quants.push(Quant::parse(q)?);
        at += 5;
    }
    if usize::try_from(tiles_data_size).ok() != Some(block.len() - at) {
        return Err(Error::Invalid("tilesDataSize does not match the tiles"));
    }
    // Every tile is at least a header, so the count is bounded by the octets present.
    let mut tiles = Vec::with_capacity(num_tiles.min((block.len() - at) / TILE_HEADER_LEN));
    for _ in 0..num_tiles {
        let (tile, used) = parse_tile(&block[at..], num_quant)?;
        tiles.push(tile);
        at += used;
    }
    if at != block.len() {
        return Err(Error::Invalid("octets after the last tile"));
    }
    Ok(Message::TileSet(TileSet {
        last,
        entropy,
        quants,
        tiles_data_size,
        tiles,
    }))
}

fn parse_tile(buf: &[u8], num_quant: usize) -> Result<(Tile<'_>, usize), Error> {
    if u16_at(buf, 0)? != CBT_TILE {
        return Err(Error::Invalid("tile block type"));
    }
    let block_len = usize::try_from(u32_at(buf, 2)?).map_err(|_| Error::Invalid("tile length"))?;
    let block = buf.get(..block_len).ok_or(Error::Truncated)?;
    let (qy, qcb, qcr) = (u8_at(block, 6)?, u8_at(block, 7)?, u8_at(block, 8)?);
    if [qy, qcb, qcr].iter().any(|&q| usize::from(q) >= num_quant) {
        return Err(Error::Invalid("tile quantization index"));
    }
    let lens = [
        usize::from(u16_at(block, 13)?),
        usize::from(u16_at(block, 15)?),
        usize::from(u16_at(block, 17)?),
    ];
    if block_len != TILE_HEADER_LEN + lens[0] + lens[1] + lens[2] {
        return Err(Error::Invalid("tile length does not match its components"));
    }
    let y_end = TILE_HEADER_LEN + lens[0];
    let cb_end = y_end + lens[1];
    Ok((
        Tile {
            quant_idx_y: qy,
            quant_idx_cb: qcb,
            quant_idx_cr: qcr,
            x_idx: u16_at(block, 9)?,
            y_idx: u16_at(block, 11)?,
            y_data: &block[TILE_HEADER_LEN..y_end],
            cb_data: &block[y_end..cb_end],
            cr_data: &block[cb_end..],
        },
        block_len,
    ))
}

// ---------------------------------------------------------------------------------------------
// RLGR (3.1.8.1.7.3.1)

const KPMAX: i32 = 80;
const LSGR: i32 = 3;
const UP_GR: i32 = 4;
const DN_GR: i32 = 6;
const UQ_GR: i32 = 3;
const DQ_GR: i32 = 3;
/// Largest Golomb-Rice magnitude accepted: a coefficient must fit 16 bits, so `2 * magnitude`
/// stays well inside this.
const MAX_GR: u64 = 0x1_FFFF;

/// Bits are taken most significant first within each octet (3.1.8.1.7.3.1, `GetBits`).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn bit(&mut self) -> Result<u32, Error> {
        let byte = *self.data.get(self.pos >> 3).ok_or(Error::Truncated)?;
        let b = (byte >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(u32::from(b))
    }

    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        if n > 32 {
            return Err(Error::Invalid("RLGR bit count"));
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }
}

/// `UpdateParam`: add, clamp to `0..=KPMAX`, return the parameter shifted right by `LSGR`.
fn update_param(param: &mut i32, delta: i32) -> i32 {
    *param = param.saturating_add(delta).clamp(0, KPMAX);
    *param >> LSGR
}

/// `GetIntFrom2MagSign`: the coded value is `2 * magnitude - sign`.
fn int_from_2mag_sign(v: u32) -> i32 {
    let m = i32::try_from(v.div_ceil(2)).unwrap_or(i32::MAX);
    if v & 1 == 1 { -m } else { m }
}

/// `GetGRCode`. The pseudo-code's `kpr` is `krp`.
///
/// The unary prefix has no bound of its own in the pseudo-code and `kr` can be 0 (so a magnitude
/// of `vk` is legal for any `vk`); it is bounded here only by the input length (every one is a
/// bit that has to be present) and by `MAX_GR` on the resulting magnitude.
fn gr_code(bits: &mut BitReader<'_>, krp: &mut i32, kr: &mut i32) -> Result<u32, Error> {
    let mut vk: u32 = 0;
    while bits.bit()? == 1 {
        vk = vk.saturating_add(1);
    }
    let width = u32::try_from(*kr).map_err(|_| Error::Invalid("RLGR parameter"))?;
    let mag = (u64::from(vk) << width) | u64::from(bits.bits(width)?);
    if vk == 0 {
        *kr = update_param(krp, -2);
    } else if vk != 1 {
        *kr = update_param(krp, i32::try_from(vk).unwrap_or(i32::MAX));
    }
    if mag > MAX_GR {
        return Err(Error::Invalid("RLGR magnitude out of range"));
    }
    u32::try_from(mag).map_err(|_| Error::Invalid("RLGR magnitude out of range"))
}

/// The output cursor: `WriteValue` and `WriteZeroes`, which stop at the end rather than overrun.
struct Sink<'a> {
    out: &'a mut [i16],
    pos: usize,
}

impl Sink<'_> {
    fn full(&self) -> bool {
        self.pos >= self.out.len()
    }

    fn zeros(&mut self, n: usize) {
        let end = self.pos.saturating_add(n).min(self.out.len());
        self.out[self.pos..end].fill(0);
        self.pos = end;
    }

    fn value(&mut self, v: i32) -> Result<(), Error> {
        if self.full() {
            return Ok(());
        }
        self.out[self.pos] = i16::try_from(v).map_err(|_| Error::Invalid("RLGR coefficient"))?;
        self.pos += 1;
        Ok(())
    }
}

/// Decode `out.len()` coefficients from an RLGR1 or RLGR3 stream.
///
/// A zero run or a value pair that reaches past `out.len()` is cut at the end (the pseudo-code
/// checks `termsToDecode` the same way). Octets left in `data` after the last coefficient are
/// ignored.
///
/// # Errors
///
/// [`Error::Truncated`] when `data` ends before `out` is full; [`Error::Invalid`] for a code that
/// would give a coefficient outside 16 bits.
pub fn rlgr_decode(mode: Rlgr, data: &[u8], out: &mut [i16]) -> Result<(), Error> {
    let mut bits = BitReader { data, pos: 0 };
    let mut sink = Sink { out, pos: 0 };
    let mut k: i32 = 1;
    let mut kp: i32 = k << LSGR;
    let mut kr: i32 = 1;
    let mut krp: i32 = kr << LSGR;
    while !sink.full() {
        if k != 0 {
            // Run-length mode.
            while bits.bit()? == 0 {
                sink.zeros(1usize << k);
                k = update_param(&mut kp, UP_GR);
                if sink.full() {
                    return Ok(());
                }
            }
            let run = bits.bits(u32::try_from(k).map_err(|_| Error::Invalid("RLGR parameter"))?)?;
            sink.zeros(run as usize);
            if sink.full() {
                return Ok(());
            }
            let sign = bits.bit()?;
            let mag = i32::try_from(gr_code(&mut bits, &mut krp, &mut kr)? + 1)
                .map_err(|_| Error::Invalid("RLGR magnitude out of range"))?;
            sink.value(if sign == 1 { -mag } else { mag })?;
            k = update_param(&mut kp, -DN_GR);
        } else {
            // Golomb-Rice mode.
            let mag = gr_code(&mut bits, &mut krp, &mut kr)?;
            match mode {
                Rlgr::Rlgr1 => {
                    if mag == 0 {
                        sink.value(0)?;
                        k = update_param(&mut kp, UQ_GR);
                    } else {
                        sink.value(int_from_2mag_sign(mag))?;
                        k = update_param(&mut kp, -DQ_GR);
                    }
                }
                Rlgr::Rlgr3 => {
                    // `GetMinBits` is the bit length of `mag` (the number of bits needed to
                    // represent it): the comment in the pseudo-code says ceil(log2), which would
                    // read no bit for 1 and one bit for 2; the example data decodes only with the
                    // bit length.
                    let n_idx = u32::BITS - mag.leading_zeros();
                    let val1 = bits.bits(n_idx)?;
                    let val2 = mag
                        .checked_sub(val1)
                        .ok_or(Error::Invalid("RLGR3 pair larger than its sum"))?;
                    if val1 != 0 && val2 != 0 {
                        k = update_param(&mut kp, -2 * DQ_GR);
                    } else if val1 == 0 && val2 == 0 {
                        k = update_param(&mut kp, 2 * UQ_GR);
                    }
                    sink.value(int_from_2mag_sign(val1))?;
                    sink.value(int_from_2mag_sign(val2))?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sub-band reconstruction and dequantisation (3.1.8.2.2, 3.1.8.2.3)

/// Entropy-decode one tile component and bring it to the dequantised sub-bands.
///
/// The 4096 coefficients are RLGR-decoded; the last 64 (LL3) are differentially decoded (each is
/// added to the one before it); then every coefficient of a band is shifted left by the band's
/// quantisation factor minus one. The result is in 11.5 fixed point (the format of the 4.2.4.3
/// dumps for RDP 7.1/8.0; the 12.4 format of RDP 8.1 is not produced) and keeps the band layout of
/// [`Band::offset`].
///
/// A coefficient that would not fit 32 bits after the shift is saturated to `i32::MIN` or
/// `i32::MAX` (a crafted stream can reach this; a conforming encoder cannot).
///
/// # Errors
///
/// [`Error::Invalid`] when a factor of `quant` is outside 6..=15 (the fields are public, so a
/// `Quant` built by hand can hold any octet); otherwise as [`rlgr_decode`].
pub fn decode_subbands(mode: Rlgr, data: &[u8], quant: &Quant) -> Result<Vec<i32>, Error> {
    if Band::ALL
        .iter()
        .any(|&b| !(6..=15).contains(&quant.factor(b)))
    {
        return Err(Error::Invalid(
            "RemoteFX quantization factor outside 6..=15",
        ));
    }
    let mut c = vec![0i16; TILE_COEFFS];
    rlgr_decode(mode, data, &mut c)?;
    let mut out: Vec<i32> = c.iter().map(|&v| i32::from(v)).collect();
    let ll3 = Band::Ll3.offset();
    for i in ll3 + 1..TILE_COEFFS {
        out[i] = out[i].saturating_add(out[i - 1]);
    }
    for band in Band::ALL {
        let shift = u32::from(quant.factor(band)).saturating_sub(1);
        let start = band.offset();
        for v in &mut out[start..start + band.side() * band.side()] {
            *v = sat32(i64::from(*v) << shift);
        }
    }
    Ok(out)
}

/// The three dequantised planes of one tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileSubbands {
    /// Pixel x of the tile's left edge (`xIdx * 64`).
    pub x: u32,
    /// Pixel y of the tile's top edge (`yIdx * 64`).
    pub y: u32,
    /// Y, Cb and Cr, each 4096 values in the band layout of [`Band::offset`].
    pub planes: [Vec<i32>; 3],
}

/// Decode the three components of `tile` to dequantised sub-bands.
///
/// # Errors
///
/// [`Error::Invalid`] when a quantisation index is not in `tileset.quants`, otherwise as
/// [`rlgr_decode`].
pub fn decode_tile_subbands(tileset: &TileSet<'_>, tile: &Tile<'_>) -> Result<TileSubbands, Error> {
    let q = |i: u8| {
        tileset
            .quants
            .get(usize::from(i))
            .ok_or(Error::Invalid("tile quantization index"))
    };
    Ok(TileSubbands {
        x: u32::from(tile.x_idx) * 64,
        y: u32::from(tile.y_idx) * 64,
        planes: [
            decode_subbands(tileset.entropy, tile.y_data, q(tile.quant_idx_y)?)?,
            decode_subbands(tileset.entropy, tile.cb_data, q(tile.quant_idx_cb)?)?,
            decode_subbands(tileset.entropy, tile.cr_data, q(tile.quant_idx_cr)?)?,
        ],
    })
}

// ---------------------------------------------------------------------------
// Inverse DWT (3.1.8.2.4)

/// Halve towards zero (C integer division by two).
const fn half_toward_zero(x: i64) -> i64 {
    x / 2
}

/// Narrow to 32 bits, saturating. The transform works in 64 bits and stores through this, so a
/// crafted input gives a defined (saturated) value instead of an overflow.
fn sat32(x: i64) -> i32 {
    i32::try_from(x.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

/// Which rounding the odd-sample halving takes; see `idwt_1d`.
#[derive(Clone, Copy)]
enum Pass {
    /// Row pass: `trunc((a + b) / 2)`.
    Horizontal,
    /// Column pass: `trunc(a / 2) + trunc(b / 2)`.
    Vertical,
}

/// One inverse 5/3 lifting pass over `n` low and `n` high samples, giving `2 * n` samples.
///
/// The even step is Figure 14a exactly (`L[n] - floor((H[n-1] + H[n] + 1) / 2)`, the ends mirrored).
/// The odd step is Figure 14b, `2 * H[n] + (X[2n] + X[2n+2]) / 2`, but the figure's floor does NOT
/// reproduce the specification's own dumps: every value of the 4.2.4.3 dumps (`L2`, `H2`, `LL2`,
/// `L1`, `H1`, `LL1`, `L0`, `H0`, `LL0`) is matched only when the halving truncates towards zero,
/// and, in the row pass, of the sum, in the column pass of each operand (they differ when the two
/// even neighbours have opposite signs or both are odd negative). Both rules were found by fitting
/// the dumps and are pinned by tests; interoperability with an implementation that floors is unverified.
fn idwt_1d(low: &[i32], high: &[i32], out: &mut [i32], pass: Pass) {
    let n = low.len();
    for k in 0..n {
        let prev = i64::from(if k == 0 { high[0] } else { high[k - 1] });
        out[2 * k] = sat32(i64::from(low[k]) - ((prev + i64::from(high[k]) + 1) >> 1));
    }
    for k in 0..n {
        let a = i64::from(out[2 * k]);
        let b = if k + 1 < n {
            i64::from(out[2 * k + 2])
        } else {
            a
        };
        let half = match pass {
            Pass::Horizontal => half_toward_zero(a + b),
            Pass::Vertical => half_toward_zero(a) + half_toward_zero(b),
        };
        out[2 * k + 1] = sat32(2 * i64::from(high[k]) + half);
    }
}

/// One level of the inverse DWT: four `n * n` bands to one `2n * 2n` plane.
///
/// `LL` and `HL` are combined horizontally into `L`, `LH` and `HH` into `H`, then `L` and `H`
/// vertically (the order of 4.2.4.3.1.5 to 4.2.4.3.1.7).
fn idwt_level(ll: &[i32], hl: &[i32], lh: &[i32], hh: &[i32], n: usize) -> Vec<i32> {
    let w = 2 * n;
    let mut l = vec![0i32; w * n];
    let mut h = vec![0i32; w * n];
    for r in 0..n {
        idwt_1d(
            &ll[r * n..(r + 1) * n],
            &hl[r * n..(r + 1) * n],
            &mut l[r * w..(r + 1) * w],
            Pass::Horizontal,
        );
        idwt_1d(
            &lh[r * n..(r + 1) * n],
            &hh[r * n..(r + 1) * n],
            &mut h[r * w..(r + 1) * w],
            Pass::Horizontal,
        );
    }
    let mut out = vec![0i32; w * w];
    let mut lc = vec![0i32; n];
    let mut hc = vec![0i32; n];
    let mut oc = vec![0i32; w];
    for c in 0..w {
        for r in 0..n {
            lc[r] = l[r * w + c];
            hc[r] = h[r * w + c];
        }
        idwt_1d(&lc, &hc, &mut oc, Pass::Vertical);
        for r in 0..w {
            out[r * w + c] = oc[r];
        }
    }
    out
}

fn band_slice(bands: &[i32], b: Band) -> &[i32] {
    &bands[b.offset()..b.offset() + b.side() * b.side()]
}

/// The inverse DWT down to `LL2` (16 x 16, row-major) or `LL1` (32 x 32), see [`inverse_dwt`].
fn inverse_dwt_to(bands: &[i32], levels: usize) -> Vec<i32> {
    assert_eq!(bands.len(), TILE_COEFFS);
    let s = |b| band_slice(bands, b);
    let mut ll = idwt_level(s(Band::Ll3), s(Band::Hl3), s(Band::Lh3), s(Band::Hh3), 8);
    if levels >= 2 {
        ll = idwt_level(&ll, s(Band::Hl2), s(Band::Lh2), s(Band::Hh2), 16);
    }
    if levels >= 3 {
        ll = idwt_level(&ll, s(Band::Hl1), s(Band::Lh1), s(Band::Hh1), 32);
    }
    ll
}

/// The level-3 inverse DWT: `LL3`, `HL3`, `LH3` and `HH3` (8 x 8 each, dequantised, in the layout of
/// [`Band::offset`]) to the 16 x 16 `LL2` of 4.2.4.3.1.7, row-major.
///
/// # Panics
///
/// When `bands` is not 4096 long.
#[must_use]
pub fn inverse_dwt_ll2(bands: &[i32]) -> Vec<i32> {
    inverse_dwt_to(bands, 1)
}

/// The levels 3 and 2 of the inverse DWT: the 32 x 32 `LL1` of 4.2.4.3.2.7, row-major.
///
/// # Panics
///
/// When `bands` is not 4096 long.
#[must_use]
pub fn inverse_dwt_ll1(bands: &[i32]) -> Vec<i32> {
    inverse_dwt_to(bands, 2)
}

/// The three-level inverse DWT of one dequantised component (11.5 fixed point, the layout of
/// [`Band::offset`]) to the 64 x 64 plane, row-major, still level-shifted (4.2.4.3.3.7).
///
/// Verified against every value of the 4.2.4.3 dumps of the Y component; see `idwt_1d` for the
/// rounding the dumps require.
///
/// # Panics
///
/// When `bands` is not 4096 long.
#[must_use]
pub fn inverse_dwt(bands: &[i32]) -> Vec<i32> {
    inverse_dwt_to(bands, 3)
}

// ---------------------------------------------------------------------------
// Reduce-Extrapolate inverse DWT (MS-RDPEGFX 3.2.8.1.2.2, 3.3.8.2.2)

/// Side of a Reduce-Extrapolate band: the low-pass count at each level is 9, 17 and 33, the high-pass
/// count one less (8, 16 and 32, the last one a zero that is not coded: 31 coded values).
const RE_LL3: usize = 9;

/// Coefficient counts of the ten bands of a Reduce-Extrapolate tile component, in coefficient order
/// (HL1, LH1, HH1, HL2, LH2, HH2, HL3, LH3, HH3, LL3), from Figure 3 of MS-RDPEGFX.
pub const RE_BAND_LENS: [usize; 10] = [1023, 1023, 961, 272, 272, 256, 72, 72, 64, 81];

/// One inverse 5/3 lifting pass over `nl` low samples and `nl - 1` high samples, giving `2 * nl - 1`.
///
/// `high` may be shorter than `nl - 1`; the missing trailing samples read as zero (the level-1 pass
/// adds a zero as the 32nd high sample, 3.3.8.2.2). The ends are mirrored: `H[-1]` is `H[0]` and
/// `H[nl - 1]` is `H[nl - 2]`. The rounding is that of [`idwt_1d`] (the fit to the dumps of
/// MS-RDPRFX 4.2.4.3; no Reduce-Extrapolate vector exists, so it is carried over unverified).
fn idwt_1d_re(low: &[i32], high: &[i32], out: &mut [i32], pass: Pass) {
    let n = low.len();
    let h = |i: usize| i64::from(high.get(i).copied().unwrap_or(0));
    for k in 0..n {
        let prev = if k == 0 { h(0) } else { h(k - 1) };
        let next = if k + 1 < n { h(k) } else { h(n - 2) };
        out[2 * k] = sat32(i64::from(low[k]) - ((prev + next + 1) >> 1));
    }
    for k in 0..n - 1 {
        let a = i64::from(out[2 * k]);
        let b = i64::from(out[2 * k + 2]);
        let half = match pass {
            Pass::Horizontal => half_toward_zero(a + b),
            Pass::Vertical => half_toward_zero(a) + half_toward_zero(b),
        };
        out[2 * k + 1] = sat32(2 * h(k) + half);
    }
}

/// One Reduce-Extrapolate level: an `n x n` low band, `hl` (`n` rows of `n - 1`), `lh` (`n - 1` rows
/// of `n`) and `hh` (`n - 1` square) to a square plane of `2 * n - 1` samples, or, with `drop_last`
/// (level 1, whose high bands hold `n - 2`), of `2 * n - 2`: the 65th sample is dropped.
fn idwt_level_re(
    ll: &[i32],
    hl: &[i32],
    lh: &[i32],
    hh: &[i32],
    n: usize,
    hn: usize,
    drop_last: bool,
) -> Vec<i32> {
    let full = 2 * n - 1;
    let w = if drop_last { full - 1 } else { full };
    // Horizontal: LL|HL rows (n of them) and LH|HH rows (n - 1 of them, `hn` stored).
    let mut l = vec![0i32; n * full];
    let mut hrows = vec![0i32; hn * full];
    for r in 0..n {
        idwt_1d_re(
            &ll[r * n..(r + 1) * n],
            &hl[r * hn..(r + 1) * hn],
            &mut l[r * full..(r + 1) * full],
            Pass::Horizontal,
        );
    }
    for r in 0..hn {
        idwt_1d_re(
            &lh[r * n..(r + 1) * n],
            &hh[r * hn..(r + 1) * hn],
            &mut hrows[r * full..(r + 1) * full],
            Pass::Horizontal,
        );
    }
    // Vertical, the columns that are kept.
    let mut out = vec![0i32; w * w];
    let mut lc = vec![0i32; n];
    let mut hc = vec![0i32; hn];
    let mut oc = vec![0i32; full];
    for c in 0..w {
        for (r, v) in lc.iter_mut().enumerate() {
            *v = l[r * full + c];
        }
        for (r, v) in hc.iter_mut().enumerate() {
            *v = hrows[r * full + c];
        }
        idwt_1d_re(&lc, &hc, &mut oc, Pass::Vertical);
        for r in 0..w {
            out[r * w + c] = oc[r];
        }
    }
    out
}

/// The three-level inverse DWT of one dequantised Reduce-Extrapolate component to the 64 x 64 plane,
/// row-major (still level-shifted).
///
/// `bands` is 4096 values in the coefficient order of [`RE_BAND_LENS`]; HL bands are stored with
/// `n` rows of `n - 1` columns (horizontal high pass, Figure 3 of MS-RDPEGFX), LH bands with `n - 1`
/// rows of `n`. Levels 3 and 2 take `N` low and `N - 1` high samples (9 + 8, 17 + 16) and give
/// `2N - 1`; level 1 takes 33 low and 31 high, appends a zero as the 32nd high sample, and drops the
/// 65th result (3.3.8.2.2).
///
/// What the text fixes: the sample counts, the zero, the dropped sample and mirroring at the ends.
/// What it does not: the lifting equations are Figure 14 of MS-RDPRFX and the rounding is the fit
/// documented on `idwt_1d`, carried over here without a Reduce-Extrapolate vector to check it.
///
/// # Panics
///
/// When `bands` is not 4096 long.
#[must_use]
pub fn inverse_dwt_reduce_extrapolate(bands: &[i32]) -> Vec<i32> {
    assert_eq!(bands.len(), TILE_COEFFS);
    let mut at = 0;
    let mut take = |len: usize| {
        let s = &bands[at..at + len];
        at += len;
        s
    };
    let hl1 = take(RE_BAND_LENS[0]);
    let lh1 = take(RE_BAND_LENS[1]);
    let hh1 = take(RE_BAND_LENS[2]);
    let hl2 = take(RE_BAND_LENS[3]);
    let lh2 = take(RE_BAND_LENS[4]);
    let hh2 = take(RE_BAND_LENS[5]);
    let hl3 = take(RE_BAND_LENS[6]);
    let lh3 = take(RE_BAND_LENS[7]);
    let hh3 = take(RE_BAND_LENS[8]);
    let ll3 = take(RE_BAND_LENS[9]);
    let l2 = idwt_level_re(ll3, hl3, lh3, hh3, RE_LL3, 8, false);
    let l1 = idwt_level_re(&l2, hl2, lh2, hh2, 17, 16, false);
    idwt_level_re(&l1, hl1, lh1, hh1, 33, 31, true)
}

/// One forward 5/3 lifting pass of the Reduce-Extrapolate method over an odd number `2 * nl - 1` of
/// samples, giving `nl` low and `high.len()` (at most `nl - 1`) high samples: the inverse of
/// [`idwt_1d_re`], with the same mirroring. A high sample that is not stored is taken as zero, which
/// at level 1 is the 32nd one: the 65th input makes it zero (3.2.8.1.2.2) and it is not sent.
fn fdwt_1d_re(x: &[i32], low: &mut [i32], high: &mut [i32], pass: Pass) {
    let n = low.len();
    for (k, out) in high.iter_mut().enumerate() {
        let a = i64::from(x[2 * k]);
        let b = i64::from(x[2 * k + 2]);
        let half = match pass {
            Pass::Horizontal => half_toward_zero(a + b),
            Pass::Vertical => half_toward_zero(a) + half_toward_zero(b),
        };
        *out = sat32((i64::from(x[2 * k + 1]) - half) >> 1);
    }
    let h = |i: usize| i64::from(high.get(i).copied().unwrap_or(0));
    for k in 0..n {
        let prev = if k == 0 { h(0) } else { h(k - 1) };
        let next = if k + 1 < n { h(k) } else { h(n - 2) };
        low[k] = sat32(i64::from(x[2 * k]) + ((prev + next + 1) >> 1));
    }
}

/// Fill `line`, of `2 * nl - 1` samples, from the `w` given ones: at level 1 (`w` = 64) the 65th is
/// extrapolated from the last two, `2 * x[63] - x[62]` (3.2.8.1.2.2).
fn extrapolate(line: &mut [i32], w: usize) {
    if line.len() > w {
        line[w] = sat32(2 * i64::from(line[w - 1]) - i64::from(line[w - 2]));
    }
}

/// One Reduce-Extrapolate level of the forward DWT: a `w x w` plane to `(ll, hl, lh, hh)`, with `n` low
/// and `hn` high samples in each direction (33 and 31, 17 and 16, 9 and 8). Columns first, then rows.
#[allow(clippy::many_single_char_names)]
fn fdwt_level_re(x: &[i32], w: usize, n: usize, hn: usize) -> [Vec<i32>; 4] {
    let mut l = vec![0i32; n * w];
    let mut h = vec![0i32; hn * w];
    let mut line = vec![0i32; 2 * n - 1];
    let mut lc = vec![0i32; n];
    let mut hc = vec![0i32; hn];
    for c in 0..w {
        for r in 0..w {
            line[r] = x[r * w + c];
        }
        extrapolate(&mut line, w);
        fdwt_1d_re(&line, &mut lc, &mut hc, Pass::Vertical);
        for r in 0..n {
            l[r * w + c] = lc[r];
        }
        for r in 0..hn {
            h[r * w + c] = hc[r];
        }
    }
    let mut ll = vec![0i32; n * n];
    let mut hl = vec![0i32; n * hn];
    let mut lh = vec![0i32; hn * n];
    let mut hh = vec![0i32; hn * hn];
    for r in 0..n {
        line[..w].copy_from_slice(&l[r * w..(r + 1) * w]);
        extrapolate(&mut line, w);
        fdwt_1d_re(
            &line,
            &mut ll[r * n..(r + 1) * n],
            &mut hl[r * hn..(r + 1) * hn],
            Pass::Horizontal,
        );
    }
    for r in 0..hn {
        line[..w].copy_from_slice(&h[r * w..(r + 1) * w]);
        extrapolate(&mut line, w);
        fdwt_1d_re(
            &line,
            &mut lh[r * n..(r + 1) * n],
            &mut hh[r * hn..(r + 1) * hn],
            Pass::Horizontal,
        );
    }
    [ll, hl, lh, hh]
}

/// The three-level forward Reduce-Extrapolate DWT (MS-RDPEGFX 3.2.8.1.2.2) of one 64 x 64 plane (11.5
/// fixed point, row-major, level-shifted) to the 4096 sub-band values in the coefficient order of
/// [`RE_BAND_LENS`]; the counterpart of [`inverse_dwt_reduce_extrapolate`].
///
/// What the text fixes: the 65th input `2 * x[63] - x[62]`, its mirroring, the sample counts (33 + 31,
/// 17 + 16, 9 + 8), the dropped zero and the band sizes. What it does not: the rounding is the one of
/// [`forward_dwt`], and no specification vector exists, so this is only checked against the inverse of
/// this crate and against planes whose bands can be derived by hand.
///
/// # Errors
///
/// [`Error::Invalid`] when `plane` is not 4096 long.
pub fn forward_dwt_reduce_extrapolate(plane: &[i32]) -> Result<Vec<i32>, Error> {
    if plane.len() != TILE_COEFFS {
        return Err(Error::Invalid("RemoteFX plane is not 4096 samples"));
    }
    let [ll1, hl1, lh1, hh1] = fdwt_level_re(plane, 64, 33, 31);
    let [ll2, hl2, lh2, hh2] = fdwt_level_re(&ll1, 33, 17, 16);
    let [ll3, hl3, lh3, hh3] = fdwt_level_re(&ll2, 17, RE_LL3, 8);
    let mut out = Vec::with_capacity(TILE_COEFFS);
    for band in [hl1, lh1, hh1, hl2, lh2, hh2, hl3, lh3, hh3, ll3] {
        out.extend(band);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Colour conversion (3.1.8.2.5) and tiles

/// Fixed-point scale (bits) of the colour matrix constants.
const COLOR_SHIFT: u32 = 16;

/// Convert one sample from the three reconstructed planes (11.5 fixed point; Y level-shifted down by
/// 128) to `0x00RRGGBB`.
///
/// The matrix is Figure 15: `R = Y + 1.402525 Cr`, `G = Y - 0.343730 Cb - 0.714401 Cr`,
/// `B = Y + 1.769905 Cb + 0.000013 Cr`, after the Y plane is shifted up by 128; the constants are
/// held in 16-bit fixed point and the result is rounded to nearest and clamped to 0..=255.
///
/// NOT exact against the dump of 4.2.4.4: 3439 of its 4096 pixels match and the rest differ by one
/// in a single channel (a pixel count and a bound pinned by a test). No integer scale, offset or
/// rounding of the planes reproduces the dump (fixed-point scales 6 to 20 bits, plane
/// quantisation, per-term rounding were tried), so the dump was probably made from planes with
/// more precision than the 11.5 dumps; nothing in the specification says which.
#[must_use]
pub fn ycbcr_to_xrgb(y: i32, cb: i32, cr: i32) -> u32 {
    const R_CR: i64 = 91_916; // 1.402525 * 2^16
    const G_CB: i64 = 22_527; // 0.343730 * 2^16
    const G_CR: i64 = 46_819; // 0.714401 * 2^16
    const B_CB: i64 = 115_992; // 1.769905 * 2^16
    const B_CR: i64 = 1; // 0.000013 * 2^16
    let yy = (i64::from(y) + 128 * 32) << COLOR_SHIFT;
    let (cb, cr) = (i64::from(cb), i64::from(cr));
    let round = 1i64 << (COLOR_SHIFT + 4);
    let shift = COLOR_SHIFT + 5;
    let ch = |v: i64| u32::try_from(((v + round) >> shift).clamp(0, 255)).unwrap_or(0);
    let r = ch(yy + R_CR * cr);
    let g = ch(yy - G_CB * cb - G_CR * cr);
    let b = ch(yy + B_CB * cb + B_CR * cr);
    (r << 16) | (g << 8) | b
}

/// A decoded 64 x 64 tile at a pixel position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTile {
    /// Pixel x of the tile's left edge (`xIdx * 64`).
    pub x: u32,
    /// Pixel y of the tile's top edge (`yIdx * 64`).
    pub y: u32,
    /// 4096 pixels, row-major, each `0x00RRGGBB`.
    pub pixels: Vec<u32>,
}

/// Decode one tile: entropy decode, dequantise, inverse DWT of the three components, colour
/// conversion. Region clipping (3.1.8.2.6) is the caller's.
///
/// # Errors
///
/// As [`decode_tile_subbands`].
pub fn decode_tile(tileset: &TileSet<'_>, tile: &Tile<'_>) -> Result<DecodedTile, Error> {
    let sb = decode_tile_subbands(tileset, tile)?;
    let y = inverse_dwt(&sb.planes[0]);
    let cb = inverse_dwt(&sb.planes[1]);
    let cr = inverse_dwt(&sb.planes[2]);
    let pixels = (0..TILE_COEFFS)
        .map(|i| ycbcr_to_xrgb(y[i], cb[i], cr[i]))
        .collect();
    Ok(DecodedTile {
        x: sb.x,
        y: sb.y,
        pixels,
    })
}

/// The number of tiles [`decode_tileset`] accepts: 8192, one 7680 x 4320 frame (120 x 68 tiles
/// is 8160), which decodes to 128 MiB of pixels.
pub const DEFAULT_MAX_TILES: usize = 8192;

/// Decode every tile of a tileset, in order, refusing more than [`DEFAULT_MAX_TILES`].
///
/// `numTiles` is a 16-bit field and a tile can be as small as 31 octets while it decodes to
/// 16 KiB of pixels, so an unbounded decode amplifies a small message about 500 times. A caller
/// that must bound its memory tighter than this, or that wants to hand the tiles on one at a time,
/// uses [`decode_tileset_with_limit`] or [`decode_tileset_iter`]; the cap is the caller's
/// obligation to choose for its own surface (it also knows how many tiles its frame can hold).
///
/// # Errors
///
/// [`Error::Invalid`] when the tileset holds more than [`DEFAULT_MAX_TILES`] tiles; otherwise as
/// [`decode_tile`].
pub fn decode_tileset(tileset: &TileSet<'_>) -> Result<Vec<DecodedTile>, Error> {
    decode_tileset_with_limit(tileset, DEFAULT_MAX_TILES)
}

/// As [`decode_tileset`] with the tile cap given by the caller.
///
/// # Errors
///
/// [`Error::Invalid`] when the tileset holds more than `max_tiles` tiles (checked before any tile
/// is decoded); otherwise as [`decode_tile`].
pub fn decode_tileset_with_limit(
    tileset: &TileSet<'_>,
    max_tiles: usize,
) -> Result<Vec<DecodedTile>, Error> {
    if tileset.tiles.len() > max_tiles {
        return Err(Error::Invalid("tileset has more tiles than the limit"));
    }
    decode_tileset_iter(tileset).collect()
}

/// Decode the tiles of a tileset lazily, one per `next`, so the caller can consume (paint, then
/// drop) each 16 KiB tile before the next is made. Nothing is allocated up front; the caller
/// decides how many tiles to take.
pub fn decode_tileset_iter<'t>(
    tileset: &'t TileSet<'_>,
) -> impl Iterator<Item = Result<DecodedTile, Error>> + 't {
    tileset.tiles.iter().map(move |t| decode_tile(tileset, t))
}

// ---------------------------------------------------------------------------------------------
// Encoder (the inverse of everything above)
//
// Built so that the decoder above reads back what is written here. Where the decoder fixes a
// reading the specification leaves open (the lifting roundings, the colour constants) the encoder
// takes the same reading and says so; interoperability with a live peer is unverified
// (`docs/notes/rfx.md`).

/// The most coefficients [`rlgr_encode`] accepts in one stream: a tile component is 4096, and the
/// bound keeps a caller from asking for an unbounded output.
pub const MAX_RLGR_INPUT: usize = 1 << 16;

/// Octets of one coded tile component the `TS_RFX_TILE` length fields (16 bits) can describe.
const MAX_COMPONENT_OCTETS: usize = 0xFFFF;

/// MSB-first bit writer, the inverse of `BitReader`; the last octet is padded with zero bits.
pub(crate) struct BitWriter {
    pub(crate) out: Vec<u8>,
    nbits: usize,
}

impl BitWriter {
    pub(crate) fn new() -> Self {
        Self {
            out: Vec::new(),
            nbits: 0,
        }
    }

    pub(crate) fn bit(&mut self, b: u32) {
        if self.nbits % 8 == 0 {
            self.out.push(0);
        }
        if b != 0 {
            let last = self.out.len() - 1;
            self.out[last] |= 0x80 >> (self.nbits & 7);
        }
        self.nbits += 1;
    }

    pub(crate) fn bits(&mut self, n: u32, v: u32) {
        for i in (0..n.min(32)).rev() {
            self.bit((v >> i) & 1);
        }
    }
}

/// `CodeGR`: the unary prefix, the remainder, and the `krp` update.
fn gr_encode(w: &mut BitWriter, krp: &mut i32, val: u32) {
    let kr = u32::try_from(*krp >> LSGR).unwrap_or(0);
    let vk = val >> kr;
    for _ in 0..vk {
        w.bit(1);
    }
    w.bit(0);
    if kr != 0 {
        w.bits(kr, val & ((1u32 << kr) - 1));
    }
    if vk == 0 {
        update_param(krp, -2);
    } else if vk > 1 {
        update_param(krp, i32::try_from(vk).unwrap_or(i32::MAX));
    }
}

/// `Get2MagSign`: `2 * |x| - (x < 0)`.
fn two_mag_sign(x: i16) -> u32 {
    let m = u32::from(x.unsigned_abs()) * 2;
    if x < 0 { m - 1 } else { m }
}

/// RLGR1 or RLGR3 encode (3.1.8.1.7.3.2): the exact inverse of [`rlgr_decode`] for the same
/// number of coefficients.
///
/// The pseudo-code loops without an end; two choices are ours. A run of zeros at the end of the
/// input is written as zero-run chunks only (the decoder stops when its output is full, and cuts
/// the last chunk). An RLGR3 pair with one coefficient left takes a zero as its second value
/// (the decoder drops it). The last octet is padded with zero bits.
///
/// # Errors
///
/// [`Error::Invalid`] when `coeffs` is longer than [`MAX_RLGR_INPUT`].
#[allow(clippy::many_single_char_names)]
pub fn rlgr_encode(mode: Rlgr, coeffs: &[i16]) -> Result<Vec<u8>, Error> {
    if coeffs.len() > MAX_RLGR_INPUT {
        return Err(Error::Invalid("RLGR input too long"));
    }
    let mut w = BitWriter {
        out: Vec::new(),
        nbits: 0,
    };
    let mut k: i32 = 1;
    let mut kp: i32 = k << LSGR;
    let mut krp: i32 = 1 << LSGR;
    let n = coeffs.len();
    let mut i = 0;
    while i < n {
        if k != 0 {
            let mut zeros = 0usize;
            while i < n && coeffs[i] == 0 {
                zeros += 1;
                i += 1;
            }
            let mut runmax = 1usize << k;
            if i == n {
                while zeros > 0 {
                    w.bit(0);
                    zeros -= zeros.min(runmax);
                    k = update_param(&mut kp, UP_GR);
                    runmax = 1usize << k;
                }
                break;
            }
            while zeros >= runmax {
                w.bit(0);
                zeros -= runmax;
                k = update_param(&mut kp, UP_GR);
                runmax = 1usize << k;
            }
            w.bit(1);
            w.bits(
                u32::try_from(k).unwrap_or(0),
                u32::try_from(zeros).unwrap_or(0),
            );
            let v = coeffs[i];
            i += 1;
            w.bit(u32::from(v < 0));
            gr_encode(&mut w, &mut krp, u32::from(v.unsigned_abs()) - 1);
            k = update_param(&mut kp, -DN_GR);
        } else {
            match mode {
                Rlgr::Rlgr1 => {
                    let t = two_mag_sign(coeffs[i]);
                    i += 1;
                    gr_encode(&mut w, &mut krp, t);
                    k = update_param(&mut kp, if t == 0 { UQ_GR } else { -DQ_GR });
                }
                Rlgr::Rlgr3 => {
                    let t1 = two_mag_sign(coeffs[i]);
                    let t2 = coeffs.get(i + 1).copied().map_or(0, two_mag_sign);
                    i += 2;
                    let sum = t1 + t2;
                    gr_encode(&mut w, &mut krp, sum);
                    w.bits(u32::BITS - sum.leading_zeros(), t1);
                    if t1 != 0 && t2 != 0 {
                        k = update_param(&mut kp, -2 * DQ_GR);
                    } else if t1 == 0 && t2 == 0 {
                        k = update_param(&mut kp, 2 * UQ_GR);
                    }
                }
            }
        }
    }
    Ok(w.out)
}

// Forward colour conversion. The matrix is the numeric inverse of the decoder's constants
// (`ycbcr_to_xrgb`), which reproduces the usual ICT (0.299, 0.587, 0.114; -0.1689, -0.3317,
// 0.5006; 0.4998, -0.4185, -0.0813); the specification's own figure (5) was not readable, so
// the choice of "inverse of the decoder" is ours. Each constant is the coefficient times 2^21
// (a 2^16 fixed-point constant times the 11.5 scale of 32).
const Y_R: i64 = 627_045;
const Y_G: i64 = 1_231_031;
const Y_B: i64 = 239_076;
const CB_R: i64 = -354_289;
const CB_G: i64 = -695_528;
const CB_B: i64 = 1_049_818;
const CR_R: i64 = 1_048_186;
const CR_G: i64 = -877_725;
const CR_B: i64 = -170_461;

/// Convert one `0x00RRGGBB` pixel to the Y (level-shifted down by 128), Cb and Cr samples in 11.5
/// fixed point, rounded to nearest; the forward of [`ycbcr_to_xrgb`].
#[must_use]
pub fn xrgb_to_ycbcr(px: u32) -> (i32, i32, i32) {
    let (r, g, b) = (
        i64::from((px >> 16) & 255),
        i64::from((px >> 8) & 255),
        i64::from(px & 255),
    );
    let f = |cr: i64, cg: i64, cb: i64, off: i64| {
        sat32(((cr * r + cg * g + cb * b + (1 << 15)) >> 16) - off)
    };
    (
        f(Y_R, Y_G, Y_B, 128 * 32),
        f(CB_R, CB_G, CB_B, 0),
        f(CR_R, CR_G, CR_B, 0),
    )
}

/// The three level-shifted planes (11.5 fixed point, row-major) of a 64 x 64 tile.
///
/// # Errors
///
/// [`Error::Invalid`] when `pixels` is not 4096 long.
pub fn tile_to_planes(pixels: &[u32]) -> Result<[Vec<i32>; 3], Error> {
    if pixels.len() != TILE_COEFFS {
        return Err(Error::Invalid("RemoteFX tile is not 4096 pixels"));
    }
    let mut p = [
        Vec::with_capacity(TILE_COEFFS),
        Vec::with_capacity(TILE_COEFFS),
        Vec::with_capacity(TILE_COEFFS),
    ];
    for &px in pixels {
        let (y, cb, cr) = xrgb_to_ycbcr(px);
        p[0].push(y);
        p[1].push(cb);
        p[2].push(cr);
    }
    Ok(p)
}

/// One forward 5/3 lifting pass: `2 * n` samples to `n` low and `n` high, the inverse of
/// [`idwt_1d`] in the order of its steps. The odd step takes the same halving (`pass`) of the same
/// even neighbours, so the even samples are reconstructed exactly; dividing the odd residue by two
/// (an arithmetic shift, floor) is the one lossy step, as in the specification's forward transform,
/// and costs at most one unit of 11.5 fixed point per odd sample.
fn fdwt_1d(x: &[i32], low: &mut [i32], high: &mut [i32], pass: Pass) {
    let n = low.len();
    for k in 0..n {
        let a = i64::from(x[2 * k]);
        let b = if k + 1 < n {
            i64::from(x[2 * k + 2])
        } else {
            a
        };
        let half = match pass {
            Pass::Horizontal => half_toward_zero(a + b),
            Pass::Vertical => half_toward_zero(a) + half_toward_zero(b),
        };
        high[k] = sat32((i64::from(x[2 * k + 1]) - half) >> 1);
    }
    for k in 0..n {
        let prev = i64::from(if k == 0 { high[0] } else { high[k - 1] });
        low[k] = sat32(i64::from(x[2 * k]) + ((prev + i64::from(high[k]) + 1) >> 1));
    }
}

/// One level of the forward DWT: a `w x w` plane to the four `w/2` bands `(ll, hl, lh, hh)`.
/// Columns first, then rows (the reverse of `idwt_level`).
#[allow(clippy::many_single_char_names)]
fn fdwt_level(x: &[i32], w: usize) -> [Vec<i32>; 4] {
    let n = w / 2;
    let mut l = vec![0i32; n * w];
    let mut h = vec![0i32; n * w];
    let mut col = vec![0i32; w];
    let mut lc = vec![0i32; n];
    let mut hc = vec![0i32; n];
    for c in 0..w {
        for r in 0..w {
            col[r] = x[r * w + c];
        }
        fdwt_1d(&col, &mut lc, &mut hc, Pass::Vertical);
        for r in 0..n {
            l[r * w + c] = lc[r];
            h[r * w + c] = hc[r];
        }
    }
    let mut ll = vec![0i32; n * n];
    let mut hl = vec![0i32; n * n];
    let mut lh = vec![0i32; n * n];
    let mut hh = vec![0i32; n * n];
    for r in 0..n {
        let row = r * n..(r + 1) * n;
        fdwt_1d(
            &l[r * w..(r + 1) * w],
            &mut ll[row.clone()],
            &mut hl[row.clone()],
            Pass::Horizontal,
        );
        fdwt_1d(
            &h[r * w..(r + 1) * w],
            &mut lh[row.clone()],
            &mut hh[row],
            Pass::Horizontal,
        );
    }
    [ll, hl, lh, hh]
}

/// The three-level forward DWT of one 64 x 64 plane (11.5 fixed point, row-major, level-shifted)
/// to the 4096 sub-band values in the layout of [`Band::offset`]; the counterpart of
/// [`inverse_dwt`].
///
/// # Errors
///
/// [`Error::Invalid`] when `plane` is not 4096 long.
pub fn forward_dwt(plane: &[i32]) -> Result<Vec<i32>, Error> {
    if plane.len() != TILE_COEFFS {
        return Err(Error::Invalid("RemoteFX plane is not 4096 samples"));
    }
    let mut out = vec![0i32; TILE_COEFFS];
    let mut put = |b: Band, v: &[i32]| out[b.offset()..b.offset() + v.len()].copy_from_slice(v);
    let [ll1, hl1, lh1, hh1] = fdwt_level(plane, 64);
    put(Band::Hl1, &hl1);
    put(Band::Lh1, &lh1);
    put(Band::Hh1, &hh1);
    let [ll2, hl2, lh2, hh2] = fdwt_level(&ll1, 32);
    put(Band::Hl2, &hl2);
    put(Band::Lh2, &lh2);
    put(Band::Hh2, &hh2);
    let [ll3, hl3, lh3, hh3] = fdwt_level(&ll2, 16);
    put(Band::Hl3, &hl3);
    put(Band::Lh3, &lh3);
    put(Band::Hh3, &hh3);
    put(Band::Ll3, &ll3);
    Ok(out)
}

fn check_quant(quant: &Quant) -> Result<(), Error> {
    if Band::ALL
        .iter()
        .any(|&b| !(6..=15).contains(&quant.factor(b)))
    {
        return Err(Error::Invalid(
            "RemoteFX quantization factor outside 6..=15",
        ));
    }
    Ok(())
}

/// Quantise sub-band values (11.5 fixed point, the layout of [`Band::offset`]) to the coefficients
/// the entropy coder takes: each value is divided by `2^(factor - 1)` rounding to nearest (the
/// decoder multiplies by the same power, [`decode_subbands`]), saturated to 16 bits, and the LL3
/// band is differentially coded (each value minus the one before it).
///
/// # Errors
///
/// [`Error::Invalid`] for a factor outside 6..=15, a `bands` that is not 4096 long, or an LL3
/// difference outside 16 bits.
pub fn quantize_subbands(bands: &[i32], quant: &Quant) -> Result<Vec<i16>, Error> {
    check_quant(quant)?;
    if bands.len() != TILE_COEFFS {
        return Err(Error::Invalid("RemoteFX bands are not 4096 values"));
    }
    let mut q = vec![0i16; TILE_COEFFS];
    for band in Band::ALL {
        let shift = u32::from(quant.factor(band)) - 1;
        let start = band.offset();
        for i in start..start + band.side() * band.side() {
            let v = (i64::from(bands[i]) + (1i64 << (shift - 1))) >> shift;
            q[i] = i16::try_from(v.clamp(i64::from(i16::MIN), i64::from(i16::MAX))).unwrap_or(0);
        }
    }
    for i in (Band::Ll3.offset() + 1..TILE_COEFFS).rev() {
        q[i] = q[i]
            .checked_sub(q[i - 1])
            .ok_or(Error::Invalid("RemoteFX LL3 difference outside 16 bits"))?;
    }
    Ok(q)
}

/// Quantise and entropy-code one component's sub-bands: the counterpart of [`decode_subbands`].
///
/// # Errors
///
/// As [`quantize_subbands`]; [`Error::Invalid`] when the coded component is longer than a
/// `TS_RFX_TILE` length field holds (65535 octets).
pub fn encode_subbands(mode: Rlgr, bands: &[i32], quant: &Quant) -> Result<Vec<u8>, Error> {
    let q = quantize_subbands(bands, quant)?;
    let data = rlgr_encode(mode, &q)?;
    if data.len() > MAX_COMPONENT_OCTETS {
        return Err(Error::Invalid(
            "RemoteFX component longer than 65535 octets",
        ));
    }
    Ok(data)
}

/// One encoded tile, owning its three coded components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedTile {
    /// `quantIdxY`, `quantIdxCb`, `quantIdxCr`.
    pub quant_idx: [u8; 3],
    /// `xIdx`.
    pub x_idx: u16,
    /// `yIdx`.
    pub y_idx: u16,
    /// The coded Y, Cb and Cr components.
    pub data: [Vec<u8>; 3],
}

impl EncodedTile {
    /// The borrowed [`Tile`] of this tile, for [`TileSet`] and [`build_tileset`].
    #[must_use]
    pub fn as_tile(&self) -> Tile<'_> {
        Tile {
            quant_idx_y: self.quant_idx[0],
            quant_idx_cb: self.quant_idx[1],
            quant_idx_cr: self.quant_idx[2],
            x_idx: self.x_idx,
            y_idx: self.y_idx,
            y_data: &self.data[0],
            cb_data: &self.data[1],
            cr_data: &self.data[2],
        }
    }
}

/// Encode one 64 x 64 tile of `0x00RRGGBB` pixels: colour conversion, three-level forward DWT,
/// quantisation with `quants[quant_idx[c]]` for component `c` and entropy coding.
///
/// Decoding the result with [`decode_tile_subbands`] gives exactly the quantised-then-dequantised
/// coefficients; [`decode_tile`] gives pixels within the rounding of the colour conversion, the
/// odd lifting steps and the quantiser.
///
/// # Errors
///
/// [`Error::Invalid`] for a pixel slice that is not 4096 long, a quantisation index past `quants`
/// or any error of [`encode_subbands`].
pub fn encode_tile(
    mode: Rlgr,
    quants: &[Quant],
    quant_idx: [u8; 3],
    x_idx: u16,
    y_idx: u16,
    pixels: &[u32],
) -> Result<EncodedTile, Error> {
    let planes = tile_to_planes(pixels)?;
    let mut data: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        let quant = quants
            .get(usize::from(quant_idx[c]))
            .ok_or(Error::Invalid("tile quantization index"))?;
        data[c] = encode_subbands(mode, &forward_dwt(&planes[c])?, quant)?;
    }
    Ok(EncodedTile {
        quant_idx,
        x_idx,
        y_idx,
        data,
    })
}

// --- message builders ---

fn block(out: &mut Vec<u8>, block_type: u16, len: usize) -> Result<(), Error> {
    out.extend_from_slice(&block_type.to_le_bytes());
    let len = u32::try_from(len).map_err(|_| Error::Invalid("RemoteFX block too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

fn codec_channel(out: &mut Vec<u8>, block_type: u16, len: usize, channel: u8) -> Result<(), Error> {
    block(out, block_type, len)?;
    out.push(1);
    out.push(channel);
    Ok(())
}

/// `TS_RFX_SYNC` (2.2.2.2.1).
#[must_use]
pub fn build_sync() -> Vec<u8> {
    let mut o = Vec::with_capacity(12);
    o.extend_from_slice(&WBT_SYNC.to_le_bytes());
    o.extend_from_slice(&12u32.to_le_bytes());
    o.extend_from_slice(&WF_MAGIC.to_le_bytes());
    o.extend_from_slice(&WF_VERSION_1_0.to_le_bytes());
    o
}

/// `TS_RFX_CODEC_VERSIONS` (2.2.2.2.2) from `(codecId, version)` pairs.
///
/// # Errors
///
/// [`Error::Invalid`] for more than 255 pairs.
pub fn build_codec_versions(versions: &[(u8, u16)]) -> Result<Vec<u8>, Error> {
    let n = u8::try_from(versions.len()).map_err(|_| Error::Invalid("too many codec versions"))?;
    let mut o = Vec::new();
    block(&mut o, WBT_CODEC_VERSIONS, 7 + 3 * versions.len())?;
    o.push(n);
    for &(id, v) in versions {
        o.push(id);
        o.extend_from_slice(&v.to_le_bytes());
    }
    Ok(o)
}

/// `TS_RFX_CHANNELS` (2.2.2.2.3).
///
/// # Errors
///
/// [`Error::Invalid`] for more than 255 channels.
pub fn build_channels(channels: &[Channel]) -> Result<Vec<u8>, Error> {
    let n = u8::try_from(channels.len()).map_err(|_| Error::Invalid("too many channels"))?;
    let mut o = Vec::new();
    block(&mut o, WBT_CHANNELS, 7 + 5 * channels.len())?;
    o.push(n);
    for c in channels {
        o.push(c.channel_id);
        o.extend_from_slice(&c.width.to_le_bytes());
        o.extend_from_slice(&c.height.to_le_bytes());
    }
    Ok(o)
}

/// `TS_RFX_CONTEXT` (2.2.2.2.4).
///
/// # Errors
///
/// [`Error::Invalid`] when `tile_size` is not [`CT_TILE_64X64`] or a bit field overflows its width.
pub fn build_context(c: &Context) -> Result<Vec<u8>, Error> {
    if c.tile_size != CT_TILE_64X64 {
        return Err(Error::Invalid("context tile size"));
    }
    if c.flags > 7 || c.cct > 3 || c.xft > 15 || c.et > 15 || c.qt > 3 {
        return Err(Error::Invalid("context property field out of range"));
    }
    let p = u16::from(c.flags)
        | u16::from(c.cct) << 3
        | u16::from(c.xft) << 5
        | u16::from(c.et) << 9
        | u16::from(c.qt) << 13;
    let mut o = Vec::with_capacity(13);
    codec_channel(&mut o, WBT_CONTEXT, 13, 0xFF)?;
    o.push(c.ctx_id);
    o.extend_from_slice(&c.tile_size.to_le_bytes());
    o.extend_from_slice(&p.to_le_bytes());
    Ok(o)
}

/// `TS_RFX_FRAME_BEGIN` (2.2.2.3.1).
///
/// # Errors
///
/// Never in practice; the signature matches the other builders.
pub fn build_frame_begin(frame_idx: u32, num_regions: i16) -> Result<Vec<u8>, Error> {
    let mut o = Vec::with_capacity(14);
    codec_channel(&mut o, WBT_FRAME_BEGIN, 14, 0)?;
    o.extend_from_slice(&frame_idx.to_le_bytes());
    o.extend_from_slice(&num_regions.to_le_bytes());
    Ok(o)
}

/// `TS_RFX_FRAME_END` (2.2.2.3.2).
#[must_use]
pub fn build_frame_end() -> Vec<u8> {
    let mut o = Vec::with_capacity(8);
    o.extend_from_slice(&WBT_FRAME_END.to_le_bytes());
    o.extend_from_slice(&8u32.to_le_bytes());
    o.push(1);
    o.push(0);
    o
}

/// `TS_RFX_REGION` (2.2.2.3.3).
///
/// # Errors
///
/// [`Error::Invalid`] when `num_tilesets` is not 1 or there are more than 65535 rectangles.
pub fn build_region(r: &Region) -> Result<Vec<u8>, Error> {
    if r.num_tilesets != 1 {
        return Err(Error::Invalid("region tileset count"));
    }
    let n = u16::try_from(r.rects.len()).map_err(|_| Error::Invalid("too many rectangles"))?;
    let len = 11 + 8 * r.rects.len() + 4;
    let mut o = Vec::with_capacity(len);
    codec_channel(&mut o, WBT_REGION, len, 0)?;
    o.push(r.region_flags);
    o.extend_from_slice(&n.to_le_bytes());
    for q in &r.rects {
        for v in [q.x, q.y, q.width, q.height] {
            o.extend_from_slice(&v.to_le_bytes());
        }
    }
    o.extend_from_slice(&CBT_REGION.to_le_bytes());
    o.extend_from_slice(&r.num_tilesets.to_le_bytes());
    Ok(o)
}

fn pack_quant(q: &Quant) -> Result<[u8; 5], Error> {
    check_quant(q)?;
    let n = [
        q.ll3, q.lh3, q.hl3, q.hh3, q.lh2, q.hl2, q.hh2, q.lh1, q.hl1, q.hh1,
    ];
    let mut b = [0u8; 5];
    for (i, v) in n.iter().enumerate() {
        b[i / 2] |= if i % 2 == 0 { *v } else { *v << 4 };
    }
    Ok(b)
}

fn build_tile(o: &mut Vec<u8>, t: &Tile<'_>) -> Result<(), Error> {
    let lens = [t.y_data.len(), t.cb_data.len(), t.cr_data.len()];
    let mut l16 = [0u16; 3];
    for (d, &s) in l16.iter_mut().zip(&lens) {
        *d = u16::try_from(s).map_err(|_| Error::Invalid("tile component longer than 65535"))?;
    }
    block(o, CBT_TILE, TILE_HEADER_LEN + lens.iter().sum::<usize>())?;
    o.extend_from_slice(&[t.quant_idx_y, t.quant_idx_cb, t.quant_idx_cr]);
    o.extend_from_slice(&t.x_idx.to_le_bytes());
    o.extend_from_slice(&t.y_idx.to_le_bytes());
    for l in l16 {
        o.extend_from_slice(&l.to_le_bytes());
    }
    o.extend_from_slice(t.y_data);
    o.extend_from_slice(t.cb_data);
    o.extend_from_slice(t.cr_data);
    Ok(())
}

/// `TS_RFX_TILESET` (2.2.2.3.4) with its tiles. `context_flags` is the `flags` of the context
/// message (the tileset MUST carry the same, 2.2.2.3.4). `tiles_data_size` of `ts` is recomputed.
///
/// # Errors
///
/// [`Error::Invalid`] for a quantisation factor outside 6..=15, a tile index past the tables,
/// more than 255 tables or 65535 tiles, a component past 65535 octets, or `context_flags` above 7.
pub fn build_tileset(ts: &TileSet<'_>, context_flags: u8) -> Result<Vec<u8>, Error> {
    if context_flags > 7 {
        return Err(Error::Invalid("context property field out of range"));
    }
    let nq = u8::try_from(ts.quants.len()).map_err(|_| Error::Invalid("too many quant tables"))?;
    let nt = u16::try_from(ts.tiles.len()).map_err(|_| Error::Invalid("too many tiles"))?;
    let et: u16 = match ts.entropy {
        Rlgr::Rlgr1 => 1,
        Rlgr::Rlgr3 => 4,
    };
    let mut body = Vec::new();
    for t in &ts.tiles {
        if [t.quant_idx_y, t.quant_idx_cb, t.quant_idx_cr]
            .iter()
            .any(|&q| q >= nq)
        {
            return Err(Error::Invalid("tile quantization index"));
        }
        build_tile(&mut body, t)?;
    }
    let size = u32::try_from(body.len()).map_err(|_| Error::Invalid("tiles too long"))?;
    let len = 22 + 5 * ts.quants.len() + body.len();
    let p =
        u16::from(ts.last) | u16::from(context_flags) << 1 | 1 << 4 | 1 << 6 | et << 10 | 1 << 14;
    let mut o = Vec::with_capacity(len);
    codec_channel(&mut o, WBT_EXTENSION, len, 0)?;
    o.extend_from_slice(&CBT_TILESET.to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&p.to_le_bytes());
    o.push(nq);
    o.push(0x40);
    o.extend_from_slice(&nt.to_le_bytes());
    o.extend_from_slice(&size.to_le_bytes());
    for q in &ts.quants {
        o.extend_from_slice(&pack_quant(q)?);
    }
    o.extend_from_slice(&body);
    Ok(o)
}

/// The header messages of a stream, in order: sync, codec versions (codec 1, version 0x0100),
/// one channel of `width` x `height`, and the context (image mode, ICT, DWT 5/3, scalar
/// quantisation, the entropy `mode`).
///
/// # Errors
///
/// [`Error::Invalid`] when `width` or `height` does not fit a signed 16-bit field or is zero.
pub fn build_header_messages(mode: Rlgr, width: u16, height: u16) -> Result<Vec<u8>, Error> {
    let (w, h) = (
        i16::try_from(width).map_err(|_| Error::Invalid("channel width"))?,
        i16::try_from(height).map_err(|_| Error::Invalid("channel height"))?,
    );
    if w == 0 || h == 0 {
        return Err(Error::Invalid("channel size of zero"));
    }
    let mut o = build_sync();
    o.extend(build_codec_versions(&[(1, WF_VERSION_1_0)])?);
    o.extend(build_channels(&[Channel {
        channel_id: 0,
        width: w,
        height: h,
    }])?);
    o.extend(build_context(&Context {
        ctx_id: 0,
        tile_size: CT_TILE_64X64,
        flags: 0x02,
        cct: 1,
        xft: 1,
        et: match mode {
            Rlgr::Rlgr1 => 1,
            Rlgr::Rlgr3 => 4,
        },
        qt: 1,
    })?);
    Ok(o)
}

/// One frame of data messages: frame begin, one region with `rects`, one tileset of `tiles`
/// (coded with `mode`, tables `quants`), frame end. The tileset flags are image mode (0x02),
/// matching [`build_header_messages`].
///
/// # Errors
///
/// As [`build_region`] and [`build_tileset`].
pub fn build_frame(
    frame_idx: u32,
    mode: Rlgr,
    rects: &[Rect],
    quants: &[Quant],
    tiles: &[EncodedTile],
) -> Result<Vec<u8>, Error> {
    let mut o = build_frame_begin(frame_idx, 1)?;
    o.extend(build_region(&Region {
        region_flags: 1,
        rects: rects.to_vec(),
        num_tilesets: 1,
    })?);
    o.extend(build_tileset(
        &TileSet {
            last: true,
            entropy: mode,
            quants: quants.to_vec(),
            tiles_data_size: 0,
            tiles: tiles.iter().map(EncodedTile::as_tile).collect(),
        },
        0x02,
    )?);
    o.extend(build_frame_end());
    Ok(o)
}
