//! `RemoteFX` Progressive (MS-RDPEGFX 2.2.4.2): the bitmap stream of `RDPGFX_WIRE_TO_SURFACE_PDU_2`.
//!
//! Built from the specification text and its worked example (`docs/notes/progressive.md`):
//!
//! * the block framing: `RFX_PROGRESSIVE_SYNC`, `_CONTEXT`, `_FRAME_BEGIN`, `_FRAME_END`, `_REGION` with its
//!   `RFX_COMPONENT_CODEC_QUANT` and `RFX_PROGRESSIVE_CODEC_QUANT` tables, and the three tile blocks
//!   (`_TILE_SIMPLE`, `_TILE_FIRST`, `_TILE_UPGRADE`), see [`parse_blocks`];
//! * the coefficient decoder of 3.3.8.2.1: the first pass (RLGR1 through [`crate::rfx::rlgr_decode`], the
//!   LL3 delta sum, the sign tri-state, dequantisation by the progressive factor) and the upgrade pass
//!   (raw bits when the sign is known, Simplified Run-Length otherwise), see [`Coeffs`]. This is checked
//!   against the five frames of 4.1.2, whose coefficients are the vectors;
//! * a [`Decoder`] holding the persistent state per tile (3.3.1.2, 3.3.1.3) under a tile budget.
//!
//! No specification vector carries progressive pixels (the example of 4.1.2 stops at DWT coefficients), so
//! the pixel paths of both DWT methods are checked for self-consistency only. The mapping of the region's
//! quantisation tables to bit positions, and the 12.4 versus 11.5 fixed-point question, are open
//! (`docs/notes/progressive.md`).
//!
//! The encoder half inverts the passes and the parser: [`encode_first_pass`],
//! [`encode_upgrade_pass`], [`tile_to_coefficients`], [`tile_to_coefficients_reduce_extrapolate`] and
//! the block builders ([`build_region`], [`build_tile`] and the fixed blocks). [`TileEncoder`] holds the
//! reference state of a tile (3.1.8.1.4) across passes and frames, and chooses between an original and a
//! difference tile (3.2.8.1.4). Decoding what it writes reproduces the reference after every pass.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::rfx::{self, Band, Rect, Rlgr, TILE_COEFFS};

/// `WBT_SYNC` (2.2.4.2.1).
pub const WBT_SYNC: u16 = 0xCCC0;
/// `WBT_FRAME_BEGIN`.
pub const WBT_FRAME_BEGIN: u16 = 0xCCC1;
/// `WBT_FRAME_END`.
pub const WBT_FRAME_END: u16 = 0xCCC2;
/// `WBT_CONTEXT`.
pub const WBT_CONTEXT: u16 = 0xCCC3;
/// `WBT_REGION`.
pub const WBT_REGION: u16 = 0xCCC4;
/// `WBT_TILE_SIMPLE`.
pub const WBT_TILE_SIMPLE: u16 = 0xCCC5;
/// `WBT_TILE_PROGRESSIVE_FIRST`.
pub const WBT_TILE_FIRST: u16 = 0xCCC6;
/// `WBT_TILE_PROGRESSIVE_UPGRADE`.
pub const WBT_TILE_UPGRADE: u16 = 0xCCC7;

/// `RFX_SUBBAND_DIFFING` (context flag).
pub const RFX_SUBBAND_DIFFING: u8 = 0x01;
/// `RFX_DWT_REDUCE_EXTRAPOLATE` (region flag).
pub const RFX_DWT_REDUCE_EXTRAPOLATE: u8 = 0x01;
/// `RFX_TILE_DIFFERENCE` (tile flag).
pub const RFX_TILE_DIFFERENCE: u8 = 0x01;

/// `progressiveQuality` value meaning "full quality, no table" (2.2.4.2.1.5.4).
pub const FULL_QUALITY: u8 = 0xFF;

/// The `tileSize` of context and region, in samples.
pub const TILE_SIZE_FIELD: u16 = 0x40;
/// `numQuant` upper bound (2.2.4.2.1.5).
pub const MAX_QUANT_TABLES: u8 = 7;

const HEADER_LEN: usize = 6;
const SYNC_LEN: usize = 12;
const CONTEXT_LEN: usize = 10;
const FRAME_BEGIN_LEN: usize = 12;
const FRAME_END_LEN: usize = 6;
/// Region header after the block header: tileSize 1, numRects 2, numQuant 1, numProgQuant 1, flags 1,
/// numTiles 2, tileDataSize 4.
const REGION_FIXED: usize = HEADER_LEN + 12;
const RECT_LEN: usize = 8;
const QUANT_LEN: usize = 5;
const PROG_QUANT_LEN: usize = 1 + 3 * QUANT_LEN;
/// Tile header lengths including the six-octet block header.
const SIMPLE_HEADER: usize = HEADER_LEN + 3 + 2 + 2 + 1 + 8;
const FIRST_HEADER: usize = HEADER_LEN + 3 + 2 + 2 + 1 + 1 + 8;
const UPGRADE_HEADER: usize = HEADER_LEN + 3 + 2 + 2 + 1 + 12;

/// The number of tiles one [`Decoder::process`] call applies by default (the cap of [`rfx`]).
pub const DEFAULT_MAX_TILES_PER_CALL: usize = rfx::DEFAULT_MAX_TILES;
/// The number of tile contexts a [`Decoder`] keeps by default: 2048, a 3840 x 2160 surface (2040
/// tiles). Each is about 61 KiB (3 x 4096 coefficients of 4 octets and a sign octet), so the default
/// caps the state at about 120 MiB.
pub const DEFAULT_MAX_TILE_CONTEXTS: usize = 2048;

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

fn sat32(x: i64) -> i32 {
    i32::try_from(x.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// Quantisation tables

/// `RFX_COMPONENT_CODEC_QUANT` (2.2.4.2.1.5.2): ten 4-bit values. The field order differs from
/// [`rfx::Quant`] (HL before LH). In a region's `quantVals` the values are 0 to 15; in a progressive
/// table they are 0 to 8 and are the bit positions of one progressive stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(missing_docs)] // the ten names are the specification's field names
pub struct ComponentQuant {
    pub ll3: u8,
    pub hl3: u8,
    pub lh3: u8,
    pub hh3: u8,
    pub hl2: u8,
    pub lh2: u8,
    pub hh2: u8,
    pub hl1: u8,
    pub lh1: u8,
    pub hh1: u8,
}

impl ComponentQuant {
    /// The five octets, the first field of each octet in its low nibble. UNVERIFIED: the specification
    /// gives only the bit diagram (LL3 at bits 0 to 3); the same diagram convention in MS-RDPRFX 2.2.2.1.5
    /// is low nibble first and is checked against a capture there, but there is no capture here.
    fn parse(b: &[u8]) -> Result<Self, Error> {
        let b = b.get(..QUANT_LEN).ok_or(Error::Truncated)?;
        let n = |i: usize| {
            if i % 2 == 0 {
                b[i / 2] & 15
            } else {
                b[i / 2] >> 4
            }
        };
        Ok(Self {
            ll3: n(0),
            hl3: n(1),
            lh3: n(2),
            hh3: n(3),
            hl2: n(4),
            lh2: n(5),
            hh2: n(6),
            hl1: n(7),
            lh1: n(8),
            hh1: n(9),
        })
    }

    /// The value of one band.
    #[must_use]
    pub fn get(&self, band: Band) -> u8 {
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

    /// The ten values in coefficient (linearisation) order, HL1 first and LL3 last.
    #[must_use]
    pub fn in_band_order(&self) -> [u8; 10] {
        Band::ALL.map(|b| self.get(b))
    }

    fn max(&self) -> u8 {
        self.in_band_order().into_iter().max().unwrap_or(0)
    }
}

/// `RFX_PROGRESSIVE_CODEC_QUANT` (2.2.4.2.1.5.1): the bit positions of one progressive stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressiveQuant {
    /// `quality`, 0 to 100; the decoder ignores it.
    pub quality: u8,
    /// Y, Cb, Cr.
    pub components: [ComponentQuant; 3],
}

impl ProgressiveQuant {
    fn parse(b: &[u8]) -> Result<Self, Error> {
        let b = b.get(..PROG_QUANT_LEN).ok_or(Error::Truncated)?;
        let comp = |i: usize| ComponentQuant::parse(&b[1 + i * QUANT_LEN..]);
        let components = [comp(0)?, comp(1)?, comp(2)?];
        if components.iter().any(|c| c.max() > 8) {
            return Err(Error::Invalid("progressive quantisation value above 8"));
        }
        Ok(Self {
            quality: b[0],
            components,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Blocks

/// A tile block of a region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tile<'a> {
    /// `RFX_PROGRESSIVE_TILE_SIMPLE` (2.2.4.2.1.5.3).
    Simple(TileSimple<'a>),
    /// `RFX_PROGRESSIVE_TILE_FIRST` (2.2.4.2.1.5.4).
    First(TileFirst<'a>),
    /// `RFX_PROGRESSIVE_TILE_UPGRADE` (2.2.4.2.1.5.5).
    Upgrade(TileUpgrade<'a>),
}

/// `RFX_PROGRESSIVE_TILE_SIMPLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileSimple<'a> {
    /// `quantIdxY`, `quantIdxCb`, `quantIdxCr`: indices into the region's `quantVals`.
    pub quant_idx: [u8; 3],
    /// `xIdx`.
    pub x_idx: u16,
    /// `yIdx`.
    pub y_idx: u16,
    /// `flags`, [`RFX_TILE_DIFFERENCE`] in bit 0.
    pub flags: u8,
    /// `yData`, `cbData`, `crData`: RLGR1.
    pub data: [&'a [u8]; 3],
    /// `tailData`, ignored by the decoder.
    pub tail: &'a [u8],
}

/// `RFX_PROGRESSIVE_TILE_FIRST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileFirst<'a> {
    /// `quantIdxY`, `quantIdxCb`, `quantIdxCr`.
    pub quant_idx: [u8; 3],
    /// `xIdx`.
    pub x_idx: u16,
    /// `yIdx`.
    pub y_idx: u16,
    /// `flags`; only bit 0 ([`RFX_TILE_DIFFERENCE`]) means anything.
    pub flags: u8,
    /// `progressiveQuality`: an index into `quantProgVals`, or [`FULL_QUALITY`].
    pub progressive_quality: u8,
    /// `yData`, `cbData`, `crData`: RLGR1.
    pub data: [&'a [u8]; 3],
    /// `tailData`, ignored by the decoder.
    pub tail: &'a [u8],
}

/// `RFX_PROGRESSIVE_TILE_UPGRADE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileUpgrade<'a> {
    /// `quantIdxY`, `quantIdxCb`, `quantIdxCr`.
    pub quant_idx: [u8; 3],
    /// `xIdx`.
    pub x_idx: u16,
    /// `yIdx`.
    pub y_idx: u16,
    /// `progressiveQuality`: an index into `quantProgVals`, or [`FULL_QUALITY`].
    pub progressive_quality: u8,
    /// `ySrlData`, `cbSrlData`, `crSrlData`.
    pub srl: [&'a [u8]; 3],
    /// `yRawData`, `cbRawData`, `crRawData`.
    pub raw: [&'a [u8]; 3],
}

impl Tile<'_> {
    /// `(xIdx, yIdx)`.
    #[must_use]
    pub fn position(&self) -> (u16, u16) {
        match self {
            Tile::Simple(t) => (t.x_idx, t.y_idx),
            Tile::First(t) => (t.x_idx, t.y_idx),
            Tile::Upgrade(t) => (t.x_idx, t.y_idx),
        }
    }

    fn quant_idx(&self) -> [u8; 3] {
        match self {
            Tile::Simple(t) => t.quant_idx,
            Tile::First(t) => t.quant_idx,
            Tile::Upgrade(t) => t.quant_idx,
        }
    }

    fn progressive_quality(&self) -> Option<u8> {
        match self {
            Tile::Simple(_) => None,
            Tile::First(t) => Some(t.progressive_quality),
            Tile::Upgrade(t) => Some(t.progressive_quality),
        }
    }
}

/// `RFX_PROGRESSIVE_REGION` (2.2.4.2.1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region<'a> {
    /// `flags`: [`RFX_DWT_REDUCE_EXTRAPOLATE`] in bit 0.
    pub flags: u8,
    /// `rects` (`TS_RFX_RECT`), at least one.
    pub rects: Vec<Rect>,
    /// `quantVals`, at most seven.
    pub quant_vals: Vec<ComponentQuant>,
    /// `quantProgVals`.
    pub quant_prog_vals: Vec<ProgressiveQuant>,
    /// `tiles`, `numTiles` of them.
    pub tiles: Vec<Tile<'a>>,
}

impl Region<'_> {
    /// Whether the region uses the Reduce-Extrapolate DWT (and so the band sizes of [`tile_layout`]).
    #[must_use]
    pub fn reduce_extrapolate(&self) -> bool {
        self.flags & RFX_DWT_REDUCE_EXTRAPOLATE != 0
    }
}

/// One block of a progressive bitmap stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block<'a> {
    /// `RFX_PROGRESSIVE_SYNC`. The decoder ignores both values (2.2.4.2.1.1), so neither is checked.
    Sync {
        /// `magic`, 0xCACCACCA when conforming.
        magic: u32,
        /// `version`, 0x0100 when conforming.
        version: u16,
    },
    /// `RFX_PROGRESSIVE_CONTEXT`.
    Context {
        /// `ctxId`, ignored.
        ctx_id: u8,
        /// `tileSize`, checked to be 0x40.
        tile_size: u16,
        /// `flags`, [`RFX_SUBBAND_DIFFING`] in bit 0.
        flags: u8,
    },
    /// `RFX_PROGRESSIVE_FRAME_BEGIN`; the `regions` it announces follow as separate blocks.
    FrameBegin {
        /// `frameIndex`, ignored by the decoder.
        frame_index: u32,
        /// `regionCount`; a count larger than the regions present is ignored (2.2.4.2.1.2).
        region_count: u16,
    },
    /// `RFX_PROGRESSIVE_FRAME_END`.
    FrameEnd,
    /// `RFX_PROGRESSIVE_REGION`.
    Region(Region<'a>),
    /// A block of a type this crate does not know, or a tile block outside a region; skipped by its
    /// `blockLen` (the specification tells the decoder to ignore the contents).
    Unknown {
        /// `blockType`.
        block_type: u16,
        /// `blockLen`.
        len: u32,
    },
}

/// Parse a whole `RFX_PROGRESSIVE_BITMAP_STREAM`: a sequence of blocks, nothing after the last.
///
/// The fixed-size blocks must have exactly the `blockLen` the specification fixes; a region must be exactly
/// its header, rects, tables and `tileDataSize` octets of tile blocks, the tile blocks exactly `numTiles`,
/// each exactly its header and lengths, and every quantisation and progressive-quality index must exist.
/// Allocation is bounded by the octets present.
///
/// # Errors
///
/// [`Error::Truncated`] when a block runs past the buffer; [`Error::Invalid`] for a field the specification
/// fixes and the octets contradict.
pub fn parse_blocks(buf: &[u8]) -> Result<Vec<Block<'_>>, Error> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let (b, used) = parse_block(&buf[at..])?;
        out.push(b);
        at += used;
    }
    Ok(out)
}

/// Parse the first block of `buf`; returns it and the octets it used.
///
/// # Errors
///
/// As [`parse_blocks`].
pub fn parse_block(buf: &[u8]) -> Result<(Block<'_>, usize), Error> {
    let block_type = u16_at(buf, 0)?;
    let len32 = u32_at(buf, 2)?;
    let len = usize::try_from(len32).map_err(|_| Error::Invalid("block length"))?;
    if len < HEADER_LEN {
        return Err(Error::Invalid("block shorter than its header"));
    }
    let block = buf.get(..len).ok_or(Error::Truncated)?;
    let fixed = |want: usize, what: &'static str| {
        if len == want {
            Ok(())
        } else {
            Err(Error::Invalid(what))
        }
    };
    let b = match block_type {
        WBT_SYNC => {
            fixed(SYNC_LEN, "progressive sync block length")?;
            Block::Sync {
                magic: u32_at(block, 6)?,
                version: u16_at(block, 10)?,
            }
        }
        WBT_FRAME_BEGIN => {
            fixed(FRAME_BEGIN_LEN, "progressive frame begin block length")?;
            Block::FrameBegin {
                frame_index: u32_at(block, 6)?,
                region_count: u16_at(block, 10)?,
            }
        }
        WBT_FRAME_END => {
            fixed(FRAME_END_LEN, "progressive frame end block length")?;
            Block::FrameEnd
        }
        WBT_CONTEXT => {
            fixed(CONTEXT_LEN, "progressive context block length")?;
            let tile_size = u16_at(block, 7)?;
            if tile_size != TILE_SIZE_FIELD {
                return Err(Error::Invalid("progressive context tile size"));
            }
            Block::Context {
                ctx_id: u8_at(block, 6)?,
                tile_size,
                flags: u8_at(block, 9)?,
            }
        }
        WBT_REGION => Block::Region(parse_region(block)?),
        _ => Block::Unknown {
            block_type,
            len: len32,
        },
    };
    Ok((b, len))
}

fn parse_region(block: &[u8]) -> Result<Region<'_>, Error> {
    if block.len() < REGION_FIXED {
        return Err(Error::Invalid("progressive region shorter than its header"));
    }
    if u8_at(block, 6)? != 0x40 {
        return Err(Error::Invalid("progressive region tile size"));
    }
    let num_rects = usize::from(u16_at(block, 7)?);
    let num_quant = usize::from(u8_at(block, 9)?);
    let num_prog = usize::from(u8_at(block, 10)?);
    let flags = u8_at(block, 11)?;
    let num_tiles = usize::from(u16_at(block, 12)?);
    let tile_bytes =
        usize::try_from(u32_at(block, 14)?).map_err(|_| Error::Invalid("tileDataSize"))?;
    if num_rects == 0 {
        return Err(Error::Invalid("progressive region without rectangles"));
    }
    if num_quant > usize::from(MAX_QUANT_TABLES) {
        return Err(Error::Invalid("progressive region numQuant above 7"));
    }
    let want = num_rects * RECT_LEN + num_quant * QUANT_LEN + num_prog * PROG_QUANT_LEN;
    let want = want
        .checked_add(tile_bytes)
        .and_then(|w| w.checked_add(REGION_FIXED))
        .ok_or(Error::Invalid("progressive region length"))?;
    if want != block.len() {
        return Err(Error::Invalid("progressive region length"));
    }
    let mut at = REGION_FIXED;
    let mut rects = Vec::with_capacity(num_rects);
    for _ in 0..num_rects {
        rects.push(Rect {
            x: u16_at(block, at)?,
            y: u16_at(block, at + 2)?,
            width: u16_at(block, at + 4)?,
            height: u16_at(block, at + 6)?,
        });
        at += RECT_LEN;
    }
    let mut quant_vals = Vec::with_capacity(num_quant);
    for _ in 0..num_quant {
        quant_vals.push(ComponentQuant::parse(&block[at..])?);
        at += QUANT_LEN;
    }
    let mut quant_prog_vals = Vec::with_capacity(num_prog);
    for _ in 0..num_prog {
        quant_prog_vals.push(ProgressiveQuant::parse(&block[at..])?);
        at += PROG_QUANT_LEN;
    }
    let mut tiles = Vec::new();
    while at < block.len() {
        let (t, used) = parse_tile(&block[at..])?;
        for idx in t.quant_idx() {
            if usize::from(idx) >= num_quant {
                return Err(Error::Invalid("progressive tile quantization index"));
            }
        }
        if let Some(q) = t.progressive_quality() {
            if q != FULL_QUALITY && usize::from(q) >= num_prog {
                return Err(Error::Invalid("progressive tile quality index"));
            }
        }
        tiles.push(t);
        at += used;
    }
    if tiles.len() != num_tiles {
        return Err(Error::Invalid("progressive region numTiles"));
    }
    Ok(Region {
        flags,
        rects,
        quant_vals,
        quant_prog_vals,
        tiles,
    })
}

/// Cut consecutive runs of the lengths out of `body`, which must be exactly their sum.
fn split<const N: usize>(body: &[u8], lens: [usize; N]) -> Result<[&[u8]; N], Error> {
    let total = lens
        .iter()
        .try_fold(0usize, |a, &l| a.checked_add(l))
        .ok_or(Error::Invalid("progressive tile lengths"))?;
    if total != body.len() {
        return Err(Error::Invalid("progressive tile block length"));
    }
    let mut at = 0;
    let mut out = [&body[..0]; N];
    for (slot, len) in out.iter_mut().zip(lens) {
        *slot = &body[at..at + len];
        at += len;
    }
    Ok(out)
}

fn parse_tile(buf: &[u8]) -> Result<(Tile<'_>, usize), Error> {
    let block_type = u16_at(buf, 0)?;
    let len = usize::try_from(u32_at(buf, 2)?).map_err(|_| Error::Invalid("block length"))?;
    let header = match block_type {
        WBT_TILE_SIMPLE => SIMPLE_HEADER,
        WBT_TILE_FIRST => FIRST_HEADER,
        WBT_TILE_UPGRADE => UPGRADE_HEADER,
        _ => return Err(Error::Invalid("block type inside a progressive region")),
    };
    if len < header {
        return Err(Error::Invalid("progressive tile shorter than its header"));
    }
    let block = buf.get(..len).ok_or(Error::Truncated)?;
    let quant_idx = [u8_at(block, 6)?, u8_at(block, 7)?, u8_at(block, 8)?];
    let x_idx = u16_at(block, 9)?;
    let y_idx = u16_at(block, 11)?;
    let tile = match block_type {
        WBT_TILE_SIMPLE => {
            let lens = [14, 16, 18, 20].map(|o| u16_at(block, o).map(usize::from));
            let [y, cb, cr, tail] =
                split(&block[header..], [lens[0]?, lens[1]?, lens[2]?, lens[3]?])?;
            Tile::Simple(TileSimple {
                quant_idx,
                x_idx,
                y_idx,
                flags: u8_at(block, 13)?,
                data: [y, cb, cr],
                tail,
            })
        }
        WBT_TILE_FIRST => {
            let lens = [15, 17, 19, 21].map(|o| u16_at(block, o).map(usize::from));
            let [y, cb, cr, tail] =
                split(&block[header..], [lens[0]?, lens[1]?, lens[2]?, lens[3]?])?;
            Tile::First(TileFirst {
                quant_idx,
                x_idx,
                y_idx,
                flags: u8_at(block, 13)?,
                progressive_quality: u8_at(block, 14)?,
                data: [y, cb, cr],
                tail,
            })
        }
        _ => {
            let l = [14, 16, 18, 20, 22, 24].map(|o| u16_at(block, o).map(usize::from));
            let [ys, yr, cs, cr_, rs, rr] =
                split(&block[header..], [l[0]?, l[1]?, l[2]?, l[3]?, l[4]?, l[5]?])?;
            Tile::Upgrade(TileUpgrade {
                quant_idx,
                x_idx,
                y_idx,
                progressive_quality: u8_at(block, 13)?,
                srl: [ys, cs, rs],
                raw: [yr, cr_, rr],
            })
        }
    };
    Ok((tile, len))
}

// ---------------------------------------------------------------------------------------------
// Bit streams

/// MSB-first bit reader (3.2.8.1.5.2.1: "abc", "defg" gives the byte "abcdefgh").
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.pos >> 3)?;
        let b = (byte >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Some(u32::from(b))
    }

    fn read(&mut self, n: u32) -> Result<u32, Error> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit().ok_or(Error::Truncated)?;
        }
        Ok(v)
    }
}

/// The Simplified Run-Length decoder (3.1.8.1.5): the zero-run engine of RLGR with `KP` starting at 8 and no
/// Golomb-Rice coding of the nonzero values, which are a sign bit and a unary magnitude.
///
/// The stream is one run of elements across all the bands of a component: a band that gets no bits, or an
/// element that is read from the raw buffer, does not appear in it, and a zero run continues across them.
struct Srl<'a> {
    bits: Bits<'a>,
    kp: u32,
    /// Zeros of the current run still to hand out.
    pending: u64,
    /// A run has been read, so the next element after `pending` is a nonzero value.
    value_next: bool,
    /// The stream ended inside a run: every later element is zero.
    ended: bool,
}

impl<'a> Srl<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            bits: Bits::new(data),
            kp: 8,
            pending: 0,
            value_next: false,
            ended: false,
        }
    }

    /// One zero run: chunks of `1 << K` zeros each introduced by a "0" bit, then a "1" bit and `K` bits of
    /// remainder. A stream that ends inside the run (the specification's example 4.1.2.1.5 does, after
    /// its final "0") ends the run there and every later element is zero.
    fn read_run(&mut self) -> u64 {
        let mut nz = 0u64;
        loop {
            let k = self.kp / 8;
            match self.bits.bit() {
                None => {
                    self.ended = true;
                    return nz;
                }
                Some(0) => {
                    nz = nz.saturating_add(1u64 << k);
                    self.kp = (self.kp + 4).min(80);
                }
                Some(_) => {
                    let Ok(rem) = self.bits.read(k) else {
                        self.ended = true;
                        return nz;
                    };
                    self.kp = self.kp.saturating_sub(6);
                    return nz.saturating_add(u64::from(rem));
                }
            }
        }
    }

    /// The next element of an upgrade pass that encodes `n_bits` bits of magnitude (3.1.8.1.5.2).
    fn next(&mut self, n_bits: u32) -> Result<i32, Error> {
        loop {
            if self.pending > 0 {
                self.pending -= 1;
                return Ok(0);
            }
            if self.ended {
                return Ok(0);
            }
            if !self.value_next {
                self.pending = self.read_run();
                self.value_next = true;
                continue;
            }
            self.value_next = false;
            let negative = self.bits.bit().ok_or(Error::Truncated)? == 1;
            let max = (1u32 << n_bits) - 1;
            let mut mag = 1u32;
            while mag < max {
                if self.bits.bit().ok_or(Error::Truncated)? == 1 {
                    break;
                }
                mag += 1;
            }
            let m = i32::try_from(mag).map_err(|_| Error::Invalid("SRL magnitude"))?;
            return Ok(if negative { -m } else { m });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Coefficients

/// A run of coefficients of one band within a tile component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Number of coefficients.
    pub len: usize,
    /// Whether this is the LL band: its first-pass values are deltas, it has no sign state, and an
    /// upgrade always reads its bits raw and unsigned.
    pub ll: bool,
}

/// The ten band segments of a tile component in coefficient order (HL1 first, LL3 last).
///
/// Without Reduce-Extrapolate this is the layout of [`rfx`] (32, 16 and 8 squared). With it the sizes follow
/// the pass sizes of 3.2.8.1.2.2: 33 low and 31 high at level 1, 17 and 16 at level 2, 9 and 8 at level 3,
/// so HL1 and LH1 are 31 x 33, HH1 31 x 31, HL2 and LH2 16 x 17, HH2 16 x 16, HL3 and LH3 8 x 9, HH3 8 x 8
/// and LL3 9 x 9 (rows by columns, Figure 3 of the specification); these sum to 4096.
#[must_use]
pub fn tile_layout(reduce_extrapolate: bool) -> [Segment; 10] {
    let lens: [usize; 10] = if reduce_extrapolate {
        rfx::RE_BAND_LENS
    } else {
        Band::ALL.map(|b| b.side() * b.side())
    };
    let mut out = [Segment { len: 0, ll: false }; 10];
    for (i, s) in out.iter_mut().enumerate() {
        *s = Segment {
            len: lens[i],
            ll: i == 9,
        };
    }
    out
}

/// The decoder's copy of the unquantised DWT data ("Current frame") of one tile component and its
/// persistent progressive state, the sign tri-state (3.3.8.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coeffs {
    /// `DecDwtQ`, in the regular quantised domain (the unit of the region's `quantVals`).
    pub dwt: Vec<i32>,
    /// `Sign` of each element: -1, 0 or 1. Meaningless for LL elements, which are always 0.
    pub sign: Vec<i8>,
}

impl Coeffs {
    /// All zero, `n` elements.
    #[must_use]
    pub fn new(n: usize) -> Self {
        Self {
            dwt: vec![0; n],
            sign: vec![0; n],
        }
    }

    fn check(&self, layout: &[Segment], bit_pos: &[u8]) -> Result<(), Error> {
        let total = layout.iter().try_fold(0usize, |a, s| a.checked_add(s.len));
        if total != Some(self.dwt.len()) || bit_pos.len() != layout.len() {
            return Err(Error::Invalid("progressive band layout"));
        }
        if bit_pos.iter().any(|&b| b > 15) {
            return Err(Error::Invalid("progressive bit position above 15"));
        }
        Ok(())
    }

    /// The first progressive pass (3.3.8.2.1.1), also the whole of a simple tile (all `bit_pos` zero).
    ///
    /// `data` is RLGR1 over all the segments as one block. The Persistent progressive state is cleared; for
    /// an original tile (`diff` false) the tile is zeroed; the LL deltas are summed, even for a difference
    /// tile; the sign of every non-LL element is recorded; every element is multiplied by its band's `PQF`
    /// (`1 << bit_pos`) and added to `dwt`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a layout that does not match `dwt` or a bit position above 15; otherwise as
    /// [`rfx::rlgr_decode`] (the input must hold every coefficient).
    pub fn first_pass(
        &mut self,
        layout: &[Segment],
        bit_pos: &[u8],
        data: &[u8],
        diff: bool,
    ) -> Result<(), Error> {
        self.check(layout, bit_pos)?;
        let mut coded = vec![0i16; self.dwt.len()];
        rfx::rlgr_decode(Rlgr::Rlgr1, data, &mut coded)?;
        if !diff {
            self.dwt.fill(0);
        }
        self.sign.fill(0);
        let mut at = 0;
        for (seg, &bp) in layout.iter().zip(bit_pos) {
            let pqf = 1i64 << bp;
            let mut run = 0i32;
            for i in at..at + seg.len {
                let v = i32::from(coded[i]);
                let q = if seg.ll {
                    run = run.saturating_add(v);
                    run
                } else {
                    self.sign[i] = match v.signum() {
                        1 => 1,
                        -1 => -1,
                        _ => 0,
                    };
                    v
                };
                self.dwt[i] = sat32(i64::from(self.dwt[i]) + i64::from(q) * pqf);
            }
            at += seg.len;
        }
        Ok(())
    }

    /// An upgrade pass (3.3.8.2.1.2) from the bit positions `prev` (recorded by the pass before) to `target`.
    ///
    /// Per band the pass carries `prev - target` bits of magnitude; a band with none is skipped. An LL
    /// element is read raw, unsigned, and added. A non-LL element whose sign is positive or negative is
    /// read raw and added or subtracted; one whose sign is zero is the next element of the SRL stream
    /// (signed), added, and sets the sign. Added values are multiplied by the new `PQF`, `1 << target`.
    /// Octets left in either stream are ignored (the specification pads the SRL stream with a zero octet).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a layout that does not match, a bit position above 15 or a `target` above its
    /// `prev` (a pass cannot take bits away); [`Error::Truncated`] when a stream ends inside an element.
    pub fn upgrade_pass(
        &mut self,
        layout: &[Segment],
        prev: &[u8],
        target: &[u8],
        srl: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        self.check(layout, prev)?;
        self.check(layout, target)?;
        if prev.iter().zip(target).any(|(p, t)| t > p) {
            return Err(Error::Invalid("progressive upgrade raises a bit position"));
        }
        let mut srl = Srl::new(srl);
        let mut raw = Bits::new(raw);
        let mut at = 0;
        for ((seg, &p), &t) in layout.iter().zip(prev).zip(target) {
            let n_bits = u32::from(p - t);
            let end = at + seg.len;
            if n_bits > 0 {
                let pqf = 1i64 << t;
                for i in at..end {
                    let delta = if seg.ll {
                        i64::from(raw.read(n_bits)?)
                    } else {
                        match self.sign[i] {
                            1 => i64::from(raw.read(n_bits)?),
                            -1 => -i64::from(raw.read(n_bits)?),
                            _ => {
                                let v = srl.next(n_bits)?;
                                self.sign[i] = match v.signum() {
                                    1 => 1,
                                    -1 => -1,
                                    _ => 0,
                                };
                                i64::from(v)
                            }
                        }
                    };
                    self.dwt[i] = sat32(i64::from(self.dwt[i]) + delta * pqf);
                }
            }
            at = end;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Tile state and the decoder

/// What a pass did to a tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileKind {
    /// A simple tile.
    Simple,
    /// A first progressive pass.
    First,
    /// An upgrade pass.
    Upgrade,
}

/// The persistent state of one tile (3.3.1.2, 3.3.1.3): three components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileState {
    /// Y, Cb, Cr.
    pub components: [Coeffs; 3],
    /// The bit position of each band (coefficient order) of each component after the last pass.
    pub bit_pos: [[u8; 10]; 3],
    /// The region's regular quantisation tables used by the last pass, per component.
    pub quant: [ComponentQuant; 3],
    /// Whether the tile was coded with the Reduce-Extrapolate DWT.
    pub reduce_extrapolate: bool,
}

impl TileState {
    fn new(reduce_extrapolate: bool) -> Self {
        let n: usize = tile_layout(reduce_extrapolate).iter().map(|s| s.len).sum();
        Self {
            components: [Coeffs::new(n), Coeffs::new(n), Coeffs::new(n)],
            bit_pos: [[0; 10]; 3],
            quant: [ComponentQuant::default(); 3],
            reduce_extrapolate,
        }
    }

    /// Whether every band of every component is at bit position zero (no further upgrade pass can add bits).
    #[must_use]
    pub fn complete(&self) -> bool {
        self.bit_pos.iter().all(|c| c.iter().all(|&b| b == 0))
    }

    /// The tile as XRGB pixels.
    ///
    /// Each component is dequantised (a left shift by the region's factor minus one, the rule of
    /// [`rfx::decode_subbands`]), run through the inverse DWT ([`rfx::inverse_dwt`], or
    /// [`rfx::inverse_dwt_reduce_extrapolate`] for a Reduce-Extrapolate tile) and converted with
    /// [`rfx::ycbcr_to_xrgb`].
    ///
    /// What the specification fixes: the band sizes and the 33 + 31 first pass with its appended zero and
    /// dropped 65th sample (3.2.8.1.2.2, 3.3.8.2.2, Figure 3), that the progressive values are added to the
    /// region's `quantVals` (2.2.4.2.1.5.2), and that the colour conversion is MS-RDPRFX's (3.3.8.2.3).
    /// UNVERIFIED: the specification gives no pixel example for progressive, the lifting rounding and the
    /// colour conversion are [`rfx`]'s (the first a fit to the MS-RDPRFX dumps, the second within one of
    /// them), and the fixed-point format and the meaning of a factor of 0 to 5 are not stated.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a quantisation factor of zero.
    pub fn pixels(&self) -> Result<Vec<u32>, Error> {
        let layout = tile_layout(self.reduce_extrapolate);
        let mut planes = Vec::with_capacity(3);
        for (c, q) in self.components.iter().zip(&self.quant) {
            let mut bands = c.dwt.clone();
            let mut at = 0;
            for (band, seg) in Band::ALL.into_iter().zip(&layout) {
                let factor = q.get(band);
                if factor == 0 {
                    return Err(Error::Invalid("progressive quantization factor of zero"));
                }
                for v in &mut bands[at..at + seg.len] {
                    *v = sat32(i64::from(*v) << (factor - 1));
                }
                at += seg.len;
            }
            planes.push(if self.reduce_extrapolate {
                rfx::inverse_dwt_reduce_extrapolate(&bands)
            } else {
                rfx::inverse_dwt(&bands)
            });
        }
        Ok((0..TILE_COEFFS)
            .map(|i| rfx::ycbcr_to_xrgb(planes[0][i], planes[1][i], planes[2][i]))
            .collect())
    }
}

/// One tile a [`Decoder`] applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// `xIdx`.
    pub x_idx: u16,
    /// `yIdx`.
    pub y_idx: u16,
    /// Which pass.
    pub kind: TileKind,
}

/// What [`Decoder::process`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Tiles applied, in stream order.
    pub applied: Vec<Applied>,
    /// Regions outside a frame begin and end, which the decoder MUST ignore (2.2.4.2.1.5).
    pub ignored_regions: usize,
    /// Frame begin blocks seen.
    pub frames: usize,
}

/// The progressive decoder state of one surface: a [`TileState`] per tile position.
#[derive(Debug, Clone)]
pub struct Decoder {
    tiles: BTreeMap<(u16, u16), TileState>,
    max_tiles_per_call: usize,
    max_tile_contexts: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// A decoder with [`DEFAULT_MAX_TILES_PER_CALL`] and [`DEFAULT_MAX_TILE_CONTEXTS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_TILES_PER_CALL, DEFAULT_MAX_TILE_CONTEXTS)
    }

    /// A decoder that applies at most `max_tiles_per_call` tiles per [`Decoder::process`] (the work budget:
    /// a tile is 61 KiB of state and 12,288 coefficients of decoding) and keeps at most `max_tile_contexts`
    /// tiles (the memory budget).
    #[must_use]
    pub fn with_limits(max_tiles_per_call: usize, max_tile_contexts: usize) -> Self {
        Self {
            tiles: BTreeMap::new(),
            max_tiles_per_call,
            max_tile_contexts,
        }
    }

    /// The state of the tile at `(x_idx, y_idx)`.
    #[must_use]
    pub fn tile(&self, x_idx: u16, y_idx: u16) -> Option<&TileState> {
        self.tiles.get(&(x_idx, y_idx))
    }

    /// The number of tile contexts held.
    #[must_use]
    pub fn tile_count(&self) -> usize {
        self.tiles.len()
    }

    /// Forget every tile (the surface was deleted or its encoding context was).
    pub fn reset(&mut self) {
        self.tiles.clear();
    }

    /// Parse `stream` (a `bitmapData` of `RDPGFX_WIRE_TO_SURFACE_PDU_2`) and apply its tiles.
    ///
    /// Regions are applied only between a frame begin and a frame end; others are counted and ignored.
    /// The tile count is checked against the per-call budget before any tile is decoded. A tile that fails
    /// leaves its own state as it was (earlier tiles of the call stay applied).
    ///
    /// # Errors
    ///
    /// Anything [`parse_blocks`] says; [`Error::Invalid`] when the stream holds more tiles than the budget,
    /// a new tile would exceed the context budget, an upgrade has no tile to upgrade, a pass is coded with a
    /// different DWT than the tile's first, or an upgrade raises a bit position; [`Error::Truncated`] when a
    /// tile's data runs out.
    pub fn process(&mut self, stream: &[u8]) -> Result<Outcome, Error> {
        let blocks = parse_blocks(stream)?;
        let total: usize = blocks
            .iter()
            .map(|b| match b {
                Block::Region(r) => r.tiles.len(),
                _ => 0,
            })
            .fold(0usize, usize::saturating_add);
        if total > self.max_tiles_per_call {
            return Err(Error::Invalid(
                "progressive stream has more tiles than the limit",
            ));
        }
        let mut out = Outcome::default();
        let mut in_frame = false;
        for b in &blocks {
            match b {
                Block::FrameBegin { .. } => {
                    in_frame = true;
                    out.frames += 1;
                }
                Block::FrameEnd => in_frame = false,
                Block::Region(r) if in_frame => {
                    for t in &r.tiles {
                        out.applied.push(self.apply(r, t)?);
                    }
                }
                Block::Region(_) => out.ignored_regions += 1,
                _ => {}
            }
        }
        Ok(out)
    }

    fn apply(&mut self, region: &Region<'_>, tile: &Tile<'_>) -> Result<Applied, Error> {
        let re = region.reduce_extrapolate();
        let layout = tile_layout(re);
        let (x_idx, y_idx) = tile.position();
        let key = (x_idx, y_idx);
        let existing = self.tiles.get(&key);
        if existing.is_none() && self.tiles.len() >= self.max_tile_contexts {
            return Err(Error::Invalid("progressive tile context limit"));
        }
        let upgrade = matches!(tile, Tile::Upgrade(_));
        // A first pass and a simple tile restart the tile; a difference tile keeps its reference.
        let mut st = match existing {
            Some(s) if s.reduce_extrapolate == re => s.clone(),
            Some(_) if upgrade => {
                return Err(Error::Invalid("progressive upgrade with a different DWT"));
            }
            None if upgrade => {
                return Err(Error::Invalid("progressive upgrade without a first pass"));
            }
            _ => TileState::new(re),
        };
        let q = tile.quant_idx();
        for (c, slot) in st.quant.iter_mut().enumerate() {
            *slot = *region
                .quant_vals
                .get(usize::from(q[c]))
                .ok_or(Error::Invalid("progressive tile quantization index"))?;
        }
        let target = |c: usize, quality: u8| -> Result<[u8; 10], Error> {
            if quality == FULL_QUALITY {
                return Ok([0; 10]);
            }
            let pq = region
                .quant_prog_vals
                .get(usize::from(quality))
                .ok_or(Error::Invalid("progressive tile quality index"))?;
            Ok(pq.components[c].in_band_order())
        };
        let kind = match tile {
            Tile::Simple(t) => {
                let diff = t.flags & RFX_TILE_DIFFERENCE != 0;
                for c in 0..3 {
                    st.components[c].first_pass(&layout, &[0; 10], t.data[c], diff)?;
                    st.bit_pos[c] = [0; 10];
                }
                TileKind::Simple
            }
            Tile::First(t) => {
                let diff = t.flags & RFX_TILE_DIFFERENCE != 0;
                for c in 0..3 {
                    let bp = target(c, t.progressive_quality)?;
                    st.components[c].first_pass(&layout, &bp, t.data[c], diff)?;
                    st.bit_pos[c] = bp;
                }
                TileKind::First
            }
            Tile::Upgrade(t) => {
                for c in 0..3 {
                    let bp = target(c, t.progressive_quality)?;
                    st.components[c].upgrade_pass(
                        &layout,
                        &st.bit_pos[c].clone(),
                        &bp,
                        t.srl[c],
                        t.raw[c],
                    )?;
                    st.bit_pos[c] = bp;
                }
                TileKind::Upgrade
            }
        };
        self.tiles.insert(key, st);
        Ok(Applied { x_idx, y_idx, kind })
    }
}

// ---------------------------------------------------------------------------------------------
// Encoder
//
// The inverse of the coefficient decoder and the block parser above. The target of a pass is the
// full-precision coefficient array of a tile component in the region's regular quantised domain
// (what `Coeffs::dwt` holds once every pass has been applied); a pass at bit positions `bp`
// carries each band truncated to `bp` bits. Truncation is of the magnitude (toward zero) for a
// band with a sign, and an arithmetic shift for LL (whose upgrade bits are unsigned), the
// choices 3.1.8.1.3 states. The passes work with either layout. A difference tile is the same
// pair of passes applied to the difference from the reference (3.2.8.1.4), see `SentCoeffs`.

/// The most elements the SRL and first-pass encoders accept: the size of one tile component.
const MAX_ENCODE_ELEMENTS: usize = 4096;

fn check_layout(layout: &[Segment], len: usize, bit_pos: &[u8]) -> Result<(), Error> {
    let total = layout.iter().try_fold(0usize, |a, s| a.checked_add(s.len));
    if total != Some(len) || len > MAX_ENCODE_ELEMENTS || bit_pos.len() != layout.len() {
        return Err(Error::Invalid("progressive band layout"));
    }
    if bit_pos.iter().any(|&b| b > 15) {
        return Err(Error::Invalid("progressive bit position above 15"));
    }
    Ok(())
}

/// `v` at bit position `bp` (3.1.8.1.3): the magnitude is shifted (rounding toward zero), except for
/// LL, which is shifted arithmetically (toward minus infinity).
fn prog_quantize(v: i64, bp: u8, ll: bool) -> i64 {
    if ll {
        v >> bp
    } else if v < 0 {
        -((-v) >> bp)
    } else {
        v >> bp
    }
}

/// Encode the first pass (3.3.8.2.1.1) of one tile component: the bytes [`Coeffs::first_pass`]
/// decodes (RLGR1 over all the bands, LL3 delta coded) to `target` truncated to `bit_pos`.
/// Also the data of a simple tile, with every bit position zero.
///
/// # Errors
///
/// [`Error::Invalid`] for a layout that does not match `target`, a bit position above 15, or a
/// truncated value or LL delta that does not fit the 16 bits RLGR carries.
pub fn encode_first_pass(
    layout: &[Segment],
    bit_pos: &[u8],
    target: &[i32],
) -> Result<Vec<u8>, Error> {
    check_layout(layout, target.len(), bit_pos)?;
    let mut coded = vec![0i16; target.len()];
    let mut at = 0;
    for (seg, &bp) in layout.iter().zip(bit_pos) {
        let mut prev = 0i64;
        for i in at..at + seg.len {
            let q = prog_quantize(i64::from(target[i]), bp, seg.ll);
            let c = if seg.ll {
                let d = q - prev;
                prev = q;
                d
            } else {
                q
            };
            coded[i] = i16::try_from(c)
                .map_err(|_| Error::Invalid("progressive coefficient beyond 16 bits"))?;
        }
        at += seg.len;
    }
    rfx::rlgr_encode(Rlgr::Rlgr1, &coded)
}

/// The Simplified Run-Length encoder (3.1.8.1.5), the inverse of `Srl`: alternating zero runs and
/// signed values. A run is `1 << k` chunks, each a "0" bit, then a "1" bit and `k` remainder bits,
/// with `k = kp / 8`; a value is a sign bit and a unary magnitude. Zeros after the last value are
/// written as whole chunks, the last one reaching past the elements (as the "0" that ends the stream
/// of 4.1.2.1.5 does), and a zero octet follows the last octet (3.1.8.1.5: always emitted; the
/// streams printed in 4.1.2 leave it out).
struct SrlWriter {
    w: rfx::BitWriter,
    kp: u32,
    zeros: u64,
}

impl SrlWriter {
    fn new() -> Self {
        Self {
            w: rfx::BitWriter::new(),
            kp: 8,
            zeros: 0,
        }
    }

    /// The stream: the trailing zero run, the padding of the last octet and the extra zero octet.
    fn finish(mut self) -> Vec<u8> {
        while self.zeros > 0 {
            let k = self.kp / 8;
            self.w.bit(0);
            self.zeros = self.zeros.saturating_sub(1u64 << k);
            self.kp = (self.kp + 4).min(80);
        }
        let mut out = self.w.out;
        out.push(0);
        out
    }

    /// One element of an upgrade band of `n_bits` bits; `v` is its signed value.
    fn element(&mut self, v: i64, n_bits: u32) {
        if v == 0 {
            self.zeros += 1;
            return;
        }
        let mut run = self.zeros;
        self.zeros = 0;
        loop {
            let k = self.kp / 8;
            if run >= 1u64 << k {
                self.w.bit(0);
                run -= 1u64 << k;
                self.kp = (self.kp + 4).min(80);
            } else {
                self.w.bit(1);
                self.w.bits(k, u32::try_from(run).unwrap_or(0));
                self.kp = self.kp.saturating_sub(6);
                break;
            }
        }
        self.w.bit(u32::from(v < 0));
        let max = (1u64 << n_bits) - 1;
        let m = v.unsigned_abs();
        for _ in 1..m {
            self.w.bit(0);
        }
        if m < max {
            self.w.bit(1);
        }
    }
}

/// Encode an upgrade pass (3.3.8.2.1.2) of one tile component from the bit positions `prev` to
/// `target_bp`, for the full-precision coefficients `target`: returns `(srl, raw)`, the two
/// streams [`Coeffs::upgrade_pass`] reads.
///
/// An element is raw when it is LL or when its sign is already known, which is when its value
/// shifted by the previous bit position is nonzero (the decoder learns a sign in the first pass or
/// when an SRL element is nonzero); every other element goes through the SRL stream.
///
/// # Errors
///
/// [`Error::Invalid`] for a layout that does not match `target`, a bit position above 15 or a
/// `target_bp` above its `prev`.
pub fn encode_upgrade_pass(
    layout: &[Segment],
    prev: &[u8],
    target_bp: &[u8],
    target: &[i32],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    check_layout(layout, target.len(), prev)?;
    check_layout(layout, target.len(), target_bp)?;
    if prev.iter().zip(target_bp).any(|(p, t)| t > p) {
        return Err(Error::Invalid("progressive upgrade raises a bit position"));
    }
    let mut srl = SrlWriter::new();
    let mut raw = rfx::BitWriter::new();
    let mut at = 0;
    for ((seg, &p), &t) in layout.iter().zip(prev).zip(target_bp) {
        let n_bits = u32::from(p - t);
        if n_bits > 0 {
            for &v in &target[at..at + seg.len] {
                let v = i64::from(v);
                if seg.ll {
                    raw.bits(n_bits, low_bits(v >> t, n_bits));
                } else {
                    let m = v.abs();
                    if m >> p != 0 {
                        raw.bits(n_bits, low_bits(m >> t, n_bits));
                    } else {
                        let s = m >> t;
                        srl.element(if v < 0 { -s } else { s }, n_bits);
                    }
                }
            }
        }
        at += seg.len;
    }
    Ok((srl.finish(), raw.out))
}

// --- the reference state of the encoder ---

/// The encoder's side of one tile component across passes and frames: the counterpart of [`Coeffs`].
///
/// What is being sent is `SB` (3.2.8.1.5.1): the quantised coefficients of the frame for an original tile,
/// their difference from the reference for a difference tile. The reference (`Ref`, 3.1.8.1.4) is what the
/// decoder holds: the reference before the first pass (zero for an original tile, 3.2.8.1.4) plus `SB`
/// quantised to the bit position of the last pass (`Ref = Ref + DTS`, 3.2.8.1.5.3). It is computed here
/// from that formula, not by running the decoder. The upgrade passes send the remaining bits of `SB`, and
/// a sign is "known" from `SB`, not from the reference (3.2.8.1.5.2, `DAS`).
///
/// The state assumes that every stream it returns reaches the decoder and is applied. A pass whose
/// streams do not fit a tile block (a 16-bit length each) is refused and leaves the state alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCoeffs {
    base: Vec<i32>,
    sent: Vec<i32>,
    /// Empty until a first pass.
    bit_pos: Vec<u8>,
}

impl SentCoeffs {
    /// An empty reference of `n` elements.
    #[must_use]
    pub fn new(n: usize) -> Self {
        Self {
            base: vec![0; n],
            sent: vec![0; n],
            bit_pos: Vec::new(),
        }
    }

    /// The reference, for the band layout of the last pass: what [`Coeffs::dwt`] is on a decoder that
    /// applied every pass.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a layout that does not match.
    pub fn reference(&self, layout: &[Segment]) -> Result<Vec<i32>, Error> {
        if self.bit_pos.is_empty() {
            return Ok(vec![0; self.base.len()]);
        }
        check_layout(layout, self.base.len(), &self.bit_pos)?;
        let mut out = self.base.clone();
        let mut at = 0;
        for (seg, &bp) in layout.iter().zip(&self.bit_pos) {
            for i in at..at + seg.len {
                let q = prog_quantize(i64::from(self.sent[i]), bp, seg.ll);
                out[i] = sat32(i64::from(out[i]) + q * (1i64 << bp));
            }
            at += seg.len;
        }
        Ok(out)
    }

    /// The first pass of a frame at `bit_pos` for the quantised coefficients `target` (`DwtQ`): the data
    /// [`Coeffs::first_pass`] reads with `diff` equal to `difference`. A difference tile sends
    /// `target - reference`.
    ///
    /// # Errors
    ///
    /// As [`encode_first_pass`]; the state is unchanged on error.
    pub fn first_pass(
        &mut self,
        layout: &[Segment],
        bit_pos: &[u8],
        target: &[i32],
        difference: bool,
    ) -> Result<Vec<u8>, Error> {
        check_layout(layout, target.len(), bit_pos)?;
        if target.len() != self.base.len() {
            return Err(Error::Invalid("progressive band layout"));
        }
        let base = if difference {
            self.reference(layout)?
        } else {
            vec![0; target.len()]
        };
        let sent: Vec<i32> = target
            .iter()
            .zip(&base)
            .map(|(&t, &r)| t.saturating_sub(r))
            .collect();
        let data = encode_first_pass(layout, bit_pos, &sent)?;
        len16(data.len())?;
        self.base = base;
        self.sent = sent;
        self.bit_pos = bit_pos.to_vec();
        Ok(data)
    }

    /// An upgrade pass to `bit_pos`: returns `(srl, raw)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] without a first pass; otherwise as [`encode_upgrade_pass`]. The state is
    /// unchanged on error.
    pub fn upgrade_pass(
        &mut self,
        layout: &[Segment],
        bit_pos: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if self.bit_pos.is_empty() {
            return Err(Error::Invalid("progressive upgrade without a first pass"));
        }
        let out = encode_upgrade_pass(layout, &self.bit_pos, bit_pos, &self.sent)?;
        len16(out.0.len())?;
        len16(out.1.len())?;
        self.bit_pos = bit_pos.to_vec();
        Ok(out)
    }
}

/// The first pass of a tile, as [`TileEncoder::first_pass`] built it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFirstPass {
    /// Whether this is a difference tile: the tile block's `flags` must then be [`RFX_TILE_DIFFERENCE`].
    pub difference: bool,
    /// `yData`, `cbData`, `crData`.
    pub data: [Vec<u8>; 3],
}

/// An upgrade pass of a tile, as [`TileEncoder::upgrade_pass`] built it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedUpgrade {
    /// `ySrlData`, `cbSrlData`, `crSrlData`.
    pub srl: [Vec<u8>; 3],
    /// `yRawData`, `cbRawData`, `crRawData`.
    pub raw: [Vec<u8>; 3],
}

#[derive(Debug, Clone)]
struct SentTile {
    components: [SentCoeffs; 3],
    quant: [ComponentQuant; 3],
    reduce_extrapolate: bool,
}

/// The encoder's state of one tile position (3.1.8.1.4): one per tile the peer's decoder keeps.
///
/// A tile is sent as a difference tile when that leaves more zeros in the non-LL bands of the Y component
/// than the original would; a tie, a first frame, a changed DWT method or changed regular quantisation
/// tables give an original tile. The tie and first-frame rules are 3.2.8.1.4; the last two are this
/// crate's: the reference is a number in the domain of one region table and one band layout.
///
/// A stream that holds difference tiles uses sub-band diffing: its context block should carry
/// [`RFX_SUBBAND_DIFFING`] (2.2.4.2.1.3).
///
/// Call [`TileEncoder::reset`] when the peer forgets the tile (its surface or encoding context is gone).
#[derive(Debug, Clone, Default)]
pub struct TileEncoder {
    state: Option<SentTile>,
}

impl TileEncoder {
    /// A tile that has not been sent.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget the reference: the next tile is an original tile.
    pub fn reset(&mut self) {
        self.state = None;
    }

    /// The reference of one component (0 to 2), in the band order of the last pass; `None` before the first
    /// pass or for a component that does not exist.
    #[must_use]
    pub fn reference(&self, component: usize) -> Option<Vec<i32>> {
        let st = self.state.as_ref()?;
        let layout = tile_layout(st.reduce_extrapolate);
        st.components.get(component)?.reference(&layout).ok()
    }

    /// The first pass of a new frame of this tile.
    ///
    /// `target` is the quantised coefficients of Y, Cb and Cr in the domain of `quant`
    /// ([`tile_to_coefficients`], or [`tile_to_coefficients_reduce_extrapolate`] with
    /// `reduce_extrapolate`), and `bit_pos` the bit positions of the progressive stage (all zero for a
    /// simple tile or full quality). The region that carries the result, and the regions of the upgrades
    /// after it, must name these tables and this DWT method.
    ///
    /// # Errors
    ///
    /// As [`encode_first_pass`], and [`Error::Invalid`] for a component longer than a tile block holds;
    /// the state is unchanged on error.
    pub fn first_pass(
        &mut self,
        target: &[Vec<i32>; 3],
        quant: &[ComponentQuant; 3],
        reduce_extrapolate: bool,
        bit_pos: &[[u8; 10]; 3],
    ) -> Result<EncodedFirstPass, Error> {
        let layout = tile_layout(reduce_extrapolate);
        if target.iter().any(|t| t.len() != TILE_COEFFS) {
            return Err(Error::Invalid("progressive tile is not 4096 coefficients"));
        }
        let usable = self
            .state
            .as_ref()
            .filter(|s| s.reduce_extrapolate == reduce_extrapolate && s.quant == *quant);
        let difference = match usable {
            Some(s) => {
                let reference = s.components[0].reference(&layout)?;
                let non_ll = TILE_COEFFS - layout[9].len;
                let original = target[0][..non_ll].iter().filter(|&&v| v == 0).count();
                let diff = target[0][..non_ll]
                    .iter()
                    .zip(&reference)
                    .filter(|(t, r)| t == r)
                    .count();
                diff > original
            }
            None => false,
        };
        let mut components = match usable {
            Some(s) => s.components.clone(),
            None => [0, 1, 2].map(|_| SentCoeffs::new(TILE_COEFFS)),
        };
        let mut data = [Vec::new(), Vec::new(), Vec::new()];
        for c in 0..3 {
            data[c] = components[c].first_pass(&layout, &bit_pos[c], &target[c], difference)?;
        }
        self.state = Some(SentTile {
            components,
            quant: *quant,
            reduce_extrapolate,
        });
        Ok(EncodedFirstPass { difference, data })
    }

    /// An upgrade pass to `bit_pos`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] without a first pass or for a raised bit position; the state is unchanged on error.
    pub fn upgrade_pass(&mut self, bit_pos: &[[u8; 10]; 3]) -> Result<EncodedUpgrade, Error> {
        let st = self
            .state
            .as_ref()
            .ok_or(Error::Invalid("progressive upgrade without a first pass"))?;
        let layout = tile_layout(st.reduce_extrapolate);
        let mut components = st.components.clone();
        let mut out = EncodedUpgrade {
            srl: [Vec::new(), Vec::new(), Vec::new()],
            raw: [Vec::new(), Vec::new(), Vec::new()],
        };
        for c in 0..3 {
            let (srl, raw) = components[c].upgrade_pass(&layout, &bit_pos[c])?;
            out.srl[c] = srl;
            out.raw[c] = raw;
        }
        if let Some(st) = self.state.as_mut() {
            st.components = components;
        }
        Ok(out)
    }
}

/// Quantise the sub-bands of a plane (11.5 fixed point, the layout of [`rfx::Band::offset`], as
/// [`rfx::forward_dwt`] gives) into the regular quantised domain of a region's `quantVals`: each
/// value is divided by `2^(factor - 1)` rounding to nearest, the inverse of the shift in
/// [`TileState::pixels`]. The result is the `target` of the passes above (LL not differenced).
///
/// # Errors
///
/// [`Error::Invalid`] for a `bands` that is not 4096 long or a factor of zero.
pub fn quantize_bands(bands: &[i32], quant: &ComponentQuant) -> Result<Vec<i32>, Error> {
    quantize(bands, quant, &tile_layout(false))
}

/// [`quantize_bands`] for either band layout.
fn quantize(bands: &[i32], quant: &ComponentQuant, layout: &[Segment]) -> Result<Vec<i32>, Error> {
    if bands.len() != TILE_COEFFS {
        return Err(Error::Invalid("progressive bands are not 4096 values"));
    }
    let mut out = bands.to_vec();
    let mut at = 0;
    for (band, seg) in Band::ALL.into_iter().zip(layout) {
        let range = at..at + seg.len;
        at += seg.len;
        let f = quant.get(band);
        if f == 0 {
            return Err(Error::Invalid("progressive quantization factor of zero"));
        }
        let shift = u32::from(f) - 1;
        if shift == 0 {
            continue;
        }
        for v in &mut out[range] {
            *v = sat32((i64::from(*v) + (1i64 << (shift - 1))) >> shift);
        }
    }
    Ok(out)
}

/// The three quantised coefficient arrays of a 64 x 64 tile of `0x00RRGGBB` pixels (colour
/// conversion, the original forward DWT of [`rfx::forward_dwt`], [`quantize_bands`]).
///
/// # Errors
///
/// [`Error::Invalid`] for a pixel slice that is not 4096 long or a factor of zero.
pub fn tile_to_coefficients(
    pixels: &[u32],
    quants: &[ComponentQuant; 3],
) -> Result<[Vec<i32>; 3], Error> {
    let planes = rfx::tile_to_planes(pixels)?;
    let mut out: [Vec<i32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        out[c] = quantize_bands(&rfx::forward_dwt(&planes[c])?, &quants[c])?;
    }
    Ok(out)
}

/// [`tile_to_coefficients`] for a Reduce-Extrapolate region: the forward DWT is
/// [`rfx::forward_dwt_reduce_extrapolate`] and the bands are those of [`tile_layout`] with `true`.
///
/// # Errors
///
/// [`Error::Invalid`] for a pixel slice that is not 4096 long or a factor of zero.
pub fn tile_to_coefficients_reduce_extrapolate(
    pixels: &[u32],
    quants: &[ComponentQuant; 3],
) -> Result<[Vec<i32>; 3], Error> {
    let planes = rfx::tile_to_planes(pixels)?;
    let layout = tile_layout(true);
    let mut out: [Vec<i32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        let bands = rfx::forward_dwt_reduce_extrapolate(&planes[c])?;
        out[c] = quantize(&bands, &quants[c], &layout)?;
    }
    Ok(out)
}

// --- block builders ---

fn put_block(o: &mut Vec<u8>, block_type: u16, len: usize) -> Result<(), Error> {
    let len = u32::try_from(len).map_err(|_| Error::Invalid("block length"))?;
    o.extend_from_slice(&block_type.to_le_bytes());
    o.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

/// A block length constant as its four little-endian octets.
fn fixed_len(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(0).to_le_bytes()
}

/// The low `n` bits of `v` (two's complement for a negative `v`).
fn low_bits(v: i64, n: u32) -> u32 {
    u32::try_from(v & ((1i64 << n) - 1)).unwrap_or(0)
}

fn len16(n: usize) -> Result<u16, Error> {
    u16::try_from(n).map_err(|_| Error::Invalid("progressive tile component longer than 65535"))
}

/// `RFX_PROGRESSIVE_SYNC` (2.2.4.2.1.1).
#[must_use]
pub fn build_sync() -> Vec<u8> {
    let mut o = Vec::with_capacity(SYNC_LEN);
    o.extend_from_slice(&WBT_SYNC.to_le_bytes());
    o.extend_from_slice(&fixed_len(SYNC_LEN));
    o.extend_from_slice(&rfx::WF_MAGIC.to_le_bytes());
    o.extend_from_slice(&rfx::WF_VERSION_1_0.to_le_bytes());
    o
}

/// `RFX_PROGRESSIVE_CONTEXT` (2.2.4.2.1.3), tile size 0x40.
#[must_use]
pub fn build_context(ctx_id: u8, flags: u8) -> Vec<u8> {
    let mut o = Vec::with_capacity(CONTEXT_LEN);
    o.extend_from_slice(&WBT_CONTEXT.to_le_bytes());
    o.extend_from_slice(&fixed_len(CONTEXT_LEN));
    o.push(ctx_id);
    o.extend_from_slice(&TILE_SIZE_FIELD.to_le_bytes());
    o.push(flags);
    o
}

/// `RFX_PROGRESSIVE_FRAME_BEGIN` (2.2.4.2.1.2).
#[must_use]
pub fn build_frame_begin(frame_index: u32, region_count: u16) -> Vec<u8> {
    let mut o = Vec::with_capacity(FRAME_BEGIN_LEN);
    o.extend_from_slice(&WBT_FRAME_BEGIN.to_le_bytes());
    o.extend_from_slice(&fixed_len(FRAME_BEGIN_LEN));
    o.extend_from_slice(&frame_index.to_le_bytes());
    o.extend_from_slice(&region_count.to_le_bytes());
    o
}

/// `RFX_PROGRESSIVE_FRAME_END` (2.2.4.2.1.4).
#[must_use]
pub fn build_frame_end() -> Vec<u8> {
    let mut o = Vec::with_capacity(FRAME_END_LEN);
    o.extend_from_slice(&WBT_FRAME_END.to_le_bytes());
    o.extend_from_slice(&fixed_len(FRAME_END_LEN));
    o
}

fn put_component_quant(o: &mut Vec<u8>, q: &ComponentQuant, max: u8) -> Result<(), Error> {
    let n = [
        q.ll3, q.hl3, q.lh3, q.hh3, q.hl2, q.lh2, q.hh2, q.hl1, q.lh1, q.hh1,
    ];
    if n.iter().any(|&v| v > max) {
        return Err(Error::Invalid(
            "progressive quantisation value out of range",
        ));
    }
    for pair in n.chunks(2) {
        o.push(pair[0] | pair[1] << 4);
    }
    Ok(())
}

/// One tile block (2.2.4.2.1.5.3 to 2.2.4.2.1.5.5).
///
/// # Errors
///
/// [`Error::Invalid`] when a component is longer than 65535 octets.
pub fn build_tile(t: &Tile<'_>) -> Result<Vec<u8>, Error> {
    let mut o = Vec::new();
    match t {
        Tile::Simple(t) => {
            let lens = [
                t.data[0].len(),
                t.data[1].len(),
                t.data[2].len(),
                t.tail.len(),
            ];
            put_block(
                &mut o,
                WBT_TILE_SIMPLE,
                SIMPLE_HEADER + lens.iter().sum::<usize>(),
            )?;
            o.extend_from_slice(&t.quant_idx);
            o.extend_from_slice(&t.x_idx.to_le_bytes());
            o.extend_from_slice(&t.y_idx.to_le_bytes());
            o.push(t.flags);
            for l in lens {
                o.extend_from_slice(&len16(l)?.to_le_bytes());
            }
            for d in t.data {
                o.extend_from_slice(d);
            }
            o.extend_from_slice(t.tail);
        }
        Tile::First(t) => {
            let lens = [
                t.data[0].len(),
                t.data[1].len(),
                t.data[2].len(),
                t.tail.len(),
            ];
            put_block(
                &mut o,
                WBT_TILE_FIRST,
                FIRST_HEADER + lens.iter().sum::<usize>(),
            )?;
            o.extend_from_slice(&t.quant_idx);
            o.extend_from_slice(&t.x_idx.to_le_bytes());
            o.extend_from_slice(&t.y_idx.to_le_bytes());
            o.push(t.flags);
            o.push(t.progressive_quality);
            for l in lens {
                o.extend_from_slice(&len16(l)?.to_le_bytes());
            }
            for d in t.data {
                o.extend_from_slice(d);
            }
            o.extend_from_slice(t.tail);
        }
        Tile::Upgrade(t) => {
            let parts = [t.srl[0], t.raw[0], t.srl[1], t.raw[1], t.srl[2], t.raw[2]];
            let total: usize = parts.iter().map(|p| p.len()).sum();
            put_block(&mut o, WBT_TILE_UPGRADE, UPGRADE_HEADER + total)?;
            o.extend_from_slice(&t.quant_idx);
            o.extend_from_slice(&t.x_idx.to_le_bytes());
            o.extend_from_slice(&t.y_idx.to_le_bytes());
            o.push(t.progressive_quality);
            for p in parts {
                o.extend_from_slice(&len16(p.len())?.to_le_bytes());
            }
            for p in parts {
                o.extend_from_slice(p);
            }
        }
    }
    Ok(o)
}

/// `RFX_PROGRESSIVE_REGION` (2.2.4.2.1.5) with its tile blocks; `numTiles` and `tileDataSize`
/// come from `r.tiles`.
///
/// # Errors
///
/// [`Error::Invalid`] for no rectangle, more than seven `quantVals`, a regular quantisation value
/// above 15 or a progressive one above 8, a tile index or quality index that is not in the tables,
/// more than 255 progressive tables, more than 65535 rectangles or tiles, or a tile component
/// longer than 65535 octets.
pub fn build_region(r: &Region<'_>) -> Result<Vec<u8>, Error> {
    if r.rects.is_empty() {
        return Err(Error::Invalid("progressive region without rectangles"));
    }
    if r.quant_vals.len() > usize::from(MAX_QUANT_TABLES) {
        return Err(Error::Invalid("progressive region numQuant above 7"));
    }
    let num_rects =
        u16::try_from(r.rects.len()).map_err(|_| Error::Invalid("too many rectangles"))?;
    let num_prog = u8::try_from(r.quant_prog_vals.len())
        .map_err(|_| Error::Invalid("too many progressive quantisation tables"))?;
    let num_tiles = u16::try_from(r.tiles.len()).map_err(|_| Error::Invalid("too many tiles"))?;
    let mut tiles = Vec::new();
    for t in &r.tiles {
        if t.quant_idx()
            .iter()
            .any(|&q| usize::from(q) >= r.quant_vals.len())
        {
            return Err(Error::Invalid("progressive tile quantization index"));
        }
        if let Some(q) = t.progressive_quality() {
            if q != FULL_QUALITY && usize::from(q) >= r.quant_prog_vals.len() {
                return Err(Error::Invalid("progressive tile quality index"));
            }
        }
        tiles.extend(build_tile(t)?);
    }
    let tile_bytes = u32::try_from(tiles.len()).map_err(|_| Error::Invalid("tileDataSize"))?;
    let len = REGION_FIXED
        + r.rects.len() * RECT_LEN
        + r.quant_vals.len() * QUANT_LEN
        + r.quant_prog_vals.len() * PROG_QUANT_LEN
        + tiles.len();
    let mut o = Vec::with_capacity(len);
    put_block(&mut o, WBT_REGION, len)?;
    o.push(0x40);
    o.extend_from_slice(&num_rects.to_le_bytes());
    o.push(u8::try_from(r.quant_vals.len()).unwrap_or(0));
    o.push(num_prog);
    o.push(r.flags);
    o.extend_from_slice(&num_tiles.to_le_bytes());
    o.extend_from_slice(&tile_bytes.to_le_bytes());
    for q in &r.rects {
        for v in [q.x, q.y, q.width, q.height] {
            o.extend_from_slice(&v.to_le_bytes());
        }
    }
    for q in &r.quant_vals {
        put_component_quant(&mut o, q, 15)?;
    }
    for p in &r.quant_prog_vals {
        o.push(p.quality);
        for c in &p.components {
            put_component_quant(&mut o, c, 8)?;
        }
    }
    o.extend_from_slice(&tiles);
    Ok(o)
}
