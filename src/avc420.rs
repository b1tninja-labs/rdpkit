//! AVC420 in the graphics pipeline (MS-RDPEGFX 2.2.4.4, 3.3.8.3.1): the `RFX_AVC420_BITMAP_STREAM` framing, the
//! decoder the caller supplies and the colour conversion.
//!
//! This crate holds no H.264 code. [`Avc420Stream`] splits the `bitmapData` of a Wire To Surface 1 PDU into its
//! metablock (`numRegionRects`, then all the rectangles of 2.2.1.2, then one 2-octet quantization and quality pair
//! per rectangle, 2.2.4.4.1 and 2.2.4.4.2) and the H.264 byte stream (one frame, Annex B, no length of its own: the
//! rest of the data). An [`Avc420Decoder`] given to [`EgfxClient`](crate::egfx_client::EgfxClient) turns the byte
//! stream into 4:2:0 planes; the driver converts them and writes only the pixels inside the region rectangles.
//!
//! # What the text states and what is chosen
//!
//! Stated: the layouts; the rectangles are relative to the surface origin, right and bottom exclusive; they are the
//! region mask that crops the picture; the metablock is informational and is not needed to decode the stream; the
//! bitstream width and height are multiples of 16; `destRect` is a bounding rectangle; the conversion matrices.
//!
//! Chosen or inferred, none checked against a live server: pixel (0, 0) of the decoded picture is pixel (0, 0) of the
//! surface (not the top left of `destRect`); each chroma sample covers its 2 by 2 block (the text names no upsampling
//! filter); `>>` of a negative sum is the arithmetic shift, with no rounding constant; `qp` is the low 6 bits of
//! `qpVal` and `p` its high bit (read from the bit diagram).

// Y, U, V, R, G, B and the terms D and E are the specification's own names.
#![allow(clippy::many_single_char_names)]

use alloc::vec::Vec;

use crate::Error;
use crate::egfx::Rect16;

/// Octets one region costs in the metablock: an `RDPGFX_RECT16` and a quantization and quality pair.
const REGION_LEN: usize = 10;

/// `RDPGFX_AVC420_QUANT_QUALITY` (2.2.4.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantQuality {
    /// `qpVal` as sent.
    pub qp_val: u8,
    /// `qualityVal`, 0 to 100 (not checked).
    pub quality_val: u8,
}

impl QuantQuality {
    /// The quantization parameter, the low 6 bits of `qpVal`.
    #[must_use]
    pub const fn qp(self) -> u8 {
        self.qp_val & 0x3F
    }

    /// Whether the region is progressively encoded, the high bit of `qpVal`.
    #[must_use]
    pub const fn progressive(self) -> bool {
        self.qp_val & 0x80 != 0
    }
}

/// One element of `regionRects` with its element of `quantQualityVals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// The rectangle, relative to the surface origin, right and bottom exclusive.
    pub rect: Rect16,
    /// Its quantization and quality values.
    pub quant: QuantQuality,
}

/// `RFX_AVC420_BITMAP_STREAM` (2.2.4.4).
#[derive(Clone, PartialEq, Eq)]
pub struct Avc420Stream<'a> {
    /// The metablock's regions.
    pub regions: Vec<Region>,
    /// `avc420EncodedBitstream`: everything after the metablock.
    pub bitstream: &'a [u8],
}

impl core::fmt::Debug for Avc420Stream<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The bitstream is screen content.
        f.debug_struct("Avc420Stream")
            .field("regions", &self.regions)
            .field("bitstream_len", &self.bitstream.len())
            .finish()
    }
}

impl<'a> Avc420Stream<'a> {
    /// Split `data` (the `bitmapData` of an AVC420 command). The rectangles are not validated: that needs the
    /// surface and the picture.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the metablock does not fit in `data`.
    pub fn decode(data: &'a [u8]) -> Result<Self, Error> {
        let (count, rest) = data.split_first_chunk::<4>().ok_or(Error::Truncated)?;
        let count = usize::try_from(u32::from_le_bytes(*count)).map_err(|_| Error::Truncated)?;
        let len = count.checked_mul(REGION_LEN).ok_or(Error::Truncated)?;
        if len > rest.len() {
            return Err(Error::Truncated);
        }
        let (meta, bitstream) = rest.split_at(len);
        let (rects, quants) = meta.split_at(count * 8);
        let regions = rects
            .chunks_exact(8)
            .zip(quants.chunks_exact(2))
            .map(|(r, q)| {
                let at = |i: usize| u16::from_le_bytes([r[i], r[i + 1]]);
                Region {
                    rect: Rect16 {
                        left: at(0),
                        top: at(2),
                        right: at(4),
                        bottom: at(6),
                    },
                    quant: QuantQuality {
                        qp_val: q[0],
                        quality_val: q[1],
                    },
                }
            })
            .collect();
        Ok(Self { regions, bitstream })
    }

    /// The `bitmapData` octets: the metablock, then the bitstream.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more regions than `numRegionRects` can count.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let count =
            u32::try_from(self.regions.len()).map_err(|_| Error::TooLong("numRegionRects"))?;
        let mut out =
            Vec::with_capacity(4 + self.regions.len() * REGION_LEN + self.bitstream.len());
        out.extend_from_slice(&count.to_le_bytes());
        for r in &self.regions {
            for v in [r.rect.left, r.rect.top, r.rect.right, r.rect.bottom] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        for r in &self.regions {
            out.extend_from_slice(&[r.quant.qp_val, r.quant.quality_val]);
        }
        out.extend_from_slice(self.bitstream);
        Ok(out)
    }
}

/// What a decoder is handed: one AVC420 command.
#[derive(Clone, Copy)]
pub struct Avc420Unit<'a> {
    /// `surfaceId`. Whether a server keeps one H.264 stream per surface or one per channel is not stated.
    pub surface_id: u16,
    /// `destRect`, the bounding rectangle.
    pub dest_rect: Rect16,
    /// `bitmapData` as received: metablock and bitstream.
    pub bitmap_data: &'a [u8],
    /// The parsed regions.
    pub regions: &'a [Region],
    /// The H.264 Annex B byte stream of one frame.
    pub bitstream: &'a [u8],
}

impl core::fmt::Debug for Avc420Unit<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Avc420Unit")
            .field("surface_id", &self.surface_id)
            .field("dest_rect", &self.dest_rect)
            .field("regions", &self.regions.len())
            .field("bitstream_len", &self.bitstream.len())
            .finish_non_exhaustive()
    }
}

/// A decoded 4:2:0 picture, borrowed from the decoder. The chroma planes are `(width + 1) / 2` by
/// `(height + 1) / 2`. A stride is the octets from one row to the next; the last row needs only its samples.
///
/// The samples are taken as full-range BT.709 (3.3.8.3.1); a decoder returns them as coded, without converting the
/// range.
#[derive(Clone, Copy)]
pub struct Yuv420Frame<'a> {
    /// Luma width in samples.
    pub width: usize,
    /// Luma height in rows.
    pub height: usize,
    /// Luma plane.
    pub y: &'a [u8],
    /// Luma stride.
    pub y_stride: usize,
    /// Cb plane.
    pub u: &'a [u8],
    /// Cb stride.
    pub u_stride: usize,
    /// Cr plane.
    pub v: &'a [u8],
    /// Cr stride.
    pub v_stride: usize,
}

impl core::fmt::Debug for Yuv420Frame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Yuv420Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// Whether a plane holds `height` rows of `width` samples at `stride`.
fn plane_holds(len: usize, stride: usize, width: usize, height: usize) -> bool {
    stride >= width
        && height
            .checked_sub(1)
            .and_then(|rows| rows.checked_mul(stride))
            .and_then(|n| n.checked_add(width))
            .is_some_and(|n| n <= len)
}

impl Yuv420Frame<'_> {
    /// Check that every plane is large enough for the picture.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty picture, a stride below its row or a plane too short.
    pub fn check(&self) -> Result<(), Error> {
        let (w, h) = (self.width, self.height);
        let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
        if w == 0 || h == 0 {
            return Err(Error::Invalid("empty picture"));
        }
        if !plane_holds(self.y.len(), self.y_stride, w, h)
            || !plane_holds(self.u.len(), self.u_stride, cw, ch)
            || !plane_holds(self.v.len(), self.v_stride, cw, ch)
        {
            return Err(Error::Invalid("plane size"));
        }
        Ok(())
    }

    /// R, G, B of the pixel at `(x, y)`, or `None` outside the picture or the planes.
    #[must_use]
    pub fn rgb(&self, x: usize, y: usize) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at = |p: &[u8], stride: usize, x: usize, y: usize| {
            p.get(y.checked_mul(stride)?.checked_add(x)?).copied()
        };
        Some(rgb_from_yuv(
            at(self.y, self.y_stride, x, y)?,
            at(self.u, self.u_stride, x / 2, y / 2)?,
            at(self.v, self.v_stride, x / 2, y / 2)?,
        ))
    }
}

fn clamp(v: i32) -> u8 {
    u8::try_from(v.clamp(0, 255)).unwrap_or(u8::MAX)
}

/// The reverse transform of 3.3.8.3.1: full-range BT.709 Y, U, V to R, G, B.
#[must_use]
pub fn rgb_from_yuv(y: u8, u: u8, v: u8) -> [u8; 3] {
    let y = 256 * i32::from(y);
    let (d, e) = (i32::from(u) - 128, i32::from(v) - 128);
    [
        clamp((y + 403 * e) >> 8),
        clamp((y - 48 * d - 120 * e) >> 8),
        clamp((y + 475 * d) >> 8),
    ]
}

/// The forward transform of 3.3.8.3.1: R, G, B to Y, U, V (for an encoder or for test pictures).
#[must_use]
pub fn yuv_from_rgb(r: u8, g: u8, b: u8) -> [u8; 3] {
    let (r, g, b) = (i32::from(r), i32::from(g), i32::from(b));
    [
        clamp((54 * r + 183 * g + 18 * b) >> 8),
        clamp(((-29 * r - 99 * g + 128 * b) >> 8) + 128),
        clamp(((128 * r - 116 * g - 12 * b) >> 8) + 128),
    ]
}

/// Why a decoder gave no picture. The text is static, so it cannot carry screen content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Avc420Error(pub &'static str);

/// The caller's H.264 decoder.
///
/// A driver calls [`Self::decode`] once per AVC420 command for a surface it holds, in the order received, even when it
/// then refuses to paint the result, so that the decoder keeps its reference pictures. On an error the surface is left
/// as it was and the frame is reported as not fully decoded
/// ([`Event::Avc420Failed`](crate::egfx_client::Event::Avc420Failed)); the decoder is called again for the next
/// command and decides for itself when it can resume. A panic in a decoder is not caught.
///
/// `Send + Sync`, so that [`EgfxDriver`](crate::egfx_client::EgfxDriver), which owns the decoder, stays both.
pub trait Avc420Decoder: Send + Sync {
    /// Decode one frame of the byte stream.
    ///
    /// # Errors
    /// [`Avc420Error`] when there is no picture to show.
    fn decode(&mut self, unit: &Avc420Unit<'_>) -> Result<Yuv420Frame<'_>, Avc420Error>;

    /// The `bitmapData` of a command whose metablock does not parse; [`Self::decode`] is not called for it.
    fn rejected(&mut self, _surface_id: u16, _bitmap_data: &[u8]) {}

    /// The surface was deleted or created anew: drop what is kept for it.
    fn forget(&mut self, _surface_id: u16) {}

    /// The channel was opened, closed or reset: drop everything.
    fn reset(&mut self) {}
}
