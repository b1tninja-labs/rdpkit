//! RDP 8.0 bulk decompression (MS-RDPEGFX 3.1.9.1.2 and the sample decompressor of 4.2.1.2).
//!
//! The decoder follows the token table of 3.1.9.1.2.4 and the sample code of 4.2.1.2. The caller holds an
//! [`Rdp8Decompressor`] per channel: it carries the history that matches reach back into, across segments
//! and across wrapper messages.
//!
//! Not built: the RDP 4.0, 5.0 (MS-RDPBCGR 3.1.8), 6.0 and 6.1 (MS-RDPEGDI 3.1.8) compressors, whose
//! code tables sit in figures the specification tool does not return; see `docs/notes/clearcodec.md`. No
//! encoder is built either.

use alloc::vec::Vec;

use crate::Error;

/// Size of the history buffer: the 2,500,000 octets of the sample decompressor (4.2.1.2).
pub const HISTORY_SIZE: usize = 2_500_000;

/// A compressed segment MUST NOT translate to more than this many octets (3.1.9.1.2.4).
pub const MAX_SEGMENT_OUTPUT: usize = 65_535;

const PACKET_COMPRESSED: u8 = 0x20;
const PACKET_COMPR_TYPE_MASK: u8 = 0x0F;
const PACKET_COMPR_TYPE_RDP8: u8 = 0x04;
const SEGMENTED_SINGLE: u8 = 0xE0;
const SEGMENTED_MULTIPART: u8 = 0xE1;

/// How a token continues once its prefix is read.
#[derive(Clone, Copy)]
enum Kind {
    /// Output `base + value bits`.
    Literal,
    /// Distance `base + value bits`; zero means an unencoded run.
    Match,
}

/// One row of the token table: prefix length, prefix code, value bits, kind, base.
type Token = (u8, u16, u8, Kind, u32);

/// The token table of 4.2.1.2, sorted by prefix length as the sample scans it. The three 9-bit match
/// tokens at the end are in the sample code but not in the table of 3.1.9.1.2.4; their distances exceed
/// the history and are always rejected.
const TOKENS: [Token; 40] = [
    (1, 0, 8, Kind::Literal, 0),
    (5, 17, 5, Kind::Match, 0),
    (5, 18, 7, Kind::Match, 32),
    (5, 19, 9, Kind::Match, 160),
    (5, 20, 10, Kind::Match, 672),
    (5, 21, 12, Kind::Match, 1696),
    (5, 24, 0, Kind::Literal, 0x00),
    (5, 25, 0, Kind::Literal, 0x01),
    (6, 44, 14, Kind::Match, 5792),
    (6, 45, 15, Kind::Match, 22176),
    (6, 52, 0, Kind::Literal, 0x02),
    (6, 53, 0, Kind::Literal, 0x03),
    (6, 54, 0, Kind::Literal, 0xFF),
    (7, 92, 18, Kind::Match, 54944),
    (7, 93, 20, Kind::Match, 317_088),
    (7, 110, 0, Kind::Literal, 0x04),
    (7, 111, 0, Kind::Literal, 0x05),
    (7, 112, 0, Kind::Literal, 0x06),
    (7, 113, 0, Kind::Literal, 0x07),
    (7, 114, 0, Kind::Literal, 0x08),
    (7, 115, 0, Kind::Literal, 0x09),
    (7, 116, 0, Kind::Literal, 0x0A),
    (7, 117, 0, Kind::Literal, 0x0B),
    (7, 118, 0, Kind::Literal, 0x3A),
    (7, 119, 0, Kind::Literal, 0x3B),
    (7, 120, 0, Kind::Literal, 0x3C),
    (7, 121, 0, Kind::Literal, 0x3D),
    (7, 122, 0, Kind::Literal, 0x3E),
    (7, 123, 0, Kind::Literal, 0x3F),
    (7, 124, 0, Kind::Literal, 0x40),
    (7, 125, 0, Kind::Literal, 0x80),
    (8, 188, 20, Kind::Match, 1_365_664),
    (8, 189, 21, Kind::Match, 2_414_240),
    (8, 252, 0, Kind::Literal, 0x0C),
    (8, 253, 0, Kind::Literal, 0x38),
    (8, 254, 0, Kind::Literal, 0x39),
    (8, 255, 0, Kind::Literal, 0x66),
    (9, 380, 22, Kind::Match, 4_511_392),
    (9, 381, 23, Kind::Match, 8_705_696),
    (9, 382, 24, Kind::Match, 17_094_304),
];

/// MSB-first bit reader over a bounded slice.
struct Bits<'a> {
    data: &'a [u8],
    /// Next bit to read, counted from the most significant bit of `data[0]`.
    pos: usize,
    /// Number of bits that may be decoded (3.1.9.1.2.4: the trailer says how many are unused).
    limit: usize,
}

impl Bits<'_> {
    fn remaining(&self) -> usize {
        self.limit - self.pos
    }

    fn get(&mut self, n: u32) -> Result<u32, Error> {
        if n == 0 {
            return Ok(0);
        }
        let n_us = n as usize;
        if self.remaining() < n_us {
            return Err(Error::Truncated);
        }
        let mut v: u32 = 0;
        for _ in 0..n {
            let byte = self.data[self.pos / 8];
            v = (v << 1) | u32::from((byte >> (7 - self.pos % 8)) & 1);
            self.pos += 1;
        }
        Ok(v)
    }
}

/// The RDP 8.0 decompressor state: the history buffer shared by every segment of a channel.
///
/// After an [`Error`] the history may hold part of the failed segment; the specification says nothing
/// about recovery, so the caller should drop the channel.
#[derive(Debug, Clone, Default)]
pub struct Rdp8Decompressor {
    /// Grows to [`HISTORY_SIZE`], then wraps.
    history: Vec<u8>,
    /// Next write index once the buffer is full.
    pos: usize,
}

impl Rdp8Decompressor {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget the history.
    pub fn reset(&mut self) {
        self.history.clear();
        self.pos = 0;
    }

    /// Number of octets a match may currently reach back over (at most [`HISTORY_SIZE`]).
    #[must_use]
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    fn put(&mut self, c: u8) {
        if self.history.len() < HISTORY_SIZE {
            self.history.push(c);
            if self.history.len() == HISTORY_SIZE {
                self.pos = 0;
            }
        } else {
            self.history[self.pos] = c;
            self.pos = (self.pos + 1) % HISTORY_SIZE;
        }
    }

    /// The octet `distance` back from the next write position. `distance` is in `1..=history_len()`.
    fn back(&self, distance: usize) -> u8 {
        let len = self.history.len();
        let write = if len < HISTORY_SIZE { len } else { self.pos };
        self.history[(write + len - distance) % len]
    }

    /// Decode one `RDP_DATA_SEGMENT` body: the `RDP8_BULK_ENCODED_DATA` header octet followed by the
    /// data. The result is appended to `out` and also enters the history.
    ///
    /// An unflagged segment is copied unchanged; a flagged one is Huffman decoded and may not produce
    /// more than [`MAX_SEGMENT_OUTPUT`] octets.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the bit stream ends inside a token or an unencoded run;
    /// [`Error::Invalid`] for an empty segment, a compression type other than 4, an undefined token,
    /// a match that reaches before the start of the history or past [`HISTORY_SIZE`], or output over
    /// [`MAX_SEGMENT_OUTPUT`]. A match is never satisfied from octets that were not decoded (the
    /// sample code would read zeros there; the specification gives no rule, so it is refused).
    pub fn decompress_segment(&mut self, segment: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let (&header, data) = segment
            .split_first()
            .ok_or(Error::Invalid("empty segment"))?;
        if header & PACKET_COMPR_TYPE_MASK != PACKET_COMPR_TYPE_RDP8 {
            return Err(Error::Unsupported("bulk compression type"));
        }
        if header & PACKET_COMPRESSED == 0 {
            for &c in data {
                self.put(c);
            }
            out.extend_from_slice(data);
            return Ok(());
        }
        self.decode_bits(data, out)
    }

    fn decode_bits(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let (&trailer, body) = data
            .split_last()
            .ok_or(Error::Invalid("empty bit stream"))?;
        let unused = usize::from(trailer & 0x07);
        let total = body.len() * 8;
        if unused > total {
            return Err(Error::Invalid("unused bit count"));
        }
        let mut bits = Bits {
            data: body,
            pos: 0,
            limit: total - unused,
        };
        let start = out.len();
        while bits.remaining() > 0 {
            let (kind, base, vbits) = Self::read_token(&mut bits)?;
            match kind {
                Kind::Literal => {
                    let c = u8::try_from(base + bits.get(vbits)?)
                        .map_err(|_| Error::Invalid("literal"))?;
                    Self::room(out, start, 1)?;
                    self.put(c);
                    out.push(c);
                }
                Kind::Match => {
                    let distance = base + bits.get(vbits)?;
                    if distance == 0 {
                        let count = bits.get(15)? as usize;
                        // The rest of the current octet is ignored; the run starts on an octet boundary.
                        bits.pos = bits.pos.div_ceil(8) * 8;
                        if bits.pos > bits.limit || bits.remaining() < count * 8 {
                            return Err(Error::Truncated);
                        }
                        Self::room(out, start, count)?;
                        let from = bits.pos / 8;
                        for &c in &body[from..from + count] {
                            self.put(c);
                            out.push(c);
                        }
                        bits.pos += count * 8;
                    } else {
                        let count = Self::read_length(&mut bits)?;
                        let distance = distance as usize;
                        if distance > self.history.len() {
                            return Err(Error::Invalid("match distance beyond history"));
                        }
                        Self::room(out, start, count)?;
                        // Overlapping matches replicate, so copy one octet at a time.
                        for _ in 0..count {
                            let c = self.back(distance);
                            self.put(c);
                            out.push(c);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Scan the table the way the sample does: take bits until the prefix equals an entry.
    fn read_token(bits: &mut Bits<'_>) -> Result<(Kind, u32, u32), Error> {
        let mut have = 0u8;
        let mut prefix = 0u16;
        for &(len, code, vbits, kind, base) in &TOKENS {
            while have < len {
                prefix = (prefix << 1) | u16::try_from(bits.get(1)?).unwrap_or(0);
                have += 1;
            }
            if prefix == code {
                return Ok((kind, base, u32::from(vbits)));
            }
        }
        Err(Error::Invalid("undefined token"))
    }

    /// The match length token that follows a non-zero distance (3.1.9.1.2.4).
    fn read_length(bits: &mut Bits<'_>) -> Result<usize, Error> {
        if bits.get(1)? == 0 {
            return Ok(3);
        }
        let mut count: usize = 4;
        let mut extra: u32 = 2;
        while bits.get(1)? == 1 {
            count *= 2;
            extra += 1;
            if extra > 15 {
                return Err(Error::Invalid("match length prefix"));
            }
        }
        Ok(count + bits.get(extra)? as usize)
    }

    fn room(out: &[u8], start: usize, add: usize) -> Result<(), Error> {
        if out.len() - start + add > MAX_SEGMENT_OUTPUT {
            Err(Error::Invalid("segment output over 65535"))
        } else {
            Ok(())
        }
    }

    /// Decode a whole `RDP_SEGMENTED_DATA` (MS-RDPEGFX 2.2.5.1) and return the reassembled bytes.
    ///
    /// `max_output` bounds the result; the multipart `uncompressedSize` is checked against it before
    /// any space is reserved and against the data produced afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the input ends early; [`Error::Invalid`] for an unknown descriptor,
    /// octets after the last segment, output over `max_output`, a size mismatch, or any error of
    /// [`Self::decompress_segment`].
    pub fn decompress(&mut self, input: &[u8], max_output: usize) -> Result<Vec<u8>, Error> {
        let (&descriptor, rest) = input.split_first().ok_or(Error::Truncated)?;
        let mut out = Vec::new();
        match descriptor {
            SEGMENTED_SINGLE => {
                self.decompress_segment(rest, &mut out)?;
            }
            SEGMENTED_MULTIPART => {
                let head = rest.get(..6).ok_or(Error::Truncated)?;
                let count = u16::from_le_bytes([head[0], head[1]]);
                let size = u32::from_le_bytes([head[2], head[3], head[4], head[5]]) as usize;
                if size > max_output {
                    return Err(Error::Invalid("uncompressedSize over limit"));
                }
                let mut at = &rest[6..];
                for _ in 0..count {
                    let len_bytes = at.get(..4).ok_or(Error::Truncated)?;
                    let len = u32::from_le_bytes([
                        len_bytes[0],
                        len_bytes[1],
                        len_bytes[2],
                        len_bytes[3],
                    ]) as usize;
                    let end = len.checked_add(4).ok_or(Error::Truncated)?;
                    let seg = at.get(4..end).ok_or(Error::Truncated)?;
                    self.decompress_segment(seg, &mut out)?;
                    if out.len() > size {
                        return Err(Error::Invalid("uncompressedSize"));
                    }
                    at = &at[end..];
                }
                if !at.is_empty() {
                    return Err(Error::Invalid("octets after the last segment"));
                }
                if out.len() != size {
                    return Err(Error::Invalid("uncompressedSize"));
                }
            }
            _ => return Err(Error::Invalid("segmented data descriptor")),
        }
        if out.len() > max_output {
            return Err(Error::Invalid("output over limit"));
        }
        Ok(out)
    }
}
