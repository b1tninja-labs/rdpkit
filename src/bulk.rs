//! RDP 8.0 bulk decompression (MS-RDPEGFX 3.1.9.1.2 and the sample decompressor of 4.2.1.2).
//!
//! The decoder follows the token table of 3.1.9.1.2.4 and the sample code of 4.2.1.2. The caller holds an
//! [`Rdp8Decompressor`] per channel: it carries the history that matches reach back into, across segments
//! and across wrapper messages.
//!
//! Also here: the RDP 4.0 and 5.0 MPPC decompressors ([`MppcDecompressor`], MS-RDPBCGR 3.1.8), the RDP 6.0
//! decompressor ([`Rdp6Decompressor`], MS-RDPEGDI 3.1.8.1) and the RDP 6.1 two-level chain
//! ([`Rdp61Level1Decompressor`]). The RDP 6.0 bit packing is chosen by the caller ([`Rdp6BitOrder`]); see
//! `docs/notes/bulk.md`. The only encoders are [`MppcCompressor`], [`Rdp6Compressor`] and
//! [`Rdp8LiteCompressor`] (the RDP 8.0 Lite variant for dynamic channel data).

use alloc::vec::Vec;

use crate::Error;

/// Size of the history buffer: the 2,500,000 octets of the sample decompressor (4.2.1.2).
pub const HISTORY_SIZE: usize = 2_500_000;

/// A compressed segment MUST NOT translate to more than this many octets (3.1.9.1.2.4).
pub const MAX_SEGMENT_OUTPUT: usize = 65_535;

/// `PACKET_COMPRESSED`: the data is compressed (MS-RDPBCGR 3.1.8.2.1).
pub const PACKET_COMPRESSED: u8 = 0x20;
const PACKET_COMPR_TYPE_MASK: u8 = 0x0F;
const PACKET_COMPR_TYPE_RDP8: u8 = 0x04;
const PACKET_COMPR_TYPE_RDP8_LITE: u8 = 0x06;

/// History size and match distance bound of the RDP 8.0 Lite variant that MS-RDPEDYC 2.2.3.3 and
/// 2.2.3.4 prescribe for dynamic channel data: 8,192 octets instead of [`HISTORY_SIZE`].
pub const LITE_HISTORY_SIZE: usize = 8_192;

/// The most a single segment of the Lite variant may translate to (MS-RDPEDYC 2.2.3.3): 8,192
/// octets instead of [`MAX_SEGMENT_OUTPUT`].
pub const LITE_MAX_SEGMENT_OUTPUT: usize = 8_192;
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
    /// Grows to [`HISTORY_SIZE`] (or [`LITE_HISTORY_SIZE`]), then wraps.
    history: Vec<u8>,
    /// Next write index once the buffer is full.
    pos: usize,
    /// The RDP 8.0 Lite variant of MS-RDPEDYC 2.2.3.3: compression type 6, an 8,192 octet history
    /// and segments of at most 8,192 octets. The token table is the same.
    lite: bool,
}

impl Rdp8Decompressor {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty history for the RDP 8.0 Lite variant of dynamic channel data (MS-RDPEDYC 2.2.3.3 and
    /// 2.2.3.4): `PACKET_COMPR_TYPE_RDP8_LITE` (0x06) in place of 0x04, a history and match distance
    /// of 8,192 octets and at most 8,192 octets per segment. One per channel and direction.
    #[must_use]
    pub fn new_lite() -> Self {
        Self {
            lite: true,
            ..Self::default()
        }
    }

    fn history_cap(&self) -> usize {
        if self.lite {
            LITE_HISTORY_SIZE
        } else {
            HISTORY_SIZE
        }
    }

    fn segment_cap(&self) -> usize {
        if self.lite {
            LITE_MAX_SEGMENT_OUTPUT
        } else {
            MAX_SEGMENT_OUTPUT
        }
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
        let cap = self.history_cap();
        if self.history.len() < cap {
            self.history.push(c);
            if self.history.len() == cap {
                self.pos = 0;
            }
        } else {
            self.history[self.pos] = c;
            self.pos = (self.pos + 1) % cap;
        }
    }

    /// The octet `distance` back from the next write position. `distance` is in `1..=history_len()`.
    fn back(&self, distance: usize) -> u8 {
        let len = self.history.len();
        let write = if len < self.history_cap() {
            len
        } else {
            self.pos
        };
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
    /// [`Error::Invalid`] for an empty segment, a compression type other than 4 (6 for
    /// [`Self::new_lite`]), an undefined token,
    /// a match that reaches before the start of the history or past [`HISTORY_SIZE`], or output over
    /// [`MAX_SEGMENT_OUTPUT`]. A match is never satisfied from octets that were not decoded (the
    /// sample code would read zeros there; the specification gives no rule, so it is refused).
    pub fn decompress_segment(&mut self, segment: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let (&header, data) = segment
            .split_first()
            .ok_or(Error::Invalid("empty segment"))?;
        let want = if self.lite {
            PACKET_COMPR_TYPE_RDP8_LITE
        } else {
            PACKET_COMPR_TYPE_RDP8
        };
        if header & PACKET_COMPR_TYPE_MASK != want {
            return Err(Error::Unsupported("bulk compression type"));
        }
        if header & PACKET_COMPRESSED == 0 {
            if self.lite && data.len() > LITE_MAX_SEGMENT_OUTPUT {
                return Err(Error::Invalid("segment output over 8192"));
            }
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
        // 3.1.9.1.2.4: the value is 0 to 7 and the five high-order bits are "reserved" (no MUST be
        // zero). They are ignored here; the sample code of 4.2.1.2 subtracts the whole octet.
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
                    self.room(out, start, 1)?;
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
                        self.room(out, start, count)?;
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
                        self.room(out, start, count)?;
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

    fn room(&self, out: &[u8], start: usize, add: usize) -> Result<(), Error> {
        if out.len() - start + add > self.segment_cap() {
            Err(Error::Invalid(if self.lite {
                "segment output over 8192"
            } else {
                "segment output over 65535"
            }))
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

/// The sender side of the RDP 8.0 Lite variant of MS-RDPEDYC 2.2.3.3 and 2.2.3.4, the counterpart of
/// [`Rdp8Decompressor::new_lite`]: compression type 6, a history and match distance of 8,192 octets and at
/// most 8,192 octets per segment. One per dynamic channel and direction: the history is the prior data sent
/// on that channel (3.1.5.1.3, 3.1.5.1.4).
///
/// MS-RDPEGFX 3.1.9.1 fixes the token table, not the match search; this one is greedy on three-octet
/// hashes of the most recent occurrence, and also tries a distance of 1 so that a run is one match. It is
/// verified against [`Rdp8Decompressor::new_lite`] and against the octets of MS-RDPEDYC 4.3.3 and 4.3.4,
/// which it reproduces. A block that does not shrink is sent as an unflagged segment, two octets longer
/// than the data (2.2.3.3); either way the block enters the history, as the receiver's does.
#[derive(Debug, Clone)]
pub struct Rdp8LiteCompressor {
    /// The last [`LITE_HISTORY_SIZE`] octets sent, at most.
    history: Vec<u8>,
    /// The stream position, counted in octets and wrapping, of `history[0]`.
    base: u32,
    /// The stream position of the most recent occurrence of each three-octet hash. A stale or empty
    /// entry is harmless: a candidate is checked for range and compared octet by octet.
    table: Vec<u32>,
}

const LITE_HASH_BITS: u32 = 12;

/// The match distance tokens of 3.1.9.1.2.4: prefix, prefix length, value bits, base.
const LITE_DISTANCE_TOKENS: [(u32, u32, u32, u32); 6] = [
    (17, 5, 5, 0),
    (18, 5, 7, 32),
    (19, 5, 9, 160),
    (20, 5, 10, 672),
    (21, 5, 12, 1696),
    (44, 6, 14, 5792),
];

impl Default for Rdp8LiteCompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Rdp8LiteCompressor {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self {
            history: Vec::new(),
            base: 0,
            table: alloc::vec![0; 1 << LITE_HASH_BITS],
        }
    }

    /// Forget the history. The peer's context must be reset at the same point, which MS-RDPEDYC does not
    /// define a message for, so a caller uses this only for a new channel.
    pub fn reset(&mut self) {
        self.history.clear();
        self.base = 0;
        self.table.fill(0);
    }

    /// Octets a match may currently reach back over (at most [`LITE_HISTORY_SIZE`]).
    #[must_use]
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    fn hash(buf: &[u8], pos: usize) -> usize {
        let h = u32::from(buf[pos]) | u32::from(buf[pos + 1]) << 8 | u32::from(buf[pos + 2]) << 16;
        (h.wrapping_mul(0x9E37_79B1) >> (32 - LITE_HASH_BITS)) as usize
    }

    fn insert(&mut self, buf: &[u8], pos: usize) {
        if pos + 3 <= buf.len() {
            // Stream positions wrap, as the table's comparison does.
            self.table[Self::hash(buf, pos)] =
                self.base.wrapping_add(u32::try_from(pos).unwrap_or(0));
        }
    }

    /// The longest match for `buf[pos..]` in `buf[..pos]`, as (length, distance); length 0 for none.
    fn find(&self, buf: &[u8], pos: usize) -> (usize, usize) {
        let limit = buf.len() - pos;
        if limit < 3 {
            return (0, 0);
        }
        let run = |from: usize| {
            let mut n = 0;
            while n < limit && buf[from + n] == buf[pos + n] {
                n += 1;
            }
            n
        };
        let mut best = (0, 0);
        if pos >= 1 {
            let n = run(pos - 1);
            if n >= 3 {
                best = (n, 1);
            }
        }
        let cand = self.table[Self::hash(buf, pos)].wrapping_sub(self.base) as usize;
        if cand < pos && pos - cand <= LITE_HISTORY_SIZE {
            let n = run(cand);
            if n >= 3 && n > best.0 {
                best = (n, pos - cand);
            }
        }
        best
    }

    /// Compress one block (at most [`LITE_MAX_SEGMENT_OUTPUT`] octets, not empty) into the
    /// `RDP_SEGMENTED_DATA` that the `Data` field of a compressed DVC PDU holds: the single-segment
    /// descriptor `0xE0`, the `RDP8_BULK_ENCODED_DATA` header (0x26, or 0x06 for a block sent as it is)
    /// and the data.
    ///
    /// The result is never more than two octets longer than `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty block or one over [`LITE_MAX_SEGMENT_OUTPUT`]; nothing changes.
    pub fn compress(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if data.is_empty() || data.len() > LITE_MAX_SEGMENT_OUTPUT {
            return Err(Error::Invalid("Lite block length"));
        }
        let had = self.history.len();
        let mut buf = Vec::with_capacity(had + data.len());
        buf.extend_from_slice(&self.history);
        buf.extend_from_slice(data);
        // The last two octets of the previous block could not be hashed then.
        for p in had.saturating_sub(2)..had {
            self.insert(&buf, p);
        }
        let mut w = BitWriter::default();
        let mut pos = had;
        while pos < buf.len() {
            let (len, distance) = self.find(&buf, pos);
            if len >= 3 {
                w.lite_distance(distance);
                w.lite_length(len);
                for p in pos..pos + len {
                    self.insert(&buf, p);
                }
                pos += len;
            } else {
                self.insert(&buf, pos);
                w.lite_literal(buf[pos]);
                pos += 1;
            }
        }
        // The next block's matches reach back over this one: keep the last 8,192 octets.
        let drop = buf.len().saturating_sub(LITE_HISTORY_SIZE);
        self.base = self.base.wrapping_add(u32::try_from(drop).unwrap_or(0));
        buf.drain(..drop);
        self.history = buf;
        // 3.1.9.1.2.4: the last octet counts the unused bits of the one before it.
        let unused = u8::try_from((8 - w.used % 8) % 8).unwrap_or(0);
        let mut out = Vec::with_capacity(w.bytes.len() + 3);
        out.push(SEGMENTED_SINGLE);
        if w.bytes.len() + 1 >= data.len() {
            out.push(PACKET_COMPR_TYPE_RDP8_LITE);
            out.extend_from_slice(data);
        } else {
            out.push(PACKET_COMPR_TYPE_RDP8_LITE | PACKET_COMPRESSED);
            out.extend_from_slice(&w.bytes);
            out.push(unused);
        }
        Ok(out)
    }
}

impl BitWriter {
    /// A literal: the short token of 3.1.9.1.2.4 where the table has one, else a zero and eight bits.
    fn lite_literal(&mut self, c: u8) {
        for &(len, code, vbits, kind, base) in &TOKENS {
            if matches!(kind, Kind::Literal) && vbits == 0 && base == u32::from(c) {
                self.bits(u32::from(code), u32::from(len));
                return;
            }
        }
        self.bits(u32::from(c), 9);
    }

    /// A non-zero match distance, at most 8,192.
    fn lite_distance(&mut self, d: usize) {
        let d = u32::try_from(d).unwrap_or(0);
        let &(code, len, vbits, base) = LITE_DISTANCE_TOKENS
            .iter()
            .rev()
            .find(|t| t.3 <= d)
            .unwrap_or(&LITE_DISTANCE_TOKENS[0]);
        self.bits(code, len);
        self.bits(d - base, vbits);
    }

    /// The match length token: a zero for 3, else a one, `k` ones and a zero, then `k + 2` bits holding
    /// the length less `4 << k`.
    fn lite_length(&mut self, l: usize) {
        let l = u32::try_from(l).unwrap_or(3);
        if l == 3 {
            self.bits(0, 1);
            return;
        }
        let k = (l / 4).ilog2();
        self.bits(1, 1);
        for _ in 0..k {
            self.bits(1, 1);
        }
        self.bits(0, 1);
        self.bits(l - (4 << k), k + 2);
    }
}

/// Size of the RDP 6.1 level-1 history buffer (MS-RDPEGDI 3.1.8.2.1).
pub const L1_HISTORY_SIZE: usize = 2_000_000;

/// A level-1 block MUST be smaller than this (MS-RDPEGDI 3.1.8.2.1); larger output is refused.
pub const L1_MAX_BLOCK: usize = 16_383;

/// `L1_PACKET_AT_FRONT`: reinitialise the level-1 history (MS-RDPEGDI 2.2.2.4.1).
pub const L1_PACKET_AT_FRONT: u8 = 0x04;
/// `L1_NO_COMPRESSION`: the data is raw literals.
pub const L1_NO_COMPRESSION: u8 = 0x02;
/// `L1_COMPRESSED`: match count, match details and literals follow.
pub const L1_COMPRESSED: u8 = 0x01;
/// `L1_INNER_COMPRESSION`: level-2 (RDP 5.0) compression was chained.
pub const L1_INNER_COMPRESSION: u8 = 0x10;

/// The RDP 6.1 level-1 decompressor (MS-RDPEGDI 2.2.2.4.1, 2.2.2.4.1.1, 3.1.8.2.1, 3.1.8.2.3).
///
/// [`Self::decompress_packet`] chains the level-2 stage (RDP 5.0 bulk compression, a 64 KB
/// [`MppcDecompressor`]) under the level-1 stage when `L1_INNER_COMPRESSION` is set; [`Self::decompress`]
/// takes level-1 data that is already level-2 decoded.
#[derive(Debug, Clone)]
pub struct Rdp61Level1Decompressor {
    history: Vec<u8>,
    offset: usize,
    level2: MppcDecompressor,
}

impl Default for Rdp61Level1Decompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Rdp61Level1Decompressor {
    /// A zero-filled history, offset 0 (the whole buffer counts as valid).
    #[must_use]
    pub fn new() -> Self {
        Self {
            history: alloc::vec![0; L1_HISTORY_SIZE],
            offset: 0,
            level2: MppcDecompressor::new(MppcKind::Rdp5),
        }
    }

    /// The current `HistoryOffset`.
    #[must_use]
    pub fn history_offset(&self) -> usize {
        self.offset
    }

    /// Decode one `RDP61_COMPRESSED_DATA` (2.2.2.4.1): `Level1ComprFlags`, `Level2ComprFlags`, then
    /// the level-1 data. The level-2 octet is ignored without `L1_INNER_COMPRESSION`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for fewer than two octets; with `L1_INNER_COMPRESSION`, the errors of
    /// [`MppcDecompressor::decompress`] for the level-2 stage (a compressed level-2 packet must be
    /// type 64K); otherwise as [`Self::decompress`]. The level-2 flags (`PACKET_FLUSHED`,
    /// `PACKET_AT_FRONT`) apply to the level-2 history even when the packet is not level-2
    /// compressed.
    pub fn decompress_packet(&mut self, packet: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let (&l1, rest) = packet.split_first().ok_or(Error::Truncated)?;
        let (&l2, data) = rest.split_first().ok_or(Error::Truncated)?;
        if l1 & L1_INNER_COMPRESSION != 0 {
            let mut inner = Vec::new();
            self.level2.decompress(l2, data, &mut inner)?;
            return self.decompress(l1, &inner, out);
        }
        self.decompress(l1, data, out)
    }

    /// Decode level-1 data under `flags`; the result is appended to `out` and to the history.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when neither `L1_COMPRESSED` nor `L1_NO_COMPRESSION` is set, for a block of
    /// [`L1_MAX_BLOCK`] octets or more, output past the end of the history, a match whose source leaves
    /// the history, a `MatchOutputOffset` behind the output so far or needing more literals than there
    /// are, or `L1_COMPRESSED` with a zero match count; [`Error::Truncated`] when the match table is cut
    /// short. After an error the history is unspecified.
    pub fn decompress(&mut self, flags: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if flags & L1_PACKET_AT_FRONT != 0 {
            // "Filling it with zeros" (3.1.8.2.3), with the whole buffer valid afterwards: the
            // buffer is zero from `offset` to the end, because every write goes to `history[offset]`
            // and then advances `offset`, and `offset` only goes back to 0 here, after this clear. So
            // clearing `..offset` leaves exactly the bytes a full fill would, and the cost follows
            // what was written, not the 2,000,000 octets (`docs/notes/robustness-6.md`).
            self.history[..self.offset].fill(0);
            self.offset = 0;
        }
        let start = out.len();
        if flags & L1_NO_COMPRESSION != 0 {
            return self.append_literals(data, out, start);
        }
        if flags & L1_COMPRESSED == 0 {
            return Err(Error::Invalid("no level-1 compression flag"));
        }
        let (count, rest) = data.split_at_checked(2).ok_or(Error::Truncated)?;
        let count = usize::from(u16::from_le_bytes([count[0], count[1]]));
        if count == 0 {
            return Err(Error::Invalid("L1_COMPRESSED without matches"));
        }
        let (table, literals) = rest.split_at_checked(count * 8).ok_or(Error::Truncated)?;
        let mut lit = 0usize;
        for m in table.chunks_exact(8) {
            let len = usize::from(u16::from_le_bytes([m[0], m[1]]));
            let out_off = usize::from(u16::from_le_bytes([m[2], m[3]]));
            let hist = u32::from_le_bytes([m[4], m[5], m[6], m[7]]) as usize;
            let produced = out.len() - start;
            let gap = out_off
                .checked_sub(produced)
                .ok_or(Error::Invalid("MatchOutputOffset behind the output"))?;
            let raw = literals
                .get(lit..lit.checked_add(gap).ok_or(Error::Truncated)?)
                .ok_or(Error::Invalid("MatchOutputOffset needs more literals"))?;
            self.append_literals(raw, out, start)?;
            lit += gap;
            // `hist` is a 32-bit field: on a 32-bit target `hist + len` can wrap, so the sum is
            // checked (on a wider target it cannot overflow, and the same bound applies).
            if hist
                .checked_add(len)
                .is_none_or(|end| end > L1_HISTORY_SIZE)
            {
                return Err(Error::Invalid("MatchHistoryOffset"));
            }
            Self::room(self.offset, out.len() - start, len)?;
            for i in 0..len {
                // Replicating copy: the source may overlap what this loop has just written.
                let c = self.history[hist + i];
                self.history[self.offset] = c;
                self.offset += 1;
                out.push(c);
            }
        }
        self.append_literals(&literals[lit..], out, start)
    }

    fn room(offset: usize, produced: usize, add: usize) -> Result<(), Error> {
        if produced + add >= L1_MAX_BLOCK {
            return Err(Error::Invalid("level-1 block of 16383 octets or more"));
        }
        if offset + add > L1_HISTORY_SIZE {
            return Err(Error::Invalid("level-1 history overflow"));
        }
        Ok(())
    }

    fn append_literals(
        &mut self,
        raw: &[u8],
        out: &mut Vec<u8>,
        start: usize,
    ) -> Result<(), Error> {
        Self::room(self.offset, out.len() - start, raw.len())?;
        self.history[self.offset..self.offset + raw.len()].copy_from_slice(raw);
        self.offset += raw.len();
        out.extend_from_slice(raw);
        Ok(())
    }
}

// ---- RDP 4.0 and 5.0 (MPPC, MS-RDPBCGR 3.1.8) ----

/// `PACKET_AT_FRONT`: the data goes to the start of the history (MS-RDPBCGR 3.1.8.2.1, 3.1.8.3). For
/// RDP 6.0 it means a slide back by half the history (MS-RDPEGDI 3.1.8.1.3).
pub const PACKET_AT_FRONT: u8 = 0x40;
/// `PACKET_FLUSHED`: reinitialise the history first (MS-RDPBCGR 3.1.8.3).
pub const PACKET_FLUSHED: u8 = 0x80;

/// Which MPPC form a [`MppcDecompressor`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MppcKind {
    /// RDP 4.0: 8,192-octet history, `PACKET_COMPR_TYPE_8K` (MS-RDPBCGR 3.1.8.4.1).
    Rdp4,
    /// RDP 5.0: 65,536-octet history, `PACKET_COMPR_TYPE_64K` (MS-RDPBCGR 3.1.8.4.2).
    Rdp5,
}

impl MppcKind {
    /// Size of the history buffer (MS-RDPBCGR 3.1.8.1).
    #[must_use]
    pub const fn history_size(self) -> usize {
        match self {
            Self::Rdp4 => 8 * 1024,
            Self::Rdp5 => 64 * 1024,
        }
    }

    /// The compression type value of the flags octet (MS-RDPBCGR 2.2.1.11.1.1).
    #[must_use]
    pub const fn type_code(self) -> u8 {
        match self {
            Self::Rdp4 => 0x0,
            Self::Rdp5 => 0x1,
        }
    }

    /// Largest number of leading ones of a length-of-match prefix (3.1.8.4.1.2.2, 3.1.8.4.2.2.2).
    const fn max_length_ones(self) -> u32 {
        match self {
            Self::Rdp4 => 11,
            Self::Rdp5 => 14,
        }
    }
}

/// The RDP 4.0 / 5.0 bulk decompressor (MS-RDPBCGR 3.1.8, 3.1.8.3, 3.1.8.4).
///
/// The caller holds one per direction and channel group: it owns the history that copy-tuples reach
/// back into. The bit stream is read most significant bit first and has no end marker; the output of
/// one call may not run past the end of the history (a sender restarts at the front with
/// [`PACKET_AT_FRONT`]), which also bounds it to [`MppcKind::history_size`] octets.
///
/// After an [`Error`] the offset is restored but the history may hold part of the failed packet; the
/// specification names no recovery, so the caller should drop the connection or expect a flush.
#[derive(Debug, Clone)]
pub struct MppcDecompressor {
    kind: MppcKind,
    history: Vec<u8>,
    offset: usize,
}

impl MppcDecompressor {
    /// A zero-filled history, offset 0 (the whole buffer counts as valid, 3.1.8.1).
    #[must_use]
    pub fn new(kind: MppcKind) -> Self {
        Self {
            kind,
            history: alloc::vec![0; kind.history_size()],
            offset: 0,
        }
    }

    /// The form this decompressor reads.
    #[must_use]
    pub fn kind(&self) -> MppcKind {
        self.kind
    }

    /// The current `HistoryOffset`.
    #[must_use]
    pub fn history_offset(&self) -> usize {
        self.offset
    }

    /// Decode one packet under the compression `flags` octet (the type in the low four bits, then
    /// `PACKET_COMPRESSED` 0x20, [`PACKET_AT_FRONT`], [`PACKET_FLUSHED`]); the result is appended to
    /// `out`.
    ///
    /// Order (3.1.8.3): a flush first, then `PACKET_AT_FRONT` resets the offset to 0, then a
    /// compressed packet is decoded into the history. A packet without `PACKET_COMPRESSED` is copied
    /// to `out` unchanged and does not enter the history (3.1.8.3 stores only decompressed data).
    ///
    /// The stream ends when fewer than eight bits are left: the shortest symbol is a literal of eight
    /// bits, so what remains is padding (derived, the section states no end rule).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a compression type other than this decompressor's, a copy-offset of 0 or
    /// one that reaches before the start of the history, output past the end of the history, or a
    /// length-of-match prefix longer than the table has; [`Error::Truncated`] when the bits end inside
    /// a symbol.
    pub fn decompress(&mut self, flags: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if flags & PACKET_FLUSHED != 0 {
            self.history.fill(0);
            self.offset = 0;
        }
        if flags & PACKET_AT_FRONT != 0 {
            self.offset = 0;
        }
        if flags & PACKET_COMPRESSED == 0 {
            out.extend_from_slice(data);
            return Ok(());
        }
        if flags & PACKET_COMPR_TYPE_MASK != self.kind.type_code() {
            return Err(Error::Invalid("compression type"));
        }
        let start = self.offset;
        if let Err(e) = self.decode(data) {
            self.offset = start;
            return Err(e);
        }
        out.extend_from_slice(&self.history[start..self.offset]);
        Ok(())
    }

    fn decode(&mut self, data: &[u8]) -> Result<(), Error> {
        let wide = self.kind == MppcKind::Rdp5;
        let mut bits = Bits {
            data,
            pos: 0,
            limit: data.len() * 8,
        };
        while bits.remaining() >= 8 {
            if bits.get(1)? == 0 {
                let c = Self::byte(bits.get(7)?);
                self.push(c)?;
                continue;
            }
            if bits.get(1)? == 0 {
                let c = Self::byte(0x80 | bits.get(7)?);
                self.push(c)?;
                continue;
            }
            // Prefix 11: a copy-offset (3.1.8.4.1.2.1, 3.1.8.4.2.2.1).
            let classes: &[(u32, u32)] = if wide {
                &[(16, 2368), (11, 320), (8, 64), (6, 0)]
            } else {
                &[(13, 320), (8, 64), (6, 0)]
            };
            let mut class = 0;
            while class + 1 < classes.len() && bits.get(1)? == 1 {
                class += 1;
            }
            let (width, base) = classes[class];
            let offset = bits.get(width)? + base;
            let len = self.read_length(&mut bits)?;
            self.copy(offset as usize, len)?;
        }
        Ok(())
    }

    fn byte(v: u32) -> u8 {
        // Callers pass at most eight bits.
        u8::try_from(v & 0xFF).unwrap_or(0)
    }

    /// The length-of-match code: `0` is 3, otherwise `k` ones, a zero and `k + 1` bits on a base of
    /// `2^(k + 1)` (3.1.8.4.1.2.2, 3.1.8.4.2.2.2).
    fn read_length(&self, bits: &mut Bits<'_>) -> Result<usize, Error> {
        if bits.get(1)? == 0 {
            return Ok(3);
        }
        let mut ones = 1u32;
        while bits.get(1)? == 1 {
            ones += 1;
            if ones > self.kind.max_length_ones() {
                return Err(Error::Invalid("length-of-match prefix"));
            }
        }
        Ok((1usize << (ones + 1)) + bits.get(ones + 1)? as usize)
    }

    fn push(&mut self, c: u8) -> Result<(), Error> {
        let slot = self
            .history
            .get_mut(self.offset)
            .ok_or(Error::Invalid("output beyond the history"))?;
        *slot = c;
        self.offset += 1;
        Ok(())
    }

    /// A replicating copy (3.1.8.2): the source may overlap what is being written. `distance` counts
    /// back from the next write position, so 0 is refused. A distance that reaches before the start
    /// of the buffer wraps to its end: the history is circular for the source of a match, so after a
    /// `PACKET_AT_FRONT` packet a match may name octets the previous round left at the end of the
    /// buffer. Captured from Windows Server 2025, 2026-12-05: the first match of an at-front RDP 5.0
    /// packet had a distance of 37,412 at write offset 0 of the 65,536 octet history, and refusing it
    /// ended the session; with the wrap 161 packets decoded and the picture was exact
    /// (`docs/notes/live-pixels.md`). A distance above the size of the history is refused.
    fn copy(&mut self, distance: usize, len: usize) -> Result<(), Error> {
        let size = self.history.len();
        if distance == 0 || distance > size {
            return Err(Error::Invalid("copy-offset outside the history"));
        }
        if len > size - self.offset {
            return Err(Error::Invalid("output beyond the history"));
        }
        for _ in 0..len {
            let src = if distance <= self.offset {
                self.offset - distance
            } else {
                size - (distance - self.offset)
            };
            self.history[self.offset] = self.history[src];
            self.offset += 1;
        }
        Ok(())
    }
}

/// The RDP 4.0 / 5.0 bulk compressor, the sender side of [`MppcDecompressor`] (MS-RDPBCGR 3.1.8, 3.1.8.4).
///
/// Greedy matching on three-octet hashes of the most recent occurrence; the specification fixes the
/// code tables, not the match search, so any stream of valid tuples is conforming and this one is
/// verified only against [`MppcDecompressor`] and against the tuple stream of 3.1.8.2.3.
///
/// Compressed data is never larger than the input (3.1.8.2.1). A packet that would expand (a literal
/// of 0x80 or above takes nine bits) is put out as it is, under [`PACKET_FLUSHED`] without
/// `PACKET_COMPRESSED`, and both histories start again (Figure 6 of 3.1.8.2.2). Output equal in size
/// to the input stays compressed. The caller sends the returned flags octet with every packet,
/// compressed or not, or calls [`Self::flush`] if it sends something else in its place.
#[derive(Debug, Clone)]
pub struct MppcCompressor {
    kind: MppcKind,
    history: Vec<u8>,
    offset: usize,
    /// Most recent history position (plus one, 0 is empty) of each three-octet hash.
    table: Vec<u32>,
    flush: bool,
}

const MPPC_HASH_BITS: u32 = 13;

impl MppcCompressor {
    /// A zero-filled history, offset 0, the state of a fresh [`MppcDecompressor`].
    #[must_use]
    pub fn new(kind: MppcKind) -> Self {
        Self {
            kind,
            history: alloc::vec![0; kind.history_size()],
            offset: 0,
            table: alloc::vec![0; 1 << MPPC_HASH_BITS],
            flush: false,
        }
    }

    /// The form this compressor writes.
    #[must_use]
    pub fn kind(&self) -> MppcKind {
        self.kind
    }

    /// Ask for the next packet to carry `PACKET_FLUSHED` and restart with an empty history.
    pub fn flush(&mut self) {
        self.flush = true;
    }

    /// The current `HistoryOffset` (equal to the receiver's after it decodes the packet).
    #[must_use]
    pub fn history_offset(&self) -> usize {
        self.offset
    }

    fn hash(&self, pos: usize) -> usize {
        let h = u32::from(self.history[pos])
            | u32::from(self.history[pos + 1]) << 8
            | u32::from(self.history[pos + 2]) << 16;
        (h.wrapping_mul(0x9E37_79B1) >> (32 - MPPC_HASH_BITS)) as usize
    }

    fn insert(&mut self, pos: usize, end: usize) {
        if pos + 3 <= end {
            let h = self.hash(pos);
            // Positions are below the 64 KiB history, so they fit a u32.
            self.table[h] = u32::try_from(pos + 1).unwrap_or(0);
        }
    }

    /// Compress `data`, append the result to `out` and return the compression flags octet to send with
    /// it: the type, `PACKET_COMPRESSED`, and [`PACKET_AT_FRONT`] / [`PACKET_FLUSHED`] when needed; or,
    /// when the data would expand, the type and [`PACKET_FLUSHED`] alone, with `data` appended as it is.
    ///
    /// A packet that would run past the end of the history restarts at the front with
    /// [`PACKET_AT_FRONT`] (3.1.8.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `data` is not smaller than the history (3.1.8.1); nothing changes.
    pub fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<u8, Error> {
        let size = self.kind.history_size();
        if data.len() >= size {
            return Err(Error::Invalid("packet not smaller than the history"));
        }
        let mut flags = self.kind.type_code() | PACKET_COMPRESSED;
        if self.flush {
            self.flush = false;
            self.history.fill(0);
            self.table.fill(0);
            self.offset = 0;
            flags |= PACKET_FLUSHED | PACKET_AT_FRONT;
        } else if self.offset + data.len() > size {
            self.offset = 0;
            flags |= PACKET_AT_FRONT;
        }
        let start = self.offset;
        let end = start + data.len();
        self.history[start..end].copy_from_slice(data);
        let max_len = (1usize << (self.kind.max_length_ones() + 2)) - 1;
        let mut w = BitWriter::default();
        let mut pos = start;
        while pos < end {
            let mut best = 0;
            let mut dist = 0;
            if pos + 3 <= end {
                let cand = self.table[self.hash(pos)] as usize;
                if cand != 0 && cand - 1 < pos {
                    let c = cand - 1;
                    let limit = (end - pos).min(max_len);
                    let mut n = 0;
                    while n < limit && self.history[c + n] == self.history[pos + n] {
                        n += 1;
                    }
                    if n >= 3 {
                        best = n;
                        dist = pos - c;
                    }
                }
            }
            if best == 0 {
                self.insert(pos, end);
                w.literal(self.history[pos]);
                pos += 1;
            } else {
                w.offset(dist, self.kind == MppcKind::Rdp5);
                w.length(best);
                for p in pos..pos + best {
                    self.insert(p, end);
                }
                pos += best;
            }
        }
        if w.bytes.len() > data.len() {
            // PACKET_AT_FRONT goes only with PACKET_COMPRESSED (3.1.8.2.1), so it is dropped here.
            self.history.fill(0);
            self.table.fill(0);
            self.offset = 0;
            out.extend_from_slice(data);
            return Ok(self.kind.type_code() | PACKET_FLUSHED);
        }
        self.offset = end;
        out.extend_from_slice(&w.bytes);
        Ok(flags)
    }
}

/// MSB-first bit writer for the MPPC streams (3.1.8.4.1, 3.1.8.4.2).
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    used: usize,
}

impl BitWriter {
    fn bits(&mut self, value: u32, n: u32) {
        for i in (0..n).rev() {
            if self.used % 8 == 0 {
                self.bytes.push(0);
            }
            if (value >> i) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.used % 8);
            }
            self.used += 1;
        }
    }

    fn literal(&mut self, c: u8) {
        if c < 0x80 {
            self.bits(u32::from(c), 8);
        } else {
            self.bits(0x100 | u32::from(c & 0x7F), 9);
        }
    }

    /// The copy-offset classes of 3.1.8.4.1.2.1 (`wide` false) and 3.1.8.4.2.2.1 (`wide` true).
    fn offset(&mut self, o: usize, wide: bool) {
        // Distances are below 65,536 (the history), so they fit a u32.
        let v = u32::try_from(o).unwrap_or(0);
        match (wide, o) {
            (false, 0..=63) => {
                self.bits(0b1111, 4);
                self.bits(v, 6);
            }
            (true, 0..=63) => {
                self.bits(0b11111, 5);
                self.bits(v, 6);
            }
            (false, 64..=319) => {
                self.bits(0b1110, 4);
                self.bits(v - 64, 8);
            }
            (true, 64..=319) => {
                self.bits(0b11110, 5);
                self.bits(v - 64, 8);
            }
            (false, _) => {
                self.bits(0b110, 3);
                self.bits(v - 320, 13);
            }
            (true, 320..=2367) => {
                self.bits(0b1110, 4);
                self.bits(v - 320, 11);
            }
            (true, _) => {
                self.bits(0b110, 3);
                self.bits(v - 2368, 16);
            }
        }
    }

    /// The length-of-match code: `0` for 3, else `k` ones, a zero and `k + 1` bits on base `2^(k + 1)`.
    fn length(&mut self, l: usize) {
        if l == 3 {
            self.bits(0, 1);
            return;
        }
        let k = usize::BITS - l.leading_zeros() - 2;
        for _ in 0..k {
            self.bits(1, 1);
        }
        self.bits(0, 1);
        // Lengths are below 65,536, so they fit a u32.
        self.bits(u32::try_from(l - (1usize << (k + 1))).unwrap_or(0), k + 1);
    }
}

// ---- RDP 6.0 (NCRUSH, MS-RDPEGDI 3.1.8.1) ----

/// Size of the RDP 6.0 history buffer (MS-RDPEGDI 3.1.8.1.1).
pub const RDP6_HISTORY_SIZE: usize = 65_536;

/// `PACKET_COMPR_TYPE_RDP6` (MS-RDPBCGR 2.2.1.11.1.1).
pub const PACKET_COMPR_TYPE_RDP6: u8 = 0x2;

/// How the RDP 6.0 bit stream is packed into octets.
///
/// MS-RDPEGDI 3.1.8.1.4 says fields go out with "the most significant bit of each byte in the first
/// position" while its code table holds the bit-reversed canonical codes. The specification pages hold
/// no complete compressed stream, so the packing cannot be confirmed from them and the caller names
/// it. In both forms a Huffman code is the canonical code read one bit at a time (the only reading in
/// which the specification's table is prefix free).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rdp6BitOrder {
    /// Bit `k` of the stream is bit `k % 8` of octet `k / 8`; extra-bit fields have their first bit
    /// as the least significant (the form in which a code table of bit-reversed codes is indexed).
    LsbFirst,
    /// Bit `k` of the stream is bit `7 - k % 8` of octet `k / 8`; extra-bit fields have their first
    /// bit as the most significant (the MPPC convention).
    MsbFirst,
}

const LEC_EOS: usize = 256;

const LEC_LENGTHS: [u8; 293] = [
    6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 9, 8, 9, 9, 9, 9, 8, 8, 9, 9, 9, 9, 9, 9,
    8, 9, 9, 10, 9, 9, 9, 9, 9, 9, 9, 10, 9, 10, 10, 10, 9, 9, 10, 9, 10, 9, 10, 9, 9, 9, 10, 10,
    9, 10, 9, 9, 8, 9, 9, 9, 9, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10,
    10, 10, 9, 10, 10, 10, 10, 10, 10, 8, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 9, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 9, 7, 9, 9, 10, 9, 10, 10, 10, 9,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 13, 10, 10, 10, 10, 10, 10, 11, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 9, 10, 8, 9, 9, 10, 9, 10, 10, 10, 9, 10, 10, 10, 9, 9, 8, 7, 13, 13, 7, 7, 10,
    7, 7, 6, 6, 6, 6, 5, 6, 6, 6, 5, 6, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 8, 5, 6, 7, 7,
];

const L_LENGTHS: [u8; 32] = [
    4, 2, 3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 7, 8, 7, 8, 8, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];

const COPY_OFFSET_BITS: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

const COPY_OFFSET_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];

const LOM_BITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 6, 6, 8, 8,
];

/// The last long length-of-match code (28 and 29 carry [`LOM_LONG_BITS`] extra bits on [`LOM_LONG_BASE`]).
const LOM_LONG_LAST: usize = 29;
const LOM_LONG_BITS: u8 = 14;
const LOM_LONG_BASE: u32 = 2;

const LOM_BASE: [u32; 28] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 22, 26, 30, 34, 42, 50, 58, 66, 82, 98, 114, 130,
    194, 258, 514,
];

/// Canonical Huffman decoding structure built from code lengths (the codes of MS-RDPEGDI 3.1.8.1.4.1
/// and 3.1.8.1.4.2 are the canonical codes of these lengths, bit-reversed).
#[derive(Debug, Clone)]
struct Huffman {
    first: [u32; 16],
    count: [u32; 16],
    index: [u32; 16],
    sorted: Vec<u16>,
    max: u8,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Self {
        let mut count = [0u32; 16];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        let max = lengths.iter().copied().max().unwrap_or(0);
        let mut first = [0u32; 16];
        let mut index = [0u32; 16];
        let mut code = 0u32;
        let mut at = 0u32;
        for l in 1..=usize::from(max) {
            first[l] = code;
            index[l] = at;
            code = (code + count[l]) << 1;
            at += count[l];
        }
        let mut sorted = Vec::with_capacity(lengths.len());
        for l in 1..=max {
            for (sym, &sl) in lengths.iter().enumerate() {
                if sl == l {
                    sorted.push(u16::try_from(sym).unwrap_or(0));
                }
            }
        }
        Self {
            first,
            count,
            index,
            sorted,
            max,
        }
    }

    fn decode(&self, r: &mut Reader<'_>) -> Result<usize, Error> {
        let mut code = 0u32;
        for l in 1..=usize::from(self.max) {
            code = (code << 1) | r.bit()?;
            if let Some(delta) = code.checked_sub(self.first[l]) {
                if delta < self.count[l] {
                    return Ok(usize::from(self.sorted[(self.index[l] + delta) as usize]));
                }
            }
        }
        Err(Error::Invalid("huffman code"))
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    order: Rdp6BitOrder,
}

impl Reader<'_> {
    fn bit(&mut self) -> Result<u32, Error> {
        let byte = *self.data.get(self.pos / 8).ok_or(Error::Truncated)?;
        let shift = match self.order {
            Rdp6BitOrder::LsbFirst => self.pos % 8,
            Rdp6BitOrder::MsbFirst => 7 - self.pos % 8,
        };
        self.pos += 1;
        Ok(u32::from((byte >> shift) & 1))
    }

    fn extra(&mut self, n: u8) -> Result<u32, Error> {
        let mut v = 0u32;
        for i in 0..u32::from(n) {
            let b = self.bit()?;
            match self.order {
                Rdp6BitOrder::LsbFirst => v |= b << i,
                Rdp6BitOrder::MsbFirst => v = (v << 1) | b,
            }
        }
        Ok(v)
    }
}

/// The slide-back of `PACKET_AT_FRONT`: the most recent half of the history (the 32,768 octets that
/// end at `offset`) becomes the lower half and the write offset becomes 32,768.
///
/// MS-RDPEGDI 3.1.8.1.1 says only that the history "slides back by half"; moving the upper half down,
/// the first reading, is wrong whenever the history is not full to its end. A Windows Server 2025 sent
/// `PACKET_AT_FRONT` at offset 62,259 and its matches only resolve against the 32,768 octets that
/// ended there (every later packet of the capture is a valid Bitmap Update; under the upper-half
/// reading none is). An `offset` below 32,768 puts zeros in front of what was written.
fn slide_back(history: &mut [u8], offset: usize) {
    let half = RDP6_HISTORY_SIZE / 2;
    let offset = offset.min(history.len());
    if offset >= half {
        history.copy_within(offset - half..offset, 0);
    } else {
        history.copy_within(0..offset, half - offset);
        history[..half - offset].fill(0);
    }
}

/// The RDP 6.0 bulk decompressor (MS-RDPEGDI 3.1.8.1).
///
/// Built from the code tables, the two lookup tables and Figures 8 and 9 (the read of the flow charts
/// is in `docs/notes/bulk.md`):
///
/// - the decoded `CopyOffset` (`base + bits - 1`) is the distance back from the next write position,
///   by the replicating-copy pseudocode of MS-RDPBCGR 3.1.8.2 (`SrcPtr = HistoryPtr - CopyOffset`)
///   that 3.1.8.1.2 and 3.1.8.1.3 point to; 0 is refused;
/// - the `OffsetCache` holds four distances. A copy-offset coded by a literal-table index 257 to 288
///   enters at the head and the others move back, the last one falling out. Code 289 to 292 names a
///   cache entry and swaps it with the head (Figure 8, the encoder; Figure 9 shows only the insert);
///   a cache code is followed by a length-of-match like any other copy;
/// - the stream ends at code 256 (end of stream);
/// - `PACKET_FLUSHED` zeroes the history, sets the offset to 0 and empties the cache; `PACKET_AT_FRONT`
///   keeps the 32,768 octets that end at the write offset as the lower half (not the upper half of
///   the buffer: see `slide_back`) and sets the offset to 32768 (3.1.8.1.1, 3.1.8.1.3);
/// - length-of-match codes 28 and 29 carry 14 extra bits on a base of 2 (Table 6); 30 and 31 have no
///   row and are refused with [`Error::Unsupported`].
///
/// Settled by a Windows Server 2025 (`docs/notes/live-pixels.md`): the bit packing is
/// [`Rdp6BitOrder::LsbFirst`], the slide, the cache update and the copy distance. What slide back does
/// to the cache (it is kept) held for every packet of the capture.
#[derive(Debug, Clone)]
pub struct Rdp6Decompressor {
    order: Rdp6BitOrder,
    history: Vec<u8>,
    offset: usize,
    cache: [usize; 4],
    lec: Huffman,
    lom: Huffman,
}

impl Rdp6Decompressor {
    /// A zero-filled history, offset 0, an empty cache.
    #[must_use]
    pub fn new(order: Rdp6BitOrder) -> Self {
        Self {
            order,
            history: alloc::vec![0; RDP6_HISTORY_SIZE],
            offset: 0,
            cache: [0; 4],
            lec: Huffman::new(&LEC_LENGTHS),
            lom: Huffman::new(&L_LENGTHS),
        }
    }

    /// The current `HistoryOffset`.
    #[must_use]
    pub fn history_offset(&self) -> usize {
        self.offset
    }

    /// The four cached distances, head first; 0 is an empty slot.
    #[must_use]
    pub fn offset_cache(&self) -> [usize; 4] {
        self.cache
    }

    /// Decode one packet under the compression `flags` octet, as [`MppcDecompressor::decompress`]
    /// does, with the RDP 6.0 meaning of the flags (see the type documentation). An uncompressed
    /// packet is copied to `out` unchanged and does not enter the history.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a type other than `PACKET_COMPR_TYPE_RDP6`, an unknown Huffman code, a
    /// distance of 0 (also an empty cache slot) or one before the start of the history, or output past
    /// the end of the history; [`Error::Truncated`] when the bits end before the end-of-stream code;
    /// [`Error::Unsupported`] for length-of-match codes 30 and 31.
    pub fn decompress(&mut self, flags: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if flags & PACKET_FLUSHED != 0 {
            self.history.fill(0);
            self.offset = 0;
            self.cache = [0; 4];
        }
        if flags & PACKET_AT_FRONT != 0 {
            slide_back(&mut self.history, self.offset);
            self.offset = RDP6_HISTORY_SIZE / 2;
        }
        if flags & PACKET_COMPRESSED == 0 {
            out.extend_from_slice(data);
            return Ok(());
        }
        if flags & PACKET_COMPR_TYPE_MASK != PACKET_COMPR_TYPE_RDP6 {
            return Err(Error::Invalid("compression type"));
        }
        let start = self.offset;
        let cache = self.cache;
        if let Err(e) = self.decode(data) {
            self.offset = start;
            self.cache = cache;
            return Err(e);
        }
        out.extend_from_slice(&self.history[start..self.offset]);
        Ok(())
    }

    fn decode(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut r = Reader {
            data,
            pos: 0,
            order: self.order,
        };
        loop {
            let sym = self.lec.decode(&mut r)?;
            let distance = match sym {
                0..=255 => {
                    let c = u8::try_from(sym).unwrap_or(0);
                    let slot = self
                        .history
                        .get_mut(self.offset)
                        .ok_or(Error::Invalid("output beyond the history"))?;
                    *slot = c;
                    self.offset += 1;
                    continue;
                }
                LEC_EOS => return Ok(()),
                257..=288 => {
                    let i = sym - 257;
                    let extra = r.extra(COPY_OFFSET_BITS[i])?;
                    let d = (COPY_OFFSET_BASE[i] + extra - 1) as usize;
                    self.cache = [d, self.cache[0], self.cache[1], self.cache[2]];
                    d
                }
                _ => {
                    let i = sym - 289;
                    let d = self.cache[i];
                    self.cache.swap(0, i);
                    d
                }
            };
            let l = self.lom.decode(&mut r)?;
            let len = if l < LOM_BITS.len() {
                (LOM_BASE[l] + r.extra(LOM_BITS[l])?) as usize
            } else if l <= LOM_LONG_LAST {
                // Codes 28 and 29: 14 extra bits on a base of 2 (Table 6 of 3.1.8.1.4.2). The table is the
                // only statement; a Windows Server 2025 sent code 28 with values from 777 to 2433 inside
                // packets that decoded to exactly the update sizes it sends uncompressed.
                (LOM_LONG_BASE + r.extra(LOM_LONG_BITS)?) as usize
            } else {
                return Err(Error::Unsupported("length-of-match code 30 or 31"));
            };
            self.copy(distance, len)?;
        }
    }

    fn copy(&mut self, distance: usize, len: usize) -> Result<(), Error> {
        if distance == 0 || distance > self.offset {
            return Err(Error::Invalid("copy-offset outside the history"));
        }
        if len > self.history.len() - self.offset {
            return Err(Error::Invalid("output beyond the history"));
        }
        for _ in 0..len {
            self.history[self.offset] = self.history[self.offset - distance];
            self.offset += 1;
        }
        Ok(())
    }
}

// ---- RDP 6.0 compressor (Figure 8 of MS-RDPEGDI 3.1.8.1.4.3) ----

/// Canonical code (value, length) of every symbol of a length table, in symbol order within a
/// length: the same assignment [`Huffman`] decodes.
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut count = [0u32; 16];
    for &l in lengths {
        count[usize::from(l)] += 1;
    }
    let max = lengths.iter().copied().max().unwrap_or(0);
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for l in 1..=usize::from(max) {
        next[l] = code;
        code = (code + count[l]) << 1;
    }
    lengths
        .iter()
        .map(|&l| {
            let c = next[usize::from(l)];
            next[usize::from(l)] += 1;
            (c, l)
        })
        .collect()
}

/// Bit writer for the RDP 6.0 stream, the mirror of the reader of [`Rdp6Decompressor`].
struct Rdp6Writer {
    order: Rdp6BitOrder,
    bytes: Vec<u8>,
    nbits: usize,
}

impl Rdp6Writer {
    fn bit(&mut self, b: bool) {
        if self.nbits % 8 == 0 {
            self.bytes.push(0);
        }
        if b {
            let shift = match self.order {
                Rdp6BitOrder::LsbFirst => self.nbits % 8,
                Rdp6BitOrder::MsbFirst => 7 - self.nbits % 8,
            };
            if let Some(last) = self.bytes.last_mut() {
                *last |= 1 << shift;
            }
        }
        self.nbits += 1;
    }

    /// A Huffman code: the canonical code, first bit its most significant.
    fn code(&mut self, (code, len): (u32, u8)) {
        for i in (0..u32::from(len)).rev() {
            self.bit((code >> i) & 1 == 1);
        }
    }

    /// An extra-bit field of `n` bits, first bit as the order says.
    fn extra(&mut self, v: u32, n: u8) {
        for i in 0..u32::from(n) {
            let k = match self.order {
                Rdp6BitOrder::LsbFirst => i,
                Rdp6BitOrder::MsbFirst => u32::from(n) - 1 - i,
            };
            self.bit((v >> k) & 1 == 1);
        }
    }
}

/// The longest match a length-of-match code can carry (code 27: base 514 plus 8 bits).
const RDP6_MAX_MATCH: usize = 769;
const RDP6_HASH_BITS: u32 = 13;

/// The RDP 6.0 bulk compressor (MS-RDPEGDI 3.1.8.1, Figure 8), the sender of [`Rdp6Decompressor`].
///
/// Greedy and bounded: one candidate per three-octet hash plus the four `OffsetCache` distances
/// (a cached distance may match from two octets), matches up to 769 octets, and a 64 KiB history
/// that is never exceeded. A `PACKET_COMPRESSED` packet ends with the end-of-stream code and is no
/// longer than its source; one that would be longer goes out as the source under `PACKET_FLUSHED`
/// (see [`Self::compress`]).
///
/// A packet that would pass the end of the history slides the history back by half and carries
/// `PACKET_AT_FRONT`; a packet of more than 32,768 octets cannot follow a slide, so it is sent after
/// an automatic `PACKET_FLUSHED` instead. Flush sends `PACKET_FLUSHED` only (the decoder starts at
/// offset 0 after it).
///
/// The same three choices as the decoder apply, which the specification text does not settle: the
/// bit packing ([`Rdp6BitOrder`], named by the caller), the copy-offset being the distance back
/// (`CopyOffset + 1` is looked up in the base table, as 3.1.8.1.4.3.1 states), and the `OffsetCache`
/// update (miss: insert at the head and push the rest back; hit: swap with the head). A Windows
/// Server 2025 was seen to send least significant bit first, with the last two as built here
/// (`docs/notes/live-pixels.md`); no peer has decoded this compressor's output.
#[derive(Debug, Clone)]
pub struct Rdp6Compressor {
    order: Rdp6BitOrder,
    history: Vec<u8>,
    offset: usize,
    cache: [usize; 4],
    /// Most recent history position plus one (0 is empty) of each three-octet hash.
    table: Vec<u32>,
    flush: bool,
    lec: Vec<(u32, u8)>,
    lom: Vec<(u32, u8)>,
}

impl Rdp6Compressor {
    /// A zero-filled history, offset 0, an empty cache: the state of a fresh [`Rdp6Decompressor`].
    #[must_use]
    pub fn new(order: Rdp6BitOrder) -> Self {
        Self {
            order,
            history: alloc::vec![0; RDP6_HISTORY_SIZE],
            offset: 0,
            cache: [0; 4],
            table: alloc::vec![0; 1 << RDP6_HASH_BITS],
            flush: false,
            lec: canonical_codes(&LEC_LENGTHS),
            lom: canonical_codes(&L_LENGTHS),
        }
    }

    /// Ask for the next packet to carry `PACKET_FLUSHED` and restart with an empty history and cache.
    pub fn flush(&mut self) {
        self.flush = true;
    }

    /// The current `HistoryOffset` (equal to the receiver's after it decodes the packet).
    #[must_use]
    pub fn history_offset(&self) -> usize {
        self.offset
    }

    /// The four cached distances, head first; 0 is an empty slot.
    #[must_use]
    pub fn offset_cache(&self) -> [usize; 4] {
        self.cache
    }

    fn hash(&self, pos: usize) -> usize {
        let h = u32::from(self.history[pos])
            | u32::from(self.history[pos + 1]) << 8
            | u32::from(self.history[pos + 2]) << 16;
        (h.wrapping_mul(0x9E37_79B1) >> (32 - RDP6_HASH_BITS)) as usize
    }

    fn insert(&mut self, pos: usize, end: usize) {
        if pos + 3 <= end {
            let h = self.hash(pos);
            // Positions are below the 64 KiB history, so they fit a u32.
            self.table[h] = u32::try_from(pos + 1).unwrap_or(0);
        }
    }

    /// The state of a new compressor, which is what `PACKET_FLUSHED` gives the receiver.
    fn restart(&mut self) {
        self.history.fill(0);
        self.table.fill(0);
        self.offset = 0;
        self.cache = [0; 4];
    }

    /// Length of the common run of `history[c..]` and `history[pos..]`, up to `limit`.
    fn run(&self, c: usize, pos: usize, limit: usize) -> usize {
        let mut n = 0;
        while n < limit && self.history[c + n] == self.history[pos + n] {
            n += 1;
        }
        n
    }

    /// Compress `data` into `out` and return the compression flags octet to send with it.
    ///
    /// Data that would grow is not sent compressed (MS-RDPBCGR 3.1.8.2 and 3.1.8.2.1, whose
    /// principles MS-RDPEGDI 3.1.8.1.2 takes over): `out` then receives `data` itself under
    /// `PACKET_FLUSHED` alone, and the history and the offset cache restart empty. Output of the
    /// same size stays compressed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `data` is not smaller than the 64 KiB history (3.1.8.1.1); nothing
    /// changes.
    pub fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<u8, Error> {
        let half = RDP6_HISTORY_SIZE / 2;
        if data.len() >= RDP6_HISTORY_SIZE {
            return Err(Error::Invalid("packet not smaller than the history"));
        }
        let mut flags = PACKET_COMPR_TYPE_RDP6 | PACKET_COMPRESSED;
        let mut flushed = self.flush;
        if self.offset + data.len() > RDP6_HISTORY_SIZE && data.len() > half {
            // No slide leaves room for it.
            flushed = true;
        }
        if flushed {
            self.flush = false;
            self.restart();
            flags |= PACKET_FLUSHED;
        } else if self.offset + data.len() > RDP6_HISTORY_SIZE {
            // The octets that end at the offset become the lower half (see `slide_back`); here the
            // offset is above `half`, since the packet is at most `half` long and does not fit.
            let shift = self.offset - half;
            slide_back(&mut self.history, self.offset);
            for e in &mut self.table {
                let e0 = *e as usize;
                // Entry `p + 1` for a position `p` at or above `shift` moves down by `shift`.
                *e = if e0 > shift {
                    u32::try_from(e0 - shift).unwrap_or(0)
                } else {
                    0
                };
            }
            self.offset = half;
            flags |= PACKET_AT_FRONT;
        }
        let start = self.offset;
        let end = start + data.len();
        self.history[start..end].copy_from_slice(data);
        let mut w = Rdp6Writer {
            order: self.order,
            bytes: Vec::new(),
            nbits: 0,
        };
        let mut pos = start;
        while pos < end {
            let limit = (end - pos).min(RDP6_MAX_MATCH);
            let mut best: (usize, usize) = (0, 0);
            for &d in &self.cache {
                if d != 0 && d <= pos {
                    let n = self.run(pos - d, pos, limit);
                    if n >= 2 && n > best.0 {
                        best = (n, d);
                    }
                }
            }
            if pos + 3 <= end {
                let cand = self.table[self.hash(pos)] as usize;
                if cand != 0 && cand - 1 < pos {
                    let n = self.run(cand - 1, pos, limit);
                    if n >= 3 && n > best.0 {
                        best = (n, pos - (cand - 1));
                    }
                }
            }
            let (len, distance) = best;
            if len == 0 {
                self.insert(pos, end);
                w.code(self.lec[usize::from(self.history[pos])]);
                pos += 1;
                continue;
            }
            if let Some(i) = self.cache.iter().position(|&c| c == distance) {
                self.cache.swap(0, i);
                w.code(self.lec[289 + i]);
            } else {
                self.cache = [distance, self.cache[0], self.cache[1], self.cache[2]];
                // 3.1.8.1.4.3.1: look up CopyOffset + 1 in the base table.
                let i = COPY_OFFSET_BASE
                    .iter()
                    .rposition(|&b| b as usize <= distance + 1)
                    .unwrap_or(0);
                w.code(self.lec[257 + i]);
                // Distances are below 65,536, so they fit a u32.
                let e = u32::try_from(distance + 1).unwrap_or(0) - COPY_OFFSET_BASE[i];
                w.extra(e, COPY_OFFSET_BITS[i]);
            }
            let l = LOM_BASE
                .iter()
                .rposition(|&b| b as usize <= len)
                .unwrap_or(0);
            w.code(self.lom[l]);
            // Lengths are at most 769, so they fit a u32.
            w.extra(u32::try_from(len).unwrap_or(0) - LOM_BASE[l], LOM_BITS[l]);
            for p in pos..pos + len {
                self.insert(p, end);
            }
            pos += len;
        }
        w.code(self.lec[LEC_EOS]);
        if w.bytes.len() > data.len() {
            // PACKET_AT_FRONT goes only with PACKET_COMPRESSED, so it is dropped here too.
            self.restart();
            out.extend_from_slice(data);
            return Ok(PACKET_COMPR_TYPE_RDP6 | PACKET_FLUSHED);
        }
        self.offset = end;
        out.extend_from_slice(&w.bytes);
        Ok(flags)
    }
}
