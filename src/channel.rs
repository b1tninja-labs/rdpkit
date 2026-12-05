//! Static virtual channel framing: the Channel PDU Header and chunking.
//!
//! Layout and rules: MS-RDPBCGR 2.2.6.1 (Virtual Channel PDU), 2.2.6.1.1 (Channel PDU Header),
//! 2.2.7.1.10 (`VCChunkSize`), 3.1.5.2.1 (sending: chunk size and flags) and 3.1.5.2.2 and
//! 3.1.5.2.2.1 (receiving: reassembly). The dump in 4.4 is a vector.
//!
//! This module owns only what sits *inside* the MCS `userData`, after any security header: the
//! eight-octet header followed by one chunk of channel data. TPKT, X.224, MCS Send Data and the
//! security header belong to other layers, and so does decryption. Two functions carry the whole
//! public contract for payload codecs (clipboard, WebAuthn, USB, the DVC manager):
//!
//! - [`encode_chunks`] turns one channel message into ready-to-send chunks, each a header plus data;
//! - [`Reassembler::push`] takes the chunks of one channel in arrival order and yields each
//!   complete message.
//!
//! Compression (the `CHANNEL_PACKET_*` flags) is not done here: [`Reassembler::push`] rejects a
//! chunk that claims it as [`Error::Unsupported`]. The `Session` decompresses each chunk first
//! ([`crate::bulk`], MS-RDPBCGR 3.1.5.2.2, 3.1.8.3) and hands the reassembler a chunk whose
//! header has no compression bits; it compresses what it sends the same way
//! (`docs/notes/channel-host.md`).

use alloc::vec::Vec;

use crate::Error;

/// The most a reassembler reserves up front for an announced message length: the length is the
/// peer's claim, so the buffer grows with the data that arrives instead.
const MAX_PREALLOC: usize = 64 * 1024;

/// `CHANNEL_CHUNK_LENGTH`: the largest chunk of channel data when no `VCChunkSize` was agreed
/// (MS-RDPBCGR 2.2.6.1).
pub const CHANNEL_CHUNK_LENGTH: usize = 1600;
/// Size of the Channel PDU Header in octets (MS-RDPBCGR 2.2.6.1.1).
pub const CHANNEL_HEADER_LEN: usize = 8;

/// `CHANNEL_FLAG_FIRST`: first chunk of a message.
pub const CHANNEL_FLAG_FIRST: u32 = 0x0000_0001;
/// `CHANNEL_FLAG_LAST`: last chunk of a message.
pub const CHANNEL_FLAG_LAST: u32 = 0x0000_0002;
/// `CHANNEL_FLAG_SHOW_PROTOCOL`: the header must be visible to the endpoint.
pub const CHANNEL_FLAG_SHOW_PROTOCOL: u32 = 0x0000_0010;
/// `CHANNEL_FLAG_SUSPEND`: server-to-client traffic suspend.
pub const CHANNEL_FLAG_SUSPEND: u32 = 0x0000_0020;
/// `CHANNEL_FLAG_RESUME`: server-to-client traffic resume.
pub const CHANNEL_FLAG_RESUME: u32 = 0x0000_0040;
/// `CHANNEL_FLAG_SHADOW_PERSISTENT`: unused; its value MUST be ignored (MS-RDPBCGR 2.2.6.1.1).
pub const CHANNEL_FLAG_SHADOW_PERSISTENT: u32 = 0x0000_0080;
/// `CompressionTypeMask`: the bits that name the compression package (`PACKET_COMPR_TYPE_*`,
/// MS-RDPBCGR 2.2.6.1.1). [`Reassembler`] does not decompress, so it does not read them.
pub const CHANNEL_COMPRESSION_TYPE_MASK: u32 = 0x000F_0000;
/// `CHANNEL_PACKET_COMPRESSED`.
pub const CHANNEL_PACKET_COMPRESSED: u32 = 0x0020_0000;
/// `CHANNEL_PACKET_AT_FRONT`.
pub const CHANNEL_PACKET_AT_FRONT: u32 = 0x0040_0000;
/// `CHANNEL_PACKET_FLUSHED`.
pub const CHANNEL_PACKET_FLUSHED: u32 = 0x0080_0000;

/// Any of the bulk-compression bits; [`Reassembler`] does not decompress.
const COMPRESSION_BITS: u32 =
    CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_AT_FRONT | CHANNEL_PACKET_FLUSHED;

/// The Channel PDU Header (`CHANNEL_PDU_HEADER`, MS-RDPBCGR 2.2.6.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelPduHeader {
    /// Total length of the uncompressed message across all its chunks, excluding this header.
    pub length: u32,
    /// Channel control flags (`CHANNEL_FLAG_*`, `CHANNEL_PACKET_*`).
    pub flags: u32,
}

impl ChannelPduHeader {
    /// The header as eight octets, both fields little-endian (MS-RDPBCGR 4.4 dump).
    #[must_use]
    pub fn encode(&self) -> [u8; CHANNEL_HEADER_LEN] {
        let mut out = [0u8; CHANNEL_HEADER_LEN];
        out[..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Split a chunk into its header and the channel data after it.
    ///
    /// # Errors
    /// [`Error::Truncated`] if fewer than eight octets are present.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let (head, data) = buf
            .split_first_chunk::<CHANNEL_HEADER_LEN>()
            .ok_or(Error::Truncated)?;
        let length = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let flags = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        Ok((Self { length, flags }, data))
    }

    /// `CHANNEL_FLAG_FIRST` is set.
    #[must_use]
    pub fn is_first(&self) -> bool {
        self.flags & CHANNEL_FLAG_FIRST != 0
    }

    /// `CHANNEL_FLAG_LAST` is set.
    #[must_use]
    pub fn is_last(&self) -> bool {
        self.flags & CHANNEL_FLAG_LAST != 0
    }
}

/// Split one channel message into chunks, each a Channel PDU Header followed by at most
/// `max_chunk` octets of data.
///
/// `max_chunk` is the agreed chunk size: [`CHANNEL_CHUNK_LENGTH`] unless the server's Virtual
/// Channel Capability Set carried a `VCChunkSize` (MS-RDPBCGR 2.2.7.1.10 bounds it to
/// 1600..=16256; this function only rejects zero). A message that fits in one chunk (including an
/// empty one) gets `FIRST | LAST`. A longer one gets `FIRST` on the first chunk, `LAST` on the last,
/// neither between, and `SHOW_PROTOCOL` on every chunk, as MS-RDPBCGR 3.1.5.2.1 requires for
/// chunked data. Each returned element is the MCS `userData` payload, after any security header.
///
/// # Errors
/// [`Error::Invalid`] if `max_chunk` is zero; [`Error::TooLong`] if the message exceeds `u32::MAX`.
pub fn encode_chunks(payload: &[u8], max_chunk: usize) -> Result<Vec<Vec<u8>>, Error> {
    chunks(payload, max_chunk, 0, CHANNEL_FLAG_SHOW_PROTOCOL)
}

/// As [`encode_chunks`], with `show_protocol` saying whether `SHOW_PROTOCOL` goes on every chunk (`true`,
/// a message that fits in one chunk included) or on none (`false`).
///
/// MS-RDPBCGR 3.1.5.2.1 says every chunk of chunked data MUST carry the flag, and 2.2.1.3.4.1 says the
/// server ignores `CHANNEL_OPTION_SHOW_PROTOCOL`: the flag on the chunk is what makes the server hand
/// the Channel PDU Header to its channel application. Two things were read from a Windows Server 2025
/// (captured 2026-12-05, `docs/notes/live-channels.md`). The `RDPDR` application does not want the
/// header: a 1720-octet completion sent as two chunks with the flag ended the channel, and the same
/// message without it was served. The `CLIPRDR` application does: it answered nothing to messages
/// without the flag and answered every one that carried it, single chunks included. The client session
/// passes whether the channel was requested with the option, which is the client's own switch (as
/// `mstsc` and `FreeRDP` use it) and which the server ignores.
///
/// # Errors
/// As [`encode_chunks`].
pub fn encode_chunks_with(
    payload: &[u8],
    max_chunk: usize,
    show_protocol: bool,
) -> Result<Vec<Vec<u8>>, Error> {
    let flag = if show_protocol {
        CHANNEL_FLAG_SHOW_PROTOCOL
    } else {
        0
    };
    chunks(payload, max_chunk, flag, flag)
}

/// The chunker: `single` is added to the flags of a message that fits in one chunk, `multi` to every chunk of
/// a longer one.
fn chunks(
    payload: &[u8],
    max_chunk: usize,
    single: u32,
    multi: u32,
) -> Result<Vec<Vec<u8>>, Error> {
    if max_chunk == 0 {
        return Err(Error::Invalid("chunk size"));
    }
    let length = u32::try_from(payload.len()).map_err(|_| Error::TooLong("channel message"))?;
    if payload.len() <= max_chunk {
        return Ok(alloc::vec![chunk_pdu(
            length,
            CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | single,
            payload
        )]);
    }
    let count = payload.len().div_ceil(max_chunk);
    let mut out = Vec::with_capacity(count);
    for (i, part) in payload.chunks(max_chunk).enumerate() {
        let mut flags = multi;
        if i == 0 {
            flags |= CHANNEL_FLAG_FIRST;
        }
        if i + 1 == count {
            flags |= CHANNEL_FLAG_LAST;
        }
        out.push(chunk_pdu(length, flags, part));
    }
    Ok(out)
}

fn chunk_pdu(length: u32, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(CHANNEL_HEADER_LEN + data.len());
    v.extend_from_slice(&ChannelPduHeader { length, flags }.encode());
    v.extend_from_slice(data);
    v
}

/// Reassembles the chunks of one static virtual channel, in arrival order.
///
/// One instance per channel and direction. After any error the partial message is discarded and the
/// next chunk must be a `FIRST` chunk.
#[derive(Debug, Clone)]
pub struct Reassembler {
    max_message: usize,
    partial: Option<Partial>,
    dispatch_orphans: bool,
}

#[derive(Debug, Clone)]
struct Partial {
    total: usize,
    buf: Vec<u8>,
}

impl Reassembler {
    /// A reassembler that refuses any message longer than `max_message` octets. The header's
    /// `length` comes from the peer, so this bound is what keeps a hostile value from reserving
    /// memory.
    #[must_use]
    pub fn new(max_message: usize) -> Self {
        Self {
            max_message,
            partial: None,
            dispatch_orphans: false,
        }
    }

    /// Treat a chunk with neither `FIRST` nor `LAST`, arriving when no message is in progress, as
    /// a complete message and return its data.
    ///
    /// MS-RDPBCGR 3.1.5.2.2 says such data "can be dispatched" without reassembly, while 2.2.6.1.1
    /// calls a chunk with neither flag "from the middle of a sequence". The default stays strict
    /// (an error), because a real middle chunk whose start was lost would otherwise be handed to
    /// the endpoint as a message. A chunk with `LAST` and no start is still an error, and so is
    /// one whose data is longer than its `length`.
    #[must_use]
    pub fn with_orphan_dispatch(mut self) -> Self {
        self.dispatch_orphans = true;
        self
    }

    /// Whether a message is half-received.
    #[must_use]
    pub fn in_progress(&self) -> bool {
        self.partial.is_some()
    }

    /// Feed one chunk (header plus data, after decryption and any security header). Returns the
    /// whole message when this chunk completes it.
    ///
    /// # Errors
    /// [`Error::Truncated`] for a chunk shorter than its header; [`Error::Unsupported`] for a chunk
    /// flagged as compressed; [`Error::TooLong`] if the announced length exceeds the bound;
    /// [`Error::Invalid`] for a chunk that is out of order (a middle or last chunk with no start (unless
    /// [`Reassembler::with_orphan_dispatch`] was set, which accepts the middle one),
    /// a second start, a changed `length`), for data longer than announced, or for a last chunk
    /// that leaves the message short.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let result = self.push_inner(chunk);
        if result.is_err() {
            self.partial = None;
        }
        result
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let (header, data) = ChannelPduHeader::decode(chunk)?;
        if header.flags & COMPRESSION_BITS != 0 {
            return Err(Error::Unsupported("compressed channel chunk"));
        }
        let total =
            usize::try_from(header.length).map_err(|_| Error::TooLong("channel message"))?;
        if total > self.max_message {
            return Err(Error::TooLong("channel message"));
        }
        match (header.is_first(), header.is_last()) {
            (true, last) => {
                if self.partial.is_some() {
                    return Err(Error::Invalid("channel chunk: start inside a message"));
                }
                if data.len() > total {
                    return Err(Error::Invalid("channel chunk: data longer than length"));
                }
                if last {
                    if data.len() != total {
                        return Err(Error::Invalid("channel chunk: single chunk length"));
                    }
                    return Ok(Some(data.to_vec()));
                }
                let mut buf = Vec::with_capacity(total.min(MAX_PREALLOC));
                buf.extend_from_slice(data);
                self.partial = Some(Partial { total, buf });
                Ok(None)
            }
            (false, last) => {
                let Some(partial) = self.partial.as_mut() else {
                    if self.dispatch_orphans && !last {
                        if data.len() > total {
                            return Err(Error::Invalid("channel chunk: data longer than length"));
                        }
                        return Ok(Some(data.to_vec()));
                    }
                    return Err(Error::Invalid("channel chunk: no start chunk"));
                };
                if partial.total != total {
                    return Err(Error::Invalid("channel chunk: length changed"));
                }
                if partial.buf.len() + data.len() > total {
                    return Err(Error::Invalid("channel chunk: data longer than length"));
                }
                partial.buf.extend_from_slice(data);
                if !last {
                    return Ok(None);
                }
                let done = self.partial.take().map(|p| p.buf);
                match done {
                    Some(buf) if buf.len() == total => Ok(Some(buf)),
                    _ => Err(Error::Invalid("channel chunk: message ends short")),
                }
            }
        }
    }
}
