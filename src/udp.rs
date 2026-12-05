//! The RDP-UDP transport (MS-RDPEUDP): datagram layouts, the three-way handshake, and the data
//! transfer phase of versions 1 and 2, as a sans-I/O state machine.
//!
//! What this module is: the octets of every RDP-UDP datagram ([`Datagram`], 2.2.2.1 to 2.2.2.9),
//! the finite-field arithmetic and the encoder and decoder of the FEC packets ([`fec_encode`],
//! [`fec_recover`], 3.1.1.6), and a [`Connection`] that runs the handshake (3.1.5.1.1 to 3.1.5.2),
//! acknowledges Source Packets with a run-length ACK vector (3.1.1.4, 2.2.2.7), retransmits in the
//! reliable mode (RDP-UDP-R) and does not in the best-effort mode (RDP-UDP-L, 3.1.1.1), controls
//! flow with the advertised window (3.1.1.7), reacts to Congestion Notification (3.1.1.8) and keeps
//! the connection alive (3.1.1.9). Version 3 ends the connection initialization here and hands the
//! data transfer to [`crate::udp2`]; see [`Negotiated`].
//!
//! What it is not: a socket, a clock, a random source, TLS or DTLS. The caller moves datagrams
//! ([`Connection::handle_datagram`] in, [`Connection::poll_transmit`] out), supplies the time in
//! milliseconds on any monotonic scale (`now_ms`) and supplies every "truly random" value (the
//! initial sequence number in [`Config`], the correlation identifier). The Source Packets carry the
//! (D)TLS octets of a multitransport tunnel (MS-RDPEMT 1.4): in the reliable mode the data events
//! are a byte stream for the caller's TLS session, in the best-effort mode each event is one
//! datagram for the caller's DTLS session. That secure channel sits between this module and
//! [`crate::tunnel`]; `docs/notes/udp.md` draws the hand-off.
//!
//! Everything is bounded: the send queue, the in-flight window, the receive window, the event
//! queue, the ACK vector, the FEC history. Malformed input is an [`Error`], never a panic, and a
//! datagram error never ends a connection.
//!
//! Byte order is network order (big-endian) for every field, as the dumps of 4.1 and 4.2 show. The
//! vectors in the tests are those dumps; the handshake and data flow between two [`Connection`]s is
//! self-consistency only, not interoperability. Constants the text does not give are the crate's
//! choice and are marked unverified in `docs/notes/udp.md`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::Error;
use crate::credssp::crypto::sha256;

/// `RDPUDP_FLAG_SYN`: connection initialization.
pub const FLAG_SYN: u16 = 0x0001;
/// `RDPUDP_FLAG_FIN`: unused.
pub const FLAG_FIN: u16 = 0x0002;
/// `RDPUDP_FLAG_ACK`: an ACK vector is present (and on a SYN+ACK, the SYN is acknowledged).
pub const FLAG_ACK: u16 = 0x0004;
/// `RDPUDP_FLAG_DATA`: a source or FEC payload header follows.
pub const FLAG_DATA: u16 = 0x0008;
/// `RDPUDP_FLAG_FEC`: the payload is an FEC packet.
pub const FLAG_FEC: u16 = 0x0010;
/// `RDPUDP_FLAG_CN`: congestion notification.
pub const FLAG_CN: u16 = 0x0020;
/// `RDPUDP_FLAG_CWR`: congestion window reset.
pub const FLAG_CWR: u16 = 0x0040;
/// `RDPUDP_FLAG_SACK_OPTION`: not used.
pub const FLAG_SACK_OPTION: u16 = 0x0080;
/// `RDPUDP_FLAG_ACK_OF_ACKS`: an ACK-of-ACKs header is present.
pub const FLAG_ACK_OF_ACKS: u16 = 0x0100;
/// `RDPUDP_FLAG_SYNLOSSY`: the connection does not retransmit (RDP-UDP-L).
pub const FLAG_SYNLOSSY: u16 = 0x0200;
/// `RDPUDP_FLAG_ACKDELAYED`: the ACK was delayed; not for RTT estimation.
pub const FLAG_ACKDELAYED: u16 = 0x0400;
/// `RDPUDP_FLAG_CORRELATION_ID`: the correlation identifier payload is present.
pub const FLAG_CORRELATION_ID: u16 = 0x0800;
/// `RDPUDP_FLAG_SYNEX`: the extended SYN payload is present.
pub const FLAG_SYNEX: u16 = 0x1000;

/// `RDPUDP_VERSION_INFO_VALID`: `uUdpVer` carries a version.
pub const SYNEX_VERSION_INFO_VALID: u16 = 0x0001;
/// `RDPUDP_PROTOCOL_VERSION_1`.
pub const PROTOCOL_VERSION_1: u16 = 0x0001;
/// `RDPUDP_PROTOCOL_VERSION_2`.
pub const PROTOCOL_VERSION_2: u16 = 0x0002;
/// `RDPUDP_PROTOCOL_VERSION_3`: the data transfer is MS-RDPEUDP2.
pub const PROTOCOL_VERSION_3: u16 = 0x0101;

/// The smallest MTU (2.2.2.5).
pub const MTU_MIN: u16 = 1132;
/// The largest MTU (2.2.2.5).
pub const MTU_MAX: u16 = 1232;
/// The largest ACK vector, octets (2.2.2.7).
pub const MAX_ACK_VECTOR_BYTES: usize = 2048;

/// Bytes of ACK vector elements a data datagram carries at most: the crate's choice. The vector is
/// written newest run first, so a longer one loses its oldest runs (`docs/notes/live-udp.md`).
const ACK_VEC_BUDGET: usize = 60;
/// The octets a data datagram can spend on headers: the fixed header (8), the longest vector this
/// crate puts in a data datagram (2 + 60), the ACK-of-ACKs header (4), the FEC payload header (12)
/// and the 2 octet FEC length prefix, rounded up.
const DATA_OVERHEAD: usize = 92;
/// The octets a received Source Packet datagram spends on the fixed header (8) and the source payload header (8) at
/// least: the most payload a datagram within the MTU can carry.
const SOURCE_RX_OVERHEAD: usize = 16;
/// The window the FEC history and the recovery search look back over, packets.
const HISTORY: usize = 256;
/// An ACK-of-ACKs header goes out after this many Source Packets (2.2.2.6: "SHOULD be sent after
/// every 20 packets").
const AOA_EVERY: u32 = 20;
/// Lost datagrams are declared on this many later acknowledged datagrams (3.1.1.4.1).
const LOSS_THRESHOLD: u32 = 3;
/// The crate's choice: the congestion window a connection starts with, packets. Unverified.
const INITIAL_CWND: u32 = 10;
/// The crate's choice: the smallest congestion window, packets. Unverified.
const MIN_CWND: u32 = 2;

/// Which end of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The terminal client: sends the SYN and chooses the mode.
    Client,
    /// The terminal server: listens, answers with SYN+ACK.
    Server,
}

/// The operating mode (3.1.1.1). The client chooses it with `RDPUDP_FLAG_SYNLOSSY`; a server
/// adopts what the SYN says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// RDP-UDP-R: lost datagrams are retransmitted; the receiver sees every payload, in order.
    Reliable,
    /// RDP-UDP-L: nothing is retransmitted; order is kept, payloads may be missing.
    Lossy,
}

// ---------------------------------------------------------------------------------------------
// Wire structures
// ---------------------------------------------------------------------------------------------

/// `RDPUDP_FEC_HEADER` (2.2.2.1): the eight octets that open every datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `snSourceAck`: the highest Source sequence number the sender of this datagram has seen.
    pub sn_source_ack: u32,
    /// `uReceiveWindowSize`: the receiver's buffer, in datagrams.
    pub receive_window: u16,
    /// `uFlags`. On encode the presence flags are derived from the [`Datagram`] fields.
    pub flags: u16,
}

/// `RDPUDP_SYNDATA_PAYLOAD` (2.2.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynData {
    /// `snInitialSequenceNumber`.
    pub initial_sequence_number: u32,
    /// `uUpStreamMtu`, 1132 to 1232.
    pub up_stream_mtu: u16,
    /// `uDownStreamMtu`, 1132 to 1232.
    pub down_stream_mtu: u16,
}

/// `RDPUDP_SYNDATAEX_PAYLOAD` (2.2.2.9).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SynEx {
    /// `uUdpVer` when `RDPUDP_VERSION_INFO_VALID` is set in `uSynExFlags`.
    pub version: Option<u16>,
    /// `cookieHash`: SHA-256 of the `securityCookie` of the Initiate Multitransport Request. Present
    /// in a client SYN with version 3 and nowhere else.
    pub cookie_hash: Option<[u8; 32]>,
}

impl core::fmt::Debug for SynEx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The hash is derived from a secret cookie: never printed.
        f.debug_struct("SynEx")
            .field("version", &self.version)
            .field("cookie_hash", &self.cookie_hash.map(|_| "<redacted>"))
            .finish()
    }
}

/// What follows the headers of a data datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// No data: an acknowledgment or a handshake datagram.
    None,
    /// `RDPUDP_SOURCE_PAYLOAD_HEADER` (2.2.2.4) and the data.
    Source {
        /// `snCoded`.
        sn_coded: u32,
        /// `snSourceStart`: the Source sequence number of this payload.
        sn_source_start: u32,
        /// The payload.
        data: Vec<u8>,
    },
    /// `RDPUDP_FEC_PAYLOAD_HEADER` (2.2.2.2) and the FEC data.
    Fec {
        /// `snCoded`.
        sn_coded: u32,
        /// `snSourceStart`: the first Source sequence number covered.
        sn_source_start: u32,
        /// `uRange`: the last covered number minus `snSourceStart`.
        range: u8,
        /// `uFecIndex`.
        fec_index: u8,
        /// The FEC payload (see [`fec_encode`]).
        data: Vec<u8>,
    },
}

/// One RDP-UDP datagram: the header and the optional structures in the order they appear on the
/// wire. The order is derived from the headers of 4.1 and 4.2 and 3.1.5.1.x: fixed header, SYN
/// data, ACK vector, ACK of ACKs, correlation identifier, SYN extension, source or FEC header and
/// the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// The fixed header.
    pub header: Header,
    /// Present when `RDPUDP_FLAG_SYN` is set.
    pub syn: Option<SynData>,
    /// The ACK vector elements (2.2.2.7.1), at most 2048 octets; present on every non-SYN datagram
    /// that has `RDPUDP_FLAG_ACK` set. The 4.1.2 SYN+ACK dump carries none.
    pub ack_vector: Option<Vec<u8>>,
    /// `snResetSeqNum` of `RDPUDP_ACK_OF_ACKVECTOR_HEADER` (2.2.2.6).
    pub ack_of_acks: Option<u32>,
    /// `uCorrelationId` (2.2.2.8); `uReserved` is written as zeros and not kept.
    pub correlation_id: Option<[u8; 16]>,
    /// The SYN extension.
    pub synex: Option<SynEx>,
    /// The data, if any.
    pub payload: Payload,
}

const PRESENCE: u16 =
    FLAG_SYN | FLAG_ACK_OF_ACKS | FLAG_DATA | FLAG_FEC | FLAG_CORRELATION_ID | FLAG_SYNEX;

struct Rd<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
}

/// Whether a correlation identifier follows the rules of 2.2.2.8 and 3.1.5.1.1: the most
/// significant octet is neither 0x00 nor 0xF4 and no octet is 0x0D.
#[must_use]
pub fn correlation_id_is_valid(id: &[u8; 16]) -> bool {
    id[0] != 0x00 && id[0] != 0xF4 && !id.contains(&0x0D)
}

/// The 32 octets of the `cookieHash` field of 2.2.2.9 for a `securityCookie` (MS-RDPBCGR
/// 2.2.15.1): the SHA-256 of the cookie octets and nothing else, **each of the eight 4-octet words of
/// the digest then written byte-reversed**. The text calls the field "an array of 8 4-byte unsigned
/// integer values where each value is transmitted in network byte order"; the Windows Server 2025
/// client (mstscax 10.0.26100) puts the eight words of the digest on the wire in little-endian order,
/// as the oracle capture of 2026-12-05 shows (`docs/notes/live-udp.md`). Both ends of this crate
/// use this function, so a peer that sends the plain digest order does not match.
#[must_use]
pub fn cookie_hash(security_cookie: &[u8]) -> [u8; 32] {
    let mut h = sha256(security_cookie);
    for w in h.chunks_exact_mut(4) {
        w.reverse();
    }
    h
}

impl Datagram {
    /// Encode. The presence flags (SYN, ACK of ACKs, DATA, FEC, correlation identifier, SYN
    /// extension) follow the fields; `ACK` follows `ack_vector` except on a SYN, where the caller's
    /// flag is kept (a SYN+ACK has no vector in the 4.1.2 dump). No padding is added.
    ///
    /// # Errors
    /// [`Error::TooLong`] for an ACK vector over 2048 octets, [`Error::Invalid`] for an MTU outside
    /// 1132 to 1232, a correlation identifier the text forbids, a cookie hash without version 3, or
    /// an FEC payload without data.
    #[allow(clippy::too_many_lines)] // one flat run of optional structures, in wire order
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut flags = self.header.flags & !PRESENCE;
        if self.syn.is_some() {
            flags |= FLAG_SYN;
        } else {
            flags &= !FLAG_ACK;
            if self.ack_vector.is_some() {
                flags |= FLAG_ACK;
            }
        }
        if self.ack_of_acks.is_some() {
            flags |= FLAG_ACK_OF_ACKS;
        }
        if self.correlation_id.is_some() {
            flags |= FLAG_CORRELATION_ID;
        }
        if self.synex.is_some() {
            flags |= FLAG_SYNEX;
        }
        match self.payload {
            Payload::None => {}
            Payload::Source { .. } => flags |= FLAG_DATA,
            Payload::Fec { .. } => flags |= FLAG_DATA | FLAG_FEC,
        }
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.header.sn_source_ack.to_be_bytes());
        out.extend_from_slice(&self.header.receive_window.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        if let Some(s) = &self.syn {
            for mtu in [s.up_stream_mtu, s.down_stream_mtu] {
                if !(MTU_MIN..=MTU_MAX).contains(&mtu) {
                    return Err(Error::Invalid("RDP-UDP MTU"));
                }
            }
            out.extend_from_slice(&s.initial_sequence_number.to_be_bytes());
            out.extend_from_slice(&s.up_stream_mtu.to_be_bytes());
            out.extend_from_slice(&s.down_stream_mtu.to_be_bytes());
        }
        if let Some(v) = &self.ack_vector {
            if v.len() > MAX_ACK_VECTOR_BYTES {
                return Err(Error::TooLong("ACK vector"));
            }
            #[allow(clippy::cast_possible_truncation)] // bounded by 2048 above
            out.extend_from_slice(&(v.len() as u16).to_be_bytes());
            out.extend_from_slice(v);
            let pad = (4 - (2 + v.len()) % 4) % 4;
            out.resize(out.len() + pad, 0);
        }
        if let Some(r) = self.ack_of_acks {
            out.extend_from_slice(&r.to_be_bytes());
        }
        if let Some(id) = &self.correlation_id {
            if !correlation_id_is_valid(id) {
                return Err(Error::Invalid("correlation identifier"));
            }
            out.extend_from_slice(id);
            out.extend_from_slice(&[0; 16]);
        }
        if let Some(x) = &self.synex {
            let valid = if x.version.is_some() {
                SYNEX_VERSION_INFO_VALID
            } else {
                0
            };
            out.extend_from_slice(&valid.to_be_bytes());
            out.extend_from_slice(&x.version.unwrap_or(0).to_be_bytes());
            if let Some(h) = &x.cookie_hash {
                if x.version != Some(PROTOCOL_VERSION_3) {
                    return Err(Error::Invalid("cookie hash without version 3"));
                }
                out.extend_from_slice(h);
            }
        }
        match &self.payload {
            Payload::None => {}
            Payload::Source {
                sn_coded,
                sn_source_start,
                data,
            } => {
                out.extend_from_slice(&sn_coded.to_be_bytes());
                out.extend_from_slice(&sn_source_start.to_be_bytes());
                out.extend_from_slice(data);
            }
            Payload::Fec {
                sn_coded,
                sn_source_start,
                range,
                fec_index,
                data,
            } => {
                if data.is_empty() {
                    return Err(Error::Invalid("empty FEC payload"));
                }
                out.extend_from_slice(&sn_coded.to_be_bytes());
                out.extend_from_slice(&sn_source_start.to_be_bytes());
                out.push(*range);
                out.push(*fec_index);
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(data);
            }
        }
        Ok(out)
    }

    /// Encode and zero-pad to `size` octets (3.1.5.1.1 step 6: a SYN is padded to the smaller of
    /// the two advertised MTUs).
    ///
    /// # Errors
    /// As [`Datagram::encode`], and [`Error::TooLong`] when the datagram is longer than `size`.
    pub fn encode_padded(&self, size: usize) -> Result<Vec<u8>, Error> {
        let mut out = self.encode()?;
        if out.len() > size {
            return Err(Error::TooLong("padded datagram"));
        }
        out.resize(size, 0);
        Ok(out)
    }

    /// Decode one datagram. On a SYN the octets after the headers are padding and are dropped.
    ///
    /// The cookie hash is read when the datagram is a SYN without ACK that carries version 3
    /// (2.2.2.9: only a client SYN carries it).
    ///
    /// # Errors
    /// [`Error::Truncated`] when a header is cut short, [`Error::Invalid`] for an MTU outside 1132
    /// to 1232, an ACK vector over 2048 octets, a reserved vector state, or an FEC flag without
    /// DATA.
    #[allow(clippy::too_many_lines)] // one flat run of optional structures, in wire order
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Rd { buf, pos: 0 };
        let header = Header {
            sn_source_ack: r.u32()?,
            receive_window: r.u16()?,
            flags: r.u16()?,
        };
        let flags = header.flags;
        let syn = if flags & FLAG_SYN != 0 {
            let s = SynData {
                initial_sequence_number: r.u32()?,
                up_stream_mtu: r.u16()?,
                down_stream_mtu: r.u16()?,
            };
            for mtu in [s.up_stream_mtu, s.down_stream_mtu] {
                if !(MTU_MIN..=MTU_MAX).contains(&mtu) {
                    return Err(Error::Invalid("RDP-UDP MTU"));
                }
            }
            Some(s)
        } else {
            None
        };
        let ack_vector = if flags & FLAG_ACK != 0 && flags & FLAG_SYN == 0 {
            let n = usize::from(r.u16()?);
            if n > MAX_ACK_VECTOR_BYTES {
                return Err(Error::Invalid("ACK vector size"));
            }
            let v = r.take(n)?.to_vec();
            r.take((4 - (2 + n) % 4) % 4)?;
            Some(v)
        } else {
            None
        };
        let ack_of_acks = if flags & FLAG_ACK_OF_ACKS != 0 {
            Some(r.u32()?)
        } else {
            None
        };
        let correlation_id = if flags & FLAG_CORRELATION_ID != 0 {
            let mut id = [0u8; 16];
            id.copy_from_slice(r.take(16)?);
            r.take(16)?;
            Some(id)
        } else {
            None
        };
        let synex = if flags & FLAG_SYNEX != 0 {
            let f = r.u16()?;
            let ver = r.u16()?;
            let version = if f & SYNEX_VERSION_INFO_VALID != 0 {
                Some(ver)
            } else {
                None
            };
            let cookie_hash = if flags & FLAG_SYN != 0
                && flags & FLAG_ACK == 0
                && version == Some(PROTOCOL_VERSION_3)
            {
                let mut h = [0u8; 32];
                h.copy_from_slice(r.take(32)?);
                Some(h)
            } else {
                None
            };
            Some(SynEx {
                version,
                cookie_hash,
            })
        } else {
            None
        };
        let payload = if flags & FLAG_SYN != 0 {
            Payload::None
        } else if flags & FLAG_FEC != 0 {
            if flags & FLAG_DATA == 0 {
                return Err(Error::Invalid("FEC flag without DATA"));
            }
            let sn_coded = r.u32()?;
            let sn_source_start = r.u32()?;
            let range = r.u8()?;
            let fec_index = r.u8()?;
            r.take(2)?;
            Payload::Fec {
                sn_coded,
                sn_source_start,
                range,
                fec_index,
                data: r.rest().to_vec(),
            }
        } else if flags & FLAG_DATA != 0 {
            let sn_coded = r.u32()?;
            let sn_source_start = r.u32()?;
            Payload::Source {
                sn_coded,
                sn_source_start,
                data: r.rest().to_vec(),
            }
        } else {
            Payload::None
        };
        Ok(Self {
            header,
            syn,
            ack_vector,
            ack_of_acks,
            correlation_id,
            synex,
            payload,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// ACK vector elements (2.2.1.1, 2.2.2.7.1)
// ---------------------------------------------------------------------------------------------

/// `VECTOR_ELEMENT_STATE` (2.2.1.1) of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorState {
    /// `DATAGRAM_RECEIVED` (0).
    Received,
    /// `DATAGRAM_NOT_YET_RECEIVED` (3).
    NotYetReceived,
}

/// Pack runs into ACK vector elements: the state in the two high bits and the run length **less one** in the
/// six low bits, so a run of 1 to 64 positions is one element and a longer run is several. A run of length zero
/// is dropped. The runs are written in the order given, which for a vector on the wire is newest first (the
/// first element describes the position `snSourceAck`, the next one the positions before it).
///
/// Both conventions were read from a Windows Server 2025 and differ from the text (`docs/notes/live-udp.md`):
/// 2.2.2.7.1 says the six bits are "the length of a continuous sequence", which would make a run of one
/// datagram unwritable, and Windows sends `0x00` for one datagram received and `0x01` for two.
#[must_use]
pub fn encode_ack_vector(runs: &[(VectorState, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(state, len) in runs {
        let bits: u8 = match state {
            VectorState::Received => 0x00,
            VectorState::NotYetReceived => 0xC0,
        };
        let mut left = len;
        while left > 0 {
            let n = left.min(64);
            #[allow(clippy::cast_possible_truncation)] // at most 63
            out.push(bits | (n - 1) as u8);
            left -= n;
        }
    }
    out
}

/// Unpack ACK vector elements into `(state, length)` runs, in the order of the vector (newest first), the
/// length being the six bits plus one (see [`encode_ack_vector`]).
///
/// # Errors
/// [`Error::Invalid`] for the reserved states 1 and 2 (2.2.1.1).
pub fn decode_ack_vector(elements: &[u8]) -> Result<Vec<(VectorState, u8)>, Error> {
    elements
        .iter()
        .map(|&e| {
            let state = match e >> 6 {
                0 => VectorState::Received,
                3 => VectorState::NotYetReceived,
                _ => return Err(Error::Invalid("ACK vector state")),
            };
            Ok((state, (e & 0x3F) + 1))
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// FEC (3.1.1.6)
// ---------------------------------------------------------------------------------------------

/// GF(2^8) with the reduction constant 0x1D and the generator 2, from the pseudo-code of 3.1.1.6.1.3.
struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

#[allow(clippy::cast_possible_truncation)] // table construction on values below 256
const fn build_gf() -> Gf {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    exp[0] = 1;
    let mut i = 1;
    while i < 255 {
        let t = (exp[i - 1] as u16) << 1;
        exp[i] = if t & 0x100 != 0 {
            ((t & !0x100) as u8) ^ 0x1D
        } else {
            t as u8
        };
        i += 1;
    }
    // "m_ffExp2Poly[n] = m_ffExp2Poly[n + m_fieldSize - 1]", defined over twice the field size.
    let mut i = 255;
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    let mut i = 0;
    while i < 255 {
        log[exp[i] as usize] = i as u8;
        i += 1;
    }
    Gf { exp, log }
}

static GF: Gf = build_gf();

fn gf_mul(x: u8, y: u8) -> u8 {
    if x == 0 || y == 0 {
        return 0;
    }
    GF.exp[usize::from(GF.log[usize::from(x)]) + usize::from(GF.log[usize::from(y)])]
}

fn gf_div(x: u8, y: u8) -> u8 {
    if x == 0 || y == 0 {
        return 0;
    }
    GF.exp[usize::from(GF.log[usize::from(x)]) + 255 - usize::from(GF.log[usize::from(y)])]
}

/// The coefficient of the Source Packet with number `sn` in an FEC packet with index `fec_index`
/// (3.1.1.6.4): `1 / (fecIndex xor (sn & 0xff))`.
#[must_use]
pub fn fec_coefficient(fec_index: u8, sn: u32) -> u8 {
    gf_div(1, fec_index ^ (sn & 0xFF) as u8)
}

/// Choose `uFecIndex` for the Source range `first ..= last` the way 3.1.1.6.4 does: an index that
/// lies inside the range (compared on the low octets of the numbers, cyclically) is moved to
/// `last + 1`. `fec_index` is the previous value (the "FEC engine" state); start from 0.
#[must_use]
pub fn fec_select_index(fec_index: u8, first: u32, last: u32) -> u8 {
    let s1 = (first & 0xFF) as u8;
    let sn = (last & 0xFF) as u8;
    let inside = if sn >= s1 {
        fec_index >= s1 && fec_index <= sn
    } else {
        fec_index >= s1 || fec_index <= sn
    };
    if inside {
        sn.wrapping_add(1)
    } else {
        fec_index
    }
}

/// Encode the FEC payload of consecutive Source Packets whose first number is `first` (3.1.1.6.2,
/// 3.1.1.6.5): each payload is prefixed with its length in two octets (network order,
/// `RDPUDP_PAYLOAD_PREFIX`), zero padded to the longest, and combined with the coefficients of
/// 3.1.1.6.4. Returns the `uFecIndex` to send and the payload, as long as the longest prefixed
/// source.
///
/// # Errors
/// [`Error::Invalid`] for no sources, more than 255 (a free index then does not exist), or a
/// source longer than 65 533 octets.
pub fn fec_encode(
    first: u32,
    sources: &[&[u8]],
    previous_index: u8,
) -> Result<(u8, Vec<u8>), Error> {
    if sources.is_empty() || sources.len() > 255 {
        return Err(Error::Invalid("FEC range"));
    }
    #[allow(clippy::cast_possible_truncation)] // at most 255 sources
    let last = first.wrapping_add(sources.len() as u32 - 1);
    let index = fec_select_index(previous_index, first, last);
    let k = sources.iter().map(|s| s.len()).max().unwrap_or(0) + 2;
    let mut out = alloc::vec![0u8; k];
    for (i, s) in sources.iter().enumerate() {
        let Ok(len) = u16::try_from(s.len()) else {
            return Err(Error::Invalid("FEC source length"));
        };
        #[allow(clippy::cast_possible_truncation)]
        let c = fec_coefficient(index, first.wrapping_add(i as u32));
        let prefix = len.to_be_bytes();
        out[0] ^= gf_mul(c, prefix[0]);
        out[1] ^= gf_mul(c, prefix[1]);
        for (j, &b) in s.iter().enumerate() {
            out[2 + j] ^= gf_mul(c, b);
        }
    }
    Ok((index, out))
}

/// Recover the one missing Source Packet of an FEC range (3.1.1.6.3). `present[i]` is the payload
/// of Source number `first + i`, or `None` for the missing one; exactly one `None` is allowed
/// (each FEC packet recovers one packet). Returns the index into `present` and the recovered
/// payload, cut at the length its prefix gives.
///
/// # Errors
/// [`Error::Invalid`] when zero or several are missing, when a present payload does not fit the FEC
/// payload, when the coefficient of the missing packet is zero (the equation cannot be solved; "not
/// fatal" in the text) or when the recovered length exceeds the payload.
pub fn fec_recover(
    first: u32,
    fec_index: u8,
    fec_payload: &[u8],
    present: &[Option<&[u8]>],
) -> Result<(usize, Vec<u8>), Error> {
    let mut missing = None;
    for (i, p) in present.iter().enumerate() {
        if p.is_none() {
            if missing.is_some() {
                return Err(Error::Invalid("FEC recovers one packet"));
            }
            missing = Some(i);
        }
    }
    let Some(m) = missing else {
        return Err(Error::Invalid("nothing to recover"));
    };
    let k = fec_payload.len();
    if k < 2 {
        return Err(Error::Invalid("FEC payload"));
    }
    #[allow(clippy::cast_possible_truncation)]
    let cm = fec_coefficient(fec_index, first.wrapping_add(m as u32));
    if cm == 0 {
        return Err(Error::Invalid("FEC coefficient"));
    }
    let mut acc = fec_payload.to_vec();
    for (i, p) in present.iter().enumerate() {
        let Some(p) = p else { continue };
        if p.len() + 2 > k {
            return Err(Error::Invalid("FEC source longer than payload"));
        }
        #[allow(clippy::cast_possible_truncation)]
        let c = fec_coefficient(fec_index, first.wrapping_add(i as u32));
        #[allow(clippy::cast_possible_truncation)] // checked against k, which fits the datagram
        let prefix = (p.len() as u16).to_be_bytes();
        acc[0] ^= gf_mul(c, prefix[0]);
        acc[1] ^= gf_mul(c, prefix[1]);
        for (j, &b) in p.iter().enumerate() {
            acc[2 + j] ^= gf_mul(c, b);
        }
    }
    for b in &mut acc {
        *b = gf_div(*b, cm);
    }
    let len = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
    if len + 2 > k {
        return Err(Error::Invalid("recovered length"));
    }
    Ok((m, acc[2..2 + len].to_vec()))
}

// ---------------------------------------------------------------------------------------------
// The connection
// ---------------------------------------------------------------------------------------------

/// Bounds and timers. The values the text or its "product behavior" notes give are marked; the
/// rest are this crate's choices (`docs/notes/udp.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Octets queued for sending and not yet sent. A reliable send that would exceed it is refused.
    pub send_queue_bytes: usize,
    /// The silence after which the peer is considered gone: 65 s (3.1.1.9).
    pub dead_ms: u64,
    /// Quiet time after which an acknowledgment is sent as a keepalive; at most 65 s (3.1.1.9).
    /// Four per 65 s is the product behavior (6, note 5).
    pub keepalive_ms: u64,
    /// Handshake retransmissions: three at 800 ms (6, notes 7 and 8; the text says "at least three
    /// and no more than five").
    pub syn_retries: u8,
    /// The handshake retransmit time-out, milliseconds (6, notes 7 and 8).
    pub syn_timeout_ms: u64,
    /// Retransmissions of one datagram before the connection is closed: five (3.1.5.4.1, note 9).
    pub max_retransmits: u8,
    /// The retransmit time-out doubles per retransmission up to this: 120 s (6, note 10).
    pub max_rto_ms: u64,
    /// The out-of-order timer of the best-effort mode (3.1.1.1 says "SHOULD", gives no value);
    /// the crate's choice, unverified.
    pub lossy_reorder_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            send_queue_bytes: 1 << 20,
            dead_ms: 65_000,
            keepalive_ms: 16_250,
            syn_retries: 3,
            syn_timeout_ms: 800,
            max_retransmits: 5,
            max_rto_ms: 120_000,
            lossy_reorder_ms: 100,
        }
    }
}

/// How to start a [`Connection`].
#[derive(Clone)]
pub struct Config {
    /// Client or server.
    pub role: Role,
    /// Client: the mode to request. Server: ignored, the SYN decides.
    pub mode: Mode,
    /// The initial sequence number: "a true random number" (3.1.1.2). The crate has no random
    /// source, so the caller draws it.
    pub initial_sn: u32,
    /// The highest version to offer or accept: 1, 2 or 3. With 1 no SYN extension is sent.
    pub max_version: u16,
    /// The receive buffer in datagrams (`uReceiveWindowSize`).
    pub receive_window: u16,
    /// The largest datagram this end sends, as advertised (client: `uUpStreamMtu`).
    pub up_mtu: u16,
    /// The largest datagram this end accepts, as advertised (client: `uDownStreamMtu`).
    pub down_mtu: u16,
    /// Client: the correlation identifier to put in the SYN, the one of
    /// `RDP_NEG_CORRELATION_INFO`. The caller draws it.
    pub correlation_id: Option<[u8; 16]>,
    /// Client with version 3: the hash to send ([`cookie_hash`]). Server: the hash a version 3 SYN
    /// must carry; a SYN that does not match is answered with version 2 (3.1.5.1.1 step 5). A server
    /// without one cannot check and accepts.
    pub cookie_hash: Option<[u8; 32]>,
    /// Send an FEC packet after this many new Source Packets; 0 sends none. At most 255.
    pub fec_every: u8,
    /// Bounds and timers.
    pub limits: Limits,
}

impl core::fmt::Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Config")
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("max_version", &self.max_version)
            .field("receive_window", &self.receive_window)
            .field("cookie_hash", &self.cookie_hash.map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl Config {
    /// A client that asks for reliable mode, version 2, a 1024 datagram window and the largest MTU.
    #[must_use]
    pub fn client(initial_sn: u32) -> Self {
        Self {
            role: Role::Client,
            mode: Mode::Reliable,
            initial_sn,
            max_version: PROTOCOL_VERSION_2,
            receive_window: 1024,
            up_mtu: MTU_MAX,
            down_mtu: MTU_MAX,
            correlation_id: None,
            cookie_hash: None,
            fec_every: 0,
            limits: Limits::default(),
        }
    }

    /// A server with the same defaults, accepting up to version 2.
    #[must_use]
    pub fn server(initial_sn: u32) -> Self {
        Self {
            role: Role::Server,
            ..Self::client(initial_sn)
        }
    }
}

/// What the handshake settled.
#[derive(Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol version in force (1, 2 or [`PROTOCOL_VERSION_3`]). At version 3 the data
    /// transfer is [`crate::udp2`] and this connection carries no data.
    pub version: u16,
    /// The largest datagram the client sends.
    pub up_mtu: u16,
    /// The largest datagram the server sends.
    pub down_mtu: u16,
    /// Best-effort mode.
    pub lossy: bool,
    /// The correlation identifier the SYN carried, if any (a server learns it here).
    pub correlation_id: Option<[u8; 16]>,
}

impl core::fmt::Debug for Negotiated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Negotiated")
            .field("version", &self.version)
            .field("up_mtu", &self.up_mtu)
            .field("down_mtu", &self.down_mtu)
            .field("lossy", &self.lossy)
            .finish_non_exhaustive()
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// The caller closed it (3.1.4.4).
    User,
    /// The handshake datagram was retransmitted the allowed number of times without an answer
    /// (3.1.5.2).
    HandshakeTimeout,
    /// A datagram was retransmitted the allowed number of times without an acknowledgment
    /// (3.1.5.4.1, 3.1.6.1).
    RetransmitLimit,
    /// Nothing was received for the dead interval (3.1.5.4.2, 3.1.6.2).
    KeepaliveTimeout,
}

/// What a [`Connection`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake finished (state Established).
    Connected(Negotiated),
    /// One payload for the layer above, in order: a chunk of the TLS byte stream in the reliable
    /// mode, one DTLS datagram in the best-effort mode.
    Data(Vec<u8>),
    /// The connection ended.
    Closed(CloseReason),
}

/// Counters, for the caller's logging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Datagrams accepted from the network.
    pub received: u64,
    /// Datagrams produced.
    pub sent: u64,
    /// Source Packets sent again.
    pub retransmits: u64,
    /// Source Packets rebuilt from an FEC packet.
    pub fec_recovered: u64,
    /// Source Packets dropped for lying outside the receive window.
    pub out_of_window: u64,
    /// Source Packets the best-effort mode gave up on.
    pub lost: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Listen,
    SynSent,
    SynReceived,
    Established,
    Closed,
}

struct Sent {
    data: Vec<u8>,
    at_ms: u64,
    retx: u8,
    acked: bool,
    retx_pending: bool,
}

fn sn_diff(a: u32, b: u32) -> i32 {
    #[allow(clippy::cast_possible_wrap)] // serial number arithmetic, RFC 793 3.3 style
    {
        a.wrapping_sub(b) as i32
    }
}

#[allow(clippy::struct_excessive_bools)] // independent protocol flags, each named by the specification
/// An RDP-UDP connection endpoint, versions 1 and 2 of the data transfer plus the handshake of all
/// three. See the module documentation for the calling pattern.
pub struct Connection {
    cfg: Config,
    state: State,
    neg: Option<Negotiated>,
    lossy: bool,
    version: u16,
    mtu_tx: usize,
    mtu_rx: usize,
    // handshake
    hs_pkt: Option<Vec<u8>>,
    hs_tx_pending: bool,
    hs_deadline: u64,
    hs_tries: u8,
    peer_isn: u32,
    // send side
    snd_next_sn: u32,
    snd_next_coded: u32,
    queue: VecDeque<Vec<u8>>,
    queue_bytes: usize,
    inflight: VecDeque<Sent>,
    cum_acked: u32,
    retx_queue: VecDeque<u32>,
    peer_window: u16,
    cwnd: u32,
    ssthresh: u32,
    cwnd_acc: u32,
    srtt_ms: Option<u64>,
    cwr_pending: bool,
    cwr_sn: Option<u32>,
    last_reaction_ms: Option<u64>,
    since_aoa: u32,
    aoa_due: bool,
    fec_buf: Vec<(u32, Vec<u8>)>,
    fec_index: u8,
    fec_due: bool,
    last_tx_ms: u64,
    last_adv_window: u16,
    // receive side
    rcv_cum: u32,
    rcv_high: u32,
    slots: VecDeque<Option<Vec<u8>>>,
    recent: VecDeque<(u32, Vec<u8>)>,
    vec_start: u32,
    unacked: u32,
    ack_deadline: Option<u64>,
    ack_now: bool,
    ack_delayed: bool,
    cn_pending: bool,
    ooo_deadline: Option<u64>,
    last_rx_ms: u64,
    queued_data: usize,
    events: VecDeque<Event>,
    stats: Stats,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // No payload octets: the data is (D)TLS ciphertext but there is no reason to print it.
        f.debug_struct("Connection")
            .field("role", &self.cfg.role)
            .field("state", &self.state)
            .field("version", &self.version)
            .field("cwnd", &self.cwnd)
            .field("in_flight", &self.inflight.len())
            .field("queued", &self.queue.len())
            .field("peer_window", &self.peer_window)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Start an endpoint. A client's first [`Connection::poll_transmit`] returns the SYN; a server
    /// waits for one.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an MTU outside 1132 to 1232, a version above 3 or below 1, a
    /// window of 0, a version 3 client without a cookie hash, or a correlation identifier the text
    /// forbids.
    pub fn new(cfg: Config) -> Result<Self, Error> {
        for mtu in [cfg.up_mtu, cfg.down_mtu] {
            if !(MTU_MIN..=MTU_MAX).contains(&mtu) {
                return Err(Error::Invalid("RDP-UDP MTU"));
            }
        }
        if !matches!(
            cfg.max_version,
            PROTOCOL_VERSION_1 | PROTOCOL_VERSION_2 | PROTOCOL_VERSION_3
        ) {
            return Err(Error::Invalid("RDP-UDP version"));
        }
        if cfg.receive_window == 0 {
            return Err(Error::Invalid("receive window"));
        }
        if cfg.role == Role::Client
            && cfg.max_version == PROTOCOL_VERSION_3
            && cfg.cookie_hash.is_none()
        {
            return Err(Error::Invalid("version 3 needs the cookie hash"));
        }
        if let Some(id) = &cfg.correlation_id {
            if !correlation_id_is_valid(id) {
                return Err(Error::Invalid("correlation identifier"));
            }
        }
        let mut c = Self {
            state: State::Listen,
            neg: None,
            lossy: cfg.mode == Mode::Lossy,
            version: PROTOCOL_VERSION_1,
            mtu_tx: 0,
            mtu_rx: 0,
            hs_pkt: None,
            hs_tx_pending: false,
            hs_deadline: 0,
            hs_tries: 0,
            peer_isn: 0,
            snd_next_sn: cfg.initial_sn.wrapping_add(1),
            snd_next_coded: cfg.initial_sn.wrapping_add(1),
            queue: VecDeque::new(),
            queue_bytes: 0,
            inflight: VecDeque::new(),
            cum_acked: cfg.initial_sn,
            retx_queue: VecDeque::new(),
            peer_window: 0,
            cwnd: INITIAL_CWND,
            ssthresh: u32::from(u16::MAX),
            cwnd_acc: 0,
            srtt_ms: None,
            cwr_pending: false,
            cwr_sn: None,
            last_reaction_ms: None,
            since_aoa: 0,
            aoa_due: false,
            fec_buf: Vec::new(),
            fec_index: 0,
            fec_due: false,
            last_tx_ms: 0,
            last_adv_window: 0,
            rcv_cum: 0,
            rcv_high: 0,
            slots: VecDeque::new(),
            recent: VecDeque::new(),
            vec_start: 0,
            unacked: 0,
            ack_deadline: None,
            ack_now: false,
            ack_delayed: false,
            cn_pending: false,
            ooo_deadline: None,
            last_rx_ms: 0,
            queued_data: 0,
            events: VecDeque::new(),
            stats: Stats::default(),
            cfg,
        };
        if c.cfg.role == Role::Client {
            c.build_syn()?;
            c.state = State::SynSent;
            c.hs_tx_pending = true;
        }
        Ok(c)
    }

    fn build_syn(&mut self) -> Result<(), Error> {
        let mut flags = FLAG_SYN;
        if self.lossy {
            flags |= FLAG_SYNLOSSY;
        }
        let synex = if self.cfg.max_version > PROTOCOL_VERSION_1 {
            Some(SynEx {
                version: Some(self.cfg.max_version),
                cookie_hash: if self.cfg.max_version == PROTOCOL_VERSION_3 {
                    self.cfg.cookie_hash
                } else {
                    None
                },
            })
        } else {
            None
        };
        let dg = Datagram {
            header: Header {
                sn_source_ack: u32::MAX,
                receive_window: self.cfg.receive_window,
                flags,
            },
            syn: Some(SynData {
                initial_sequence_number: self.cfg.initial_sn,
                up_stream_mtu: self.cfg.up_mtu,
                down_stream_mtu: self.cfg.down_mtu,
            }),
            ack_vector: None,
            ack_of_acks: None,
            correlation_id: self.cfg.correlation_id,
            synex,
            payload: Payload::None,
        };
        let size = usize::from(self.cfg.up_mtu.min(self.cfg.down_mtu));
        self.hs_pkt = Some(dg.encode_padded(size)?);
        Ok(())
    }

    /// What the handshake settled, once it has.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.neg.as_ref()
    }

    /// Whether the handshake has finished and the connection has not ended.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Whether the connection has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The largest payload one [`Connection::send`] datagram can carry: the negotiated MTU less
    /// the headers a data datagram can need. In the reliable mode `send` cuts longer data; in the
    /// best-effort mode it refuses it.
    #[must_use]
    pub fn max_payload(&self) -> usize {
        self.mtu_tx.saturating_sub(DATA_OVERHEAD)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        let e = self.events.pop_front()?;
        if matches!(e, Event::Data(_)) {
            self.queued_data = self.queued_data.saturating_sub(1);
        }
        Some(e)
    }

    /// End the connection (3.1.4.4): no more datagrams are produced and later ones are ignored.
    pub fn close(&mut self) {
        self.close_with(CloseReason::User);
    }

    fn close_with(&mut self, reason: CloseReason) {
        if self.state == State::Closed {
            return;
        }
        self.state = State::Closed;
        self.queue.clear();
        self.queue_bytes = 0;
        self.inflight.clear();
        self.retx_queue.clear();
        self.slots.clear();
        self.events.push_back(Event::Closed(reason));
    }

    /// Queue data for the peer.
    ///
    /// Reliable mode: the data is a stream and is cut into [`Connection::max_payload`] chunks.
    /// Best-effort mode: the data is one datagram and must fit [`Connection::max_payload`]
    /// (3.1.5.3.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] before the connection is established, after it ended, or at version 3
    /// (the data transfer is [`crate::udp2`]); [`Error::TooLong`] for an over-long best-effort
    /// datagram or a full send queue.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::Invalid("connection not established"));
        }
        if self.version == PROTOCOL_VERSION_3 {
            return Err(Error::Unsupported("RDP-UDP2 data transfer"));
        }
        let max = self.max_payload();
        if max == 0 {
            return Err(Error::Invalid("MTU"));
        }
        if self.queue_bytes.saturating_add(data.len()) > self.cfg.limits.send_queue_bytes {
            return Err(Error::TooLong("send queue"));
        }
        if self.lossy {
            if data.len() > max {
                return Err(Error::TooLong("best-effort datagram"));
            }
            self.queue.push_back(data.to_vec());
        } else {
            for chunk in data.chunks(max) {
                self.queue.push_back(chunk.to_vec());
            }
        }
        self.queue_bytes += data.len();
        Ok(())
    }

    // ----- timers ---------------------------------------------------------------------------

    fn min_rto_ms(&self) -> u64 {
        if self.version == PROTOCOL_VERSION_1 {
            500
        } else {
            300
        }
    }

    fn rto_ms(&self, retx: u8) -> u64 {
        let base = self
            .min_rto_ms()
            .max(self.srtt_ms.unwrap_or(0).saturating_mul(2));
        base.checked_shl(u32::from(retx))
            .unwrap_or(u64::MAX)
            .min(self.cfg.limits.max_rto_ms)
    }

    fn delayed_ack_ms(&self) -> u64 {
        if self.version == PROTOCOL_VERSION_1 {
            200
        } else {
            (self.srtt_ms.unwrap_or(0) / 2).clamp(50, 200)
        }
    }

    /// The caller's clock at which [`Connection::handle_timeout`] next has work, if any.
    #[must_use]
    pub fn next_timeout(&self) -> Option<u64> {
        let mut t: Option<u64> = None;
        let mut min = |v: u64| t = Some(t.map_or(v, |c| c.min(v)));
        match self.state {
            State::Closed | State::Listen => return None,
            State::SynSent | State::SynReceived => {
                if !self.hs_tx_pending {
                    min(self.hs_deadline);
                }
                return t;
            }
            State::Established => {}
        }
        min(self.last_rx_ms.saturating_add(self.cfg.limits.dead_ms));
        min(self.last_tx_ms.saturating_add(self.cfg.limits.keepalive_ms));
        if let Some(d) = self.ack_deadline {
            min(d);
        }
        if let Some(d) = self.ooo_deadline {
            min(d);
        }
        for s in &self.inflight {
            if !s.acked && !s.retx_pending {
                min(s.at_ms.saturating_add(self.rto_ms(s.retx)));
            }
        }
        t
    }

    /// Run the timers at `now_ms`: handshake retransmission, retransmit time-outs, the delayed
    /// acknowledgment, the out-of-order timer, the keepalive and the dead interval. Datagrams the
    /// timers want sent come out of [`Connection::poll_transmit`].
    pub fn handle_timeout(&mut self, now_ms: u64) {
        match self.state {
            State::Closed | State::Listen => {}
            State::SynSent | State::SynReceived => {
                if !self.hs_tx_pending && now_ms >= self.hs_deadline {
                    if self.hs_tries >= self.cfg.limits.syn_retries {
                        self.close_with(CloseReason::HandshakeTimeout);
                    } else {
                        self.hs_tries += 1;
                        self.hs_tx_pending = true;
                    }
                }
            }
            State::Established => self.tick_established(now_ms),
        }
    }

    fn tick_established(&mut self, now: u64) {
        if now.saturating_sub(self.last_rx_ms) >= self.cfg.limits.dead_ms {
            self.close_with(CloseReason::KeepaliveTimeout);
            return;
        }
        if let Some(d) = self.ack_deadline {
            if now >= d {
                self.ack_now = true;
                self.ack_delayed = true;
                self.ack_deadline = None;
            }
        }
        if let Some(d) = self.ooo_deadline {
            if now >= d {
                self.skip_holes();
            }
        }
        // retransmit timers
        let mut collapsed = false;
        let mut idx = 0;
        let mut limit_hit = false;
        let mut dropped = 0u64;
        while idx < self.inflight.len() {
            let rto;
            {
                let s = &self.inflight[idx];
                if s.acked || s.retx_pending {
                    idx += 1;
                    continue;
                }
                rto = self.rto_ms(s.retx);
            }
            let fired = now.saturating_sub(self.inflight[idx].at_ms) >= rto;
            if fired {
                if self.lossy {
                    // 3.1.1.1: the best-effort sender does not retransmit; the slot is released.
                    self.inflight[idx].acked = true;
                    dropped += 1;
                } else if self.inflight[idx].retx >= self.cfg.limits.max_retransmits {
                    limit_hit = true;
                    break;
                } else {
                    self.inflight[idx].retx_pending = true;
                    #[allow(clippy::cast_possible_truncation)]
                    let sn = self.cum_acked.wrapping_add(1).wrapping_add(idx as u32);
                    self.retx_queue.push_back(sn);
                    self.cwr_pending = true; // 3.1.1.8: SHOULD set CWR on a timer retransmit
                    collapsed = true;
                }
            }
            idx += 1;
        }
        self.stats.lost += dropped;
        if limit_hit {
            self.close_with(CloseReason::RetransmitLimit);
            return;
        }
        if collapsed {
            self.ssthresh = (self.cwnd / 2).max(MIN_CWND);
            self.cwnd = MIN_CWND;
            self.cwnd_acc = 0;
        }
        self.slide_send_window();
    }

    // ----- receiving ------------------------------------------------------------------------

    /// Hand a datagram from the network to the connection.
    ///
    /// A datagram that fails validation is an error and changes nothing; the connection goes on
    /// (5.1.1, 5.1.2). A datagram after the connection ended is ignored.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] for a malformed or unacceptable datagram (see
    /// [`Datagram::decode`]), a datagram over the negotiated MTU, a SYN+ACK that does not
    /// acknowledge this end's SYN or that raises the version above the one offered, and
    /// [`Error::Unsupported`] for data at version 3.
    pub fn handle_datagram(&mut self, now_ms: u64, buf: &[u8]) -> Result<(), Error> {
        if self.state == State::Closed {
            return Ok(());
        }
        let limit = if self.state == State::Established {
            self.mtu_rx
        } else {
            usize::from(MTU_MAX)
        };
        if buf.len() > limit {
            return Err(Error::Invalid("datagram larger than the MTU"));
        }
        let dg = Datagram::decode(buf)?;
        self.handle_timeout(now_ms);
        if self.state == State::Closed {
            return Ok(());
        }
        let r = match self.state {
            State::Listen => self.on_syn(now_ms, &dg),
            State::SynSent => self.on_syn_ack(now_ms, &dg),
            State::SynReceived => self.on_ack_of_syn_ack(now_ms, &dg),
            State::Established => self.on_established(now_ms, &dg),
            State::Closed => Ok(()),
        };
        if r.is_ok() {
            self.stats.received += 1;
        }
        r
    }

    fn negotiate_mtu(&self, client_up: u16, client_down: u16) -> (u16, u16) {
        // 3.1.1.3: the smaller of what one end sends and the other accepts, and 1232. The equation
        // there also adds "the maximum size of the ACK vector header", which would leave the range
        // 1132 to 1232 that the same section requires; it is not added (docs/notes/udp.md).
        let up = client_up.min(self.cfg.down_mtu).clamp(MTU_MIN, MTU_MAX);
        let down = client_down.min(self.cfg.up_mtu).clamp(MTU_MIN, MTU_MAX);
        (up, down)
    }

    fn on_syn(&mut self, now: u64, dg: &Datagram) -> Result<(), Error> {
        let h = &dg.header;
        if h.flags & FLAG_SYN == 0 || h.flags & FLAG_ACK != 0 {
            return Err(Error::Invalid("expected a SYN"));
        }
        let Some(syn) = dg.syn else {
            return Err(Error::Invalid("SYN without data"));
        };
        let client_ver = dg
            .synex
            .and_then(|x| x.version)
            .unwrap_or(PROTOCOL_VERSION_1);
        let mut ver = client_ver.min(self.cfg.max_version);
        if ver == PROTOCOL_VERSION_3 {
            let sent = dg.synex.and_then(|x| x.cookie_hash);
            let ok = match (self.cfg.cookie_hash, sent) {
                (Some(expect), Some(got)) => expect == got,
                (None, Some(_)) => true,
                (Some(_) | None, None) => false,
            };
            if !ok {
                ver = PROTOCOL_VERSION_2; // 3.1.5.1.1 step 5
            }
        }
        if ver != PROTOCOL_VERSION_1 && ver != PROTOCOL_VERSION_2 && ver != PROTOCOL_VERSION_3 {
            ver = PROTOCOL_VERSION_2;
        }
        let (up, down) = self.negotiate_mtu(syn.up_stream_mtu, syn.down_stream_mtu);
        self.lossy = h.flags & FLAG_SYNLOSSY != 0;
        self.version = ver;
        self.peer_isn = syn.initial_sequence_number;
        self.rcv_cum = self.peer_isn;
        self.rcv_high = self.peer_isn;
        self.vec_start = self.peer_isn.wrapping_add(1);
        self.peer_window = h.receive_window;
        self.mtu_tx = usize::from(down);
        self.mtu_rx = usize::from(up);
        self.neg = Some(Negotiated {
            version: ver,
            up_mtu: up,
            down_mtu: down,
            lossy: self.lossy,
            correlation_id: dg.correlation_id,
        });
        let synex = dg.synex.map(|_| SynEx {
            version: Some(ver),
            cookie_hash: None,
        });
        let reply = Datagram {
            header: Header {
                sn_source_ack: syn.initial_sequence_number,
                receive_window: self.cfg.receive_window,
                flags: FLAG_SYN | FLAG_ACK,
            },
            syn: Some(SynData {
                initial_sequence_number: self.cfg.initial_sn,
                up_stream_mtu: up,
                down_stream_mtu: down,
            }),
            ack_vector: None,
            ack_of_acks: None,
            correlation_id: None,
            synex,
            payload: Payload::None,
        };
        self.hs_pkt = Some(reply.encode_padded(usize::from(up.min(down)))?);
        self.hs_tx_pending = true;
        self.hs_tries = 0;
        self.last_rx_ms = now;
        self.state = State::SynReceived;
        Ok(())
    }

    fn on_syn_ack(&mut self, now: u64, dg: &Datagram) -> Result<(), Error> {
        let h = &dg.header;
        if h.flags & (FLAG_SYN | FLAG_ACK) != (FLAG_SYN | FLAG_ACK) {
            return Err(Error::Invalid("expected a SYN+ACK"));
        }
        if h.sn_source_ack != self.cfg.initial_sn {
            return Err(Error::Invalid("SYN+ACK does not acknowledge the SYN"));
        }
        let Some(syn) = dg.syn else {
            return Err(Error::Invalid("SYN+ACK without data"));
        };
        let ver = dg
            .synex
            .and_then(|x| x.version)
            .unwrap_or(PROTOCOL_VERSION_1);
        if ver > self.cfg.max_version || !matches!(ver, 1 | 2 | PROTOCOL_VERSION_3) {
            return Err(Error::Invalid("version above the one offered"));
        }
        if syn.up_stream_mtu > self.cfg.up_mtu || syn.down_stream_mtu > self.cfg.down_mtu {
            return Err(Error::Invalid("MTU above the one offered"));
        }
        self.version = ver;
        self.peer_isn = syn.initial_sequence_number;
        self.rcv_cum = self.peer_isn;
        self.rcv_high = self.peer_isn;
        self.vec_start = self.peer_isn.wrapping_add(1);
        self.peer_window = h.receive_window;
        self.mtu_tx = usize::from(syn.up_stream_mtu);
        self.mtu_rx = usize::from(syn.down_stream_mtu);
        let neg = Negotiated {
            version: ver,
            up_mtu: syn.up_stream_mtu,
            down_mtu: syn.down_stream_mtu,
            lossy: self.lossy,
            correlation_id: self.cfg.correlation_id,
        };
        self.neg = Some(neg.clone());
        self.hs_pkt = None;
        self.hs_tx_pending = false;
        self.last_rx_ms = now;
        self.last_tx_ms = now;
        self.state = State::Established;
        self.ack_now = true; // the ACK of the SYN+ACK (3.1.5.2 step 4)
        self.events.push_back(Event::Connected(neg));
        Ok(())
    }

    fn on_ack_of_syn_ack(&mut self, now: u64, dg: &Datagram) -> Result<(), Error> {
        let h = &dg.header;
        if h.flags & FLAG_SYN != 0 {
            // a retransmitted SYN: answer again
            if h.flags & FLAG_ACK == 0 {
                self.hs_tx_pending = true;
            }
            return Ok(());
        }
        if h.flags & FLAG_ACK == 0 {
            return Err(Error::Invalid("expected the ACK of the SYN+ACK"));
        }
        self.state = State::Established;
        self.hs_pkt = None;
        self.hs_tx_pending = false;
        self.last_rx_ms = now;
        self.last_tx_ms = now;
        if let Some(n) = self.neg.clone() {
            self.events.push_back(Event::Connected(n));
        }
        if self.version == PROTOCOL_VERSION_3 {
            return Ok(()); // the handshake ACK is the last RDP-UDP datagram
        }
        self.on_established(now, dg)
    }

    fn on_established(&mut self, now: u64, dg: &Datagram) -> Result<(), Error> {
        let h = &dg.header;
        if h.flags & FLAG_SYN != 0 {
            // A retransmitted SYN+ACK: our ACK was lost; send it again.
            if self.cfg.role == Role::Client && h.flags & FLAG_ACK != 0 {
                self.ack_now = true;
            }
            self.last_rx_ms = now;
            return Ok(());
        }
        if self.version == PROTOCOL_VERSION_3 {
            return Err(Error::Unsupported("RDP-UDP2 data transfer"));
        }
        self.last_rx_ms = now;
        self.peer_window = h.receive_window;
        if h.flags & FLAG_CWR != 0 {
            self.cn_pending = false;
        }
        if let Some(r) = dg.ack_of_acks {
            // 2.2.2.6: the vector restarts after snResetSeqNum.
            let start = r.wrapping_add(1);
            if sn_diff(start, self.vec_start) > 0 && sn_diff(start, self.rcv_high) <= 1 {
                self.vec_start = start;
            }
        }
        if let Some(v) = &dg.ack_vector {
            self.on_ack_vector(now, *h, v)?;
        }
        if h.flags & FLAG_CN != 0 {
            self.on_congestion_notification(now, h.sn_source_ack);
        }
        match &dg.payload {
            Payload::None => {}
            Payload::Source {
                sn_source_start,
                data,
                ..
            } => {
                // What this end reserves for headers when it sends (`DATA_OVERHEAD`) is its own choice: a Windows
                // Server 2025 fills a datagram to the MTU (a 1218 octet datagram with an ACK vector, a 1232 octet
                // one is possible), so only the fixed header and the source payload header (16 octets) are
                // subtracted here (`docs/notes/live-udp.md`).
                if data.len() > self.mtu_rx.saturating_sub(SOURCE_RX_OVERHEAD) {
                    return Err(Error::Invalid("payload larger than the MTU allows"));
                }
                self.accept_source(now, *sn_source_start, data.clone(), false);
            }
            Payload::Fec {
                sn_source_start,
                range,
                fec_index,
                data,
                ..
            } => self.on_fec(now, *sn_source_start, *range, *fec_index, data),
        }
        Ok(())
    }

    fn on_ack_vector(&mut self, now: u64, h: Header, v: &[u8]) -> Result<(), Error> {
        let runs = decode_ack_vector(v)?;
        let total: u32 = runs.iter().map(|&(_, n)| u32::from(n)).sum();
        if total == 0 {
            return Ok(());
        }
        // The vector is read from its newest end: its first position is snSourceAck and each later position
        // is one number lower (a Windows Server 2025 writes it that way: `docs/notes/live-udp.md`). The
        // receiver encodes from the start it chose; cutting the old end cannot change what the sender reads.
        let mut sn = h.sn_source_ack;
        let first_sn = self.cum_acked.wrapping_add(1);
        let mut newly = 0u32;
        let mut best: Option<usize> = None;
        let mut sample: Option<u64> = None;
        for (state, n) in runs {
            for _ in 0..n {
                let idx = sn.wrapping_sub(first_sn);
                sn = sn.wrapping_sub(1);
                if state != VectorState::Received {
                    continue;
                }
                let Some(s) = usize::try_from(idx)
                    .ok()
                    .and_then(|i| self.inflight.get_mut(i).map(|s| (i, s)))
                else {
                    continue;
                };
                let (i, s) = s;
                if !s.acked {
                    s.acked = true;
                    s.retx_pending = false;
                    newly += 1;
                    if s.retx == 0 && h.flags & FLAG_ACKDELAYED == 0 && best.is_none_or(|b| i > b) {
                        sample = Some(now.saturating_sub(s.at_ms));
                    }
                }
                if best.is_none_or(|b| i > b) {
                    best = Some(i);
                }
            }
        }
        if let Some(s) = sample {
            self.srtt_ms = Some(match self.srtt_ms {
                None => s,
                Some(old) => (old * 7 + s) / 8,
            });
        }
        for _ in 0..newly {
            self.grow_cwnd();
        }
        if let Some(best) = best {
            self.detect_loss(now, best);
        }
        self.slide_send_window();
        Ok(())
    }

    fn grow_cwnd(&mut self) {
        if self.cwnd < self.ssthresh {
            self.cwnd += 1;
        } else {
            self.cwnd_acc += 1;
            if self.cwnd_acc >= self.cwnd {
                self.cwnd_acc = 0;
                self.cwnd += 1;
            }
        }
        self.cwnd = self.cwnd.min(u32::from(u16::MAX));
    }

    /// 3.1.1.4.1: a datagram is lost once three datagrams with higher numbers are acknowledged.
    fn detect_loss(&mut self, now: u64, best: usize) {
        let mut seen = 0u32;
        let mut lost_any = false;
        let srtt = self.srtt_ms.unwrap_or(1).max(1);
        for idx in (0..=best).rev() {
            let s = &mut self.inflight[idx];
            if s.acked {
                seen += 1;
                continue;
            }
            if seen >= LOSS_THRESHOLD {
                if self.lossy {
                    s.acked = true; // given up on; the window moves past it
                    self.stats.lost += 1;
                    lost_any = true;
                } else if !s.retx_pending && (s.retx == 0 || now.saturating_sub(s.at_ms) >= srtt) {
                    s.retx_pending = true;
                    lost_any = true;
                    #[allow(clippy::cast_possible_truncation)]
                    let sn = self.cum_acked.wrapping_add(1).wrapping_add(idx as u32);
                    self.retx_queue.push_front(sn);
                }
            }
        }
        if lost_any {
            self.react_to_congestion(now);
        }
    }

    fn on_congestion_notification(&mut self, now: u64, sn_source_ack: u32) {
        // 3.1.1.8: ignore a CN on an acknowledgment that predates the packet that carried CWR.
        if let Some(c) = self.cwr_sn {
            if sn_diff(sn_source_ack, c) < 0 {
                return;
            }
        }
        self.react_to_congestion(now);
    }

    fn react_to_congestion(&mut self, now: u64) {
        // At most once per round-trip time (3.1.1.8).
        let rtt = self.srtt_ms.unwrap_or(0);
        if let Some(last) = self.last_reaction_ms {
            if now.saturating_sub(last) < rtt {
                return;
            }
        }
        self.last_reaction_ms = Some(now);
        self.ssthresh = (self.cwnd / 2).max(MIN_CWND);
        self.cwnd = self.ssthresh;
        self.cwnd_acc = 0;
        self.cwr_pending = true;
    }

    fn slide_send_window(&mut self) {
        while self.inflight.front().is_some_and(|s| s.acked) {
            self.inflight.pop_front();
            self.cum_acked = self.cum_acked.wrapping_add(1);
        }
    }

    // ----- receive side data ----------------------------------------------------------------

    fn advertised_window(&self) -> u16 {
        let used = self.queued_data + self.slots.len();
        let free = usize::from(self.cfg.receive_window).saturating_sub(used);
        u16::try_from(free).unwrap_or(u16::MAX)
    }

    fn accept_source(&mut self, now: u64, sn: u32, data: Vec<u8>, recovered: bool) {
        let off = sn_diff(sn, self.rcv_cum);
        if off <= 0 {
            // a duplicate of something already passed up: acknowledge again so the sender stops
            self.ack_now = true;
            return;
        }
        #[allow(clippy::cast_sign_loss)] // positive
        let off = off as usize;
        let room = usize::from(self.cfg.receive_window).saturating_sub(self.queued_data);
        if off > room {
            self.stats.out_of_window += 1; // 3.1.5.3.3: discarded, not acknowledged
            return;
        }
        while self.slots.len() < off {
            self.slots.push_back(None);
        }
        if self.slots[off - 1].is_some() {
            self.ack_now = true;
            return;
        }
        if sn_diff(sn, self.rcv_high) > 0 {
            self.rcv_high = sn;
        }
        self.remember(sn, &data);
        self.slots[off - 1] = Some(data);
        if recovered {
            self.stats.fec_recovered += 1;
        }
        let in_order = off == 1;
        while self.slots.front().is_some_and(Option::is_some) {
            if let Some(Some(d)) = self.slots.pop_front() {
                self.rcv_cum = self.rcv_cum.wrapping_add(1);
                self.queued_data += 1;
                self.events.push_back(Event::Data(d));
            }
        }
        if self.slots.is_empty() {
            self.ooo_deadline = None;
        } else if self.ooo_deadline.is_none() && self.lossy {
            self.ooo_deadline = Some(now.saturating_add(self.cfg.limits.lossy_reorder_ms));
        }
        if recovered {
            return;
        }
        if !in_order || !self.slots.is_empty() {
            self.ack_now = true; // a gap: tell the sender at once
            self.note_loss();
        } else {
            self.unacked += 1;
            if self.unacked >= 2 {
                self.ack_now = true; // product behavior: one ACK per two Source Packets (note 4)
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now.saturating_add(self.delayed_ack_ms()));
            }
        }
    }

    /// 3.1.1.4.1: the receiver marks a datagram lost when three later ones have arrived.
    fn note_loss(&mut self) {
        let mut hole = false;
        let mut later = 0u32;
        for s in &self.slots {
            if s.is_none() {
                hole = true;
                later = 0;
            } else if hole {
                later += 1;
            }
        }
        if hole && later >= LOSS_THRESHOLD {
            self.cn_pending = true;
        }
    }

    fn remember(&mut self, sn: u32, data: &[u8]) {
        if self.recent.len() >= HISTORY {
            self.recent.pop_front();
        }
        self.recent.push_back((sn, data.to_vec()));
    }

    fn skip_holes(&mut self) {
        // The out-of-order timer of 3.1.1.1: stop waiting, pass up what has arrived.
        self.ooo_deadline = None;
        loop {
            let mut progressed = false;
            while matches!(self.slots.front(), Some(None)) {
                self.slots.pop_front();
                self.rcv_cum = self.rcv_cum.wrapping_add(1);
                self.stats.lost += 1;
                progressed = true;
            }
            while self.slots.front().is_some_and(Option::is_some) {
                if let Some(Some(d)) = self.slots.pop_front() {
                    self.rcv_cum = self.rcv_cum.wrapping_add(1);
                    self.queued_data += 1;
                    self.events.push_back(Event::Data(d));
                    progressed = true;
                }
            }
            if !progressed || self.slots.is_empty() {
                break;
            }
        }
        self.ack_now = true;
    }

    fn on_fec(&mut self, now: u64, start: u32, range: u8, fec_index: u8, data: &[u8]) {
        // FEC packets are not acknowledged (3.1.1.4) and recover one missing packet (3.1.1.6.3).
        let n = usize::from(range) + 1;
        let mut present: Vec<Option<&[u8]>> = Vec::with_capacity(n);
        let mut missing: Option<u32> = None;
        let mut several = false;
        for i in 0..n {
            #[allow(clippy::cast_possible_truncation)] // at most 256
            let sn = start.wrapping_add(i as u32);
            let found = self
                .recent
                .iter()
                .rev()
                .find(|(s, _)| *s == sn)
                .map(|(_, d)| d.as_slice());
            if found.is_none() {
                if missing.is_some() {
                    several = true;
                }
                missing = Some(sn);
            }
            present.push(found);
        }
        let Some(m) = missing else { return };
        if several || sn_diff(m, self.rcv_cum) <= 0 {
            return;
        }
        if let Ok((_, payload)) = fec_recover(start, fec_index, data, &present) {
            if payload.len() <= self.mtu_rx.saturating_sub(DATA_OVERHEAD) {
                self.accept_source(now, m, payload, true);
            }
        }
    }

    // ----- transmitting ---------------------------------------------------------------------

    fn can_send_new(&self) -> bool {
        #[allow(clippy::cast_possible_truncation)]
        let inflight = self.inflight.len() as u32;
        inflight < self.cwnd.min(u32::from(self.peer_window))
    }

    fn vector_elements(&mut self, max: usize) -> Vec<u8> {
        let total = sn_diff(self.rcv_high, self.vec_start).saturating_add(1);
        if total <= 0 {
            return Vec::new();
        }
        let mut runs: Vec<(VectorState, u32)> = Vec::new();
        let mut sn = self.vec_start;
        let mut left = total;
        while left > 0 {
            let got = if sn_diff(sn, self.rcv_cum) <= 0 {
                true
            } else {
                usize::try_from(sn_diff(sn, self.rcv_cum) - 1)
                    .ok()
                    .and_then(|i| self.slots.get(i))
                    .is_some_and(Option::is_some)
            };
            let st = if got {
                VectorState::Received
            } else {
                VectorState::NotYetReceived
            };
            match runs.last_mut() {
                Some((s, n)) if *s == st => *n += 1,
                _ => runs.push((st, 1)),
            }
            sn = sn.wrapping_add(1);
            left -= 1;
        }
        // Newest first, the order a Windows Server 2025 writes and reads: the oldest runs are the ones that
        // fall off the end when the vector is cut to fit.
        runs.reverse();
        let mut el = encode_ack_vector(&runs);
        el.truncate(max);
        el
    }

    fn make(&mut self, now: u64, payload: Payload, vec_max: usize) -> Result<Vec<u8>, Error> {
        let mut flags = 0;
        if self.cn_pending {
            flags |= FLAG_CN;
        }
        if self.ack_delayed {
            flags |= FLAG_ACKDELAYED;
        }
        if matches!(payload, Payload::Source { .. }) && self.cwr_pending {
            flags |= FLAG_CWR;
            self.cwr_pending = false;
            if let Payload::Source {
                sn_source_start, ..
            } = &payload
            {
                self.cwr_sn = Some(*sn_source_start);
            }
        }
        let elements = self.vector_elements(vec_max);
        let ack_of_acks = if self.aoa_due {
            self.aoa_due = false;
            self.since_aoa = 0;
            Some(self.cum_acked)
        } else {
            None
        };
        self.unacked = 0;
        self.ack_deadline = None;
        self.ack_now = false;
        self.ack_delayed = false;
        self.last_tx_ms = now;
        self.stats.sent += 1;
        let window = self.advertised_window();
        self.last_adv_window = window;
        Datagram {
            header: Header {
                sn_source_ack: self.rcv_high,
                receive_window: window,
                flags,
            },
            syn: None,
            ack_vector: Some(elements),
            ack_of_acks,
            correlation_id: None,
            synex: None,
            payload,
        }
        .encode()
    }

    fn next_coded(&mut self) -> u32 {
        let c = self.snd_next_coded;
        self.snd_next_coded = c.wrapping_add(1);
        c
    }

    /// The next datagram to put on the wire, if there is one. Call it until it returns `None`
    /// after every [`Connection::handle_datagram`], [`Connection::handle_timeout`] and
    /// [`Connection::send`].
    pub fn poll_transmit(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        self.handle_timeout(now_ms);
        match self.state {
            State::Closed | State::Listen => None,
            State::SynSent | State::SynReceived => {
                if !self.hs_tx_pending {
                    return None;
                }
                self.hs_tx_pending = false;
                self.hs_deadline = now_ms.saturating_add(self.cfg.limits.syn_timeout_ms);
                self.last_tx_ms = now_ms;
                self.stats.sent += 1;
                self.hs_pkt.clone()
            }
            State::Established => self.poll_established(now_ms),
        }
    }

    #[allow(clippy::too_many_lines)] // the priority list of 3.1.5.3.2, one arm each
    fn poll_established(&mut self, now: u64) -> Option<Vec<u8>> {
        if self.version == PROTOCOL_VERSION_3 {
            // The ACK of the SYN+ACK is the last RDP-UDP datagram; the rest is MS-RDPEUDP2.
            if self.ack_now {
                return self.make(now, Payload::None, MAX_ACK_VECTOR_BYTES).ok();
            }
            return None;
        }
        // 1. a Source Packet that was lost, 2. new data, 3. FEC, 4. an acknowledgment
        let want_cwr_aoa = self.since_aoa >= AOA_EVERY;
        if want_cwr_aoa {
            self.aoa_due = true;
        }
        while let Some(sn) = self.retx_queue.pop_front() {
            let idx = usize::try_from(sn.wrapping_sub(self.cum_acked).wrapping_sub(1)).ok()?;
            let Some(s) = self.inflight.get_mut(idx) else {
                continue;
            };
            if s.acked || !s.retx_pending {
                continue;
            }
            s.retx_pending = false;
            s.retx += 1;
            s.at_ms = now;
            let data = s.data.clone();
            self.stats.retransmits += 1;
            let sn_coded = self.next_coded();
            return self
                .make(
                    now,
                    Payload::Source {
                        sn_coded,
                        sn_source_start: sn,
                        data,
                    },
                    ACK_VEC_BUDGET,
                )
                .ok();
        }
        if self.fec_due {
            self.fec_due = false;
            let first = self.fec_buf.first().map(|(s, _)| *s)?;
            #[allow(clippy::cast_possible_truncation)]
            let range = (self.fec_buf.len() - 1) as u8;
            let sources: Vec<&[u8]> = self.fec_buf.iter().map(|(_, d)| d.as_slice()).collect();
            let (index, data) = fec_encode(first, &sources, self.fec_index).ok()?;
            self.fec_index = index;
            self.fec_buf.clear();
            let sn_coded = self.next_coded();
            return self
                .make(
                    now,
                    Payload::Fec {
                        sn_coded,
                        sn_source_start: first,
                        range,
                        fec_index: index,
                        data,
                    },
                    ACK_VEC_BUDGET,
                )
                .ok();
        }
        if self.can_send_new() {
            if let Some(data) = self.queue.pop_front() {
                self.queue_bytes = self.queue_bytes.saturating_sub(data.len());
                let sn = self.snd_next_sn;
                self.snd_next_sn = sn.wrapping_add(1);
                self.since_aoa += 1;
                self.inflight.push_back(Sent {
                    data: data.clone(),
                    at_ms: now,
                    retx: 0,
                    acked: false,
                    retx_pending: false,
                });
                if self.cfg.fec_every > 0 {
                    self.fec_buf.push((sn, data.clone()));
                    if self.fec_buf.len() >= usize::from(self.cfg.fec_every).min(255) {
                        self.fec_due = true;
                    }
                }
                let sn_coded = self.next_coded();
                return self
                    .make(
                        now,
                        Payload::Source {
                            sn_coded,
                            sn_source_start: sn,
                            data,
                        },
                        ACK_VEC_BUDGET,
                    )
                    .ok();
            }
        }
        // 3.1.5.3.4: the window grows as the user reads; the sender must be told once it was shut
        // (or has grown by half), or it would wait for ever.
        let adv = self.advertised_window();
        if (self.last_adv_window == 0 && adv > 0)
            || adv.saturating_sub(self.last_adv_window) >= (self.cfg.receive_window / 2).max(1)
        {
            self.ack_now = true;
        }
        let keepalive = now.saturating_sub(self.last_tx_ms) >= self.cfg.limits.keepalive_ms;
        if self.ack_now || keepalive || self.aoa_due {
            let budget = self
                .mtu_tx
                .saturating_sub(8 + 4 + 4)
                .min(MAX_ACK_VECTOR_BYTES);
            return self.make(now, Payload::None, budget).ok();
        }
        None
    }
}
