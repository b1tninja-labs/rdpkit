//! The RDP-UDP2 transport (MS-RDPEUDP2): the version 3 data transfer, as packet layouts and a
//! sans-I/O endpoint.
//!
//! RDP-UDP2 takes over after the MS-RDPEUDP handshake ([`crate::udp`]) has negotiated version 3
//! ([`crate::udp::PROTOCOL_VERSION_3`]). Both ends are peers and each is a sender and a receiver
//! (3.1.1.1). The transport is always reliable and has no FEC layer.
//!
//! * [`Packet`] is the layout of 2.2.1: a two octet header whose flags say which optional payloads
//!   follow (acknowledgment, `OverheadSize`, `DelayAckInfo`, `AckOfAcks`, data, acknowledgment vector),
//!   in the order of 2.2.1. Every multi-octet field is **little-endian**, as the dump of 4.4.4
//!   shows; the bit order inside a byte is the one that dump fits (low bits first). The layouts of
//!   the optional payloads are [`Ack`], [`AckVec`], [`DelayAckInfo`] and [`DataPayload`].
//! * [`to_wire`] and [`from_wire`] add and remove the `PacketPrefixByte` (2.2.1.3, 3.1.1.1.5.1,
//!   3.1.1.1.5.2): the prefix is put in front and swapped with the eighth octet. The dump of 4.4.6
//!   is a test vector.
//! * [`expand_seq16`] and [`expand_ts24`] rebuild the full sequence number and time stamp
//!   (3.1.1.1.3, 3.1.1.1.4), [`Ack::from_receive_times`] builds the acknowledgment payload of
//!   3.1.5.6 and [`encode_ack_vector_states`] and [`decode_ack_vector_states`] the coded vector of
//!   2.2.1.2.6.
//! * [`Connection`] is the endpoint: a sender window with Pending, Received and Lost nodes
//!   (3.1.1.2.1), a receiver window (3.1.1.2.2), loss detection by reordering and by time-out
//!   (3.1.1.2.3), a reliability controller that resends a lost packet under a new sequence number
//!   with the same channel sequence number (3.1.1.2.4), delayed acknowledgments under the
//!   parameters of `DelayAckInfo`, `AckOfAcks`, and keepalives (3.1.1.3).
//!
//! The caller supplies the time in **microseconds** (`now_us`, any monotonic scale), because the
//! specification's time stamps are in units of 4 microseconds; the crate holds no clock, no random
//! source and no socket. The data of a [`Event::Data`] is the octet string of the layer above: the
//! reliable tunnel's TLS octets. Whether version 3 can also carry the lossy tunnel (DTLS) is not
//! said by the text read (`docs/notes/udp.md`).
//!
//! The specification gives no congestion controller for this protocol beyond saying a Congestion
//! Controller "SHOULD" exist above the window (and, in MS-RDPEUDP 1.7, a delay-based rate control).
//! [`crate::udp2cc`] is a chosen reading of one; it limits the packets in flight when
//! [`Config::congestion_control`] is set, and by default this endpoint is limited by the peer's
//! window only.
//! Constants the text does not give are the crate's choice and are listed as unverified in
//! `docs/notes/udp.md`. Two endpoints in the tests talk to each other: that is self-consistency,
//! not interoperability.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::Error;
use crate::udp2cc::Controller;

/// Header flag ACK: an [`Ack`] follows. Excludes [`FLAG_ACKVEC`].
pub const FLAG_ACK: u16 = 0x001;
/// Header flag DATA: a [`DataPayload`] follows.
pub const FLAG_DATA: u16 = 0x004;
/// Header flag ACKVEC: an [`AckVec`] follows. Excludes [`FLAG_ACK`].
pub const FLAG_ACKVEC: u16 = 0x008;
/// Header flag AOA: an `AckOfAcks` payload follows.
pub const FLAG_AOA: u16 = 0x010;
/// Header flag OVERHEADSIZE: an `OverheadSize` payload follows.
pub const FLAG_OVERHEADSIZE: u16 = 0x040;
/// Header flag DELAYACKINFO: a [`DelayAckInfo`] follows.
pub const FLAG_DELAYACKINFO: u16 = 0x100;

const KNOWN_FLAGS: u16 =
    FLAG_ACK | FLAG_DATA | FLAG_ACKVEC | FLAG_AOA | FLAG_OVERHEADSIZE | FLAG_DELAYACKINFO;

/// The largest `LogWindowSize` (3.1.1.1.3: "maximum value of 15").
pub const MAX_LOG_WINDOW: u8 = 15;
/// The largest `MaxDelayedAcks` (3.1.5.2).
pub const MAX_DELAYED_ACKS: u8 = 15;
/// The largest `codedAckVecSize` (2.2.1.2.6: seven bits).
pub const MAX_CODED_ACK_VECTOR: usize = 127;

/// The `SendAckTimeGapInMs` value that means "invalid" (2.2.1.2.6).
pub const ACK_VEC_GAP_INVALID: u8 = 255;

/// The crate's choice: a lost-packet threshold by reordering, in packets (3.1.1.2.3 says "a set
/// amount"). Unverified.
const REORDER_THRESHOLD: u64 = 3;
/// The crate's choice: the smallest loss time-out, microseconds. Unverified.
const MIN_LOSS_TIMEOUT_US: u64 = 250_000;
/// The crate's choice: the loss time-out before any round-trip sample, microseconds. Unverified.
const INITIAL_LOSS_TIMEOUT_US: u64 = 1_000_000;
/// The crate's choice: the acknowledgment delay when no round-trip time is known, microseconds
/// (3.1.5.2 says "half of the round trip time"). Unverified.
const FALLBACK_ACK_DELAY_US: u64 = 25_000;
/// What a data packet reserves for the optional payloads, octets: header 2, ACK 22, `OverheadSize` 1,
/// `DelayAckInfo` 3, `AckOfAcks` 2, `DataHeader` 2, `DataBody` channel number 2, prefix 1, rounded up.
const DATA_RESERVE: usize = 40;

// ---------------------------------------------------------------------------------------------
// Sequence numbers and time stamps
// ---------------------------------------------------------------------------------------------

/// Rebuild a full sequence number from its low 16 bits and a nearby reference (3.1.1.1.3).
#[must_use]
pub fn expand_seq16(low: u16, reference: u64) -> u64 {
    let cand = (reference & !0xFFFF) | u64::from(low);
    if cand > reference && cand - reference > 0x8000 {
        cand.checked_sub(0x1_0000).unwrap_or(cand)
    } else if cand < reference && reference - cand > 0x8000 {
        cand + 0x1_0000
    } else {
        cand
    }
}

/// Rebuild a full time stamp, in microseconds, from the 24 bit value (units of 4 microseconds) and
/// a reference time in microseconds (3.1.1.1.4). `None` when the result is more than 32 seconds
/// above the reference, which the text says is invalid (step 5).
#[must_use]
pub fn expand_ts24(low: u32, reference_us: u64) -> Option<u64> {
    let r = reference_us / 4;
    let cand = (r & !0x00FF_FFFF) | u64::from(low & 0x00FF_FFFF);
    let cand = if cand > r && cand - r > 0x80_0000 {
        cand.checked_sub(0x100_0000).unwrap_or(cand)
    } else if cand < r && r - cand > 0x80_0000 {
        cand + 0x100_0000
    } else {
        cand
    };
    let us = cand.saturating_mul(4);
    if us > reference_us.saturating_add(32_000_000) {
        None
    } else {
        Some(us)
    }
}

// ---------------------------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------------------------

/// The Acknowledgment payload (2.2.1.2.1): the packets `seq_num` and, if there are delayed
/// acknowledgments, the packets just before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    /// `SeqNum`: the low 16 bits of the sequence number acknowledged.
    pub seq_num: u16,
    /// `receivedTS`: the low 24 bits of the receive time of that packet, units of 4 microseconds.
    pub received_ts: u32,
    /// `sendAckTimeGap`: milliseconds between receiving that packet and sending this ACK.
    pub send_ack_time_gap: u8,
    /// `delayAckTimeScale`: the additions are in units of `1 << scale` microseconds (at most 15).
    pub delay_ack_time_scale: u8,
    /// `delayAckTimeAdditions`: `numDelayedAcks` octets, newest pair first (at most 15).
    pub delay_ack_time_additions: Vec<u8>,
}

impl Ack {
    /// Build the payload for the packets received at `times_us` (ascending; the last one is
    /// `seq_num`, the others are the packets right before it, so at most 16 times) when the ACK is
    /// sent at `send_us`. The scale is the smallest that fits every addition in an octet, as the
    /// example of 4.4 does; the additions and the gap are floored.
    ///
    /// # Errors
    /// [`Error::Invalid`] for no times, more than 16, or times that are not ascending or are after
    /// `send_us`; [`Error::TooLong`] when no scale up to 15 fits the gaps.
    pub fn from_receive_times(seq_num: u16, times_us: &[u64], send_us: u64) -> Result<Self, Error> {
        let Some(&last) = times_us.last() else {
            return Err(Error::Invalid("no receive times"));
        };
        if times_us.len() > 16 || last > send_us || times_us.windows(2).any(|w| w[0] > w[1]) {
            return Err(Error::Invalid("receive times"));
        }
        let diffs: Vec<u64> = times_us.windows(2).rev().map(|w| w[1] - w[0]).collect();
        let max = diffs.iter().copied().max().unwrap_or(0);
        let mut scale = 0u8;
        while (max >> scale) > 255 {
            scale += 1;
            if scale > 15 {
                return Err(Error::TooLong("acknowledgment time gaps"));
            }
        }
        #[allow(clippy::cast_possible_truncation)] // each value is at most 255 by the scale
        let additions = diffs.iter().map(|d| (d >> scale) as u8).collect();
        #[allow(clippy::cast_possible_truncation)] // masked to 24 bits and clamped to 255
        Ok(Self {
            seq_num,
            received_ts: ((last / 4) & 0x00FF_FFFF) as u32,
            send_ack_time_gap: ((send_us - last) / 1000).min(255) as u8,
            delay_ack_time_scale: scale,
            delay_ack_time_additions: additions,
        })
    }

    /// The receive times, in microseconds on the peer's clock, of the acknowledged packets, newest
    /// first, given the full time of the newest (`newest_us`): each addition is subtracted in turn.
    #[must_use]
    pub fn earlier_times_us(&self, newest_us: u64) -> Vec<u64> {
        let mut t = newest_us;
        let mut out = alloc::vec![t];
        for &a in &self.delay_ack_time_additions {
            t = t.saturating_sub(u64::from(a) << self.delay_ack_time_scale);
            out.push(t);
        }
        out
    }
}

/// The `DelayAckInfo` payload (2.2.1.2.3): how long and how much the receiver may delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelayAckInfo {
    /// `MaxDelayedAcks`, at most 15 (3.1.5.2).
    pub max_delayed_acks: u8,
    /// `DelayedAckTimeoutInMs`.
    pub delayed_ack_timeout_ms: u16,
}

/// The Acknowledgment Vector payload (2.2.1.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckVec {
    /// `BaseSeqNum`: the low 16 bits of the sequence number the vector starts at.
    pub base_seq_num: u16,
    /// `TimeStamp` (24 bits, units of 4 microseconds) and `SendAckTimeGapInMs`, present together
    /// (the `TimeStampPresent` bit).
    pub timestamp: Option<(u32, u8)>,
    /// `codedAckVector`, at most 127 octets: see [`decode_ack_vector_states`].
    pub coded: Vec<u8>,
}

/// The DATA payload: `DataHeader` (2.2.1.2.5) and `DataBody` (2.2.1.2.7).
#[derive(Clone, PartialEq, Eq)]
pub struct DataPayload {
    /// `DataSeqNum`: the low 16 bits of this packet's sequence number.
    pub seq_num: u16,
    /// `ChannelSeqNum`: the low 16 bits of the channel sequence number; it stays the same when the
    /// packet is resent under a new sequence number.
    pub channel_seq_num: u16,
    /// The data of the layer above.
    pub data: Vec<u8>,
}

impl core::fmt::Debug for DataPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataPayload")
            .field("seq_num", &self.seq_num)
            .field("channel_seq_num", &self.channel_seq_num)
            .field("len", &self.data.len())
            .finish()
    }
}

/// One RDP-UDP2 packet (2.2.1), without the `PacketPrefixByte`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// `LogWindowSize` of the header: log2 of the receive window the sender announces, in packets
    /// (at most 15).
    pub log_window_size: u8,
    /// The Acknowledgment payload. Excludes `ack_vec`.
    pub ack: Option<Ack>,
    /// The `OverheadSize` payload (2.2.1.2.2).
    pub overhead_size: Option<u8>,
    /// The `DelayAckInfo` payload.
    pub delay_ack_info: Option<DelayAckInfo>,
    /// The `AckOfAcks` payload (2.2.1.2.4): the low 16 bits of the sequence number the sender waits
    /// for.
    pub ack_of_acks: Option<u16>,
    /// The Acknowledgment Vector payload. Excludes `ack`.
    pub ack_vec: Option<AckVec>,
    /// The DATA payload.
    pub data: Option<DataPayload>,
}

impl Packet {
    /// An empty packet with the given window announcement; fill in the payloads.
    #[must_use]
    pub fn new(log_window_size: u8) -> Self {
        Self {
            log_window_size,
            ack: None,
            overhead_size: None,
            delay_ack_info: None,
            ack_of_acks: None,
            ack_vec: None,
            data: None,
        }
    }

    /// The flags the payloads present set.
    #[must_use]
    pub fn flags(&self) -> u16 {
        let mut f = 0;
        if self.ack.is_some() {
            f |= FLAG_ACK;
        }
        if self.data.is_some() {
            f |= FLAG_DATA;
        }
        if self.ack_vec.is_some() {
            f |= FLAG_ACKVEC;
        }
        if self.ack_of_acks.is_some() {
            f |= FLAG_AOA;
        }
        if self.overhead_size.is_some() {
            f |= FLAG_OVERHEADSIZE;
        }
        if self.delay_ack_info.is_some() {
            f |= FLAG_DELAYACKINFO;
        }
        f
    }

    /// The size of the encoded layout in octets.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let mut n = 2;
        if let Some(a) = &self.ack {
            n += 7 + a.delay_ack_time_additions.len();
        }
        if self.overhead_size.is_some() {
            n += 1;
        }
        if self.delay_ack_info.is_some() {
            n += 3;
        }
        if self.ack_of_acks.is_some() {
            n += 2;
        }
        if let Some(d) = &self.data {
            n += 4 + d.data.len();
        }
        if let Some(v) = &self.ack_vec {
            n += 3 + if v.timestamp.is_some() { 4 } else { 0 } + v.coded.len();
        }
        n
    }

    /// Encode the layout, in the order of 2.2.1: header, ACK, `OverheadSize`, `DelayAckInfo`,
    /// `AckOfAcks`, `DataHeader`, ACKVEC, `DataBody`. (The data payload is split around the vector on the
    /// wire: the `DataHeader` precedes it, the `DataBody` closes the packet.)
    ///
    /// # Errors
    /// [`Error::Invalid`] for no payload at all, a `LogWindowSize` above 15, a scale or a number of
    /// delayed acknowledgments above 15, a time stamp above 24 bits, `MaxDelayedAcks` above 15;
    /// [`Error::TooLong`] for a coded vector above 127 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.log_window_size > MAX_LOG_WINDOW {
            return Err(Error::Invalid("LogWindowSize"));
        }
        let flags = self.flags();
        if flags == 0 {
            return Err(Error::Invalid("packet without payload"));
        }
        let header = flags | (u16::from(self.log_window_size) << 12);
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&header.to_le_bytes());
        if let Some(a) = &self.ack {
            if a.received_ts > 0x00FF_FFFF
                || a.delay_ack_time_scale > 15
                || a.delay_ack_time_additions.len() > 15
            {
                return Err(Error::Invalid("acknowledgment payload"));
            }
            out.extend_from_slice(&a.seq_num.to_le_bytes());
            out.extend_from_slice(&a.received_ts.to_le_bytes()[..3]);
            out.push(a.send_ack_time_gap);
            #[allow(clippy::cast_possible_truncation)] // at most 15
            out.push((a.delay_ack_time_additions.len() as u8) | (a.delay_ack_time_scale << 4));
            out.extend_from_slice(&a.delay_ack_time_additions);
        }
        if let Some(o) = self.overhead_size {
            out.push(o);
        }
        if let Some(d) = &self.delay_ack_info {
            if d.max_delayed_acks > MAX_DELAYED_ACKS {
                return Err(Error::Invalid("MaxDelayedAcks"));
            }
            out.push(d.max_delayed_acks);
            out.extend_from_slice(&d.delayed_ack_timeout_ms.to_le_bytes());
        }
        if let Some(a) = self.ack_of_acks {
            out.extend_from_slice(&a.to_le_bytes());
        }
        if let Some(d) = &self.data {
            out.extend_from_slice(&d.seq_num.to_le_bytes());
        }
        if let Some(v) = &self.ack_vec {
            if v.coded.len() > MAX_CODED_ACK_VECTOR {
                return Err(Error::TooLong("coded ACK vector"));
            }
            out.extend_from_slice(&v.base_seq_num.to_le_bytes());
            #[allow(clippy::cast_possible_truncation)] // at most 127
            let size = v.coded.len() as u8;
            match v.timestamp {
                Some((ts, gap)) => {
                    if ts > 0x00FF_FFFF {
                        return Err(Error::Invalid("acknowledgment vector time stamp"));
                    }
                    out.push(size | 0x80);
                    out.extend_from_slice(&ts.to_le_bytes()[..3]);
                    out.push(gap);
                }
                None => out.push(size),
            }
            out.extend_from_slice(&v.coded);
        }
        if let Some(d) = &self.data {
            out.extend_from_slice(&d.channel_seq_num.to_le_bytes());
            out.extend_from_slice(&d.data);
        }
        Ok(out)
    }

    /// Decode one layout. Octets after the last payload are an error unless the packet has a DATA
    /// payload (which takes the rest) or they are all zero (padding).
    ///
    /// # Errors
    /// [`Error::Truncated`] when a payload is cut short; [`Error::Invalid`] for no flags, ACK and
    /// ACKVEC together, or a non-zero tail; [`Error::Unsupported`] for a flag bit the text does not
    /// define.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Rd { buf, pos: 0 };
        let header = r.u16()?;
        let flags = header & 0x0FFF;
        let log_window_size = (header >> 12) as u8;
        if flags == 0 {
            return Err(Error::Invalid("packet without payload"));
        }
        if flags & !KNOWN_FLAGS != 0 {
            return Err(Error::Unsupported("RDP-UDP2 flag"));
        }
        if flags & FLAG_ACK != 0 && flags & FLAG_ACKVEC != 0 {
            return Err(Error::Invalid("ACK and ACKVEC together"));
        }
        let mut p = Self::new(log_window_size);
        if flags & FLAG_ACK != 0 {
            let seq_num = r.u16()?;
            let ts = r.take(3)?;
            let received_ts = u32::from_le_bytes([ts[0], ts[1], ts[2], 0]);
            let send_ack_time_gap = r.u8()?;
            let nib = r.u8()?;
            let n = usize::from(nib & 0x0F);
            p.ack = Some(Ack {
                seq_num,
                received_ts,
                send_ack_time_gap,
                delay_ack_time_scale: nib >> 4,
                delay_ack_time_additions: r.take(n)?.to_vec(),
            });
        }
        if flags & FLAG_OVERHEADSIZE != 0 {
            p.overhead_size = Some(r.u8()?);
        }
        if flags & FLAG_DELAYACKINFO != 0 {
            let max = r.u8()?;
            if max > MAX_DELAYED_ACKS {
                return Err(Error::Invalid("MaxDelayedAcks"));
            }
            p.delay_ack_info = Some(DelayAckInfo {
                max_delayed_acks: max,
                delayed_ack_timeout_ms: r.u16()?,
            });
        }
        if flags & FLAG_AOA != 0 {
            p.ack_of_acks = Some(r.u16()?);
        }
        let mut data_seq = None;
        if flags & FLAG_DATA != 0 {
            data_seq = Some(r.u16()?);
        }
        if flags & FLAG_ACKVEC != 0 {
            let base_seq_num = r.u16()?;
            let b = r.u8()?;
            let size = usize::from(b & 0x7F);
            let timestamp = if b & 0x80 != 0 {
                let ts = r.take(3)?;
                let gap = r.u8()?;
                Some((u32::from_le_bytes([ts[0], ts[1], ts[2], 0]), gap))
            } else {
                None
            };
            p.ack_vec = Some(AckVec {
                base_seq_num,
                timestamp,
                coded: r.take(size)?.to_vec(),
            });
        }
        if let Some(seq_num) = data_seq {
            let channel_seq_num = r.u16()?;
            p.data = Some(DataPayload {
                seq_num,
                channel_seq_num,
                data: r.rest().to_vec(),
            });
        } else if r.rest().iter().any(|&b| b != 0) {
            return Err(Error::Invalid("octets after the last payload"));
        }
        Ok(p)
    }
}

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
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
}

// ---------------------------------------------------------------------------------------------
// The coded acknowledgment vector
// ---------------------------------------------------------------------------------------------

/// Expand a coded acknowledgment vector into one flag per sequence number from the base, `true` for
/// received (2.2.1.2.6): a byte with the top bit clear is a state map of the next seven numbers,
/// lowest first; a byte with the top bit set is a run whose state is bit 6 and whose length is the
/// low six bits.
#[must_use]
pub fn decode_ack_vector_states(coded: &[u8]) -> Vec<bool> {
    let mut out = Vec::new();
    for &b in coded {
        if b & 0x80 == 0 {
            for i in 0..7 {
                out.push(b >> i & 1 == 1);
            }
        } else {
            let state = b & 0x40 != 0;
            for _ in 0..(b & 0x3F) {
                out.push(state);
            }
        }
    }
    out
}

/// Code `states` (one flag per sequence number from the base) into at most `max_bytes` octets, and
/// say how many states they cover. A run of seven or more of one state becomes a run byte (up to
/// 63), anything else a state map; the last state map is padded with "not received".
#[must_use]
pub fn encode_ack_vector_states(states: &[bool], max_bytes: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < states.len() && out.len() < max_bytes {
        let s = states[pos];
        let run = states[pos..].iter().take_while(|&&x| x == s).count();
        if run >= 7 {
            let n = run.min(63);
            #[allow(clippy::cast_possible_truncation)] // at most 63
            out.push(0x80 | (u8::from(s) << 6) | n as u8);
            pos += n;
        } else {
            let mut b = 0u8;
            for i in 0..7 {
                if states.get(pos + i).copied().unwrap_or(false) {
                    b |= 1 << i;
                }
            }
            out.push(b);
            pos += 7;
        }
    }
    (out, pos.min(states.len()))
}

// ---------------------------------------------------------------------------------------------
// The PacketPrefixByte
// ---------------------------------------------------------------------------------------------

/// What the `Short_Packet_Length` field carries for a packet longer than seven octets. The text
/// (2.2.1.3, 3.1.1.1.5) says 7; its two examples (3.1.1.1.5.1 and 4.4.5) show 0. A receiver accepts
/// both ([`from_wire`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongLength {
    /// 7, as the text says.
    Seven,
    /// 0, as the examples show.
    Zero,
}

/// Put the `PacketPrefixByte` in front of `layout` and swap it with the eighth octet
/// (3.1.1.1.5.1). A layout under seven octets is padded to seven and its length goes in
/// `Short_Packet_Length`. `dummy` sets `Packet_Type_Index` to 8.
#[must_use]
pub fn to_wire(layout: &[u8], dummy: bool, long: LongLength) -> Vec<u8> {
    let (spl, pad) = if layout.len() < 7 {
        #[allow(clippy::cast_possible_truncation)] // below 7
        (layout.len() as u8, 7 - layout.len())
    } else {
        (
            match long {
                LongLength::Seven => 7,
                LongLength::Zero => 0,
            },
            0,
        )
    };
    let prefix = (u8::from(dummy) << 4) | (spl << 5);
    let mut out = Vec::with_capacity(1 + layout.len() + pad);
    out.push(prefix);
    out.extend_from_slice(layout);
    out.resize(out.len() + pad, 0);
    out.swap(0, 7);
    out
}

/// Undo [`to_wire`] (3.1.1.1.5.2): swap the first and eighth octets, read the prefix, drop the
/// padding of a short packet. Returns the layout and whether the packet is a dummy.
///
/// # Errors
/// [`Error::Truncated`] for a payload of seven octets or fewer; [`Error::Invalid`] for the reserved
/// bit set, a `Packet_Type_Index` other than 0 and 8, or a short length inconsistent with the size.
pub fn from_wire(wire: &[u8]) -> Result<(Vec<u8>, bool), Error> {
    if wire.len() <= 7 {
        return Err(Error::Truncated);
    }
    let mut w = wire.to_vec();
    w.swap(0, 7);
    let prefix = w[0];
    if prefix & 1 != 0 {
        return Err(Error::Invalid("PacketPrefixByte reserved bit"));
    }
    let dummy = match (prefix >> 1) & 0x0F {
        0 => false,
        8 => true,
        _ => return Err(Error::Invalid("Packet_Type_Index")),
    };
    let spl = usize::from(prefix >> 5);
    w.remove(0);
    if spl != 0 && spl != 7 {
        if w.len() != 7 || spl < 2 {
            return Err(Error::Invalid("Short_Packet_Length"));
        }
        w.truncate(spl);
    }
    Ok((w, dummy))
}

// ---------------------------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------------------------

/// Bounds and timers. Values the text or its product notes give are marked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Octets queued and not yet sent.
    pub send_queue_bytes: usize,
    /// Quiet time before a keepalive: 4 s is the product behavior (6, notes 2 and 3); the text asks
    /// for at most 16 s (3.1.1.3).
    pub keepalive_us: u64,
    /// Silence after which the peer is gone: 16 s (3.1.1.3).
    pub dead_us: u64,
    /// Out-of-order packets the reliability controller buffers.
    pub reorder_buffer: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            send_queue_bytes: 1 << 20,
            keepalive_us: 4_000_000,
            dead_us: 16_000_000,
            reorder_buffer: 1024,
        }
    }
}

/// How to start a [`Connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// log2 of the receive window this end announces, in packets (at most 15).
    pub log_window_size: u8,
    /// The negotiated MTU of the datagrams this end sends and accepts (from
    /// [`crate::udp::Negotiated`]).
    pub mtu: u16,
    /// The first sequence number this end sends. The text does not say where it starts; both
    /// ends default to 0.
    pub initial_seq: u64,
    /// The first sequence number the peer sends (unverified default 0).
    pub peer_initial_seq: u64,
    /// The first channel sequence number. Windows skips 0 (6, note 1); this crate starts at 1 and
    /// skips every number whose low 16 bits are 0. Unverified.
    pub first_channel_seq: u64,
    /// `LongLength` the sender writes.
    pub long_length: LongLength,
    /// Bounds and timers.
    pub limits: Limits,
    /// Limit the packets in flight by the delay-based window of [`crate::udp2cc`] as well as by
    /// the peer's window. Off by default: the controller's constants are this crate's choices and
    /// no peer has confirmed them (`docs/notes/udp.md`).
    pub congestion_control: bool,
}

impl Config {
    /// Defaults for a connection whose datagram size is `mtu`: a window of 2^10 packets.
    #[must_use]
    pub fn new(mtu: u16) -> Self {
        Self {
            log_window_size: 10,
            mtu,
            initial_seq: 0,
            peer_initial_seq: 0,
            first_channel_seq: 1,
            long_length: LongLength::Seven,
            limits: Limits::default(),
            congestion_control: false,
        }
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// The caller closed it.
    User,
    /// Nothing was received for the dead interval (3.1.1.3).
    KeepaliveTimeout,
}

/// What a [`Connection`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// One payload for the layer above, in channel sequence order.
    Data(Vec<u8>),
    /// The connection ended.
    Closed(CloseReason),
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Packets accepted from the network.
    pub received: u64,
    /// Packets produced.
    pub sent: u64,
    /// Data packets resent under a new sequence number.
    pub resent: u64,
    /// Packets dropped for lying outside the receive window.
    pub out_of_window: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeState {
    Pending,
    Received,
    Lost,
}

struct Node {
    state: NodeState,
    sent_us: u64,
    /// `(channel_seq low 16, data)`; `None` for a dummy packet, which is never resent.
    body: Option<(u16, Vec<u8>)>,
}

#[allow(clippy::struct_excessive_bools)] // independent protocol flags
/// An RDP-UDP2 endpoint. See the module documentation for the calling pattern: feed datagrams to
/// [`Connection::handle_datagram`], drain [`Connection::poll_transmit`] and
/// [`Connection::poll_event`], and call [`Connection::handle_timeout`] at
/// [`Connection::next_timeout`].
pub struct Connection {
    cfg: Config,
    closed: bool,
    // sender window (3.1.1.2.1)
    snd_lower: u64,
    snd_nodes: VecDeque<Node>,
    peer_log_window: u8,
    queue: VecDeque<(u16, Vec<u8>)>,
    queue_bytes: usize,
    next_chan: u64,
    resend: VecDeque<(u16, Vec<u8>)>,
    aoa: Option<u64>,
    srtt_us: Option<u64>,
    cc: Option<Controller>,
    // receiver window (3.1.1.2.2) and reliability controller (3.1.1.2.4.2)
    rx_next: u64,
    rx_high: Option<u64>,
    rx_states: VecDeque<bool>,
    rx_any: bool,
    last_recv_us: u64,
    pending_acks: Vec<u64>,
    ack_deadline: Option<u64>,
    ack_flush: bool,
    ackvec_due: bool,
    /// `rx_next` as of the last ACK payload sent: what the sender already knows is cumulative.
    acked_next: u64,
    took_ack: bool,
    took_vec: bool,
    chan_next: u64,
    reorder: BTreeMap<u64, Vec<u8>>,
    // peer parameters and local announcements
    delay_info_rx: DelayAckInfo,
    delay_info_tx: Option<DelayAckInfo>,
    overhead_tx: Option<u8>,
    overhead_rx: Option<u8>,
    // misc
    last_tx_us: u64,
    last_rx_us: u64,
    started: bool,
    events: VecDeque<Event>,
    stats: Stats,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection")
            .field("closed", &self.closed)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn next_channel(c: u64) -> u64 {
    let n = c.wrapping_add(1);
    if n.trailing_zeros() >= 16 {
        n.wrapping_add(1)
    } else {
        n
    }
}

impl Connection {
    /// Start an endpoint.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `log_window_size` above 15 or an MTU below 64.
    pub fn new(cfg: Config) -> Result<Self, Error> {
        if cfg.log_window_size > MAX_LOG_WINDOW {
            return Err(Error::Invalid("LogWindowSize"));
        }
        if cfg.mtu < 64 {
            return Err(Error::Invalid("MTU"));
        }
        let first_chan = if cfg.first_channel_seq.trailing_zeros() >= 16 {
            cfg.first_channel_seq + 1
        } else {
            cfg.first_channel_seq
        };
        Ok(Self {
            closed: false,
            snd_lower: cfg.initial_seq,
            snd_nodes: VecDeque::new(),
            peer_log_window: cfg.log_window_size,
            queue: VecDeque::new(),
            queue_bytes: 0,
            next_chan: first_chan,
            resend: VecDeque::new(),
            aoa: None,
            srtt_us: None,
            cc: cfg.congestion_control.then(Controller::new),
            rx_next: cfg.peer_initial_seq,
            rx_high: None,
            rx_states: VecDeque::new(),
            rx_any: false,
            last_recv_us: 0,
            pending_acks: Vec::new(),
            ack_deadline: None,
            ack_flush: false,
            ackvec_due: false,
            acked_next: cfg.peer_initial_seq,
            took_ack: false,
            took_vec: false,
            chan_next: first_chan,
            reorder: BTreeMap::new(),
            delay_info_rx: DelayAckInfo {
                max_delayed_acks: 8,
                delayed_ack_timeout_ms: 0,
            },
            delay_info_tx: None,
            overhead_tx: None,
            overhead_rx: None,
            last_tx_us: 0,
            last_rx_us: 0,
            started: false,
            events: VecDeque::new(),
            stats: Stats::default(),
            cfg,
        })
    }

    /// The congestion window in packets, when [`Config::congestion_control`] is on.
    #[must_use]
    pub fn congestion_window(&self) -> Option<u32> {
        self.cc.as_ref().map(Controller::window)
    }

    /// Packets sent and neither acknowledged nor declared lost.
    fn pending_count(&self) -> u32 {
        let n = self
            .snd_nodes
            .iter()
            .filter(|n| n.state == NodeState::Pending)
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Whether the connection has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The largest data one [`Connection::send`] takes: the MTU less what a data packet keeps in
    /// reserve for the optional payloads.
    #[must_use]
    pub fn max_data_len(&self) -> usize {
        usize::from(self.cfg.mtu).saturating_sub(DATA_RESERVE)
    }

    /// The `OverheadSize` the peer last announced (2.2.1.2.2).
    #[must_use]
    pub fn peer_overhead_size(&self) -> Option<u8> {
        self.overhead_rx
    }

    /// The `DelayAckInfo` in force for this end's acknowledgments: the peer's last, or the defaults
    /// of 3.1.5.2 (8 acknowledgments; the timeout is then half the round trip, shown as 0 here).
    #[must_use]
    pub fn delay_ack_info(&self) -> DelayAckInfo {
        self.delay_info_rx
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// End the connection; later datagrams are ignored.
    pub fn close(&mut self) {
        self.close_with(CloseReason::User);
    }

    fn close_with(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
            self.queue.clear();
            self.queue_bytes = 0;
            self.snd_nodes.clear();
            self.resend.clear();
            self.reorder.clear();
            self.events.push_back(Event::Closed(reason));
        }
    }

    /// Tell the peer, with the next packet, how much and how long it may delay acknowledgments
    /// (3.1.5.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] for `max_delayed_acks` above 15.
    pub fn set_delay_ack_info(&mut self, info: DelayAckInfo) -> Result<(), Error> {
        if info.max_delayed_acks > MAX_DELAYED_ACKS {
            return Err(Error::Invalid("MaxDelayedAcks"));
        }
        self.delay_info_tx = Some(info);
        Ok(())
    }

    /// Tell the peer, with the next packet, the extra header octets below this layer (3.1.5.1).
    pub fn set_overhead_size(&mut self, size: u8) {
        self.overhead_tx = Some(size);
    }

    /// Queue data. The channel sequence number is assigned here (3.1.1.2.4.1).
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than [`Connection::max_data_len`] octets or a full queue;
    /// [`Error::Invalid`] after the connection ended or for no data.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Invalid("connection closed"));
        }
        if data.is_empty() {
            return Err(Error::Invalid("empty data"));
        }
        if data.len() > self.max_data_len() {
            return Err(Error::TooLong("RDP-UDP2 data"));
        }
        if self.queue_bytes.saturating_add(data.len()) > self.cfg.limits.send_queue_bytes {
            return Err(Error::TooLong("send queue"));
        }
        let chan = self.next_chan;
        self.next_chan = next_channel(chan);
        #[allow(clippy::cast_possible_truncation)] // the low 16 bits go on the wire
        self.queue.push_back((chan as u16, data.to_vec()));
        self.queue_bytes += data.len();
        Ok(())
    }

    fn loss_timeout_us(&self) -> u64 {
        match self.srtt_us {
            None => INITIAL_LOSS_TIMEOUT_US,
            Some(r) => (r.saturating_mul(2).max(MIN_LOSS_TIMEOUT_US)).saturating_add(
                u64::from(self.delay_info_tx.map_or(0, |d| d.delayed_ack_timeout_ms)) * 1000,
            ),
        }
    }

    fn ack_delay_us(&self) -> u64 {
        let t = u64::from(self.delay_info_rx.delayed_ack_timeout_ms) * 1000;
        if t > 0 {
            t
        } else {
            self.srtt_us.map_or(FALLBACK_ACK_DELAY_US, |r| r / 2)
        }
    }

    /// The time at which [`Connection::handle_timeout`] next has work.
    #[must_use]
    pub fn next_timeout(&self) -> Option<u64> {
        if self.closed {
            return None;
        }
        let mut t = self
            .last_rx_us
            .saturating_add(self.cfg.limits.dead_us)
            .min(self.last_tx_us.saturating_add(self.cfg.limits.keepalive_us));
        if let Some(d) = self.ack_deadline {
            t = t.min(d);
        }
        let lt = self.loss_timeout_us();
        for n in &self.snd_nodes {
            if n.state == NodeState::Pending {
                t = t.min(n.sent_us.saturating_add(lt));
            }
        }
        Some(t)
    }

    /// Run the timers: the delayed acknowledgment, packet-loss time-outs, the dead interval.
    pub fn handle_timeout(&mut self, now_us: u64) {
        if self.closed {
            return;
        }
        if !self.started {
            self.started = true;
            self.last_rx_us = now_us;
            self.last_tx_us = now_us;
        }
        if now_us.saturating_sub(self.last_rx_us) >= self.cfg.limits.dead_us {
            self.close_with(CloseReason::KeepaliveTimeout);
            return;
        }
        if let Some(d) = self.ack_deadline {
            if now_us >= d {
                self.ack_flush = true;
                self.ack_deadline = None;
            }
        }
        let lt = self.loss_timeout_us();
        let mut newest_lost: Option<usize> = None;
        for (i, n) in self.snd_nodes.iter().enumerate() {
            if n.state == NodeState::Pending && now_us.saturating_sub(n.sent_us) >= lt {
                newest_lost = Some(i);
            }
        }
        if let Some(i) = newest_lost {
            // 3.1.1.2.3: every Pending packet below one declared lost is lost too.
            let before = self.pending_count();
            let mut lost = 0u32;
            for n in self.snd_nodes.iter_mut().take(i + 1) {
                if n.state == NodeState::Pending {
                    n.state = NodeState::Lost;
                    lost += 1;
                }
            }
            if let Some(c) = self.cc.as_mut() {
                if lost >= before {
                    c.on_blackout(now_us);
                } else {
                    c.on_loss(now_us, lost);
                }
            }
            self.advance_sender();
        }
    }

    /// Hand a datagram from the network to the endpoint.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] for a malformed or oversize datagram, or one the
    /// receive window excludes outright; the connection goes on.
    pub fn handle_datagram(&mut self, now_us: u64, wire: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        self.handle_timeout(now_us);
        if self.closed {
            return Ok(());
        }
        if wire.len() > usize::from(self.cfg.mtu) {
            return Err(Error::Invalid("datagram larger than the MTU"));
        }
        let (layout, dummy) = from_wire(wire)?;
        let pkt = Packet::decode(&layout)?;
        self.stats.received += 1;
        self.last_rx_us = now_us;
        self.peer_log_window = pkt.log_window_size;
        if let Some(o) = pkt.overhead_size {
            self.overhead_rx = Some(o);
        }
        if let Some(d) = pkt.delay_ack_info {
            self.delay_info_rx = d;
        }
        if let Some(a) = pkt.ack_of_acks {
            let full = expand_seq16(a, self.rx_high.unwrap_or(self.rx_next));
            self.on_ack_of_acks(full);
        }
        if let Some(a) = &pkt.ack {
            self.on_ack(now_us, a);
        }
        if let Some(v) = &pkt.ack_vec {
            self.on_ack_vec(now_us, v);
        }
        if let Some(d) = pkt.data {
            self.on_data(now_us, &d, dummy)?;
        }
        Ok(())
    }

    // ----- sender side ----------------------------------------------------------------------

    fn node_index(&self, seq: u64) -> Option<usize> {
        let i = usize::try_from(seq.checked_sub(self.snd_lower)?).ok()?;
        (i < self.snd_nodes.len()).then_some(i)
    }

    fn on_ack(&mut self, now: u64, a: &Ack) {
        let seq = expand_seq16(a.seq_num, self.snd_lower + self.snd_nodes.len() as u64);
        if seq < self.snd_lower {
            return;
        }
        // beyond what was sent: invalid (5.1)
        let Some(top) = self.node_index(seq) else {
            return;
        };
        let mut sample = None;
        let in_flight = if self.cc.is_some() {
            self.pending_count()
        } else {
            0
        };
        let mut acked = 0u32;
        for (i, n) in self.snd_nodes.iter_mut().enumerate().take(top + 1) {
            if n.state == NodeState::Pending {
                n.state = NodeState::Received;
                acked += 1;
                if i == top && a.send_ack_time_gap < ACK_VEC_GAP_INVALID {
                    let gap = u64::from(a.send_ack_time_gap) * 1000;
                    sample = Some(now.saturating_sub(n.sent_us).saturating_sub(gap));
                }
            }
        }
        self.note_rtt(sample);
        if let Some(c) = self.cc.as_mut() {
            c.on_ack(now, acked, in_flight, sample);
        }
        if let Some(w) = self.aoa {
            if seq >= w {
                self.aoa = None;
            }
        }
        self.advance_sender();
    }

    fn on_ack_vec(&mut self, now: u64, v: &AckVec) {
        let base = expand_seq16(v.base_seq_num, self.snd_lower);
        let states = decode_ack_vector_states(&v.coded);
        let mut highest: Option<u64> = None;
        let mut sample = None;
        let in_flight = if self.cc.is_some() {
            self.pending_count()
        } else {
            0
        };
        let mut acked = 0u32;
        for (i, &got) in states.iter().enumerate() {
            let seq = base + i as u64;
            if !got {
                continue;
            }
            let Some(idx) = self.node_index(seq) else {
                continue;
            };
            let n = &mut self.snd_nodes[idx];
            if n.state == NodeState::Pending {
                n.state = NodeState::Received;
                acked += 1;
            }
            if n.state == NodeState::Received && highest.is_none_or(|h| seq > h) {
                highest = Some(seq);
                if let Some((_, gap)) = v.timestamp {
                    if gap < ACK_VEC_GAP_INVALID {
                        sample = Some(
                            now.saturating_sub(n.sent_us)
                                .saturating_sub(u64::from(gap) * 1000),
                        );
                    }
                }
            }
        }
        self.note_rtt(sample);
        if let Some(c) = self.cc.as_mut() {
            c.on_ack(now, acked, in_flight, sample);
        }
        if let Some(h) = highest {
            // 3.1.1.2.3: a Pending packet well below the highest Received one is lost, and so is
            // every Pending packet below it.
            let mut cut = None;
            for (i, n) in self.snd_nodes.iter().enumerate() {
                let seq = self.snd_lower + i as u64;
                if n.state == NodeState::Pending && seq + REORDER_THRESHOLD <= h {
                    cut = Some(i);
                }
            }
            if let Some(i) = cut {
                let mut lost = 0u32;
                for n in self.snd_nodes.iter_mut().take(i + 1) {
                    if n.state == NodeState::Pending {
                        n.state = NodeState::Lost;
                        lost += 1;
                    }
                }
                if let Some(c) = self.cc.as_mut() {
                    c.on_loss(now, lost);
                }
            }
        }
        if let Some(w) = self.aoa {
            if base > w {
                self.aoa = None;
            }
        }
        self.advance_sender();
    }

    fn note_rtt(&mut self, sample: Option<u64>) {
        if let Some(s) = sample {
            self.srtt_us = Some(match self.srtt_us {
                None => s,
                Some(old) => (old * 7 + s) / 8,
            });
        }
    }

    /// Move the lower bound over finished nodes (3.1.1.2.1): Received ones are discarded, Lost ones
    /// go to the reliability controller for resending, and a loss makes an `AckOfAcks` due.
    fn advance_sender(&mut self) {
        let mut lost = false;
        while let Some(n) = self.snd_nodes.front() {
            if n.state == NodeState::Pending {
                break;
            }
            let Some(n) = self.snd_nodes.pop_front() else {
                break;
            };
            self.snd_lower += 1;
            if n.state == NodeState::Lost {
                lost = true;
                if let Some(b) = n.body {
                    self.resend.push_back(b);
                }
            }
        }
        if lost {
            self.aoa = Some(self.snd_lower);
        }
    }

    // ----- receiver side --------------------------------------------------------------------

    fn on_ack_of_acks(&mut self, seq: u64) {
        // The sender no longer waits for anything below `seq` (2.2.1.2.4).
        while self.rx_next < seq {
            self.rx_states.pop_front();
            self.rx_next += 1;
        }
        if self.rx_high.is_some_and(|h| h < self.rx_next) {
            self.rx_high = None;
            self.rx_states.clear();
        }
        if self.rx_high.is_none() {
            self.ackvec_due = false;
        }
    }

    fn window(&self) -> u64 {
        1u64 << self.cfg.log_window_size
    }

    fn on_data(&mut self, now: u64, d: &DataPayload, dummy: bool) -> Result<(), Error> {
        let seq = expand_seq16(d.seq_num, self.rx_high.unwrap_or(self.rx_next));
        if seq < self.rx_next {
            // already acknowledged: say so again (the ACK may have been lost)
            self.ack_flush = true;
            return Ok(());
        }
        let off = seq - self.rx_next;
        if off >= self.window() {
            self.stats.out_of_window += 1;
            return Err(Error::Invalid("sequence number outside the receive window"));
        }
        let off = usize::try_from(off).map_err(|_| Error::Invalid("sequence number"))?;
        while self.rx_states.len() <= off {
            self.rx_states.push_back(false);
        }
        if self.rx_states[off] {
            self.ack_flush = true;
            return Ok(());
        }
        self.rx_states[off] = true;
        self.rx_any = true;
        self.last_recv_us = now;
        if self.rx_high.is_none_or(|h| seq > h) {
            self.rx_high = Some(seq);
        }
        if !dummy {
            self.on_channel(d.channel_seq_num, &d.data);
        }
        let was_front = off == 0;
        while self.rx_states.front() == Some(&true) {
            self.rx_states.pop_front();
            self.rx_next += 1;
        }
        let gap = self.rx_high.is_some_and(|h| h >= self.rx_next);
        if !was_front || gap {
            // a hole, or one just filled: acknowledge at once (4.2.1, 4.3.4)
            self.pending_acks.clear();
            self.ack_flush = true;
            self.ack_deadline = None;
            if gap {
                self.ackvec_due = true;
            } else {
                self.ackvec_due = false;
                self.rx_high = None;
            }
        } else {
            self.pending_acks.push(now);
            if self.pending_acks.len() >= usize::from(self.delay_info_rx.max_delayed_acks).max(1) {
                self.ack_flush = true;
                self.ack_deadline = None;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now.saturating_add(self.ack_delay_us()));
            }
            if self.rx_states.is_empty() {
                self.rx_high = None;
            }
        }
        Ok(())
    }

    fn on_channel(&mut self, low: u16, data: &[u8]) {
        // 3.1.1.2.4.2: pass up in channel sequence order, buffer what comes early.
        let chan = expand_seq16(low, self.chan_next);
        if chan < self.chan_next {
            return; // a resent packet whose original arrived after all
        }
        if chan > self.chan_next && self.reorder.len() >= self.cfg.limits.reorder_buffer {
            return;
        }
        self.reorder.entry(chan).or_insert_with(|| data.to_vec());
        while let Some(d) = self.reorder.remove(&self.chan_next) {
            self.events.push_back(Event::Data(d));
            self.chan_next = next_channel(self.chan_next);
        }
    }

    // ----- transmitting ---------------------------------------------------------------------

    fn build_ack(&mut self, now: u64) -> Option<Ack> {
        if !self.rx_any {
            return None;
        }
        let seq = self.rx_next.checked_sub(1)?;
        if seq < self.cfg.peer_initial_seq && self.rx_next == self.cfg.peer_initial_seq {
            return None;
        }
        let mut times: Vec<u64> = core::mem::take(&mut self.pending_acks);
        if times.is_empty() {
            times.push(self.last_recv_us);
        }
        let times = if times.len() > 16 {
            times.split_off(times.len() - 16)
        } else {
            times
        };
        let last = *times.last()?;
        #[allow(clippy::cast_possible_truncation)] // the wire carries the low 16 bits
        Ack::from_receive_times(seq as u16, &times, now.max(last)).ok()
    }

    fn build_ack_vec(&self, now: u64) -> Option<AckVec> {
        let high = self.rx_high?;
        if high < self.rx_next {
            return None;
        }
        let states: Vec<bool> = self.rx_states.iter().copied().collect();
        let (coded, covered) = encode_ack_vector_states(&states, MAX_CODED_ACK_VECTOR);
        let _ = covered; // one vector per packet; the rest follows on the next acknowledgment
        let gap = (now.saturating_sub(self.last_recv_us) / 1000).min(254);
        #[allow(clippy::cast_possible_truncation)]
        let ts = ((self.last_recv_us / 4) & 0x00FF_FFFF) as u32;
        #[allow(clippy::cast_possible_truncation)]
        Some(AckVec {
            base_seq_num: self.rx_next as u16,
            timestamp: Some((ts, gap as u8)),
            coded,
        })
    }

    fn emit(&mut self, now: u64, mut p: Packet, dummy: bool, ack_first: bool) -> Option<Vec<u8>> {
        // Optional payloads that are due ride along if they fit.
        let mtu = usize::from(self.cfg.mtu);
        let mut ack_taken = false;
        let mut vec_taken = false;
        if p.ack.is_none() && p.ack_vec.is_none() {
            if self.ackvec_due && !ack_first {
                if let Some(v) = self.build_ack_vec(now) {
                    p.ack_vec = Some(v);
                    vec_taken = true;
                }
            } else if self.ack_flush || ack_first || !self.pending_acks.is_empty() {
                if let Some(a) = self.build_ack(now) {
                    p.ack = Some(a);
                    ack_taken = true;
                }
            }
        }
        if p.ack_of_acks.is_none() {
            if let Some(a) = self.aoa {
                #[allow(clippy::cast_possible_truncation)]
                {
                    p.ack_of_acks = Some(a as u16);
                }
            }
        }
        let mut overhead = false;
        let mut delay = false;
        if let Some(o) = self.overhead_tx {
            p.overhead_size = Some(o);
            overhead = true;
        }
        if let Some(d) = self.delay_info_tx {
            p.delay_ack_info = Some(d);
            delay = true;
        }
        // 1 octet for the prefix
        if p.encoded_len() + 1 > mtu && delay {
            p.delay_ack_info = None;
            delay = false;
        }
        if p.encoded_len() + 1 > mtu && overhead {
            p.overhead_size = None;
            overhead = false;
        }
        if p.encoded_len() + 1 > mtu && vec_taken {
            p.ack_vec = None;
            vec_taken = false;
        }
        if p.encoded_len() + 1 > mtu && ack_taken {
            p.ack = None;
            ack_taken = false;
        }
        let layout = p.encode().ok()?;
        if layout.len() + 1 > mtu {
            return None;
        }
        self.took_ack = ack_taken;
        self.took_vec = vec_taken;
        if ack_taken {
            self.ack_flush = false;
            self.ack_deadline = None;
            self.acked_next = self.rx_next;
        }
        if vec_taken {
            self.ack_flush = false;
            self.ackvec_due = false;
            self.ack_deadline = None;
            self.pending_acks.clear();
        }
        if overhead {
            self.overhead_tx = None;
        }
        if delay {
            self.delay_info_tx = None;
        }
        self.last_tx_us = now;
        self.stats.sent += 1;
        Some(to_wire(&layout, dummy, self.cfg.long_length))
    }

    fn can_send_data(&self) -> bool {
        (self.snd_nodes.len() as u64) < (1u64 << self.peer_log_window)
            && self
                .cc
                .as_ref()
                .is_none_or(|c| c.can_send(self.pending_count()))
    }

    fn data_packet(&mut self, now: u64, chan: u16, data: Vec<u8>, keep: bool) -> Option<Vec<u8>> {
        let seq = self.snd_lower + self.snd_nodes.len() as u64;
        let mut p = Packet::new(self.cfg.log_window_size);
        #[allow(clippy::cast_possible_truncation)] // low 16 bits
        {
            p.data = Some(DataPayload {
                seq_num: seq as u16,
                channel_seq_num: chan,
                data: data.clone(),
            });
        }
        let wire = self.emit(now, p, !keep, false)?;
        self.snd_nodes.push_back(Node {
            state: NodeState::Pending,
            sent_us: now,
            body: keep.then_some((chan, data)),
        });
        Some(wire)
    }

    /// Send a dummy packet of `len` octets of data (3.1.1.1.5): it is acknowledged like any packet
    /// but never resent and its content is ignored by the layer above. Useful as a keepalive when
    /// nothing has been received yet.
    ///
    /// # Errors
    /// [`Error::TooLong`] for `len` above [`Connection::max_data_len`]; [`Error::Invalid`] after the
    /// connection ended or when the window is full.
    pub fn send_dummy(&mut self, now_us: u64, len: usize) -> Result<Vec<u8>, Error> {
        if self.closed {
            return Err(Error::Invalid("connection closed"));
        }
        if len > self.max_data_len() {
            return Err(Error::TooLong("dummy packet"));
        }
        if !self.can_send_data() {
            return Err(Error::Invalid("send window full"));
        }
        self.data_packet(now_us, 0, alloc::vec![0; len], false)
            .ok_or(Error::Invalid("packet does not fit the MTU"))
    }

    /// The next datagram to send, if any. Call until `None` after every
    /// [`Connection::handle_datagram`], [`Connection::handle_timeout`] and [`Connection::send`].
    pub fn poll_transmit(&mut self, now_us: u64) -> Option<Vec<u8>> {
        self.handle_timeout(now_us);
        if self.closed {
            return None;
        }
        // A gap or an overdue acknowledgment goes first (4.2.1): it feeds the peer's loss detection.
        if self.ackvec_due || self.ack_flush {
            // The cumulative acknowledgment goes before a vector (4.2.1 step 5).
            let ack_first = self.ackvec_due && self.rx_any && self.rx_next > self.acked_next;
            let carry_data = !ack_first
                && self.can_send_data()
                && (!self.resend.is_empty() || !self.queue.is_empty());
            if !carry_data {
                let p = Packet::new(self.cfg.log_window_size);
                return self.emit_ack_only(now_us, p, ack_first);
            }
        }
        if self.can_send_data() {
            if let Some((chan, data)) = self.resend.pop_front() {
                self.stats.resent += 1;
                return self.data_packet(now_us, chan, data, true);
            }
            if let Some((chan, data)) = self.queue.pop_front() {
                self.queue_bytes = self.queue_bytes.saturating_sub(data.len());
                return self.data_packet(now_us, chan, data, true);
            }
        }
        if self.aoa.is_some() && self.last_tx_us < now_us.saturating_sub(self.loss_timeout_us() / 4)
        {
            let p = Packet::new(self.cfg.log_window_size);
            return self.emit_ack_only(now_us, p, false);
        }
        if now_us.saturating_sub(self.last_tx_us) >= self.cfg.limits.keepalive_us {
            // 3.1.1.3: acknowledge the last datagram again; with none received, a dummy packet.
            if self.rx_any {
                self.ack_flush = true;
                let p = Packet::new(self.cfg.log_window_size);
                return self.emit_ack_only(now_us, p, false);
            }
            if self.can_send_data() {
                return self.data_packet(now_us, 0, Vec::new(), false);
            }
        }
        None
    }

    fn emit_ack_only(&mut self, now: u64, p: Packet, ack_first: bool) -> Option<Vec<u8>> {
        // An empty packet is invalid: an acknowledgment must be in it. If neither the ACK nor the
        // vector can be built there is nothing to send.
        let wire = self.emit(now, p, false, ack_first);
        // The request is served, or cannot be (nothing received to acknowledge). A vector that
        // waited for the ACK before it stays due.
        self.ack_flush = false;
        let waited = ack_first && wire.is_some() && self.took_ack;
        if !waited {
            self.ackvec_due = false;
        }
        wire
    }
}
