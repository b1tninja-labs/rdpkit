//! Share Control Header, Share Data Header and the PDUs that carry the capability and input
//! layers: Demand Active, Confirm Active, Client Input Event and the connection finalization
//! Data PDUs (Synchronize, Control, Font List, Font Map), and the body of the Persistent Key List
//! PDU ([`PersistentKeyList`], 2.2.1.17.1).
//!
//! Layouts: MS-RDPBCGR 2.2.8.1.1.1.1 (`TS_SHARECONTROLHEADER`), 2.2.8.1.1.1.2
//! (`TS_SHAREDATAHEADER`), 2.2.1.13.1.1 (`TS_DEMAND_ACTIVE_PDU`), 2.2.1.13.2.1
//! (`TS_CONFIRM_ACTIVE_PDU`), 2.2.8.1.1.3.1 (`TS_INPUT_PDU_DATA`), 2.2.1.14.1, 2.2.1.15.1,
//! 2.2.1.18.1 and 2.2.1.22.1. All multi-octet fields are little-endian, as the annotated dumps in
//! 4.1.12 to 4.1.22 show.
//!
//! Every function here takes or returns the octets of one share PDU, starting at the share
//! control header: the TPKT, X.224, MCS and security headers are the caller's. The Client Info
//! PDU and the security header are not handled. Compressed Data PDUs are not decoded: a
//! nonzero `compressedType` or `compressedLength` is [`Error::Unsupported`]. A `totalLength` of
//! 0x8000 (a T.128 `FlowPDU`) is [`Error::Unsupported`]. See `docs/notes/share.md`.

use alloc::vec::Vec;

use crate::Error;
use crate::caps::{self, CapabilitySet, MAX_BITMAP_CELL_CACHES};
use crate::input::InputPduData;

/// Octets of the Share Control Header.
pub const SHARE_CONTROL_HEADER_LEN: usize = 6;
/// Octets of the Share Data Header, its Share Control Header included.
pub const SHARE_DATA_HEADER_LEN: usize = 18;

/// `TS_PROTOCOL_VERSION`: the value of the 12-bit `PDUVersion` subfield.
pub const TS_PROTOCOL_VERSION: u16 = 0x1;

/// `PDUTYPE_DEMANDACTIVEPDU` (2.2.8.1.1.1.1).
pub const PDUTYPE_DEMANDACTIVEPDU: u8 = 0x1;
/// `PDUTYPE_CONFIRMACTIVEPDU` (2.2.8.1.1.1.1).
pub const PDUTYPE_CONFIRMACTIVEPDU: u8 = 0x3;
/// `PDUTYPE_DEACTIVATEALLPDU` (2.2.8.1.1.1.1); not decoded here.
pub const PDUTYPE_DEACTIVATEALLPDU: u8 = 0x6;
/// `PDUTYPE_DATAPDU` (2.2.8.1.1.1.1).
pub const PDUTYPE_DATAPDU: u8 = 0x7;
/// `PDUTYPE_SERVER_REDIR_PKT` (2.2.8.1.1.1.1); not decoded here.
pub const PDUTYPE_SERVER_REDIR_PKT: u8 = 0xA;

/// `STREAM_UNDEFINED` (2.2.8.1.1.1.2).
pub const STREAM_UNDEFINED: u8 = 0x00;
/// `STREAM_LOW` (2.2.8.1.1.1.2).
pub const STREAM_LOW: u8 = 0x01;
/// `STREAM_MED` (2.2.8.1.1.1.2).
pub const STREAM_MED: u8 = 0x02;
/// `STREAM_HI` (2.2.8.1.1.1.2).
pub const STREAM_HI: u8 = 0x04;

/// `PDUTYPE2_CONTROL` (2.2.8.1.1.1.2).
pub const PDUTYPE2_CONTROL: u8 = 0x14;
/// `PDUTYPE2_INPUT` (2.2.8.1.1.1.2).
pub const PDUTYPE2_INPUT: u8 = 0x1C;
/// `PDUTYPE2_SYNCHRONIZE` (2.2.8.1.1.1.2).
pub const PDUTYPE2_SYNCHRONIZE: u8 = 0x1F;
/// `PDUTYPE2_FONTLIST` (2.2.8.1.1.1.2).
pub const PDUTYPE2_FONTLIST: u8 = 0x27;
/// `PDUTYPE2_FONTMAP` (2.2.8.1.1.1.2).
pub const PDUTYPE2_FONTMAP: u8 = 0x28;
/// `PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST` (2.2.1.17.1): the body is a [`PersistentKeyList`].
pub const PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST: u8 = 0x2B;

/// `PERSIST_PDU_FIRST` of `bBitMask` (2.2.1.17.1).
pub const PERSIST_PDU_FIRST: u8 = 0x01;
/// `PERSIST_PDU_LAST` of `bBitMask` (2.2.1.17.1).
pub const PERSIST_PDU_LAST: u8 = 0x02;
/// The most keys a Persistent Key List PDU SHOULD carry (2.2.1.17.1).
pub const PERSISTENT_KEYS_PER_PDU: usize = 169;
/// The most keys a sequence of Persistent Key List PDUs may announce, all caches together
/// (2.2.1.17.1).
pub const MAX_PERSISTENT_KEYS: usize = 262_144;

/// `SYNCMSGTYPE_SYNC` (2.2.1.14.1).
pub const SYNCMSGTYPE_SYNC: u16 = 0x0001;
/// `FONTLIST_FIRST` (2.2.1.18.1).
pub const FONTLIST_FIRST: u16 = 0x0001;
/// `FONTLIST_LAST` (2.2.1.18.1).
pub const FONTLIST_LAST: u16 = 0x0002;
/// `FONTMAP_FIRST` (2.2.1.22.1).
pub const FONTMAP_FIRST: u16 = 0x0001;
/// `FONTMAP_LAST` (2.2.1.22.1).
pub const FONTMAP_LAST: u16 = 0x0002;
/// The server channel ID, which the Confirm Active `originatorID` MUST carry (2.2.1.13.2.1).
pub const SERVER_CHANNEL_ID: u16 = 0x03EA;

const FLOW_PDU_TOTAL_LENGTH: u16 = 0x8000;
/// Octets counted by `uncompressedLength` beyond the body in the client dumps: `pduType2`,
/// `compressedType` and `compressedLength`.
const UNCOMPRESSED_OVERHEAD: usize = 4;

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
    fn done(&self, what: &'static str) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid(what))
        }
    }
}

/// The Share Control Header (`TS_SHARECONTROLHEADER`, 2.2.8.1.1.1.1).
///
/// On the wire `pduType` is one 16-bit field: the low four bits are the PDU type and the upper
/// twelve the `PDUVersion` (0x0013 is `TS_PROTOCOL_VERSION | PDUTYPE_CONFIRMACTIVEPDU`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareControlHeader {
    /// `totalLength`: the whole PDU, this header included.
    pub total_length: u16,
    /// The 4-bit `type` subfield of `pduType`.
    pub pdu_type: u8,
    /// The 12-bit `PDUVersion` subfield of `pduType`.
    pub pdu_version: u16,
    /// `pduSource`: the channel ID of the sender.
    pub pdu_source: u16,
}

impl ShareControlHeader {
    /// Append the header to `out`.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `pdu_type` does not fit 4 bits or `pdu_version` 12 bits.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.pdu_type > 0xF {
            return Err(Error::Invalid("share control pduType"));
        }
        if self.pdu_version > 0xFFF {
            return Err(Error::Invalid("share control PDUVersion"));
        }
        let pdu_type = (self.pdu_version << 4) | u16::from(self.pdu_type);
        out.extend_from_slice(&self.total_length.to_le_bytes());
        out.extend_from_slice(&pdu_type.to_le_bytes());
        out.extend_from_slice(&self.pdu_source.to_le_bytes());
        Ok(())
    }

    /// Decode the header from `buf`, which must be exactly one PDU, and return it with the
    /// octets after it.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than the header or than `totalLength`;
    /// [`Error::Unsupported`] for `totalLength` 0x8000 (a T.128 `FlowPDU`);
    /// [`Error::Invalid`] if `totalLength` is below the header size or below `buf.len()`.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut r = Reader(buf);
        let total_length = r.u16()?;
        if total_length == FLOW_PDU_TOTAL_LENGTH {
            return Err(Error::Unsupported("T.128 FlowPDU"));
        }
        let pdu_type = r.u16()?;
        let pdu_source = r.u16()?;
        let total = usize::from(total_length);
        if total < SHARE_CONTROL_HEADER_LEN {
            return Err(Error::Invalid("share control totalLength"));
        }
        if buf.len() < total {
            return Err(Error::Truncated);
        }
        if buf.len() > total {
            return Err(Error::Invalid("share control totalLength"));
        }
        let header = Self {
            total_length,
            pdu_type: u8::try_from(pdu_type & 0xF).map_err(|_| Error::Truncated)?,
            pdu_version: pdu_type >> 4,
            pdu_source,
        };
        Ok((header, r.0))
    }
}

/// Wrap `body` in a Share Control Header.
fn wrap(pdu_type: u8, pdu_source: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    let total_length = u16::try_from(SHARE_CONTROL_HEADER_LEN + body.len())
        .map_err(|_| Error::TooLong("share PDU"))?;
    let mut out = Vec::with_capacity(usize::from(total_length));
    ShareControlHeader {
        total_length,
        pdu_type,
        pdu_version: TS_PROTOCOL_VERSION,
        pdu_source,
    }
    .encode_into(&mut out)?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Decode the control header and require `pdu_type` and the protocol version.
fn unwrap(buf: &[u8], pdu_type: u8) -> Result<(ShareControlHeader, &[u8]), Error> {
    let (h, body) = ShareControlHeader::decode(buf)?;
    if h.pdu_type != pdu_type {
        return Err(Error::Invalid("share control pduType"));
    }
    if h.pdu_version != TS_PROTOCOL_VERSION {
        return Err(Error::Invalid("share control PDUVersion"));
    }
    Ok((h, body))
}

/// The Share Data Header after the Share Control Header (`TS_SHAREDATAHEADER`, 2.2.8.1.1.1.2):
/// `shareID`, `pad1`, `streamID`, `uncompressedLength`, `pduType2`, `compressedType` and
/// `compressedLength`. The two compression fields are always zero here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareDataHeader {
    /// `shareID`.
    pub share_id: u32,
    /// `pad1`; ignored by the receiver. Real peers leave garbage in it.
    pub pad1: u8,
    /// `streamID`: `STREAM_*`.
    pub stream_id: u8,
    /// `uncompressedLength`, as sent. Peers disagree about what it counts; see the notes.
    pub uncompressed_length: u16,
    /// `pduType2`: `PDUTYPE2_*`.
    pub pdu_type2: u8,
}

/// Octets of the Share Data Header after its Share Control Header.
const DATA_HEADER_TAIL_LEN: usize = SHARE_DATA_HEADER_LEN - SHARE_CONTROL_HEADER_LEN;

impl ShareDataHeader {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.share_id.to_le_bytes());
        out.push(self.pad1);
        out.push(self.stream_id);
        out.extend_from_slice(&self.uncompressed_length.to_le_bytes());
        out.push(self.pdu_type2);
        out.push(0); // compressedType
        out.extend_from_slice(&[0, 0]); // compressedLength
    }

    /// Decode the 12 octets that follow the Share Control Header, returning the header and the
    /// Data PDU body.
    ///
    /// # Errors
    /// [`Error::Truncated`] if fewer than 12 octets are present; [`Error::Unsupported`] if
    /// `compressedType` is nonzero (any compression flag or type); [`Error::Invalid`] if
    /// `compressedLength` is nonzero while `compressedType` is zero.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        if buf.len() < DATA_HEADER_TAIL_LEN {
            return Err(Error::Truncated);
        }
        let mut r = Reader(buf);
        let share_id = r.u32()?;
        let pad1 = r.u8()?;
        let stream_id = r.u8()?;
        let uncompressed_length = r.u16()?;
        let pdu_type2 = r.u8()?;
        let compressed_type = r.u8()?;
        let compressed_length = r.u16()?;
        if compressed_type != 0 {
            return Err(Error::Unsupported("compressed share data PDU"));
        }
        if compressed_length != 0 {
            return Err(Error::Invalid("compressedLength without compression"));
        }
        Ok((
            Self {
                share_id,
                pad1,
                stream_id,
                uncompressed_length,
                pdu_type2,
            },
            r.0,
        ))
    }
}

/// A capability-exchange PDU body after the control header, shared by Demand and Confirm Active.
fn encode_caps_part(
    out: &mut Vec<u8>,
    source_descriptor: &[u8],
    capabilities: &[CapabilitySet],
) -> Result<(), Error> {
    let list = caps::encode_list(capabilities)?;
    let len_src =
        u16::try_from(source_descriptor.len()).map_err(|_| Error::TooLong("source descriptor"))?;
    let len_caps = u16::try_from(list.len()).map_err(|_| Error::TooLong("capability sets"))?;
    out.extend_from_slice(&len_src.to_le_bytes());
    out.extend_from_slice(&len_caps.to_le_bytes());
    out.extend_from_slice(source_descriptor);
    out.extend_from_slice(&list);
    Ok(())
}

fn decode_caps_part(r: &mut Reader<'_>) -> Result<(Vec<u8>, Vec<CapabilitySet>), Error> {
    let len_src = usize::from(r.u16()?);
    let len_caps = usize::from(r.u16()?);
    let source_descriptor = r.take(len_src)?.to_vec();
    let capabilities = caps::decode_list(r.take(len_caps)?)?;
    Ok((source_descriptor, capabilities))
}

/// The Demand Active PDU (`TS_DEMAND_ACTIVE_PDU`, 2.2.1.13.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandActive {
    /// `pduSource` of the Share Control Header.
    pub pdu_source: u16,
    /// `shareID`.
    pub share_id: u32,
    /// `sourceDescriptor`, raw (the dump has `"RDP\0"`).
    pub source_descriptor: Vec<u8>,
    /// `capabilitySets`.
    pub capabilities: Vec<CapabilitySet>,
    /// `sessionId`; the client ignores it.
    pub session_id: u32,
}

impl DemandActive {
    /// Encode the PDU from the Share Control Header on.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the descriptor, the capability list or the PDU does not fit its
    /// 16-bit length field; errors of [`caps::encode_list`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.share_id.to_le_bytes());
        encode_caps_part(&mut body, &self.source_descriptor, &self.capabilities)?;
        body.extend_from_slice(&self.session_id.to_le_bytes());
        wrap(PDUTYPE_DEMANDACTIVEPDU, self.pdu_source, &body)
    }

    /// Decode a PDU that is exactly `buf`, from the Share Control Header on.
    ///
    /// # Errors
    /// [`Error::Truncated`] for a short buffer or a length field that overruns it;
    /// [`Error::Invalid`] for a wrong PDU type or version, a bad capability list or trailing
    /// octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, body) = unwrap(buf, PDUTYPE_DEMANDACTIVEPDU)?;
        let mut r = Reader(body);
        let share_id = r.u32()?;
        let (source_descriptor, capabilities) = decode_caps_part(&mut r)?;
        let session_id = r.u32()?;
        r.done("octets after sessionId")?;
        Ok(Self {
            pdu_source: h.pdu_source,
            share_id,
            source_descriptor,
            capabilities,
            session_id,
        })
    }
}

/// The Confirm Active PDU (`TS_CONFIRM_ACTIVE_PDU`, 2.2.1.13.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmActive {
    /// `pduSource` of the Share Control Header.
    pub pdu_source: u16,
    /// `shareID`.
    pub share_id: u32,
    /// `originatorID`; the specification requires [`SERVER_CHANNEL_ID`].
    pub originator_id: u16,
    /// `sourceDescriptor`, raw (the dump has `"MSTSC\0"`).
    pub source_descriptor: Vec<u8>,
    /// `capabilitySets`.
    pub capabilities: Vec<CapabilitySet>,
}

impl ConfirmActive {
    /// Encode the PDU from the Share Control Header on.
    ///
    /// # Errors
    /// As [`DemandActive::encode`]; also [`Error::Invalid`] if `originator_id` is not
    /// [`SERVER_CHANNEL_ID`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.originator_id != SERVER_CHANNEL_ID {
            return Err(Error::Invalid("originatorID"));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&self.share_id.to_le_bytes());
        body.extend_from_slice(&self.originator_id.to_le_bytes());
        encode_caps_part(&mut body, &self.source_descriptor, &self.capabilities)?;
        wrap(PDUTYPE_CONFIRMACTIVEPDU, self.pdu_source, &body)
    }

    /// Decode a PDU that is exactly `buf`, from the Share Control Header on.
    ///
    /// # Errors
    /// As [`DemandActive::decode`]; also [`Error::Invalid`] if `originatorID` is not
    /// [`SERVER_CHANNEL_ID`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, body) = unwrap(buf, PDUTYPE_CONFIRMACTIVEPDU)?;
        let mut r = Reader(body);
        let share_id = r.u32()?;
        let originator_id = r.u16()?;
        if originator_id != SERVER_CHANNEL_ID {
            return Err(Error::Invalid("originatorID"));
        }
        let (source_descriptor, capabilities) = decode_caps_part(&mut r)?;
        r.done("octets after the capability sets")?;
        Ok(Self {
            pdu_source: h.pdu_source,
            share_id,
            originator_id,
            source_descriptor,
            capabilities,
        })
    }
}

/// The action of a Control PDU (2.2.1.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlAction {
    /// `CTRLACTION_REQUEST_CONTROL`.
    RequestControl,
    /// `CTRLACTION_GRANTED_CONTROL`.
    GrantedControl,
    /// `CTRLACTION_DETACH`.
    Detach,
    /// `CTRLACTION_COOPERATE`.
    Cooperate,
}

impl ControlAction {
    fn code(self) -> u16 {
        match self {
            Self::RequestControl => 0x0001,
            Self::GrantedControl => 0x0002,
            Self::Detach => 0x0003,
            Self::Cooperate => 0x0004,
        }
    }

    fn from_code(code: u16) -> Result<Self, Error> {
        match code {
            0x0001 => Ok(Self::RequestControl),
            0x0002 => Ok(Self::GrantedControl),
            0x0003 => Ok(Self::Detach),
            0x0004 => Ok(Self::Cooperate),
            _ => Err(Error::Invalid("control action")),
        }
    }
}

/// The Control PDU Data after the share data header (`TS_CONTROL_PDU`, 2.2.1.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    /// `action`.
    pub action: ControlAction,
    /// `grantId`.
    pub grant_id: u16,
    /// `controlId`.
    pub control_id: u32,
}

/// The Synchronize PDU Data after the share data header (`TS_SYNCHRONIZE_PDU`, 2.2.1.14.1).
/// `messageType` is always `SYNCMSGTYPE_SYNC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Synchronize {
    /// `targetUser`: the MCS channel ID of the target user. The 4.1.19 dump leaves it
    /// uninitialised.
    pub target_user: u16,
}

/// The four fields shared by the Font List PDU Data (2.2.1.18.1) and the Font Map PDU Data
/// (2.2.1.22.1): the count, the total, the flags and the entry size. The specification says
/// each SHOULD hold a particular value, so none is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontEntries {
    /// `numberFonts` / `numberEntries`; SHOULD be zero.
    pub number: u16,
    /// `totalNumFonts` / `totalNumEntries`; SHOULD be zero.
    pub total: u16,
    /// `listFlags` / `mapFlags`; SHOULD be first | last (0x0003).
    pub flags: u16,
    /// `entrySize`; SHOULD be 0x0032 for a list, 0x0004 for a map.
    pub entry_size: u16,
}

impl FontEntries {
    /// The values the specification says to send in a Font List PDU.
    pub const FONT_LIST_DEFAULT: Self = Self {
        number: 0,
        total: 0,
        flags: FONTLIST_FIRST | FONTLIST_LAST,
        entry_size: 0x0032,
    };
    /// The values the specification says to send in a Font Map PDU.
    pub const FONT_MAP_DEFAULT: Self = Self {
        number: 0,
        total: 0,
        flags: FONTMAP_FIRST | FONTMAP_LAST,
        entry_size: 0x0004,
    };
}

/// The body of a Data PDU, selected by `pduType2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataBody {
    /// `PDUTYPE2_SYNCHRONIZE`.
    Synchronize(Synchronize),
    /// `PDUTYPE2_CONTROL`.
    Control(Control),
    /// `PDUTYPE2_FONTLIST`.
    FontList(FontEntries),
    /// `PDUTYPE2_FONTMAP`.
    FontMap(FontEntries),
    /// `PDUTYPE2_INPUT`: the slow-path input events.
    Input(InputPduData),
    /// Any other `pduType2`, with the body undecoded.
    Other {
        /// `pduType2`.
        pdu_type2: u8,
        /// The octets after the Share Data Header.
        data: Vec<u8>,
    },
}

impl DataBody {
    /// The `pduType2` this body encodes as.
    #[must_use]
    pub fn pdu_type2(&self) -> u8 {
        match self {
            Self::Synchronize(_) => PDUTYPE2_SYNCHRONIZE,
            Self::Control(_) => PDUTYPE2_CONTROL,
            Self::FontList(_) => PDUTYPE2_FONTLIST,
            Self::FontMap(_) => PDUTYPE2_FONTMAP,
            Self::Input(_) => PDUTYPE2_INPUT,
            Self::Other { pdu_type2, .. } => *pdu_type2,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Synchronize(s) => {
                out.extend_from_slice(&SYNCMSGTYPE_SYNC.to_le_bytes());
                out.extend_from_slice(&s.target_user.to_le_bytes());
            }
            Self::Control(c) => {
                out.extend_from_slice(&c.action.code().to_le_bytes());
                out.extend_from_slice(&c.grant_id.to_le_bytes());
                out.extend_from_slice(&c.control_id.to_le_bytes());
            }
            Self::FontList(f) | Self::FontMap(f) => {
                for v in [f.number, f.total, f.flags, f.entry_size] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            Self::Input(i) => out = i.encode()?,
            Self::Other { data, .. } => out.extend_from_slice(data),
        }
        Ok(out)
    }

    fn decode(pdu_type2: u8, body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(body);
        let decoded = match pdu_type2 {
            PDUTYPE2_SYNCHRONIZE => {
                if r.u16()? != SYNCMSGTYPE_SYNC {
                    return Err(Error::Invalid("synchronize messageType"));
                }
                Self::Synchronize(Synchronize {
                    target_user: r.u16()?,
                })
            }
            PDUTYPE2_CONTROL => Self::Control(Control {
                action: ControlAction::from_code(r.u16()?)?,
                grant_id: r.u16()?,
                control_id: r.u32()?,
            }),
            PDUTYPE2_FONTLIST | PDUTYPE2_FONTMAP => {
                let f = FontEntries {
                    number: r.u16()?,
                    total: r.u16()?,
                    flags: r.u16()?,
                    entry_size: r.u16()?,
                };
                if pdu_type2 == PDUTYPE2_FONTLIST {
                    Self::FontList(f)
                } else {
                    Self::FontMap(f)
                }
            }
            PDUTYPE2_INPUT => return Ok(Self::Input(InputPduData::decode(body)?)),
            _ => {
                return Ok(Self::Other {
                    pdu_type2,
                    data: body.to_vec(),
                });
            }
        };
        r.done("octets after the data PDU body")?;
        Ok(decoded)
    }
}

/// A Data PDU: Share Control Header, Share Data Header and a body (2.2.8.1.1.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPdu {
    /// `pduSource` of the Share Control Header.
    pub pdu_source: u16,
    /// `shareID`.
    pub share_id: u32,
    /// `pad1`; written as given, ignored on receipt.
    pub pad1: u8,
    /// `streamID`: `STREAM_*`.
    pub stream_id: u8,
    /// `uncompressedLength`. `None` on encode writes the body length plus four, the value the
    /// client dumps show; decode always returns `Some` of the raw field, which is not checked
    /// because the server dumps disagree with the client dumps (see the notes).
    pub uncompressed_length: Option<u16>,
    /// The body; its `pduType2` is written into the header.
    pub body: DataBody,
}

impl DataPdu {
    /// Encode a PDU a server sends: as [`DataPdu::encode`], but `uncompressedLength` carries the
    /// length of the whole PDU (the `totalLength` of the Share Control Header), which is what
    /// the server dumps of MS-RDPBCGR 4.1.19 to 4.1.22 show (the client dumps count the body
    /// plus four; a receiver ignores the field). The `uncompressed_length` member is ignored.
    ///
    /// # Errors
    /// As [`DataPdu::encode`].
    pub fn encode_from_server(&self) -> Result<Vec<u8>, Error> {
        let mut wire = Self {
            uncompressed_length: Some(0),
            ..self.clone()
        }
        .encode()?;
        let total = u16::try_from(wire.len()).map_err(|_| Error::TooLong("uncompressedLength"))?;
        wire[SHARE_CONTROL_HEADER_LEN + 6..SHARE_CONTROL_HEADER_LEN + 8]
            .copy_from_slice(&total.to_le_bytes());
        Ok(wire)
    }

    /// Encode the PDU from the Share Control Header on, with compression fields zero.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the PDU or `uncompressedLength` does not fit 16 bits; errors of
    /// the input encoder.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let body = self.body.encode()?;
        let uncompressed_length = match self.uncompressed_length {
            Some(v) => v,
            None => u16::try_from(body.len() + UNCOMPRESSED_OVERHEAD)
                .map_err(|_| Error::TooLong("uncompressedLength"))?,
        };
        let mut inner = Vec::with_capacity(DATA_HEADER_TAIL_LEN + body.len());
        ShareDataHeader {
            share_id: self.share_id,
            pad1: self.pad1,
            stream_id: self.stream_id,
            uncompressed_length,
            pdu_type2: self.body.pdu_type2(),
        }
        .encode_into(&mut inner);
        inner.extend_from_slice(&body);
        wrap(PDUTYPE_DATAPDU, self.pdu_source, &inner)
    }

    /// Decode a PDU that is exactly `buf`, from the Share Control Header on.
    ///
    /// # Errors
    /// [`Error::Truncated`] for a short buffer; [`Error::Unsupported`] for compression;
    /// [`Error::Invalid`] for a wrong PDU type or version, a body whose length or field values
    /// its layout does not allow.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, rest) = unwrap(buf, PDUTYPE_DATAPDU)?;
        let (dh, body) = ShareDataHeader::decode(rest)?;
        Ok(Self {
            pdu_source: h.pdu_source,
            share_id: dh.share_id,
            pad1: dh.pad1,
            stream_id: dh.stream_id,
            uncompressed_length: Some(dh.uncompressed_length),
            body: DataBody::decode(dh.pdu_type2, body)?,
        })
    }
}

/// A persistent bitmap cache key (`TS_BITMAPCACHE_PERSISTENT_LIST_ENTRY`, 2.2.1.17.1.1): the
/// pair a Cache Bitmap (Revision 2) order carries (`crate::orders::CacheBitmapV2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentKey {
    /// `Key1`, the low 32 bits of the 64-bit key.
    pub key1: u32,
    /// `Key2`, the high 32 bits.
    pub key2: u32,
}

/// Keys by bitmap cache: element `n` holds those of Bitmap Cache `n`, in cache entry order.
pub type PersistentKeys = [Vec<PersistentKey>; MAX_BITMAP_CELL_CACHES];

/// Octets of the Persistent Key List PDU Data before the entries: ten counts, `bBitMask`,
/// `Pad2` and `Pad3`.
const KEY_LIST_FIXED_LEN: usize = 24;
/// Octets of one `TS_BITMAPCACHE_PERSISTENT_LIST_ENTRY`.
const KEY_ENTRY_LEN: usize = 8;

/// The Persistent Key List PDU Data after its Share Data Header
/// (`TS_BITMAPCACHE_PERSISTENT_LIST_PDU`, 2.2.1.17.1), the body of a Data PDU with
/// [`PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST`]. The `numEntriesCache` fields are the lengths of
/// [`PersistentKeyList::entries`]; `Pad2` and `Pad3` are written as zero and ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistentKeyList {
    /// The keys this PDU carries, by cache.
    pub entries: PersistentKeys,
    /// `totalEntriesCache0` to `4`: the keys of the whole sequence, the same in each of its PDUs.
    pub total_entries: [u16; MAX_BITMAP_CELL_CACHES],
    /// `bBitMask`: [`PERSIST_PDU_FIRST`], [`PERSIST_PDU_LAST`], both or neither.
    pub flags: u8,
}

impl PersistentKeyList {
    /// The PDUs that carry `keys`, at most [`PERSISTENT_KEYS_PER_PDU`] each, lower caches first,
    /// with the first and last flags set. No keys give no PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than 65535 keys in one cache or more than
    /// [`MAX_PERSISTENT_KEYS`] in all.
    pub fn sequence(keys: &PersistentKeys) -> Result<Vec<Self>, Error> {
        let mut total_entries = [0u16; MAX_BITMAP_CELL_CACHES];
        for (total, list) in total_entries.iter_mut().zip(keys) {
            *total = u16::try_from(list.len())
                .map_err(|_| Error::TooLong("persistent keys of a cache"))?;
        }
        check_key_total(&total_entries)?;
        let empty = Self {
            total_entries,
            ..Self::default()
        };
        let mut out = Vec::new();
        let mut pdu = empty.clone();
        let mut held = 0;
        for (cache, list) in keys.iter().enumerate() {
            for key in list {
                if held == PERSISTENT_KEYS_PER_PDU {
                    out.push(core::mem::replace(&mut pdu, empty.clone()));
                    held = 0;
                }
                pdu.entries[cache].push(*key);
                held += 1;
            }
        }
        if held != 0 {
            out.push(pdu);
        }
        if let Some(first) = out.first_mut() {
            first.flags |= PERSIST_PDU_FIRST;
        }
        if let Some(last) = out.last_mut() {
            last.flags |= PERSIST_PDU_LAST;
        }
        Ok(out)
    }

    /// Encode the PDU Data that follows the Share Data Header.
    ///
    /// # Errors
    /// [`Error::Invalid`] if a cache has more keys here than its total or the totals exceed
    /// [`MAX_PERSISTENT_KEYS`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_key_total(&self.total_entries)?;
        let count: usize = self.entries.iter().map(Vec::len).sum();
        let mut out = Vec::new();
        for (list, total) in self.entries.iter().zip(self.total_entries) {
            let n = u16::try_from(list.len())
                .ok()
                .filter(|n| *n <= total)
                .ok_or(Error::Invalid("more persistent keys than the total"))?;
            out.extend_from_slice(&n.to_le_bytes());
        }
        for total in self.total_entries {
            out.extend_from_slice(&total.to_le_bytes());
        }
        out.extend_from_slice(&[self.flags, 0, 0, 0]);
        out.reserve(count * KEY_ENTRY_LEN);
        for key in self.entries.iter().flatten() {
            out.extend_from_slice(&key.key1.to_le_bytes());
            out.extend_from_slice(&key.key2.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode PDU Data that is exactly `body` (the octets after the Share Data Header).
    ///
    /// # Errors
    /// [`Error::Truncated`] if `body` is shorter than its counts say; [`Error::Invalid`] for
    /// octets after the entries, a cache count above its total or totals above
    /// [`MAX_PERSISTENT_KEYS`].
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(body);
        let mut counts = [0u16; MAX_BITMAP_CELL_CACHES];
        for n in &mut counts {
            *n = r.u16()?;
        }
        let mut total_entries = [0u16; MAX_BITMAP_CELL_CACHES];
        for n in &mut total_entries {
            *n = r.u16()?;
        }
        check_key_total(&total_entries)?;
        let flags = r.u8()?;
        r.take(KEY_LIST_FIXED_LEN - 21)?; // Pad2, Pad3
        if counts
            .iter()
            .zip(total_entries)
            .any(|(n, total)| *n > total)
        {
            return Err(Error::Invalid("more persistent keys than the total"));
        }
        let mut entries = PersistentKeys::default();
        for (list, n) in entries.iter_mut().zip(counts) {
            // Taken whole before anything is allocated for it.
            let octets = r.take(usize::from(n) * KEY_ENTRY_LEN)?;
            list.reserve_exact(usize::from(n));
            for e in octets.chunks_exact(KEY_ENTRY_LEN) {
                list.push(PersistentKey {
                    key1: u32::from_le_bytes([e[0], e[1], e[2], e[3]]),
                    key2: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                });
            }
        }
        r.done("octets after the persistent key entries")?;
        Ok(Self {
            entries,
            total_entries,
            flags,
        })
    }
}

fn check_key_total(total_entries: &[u16; MAX_BITMAP_CELL_CACHES]) -> Result<(), Error> {
    let sum: usize = total_entries.iter().map(|&n| usize::from(n)).sum();
    if sum > MAX_PERSISTENT_KEYS {
        return Err(Error::Invalid("too many persistent keys"));
    }
    Ok(())
}

/// Any share PDU this module decodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharePdu {
    /// A Demand Active PDU.
    DemandActive(DemandActive),
    /// A Confirm Active PDU.
    ConfirmActive(ConfirmActive),
    /// A Data PDU.
    Data(DataPdu),
}

impl SharePdu {
    /// Encode the PDU from the Share Control Header on.
    ///
    /// # Errors
    /// As the encoder of the variant.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::DemandActive(p) => p.encode(),
            Self::ConfirmActive(p) => p.encode(),
            Self::Data(p) => p.encode(),
        }
    }

    /// Decode one PDU that is exactly `buf`, choosing the variant by the `type` subfield.
    ///
    /// # Errors
    /// As the decoder of the variant; [`Error::Unsupported`] for the Deactivate All and
    /// Server Redirection types; [`Error::Invalid`] for any other type.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, _) = ShareControlHeader::decode(buf)?;
        match h.pdu_type {
            PDUTYPE_DEMANDACTIVEPDU => DemandActive::decode(buf).map(Self::DemandActive),
            PDUTYPE_CONFIRMACTIVEPDU => ConfirmActive::decode(buf).map(Self::ConfirmActive),
            PDUTYPE_DATAPDU => DataPdu::decode(buf).map(Self::Data),
            PDUTYPE_DEACTIVATEALLPDU => Err(Error::Unsupported("Deactivate All PDU")),
            PDUTYPE_SERVER_REDIR_PKT => Err(Error::Unsupported("Server Redirection PDU")),
            _ => Err(Error::Invalid("share control pduType")),
        }
    }
}
