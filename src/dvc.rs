//! Dynamic virtual channel PDUs (MS-RDPEDYC), as carried in the `drdynvc` static virtual channel.
//!
//! Layouts: MS-RDPEDYC 2.2 (the one-octet header), 2.2.1 (capabilities), 2.2.2 (create), 2.2.3.1
//! and 2.2.3.2 (data first, data), 2.2.3.3 and 2.2.3.4 (the compressed variants of both), 2.2.4
//! (close), 2.2.5 (soft-sync). Vectors: MS-RDPEDYC 4.1 to 4.4.
//! The compressed PDUs carry an `RDP_SEGMENTED_DATA` as opaque octets here; the RDP 8.0 Lite
//! decompression is [`crate::bulk::Rdp8Decompressor::new_lite`] and the compression
//! [`crate::bulk::Rdp8LiteCompressor`], both applied by [`crate::dvc_manager::DvcManager`].
//! [`fragment_compressed`] cuts a message into the blocks the compressed PDUs carry.
//!
//! Each [`DvcPdu`] is one complete message of the `drdynvc` static channel: pass
//! [`DvcPdu::encode`] to [`crate::channel::encode_chunks`] to put it on the wire.
//!
//! The header octet is `Cmd << 4 | Sp << 2 | cbId` (the bit order is the one the annotated dumps
//! in 4.1 to 4.4 show). `Sp` is `Len` in Data First and `Pri` in Create Request. Several PDUs share
//! one `Cmd` and are told apart only by who sends them, so decoding takes a [`Sender`].

use alloc::vec::Vec;

use crate::Error;

/// The most a reassembler reserves up front for an announced message length: the length is the
/// peer's claim, so the buffer grows with the data that arrives instead.
const MAX_PREALLOC: usize = 64 * 1024;

/// The default PDU size bound the specification gives (MS-RDPEDYC 2.2.3.1, 2.2.3.2).
pub const DVC_MAX_PDU_LEN: usize = 1600;

const CMD_CREATE: u8 = 0x01;
const CMD_DATA_FIRST: u8 = 0x02;
const CMD_DATA: u8 = 0x03;
const CMD_CLOSE: u8 = 0x04;
const CMD_CAPS: u8 = 0x05;
const CMD_DATA_FIRST_COMPRESSED: u8 = 0x06;
const CMD_DATA_COMPRESSED: u8 = 0x07;
const CMD_SOFT_SYNC_REQUEST: u8 = 0x08;
const CMD_SOFT_SYNC_RESPONSE: u8 = 0x09;

/// `SOFT_SYNC_TCP_FLUSHED`.
pub const SOFT_SYNC_TCP_FLUSHED: u16 = 0x01;
/// `SOFT_SYNC_CHANNEL_LIST_PRESENT`.
pub const SOFT_SYNC_CHANNEL_LIST_PRESENT: u16 = 0x02;
/// `TUNNELTYPE_UDPFECR`.
pub const TUNNELTYPE_UDPFECR: u32 = 0x0000_0001;
/// `TUNNELTYPE_UDPFECL`.
pub const TUNNELTYPE_UDPFECL: u32 = 0x0000_0003;

/// Which end sent a PDU. The server manager sends capabilities requests, create requests and
/// soft-sync requests; the client manager sends the responses; both send data and close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// DVC server manager.
    Server,
    /// DVC client manager.
    Client,
}

/// The version and bandwidth split of a DVC Capabilities Request (MS-RDPEDYC 2.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsRequest {
    /// `DYNVC_CAPS_VERSION1` (2.2.1.1.1).
    V1,
    /// `DYNVC_CAPS_VERSION2` (2.2.1.1.2) with `PriorityCharge0..3`.
    V2([u16; 4]),
    /// `DYNVC_CAPS_VERSION3` (2.2.1.1.3) with `PriorityCharge0..3`.
    V3([u16; 4]),
}

/// One `DYNVC_SOFT_SYNC_CHANNEL_LIST` (MS-RDPEDYC 2.2.5.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftSyncChannelList {
    /// `TunnelType` (`TUNNELTYPE_*`).
    pub tunnel_type: u32,
    /// `ListOfDVCIds`.
    pub dvc_ids: Vec<u32>,
}

/// A dynamic virtual channel PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DvcPdu {
    /// `DYNVC_CAPS_VERSION1/2/3`, server to client.
    CapsRequest(CapsRequest),
    /// `DYNVC_CAPS_RSP`, client to server: the version level supported (1, 2 or 3).
    CapsResponse {
        /// `Version`.
        version: u16,
    },
    /// `DYNVC_CREATE_REQ`, server to client.
    CreateRequest {
        /// `ChannelId`, chosen by the server.
        channel_id: u32,
        /// `Pri`, 0..=3 (honoured from version 2 on).
        priority: u8,
        /// `ChannelName` without its terminating NUL.
        name: Vec<u8>,
    },
    /// `DYNVC_CREATE_RSP`, client to server.
    CreateResponse {
        /// `ChannelId` from the request.
        channel_id: u32,
        /// `CreationStatus`, an HRESULT: zero or positive is success.
        status: i32,
    },
    /// `DYNVC_DATA_FIRST` (2.2.3.1).
    DataFirst {
        /// `ChannelId`.
        channel_id: u32,
        /// `Length`: the total message length across this PDU and the `Data` PDUs after it.
        total_length: u32,
        /// The first block of the message.
        data: Vec<u8>,
    },
    /// `DYNVC_DATA` (2.2.3.2): a whole message, or a block after a Data First.
    Data {
        /// `ChannelId`.
        channel_id: u32,
        /// The block.
        data: Vec<u8>,
    },
    /// `DYNVC_DATA_FIRST_COMPRESSED` (2.2.3.3): a Data First whose block is an `RDP_SEGMENTED_DATA`
    /// holding one RDP 8.0 Lite segment. Version 3 only, reliable transports only.
    DataFirstCompressed {
        /// `ChannelId`.
        channel_id: u32,
        /// `Length`: the total *uncompressed* length of the message.
        total_length: u32,
        /// The `RDP_SEGMENTED_DATA` octets, not decompressed.
        data: Vec<u8>,
    },
    /// `DYNVC_DATA_COMPRESSED` (2.2.3.4): a whole message, or a block after a first block, in an
    /// `RDP_SEGMENTED_DATA`. Version 3 only, reliable transports only.
    DataCompressed {
        /// `ChannelId`.
        channel_id: u32,
        /// The `RDP_SEGMENTED_DATA` octets, not decompressed.
        data: Vec<u8>,
    },
    /// `DYNVC_CLOSE` (2.2.4), request and response alike.
    Close {
        /// `ChannelId`.
        channel_id: u32,
    },
    /// `DYNVC_SOFT_SYNC_REQUEST` (2.2.5.1), server to client.
    SoftSyncRequest {
        /// `Flags` (`SOFT_SYNC_*`). `SOFT_SYNC_CHANNEL_LIST_PRESENT` must agree with `channel_lists`.
        flags: u16,
        /// `SoftSyncChannelLists`; `NumberOfTunnels` is its length.
        channel_lists: Vec<SoftSyncChannelList>,
    },
    /// `DYNVC_SOFT_SYNC_RESPONSE` (2.2.5.2), client to server.
    SoftSyncResponse {
        /// `TunnelsToSwitch`; `NumberOfTunnels` is its length.
        tunnels: Vec<u32>,
    },
}

impl DvcPdu {
    /// Encode the PDU. `ChannelId` and `Length` use the narrowest width that holds the value.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a priority above 3, a channel name holding NUL, a capabilities
    /// response version outside 1..=3, or a soft-sync list that disagrees with its flag;
    /// [`Error::TooLong`] for a count that overflows its field.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::CapsRequest(c) => {
                out.push(CMD_CAPS << 4);
                out.push(0);
                let (version, charges) = match c {
                    CapsRequest::V1 => (1u16, None),
                    CapsRequest::V2(p) => (2, Some(p)),
                    CapsRequest::V3(p) => (3, Some(p)),
                };
                out.extend_from_slice(&version.to_le_bytes());
                for p in charges.into_iter().flatten() {
                    out.extend_from_slice(&p.to_le_bytes());
                }
            }
            Self::CapsResponse { version } => {
                if !(1..=3).contains(version) {
                    return Err(Error::Invalid("capabilities version"));
                }
                out.push(CMD_CAPS << 4);
                out.push(0);
                out.extend_from_slice(&version.to_le_bytes());
            }
            Self::CreateRequest {
                channel_id,
                priority,
                name,
            } => {
                if *priority > 3 {
                    return Err(Error::Invalid("priority"));
                }
                if name.contains(&0) {
                    return Err(Error::Invalid("channel name"));
                }
                let w = width_code(*channel_id);
                out.push(CMD_CREATE << 4 | priority << 2 | w);
                put_uint(&mut out, w, *channel_id);
                out.extend_from_slice(name);
                out.push(0);
            }
            Self::CreateResponse { channel_id, status } => {
                let w = width_code(*channel_id);
                out.push(CMD_CREATE << 4 | w);
                put_uint(&mut out, w, *channel_id);
                out.extend_from_slice(&status.to_le_bytes());
            }
            Self::DataFirst {
                channel_id,
                total_length,
                data,
            } => put_data_first(&mut out, CMD_DATA_FIRST, *channel_id, *total_length, data),
            Self::DataFirstCompressed {
                channel_id,
                total_length,
                data,
            } => put_data_first(
                &mut out,
                CMD_DATA_FIRST_COMPRESSED,
                *channel_id,
                *total_length,
                data,
            ),
            Self::Data { channel_id, data } => put_data(&mut out, CMD_DATA, *channel_id, data),
            Self::DataCompressed { channel_id, data } => {
                put_data(&mut out, CMD_DATA_COMPRESSED, *channel_id, data);
            }
            Self::Close { channel_id } => {
                let w = width_code(*channel_id);
                out.push(CMD_CLOSE << 4 | w);
                put_uint(&mut out, w, *channel_id);
            }
            Self::SoftSyncRequest {
                flags,
                channel_lists,
            } => {
                encode_soft_sync_request(&mut out, *flags, channel_lists)?;
            }
            Self::SoftSyncResponse { tunnels } => {
                let n = u32::try_from(tunnels.len())
                    .map_err(|_| Error::TooLong("soft-sync response"))?;
                out.push(CMD_SOFT_SYNC_RESPONSE << 4);
                out.push(0);
                out.extend_from_slice(&n.to_le_bytes());
                for t in tunnels {
                    out.extend_from_slice(&t.to_le_bytes());
                }
            }
        }
        Ok(out)
    }

    /// Decode one PDU (the whole `drdynvc` message). The reserved `Sp` bits are ignored on input:
    /// the annotated dumps in MS-RDPEDYC 4.1.1 and 4.3.2 carry a non-zero value there.
    ///
    /// # Errors
    /// [`Error::Truncated`] if the buffer ends early; [`Error::Invalid`] for an unknown `Cmd`, a `Cmd` the `sender` cannot send, a
    /// width code of 3, a non-zero pad or version, an unterminated or over-long channel name,
    /// data longer than the announced total, or trailing octets.
    pub fn decode(buf: &[u8], sender: Sender) -> Result<Self, Error> {
        let mut r = Reader { buf };
        let head = r.u8()?;
        let (cmd, sp, cb) = (head >> 4, (head >> 2) & 3, head & 3);
        match cmd {
            CMD_CAPS => {
                if cb != 0 || r.u8()? != 0 {
                    return Err(Error::Invalid("capabilities header"));
                }
                decode_caps(&mut r, sender)
            }
            CMD_CREATE => {
                let channel_id = r.uint(cb)?;
                match sender {
                    Sender::Server => {
                        let rest = r.rest();
                        let (&nul, name) = rest.split_last().ok_or(Error::Truncated)?;
                        if nul != 0 || name.contains(&0) {
                            return Err(Error::Invalid("channel name"));
                        }
                        Ok(Self::CreateRequest {
                            channel_id,
                            priority: sp,
                            name: name.to_vec(),
                        })
                    }
                    Sender::Client => {
                        let status = i32::from_le_bytes(r.array()?);
                        r.finish()?;
                        Ok(Self::CreateResponse { channel_id, status })
                    }
                }
            }
            CMD_DATA_FIRST => {
                let channel_id = r.uint(cb)?;
                let total_length = r.uint(sp)?;
                let data = r.rest();
                if u32::try_from(data.len()).is_ok_and(|n| n > total_length) {
                    return Err(Error::Invalid("data longer than total length"));
                }
                Ok(Self::DataFirst {
                    channel_id,
                    total_length,
                    data: data.to_vec(),
                })
            }
            CMD_DATA => {
                let channel_id = r.uint(cb)?;
                Ok(Self::Data {
                    channel_id,
                    data: r.rest().to_vec(),
                })
            }
            CMD_CLOSE => {
                let channel_id = r.uint(cb)?;
                r.finish()?;
                Ok(Self::Close { channel_id })
            }
            CMD_DATA_FIRST_COMPRESSED => {
                let channel_id = r.uint(cb)?;
                let total_length = r.uint(sp)?;
                Ok(Self::DataFirstCompressed {
                    channel_id,
                    total_length,
                    data: r.rest().to_vec(),
                })
            }
            CMD_DATA_COMPRESSED => {
                let channel_id = r.uint(cb)?;
                Ok(Self::DataCompressed {
                    channel_id,
                    data: r.rest().to_vec(),
                })
            }
            CMD_SOFT_SYNC_REQUEST => {
                if sender != Sender::Server || cb != 0 || r.u8()? != 0 {
                    return Err(Error::Invalid("soft-sync request header"));
                }
                decode_soft_sync_request(&mut r)
            }
            CMD_SOFT_SYNC_RESPONSE => {
                if sender != Sender::Client || cb != 0 || r.u8()? != 0 {
                    return Err(Error::Invalid("soft-sync response header"));
                }
                let n = r.u32()?;
                let mut tunnels = Vec::new();
                for _ in 0..n {
                    tunnels.push(r.u32()?);
                }
                r.finish()?;
                Ok(Self::SoftSyncResponse { tunnels })
            }
            _ => Err(Error::Invalid("DVC command")),
        }
    }
}

/// A Data First or Data First Compressed PDU: `Len` and `cbId` take the narrowest widths.
fn put_data_first(out: &mut Vec<u8>, cmd: u8, channel_id: u32, total_length: u32, data: &[u8]) {
    let w = width_code(channel_id);
    let l = width_code(total_length);
    out.push(cmd << 4 | l << 2 | w);
    put_uint(out, w, channel_id);
    put_uint(out, l, total_length);
    out.extend_from_slice(data);
}

/// A Data or Data Compressed PDU.
fn put_data(out: &mut Vec<u8>, cmd: u8, channel_id: u32, data: &[u8]) {
    let w = width_code(channel_id);
    out.push(cmd << 4 | w);
    put_uint(out, w, channel_id);
    out.extend_from_slice(data);
}

fn encode_soft_sync_request(
    out: &mut Vec<u8>,
    flags: u16,
    channel_lists: &[SoftSyncChannelList],
) -> Result<(), Error> {
    // 2.2.5.1 and 3.3.5.3.1: SOFT_SYNC_TCP_FLUSHED MUST be set.
    if flags & SOFT_SYNC_TCP_FLUSHED == 0 {
        return Err(Error::Invalid("soft-sync TCP flushed flag"));
    }
    let present = flags & SOFT_SYNC_CHANNEL_LIST_PRESENT != 0;
    if present == channel_lists.is_empty() {
        return Err(Error::Invalid("soft-sync channel list flag"));
    }
    let mut lists = Vec::new();
    for l in channel_lists {
        lists.extend_from_slice(&l.tunnel_type.to_le_bytes());
        let n = u16::try_from(l.dvc_ids.len()).map_err(|_| Error::TooLong("soft-sync DVC list"))?;
        lists.extend_from_slice(&n.to_le_bytes());
        for id in &l.dvc_ids {
            lists.extend_from_slice(&id.to_le_bytes());
        }
    }
    let tunnels =
        u16::try_from(channel_lists.len()).map_err(|_| Error::TooLong("soft-sync tunnel list"))?;
    // Length covers Length, Flags, NumberOfTunnels and the lists (2.2.5.1).
    let length =
        u32::try_from(4 + 2 + 2 + lists.len()).map_err(|_| Error::TooLong("soft-sync request"))?;
    out.push(CMD_SOFT_SYNC_REQUEST << 4);
    out.push(0);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&tunnels.to_le_bytes());
    out.extend_from_slice(&lists);
    Ok(())
}

/// Decode a capabilities PDU after its header octet and pad.
fn decode_caps(r: &mut Reader<'_>, sender: Sender) -> Result<DvcPdu, Error> {
    let version = r.u16()?;
    match sender {
        Sender::Client => {
            if !(1..=3).contains(&version) {
                return Err(Error::Invalid("capabilities version"));
            }
            r.finish()?;
            Ok(DvcPdu::CapsResponse { version })
        }
        Sender::Server => {
            let c = match version {
                1 => CapsRequest::V1,
                2 | 3 => {
                    let p = [r.u16()?, r.u16()?, r.u16()?, r.u16()?];
                    if version == 2 {
                        CapsRequest::V2(p)
                    } else {
                        CapsRequest::V3(p)
                    }
                }
                _ => return Err(Error::Invalid("capabilities version")),
            };
            r.finish()?;
            Ok(DvcPdu::CapsRequest(c))
        }
    }
}

/// Decode a soft-sync request after its header octet and pad.
fn decode_soft_sync_request(r: &mut Reader<'_>) -> Result<DvcPdu, Error> {
    let after_pad = r.buf.len();
    let length = r.u32()?;
    let flags = r.u16()?;
    let tunnels = r.u16()?;
    if flags & SOFT_SYNC_TCP_FLUSHED == 0 {
        return Err(Error::Invalid("soft-sync TCP flushed flag"));
    }
    let present = flags & SOFT_SYNC_CHANNEL_LIST_PRESENT != 0;
    if !present && tunnels != 0 {
        return Err(Error::Invalid("soft-sync tunnel count"));
    }
    let mut channel_lists = Vec::new();
    for _ in 0..(if present { tunnels } else { 0 }) {
        let tunnel_type = r.u32()?;
        let n = r.u16()?;
        let mut dvc_ids = Vec::new();
        for _ in 0..n {
            dvc_ids.push(r.u32()?);
        }
        channel_lists.push(SoftSyncChannelList {
            tunnel_type,
            dvc_ids,
        });
    }
    if usize::try_from(length).ok() != Some(after_pad - r.buf.len()) {
        return Err(Error::Invalid("soft-sync length"));
    }
    r.finish()?;
    Ok(DvcPdu::SoftSyncRequest {
        flags,
        channel_lists,
    })
}

/// Split one message into a Data PDU, or a Data First PDU and the Data PDUs after it.
///
/// Each returned PDU, once encoded, is at most `max_pdu` octets (`DVC_MAX_PDU_LEN` by default),
/// following the size rule in MS-RDPEDYC 2.2.3.1: a Data First carries `max_pdu` minus its header.
/// A message whose Data PDU fits is sent as one Data PDU. The specification's prose also says "1,590"
/// where this rule gives 1,598 for a one-octet channel id; see `docs/notes/dvc.md`.
///
/// # Errors
/// [`Error::Invalid`] if `max_pdu` leaves no room for data; [`Error::TooLong`] if the message
/// exceeds `u32::MAX` octets.
pub fn fragment(channel_id: u32, payload: &[u8], max_pdu: usize) -> Result<Vec<DvcPdu>, Error> {
    let total = u32::try_from(payload.len()).map_err(|_| Error::TooLong("DVC message"))?;
    let id_len = width_len(channel_id);
    let data_room = max_pdu.saturating_sub(1 + id_len);
    let first_room = max_pdu.saturating_sub(1 + id_len + width_len(total));
    if data_room == 0 || first_room == 0 {
        return Err(Error::Invalid("DVC PDU size"));
    }
    if payload.len() <= data_room {
        return Ok(alloc::vec![DvcPdu::Data {
            channel_id,
            data: payload.to_vec(),
        }]);
    }
    let (head, mut rest) = payload.split_at(first_room);
    let mut out = alloc::vec![DvcPdu::DataFirst {
        channel_id,
        total_length: total,
        data: head.to_vec(),
    }];
    while !rest.is_empty() {
        let (part, tail) = rest.split_at(rest.len().min(data_room));
        out.push(DvcPdu::Data {
            channel_id,
            data: part.to_vec(),
        });
        rest = tail;
    }
    Ok(out)
}

/// The most that [`fragment_compressed`] sends as a single Data Compressed PDU: 3.1.5.1.4 says a message
/// of at most 1,590 octets goes in one, and a longer one starts with a Data First Compressed.
pub const DVC_SINGLE_COMPRESSED_MAX: usize = 1590;

/// Split one message into compressed PDUs: a Data Compressed PDU, or a Data First Compressed PDU and the
/// Data Compressed PDUs after it (MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.1.3, 3.1.5.1.4).
///
/// `compress` turns one block into the `RDP_SEGMENTED_DATA` for it and is called once per block, in order.
/// A block is cut so that its PDU still fits `max_pdu` when the block does not shrink: the segment is then
/// two octets longer than the block (2.2.3.3), so a block is `max_pdu` less the header and two octets, and
/// at most [`crate::bulk::LITE_MAX_SEGMENT_OUTPUT`]. A message of at most [`DVC_SINGLE_COMPRESSED_MAX`]
/// octets (and at most one block) is a single Data Compressed PDU. The `Length` of the Data First
/// Compressed is the uncompressed total.
///
/// # Errors
/// [`Error::Invalid`] if `payload` is empty or `max_pdu` leaves no room for data, or whatever `compress`
/// returns; [`Error::TooLong`] if the message exceeds `u32::MAX` octets.
pub fn fragment_compressed<F>(
    channel_id: u32,
    payload: &[u8],
    max_pdu: usize,
    mut compress: F,
) -> Result<Vec<DvcPdu>, Error>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, Error>,
{
    use crate::bulk::LITE_MAX_SEGMENT_OUTPUT;
    let total = u32::try_from(payload.len()).map_err(|_| Error::TooLong("DVC message"))?;
    let id_len = width_len(channel_id);
    // Two octets for the descriptor and the `RDP8_BULK_ENCODED_DATA` header of an incompressible block.
    let data_room = max_pdu
        .saturating_sub(1 + id_len + 2)
        .min(LITE_MAX_SEGMENT_OUTPUT);
    let first_room = max_pdu
        .saturating_sub(1 + id_len + width_len(total) + 2)
        .min(LITE_MAX_SEGMENT_OUTPUT);
    if payload.is_empty() || data_room == 0 || first_room == 0 {
        return Err(Error::Invalid("DVC PDU size"));
    }
    if payload.len() <= data_room.min(DVC_SINGLE_COMPRESSED_MAX) {
        return Ok(alloc::vec![DvcPdu::DataCompressed {
            channel_id,
            data: compress(payload)?,
        }]);
    }
    let (head, mut rest) = payload.split_at(first_room.min(payload.len()));
    let mut out = alloc::vec![DvcPdu::DataFirstCompressed {
        channel_id,
        total_length: total,
        data: compress(head)?,
    }];
    while !rest.is_empty() {
        let (part, tail) = rest.split_at(rest.len().min(data_room));
        out.push(DvcPdu::DataCompressed {
            channel_id,
            data: compress(part)?,
        });
        rest = tail;
    }
    Ok(out)
}

/// Reassembles the Data First / Data PDUs of one dynamic channel (MS-RDPEDYC 3.1.5.2.3).
#[derive(Debug, Clone)]
pub struct DvcReassembler {
    channel_id: u32,
    max_message: usize,
    partial: Option<(usize, Vec<u8>)>,
}

impl DvcReassembler {
    /// One reassembler per channel; messages longer than `max_message` are refused.
    #[must_use]
    pub fn new(channel_id: u32, max_message: usize) -> Self {
        Self {
            channel_id,
            max_message,
            partial: None,
        }
    }

    /// Feed a Data First or Data PDU for this channel; returns the message once complete. A Data
    /// PDU with no Data First before it is a whole message (MS-RDPEDYC 3.1.5.2.2). After an error
    /// the partial message is dropped.
    ///
    /// # Errors
    /// [`Error::Invalid`] for another channel's PDU, a PDU of another kind, a Data First inside a
    /// message, or data past the announced total; [`Error::TooLong`] above the bound.
    pub fn push(&mut self, pdu: &DvcPdu) -> Result<Option<Vec<u8>>, Error> {
        let r = self.push_inner(pdu);
        if r.is_err() {
            self.partial = None;
        }
        r
    }

    fn push_inner(&mut self, pdu: &DvcPdu) -> Result<Option<Vec<u8>>, Error> {
        match pdu {
            DvcPdu::DataFirst {
                channel_id,
                total_length,
                data,
            } if *channel_id == self.channel_id => {
                if self.partial.is_some() {
                    return Err(Error::Invalid("data first inside a message"));
                }
                let total =
                    usize::try_from(*total_length).map_err(|_| Error::TooLong("DVC message"))?;
                if total > self.max_message {
                    return Err(Error::TooLong("DVC message"));
                }
                if data.len() > total {
                    return Err(Error::Invalid("data longer than total length"));
                }
                if data.len() == total {
                    return Ok(Some(data.clone()));
                }
                let mut buf = Vec::with_capacity(total.min(MAX_PREALLOC));
                buf.extend_from_slice(data);
                self.partial = Some((total, buf));
                Ok(None)
            }
            DvcPdu::Data { channel_id, data } if *channel_id == self.channel_id => {
                let Some((total, mut buf)) = self.partial.take() else {
                    if data.len() > self.max_message {
                        return Err(Error::TooLong("DVC message"));
                    }
                    return Ok(Some(data.clone()));
                };
                if buf.len() + data.len() > total {
                    return Err(Error::Invalid("data longer than total length"));
                }
                buf.extend_from_slice(data);
                if buf.len() == total {
                    return Ok(Some(buf));
                }
                self.partial = Some((total, buf));
                Ok(None)
            }
            _ => Err(Error::Invalid("PDU for this reassembler")),
        }
    }
}

/// The `cbId` / `Len` code for the narrowest width holding `v`.
fn width_code(v: u32) -> u8 {
    match v {
        0..=0xFF => 0,
        0x100..=0xFFFF => 1,
        _ => 2,
    }
}

fn width_len(v: u32) -> usize {
    match width_code(v) {
        0 => 1,
        1 => 2,
        _ => 4,
    }
}

fn put_uint(out: &mut Vec<u8>, code: u8, v: u32) {
    let bytes = v.to_le_bytes();
    out.extend_from_slice(&bytes[..width_len_of_code(code)]);
}

fn width_len_of_code(code: u8) -> usize {
    match code {
        0 => 1,
        1 => 2,
        _ => 4,
    }
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// A variable-width unsigned integer from a `cbId` / `Len` code.
    fn uint(&mut self, code: u8) -> Result<u32, Error> {
        match code {
            0 => Ok(u32::from(self.u8()?)),
            1 => Ok(u32::from(self.u16()?)),
            2 => self.u32(),
            _ => Err(Error::Invalid("width code")),
        }
    }

    fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing octets"))
        }
    }
}
