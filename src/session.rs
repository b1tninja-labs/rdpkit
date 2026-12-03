//! A client-side, sans-I/O session state machine for the MS-RDPBCGR basic connection sequence.
//!
//! The caller feeds received octets to [`Session::feed`] in any split (one octet at a time,
//! several PDUs coalesced, a PDU cut anywhere) and drains [`Session::poll_transmit`] and
//! [`Session::poll_event`]. The session owns no socket and no timer. The Hyper-V socket that
//! would carry the octets is a transport and stays outside this crate: row `rdp.transport` is
//! only half built here (see `docs/notes/session.md`).
//!
//! The sequence driven, with the specification sections each step was checked against
//! (MS-RDPBCGR 1.3.1.1 for the order): X.224 Connection Request / Confirm (2.2.1.1, 2.2.1.2),
//! MCS Connect Initial / Response with the GCC blocks (2.2.1.3, 2.2.1.4), Erect Domain Request
//! (2.2.1.5, dump 4.1.5), Attach User Request / Confirm (2.2.1.6, 2.2.1.7, dumps 4.1.6, 4.1.7),
//! Channel Join Request / Confirm (2.2.1.8, 2.2.1.9, dumps 4.1.8.x), Demand / Confirm Active
//! (2.2.1.13) and the finalization PDUs (2.2.1.14 to 2.2.1.22), ending in [`State::Active`].
//!
//! Only the Send Data PDUs and the four connection-time MCS PDUs above are PER-encoded here
//! ([`McsPdu`]); the layouts come from the section 4 dumps and T.125 clause 7, see the notes.
//!
//! Beyond the basic connection sequence the session drives, with `docs/notes/session.md` saying
//! what was read and what is a decision: the Client Info PDU (credentials from the caller through
//! [`Session::set_client_info`], redacted in `Debug`), the licensing exchange as events (the
//! `STATUS_VALID_CLIENT` alert ends it), a typed Demand Active and a Confirm Active built from a
//! caller-supplied or [`default_capabilities`] list, typed slow-path and fast-path updates
//! (orders through a session-held [`crate::orders::OrderDecoder`], bitmap, palette, pointer,
//! surface commands, Set Error Info, Save Session Info and the other Data PDUs), static channel
//! reassembly, dynamic channel PDUs on `drdynvc`, Server Redirection, Server Heartbeat,
//! Deactivate All with the re-exchange, and client input (slow path and fast path).
//!
//! The MCS message channel (2.2.1.4.5) is joined when the server grants it, after the I/O
//! channel and before the static channels (3.2.5.3.8), provided the Connect Initial carried
//! `CS_MCS_MSGCHANNEL`; the heartbeat, auto-detect and multitransport PDUs are read from it only.
//! The Connect Initial is sent with the `serverSelectedProtocol` the server returned (2.2.1.3.2).
//! The server's finalization PDUs must arrive in the order of 1.3.1.1.
//!
//! Out of scope, stated as such: Standard RDP Security (a server that selects an encryption
//! method or level is refused), the Persistent Key List, answering auto-detect, heartbeat,
//! multitransport and licensing requests (surfaced as events), compressed Data PDUs and
//! compressed fast-path updates (refused, [`Error::Unsupported`]).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::caps::{CapabilitySet, INPUT_FLAG_FASTPATH_INPUT, INPUT_FLAG_FASTPATH_INPUT2};
use crate::channel::Reassembler as ChannelReassembler;
use crate::display::{UPDATETYPE_BITMAP, UPDATETYPE_PALETTE, parse_bitmap_update};
use crate::dvc::{DvcPdu, DvcReassembler, Sender as DvcSender};
use crate::fastpath::{
    DEFAULT_MAX_REASSEMBLED, InputPdu as FastInputPdu, OutputPdu, Reassembler as FastReassembler,
    UpdateCode, bitmap_rects,
};
use crate::gcc::{
    ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, ServerBlock,
    requests_message_channel, server_message_channel_id, with_server_selected_protocol,
};
use crate::info::{
    AF_INET, ClientInfoPdu, ExtendedInfo, HeaderForm, INFO_DISABLECTRLALTDEL,
    INFO_ENABLEWINDOWSKEY, INFO_LOGONNOTIFY, INFO_MOUSE, INFO_UNICODE, InfoPacket, LicenseDataPdu,
    LicensePdu, Password, SEC_ENCRYPT, SEC_INFO_PKT, SEC_LICENSE_PKT, STATUS_VALID_CLIENT,
    SecurityHeader,
};
use crate::input::{FastPathEvent, InputPduData};
use crate::mcs::{ConnectInitial, ConnectResponse, McsResult};
use crate::orders::{Order, OrderDecoder, UPDATETYPE_ORDERS};
use crate::redirect::{
    AutoDetectRequest, AutoDetectResponse, EnhancedServerRedirection, HeartbeatPdu,
    InitiateMultitransportRequest, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_HEARTBEAT,
    SEC_REDIRECTION_PKT, SEC_TRANSPORT_REQ, ServerRedirectionPacket,
};
use crate::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries,
    PDUTYPE_CONFIRMACTIVEPDU, PDUTYPE_DATAPDU, PDUTYPE_DEACTIVATEALLPDU, PDUTYPE_DEMANDACTIVEPDU,
    PDUTYPE_SERVER_REDIR_PKT, SERVER_CHANNEL_ID, STREAM_LOW, ShareControlHeader, SharePdu,
    Synchronize,
};
use crate::update::{
    AutoReconnectStatus, ErrorInfo, MonitorLayout, PDUTYPE2_ARC_STATUS, PDUTYPE2_MONITOR_LAYOUT,
    PDUTYPE2_PLAY_SOUND, PDUTYPE2_POINTER, PDUTYPE2_SAVE_SESSION_INFO, PDUTYPE2_SET_ERROR_INFO,
    PDUTYPE2_SET_KEYBOARD_IME_STATUS, PDUTYPE2_SET_KEYBOARD_INDICATORS, PDUTYPE2_UPDATE, PlaySound,
    PointerUpdate, SaveSessionInfo, SetKeyboardImeStatus, SetKeyboardIndicators, SurfaceCommand,
    SynchronizeUpdate, UPDATETYPE_SYNCHRONIZE,
};
use crate::x224::{ConnectionConfirm, ConnectionRequest, NegData, TPKT_HEADER_LEN};

/// The X.224 Data TPDU that follows the TPKT header (`02 f0 80`), as in every section 4 dump.
const X224_DATA: [u8; 3] = [0x02, 0xF0, 0x80];
/// `UserId` is carried as the value minus 1001 (T.125 `UserId`, dump 4.1.7).
const USER_ID_BASE: u16 = 1001;
const CHOICE_ERECT_DOMAIN: u8 = 1;
const CHOICE_ATTACH_USER_REQUEST: u8 = 10;
const CHOICE_ATTACH_USER_CONFIRM: u8 = 11;
const CHOICE_CHANNEL_JOIN_REQUEST: u8 = 14;
const CHOICE_CHANNEL_JOIN_CONFIRM: u8 = 15;
const CHOICE_SEND_DATA_REQUEST: u8 = 25;
const CHOICE_SEND_DATA_INDICATION: u8 = 26;
/// `DataPriority` high, as in the client dumps.
const PRIORITY_HIGH: u8 = 1;
/// `Segmentation` begin | end, as in the dumps.
const SEGMENTATION_BEGIN_END: u8 = 3;
/// `PROTOCOL_RDP`: no TLS or `CredSSP` between the Connection Confirm and the Connect Initial.
const PROTOCOL_RDP: u32 = 0;

// ---------------------------------------------------------------------------------------------
// MCS domain PDUs (PER, ALIGNED)
// ---------------------------------------------------------------------------------------------

/// The MCS domain PDUs of the connection sequence, PER-encoded without the TPKT and X.224
/// headers. Any other `DomainMCSPDU` choice decodes as [`Error::Unsupported`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McsPdu {
    /// `ErectDomainRequest` (T.125 clause 7, choice 1).
    ErectDomainRequest {
        /// `subHeight`.
        sub_height: u32,
        /// `subInterval`.
        sub_interval: u32,
    },
    /// `AttachUserRequest` (choice 10).
    AttachUserRequest,
    /// `AttachUserConfirm` (choice 11).
    AttachUserConfirm {
        /// `result`.
        result: McsResult,
        /// `initiator`, optional in T.125.
        initiator: Option<u16>,
    },
    /// `ChannelJoinRequest` (choice 14).
    ChannelJoinRequest {
        /// `initiator`.
        initiator: u16,
        /// `channelId`.
        channel_id: u16,
    },
    /// `ChannelJoinConfirm` (choice 15).
    ChannelJoinConfirm {
        /// `result`.
        result: McsResult,
        /// `initiator`.
        initiator: u16,
        /// `requested`.
        requested: u16,
        /// `channelId`, optional in T.125.
        channel_id: Option<u16>,
    },
    /// `SendDataRequest` (choice 25, client to server) or `SendDataIndication` (choice 26).
    SendData {
        /// `true` for the indication, `false` for the request.
        indication: bool,
        /// `initiator`.
        initiator: u16,
        /// `channelId`.
        channel_id: u16,
        /// `dataPriority`, 0 (top) to 3 (low).
        data_priority: u8,
        /// `segmentation`: bit 1 is begin, bit 0 is end (3 is begin | end).
        segmentation: u8,
        /// `userData`.
        user_data: Vec<u8>,
    },
}

fn put_user_id(out: &mut Vec<u8>, id: u16) -> Result<(), Error> {
    let v = id
        .checked_sub(USER_ID_BASE)
        .ok_or(Error::Invalid("UserId below 1001"))?;
    out.extend_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put_semi_constrained(out: &mut Vec<u8>, v: u32) {
    let be = v.to_be_bytes();
    let skip = be.iter().take(3).take_while(|b| **b == 0).count();
    out.push(u8::try_from(4 - skip).unwrap_or(4));
    out.extend_from_slice(&be[skip..]);
}

fn put_length(out: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    match len {
        0..=127 => out.push(u8::try_from(len).map_err(|_| Error::TooLong("userData"))?),
        128..=16383 => {
            let [hi, lo] = u16::try_from(len)
                .map_err(|_| Error::TooLong("userData"))?
                .to_be_bytes();
            out.extend_from_slice(&[0x80 | hi, lo]);
        }
        _ => return Err(Error::TooLong("userData")),
    }
    Ok(())
}

/// Bounds-checked cursor over a PER-encoded PDU.
struct PerReader<'a>(&'a [u8]);

impl<'a> PerReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn user_id(&mut self) -> Result<u16, Error> {
        self.u16()?
            .checked_add(USER_ID_BASE)
            .ok_or(Error::Invalid("UserId"))
    }
    fn semi_constrained(&mut self) -> Result<u32, Error> {
        let len = usize::from(self.u8()?);
        if len == 0 || len > 4 {
            return Err(Error::Unsupported("INTEGER length"));
        }
        Ok(self
            .take(len)?
            .iter()
            .fold(0u32, |acc, b| (acc << 8) | u32::from(*b)))
    }
    fn length(&mut self) -> Result<usize, Error> {
        let b = self.u8()?;
        match b >> 6 {
            0 | 1 => Ok(usize::from(b)),
            2 => Ok(usize::from(u16::from_be_bytes([b & 0x3F, self.u8()?]))),
            _ => Err(Error::Unsupported("fragmented PER length")),
        }
    }
    fn done(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("octets after MCS PDU"))
        }
    }
}

/// `Result` is four bits: the last bit of the first octet and the top three of the second.
fn split_result(first: u8, second: u8) -> McsResult {
    let v = ((first & 1) << 3) | (second >> 5);
    McsResult::from_u8(v)
}

impl McsResult {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Successful,
            1 => Self::DomainMerging,
            2 => Self::DomainNotHierarchical,
            3 => Self::NoSuchChannel,
            4 => Self::NoSuchDomain,
            5 => Self::NoSuchUser,
            6 => Self::NotAdmitted,
            7 => Self::OtherUserId,
            8 => Self::ParametersUnacceptable,
            9 => Self::TokenNotAvailable,
            10 => Self::TokenNotPossessed,
            11 => Self::TooManyChannels,
            12 => Self::TooManyTokens,
            13 => Self::TooManyUsers,
            14 => Self::UnspecifiedFailure,
            _ => Self::UserRejected,
        }
    }
}

impl McsPdu {
    /// Encode the PDU, without TPKT and X.224 headers.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `UserId` below 1001 or a priority or segmentation out of
    /// range, [`Error::TooLong`] when `user_data` exceeds the 16383-octet PER length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::ErectDomainRequest {
                sub_height,
                sub_interval,
            } => {
                out.push(CHOICE_ERECT_DOMAIN << 2);
                put_semi_constrained(&mut out, *sub_height);
                put_semi_constrained(&mut out, *sub_interval);
            }
            Self::AttachUserRequest => out.push(CHOICE_ATTACH_USER_REQUEST << 2),
            Self::AttachUserConfirm { result, initiator } => {
                let r = *result as u8;
                out.push(
                    (CHOICE_ATTACH_USER_CONFIRM << 2)
                        | (u8::from(initiator.is_some()) << 1)
                        | (r >> 3),
                );
                out.push((r & 7) << 5);
                if let Some(id) = initiator {
                    put_user_id(&mut out, *id)?;
                }
            }
            Self::ChannelJoinRequest {
                initiator,
                channel_id,
            } => {
                out.push(CHOICE_CHANNEL_JOIN_REQUEST << 2);
                put_user_id(&mut out, *initiator)?;
                out.extend_from_slice(&channel_id.to_be_bytes());
            }
            Self::ChannelJoinConfirm {
                result,
                initiator,
                requested,
                channel_id,
            } => {
                let r = *result as u8;
                out.push(
                    (CHOICE_CHANNEL_JOIN_CONFIRM << 2)
                        | (u8::from(channel_id.is_some()) << 1)
                        | (r >> 3),
                );
                out.push((r & 7) << 5);
                put_user_id(&mut out, *initiator)?;
                out.extend_from_slice(&requested.to_be_bytes());
                if let Some(c) = channel_id {
                    out.extend_from_slice(&c.to_be_bytes());
                }
            }
            Self::SendData {
                indication,
                initiator,
                channel_id,
                data_priority,
                segmentation,
                user_data,
            } => {
                if *data_priority > 3 || *segmentation > 3 {
                    return Err(Error::Invalid("dataPriority or segmentation"));
                }
                let choice = if *indication {
                    CHOICE_SEND_DATA_INDICATION
                } else {
                    CHOICE_SEND_DATA_REQUEST
                };
                out.push(choice << 2);
                put_user_id(&mut out, *initiator)?;
                out.extend_from_slice(&channel_id.to_be_bytes());
                out.push((data_priority << 6) | (segmentation << 4));
                put_length(&mut out, user_data.len())?;
                out.extend_from_slice(user_data);
            }
        }
        Ok(out)
    }

    /// Decode one PDU that is exactly `buf`, without TPKT and X.224 headers.
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`] for trailing octets or a bad `UserId`, and
    /// [`Error::Unsupported`] for any `DomainMCSPDU` choice not listed on [`McsPdu`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = PerReader(buf);
        let first = r.u8()?;
        let pdu = match first >> 2 {
            CHOICE_ERECT_DOMAIN => Self::ErectDomainRequest {
                sub_height: r.semi_constrained()?,
                sub_interval: r.semi_constrained()?,
            },
            CHOICE_ATTACH_USER_REQUEST => Self::AttachUserRequest,
            CHOICE_ATTACH_USER_CONFIRM => {
                let result = split_result(first, r.u8()?);
                let initiator = if first & 2 != 0 {
                    Some(r.user_id()?)
                } else {
                    None
                };
                Self::AttachUserConfirm { result, initiator }
            }
            CHOICE_CHANNEL_JOIN_REQUEST => Self::ChannelJoinRequest {
                initiator: r.user_id()?,
                channel_id: r.u16()?,
            },
            CHOICE_CHANNEL_JOIN_CONFIRM => {
                let result = split_result(first, r.u8()?);
                let initiator = r.user_id()?;
                let requested = r.u16()?;
                let channel_id = if first & 2 != 0 { Some(r.u16()?) } else { None };
                Self::ChannelJoinConfirm {
                    result,
                    initiator,
                    requested,
                    channel_id,
                }
            }
            c @ (CHOICE_SEND_DATA_REQUEST | CHOICE_SEND_DATA_INDICATION) => {
                let initiator = r.user_id()?;
                let channel_id = r.u16()?;
                let flags = r.u8()?;
                if flags & 0x0F != 0 {
                    return Err(Error::Invalid("SendData padding"));
                }
                let len = r.length()?;
                let user_data = r.take(len)?.to_vec();
                Self::SendData {
                    indication: c == CHOICE_SEND_DATA_INDICATION,
                    initiator,
                    channel_id,
                    data_priority: flags >> 6,
                    segmentation: (flags >> 4) & 3,
                    user_data,
                }
            }
            _ => return Err(Error::Unsupported("DomainMCSPDU choice")),
        };
        if first & 3 != 0
            && matches!(
                pdu,
                Self::ErectDomainRequest { .. }
                    | Self::AttachUserRequest
                    | Self::ChannelJoinRequest { .. }
                    | Self::SendData { .. }
            )
        {
            return Err(Error::Invalid("MCS padding"));
        }
        r.done()?;
        Ok(pdu)
    }

    /// Encode with the TPKT header and the X.224 Data TPDU, ready to send.
    ///
    /// # Errors
    /// As [`Self::encode`]; [`Error::TooLong`] if the packet exceeds 65535 octets.
    pub fn to_packet(&self) -> Result<Vec<u8>, Error> {
        packet(&self.encode()?)
    }
}

fn packet(payload: &[u8]) -> Result<Vec<u8>, Error> {
    let total = TPKT_HEADER_LEN + X224_DATA.len() + payload.len();
    let total = u16::try_from(total).map_err(|_| Error::TooLong("TPKT"))?;
    let mut out = Vec::with_capacity(usize::from(total));
    out.extend_from_slice(&[3, 0]);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&X224_DATA);
    out.extend_from_slice(payload);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// The largest static or dynamic channel message the session reassembles.
const MAX_CHANNEL_MESSAGE: usize = 4 * 1024 * 1024;
/// The chunk size used for static channel traffic the session sends: `CHANNEL_CHUNK_LENGTH`.
/// The server's `VCChunkSize` is not read back (see the notes).
const SEND_CHUNK: usize = crate::channel::CHANNEL_CHUNK_LENGTH;
/// The `ChannelName` of the dynamic virtual channel transport, padded with NULs.
const DRDYNVC: [u8; 8] = *b"drdynvc\0";

/// What the caller supplies up front. Nothing here is a credential; credentials arrive through
/// [`Session::set_client_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The X.224 Connection Request to send first.
    pub connection_request: ConnectionRequest,
    /// The MCS Connect Initial, its `user_data` already a GCC Conference Create Request.
    pub connect_initial: ConnectInitial,
    /// The capability sets to answer a Demand Active with. Empty means
    /// [`default_capabilities`] for a 1024x768 desktop.
    pub capabilities: Vec<CapabilitySet>,
    /// The `sourceDescriptor` of the Confirm Active.
    pub source_descriptor: Vec<u8>,
}

/// A capability list for a Confirm Active, with the values the MS-RDPBCGR 4.1.13 annotated
/// Confirm Active shows for each set it contains (General, Bitmap, Order with no order support,
/// Pointer, Input, Virtual Channel, Share, Color Cache, Sound, Font, Brush, Control, Window
/// Activation). The Input set additionally advertises `INPUT_FLAG_FASTPATH_INPUT2` and the
/// General set carries `FASTPATH_OUTPUT_SUPPORTED` (bit 0 of the dump's `extraFlags`), so the
/// server may use fast-path both ways.
///
/// The General `extraFlags` are the dump's `0x041d` less `ENC_SALTED_CHECKSUM` (0x0010):
/// salted MAC generation belongs to Standard RDP Security, which the session refuses, so the
/// flag would advertise something it never does. The others are honoured:
/// `FASTPATH_OUTPUT_SUPPORTED` (fast-path output is decoded), `NO_BITMAP_COMPRESSION_HDR`
/// ([`crate::display`] reads bitmap data without the compressed header),
/// `LONG_CREDENTIALS_SUPPORTED` (the Save Session Info decoder takes the long logon form) and
/// `AUTORECONNECT_SUPPORTED` (the cookie reaches the caller in [`Event::SessionInfo`]; the
/// session itself never reconnects, the caller does). No bitmap cache sets are included, which is only sound
/// because no order support is advertised: unverified against a server.
#[must_use]
pub fn default_capabilities(desktop_width: u16, desktop_height: u16) -> Vec<CapabilitySet> {
    use crate::caps::{
        Bitmap, Brush, ColorCache, Control as ControlCaps, Font, General,
        INPUT_FLAG_FASTPATH_INPUT2, INPUT_FLAG_MOUSEX, INPUT_FLAG_SCANCODES, INPUT_FLAG_UNICODE,
        Input, ORDER_SUPPORT_LEN, Order, Pointer, Share as ShareCaps, Sound, VirtualChannel,
        WindowActivation,
    };
    alloc::vec![
        CapabilitySet::General(General {
            os_major_type: 1,
            os_minor_type: 3,
            protocol_version: 0x0200,
            extra_flags: 0x040d,
            refresh_rect_support: 0,
            suppress_output_support: 0,
        }),
        CapabilitySet::Bitmap(Bitmap {
            preferred_bits_per_pixel: 24,
            receive_1_bit_per_pixel: 1,
            receive_4_bits_per_pixel: 1,
            receive_8_bits_per_pixel: 1,
            desktop_width,
            desktop_height,
            desktop_resize_flag: 1,
            bitmap_compression_flag: 1,
            high_color_flags: 0,
            drawing_flags: 0,
            multiple_rectangle_support: 1,
        }),
        CapabilitySet::Order(Order {
            desktop_save_x_granularity: 1,
            desktop_save_y_granularity: 20,
            maximum_order_level: 1,
            number_fonts: 0,
            order_flags: 0x002a,
            order_support: [0; ORDER_SUPPORT_LEN],
            order_support_ex_flags: 0,
            desktop_save_size: 0,
            text_ansi_code_page: 0,
        }),
        CapabilitySet::Pointer(Pointer {
            color_pointer_flag: 1,
            color_pointer_cache_size: 20,
            pointer_cache_size: Some(21),
        }),
        CapabilitySet::Input(Input {
            input_flags: INPUT_FLAG_SCANCODES
                | INPUT_FLAG_MOUSEX
                | INPUT_FLAG_UNICODE
                | INPUT_FLAG_FASTPATH_INPUT2,
            keyboard_layout: 0x0409,
            keyboard_type: 4,
            keyboard_sub_type: 0,
            keyboard_function_key: 12,
            ime_file_name: [0; crate::caps::IME_FILE_NAME_LEN],
        }),
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: 0,
            vc_chunk_size: None,
        }),
        CapabilitySet::Share(ShareCaps { node_id: 0 }),
        CapabilitySet::ColorCache(ColorCache {
            color_table_cache_size: 6,
        }),
        CapabilitySet::Sound(Sound { sound_flags: 1 }),
        CapabilitySet::Font(Font {
            font_support_flags: Some(1),
        }),
        CapabilitySet::Brush(Brush {
            brush_support_level: 1,
        }),
        CapabilitySet::Control(ControlCaps {
            control_flags: 0,
            remote_detach_flag: 0,
            control_interest: 2,
            detach_interest: 2,
        }),
        CapabilitySet::WindowActivation(WindowActivation {
            help_key_flag: 0,
            help_key_index_flag: 0,
            help_extended_key_flag: 0,
            window_manager_key_flag: 0,
        }),
    ]
}

/// A Client Info packet for `user_name`, `domain` and `password`, with `INFO_UNICODE`,
/// `INFO_MOUSE`, `INFO_DISABLECTRLALTDEL`, `INFO_LOGONNOTIFY` and `INFO_ENABLEWINDOWSKEY`, the
/// en-US language identifier (0x0409) as `CodePage`, no shell or working directory and an
/// empty IPv4 client address and directory. Those choices are this crate's, not the
/// specification's; edit the returned fields to change them. The password is redacted from
/// `Debug`.
#[must_use]
pub fn client_info(domain: &str, user_name: &str, password: Password) -> InfoPacket {
    InfoPacket {
        code_page: 0x0409,
        flags: INFO_UNICODE
            | INFO_MOUSE
            | INFO_DISABLECTRLALTDEL
            | INFO_LOGONNOTIFY
            | INFO_ENABLEWINDOWSKEY,
        domain: domain.into(),
        user_name: user_name.into(),
        password,
        alternate_shell: String::new(),
        working_dir: String::new(),
        extra: Some(ExtendedInfo::new(AF_INET, "", "")),
    }
}

/// Where the session is in the connection sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Connection Request sent, waiting for the Connection Confirm.
    AwaitConnectionConfirm,
    /// The server selected TLS or `CredSSP`: the caller runs it, then calls
    /// [`Session::security_upgrade_done`].
    AwaitSecurityUpgrade,
    /// Connect Initial sent, waiting for the Connect Response.
    AwaitConnectResponse,
    /// Erect Domain and Attach User sent, waiting for the Attach User Confirm.
    AwaitAttachUserConfirm,
    /// Channel Join Requests go out one at a time; waiting for the confirm of the current one.
    JoiningChannels,
    /// All channels joined. The Client Info PDU goes out (when set with
    /// [`Session::set_client_info`]), licensing runs, and a Demand Active ends this state. Also
    /// the state after a Deactivate All.
    AwaitDemandActive,
    /// Confirm Active and the client finalization PDUs sent, waiting for the server's.
    Finalizing,
    /// The Font Map was received: the connection is finalized.
    Active,
    /// A previous call returned an error; the session accepts no more input.
    Failed,
}

/// Something the caller should act on, in order of occurrence.
// `Share` carries a decoded PDU with its capability list; boxing it would only add a deref.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The Connection Confirm arrived; `selected_protocol` is 0 when it carried no negotiation.
    ConnectionConfirmed {
        /// `selectedProtocol`.
        selected_protocol: u32,
    },
    /// The Connect Response arrived and its GCC blocks were read.
    BasicSettingsExchanged {
        /// The I/O (global) channel ID (`MCSChannelId` of the server network data).
        io_channel_id: u16,
        /// The static virtual channel IDs, in the order the client requested them.
        static_channel_ids: Vec<u16>,
    },
    /// The Attach User Confirm arrived.
    UserAttached {
        /// The user channel ID.
        user_id: u16,
    },
    /// A Channel Join Confirm arrived and was successful.
    ChannelJoined {
        /// The channel ID.
        channel_id: u16,
    },
    /// Every channel is joined; the session now waits for the Demand Active.
    ChannelsConnected,
    /// The Client Info PDU was queued for sending (the credentials are not repeated here).
    ClientInfoSent,
    /// A licensing PDU other than the `STATUS_VALID_CLIENT` alert. The caller answers with
    /// [`Session::send_license_pdu`] and the MS-RDPELE logic, which this crate does not hold.
    License(LicensePdu),
    /// The server's `ERROR_ALERT` with `STATUS_VALID_CLIENT`: licensing is over.
    LicensingComplete,
    /// Send Data on the I/O channel before the Demand Active that is neither a Demand Active nor
    /// a licensing, redirection, heartbeat, auto-detect or multitransport PDU the session
    /// understands (including anything that does not decode as one).
    GlobalChannelData(Vec<u8>),
    /// A whole message of a static virtual channel (chunks reassembled), other than `drdynvc`,
    /// or a PDU on the MCS message channel that is none of the heartbeat, auto-detect or
    /// multitransport PDUs (it is handed out whole, security header included).
    ChannelData {
        /// The channel ID.
        channel_id: u16,
        /// The reassembled message.
        data: Vec<u8>,
    },
    /// A dynamic virtual channel PDU from the server that is not a data PDU (capabilities,
    /// create, close, soft sync).
    Dvc(DvcPdu),
    /// A whole dynamic channel message, reassembled from Data First and Data PDUs.
    DvcMessage {
        /// The dynamic channel ID.
        channel_id: u32,
        /// The message.
        data: Vec<u8>,
    },
    /// A Demand Active arrived and the Confirm Active and finalization PDUs were queued.
    DemandActive {
        /// The `shareID`.
        share_id: u32,
    },
    /// The server's capability sets from the Demand Active, typed, and its `sessionId`.
    ServerCapabilities {
        /// `capabilitySets`.
        capabilities: Vec<CapabilitySet>,
        /// `sessionId`.
        session_id: u32,
    },
    /// A share PDU received from the Demand Active on that has no typed event of its own (the
    /// finalization PDUs, unknown Data PDU types).
    Share(SharePdu),
    /// Drawing orders, slow path or fast path, decoded with the session's stateful decoder.
    Orders(Vec<Order>),
    /// A Bitmap Update (`TS_UPDATE_BITMAP_DATA` from `updateType`), validated; walk it with
    /// [`crate::display::parse_bitmap_update`] or apply it with
    /// [`crate::display::Framebuffer::apply_bitmap_update`].
    Bitmap(Vec<u8>),
    /// A Palette Update body (from `updateType`), for
    /// [`crate::display::Framebuffer::apply_palette_update`].
    Palette(Vec<u8>),
    /// The Synchronize update.
    SynchronizeUpdate,
    /// A pointer update.
    Pointer(PointerUpdate),
    /// Fast-path Surface Commands.
    SurfaceCommands(Vec<SurfaceCommand>),
    /// Set Error Info: why the server is about to disconnect.
    ErrorInfo(ErrorInfo),
    /// Save Session Info (logon notification).
    SessionInfo(SaveSessionInfo),
    /// Set Keyboard Indicators.
    KeyboardIndicators(SetKeyboardIndicators),
    /// Set Keyboard IME Status.
    KeyboardImeStatus(SetKeyboardImeStatus),
    /// Play Sound.
    PlaySound(PlaySound),
    /// Monitor Layout.
    MonitorLayout(MonitorLayout),
    /// Auto-Reconnect Status.
    AutoReconnectStatus(AutoReconnectStatus),
    /// A Server Redirection PDU, standard or enhanced form. The session does not reconnect: the
    /// caller drops this connection and starts a new one with the packet's fields.
    Redirect(ServerRedirectionPacket),
    /// A Server Heartbeat PDU, from the MCS message channel.
    Heartbeat(HeartbeatPdu),
    /// An Auto-Detect Request, from the MCS message channel. The session does not answer it; see
    /// [`Session::send_autodetect_response`].
    AutoDetect(AutoDetectRequest),
    /// An Initiate Multitransport Request, from the MCS message channel. Not answered by the
    /// session.
    Multitransport(InitiateMultitransportRequest),
    /// The Deactivate All PDU arrived; the session waits for a new Demand Active and repeats
    /// the capability exchange and finalization (MS-RDPBCGR 1.3.1.3).
    DeactivateAll,
    /// The connection is finalized.
    Active,
}

/// The client connection state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
pub struct Session {
    config: Config,
    state: State,
    rx: Vec<u8>,
    tx: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    user_id: u16,
    io_channel_id: u16,
    join_list: Vec<u16>,
    join_next: usize,
    share_id: u32,
    /// How many of the server's finalization PDUs (Synchronize, Control Cooperate, Control
    /// Granted Control, Font Map, in that order) have arrived.
    final_stage: u8,
    /// The protocols the Connection Request asked for (0 when it carried no negotiation).
    requested_protocols: u32,
    /// The protocol the server selected (0 when none was negotiated).
    selected_protocol: u32,
    /// Whether the Connect Initial's GCC data decoded, so that the requested channel list is
    /// known and the server's `channelIdArray` can be checked against it.
    request_known: bool,
    /// Whether the Connect Initial carried `CS_MCS_MSGCHANNEL`.
    requests_msg_channel: bool,
    /// The MCS message channel, 0 when none was granted (2.2.1.4.5).
    message_channel_id: u16,
    client_info: Option<InfoPacket>,
    info_sent: bool,
    requested_channels: Vec<[u8; 8]>,
    static_channels: Vec<(u16, [u8; 8])>,
    chan_rx: Vec<(u16, ChannelReassembler)>,
    dvc_rx: Vec<(u32, DvcReassembler)>,
    orders: OrderDecoder,
    fast_rx: FastReassembler,
    server_fastpath_input: bool,
}

impl Session {
    /// Start a session; the Connection Request is queued for [`Self::poll_transmit`].
    ///
    /// # Errors
    /// Errors of encoding the Connection Request.
    pub fn new(config: Config) -> Result<Self, Error> {
        let mut tx = VecDeque::new();
        tx.push_back(config.connection_request.encode()?);
        // The requested channel names, to find `drdynvc` among the server's channel IDs. A
        // Connect Initial whose GCC data does not decode just means no names are known.
        let request = ConferenceCreateRequest::decode(&config.connect_initial.user_data).ok();
        let request_known = request.is_some();
        let requests_msg_channel = request
            .as_ref()
            .is_some_and(|r| requests_message_channel(&r.blocks));
        let requested_channels: Vec<[u8; 8]> = request
            .map(|r| {
                r.blocks
                    .into_iter()
                    .filter_map(|b| match b {
                        ClientBlock::Network(n) => Some(n.channels),
                        _ => None,
                    })
                    .flatten()
                    .map(|c| c.name)
                    .collect()
            })
            .unwrap_or_default();
        let requested_protocols = config
            .connection_request
            .neg_req
            .map_or(PROTOCOL_RDP, |n| n.requested_protocols);
        Ok(Self {
            config,
            state: State::AwaitConnectionConfirm,
            rx: Vec::new(),
            tx,
            events: VecDeque::new(),
            user_id: 0,
            io_channel_id: 0,
            join_list: Vec::new(),
            join_next: 0,
            share_id: 0,
            final_stage: 0,
            requested_protocols,
            selected_protocol: PROTOCOL_RDP,
            request_known,
            requests_msg_channel,
            message_channel_id: 0,
            client_info: None,
            info_sent: false,
            requested_channels,
            static_channels: Vec::new(),
            chan_rx: Vec::new(),
            dvc_rx: Vec::new(),
            orders: OrderDecoder::new(),
            fast_rx: FastReassembler::new(DEFAULT_MAX_REASSEMBLED),
            server_fastpath_input: false,
        })
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The next packet to send (one whole TPKT or fast-path PDU), if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Supply the credentials and settings of the Client Info PDU. It is sent, with a Basic
    /// security header carrying `SEC_INFO_PKT` and no encryption, as soon as every channel is
    /// joined. Without this call the caller sends its own with [`Self::send_channel_data`].
    ///
    /// # Errors
    /// [`Error::Invalid`] once the channels are joined.
    pub fn set_client_info(&mut self, info: InfoPacket) -> Result<(), Error> {
        if matches!(
            self.state,
            State::AwaitDemandActive | State::Finalizing | State::Active | State::Failed
        ) {
            return Err(Error::Invalid("channels already joined"));
        }
        self.client_info = Some(info);
        Ok(())
    }

    /// Tell the session that the TLS or `CredSSP` step the server selected is done; the
    /// Connect Initial is queued.
    ///
    /// # Errors
    /// [`Error::Invalid`] in any other state.
    pub fn security_upgrade_done(&mut self) -> Result<(), Error> {
        if self.state != State::AwaitSecurityUpgrade {
            return Err(Error::Invalid("no security upgrade pending"));
        }
        self.send_connect_initial()
    }

    /// Queue `data` as a Send Data Request on `channel_id` (for example a hand-built PDU on the
    /// I/O channel). The octets are sent as given, unchunked.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or after a failure.
    pub fn send_channel_data(&mut self, channel_id: u16, data: Vec<u8>) -> Result<(), Error> {
        if !matches!(
            self.state,
            State::AwaitDemandActive | State::Finalizing | State::Active
        ) {
            return Err(Error::Invalid("channels not joined"));
        }
        self.queue_send_data(channel_id, data)
    }

    /// Queue a licensing PDU (a Basic security header with `SEC_LICENSE_PKT`, no encryption) on
    /// the I/O channel. The content of the replies to a License Request is MS-RDPELE, which is
    /// not read here, so the caller builds them.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined; encoding errors.
    pub fn send_license_pdu(&mut self, pdu: LicensePdu) -> Result<(), Error> {
        let data = LicenseDataPdu {
            header: SecurityHeader::basic(SEC_LICENSE_PKT),
            pdu,
        }
        .encode()?;
        self.send_channel_data(self.io_channel_id, data)
    }

    /// Queue an Auto-Detect Response (Basic security header with `SEC_AUTODETECT_RSP`) on the
    /// MCS message channel, the only channel the flag may appear on (2.2.8.1.1.2.1). The caller
    /// builds the response; see the notes for why it is not automatic.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or when no message channel was granted.
    pub fn send_autodetect_response(&mut self, rsp: &AutoDetectResponse) -> Result<(), Error> {
        if self.message_channel_id == 0 {
            return Err(Error::Invalid("no message channel"));
        }
        let mut data = Vec::new();
        SecurityHeader::basic(SEC_AUTODETECT_RSP).encode_into(&mut data);
        data.extend_from_slice(&rsp.encode());
        self.send_channel_data(self.message_channel_id, data)
    }

    /// Queue one message on a static virtual channel, chunked with the Channel PDU Header.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or for a channel that was not joined.
    pub fn send_static_channel(&mut self, channel_id: u16, message: &[u8]) -> Result<(), Error> {
        if !self.static_channels.iter().any(|(id, _)| *id == channel_id) {
            return Err(Error::Invalid("not a joined static channel"));
        }
        for chunk in crate::channel::encode_chunks(message, SEND_CHUNK)? {
            self.send_channel_data(channel_id, chunk)?;
        }
        Ok(())
    }

    /// Queue a client-to-server dynamic channel PDU on the `drdynvc` static channel.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no `drdynvc` channel was requested and granted; encoding errors.
    pub fn send_dvc(&mut self, pdu: &DvcPdu) -> Result<(), Error> {
        let id = self
            .static_channels
            .iter()
            .find(|(_, n)| *n == DRDYNVC)
            .map(|(id, _)| *id)
            .ok_or(Error::Invalid("no drdynvc channel"))?;
        let bytes = pdu.encode()?;
        self.send_static_channel(id, &bytes)
    }

    /// Queue a slow-path input PDU.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the Confirm Active has been sent; encoding errors.
    pub fn send_input(&mut self, input: InputPduData) -> Result<(), Error> {
        if !matches!(self.state, State::Finalizing | State::Active) {
            return Err(Error::Invalid("capabilities not confirmed"));
        }
        self.queue_data_pdu(DataBody::Input(input))
    }

    /// Queue a Fast-Path Input Event PDU (unencrypted, one PDU for all `events`, at most 255).
    /// Allowed only when the server's Input capability set advertised `INPUT_FLAG_FASTPATH_INPUT`
    /// or `INPUT_FLAG_FASTPATH_INPUT2`; use [`Self::send_input`] otherwise.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the Demand Active was seen or when the server did not advertise
    /// fast-path input; encoding errors.
    pub fn send_fast_path_input(&mut self, events: &[FastPathEvent]) -> Result<(), Error> {
        if !matches!(self.state, State::Finalizing | State::Active) {
            return Err(Error::Invalid("capabilities not confirmed"));
        }
        if !self.server_fastpath_input {
            return Err(Error::Invalid("server did not advertise fast-path input"));
        }
        self.tx
            .push_back(FastInputPdu::from_events(events)?.encode()?);
        Ok(())
    }

    /// Consume received octets. Any split of the stream is accepted.
    ///
    /// # Errors
    /// The first error of a malformed or unexpected PDU; the session is then
    /// [`State::Failed`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self.state {
            State::Failed => return Err(Error::Invalid("session failed")),
            State::AwaitSecurityUpgrade => {
                return self.fail(Error::Invalid("octets before the security upgrade is done"));
            }
            _ => {}
        }
        self.rx.extend_from_slice(bytes);
        loop {
            let Some(&first) = self.rx.first() else {
                return Ok(());
            };
            let fast = first.trailing_zeros() >= 2
                && matches!(self.state, State::Finalizing | State::Active);
            let total = if fast {
                match crate::fastpath::pdu_length(&self.rx) {
                    Ok(t) => t,
                    Err(Error::Truncated) => return Ok(()),
                    Err(e) => return self.fail(e),
                }
            } else {
                if self.rx.len() < TPKT_HEADER_LEN {
                    return Ok(());
                }
                match crate::x224::decode_tpkt_header(&self.rx) {
                    Ok(t) => t,
                    Err(e) => return self.fail(e),
                }
            };
            if self.rx.len() < total {
                return Ok(());
            }
            let frame: Vec<u8> = self.rx.drain(..total).collect();
            let result = if fast {
                self.on_fast_path(&frame)
            } else {
                self.on_frame(&frame)
            };
            if let Err(e) = result {
                return self.fail(e);
            }
            if self.state == State::AwaitSecurityUpgrade && !self.rx.is_empty() {
                return self.fail(Error::Invalid("octets after the Connection Confirm"));
            }
        }
    }

    fn fail(&mut self, e: Error) -> Result<(), Error> {
        self.state = State::Failed;
        self.rx.clear();
        Err(e)
    }

    fn on_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        match self.state {
            State::AwaitConnectionConfirm => self.on_connection_confirm(frame),
            State::AwaitConnectResponse => self.on_connect_response(frame),
            State::AwaitSecurityUpgrade | State::Failed => Err(Error::Invalid("session state")),
            _ => {
                let payload = frame
                    .get(TPKT_HEADER_LEN..)
                    .and_then(|f| f.strip_prefix(&X224_DATA))
                    .ok_or(Error::Invalid("X.224 Data TPDU"))?;
                self.on_mcs(McsPdu::decode(payload)?)
            }
        }
    }

    fn on_connection_confirm(&mut self, frame: &[u8]) -> Result<(), Error> {
        let selected_protocol = match ConnectionConfirm::decode(frame)?.neg_data()? {
            Some(NegData::Failure { .. }) => {
                return Err(Error::Invalid("server refused the negotiation"));
            }
            Some(NegData::Response {
                selected_protocol, ..
            }) => selected_protocol,
            None => PROTOCOL_RDP,
        };
        self.selected_protocol = selected_protocol;
        self.events
            .push_back(Event::ConnectionConfirmed { selected_protocol });
        if selected_protocol == PROTOCOL_RDP {
            self.send_connect_initial()
        } else {
            self.state = State::AwaitSecurityUpgrade;
            Ok(())
        }
    }

    /// Queue the Connect Initial. Its `serverSelectedProtocol` is set to the protocol the server
    /// selected in its RDP Negotiation Response (2.2.1.3.2), whatever the caller pre-encoded.
    /// With nothing negotiated (selected 0) a request whose GCC data cannot be patched is sent
    /// as the caller built it; with TLS or `CredSSP` selected it is an error, because the
    /// request would carry the wrong protocol.
    fn send_connect_initial(&mut self) -> Result<(), Error> {
        let mut initial = self.config.connect_initial.clone();
        match with_server_selected_protocol(&initial.user_data, self.selected_protocol) {
            Ok(patched) => initial.user_data = patched,
            Err(e) if self.selected_protocol != PROTOCOL_RDP => return Err(e),
            Err(_) => {}
        }
        self.tx.push_back(initial.encode()?);
        self.state = State::AwaitConnectResponse;
        Ok(())
    }

    fn on_connect_response(&mut self, frame: &[u8]) -> Result<(), Error> {
        let rsp = ConnectResponse::decode(frame)?;
        if rsp.result != McsResult::Successful {
            return Err(Error::Invalid("Connect Response result"));
        }
        let gcc = ConferenceCreateResponse::decode(&rsp.user_data)?;
        // 2.2.1.4.5: a non-zero identifier is joined, zero means the channel does not exist.
        // The server sends the block only when the client sent CS_MCS_MSGCHANNEL.
        let message_channel = server_message_channel_id(&gcc.blocks)?.unwrap_or(0);
        let mut net = None;
        for block in gcc.blocks {
            match block {
                ServerBlock::Core(c) => {
                    // 3.2.5.3.4: the server echoes the requested protocols, the check that
                    // nothing tampered with the negotiation; absent means PROTOCOL_RDP.
                    if c.client_requested_protocols.unwrap_or(PROTOCOL_RDP)
                        != self.requested_protocols
                    {
                        return Err(Error::Invalid("clientRequestedProtocols"));
                    }
                }
                ServerBlock::Security(s) if s.encryption_method != 0 || s.encryption_level != 0 => {
                    return Err(Error::Unsupported("Standard RDP Security"));
                }
                ServerBlock::Network(n) => net = Some(n),
                _ => {}
            }
        }
        let net = net.ok_or(Error::Invalid("no server network data"))?;
        // Each identifier corresponds in position to a requested channel (2.2.1.4.4).
        if self.request_known && net.channel_ids.len() != self.requested_channels.len() {
            return Err(Error::Invalid(
                "channelIdArray length differs from the requested channels",
            ));
        }
        if self.requests_msg_channel {
            self.message_channel_id = message_channel;
        }
        self.io_channel_id = net.mcs_channel_id;
        self.static_channels = net
            .channel_ids
            .iter()
            .zip(&self.requested_channels)
            .map(|(id, name)| (*id, *name))
            .collect();
        self.events.push_back(Event::BasicSettingsExchanged {
            io_channel_id: net.mcs_channel_id,
            static_channel_ids: net.channel_ids.clone(),
        });
        self.join_list = net.channel_ids;
        self.tx.push_back(
            McsPdu::ErectDomainRequest {
                sub_height: 0,
                sub_interval: 0,
            }
            .to_packet()?,
        );
        self.tx.push_back(McsPdu::AttachUserRequest.to_packet()?);
        self.state = State::AwaitAttachUserConfirm;
        Ok(())
    }

    fn on_mcs(&mut self, pdu: McsPdu) -> Result<(), Error> {
        match (self.state, pdu) {
            (State::AwaitAttachUserConfirm, McsPdu::AttachUserConfirm { result, initiator }) => {
                if result != McsResult::Successful {
                    return Err(Error::Invalid("Attach User Confirm result"));
                }
                self.user_id = initiator.ok_or(Error::Invalid("Attach User Confirm initiator"))?;
                self.events.push_back(Event::UserAttached {
                    user_id: self.user_id,
                });
                // 3.2.5.3.8: the user channel, the I/O channel, the message channel when its
                // identifier is non-zero, then the static channels.
                let mut list = alloc::vec![self.user_id, self.io_channel_id];
                if self.message_channel_id != 0 {
                    list.push(self.message_channel_id);
                }
                list.append(&mut self.join_list);
                self.join_list = list;
                self.join_next = 0;
                self.state = State::JoiningChannels;
                self.send_next_join()
            }
            (
                State::JoiningChannels,
                McsPdu::ChannelJoinConfirm {
                    result,
                    initiator,
                    requested,
                    channel_id,
                },
            ) => {
                let expected = self.join_list[self.join_next];
                if result != McsResult::Successful
                    || initiator != self.user_id
                    || requested != expected
                    || channel_id != Some(expected)
                {
                    return Err(Error::Invalid("Channel Join Confirm"));
                }
                self.events.push_back(Event::ChannelJoined {
                    channel_id: expected,
                });
                self.join_next += 1;
                if self.join_next < self.join_list.len() {
                    self.send_next_join()
                } else {
                    self.state = State::AwaitDemandActive;
                    self.events.push_back(Event::ChannelsConnected);
                    self.send_client_info()
                }
            }
            (
                State::AwaitDemandActive | State::Finalizing | State::Active,
                McsPdu::SendData {
                    indication: true,
                    channel_id,
                    user_data,
                    ..
                },
            ) => {
                if channel_id == self.io_channel_id {
                    self.on_io_data(user_data)
                } else if self.message_channel_id != 0 && channel_id == self.message_channel_id {
                    self.on_message_channel(user_data);
                    Ok(())
                } else {
                    self.on_static_channel(channel_id, &user_data)
                }
            }
            _ => Err(Error::Invalid("MCS PDU not expected in this state")),
        }
    }

    fn send_next_join(&mut self) -> Result<(), Error> {
        let channel_id = self.join_list[self.join_next];
        self.tx.push_back(
            McsPdu::ChannelJoinRequest {
                initiator: self.user_id,
                channel_id,
            }
            .to_packet()?,
        );
        Ok(())
    }

    fn send_client_info(&mut self) -> Result<(), Error> {
        if self.info_sent {
            return Ok(());
        }
        let Some(info) = self.client_info.clone() else {
            return Ok(());
        };
        let data = ClientInfoPdu {
            header: SecurityHeader::basic(SEC_INFO_PKT),
            info,
        }
        .encode()?;
        self.queue_send_data(self.io_channel_id, data)?;
        self.info_sent = true;
        self.events.push_back(Event::ClientInfoSent);
        Ok(())
    }

    // ---- static and dynamic channels --------------------------------------------------------

    fn on_static_channel(&mut self, channel_id: u16, chunk: &[u8]) -> Result<(), Error> {
        let at = if let Some(i) = self.chan_rx.iter().position(|(id, _)| *id == channel_id) {
            i
        } else {
            self.chan_rx
                .push((channel_id, ChannelReassembler::new(MAX_CHANNEL_MESSAGE)));
            self.chan_rx.len() - 1
        };
        let Some(message) = self.chan_rx[at].1.push(chunk)? else {
            return Ok(());
        };
        let is_dvc = self
            .static_channels
            .iter()
            .any(|(id, name)| *id == channel_id && *name == DRDYNVC);
        if is_dvc {
            self.on_dvc(&message)
        } else {
            self.events.push_back(Event::ChannelData {
                channel_id,
                data: message,
            });
            Ok(())
        }
    }

    fn on_dvc(&mut self, message: &[u8]) -> Result<(), Error> {
        let pdu = DvcPdu::decode(message, DvcSender::Server)?;
        let channel_id = match &pdu {
            DvcPdu::DataFirst { channel_id, .. } | DvcPdu::Data { channel_id, .. } => *channel_id,
            DvcPdu::Close { channel_id } => {
                self.dvc_rx.retain(|(id, _)| id != channel_id);
                self.events.push_back(Event::Dvc(pdu));
                return Ok(());
            }
            _ => {
                self.events.push_back(Event::Dvc(pdu));
                return Ok(());
            }
        };
        let at = if let Some(i) = self.dvc_rx.iter().position(|(id, _)| *id == channel_id) {
            i
        } else {
            self.dvc_rx.push((
                channel_id,
                DvcReassembler::new(channel_id, MAX_CHANNEL_MESSAGE),
            ));
            self.dvc_rx.len() - 1
        };
        if let Some(data) = self.dvc_rx[at].1.push(&pdu)? {
            self.events
                .push_back(Event::DvcMessage { channel_id, data });
        }
        Ok(())
    }

    // ---- the I/O channel --------------------------------------------------------------------

    /// Whether `data` has the shape of a Share Control Header: `totalLength` equal to the whole
    /// user data and a `type` that is one of the five the specification lists (2.2.8.1.1.1.1).
    fn has_share_shape(data: &[u8]) -> bool {
        let [l0, l1, t0, _, ..] = *data else {
            return false;
        };
        usize::from(u16::from_le_bytes([l0, l1])) == data.len()
            && matches!(
                t0 & 0x0F,
                PDUTYPE_DEMANDACTIVEPDU
                    | PDUTYPE_CONFIRMACTIVEPDU
                    | PDUTYPE_DEACTIVATEALLPDU
                    | PDUTYPE_DATAPDU
                    | PDUTYPE_SERVER_REDIR_PKT
            )
    }

    /// Whether `data` is a Basic Security Header PDU the I/O channel carries without encryption
    /// that decodes in full: a licensing PDU (preamble `wMsgSize` consistent with the data) or a
    /// Standard Security Server Redirection PDU.
    fn is_security_pdu(data: &[u8]) -> bool {
        let Ok((header, rest)) = SecurityHeader::decode(data, HeaderForm::Basic) else {
            return false;
        };
        if header.flags & SEC_ENCRYPT != 0 {
            return false;
        }
        (header.flags & SEC_LICENSE_PKT != 0 && matches!(LicensePdu::decode(rest), Ok((_, []))))
            || (header.flags & SEC_REDIRECTION_PKT != 0
                && ServerRedirectionPacket::decode(rest).is_ok())
    }

    /// Tell a share PDU from a PDU that starts with a security header.
    ///
    /// The specification fixes the presence of a security header by the encryption in force:
    /// with method and level both none it is not included in any packet except the Client Info
    /// and the licensing PDUs (5.3.8, 2.2.1.13.1), and this session refuses every other
    /// encryption, so Demand Active and every Data PDU arrive bare and licensing and the
    /// standard redirection PDU arrive under a Basic header. Both forms start with a 16-bit
    /// field, so the test is structural, not a bare length comparison: a PDU is a share PDU
    /// when its Share Control Header has the right shape (`totalLength` equals the data and
    /// `type` is a listed one), and a security PDU when it is not and its payload decodes as
    /// licensing or standard redirection. The collision the old length-only rule missed (a
    /// 128-octet licensing PDU has `flags` 0x0080 equal to its length, a 1024-octet redirection
    /// PDU 0x0400) is excluded by the `type` check, because the second field of a security
    /// header, `flagsHi`, is zero unless `SEC_FLAGSHI_VALID` is set. A PDU of neither kind is a
    /// share PDU when its length matches (so a corrupt share PDU still fails the session) and
    /// otherwise an unknown one for the caller. When both tests hold, which needs a random
    /// `flagsHi` and a licensing body of exactly the right size, the share reading wins.
    fn is_share_pdu(data: &[u8]) -> bool {
        if Self::has_share_shape(data) {
            return true;
        }
        if Self::is_security_pdu(data) {
            return false;
        }
        data.len() >= 2 && usize::from(u16::from_le_bytes([data[0], data[1]])) == data.len()
    }

    fn on_io_data(&mut self, data: Vec<u8>) -> Result<(), Error> {
        if Self::is_share_pdu(&data) {
            self.on_share(data)
        } else {
            self.on_security_pdu(data);
            Ok(())
        }
    }

    /// A PDU on the I/O channel that starts with a security header: licensing or the standard
    /// redirection PDU. The heartbeat, auto-detect and multitransport flags are not accepted
    /// here: 2.2.8.1.1.2.1 says they MUST NOT appear off the message channel.
    fn on_security_pdu(&mut self, data: Vec<u8>) {
        let Ok((header, rest)) = SecurityHeader::decode(&data, HeaderForm::Basic) else {
            self.events.push_back(Event::GlobalChannelData(data));
            return;
        };
        let flags = header.flags;
        let rest = rest.to_vec();
        if flags & SEC_ENCRYPT != 0 {
            self.events.push_back(Event::GlobalChannelData(data));
            return;
        }
        let event = if flags & SEC_LICENSE_PKT != 0 {
            match LicensePdu::decode(&rest) {
                Ok((pdu, [])) => Some(Self::license_event(pdu)),
                _ => None,
            }
        } else if flags & SEC_REDIRECTION_PKT != 0 {
            ServerRedirectionPacket::decode(&rest)
                .ok()
                .map(Event::Redirect)
        } else {
            None
        };
        self.events
            .push_back(event.unwrap_or(Event::GlobalChannelData(data)));
    }

    /// A PDU on the MCS message channel (2.2.1.4.5): the Initiate Multitransport Request
    /// (2.2.15.1), the Auto-Detect Request (2.2.14.3) or the Heartbeat (2.2.16.1), each under a
    /// Basic Security Header carrying its flag. Anything else is handed out whole as
    /// [`Event::ChannelData`].
    fn on_message_channel(&mut self, data: Vec<u8>) {
        let channel_id = self.message_channel_id;
        let event = match SecurityHeader::decode(&data, HeaderForm::Basic) {
            Ok((header, rest)) if header.flags & SEC_ENCRYPT == 0 => {
                let flags = header.flags;
                if flags & SEC_HEARTBEAT != 0 {
                    HeartbeatPdu::decode(rest).ok().map(Event::Heartbeat)
                } else if flags & SEC_AUTODETECT_REQ != 0 {
                    AutoDetectRequest::decode(rest).ok().map(Event::AutoDetect)
                } else if flags & SEC_TRANSPORT_REQ != 0 {
                    InitiateMultitransportRequest::decode(rest)
                        .ok()
                        .map(Event::Multitransport)
                } else {
                    None
                }
            }
            _ => None,
        };
        self.events
            .push_back(event.unwrap_or(Event::ChannelData { channel_id, data }));
    }

    fn license_event(pdu: LicensePdu) -> Event {
        let valid = pdu
            .error_message()
            .is_ok_and(|m| m.error_code == STATUS_VALID_CLIENT);
        if valid {
            Event::LicensingComplete
        } else {
            Event::License(pdu)
        }
    }

    fn on_share(&mut self, data: Vec<u8>) -> Result<(), Error> {
        if self.state == State::AwaitDemandActive {
            if let Ok(SharePdu::DemandActive(d)) = SharePdu::decode(&data) {
                return self.on_demand_active(d);
            }
            if let Ok(r) = EnhancedServerRedirection::decode(&data) {
                self.events.push_back(Event::Redirect(r.packet));
                return Ok(());
            }
            self.events.push_back(Event::GlobalChannelData(data));
            return Ok(());
        }
        let (header, _) = ShareControlHeader::decode(&data)?;
        if header.pdu_type == PDUTYPE_DEACTIVATEALLPDU {
            self.events.push_back(Event::DeactivateAll);
            self.state = State::AwaitDemandActive;
            self.final_stage = 0;
            self.server_fastpath_input = false;
            self.fast_rx = FastReassembler::new(DEFAULT_MAX_REASSEMBLED);
            return Ok(());
        }
        if header.pdu_type == PDUTYPE_SERVER_REDIR_PKT {
            let r = EnhancedServerRedirection::decode(&data)?;
            self.events.push_back(Event::Redirect(r.packet));
            return Ok(());
        }
        let pdu = SharePdu::decode(&data)?;
        let finalizing = self.state == State::Finalizing;
        match pdu {
            SharePdu::Data(d) => {
                if finalizing {
                    self.track_finalization(&d.body)?;
                }
                self.on_data_pdu(d)?;
            }
            SharePdu::DemandActive(_) if self.state == State::Active => {
                // A Demand Active without a preceding Deactivate All: refuse rather than guess.
                return Err(Error::Invalid("Demand Active without Deactivate All"));
            }
            other => self.events.push_back(Event::Share(other)),
        }
        if finalizing && self.state == State::Active {
            self.events.push_back(Event::Active);
        }
        Ok(())
    }

    fn on_demand_active(&mut self, d: DemandActive) -> Result<(), Error> {
        self.share_id = d.share_id;
        self.server_fastpath_input = d.capabilities.iter().any(|c| match c {
            CapabilitySet::Input(i) => {
                i.input_flags & (INPUT_FLAG_FASTPATH_INPUT | INPUT_FLAG_FASTPATH_INPUT2) != 0
            }
            _ => false,
        });
        self.events.push_back(Event::DemandActive {
            share_id: d.share_id,
        });
        self.events.push_back(Event::ServerCapabilities {
            capabilities: d.capabilities,
            session_id: d.session_id,
        });
        self.confirm_and_finalize()
    }

    fn on_data_pdu(&mut self, d: DataPdu) -> Result<(), Error> {
        let event = match &d.body {
            DataBody::Other { pdu_type2, data } => self.typed_data(*pdu_type2, data)?,
            _ => None,
        };
        self.events
            .push_back(event.unwrap_or(Event::Share(SharePdu::Data(d))));
        Ok(())
    }

    fn typed_data(&mut self, pdu_type2: u8, body: &[u8]) -> Result<Option<Event>, Error> {
        Ok(Some(match pdu_type2 {
            PDUTYPE2_UPDATE => return self.slow_update(body),
            PDUTYPE2_POINTER => Event::Pointer(PointerUpdate::decode(body)?),
            PDUTYPE2_SET_ERROR_INFO => Event::ErrorInfo(ErrorInfo::decode(body)?),
            PDUTYPE2_SAVE_SESSION_INFO => Event::SessionInfo(SaveSessionInfo::decode(body)?),
            PDUTYPE2_SET_KEYBOARD_INDICATORS => {
                Event::KeyboardIndicators(SetKeyboardIndicators::decode(body)?)
            }
            PDUTYPE2_SET_KEYBOARD_IME_STATUS => {
                Event::KeyboardImeStatus(SetKeyboardImeStatus::decode(body)?)
            }
            PDUTYPE2_PLAY_SOUND => Event::PlaySound(PlaySound::decode(body)?),
            PDUTYPE2_MONITOR_LAYOUT => Event::MonitorLayout(MonitorLayout::decode(body)?),
            PDUTYPE2_ARC_STATUS => Event::AutoReconnectStatus(AutoReconnectStatus::decode(body)?),
            _ => return Ok(None),
        }))
    }

    fn slow_update(&mut self, data: &[u8]) -> Result<Option<Event>, Error> {
        let update_type = match data {
            [a, b, ..] => u16::from_le_bytes([*a, *b]),
            _ => return Err(Error::Truncated),
        };
        Ok(Some(match update_type {
            UPDATETYPE_ORDERS => Event::Orders(self.orders.decode_slow_path_update(data)?),
            UPDATETYPE_BITMAP => {
                parse_bitmap_update(data)?;
                Event::Bitmap(data.to_vec())
            }
            UPDATETYPE_PALETTE => Event::Palette(data.to_vec()),
            UPDATETYPE_SYNCHRONIZE => {
                SynchronizeUpdate::decode(data)?;
                Event::SynchronizeUpdate
            }
            _ => return Ok(None),
        }))
    }

    // ---- fast-path output -------------------------------------------------------------------

    fn on_fast_path(&mut self, frame: &[u8]) -> Result<(), Error> {
        let (pdu, _) = OutputPdu::decode(frame, false)?;
        for u in pdu.parse_updates()? {
            if let Some(done) = self.fast_rx.push(&u)? {
                self.on_fast_update(done.code, done.data)?;
            }
        }
        Ok(())
    }

    fn on_fast_update(&mut self, code: UpdateCode, data: Vec<u8>) -> Result<(), Error> {
        let event = match code {
            UpdateCode::Orders => Event::Orders(self.orders.decode_fast_path_update(&data)?),
            UpdateCode::Bitmap => {
                bitmap_rects(code, &data)?;
                Event::Bitmap(data)
            }
            UpdateCode::Palette => Event::Palette(data),
            UpdateCode::Synchronize => {
                SynchronizeUpdate::decode_fastpath(&data)?;
                Event::SynchronizeUpdate
            }
            UpdateCode::SurfaceCommands => {
                Event::SurfaceCommands(SurfaceCommand::decode_all(&data)?)
            }
            UpdateCode::PointerHidden
            | UpdateCode::PointerDefault
            | UpdateCode::PointerPosition
            | UpdateCode::ColorPointer
            | UpdateCode::CachedPointer
            | UpdateCode::NewPointer
            | UpdateCode::LargePointer => {
                Event::Pointer(PointerUpdate::decode_fastpath(code.value(), &data)?)
            }
        };
        self.events.push_back(event);
        Ok(())
    }

    // ---- finalization -----------------------------------------------------------------------

    /// The server's finalization PDUs come in one order (1.3.1.1): the Synchronize PDU is sent
    /// in response to the Confirm Active, the Control (Cooperate) PDU after it, the Control
    /// (Granted Control) PDU in response to the client's Request Control, which follows its
    /// Cooperate, and the Font Map PDU in response to the Font List. Each is expected exactly
    /// once and out of turn is an error. Other Data PDUs may interleave and are not tracked; the
    /// contents of the fields of these four are ignored (3.2.5.3.19 to 3.2.5.3.22).
    fn track_finalization(&mut self, body: &DataBody) -> Result<(), Error> {
        let (stage, what) = match body {
            DataBody::Synchronize(_) => (0, "Synchronize PDU out of order"),
            DataBody::Control(c) if c.action == ControlAction::Cooperate => {
                (1, "Control (Cooperate) PDU out of order")
            }
            DataBody::Control(c) if c.action == ControlAction::GrantedControl => {
                (2, "Control (Granted Control) PDU out of order")
            }
            DataBody::FontMap(_) => (3, "Font Map PDU out of order"),
            _ => return Ok(()),
        };
        if self.final_stage != stage {
            return Err(Error::Invalid(what));
        }
        self.final_stage += 1;
        if stage == 3 {
            self.state = State::Active;
        }
        Ok(())
    }

    fn confirm_and_finalize(&mut self) -> Result<(), Error> {
        let capabilities = if self.config.capabilities.is_empty() {
            default_capabilities(1024, 768)
        } else {
            self.config.capabilities.clone()
        };
        let confirm = ConfirmActive {
            pdu_source: self.user_id,
            share_id: self.share_id,
            originator_id: SERVER_CHANNEL_ID,
            source_descriptor: self.config.source_descriptor.clone(),
            capabilities,
        };
        self.queue_send_data(self.io_channel_id, confirm.encode()?)?;
        self.queue_data_pdu(DataBody::Synchronize(Synchronize {
            target_user: SERVER_CHANNEL_ID,
        }))?;
        for action in [ControlAction::Cooperate, ControlAction::RequestControl] {
            self.queue_data_pdu(DataBody::Control(Control {
                action,
                grant_id: 0,
                control_id: 0,
            }))?;
        }
        self.queue_data_pdu(DataBody::FontList(FontEntries::FONT_LIST_DEFAULT))?;
        self.state = State::Finalizing;
        Ok(())
    }

    fn queue_data_pdu(&mut self, body: DataBody) -> Result<(), Error> {
        let pdu = DataPdu {
            pdu_source: self.user_id,
            share_id: self.share_id,
            pad1: 0,
            stream_id: STREAM_LOW,
            uncompressed_length: None,
            body,
        };
        self.queue_send_data(self.io_channel_id, pdu.encode()?)
    }

    fn queue_send_data(&mut self, channel_id: u16, user_data: Vec<u8>) -> Result<(), Error> {
        let pdu = McsPdu::SendData {
            indication: false,
            initiator: self.user_id,
            channel_id,
            data_priority: PRIORITY_HIGH,
            segmentation: SEGMENTATION_BEGIN_END,
            user_data,
        };
        self.tx.push_back(pdu.to_packet()?);
        Ok(())
    }
}
