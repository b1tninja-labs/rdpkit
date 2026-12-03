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
//! Out of scope, stated as such: Standard RDP Security (a server that selects an encryption
//! method or level is refused), the Client Info PDU and the licensing exchange (the caller
//! sends the first with [`Session::send_channel_data`] and receives the second as
//! [`Event::GlobalChannelData`]), the optional Persistent Key List and auto-detection PDUs,
//! fast-path output, and credentials of any kind.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::Error;
use crate::caps::CapabilitySet;
use crate::gcc::{ConferenceCreateResponse, ServerBlock};
use crate::input::InputPduData;
use crate::mcs::{ConnectInitial, ConnectResponse, McsResult};
use crate::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, FontEntries,
    PDUTYPE_DEACTIVATEALLPDU, SERVER_CHANNEL_ID, STREAM_LOW, ShareControlHeader, SharePdu,
    Synchronize,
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

/// What the caller supplies up front. Nothing here is a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The X.224 Connection Request to send first.
    pub connection_request: ConnectionRequest,
    /// The MCS Connect Initial, its `user_data` already a GCC Conference Create Request.
    pub connect_initial: ConnectInitial,
    /// The capability sets to answer a Demand Active with.
    pub capabilities: Vec<CapabilitySet>,
    /// The `sourceDescriptor` of the Confirm Active.
    pub source_descriptor: Vec<u8>,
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
    /// All channels joined. The Security Exchange, Client Info and licensing steps are not
    /// driven (unverified, see the notes); a Demand Active ends this state.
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
    /// Send Data on the I/O channel before the Demand Active that is not a Demand Active:
    /// licensing or security-header traffic the session does not interpret.
    GlobalChannelData(Vec<u8>),
    /// Send Data on a channel other than the I/O channel (a static virtual channel).
    ChannelData {
        /// The channel ID.
        channel_id: u16,
        /// The `userData` octets.
        data: Vec<u8>,
    },
    /// A Demand Active arrived and the Confirm Active and finalization PDUs were queued.
    DemandActive {
        /// The `shareID`.
        share_id: u32,
    },
    /// Any share PDU received from the Demand Active on.
    Share(SharePdu),
    /// The Deactivate All PDU arrived; the session waits for a new Demand Active.
    DeactivateAll,
    /// The connection is finalized.
    Active,
}

/// The client connection state machine.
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
    seen_sync: bool,
    seen_coop: bool,
    seen_granted: bool,
}

impl Session {
    /// Start a session; the Connection Request is queued for [`Self::poll_transmit`].
    ///
    /// # Errors
    /// Errors of encoding the Connection Request.
    pub fn new(config: Config) -> Result<Self, Error> {
        let mut tx = VecDeque::new();
        tx.push_back(config.connection_request.encode()?);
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
            seen_sync: false,
            seen_coop: false,
            seen_granted: false,
        })
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The next packet to send (one whole TPKT), if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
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

    /// Queue `data` as a Send Data Request on `channel_id` (for example the Client Info PDU on
    /// the I/O channel, which the caller assembles).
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
            if self.rx.len() < TPKT_HEADER_LEN {
                return Ok(());
            }
            let total = match crate::x224::decode_tpkt_header(&self.rx) {
                Ok(t) => t,
                Err(e) => return self.fail(e),
            };
            if self.rx.len() < total {
                return Ok(());
            }
            let frame: Vec<u8> = self.rx.drain(..total).collect();
            if let Err(e) = self.on_frame(&frame) {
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
        self.events
            .push_back(Event::ConnectionConfirmed { selected_protocol });
        if selected_protocol == PROTOCOL_RDP {
            self.send_connect_initial()
        } else {
            self.state = State::AwaitSecurityUpgrade;
            Ok(())
        }
    }

    fn send_connect_initial(&mut self) -> Result<(), Error> {
        self.tx.push_back(self.config.connect_initial.encode()?);
        self.state = State::AwaitConnectResponse;
        Ok(())
    }

    fn on_connect_response(&mut self, frame: &[u8]) -> Result<(), Error> {
        let rsp = ConnectResponse::decode(frame)?;
        if rsp.result != McsResult::Successful {
            return Err(Error::Invalid("Connect Response result"));
        }
        let gcc = ConferenceCreateResponse::decode(&rsp.user_data)?;
        let mut net = None;
        for block in gcc.blocks {
            match block {
                ServerBlock::Security(s) if s.encryption_method != 0 || s.encryption_level != 0 => {
                    return Err(Error::Unsupported("Standard RDP Security"));
                }
                ServerBlock::Network(n) => net = Some(n),
                _ => {}
            }
        }
        let net = net.ok_or(Error::Invalid("no server network data"))?;
        self.io_channel_id = net.mcs_channel_id;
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
                // User channel first, then the I/O channel, then the static channels.
                let mut list = alloc::vec![self.user_id, self.io_channel_id];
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
                    Ok(())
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
                    self.on_share(user_data)
                } else {
                    self.events.push_back(Event::ChannelData {
                        channel_id,
                        data: user_data,
                    });
                    Ok(())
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

    fn on_share(&mut self, data: Vec<u8>) -> Result<(), Error> {
        if self.state == State::AwaitDemandActive {
            if let Ok(SharePdu::DemandActive(d)) = SharePdu::decode(&data) {
                self.share_id = d.share_id;
                self.events.push_back(Event::DemandActive {
                    share_id: d.share_id,
                });
                return self.confirm_and_finalize();
            }
            self.events.push_back(Event::GlobalChannelData(data));
            return Ok(());
        }
        let (header, _) = ShareControlHeader::decode(&data)?;
        if header.pdu_type == PDUTYPE_DEACTIVATEALLPDU {
            self.events.push_back(Event::DeactivateAll);
            self.state = State::AwaitDemandActive;
            self.seen_sync = false;
            self.seen_coop = false;
            self.seen_granted = false;
            return Ok(());
        }
        let pdu = SharePdu::decode(&data)?;
        let finalizing = self.state == State::Finalizing;
        if finalizing {
            if let SharePdu::Data(d) = &pdu {
                self.track_finalization(&d.body)?;
            }
        }
        self.events.push_back(Event::Share(pdu));
        if finalizing && self.state == State::Active {
            self.events.push_back(Event::Active);
        }
        Ok(())
    }

    fn track_finalization(&mut self, body: &DataBody) -> Result<(), Error> {
        match body {
            DataBody::Synchronize(_) => self.seen_sync = true,
            DataBody::Control(c) => match c.action {
                ControlAction::Cooperate => self.seen_coop = true,
                ControlAction::GrantedControl => self.seen_granted = true,
                _ => {}
            },
            DataBody::FontMap(_) => {
                if !(self.seen_sync && self.seen_coop && self.seen_granted) {
                    return Err(Error::Invalid("Font Map before the finalization PDUs"));
                }
                self.state = State::Active;
            }
            _ => {}
        }
        Ok(())
    }

    fn confirm_and_finalize(&mut self) -> Result<(), Error> {
        let confirm = ConfirmActive {
            pdu_source: self.user_id,
            share_id: self.share_id,
            originator_id: SERVER_CHANNEL_ID,
            source_descriptor: self.config.source_descriptor.clone(),
            capabilities: self.config.capabilities.clone(),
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
