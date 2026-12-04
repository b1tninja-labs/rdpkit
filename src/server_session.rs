//! A sans-I/O RDP server connection driver: [`ServerSession`] consumes the octets a client sent and
//! produces the octets to send back, driving the basic connection sequence of MS-RDPBCGR 1.3.1.1
//! from the server side to the Active state, then delivering the client's input and channel data
//! and queueing the server's output. It mirrors [`crate::session::Session`], the client driver.
//!
//! No socket, timer, clock or random source lives here. TLS, the `CredSSP` exchange and any
//! `RDSTLS` or `RDS AAD` exchange are the caller's ([`ServerSession::security_upgrade_done`], with
//! [`ServerSession::attach_credssp`] as an optional hand-off of a [`CredSspServer`]); the server
//! random of Standard RDP Security and the server key come from the caller
//! ([`StandardSecurity`]).
//!
//! The order of the connection sequence is the one MS-RDPBCGR 1.3.1.1 gives and 3.3.5.3.x details:
//! X.224 Connection Request and Confirm, the Basic Settings Exchange (MCS Connect Initial and
//! Response with the GCC blocks), Erect Domain, Attach User, the Channel Joins, Security
//! Commencement (Standard RDP Security only), the Client Info PDU, licensing (a
//! [`LicensingPolicy`]), the capability exchange (Demand Active, Confirm Active) and the
//! finalization (Synchronize, Control, Font List and Map). See `docs/notes/server-session.md` for
//! what was read, the readings chosen and what stays unverified. The peer in this crate's tests is
//! its own client, so a misreading shared by both ends would pass; no Windows client was tried.
//!
//! Credentials never reach a log: the Client Info is handed out as an event whose password is a
//! [`crate::info::Password`], redacted in `Debug`, and the session keeps no copy.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::caps::CapabilitySet;
use crate::channel::{CHANNEL_CHUNK_LENGTH, Reassembler as ChannelReassembler, encode_chunks};
use crate::credssp_server::CredSspServer;
use crate::fastpath::{
    self, FipsInfo, InputPdu as FastInputPdu, OutputPdu, Security as FastSecurity, UpdateCode,
};
use crate::gcc::{
    ChannelDef, ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, SC_MCS_MSGCHANNEL,
    ServerBlock, ServerCoreData, ServerNetworkData, ServerSecurityData, UnknownBlock,
};
use crate::info::{
    HeaderForm, InfoPacket, LicenseErrorMessage, LicensePdu, Mac, SEC_ENCRYPT, SEC_EXCHANGE_PKT,
    SEC_INFO_PKT, SEC_LICENSE_ENCRYPT, SEC_LICENSE_PKT, SEC_SECURE_CHECKSUM, SecurityExchange,
    SecurityHeader,
};
use crate::input::{FastPathEvent, InputPduData, decode_fast_path_events};
use crate::mcs::{ConnectInitial, ConnectResponse, DomainParameters, McsResult};
use crate::security::{EncryptionMethod, EncryptionPolicy, Role, RsaPrivateKey, SecurityContext};
use crate::session::{
    DisconnectReason, EarlyUserAuthorization, McsPdu, PDUTYPE2_SHUTDOWN_DENIED,
    PDUTYPE2_SHUTDOWN_REQUEST, default_capabilities,
};
use crate::share::{
    Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries, SERVER_CHANNEL_ID,
    STREAM_LOW, SharePdu, Synchronize,
};
use crate::update::{PDUTYPE2_REFRESH_RECT, PDUTYPE2_SUPPRESS_OUTPUT, PDUTYPE2_UPDATE};
use crate::update::{RefreshRect, SuppressOutput};
use crate::x224::{
    ConnectionConfirm, ConnectionRequest, DATA_TPDU_HEADER, NegData, TPKT_HEADER_LEN,
    decode_tpkt_header,
};

/// `PROTOCOL_RDP`: Standard RDP Security (MS-RDPBCGR 2.2.1.2.1).
pub const PROTOCOL_RDP: u32 = 0x0000_0000;
/// `PROTOCOL_SSL`: TLS (2.2.1.2.1).
pub const PROTOCOL_SSL: u32 = 0x0000_0001;
/// `PROTOCOL_HYBRID`: `CredSSP` (2.2.1.2.1).
pub const PROTOCOL_HYBRID: u32 = 0x0000_0002;
pub use crate::session::{PROTOCOL_HYBRID_EX, PROTOCOL_RDSAAD, PROTOCOL_RDSTLS};

/// `EXTENDED_CLIENT_DATA_SUPPORTED`, bit 0 of the `flags` octet of the RDP Negotiation Response
/// (2.2.1.2.1).
pub const EXTENDED_CLIENT_DATA_SUPPORTED: u8 = 0x01;
/// `SSL_REQUIRED_BY_SERVER` (2.2.1.2.2).
pub const SSL_REQUIRED_BY_SERVER: u32 = 0x0000_0001;
/// `SSL_NOT_ALLOWED_BY_SERVER` (2.2.1.2.2).
pub const SSL_NOT_ALLOWED_BY_SERVER: u32 = 0x0000_0002;
/// `HYBRID_REQUIRED_BY_SERVER` (2.2.1.2.2).
pub const HYBRID_REQUIRED_BY_SERVER: u32 = 0x0000_0005;
/// `ENTRA_AUTH_REQUIRED_BY_SERVER` (2.2.1.2.2).
pub const ENTRA_AUTH_REQUIRED_BY_SERVER: u32 = 0x0000_0007;

/// `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` of the Client Core Data `earlyCapabilityFlags` (2.2.1.3.2).
const RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN: u16 = 0x0800;
/// `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED` of the Server Core Data `earlyCapabilityFlags`
/// (2.2.1.4.2).
const RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED: u32 = 0x0000_0008;
/// The version the server advertises when the caller sets none: the value the 4.1.4 dump and the
/// 2.2.1.4.2 table give for RDP 5.0 to 8.1 servers.
pub const DEFAULT_SERVER_VERSION: u32 = 0x0008_0004;
/// The first MCS channel id handed out: the dump of 4.1.4 gives the I/O channel 1003.
pub const DEFAULT_FIRST_CHANNEL_ID: u16 = 1003;
/// `FASTPATH_OUTPUT_SUPPORTED`, bit 0 of the General capability set `extraFlags` (2.2.7.1.1; the
/// dump of 4.1.13 has `0x041d`).
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// `ENC_SALTED_CHECKSUM`, the General set `extraFlags` bit that asks for salted MACs (2.2.7.1.1).
const ENC_SALTED_CHECKSUM: u16 = 0x0010;
/// `CHANNEL_OPTION_PRI_HIGH`, `_MED`, `_LOW` (2.2.1.3.4.1).
const CHANNEL_OPTION_PRI_HIGH: u32 = 0x0800_0000;
const CHANNEL_OPTION_PRI_MED: u32 = 0x0400_0000;
const CHANNEL_OPTION_PRI_LOW: u32 = 0x0200_0000;
/// The T.125 `DataPriority` values.
const PRIORITY_HIGH: u8 = 1;
const PRIORITY_MEDIUM: u8 = 2;
const PRIORITY_LOW: u8 = 3;
const SEGMENTATION_BEGIN_END: u8 = 3;
/// The most octets of MCS user data one Send Data PDU carries (the 14-bit PER length).
const MAX_USER_DATA: usize = 16383;
/// The largest static channel message the server reassembles.
const MAX_CHANNEL_MESSAGE: usize = 4 * 1024 * 1024;
/// The largest GCC Conference Create Request without and with extended client data (3.3.5.3.3).
const MAX_GCC_PLAIN: usize = 1024;
const MAX_GCC_EXTENDED: usize = 4096;
/// `PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST` (2.2.1.17.1): 43.
const PDUTYPE2_PERSISTENT_LIST: u8 = 0x2B;
/// The largest fast-path update piece [`ServerSession::send_fast_path_update`] writes into one PDU,
/// below the 16383 octets 2.2.9.1.2 recommends for a whole PDU.
const FAST_PATH_PIECE: usize = 16_000;
/// `ENCRYPTION_LEVEL_*` (2.2.1.4.3).
const LEVEL_LOW: u32 = 1;
const LEVEL_CLIENT_COMPATIBLE: u32 = 2;
const LEVEL_HIGH: u32 = 3;
const LEVEL_FIPS: u32 = 4;

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// The Standard RDP Security parameters of the server (MS-RDPBCGR 5.3). With none set the server
/// answers `PROTOCOL_RDP` with encryption method and level none (5.3.2 allows it).
///
/// The key and the certificate are the caller's: `certificate` is the `serverCertificate` field of
/// the Server Security Data (2.2.1.4.3.1) and `private_key` the private half of the public key it
/// carries. The server random must come from a random source the caller controls. `Debug` shows
/// sizes and never the key.
pub struct StandardSecurity {
    /// The encryption method; with `level` it must pair as 5.3.6 pairs them: levels 1 and 2 take
    /// 40, 56 or 128 bit, level 3 128 bit, level 4 FIPS.
    pub method: EncryptionMethod,
    /// The `ENCRYPTION_LEVEL_*` value, 1 to 4.
    pub level: u32,
    /// The 32-octet `serverRandom` (5.3.4, 5.3.5).
    pub server_random: [u8; 32],
    /// The `serverCertificate` octets.
    pub certificate: Vec<u8>,
    /// The server's RSA private key.
    pub private_key: RsaPrivateKey,
}

impl core::fmt::Debug for StandardSecurity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StandardSecurity")
            .field("method", &self.method)
            .field("level", &self.level)
            .field("certificate_octets", &self.certificate.len())
            .field("private_key", &self.private_key)
            .finish_non_exhaustive()
    }
}

/// What the caller supplies up front.
#[derive(Debug)]
pub struct ServerConfig {
    /// Accept a client that wants Standard RDP Security (`PROTOCOL_RDP`), which is also the
    /// fallback for a client that sent no negotiation request.
    pub allow_standard_rdp: bool,
    /// The External Security Protocols the server will run: a mask of [`PROTOCOL_SSL`],
    /// [`PROTOCOL_HYBRID`], [`PROTOCOL_HYBRID_EX`], [`PROTOCOL_RDSTLS`] and [`PROTOCOL_RDSAAD`].
    /// The caller runs the handshake of whichever is selected.
    pub enhanced_protocols: u32,
    /// The `flags` octet of the RDP Negotiation Response, for example
    /// [`EXTENDED_CLIENT_DATA_SUPPORTED`].
    pub neg_flags: u8,
    /// Standard RDP Security parameters, or `None` for no encryption under `PROTOCOL_RDP`.
    pub standard_security: Option<StandardSecurity>,
    /// The `version` of the Server Core Data.
    pub version: u32,
    /// The first MCS channel id: the I/O channel gets it, the static channels follow, then the
    /// message channel when there is one, then the user channel.
    pub first_channel_id: u16,
    /// Grant the MCS message channel when the client asks for it (`CS_MCS_MSGCHANNEL`).
    pub message_channel: bool,
    /// The `flags` of the `SC_MULTITRANSPORT` block, sent only when the client sent
    /// `CS_MULTITRANSPORT` and the Negotiation Response carries
    /// [`EXTENDED_CLIENT_DATA_SUPPORTED`].
    pub multitransport: Option<u32>,
    /// Set `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED`: when the client set its half the Channel Join
    /// exchange is skipped (3.3.5.3.8).
    pub allow_skip_channel_join: bool,
    /// The capability sets of the Demand Active. Empty means [`default_capabilities`] for a
    /// 1024x768 desktop.
    pub capabilities: Vec<CapabilitySet>,
    /// The `sourceDescriptor` of the Demand Active.
    pub source_descriptor: Vec<u8>,
    /// The `shareId` of the Demand Active.
    pub share_id: u32,
    /// The `sessionId` of the Demand Active.
    pub session_id: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            allow_standard_rdp: true,
            enhanced_protocols: PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
            neg_flags: EXTENDED_CLIENT_DATA_SUPPORTED,
            standard_security: None,
            version: DEFAULT_SERVER_VERSION,
            first_channel_id: DEFAULT_FIRST_CHANNEL_ID,
            message_channel: true,
            multitransport: None,
            allow_skip_channel_join: false,
            capabilities: Vec::new(),
            source_descriptor: b"RDP\0".to_vec(),
            share_id: 0x0001_03EA,
            session_id: 0,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Licensing
// ---------------------------------------------------------------------------------------------

/// What a [`LicensingPolicy`] decides after each client step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicensingStep {
    /// Send these licensing PDUs and wait for the client's next one.
    Send(Vec<LicensePdu>),
    /// Send these licensing PDUs (possibly none) and finish: the Demand Active follows.
    Complete(Vec<LicensePdu>),
    /// Send these licensing PDUs (an error alert, as a rule) and end the connection.
    Reject(Vec<LicensePdu>),
}

/// The caller's licensing logic (MS-RDPELE is the caller's; this crate's licensing code is not
/// used by the driver). The driver calls [`Self::start`] with the Client Info and
/// [`Self::on_client_pdu`] with each client licensing PDU after it.
pub trait LicensingPolicy: core::fmt::Debug {
    /// The Client Info arrived; return the first step.
    fn start(&mut self, info: &InfoPacket) -> LicensingStep;
    /// A client licensing PDU arrived; return the next step.
    fn on_client_pdu(&mut self, pdu: &LicensePdu) -> LicensingStep;
}

/// The default policy: no licence is needed, so the licensing phase is the License Error
/// (Valid Client) PDU of MS-RDPBCGR 2.2.1.12 and 3.3.5.3.12 and nothing else. A client licensing
/// PDU after that is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct ValidClientLicensing;

impl LicensingPolicy for ValidClientLicensing {
    fn start(&mut self, _info: &InfoPacket) -> LicensingStep {
        match LicensePdu::from_error(&LicenseErrorMessage::valid_client()) {
            Ok(pdu) => LicensingStep::Complete(vec![pdu]),
            Err(_) => LicensingStep::Reject(Vec::new()),
        }
    }

    fn on_client_pdu(&mut self, _pdu: &LicensePdu) -> LicensingStep {
        LicensingStep::Reject(Vec::new())
    }
}

// ---------------------------------------------------------------------------------------------
// State and events
// ---------------------------------------------------------------------------------------------

/// Where the server is in the connection sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// Waiting for the X.224 Connection Request.
    AwaitConnectionRequest,
    /// The Connection Confirm selected an External Security Protocol: the caller runs it, then
    /// calls [`ServerSession::security_upgrade_done`]. No octets are accepted meanwhile.
    AwaitSecurityUpgrade,
    /// Waiting for the MCS Connect Initial.
    AwaitConnectInitial,
    /// Waiting for the MCS Erect Domain Request.
    AwaitErectDomain,
    /// Waiting for the MCS Attach User Request.
    AwaitAttachUser,
    /// Channel Join Requests are being answered.
    JoiningChannels,
    /// Standard RDP Security: waiting for the Security Exchange PDU.
    AwaitSecurityExchange,
    /// Waiting for the Client Info PDU.
    AwaitClientInfo,
    /// The licensing exchange is running ([`LicensingPolicy`]).
    Licensing,
    /// The Demand Active is out; waiting for the Confirm Active.
    AwaitConfirmActive,
    /// The Confirm Active was read; waiting for the client's Control (Request Control), the
    /// optional Persistent Key List and the Font List.
    Finalizing,
    /// The Font Map was sent: the connection is finalized.
    Active,
    /// A call returned an error; no more input is accepted.
    Failed,
    /// The connection ended: a Disconnect Provider Ultimatum was sent or received, or the
    /// negotiation was refused. Not an error.
    Disconnected,
}

/// Something the caller should act on, in order of occurrence.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The X.224 Connection Request was read.
    ConnectionRequested {
        /// `requestedProtocols`, `None` when the request carried no negotiation request.
        requested_protocols: Option<u32>,
        /// The routing token or cookie, with its CR LF (ignored by the server, 3.3.5.3.1).
        routing: Vec<u8>,
        /// The `correlationId`, when the request carried one.
        correlation_id: Option<[u8; 16]>,
    },
    /// The Connection Confirm went out selecting `selected_protocol`. When it is not
    /// [`PROTOCOL_RDP`] the caller runs that protocol and calls
    /// [`ServerSession::security_upgrade_done`].
    ProtocolSelected {
        /// `selectedProtocol` (0 also when the client sent no negotiation request).
        selected_protocol: u32,
    },
    /// No protocol could be selected: an RDP Negotiation Failure with this code went out and the
    /// connection is to be closed (3.3.5.3.2).
    NegotiationFailed {
        /// `failureCode`.
        failure_code: u32,
    },
    /// The `CredSSP` exchange of an attached [`CredSspServer`] finished.
    CredSspComplete,
    /// The Connect Initial was read and the Connect Response went out.
    BasicSettingsExchanged {
        /// The client data blocks, in wire order.
        client_blocks: Vec<ClientBlock>,
        /// The I/O channel id.
        io_channel_id: u16,
        /// `(name, channel id)` of every static channel granted, in the client's order.
        static_channels: Vec<(String, u16)>,
        /// The message channel id, 0 when none was granted.
        message_channel_id: u16,
    },
    /// The Attach User Confirm went out.
    UserAttached {
        /// The user channel id.
        user_id: u16,
    },
    /// A channel was joined (or counted as joined when the join exchange is skipped).
    ChannelJoined {
        /// The channel id.
        channel_id: u16,
    },
    /// Every channel is joined.
    ChannelsConnected,
    /// Standard RDP Security keys were derived from the Security Exchange PDU.
    EncryptionEstablished {
        /// The method.
        method: EncryptionMethod,
        /// The `ENCRYPTION_LEVEL_*` value.
        level: u32,
    },
    /// The Client Info PDU: the credentials and settings of the client. The password is redacted
    /// in `Debug`; the session keeps no copy.
    ClientInfo(Box<InfoPacket>),
    /// The licensing phase is over; the Demand Active went out.
    LicensingComplete,
    /// The licensing policy refused the client; its PDUs went out and the connection is to be
    /// closed.
    LicensingRejected,
    /// The Confirm Active was read.
    ClientCapabilities {
        /// The client's capability sets.
        capabilities: Vec<CapabilitySet>,
        /// The client's `sourceDescriptor`.
        source_descriptor: Vec<u8>,
    },
    /// A Persistent Key List PDU (2.2.1.17): the raw Share Data body, not interpreted.
    PersistentKeyList(Vec<u8>),
    /// The connection is finalized: the Font Map went out.
    Active,
    /// Slow-path input events (2.2.8.1.1.3).
    SlowPathInput(InputPduData),
    /// Fast-path input events (2.2.8.1.2).
    FastPathInput(Vec<FastPathEvent>),
    /// A Control PDU outside the finalization sequence (for example `CTRLACTION_DETACH`).
    Control(Control),
    /// A Refresh Rect PDU (2.2.11.2).
    RefreshRect(RefreshRect),
    /// A Suppress Output PDU (2.2.11.3).
    SuppressOutput(SuppressOutput),
    /// A Shutdown Request PDU (2.2.2.1): answer with [`ServerSession::deny_shutdown`] or
    /// [`ServerSession::disconnect`].
    ShutdownRequest,
    /// A static channel message, reassembled.
    ChannelData {
        /// The channel id.
        channel_id: u16,
        /// The channel name.
        name: String,
        /// The whole message.
        data: Vec<u8>,
    },
    /// A PDU on the message channel, with its Basic security header, not interpreted.
    MessageChannelData(Vec<u8>),
    /// Any other Share Data PDU from the client.
    ClientData {
        /// `pduType2`.
        pdu_type2: u8,
        /// The octets after the Share Data Header.
        data: Vec<u8>,
    },
    /// The client sent an MCS Disconnect Provider Ultimatum (or the session sent one).
    Disconnected {
        /// The reason.
        reason: Option<DisconnectReason>,
    },
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// The text of a `CHANNEL_DEF` name: the octets before the first NUL.
fn name_string(name: [u8; 8]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Merge the three domain parameter sets of a Connect Initial as 3.3.5.3.3 gives the pseudo-code.
/// `None` when the server cannot (the connection is then dropped).
#[must_use]
pub fn merge_domain_parameters(
    target: &DomainParameters,
    minimum: &DomainParameters,
    maximum: &DomainParameters,
) -> Option<DomainParameters> {
    let max_channel_ids = if target.max_channel_ids >= 4 {
        target.max_channel_ids
    } else if maximum.max_channel_ids >= 4 {
        4
    } else {
        return None;
    };
    let max_user_ids = if target.max_user_ids >= 3 {
        target.max_user_ids
    } else if maximum.max_user_ids >= 3 {
        3
    } else {
        return None;
    };
    if minimum.num_priorities > 1 {
        return None;
    }
    if !(target.max_height == 1 || minimum.max_height <= 1) {
        return None;
    }
    let max_mcs_pdu_size = if target.max_mcs_pdu_size >= 124 {
        if target.max_mcs_pdu_size <= 65528 {
            target.max_mcs_pdu_size
        } else if (124..=65528).contains(&minimum.max_mcs_pdu_size) {
            65528
        } else {
            return None;
        }
    } else if maximum.max_mcs_pdu_size >= 124 {
        maximum.max_mcs_pdu_size
    } else {
        return None;
    };
    if !(target.protocol_version == 2
        || (minimum.protocol_version <= 2 && maximum.protocol_version >= 2))
    {
        return None;
    }
    Some(DomainParameters {
        max_channel_ids,
        max_user_ids,
        max_token_ids: target.max_token_ids,
        num_priorities: 1,
        min_throughput: target.min_throughput,
        max_height: 1,
        max_mcs_pdu_size,
        protocol_version: 2,
    })
}

/// Whether `d` is one of the `colorDepth` values 2.2.1.3.2 lists (`RNS_UD_COLOR_4BPP`, `_8BPP`).
fn valid_color_depth(d: u16) -> bool {
    matches!(d, 0xCA00 | 0xCA01)
}

/// The `postBeta2ColorDepth` values 2.2.1.3.2 lists (0xCA00 to 0xCA04).
fn valid_post_beta2(d: u16) -> bool {
    (0xCA00..=0xCA04).contains(&d)
}

/// The octets of the MCS PDU inside a TPKT frame carrying an X.224 Data TPDU.
fn mcs_payload(frame: &[u8]) -> Result<&[u8], Error> {
    if frame.len() < TPKT_HEADER_LEN + DATA_TPDU_HEADER.len() {
        return Err(Error::Truncated);
    }
    if frame[TPKT_HEADER_LEN..TPKT_HEADER_LEN + DATA_TPDU_HEADER.len()] != DATA_TPDU_HEADER {
        return Err(Error::Invalid("X.224 Data TPDU header"));
    }
    Ok(&frame[TPKT_HEADER_LEN + DATA_TPDU_HEADER.len()..])
}

/// How the server answers a Connection Request.
enum Selection {
    /// Select this protocol.
    Protocol(u32),
    /// Refuse with this failure code, or send nothing when it is `None`.
    Refuse(Option<u32>),
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// The server connection state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct ServerSession {
    config: ServerConfig,
    licensing: Box<dyn LicensingPolicy>,
    state: ServerState,
    rx: Vec<u8>,
    tx: VecDeque<Vec<u8>>,
    events: VecDeque<ServerEvent>,
    requested_protocols: u32,
    selected_protocol: u32,
    user_id: u16,
    io_channel_id: u16,
    message_channel_id: u16,
    static_channels: Vec<(u16, ChannelDef)>,
    /// Channels still to be joined, then those joined.
    join_pending: Vec<u16>,
    joined: Vec<u16>,
    skip_join: bool,
    extended_client_data: bool,
    sec: Option<SecurityContext>,
    level: u32,
    client_license_encrypt: bool,
    client_fast_path_output: bool,
    client_capabilities: Option<Vec<CapabilitySet>>,
    final_stage: u8,
    chan_rx: Vec<(u16, ChannelReassembler)>,
    credssp: Option<CredSspServer>,
}

impl core::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerSession")
            .field("state", &self.state)
            .field("rx_octets", &self.rx.len())
            .field("tx_packets", &self.tx.len())
            .field("events", &self.events.len())
            .field("selected_protocol", &self.selected_protocol)
            .field("user_id", &self.user_id)
            .field("io_channel_id", &self.io_channel_id)
            .field("level", &self.level)
            .field("sec", &self.sec)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ServerSession {
    /// Start a session in [`ServerState::AwaitConnectionRequest`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when the configuration cannot work: no protocol at all, an encryption
    /// level that does not pair with the method (5.3.6), standard security without
    /// `allow_standard_rdp`, a first channel id below 1003 or one that leaves no room.
    pub fn new(config: ServerConfig) -> Result<Self, Error> {
        if !config.allow_standard_rdp && config.enhanced_protocols == 0 {
            return Err(Error::Invalid("server supports no security protocol"));
        }
        if config.first_channel_id < 1003 {
            return Err(Error::Invalid("first channel id"));
        }
        if let Some(s) = &config.standard_security {
            if !config.allow_standard_rdp {
                return Err(Error::Invalid(
                    "standard security configured but PROTOCOL_RDP not allowed",
                ));
            }
            let paired = match s.level {
                LEVEL_LOW | LEVEL_CLIENT_COMPATIBLE => s.method != EncryptionMethod::Fips,
                LEVEL_HIGH => s.method == EncryptionMethod::Bit128,
                LEVEL_FIPS => s.method == EncryptionMethod::Fips,
                _ => false,
            };
            if !paired {
                return Err(Error::Invalid("encryption level does not fit the method"));
            }
        }
        Ok(Self {
            config,
            licensing: Box::new(ValidClientLicensing),
            state: ServerState::AwaitConnectionRequest,
            rx: Vec::new(),
            tx: VecDeque::new(),
            events: VecDeque::new(),
            requested_protocols: 0,
            selected_protocol: PROTOCOL_RDP,
            user_id: 0,
            io_channel_id: 0,
            message_channel_id: 0,
            static_channels: Vec::new(),
            join_pending: Vec::new(),
            joined: Vec::new(),
            skip_join: false,
            extended_client_data: false,
            sec: None,
            level: 0,
            client_license_encrypt: false,
            client_fast_path_output: false,
            client_capabilities: None,
            final_stage: 0,
            chan_rx: Vec::new(),
            credssp: None,
        })
    }

    /// Replace the licensing policy (the default is [`ValidClientLicensing`]). Allowed until the
    /// Client Info arrives.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Client Info was read.
    pub fn set_licensing_policy(&mut self, policy: Box<dyn LicensingPolicy>) -> Result<(), Error> {
        if matches!(
            self.state,
            ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
        ) {
            return Err(Error::Invalid("licensing already started"));
        }
        self.licensing = policy;
        Ok(())
    }

    /// The state.
    #[must_use]
    pub fn state(&self) -> ServerState {
        self.state
    }

    /// The protocol selected in the Connection Confirm, once there is one.
    #[must_use]
    pub fn selected_protocol(&self) -> Option<u32> {
        (self.state != ServerState::AwaitConnectionRequest).then_some(self.selected_protocol)
    }

    /// The next packet to send, if any. Octets while [`ServerState::AwaitSecurityUpgrade`] or the
    /// Early User Authorization Result belong inside the caller's TLS stream.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// Whether Standard RDP Security keys are in force.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.sec.is_some()
    }

    /// The user channel id, 0 before the Attach User Request.
    #[must_use]
    pub fn user_channel_id(&self) -> u16 {
        self.user_id
    }

    /// The I/O channel id, 0 before the Connect Initial.
    #[must_use]
    pub fn io_channel_id(&self) -> u16 {
        self.io_channel_id
    }

    /// The message channel id, 0 when none was granted.
    #[must_use]
    pub fn message_channel_id(&self) -> u16 {
        self.message_channel_id
    }

    /// `(name, channel id)` of the granted static channels.
    #[must_use]
    pub fn static_channels(&self) -> Vec<(String, u16)> {
        self.static_channels
            .iter()
            .map(|(id, d)| (name_string(d.name), *id))
            .collect()
    }

    /// The channel id of the static channel `name`.
    #[must_use]
    pub fn static_channel_id(&self, name: &str) -> Option<u16> {
        self.static_channels
            .iter()
            .find(|(_, d)| name_string(d.name) == name)
            .map(|(id, _)| *id)
    }

    /// The client's capability sets, once the Confirm Active was read.
    #[must_use]
    pub fn client_capabilities(&self) -> Option<&[CapabilitySet]> {
        self.client_capabilities.as_deref()
    }

    // ---- the External Security Protocol hand-off --------------------------------------------

    /// Hand a [`CredSspServer`] to the session for `PROTOCOL_HYBRID` or `PROTOCOL_HYBRID_EX`. The
    /// caller then passes each client `TSRequest` (read from its TLS stream) to
    /// [`Self::credssp_receive`] and writes what it returns. When the exchange completes the
    /// session performs [`Self::security_upgrade_done`] itself.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the session awaits a security upgrade for a `CredSSP` protocol.
    pub fn attach_credssp(&mut self, server: CredSspServer) -> Result<(), Error> {
        if self.state != ServerState::AwaitSecurityUpgrade
            || !matches!(self.selected_protocol, PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX)
        {
            return Err(Error::Invalid("no CredSSP exchange pending"));
        }
        self.credssp = Some(server);
        Ok(())
    }

    /// Feed one client `TSRequest` to the attached [`CredSspServer`]; the result is the reply to
    /// write into the TLS stream, `None` after the client's last message. Completion ends the
    /// security upgrade ([`ServerEvent::CredSspComplete`]; for `PROTOCOL_HYBRID_EX` the Early User
    /// Authorization Result PDU is queued). A failure fails the session.
    ///
    /// # Errors
    /// The error of [`CredSspServer::receive`]; [`Error::Invalid`] when none is attached.
    pub fn credssp_receive(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if self.state != ServerState::AwaitSecurityUpgrade {
            return Err(Error::Invalid("no CredSSP exchange pending"));
        }
        let Some(server) = self.credssp.as_mut() else {
            return Err(Error::Invalid("no CredSSP server attached"));
        };
        let reply = match server.receive(bytes) {
            Ok(r) => r,
            Err(e) => {
                self.state = ServerState::Failed;
                return Err(e);
            }
        };
        if server.is_complete() {
            self.events.push_back(ServerEvent::CredSspComplete);
            self.security_upgrade_done()?;
        }
        Ok(reply)
    }

    /// The attached [`CredSspServer`], for its identity and credentials after completion.
    #[must_use]
    pub fn credssp(&self) -> Option<&CredSspServer> {
        self.credssp.as_ref()
    }

    /// The caller finished the External Security Protocol the Connection Confirm selected (the TLS
    /// handshake, and `CredSSP` or the RDSTLS or RDS AAD exchange that follows). For
    /// `PROTOCOL_HYBRID_EX` the Early User Authorization Result PDU with `AUTHZ_SUCCESS` is queued
    /// (use [`Self::security_upgrade_done_with`] to refuse); the Connect Initial is awaited next.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no upgrade is pending.
    pub fn security_upgrade_done(&mut self) -> Result<(), Error> {
        self.security_upgrade_done_with(EarlyUserAuthorization::Success)
    }

    /// [`Self::security_upgrade_done`] with the Early User Authorization Result to send under
    /// `PROTOCOL_HYBRID_EX` (2.2.10.2). Any result but `Success` ends the connection after the PDU.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no upgrade is pending.
    pub fn security_upgrade_done_with(
        &mut self,
        result: EarlyUserAuthorization,
    ) -> Result<(), Error> {
        if self.state != ServerState::AwaitSecurityUpgrade {
            return Err(Error::Invalid("no security upgrade pending"));
        }
        if self.selected_protocol == PROTOCOL_HYBRID_EX {
            self.tx.push_back(result.encode().to_vec());
            if result != EarlyUserAuthorization::Success {
                self.state = ServerState::Disconnected;
                return Ok(());
            }
        }
        self.state = ServerState::AwaitConnectInitial;
        Ok(())
    }

    // ---- input --------------------------------------------------------------------------------

    /// Consume received octets. Any split of the stream is accepted.
    ///
    /// # Errors
    /// The first error of a malformed or unexpected PDU; the session is then
    /// [`ServerState::Failed`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self.state {
            ServerState::Failed => return Err(Error::Invalid("session failed")),
            ServerState::Disconnected => return Err(Error::Invalid("session disconnected")),
            ServerState::AwaitSecurityUpgrade => {
                return self.fail(Error::Invalid(
                    "octets before the security upgrade was reported done",
                ));
            }
            _ => {}
        }
        self.rx.extend_from_slice(bytes);
        self.pump()
    }

    fn fail(&mut self, e: Error) -> Result<(), Error> {
        self.state = ServerState::Failed;
        self.rx.clear();
        Err(e)
    }

    fn pump(&mut self) -> Result<(), Error> {
        loop {
            let Some(&first) = self.rx.first() else {
                return Ok(());
            };
            let fast = first.trailing_zeros() >= 2
                && matches!(self.state, ServerState::Finalizing | ServerState::Active);
            let total = if fast {
                match fastpath::pdu_length(&self.rx) {
                    Ok(t) => t,
                    Err(Error::Truncated) => return Ok(()),
                    Err(e) => return self.fail(e),
                }
            } else {
                if self.rx.len() < TPKT_HEADER_LEN {
                    return Ok(());
                }
                match decode_tpkt_header(&self.rx) {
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
            match self.state {
                ServerState::AwaitSecurityUpgrade if !self.rx.is_empty() => {
                    return self.fail(Error::Invalid(
                        "octets before the security upgrade was reported done",
                    ));
                }
                ServerState::Disconnected | ServerState::Failed => {
                    self.rx.clear();
                    return Ok(());
                }
                _ => {}
            }
        }
    }

    fn on_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        match self.state {
            ServerState::AwaitConnectionRequest => self.on_connection_request(frame),
            ServerState::AwaitConnectInitial => self.on_connect_initial(frame),
            _ => {
                let pdu = McsPdu::decode(mcs_payload(frame)?)?;
                self.on_mcs(pdu)
            }
        }
    }

    // ---- connection initiation ----------------------------------------------------------------

    /// Choose the protocol. 3.3.5.3.2 does not rank the protocols; the order here (`HYBRID_EX`,
    /// HYBRID, RDSAAD, RDSTLS, SSL, then Standard RDP Security) is this crate's choice.
    fn select(&self, requested: Option<u32>) -> Selection {
        let Some(requested) = requested else {
            // No rdpNegData: the client supports Standard RDP Security only, and negotiation
            // data MUST NOT be sent back (3.3.5.3.1).
            return if self.config.allow_standard_rdp {
                Selection::Protocol(PROTOCOL_RDP)
            } else {
                Selection::Refuse(None)
            };
        };
        let common = requested & self.config.enhanced_protocols;
        for bit in [
            PROTOCOL_HYBRID_EX,
            PROTOCOL_HYBRID,
            PROTOCOL_RDSAAD,
            PROTOCOL_RDSTLS,
            PROTOCOL_SSL,
        ] {
            if common & bit != 0 {
                return Selection::Protocol(bit);
            }
        }
        if self.config.allow_standard_rdp {
            return Selection::Protocol(PROTOCOL_RDP);
        }
        // Nothing in common and Standard RDP Security is off. The code is chosen from the
        // 2.2.1.2.2 table: the server needs CredSSP only, or RDS AAD only, or TLS.
        let supported = self.config.enhanced_protocols;
        let code = if supported & !(PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) == 0 {
            HYBRID_REQUIRED_BY_SERVER
        } else if supported == PROTOCOL_RDSAAD {
            ENTRA_AUTH_REQUIRED_BY_SERVER
        } else {
            SSL_REQUIRED_BY_SERVER
        };
        Selection::Refuse(Some(code))
    }

    fn on_connection_request(&mut self, frame: &[u8]) -> Result<(), Error> {
        let request = ConnectionRequest::decode(frame)?;
        // 3.3.5.3.1: DST-REF, SRC-REF and class and options are ignored; the routing token and
        // the cookie MUST be ignored.
        let requested = request.neg_req.map(|n| n.requested_protocols);
        self.requested_protocols = requested.unwrap_or(PROTOCOL_RDP);
        self.events.push_back(ServerEvent::ConnectionRequested {
            requested_protocols: requested,
            routing: request.routing.clone(),
            correlation_id: request.correlation_id,
        });
        let confirm = match self.select(requested) {
            Selection::Protocol(p) => {
                self.selected_protocol = p;
                // 3.3.5.3.2: Destination reference zero, Source reference 0x1234, and the
                // negotiation structure only when the client sent one.
                let confirm = if requested.is_some() {
                    ConnectionConfirm::with_neg_data(
                        0,
                        0x1234,
                        NegData::Response {
                            flags: self.config.neg_flags,
                            selected_protocol: p,
                        },
                    )
                } else {
                    ConnectionConfirm {
                        dst_ref: 0,
                        src_ref: 0x1234,
                        variable: Vec::new(),
                    }
                };
                self.events.push_back(ServerEvent::ProtocolSelected {
                    selected_protocol: p,
                });
                self.state = if p == PROTOCOL_RDP {
                    ServerState::AwaitConnectInitial
                } else {
                    ServerState::AwaitSecurityUpgrade
                };
                confirm
            }
            Selection::Refuse(Some(code)) => {
                self.events
                    .push_back(ServerEvent::NegotiationFailed { failure_code: code });
                self.state = ServerState::Disconnected;
                ConnectionConfirm::with_neg_data(0, 0x1234, NegData::Failure { failure_code: code })
            }
            Selection::Refuse(None) => {
                return Err(Error::Invalid(
                    "client without a negotiation request and Standard RDP Security is off",
                ));
            }
        };
        self.tx.push_back(confirm.encode()?);
        Ok(())
    }

    // ---- basic settings exchange --------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn on_connect_initial(&mut self, frame: &[u8]) -> Result<(), Error> {
        let initial = ConnectInitial::decode(frame)?;
        // 3.3.5.3.3: the domain selectors and upwardFlag are ignored; the parameters are merged.
        let Some(domain) = merge_domain_parameters(
            &initial.target_parameters,
            &initial.minimum_parameters,
            &initial.maximum_parameters,
        ) else {
            return Err(Error::Invalid("domain parameters cannot be merged"));
        };
        self.extended_client_data = self.config.neg_flags & EXTENDED_CLIENT_DATA_SUPPORTED != 0;
        let max_gcc = if self.extended_client_data {
            MAX_GCC_EXTENDED
        } else {
            MAX_GCC_PLAIN
        };
        if initial.user_data.len() > max_gcc {
            return Err(Error::TooLong("GCC Conference Create Request"));
        }
        let request = ConferenceCreateRequest::decode(&initial.user_data)?;
        let mut core = None;
        let mut security = None;
        let mut network: &[ChannelDef] = &[];
        let mut wants_message_channel = false;
        let mut wants_multitransport = false;
        for block in &request.blocks {
            match block {
                ClientBlock::Core(c) => core = Some(c),
                ClientBlock::Security(s) => security = Some(*s),
                ClientBlock::Network(n) => network = &n.channels,
                ClientBlock::MessageChannel => wants_message_channel = true,
                ClientBlock::Multitransport(_) => wants_multitransport = true,
                _ => {}
            }
        }
        let core = core.ok_or(Error::Invalid("no client core data"))?;
        // 3.3.5.3.3: the colour-depth rules.
        if !valid_color_depth(core.color_depth) && core.optional.post_beta2_color_depth.is_none() {
            return Err(Error::Invalid("colorDepth"));
        }
        if let Some(d) = core.optional.post_beta2_color_depth {
            if !valid_post_beta2(d) && core.optional.high_color_depth.is_none() {
                return Err(Error::Invalid("postBeta2ColorDepth"));
            }
        }
        // serverSelectedProtocol: absent means PROTOCOL_RDP; a different value SHOULD drop the
        // connection.
        if core
            .optional
            .server_selected_protocol
            .unwrap_or(PROTOCOL_RDP)
            != self.selected_protocol
        {
            return Err(Error::Invalid("serverSelectedProtocol"));
        }
        let client_skip = core
            .optional
            .early_capability_flags
            .is_some_and(|f| f & RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN != 0);
        self.skip_join = client_skip && self.config.allow_skip_channel_join;

        // Standard RDP Security.
        let std = if self.selected_protocol == PROTOCOL_RDP {
            self.config.standard_security.as_ref()
        } else {
            None
        };
        let security_block = if let Some(s) = std {
            let Some(client_sec) = security else {
                return Err(Error::Invalid("no client security data"));
            };
            // "At least one valid flag" (3.3.5.3.3); and the selected method must be offered.
            if client_sec.encryption_methods | client_sec.ext_encryption_methods == 0 {
                return Err(Error::Invalid("encryptionMethods"));
            }
            if client_sec.encryption_methods & s.method.to_u32() == 0 {
                return Err(Error::Invalid("client did not offer the encryption method"));
            }
            self.level = s.level;
            ServerSecurityData {
                encryption_method: s.method.to_u32(),
                encryption_level: s.level,
                server_random: s.server_random.to_vec(),
                server_certificate: s.certificate.clone(),
            }
        } else {
            self.level = 0;
            ServerSecurityData {
                encryption_method: 0,
                encryption_level: 0,
                server_random: Vec::new(),
                server_certificate: Vec::new(),
            }
        };

        // Channel ids: I/O channel, the static channels, the message channel, the user channel.
        let mut next = u32::from(self.config.first_channel_id);
        let mut take_id = || -> Result<u16, Error> {
            let id = u16::try_from(next).map_err(|_| Error::TooLong("channel ids"))?;
            next += 1;
            Ok(id)
        };
        self.io_channel_id = take_id()?;
        self.static_channels = Vec::new();
        for def in network {
            self.static_channels.push((take_id()?, *def));
        }
        self.message_channel_id = if wants_message_channel && self.config.message_channel {
            take_id()?
        } else {
            0
        };
        self.user_id = take_id()?;

        let mut blocks = Vec::new();
        let early = self
            .config
            .allow_skip_channel_join
            .then_some(if self.skip_join {
                RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED
            } else {
                0
            });
        blocks.push(ServerBlock::Core(ServerCoreData {
            version: self.config.version,
            client_requested_protocols: Some(self.requested_protocols),
            early_capability_flags: early,
        }));
        blocks.push(ServerBlock::Security(security_block));
        blocks.push(ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: self.io_channel_id,
            channel_ids: self.static_channels.iter().map(|(id, _)| *id).collect(),
        }));
        if self.message_channel_id != 0 {
            blocks.push(ServerBlock::Unknown(UnknownBlock {
                block_type: SC_MCS_MSGCHANNEL,
                data: self.message_channel_id.to_le_bytes().to_vec(),
            }));
        }
        if let (true, true, Some(flags)) = (
            wants_multitransport,
            self.config.neg_flags & EXTENDED_CLIENT_DATA_SUPPORTED != 0,
            self.config.multitransport,
        ) {
            blocks.push(ServerBlock::Multitransport(flags));
        }
        let gcc = ConferenceCreateResponse {
            node_id: SERVER_CHANNEL_ID,
            tag: 1,
            blocks,
        };
        let response = ConnectResponse {
            result: McsResult::Successful,
            called_connect_id: 0,
            domain_parameters: domain,
            user_data: gcc.encode()?,
        };
        self.tx.push_back(response.encode()?);
        self.events.push_back(ServerEvent::BasicSettingsExchanged {
            client_blocks: request.blocks.clone(),
            io_channel_id: self.io_channel_id,
            static_channels: self.static_channels(),
            message_channel_id: self.message_channel_id,
        });
        self.state = ServerState::AwaitErectDomain;
        Ok(())
    }

    // ---- MCS ----------------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn on_mcs(&mut self, pdu: McsPdu) -> Result<(), Error> {
        match (self.state, pdu) {
            (ServerState::AwaitErectDomain, McsPdu::ErectDomainRequest { .. }) => {
                self.state = ServerState::AwaitAttachUser;
                Ok(())
            }
            (ServerState::AwaitAttachUser, McsPdu::AttachUserRequest) => {
                self.tx.push_back(
                    McsPdu::AttachUserConfirm {
                        result: McsResult::Successful,
                        initiator: Some(self.user_id),
                    }
                    .to_packet()?,
                );
                self.events.push_back(ServerEvent::UserAttached {
                    user_id: self.user_id,
                });
                let mut list = vec![self.user_id, self.io_channel_id];
                if self.message_channel_id != 0 {
                    list.push(self.message_channel_id);
                }
                list.extend(self.static_channels.iter().map(|(id, _)| *id));
                if self.skip_join {
                    // 3.3.5.3.8: all channels count as joined once the Attach User Confirm is
                    // sent, and later Channel Join Requests are ignored.
                    for id in &list {
                        self.events
                            .push_back(ServerEvent::ChannelJoined { channel_id: *id });
                    }
                    self.joined = list;
                    self.join_pending = Vec::new();
                    self.state = ServerState::JoiningChannels;
                    self.on_channels_joined();
                    return Ok(());
                }
                self.join_pending = list;
                self.state = ServerState::JoiningChannels;
                Ok(())
            }
            (
                ServerState::AwaitSecurityExchange | ServerState::AwaitClientInfo,
                McsPdu::ChannelJoinRequest { .. },
            ) if self.skip_join => {
                // 3.3.5.3.8: with the join exchange skipped the requests are ignored.
                Ok(())
            }
            (
                ServerState::JoiningChannels,
                McsPdu::ChannelJoinRequest {
                    initiator,
                    channel_id,
                },
            ) => {
                if self.skip_join {
                    return Ok(());
                }
                if self.joined.contains(&channel_id) {
                    // 3.3.5.3.8: a request for a channel already joined is ignored.
                    return Ok(());
                }
                let known = self.join_pending.contains(&channel_id);
                let ok = known && initiator == self.user_id;
                // 3.3.5.3.9: the fields are copied from the request; channelId is included.
                self.tx.push_back(
                    McsPdu::ChannelJoinConfirm {
                        result: if ok {
                            McsResult::Successful
                        } else {
                            McsResult::UnspecifiedFailure
                        },
                        initiator,
                        requested: channel_id,
                        channel_id: Some(channel_id),
                    }
                    .to_packet()?,
                );
                if !ok {
                    return Ok(());
                }
                self.join_pending.retain(|c| *c != channel_id);
                self.joined.push(channel_id);
                self.events
                    .push_back(ServerEvent::ChannelJoined { channel_id });
                if self.join_pending.is_empty() {
                    self.on_channels_joined();
                }
                Ok(())
            }
            (
                ServerState::AwaitSecurityExchange
                | ServerState::AwaitClientInfo
                | ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active,
                McsPdu::SendData {
                    indication: false,
                    initiator,
                    channel_id,
                    user_data,
                    ..
                },
            ) => {
                if initiator != self.user_id {
                    return Err(Error::Invalid(
                        "Send Data initiator is not the user channel",
                    ));
                }
                if !self.joined.contains(&channel_id) {
                    return Err(Error::Invalid("Send Data on a channel that is not joined"));
                }
                self.on_send_data(channel_id, &user_data)
            }
            (
                ServerState::AwaitAttachUser
                | ServerState::JoiningChannels
                | ServerState::AwaitSecurityExchange
                | ServerState::AwaitClientInfo
                | ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active,
                McsPdu::DisconnectProviderUltimatum { reason },
            ) => {
                self.events.push_back(ServerEvent::Disconnected {
                    reason: Some(reason),
                });
                self.state = ServerState::Disconnected;
                Ok(())
            }
            _ => Err(Error::Invalid("MCS PDU not expected in this state")),
        }
    }

    fn on_channels_joined(&mut self) {
        self.events.push_back(ServerEvent::ChannelsConnected);
        self.state =
            if self.config.standard_security.is_some() && self.selected_protocol == PROTOCOL_RDP {
                ServerState::AwaitSecurityExchange
            } else {
                ServerState::AwaitClientInfo
            };
    }

    fn on_send_data(&mut self, channel_id: u16, data: &[u8]) -> Result<(), Error> {
        if channel_id == self.io_channel_id {
            return self.on_io(data);
        }
        if self.message_channel_id != 0 && channel_id == self.message_channel_id {
            // Heartbeat, auto-detect and multitransport PDUs carry a Basic header; whether they
            // are encrypted under Standard RDP Security is not stated in the pages read.
            let data = if let Some(ctx) = self.sec.as_mut() {
                let (header, payload) =
                    ctx.unprotect_expecting(data, EncryptionPolicy::Optional)?;
                let mut v = Vec::with_capacity(4 + payload.len());
                SecurityHeader::basic(header.flags & !(SEC_ENCRYPT | SEC_SECURE_CHECKSUM))
                    .encode_into(&mut v);
                v.extend_from_slice(&payload);
                v
            } else {
                data.to_vec()
            };
            self.events.push_back(ServerEvent::MessageChannelData(data));
            return Ok(());
        }
        if !self.static_channels.iter().any(|(id, _)| *id == channel_id) {
            return Err(Error::Invalid("data on a channel that carries none"));
        }
        if !matches!(
            self.state,
            ServerState::AwaitConfirmActive | ServerState::Finalizing | ServerState::Active
        ) {
            return Err(Error::Invalid(
                "channel data before the capability exchange",
            ));
        }
        let payload = if let Some(ctx) = self.sec.as_mut() {
            ctx.unprotect_expecting(data, EncryptionPolicy::Required)?.1
        } else {
            data.to_vec()
        };
        self.on_static_channel(channel_id, &payload)
    }

    fn on_static_channel(&mut self, channel_id: u16, chunk: &[u8]) -> Result<(), Error> {
        let at = if let Some(i) = self.chan_rx.iter().position(|(id, _)| *id == channel_id) {
            i
        } else {
            self.chan_rx
                .push((channel_id, ChannelReassembler::new(MAX_CHANNEL_MESSAGE)));
            self.chan_rx.len() - 1
        };
        if let Some(message) = self.chan_rx[at].1.push(chunk)? {
            let name = self
                .static_channels
                .iter()
                .find(|(id, _)| *id == channel_id)
                .map(|(_, d)| name_string(d.name))
                .unwrap_or_default();
            self.events.push_back(ServerEvent::ChannelData {
                channel_id,
                name,
                data: message,
            });
        }
        Ok(())
    }

    // ---- the I/O channel ----------------------------------------------------------------------

    fn on_io(&mut self, data: &[u8]) -> Result<(), Error> {
        match self.state {
            ServerState::AwaitSecurityExchange => self.on_security_exchange(data),
            ServerState::AwaitClientInfo => self.on_client_info(data),
            ServerState::Licensing => self.on_license(data),
            ServerState::AwaitConfirmActive | ServerState::Finalizing | ServerState::Active => {
                let payload = if let Some(ctx) = self.sec.as_mut() {
                    ctx.unprotect_expecting(data, EncryptionPolicy::Required)?.1
                } else {
                    data.to_vec()
                };
                self.on_share(&payload)
            }
            _ => Err(Error::Invalid("I/O channel data in this state")),
        }
    }

    /// 3.3.5.3.10: the Security Exchange PDU. The client random is decrypted with the server key
    /// and the session keys are derived (5.3.5).
    fn on_security_exchange(&mut self, data: &[u8]) -> Result<(), Error> {
        let Some(std) = self.config.standard_security.as_ref() else {
            return Err(Error::Invalid(
                "Security Exchange without Standard RDP Security",
            ));
        };
        let (header, _) = SecurityHeader::decode(data, HeaderForm::Basic)?;
        if header.flags & SEC_EXCHANGE_PKT == 0 {
            return Err(Error::Invalid("Security Exchange without SEC_EXCHANGE_PKT"));
        }
        let exchange = SecurityExchange::decode(data)?;
        let mut random = std
            .private_key
            .decrypt_client_random(&exchange.encrypted_client_random)?;
        let ctx = SecurityContext::new(Role::Server, std.method, &random, &std.server_random);
        random.fill(0);
        core::hint::black_box(&random);
        let ctx = ctx?;
        let method = std.method;
        self.sec = Some(ctx);
        self.client_license_encrypt = exchange.license_encrypt;
        self.events.push_back(ServerEvent::EncryptionEstablished {
            method,
            level: self.level,
        });
        self.state = ServerState::AwaitClientInfo;
        Ok(())
    }

    /// 3.3.5.3.11: the Client Info PDU. The security header is always present; with Standard RDP
    /// Security the rest is encrypted and the MAC checked.
    fn on_client_info(&mut self, data: &[u8]) -> Result<(), Error> {
        let (header, payload) = if let Some(ctx) = self.sec.as_mut() {
            ctx.unprotect_expecting(data, EncryptionPolicy::Required)?
        } else {
            // Without encryption in force SEC_ENCRYPT is ignored (3.3.5.3.11).
            let (h, rest) = SecurityHeader::decode(data, HeaderForm::Basic)?;
            (h, rest.to_vec())
        };
        if header.flags & SEC_INFO_PKT == 0 {
            return Err(Error::Invalid("Client Info PDU without SEC_INFO_PKT"));
        }
        let info = InfoPacket::decode(&payload)?;
        let step = self.licensing.start(&info);
        self.events
            .push_back(ServerEvent::ClientInfo(Box::new(info)));
        self.apply_license_step(step)
    }

    fn on_license(&mut self, data: &[u8]) -> Result<(), Error> {
        let (header, payload) = if let Some(ctx) = self.sec.as_mut() {
            ctx.unprotect_expecting(data, EncryptionPolicy::Optional)?
        } else {
            let (h, rest) = SecurityHeader::decode(data, HeaderForm::Basic)?;
            (h, rest.to_vec())
        };
        if header.flags & SEC_LICENSE_PKT == 0 {
            return Err(Error::Invalid("licensing PDU without SEC_LICENSE_PKT"));
        }
        let (pdu, _) = LicensePdu::decode(&payload)?;
        let step = self.licensing.on_client_pdu(&pdu);
        self.apply_license_step(step)
    }

    fn apply_license_step(&mut self, step: LicensingStep) -> Result<(), Error> {
        match step {
            LicensingStep::Send(pdus) => {
                for p in &pdus {
                    self.queue_license(p)?;
                }
                self.state = ServerState::Licensing;
                Ok(())
            }
            LicensingStep::Complete(pdus) => {
                for p in &pdus {
                    self.queue_license(p)?;
                }
                self.events.push_back(ServerEvent::LicensingComplete);
                self.send_demand_active()
            }
            LicensingStep::Reject(pdus) => {
                for p in &pdus {
                    self.queue_license(p)?;
                }
                self.events.push_back(ServerEvent::LicensingRejected);
                self.state = ServerState::Disconnected;
                Ok(())
            }
        }
    }

    /// A licensing PDU under a Basic header carrying `SEC_LICENSE_PKT` (always present); encrypted
    /// when Standard RDP Security is at level 2 or more and the client said it can read encrypted
    /// licensing (3.3.5.3.12). `SEC_LICENSE_ENCRYPT` (0x0200) is set when keys are in force, the
    /// server being able to read an encrypted reply.
    fn queue_license(&mut self, pdu: &LicensePdu) -> Result<(), Error> {
        let body = pdu.encode()?;
        let mut flags = SEC_LICENSE_PKT;
        if self.sec.is_some() {
            flags |= SEC_LICENSE_ENCRYPT;
        }
        let encrypt = self.sec.is_some()
            && self.level >= LEVEL_CLIENT_COMPATIBLE
            && self.client_license_encrypt;
        let data = if encrypt {
            let Some(ctx) = self.sec.as_mut() else {
                return Err(Error::Invalid("no security context"));
            };
            ctx.protect(flags, &body)?
        } else {
            let mut v = Vec::with_capacity(4 + body.len());
            SecurityHeader::basic(flags).encode_into(&mut v);
            v.extend_from_slice(&body);
            v
        };
        self.queue_send_data(self.io_channel_id, data, PRIORITY_HIGH)
    }

    // ---- capability exchange and finalization -------------------------------------------------

    fn send_demand_active(&mut self) -> Result<(), Error> {
        let capabilities = if self.config.capabilities.is_empty() {
            default_capabilities(1024, 768)
        } else {
            self.config.capabilities.clone()
        };
        let demand = DemandActive {
            pdu_source: SERVER_CHANNEL_ID,
            share_id: self.config.share_id,
            source_descriptor: self.config.source_descriptor.clone(),
            capabilities,
            session_id: self.config.session_id,
        };
        self.queue_protected(self.io_channel_id, 0, &demand.encode()?, PRIORITY_HIGH)?;
        self.state = ServerState::AwaitConfirmActive;
        Ok(())
    }

    fn on_share(&mut self, data: &[u8]) -> Result<(), Error> {
        let pdu = SharePdu::decode(data)?;
        match (self.state, pdu) {
            (ServerState::AwaitConfirmActive, SharePdu::ConfirmActive(c)) => {
                self.on_confirm_active(c.capabilities, c.source_descriptor)
            }
            (ServerState::Finalizing | ServerState::Active, SharePdu::Data(d)) => {
                self.on_data_pdu(d)
            }
            _ => Err(Error::Invalid("share PDU not expected in this state")),
        }
    }

    fn on_confirm_active(
        &mut self,
        capabilities: Vec<CapabilitySet>,
        source_descriptor: Vec<u8>,
    ) -> Result<(), Error> {
        // 5.3.6.1.1: salted MACs are dictated by the General capability sets of both sides; read
        // here as: used when both advertise ENC_SALTED_CHECKSUM (unverified, as in the client).
        let salted_flag = |caps: &[CapabilitySet]| {
            caps.iter().any(|c| match c {
                CapabilitySet::General(g) => g.extra_flags & ENC_SALTED_CHECKSUM != 0,
                _ => false,
            })
        };
        let ours = if self.config.capabilities.is_empty() {
            salted_flag(&default_capabilities(1024, 768))
        } else {
            salted_flag(&self.config.capabilities)
        };
        let salted = ours && salted_flag(&capabilities);
        if let Some(ctx) = self.sec.as_mut() {
            ctx.set_salted_mac(salted);
        }
        self.client_fast_path_output = capabilities.iter().any(|c| match c {
            CapabilitySet::General(g) => g.extra_flags & FASTPATH_OUTPUT_SUPPORTED != 0,
            _ => false,
        });
        self.events.push_back(ServerEvent::ClientCapabilities {
            capabilities: capabilities.clone(),
            source_descriptor,
        });
        self.client_capabilities = Some(capabilities);
        // 1.3.1.1: the Server Synchronize is the response to the Confirm Active, and the Server
        // Cooperate follows it. 3.3.5.3.19, 3.3.5.3.20: targetUser, grantId and controlId zero.
        self.queue_data_pdu(DataBody::Synchronize(Synchronize { target_user: 0 }))?;
        self.queue_data_pdu(DataBody::Control(Control {
            action: ControlAction::Cooperate,
            grant_id: 0,
            control_id: 0,
        }))?;
        self.final_stage = 0;
        self.state = ServerState::Finalizing;
        Ok(())
    }

    fn on_data_pdu(&mut self, d: DataPdu) -> Result<(), Error> {
        if self.state == ServerState::Finalizing {
            self.track_finalization(&d.body)?;
        }
        match d.body {
            DataBody::Synchronize(_) | DataBody::FontList(_) => Ok(()),
            DataBody::Control(c) => {
                // In Finalizing the Cooperate and Request Control are part of the sequence and
                // already answered; any other Control PDU is the caller's.
                if self.final_stage == 0 || self.state == ServerState::Active {
                    self.events.push_back(ServerEvent::Control(c));
                }
                Ok(())
            }
            DataBody::Input(i) => {
                self.events.push_back(ServerEvent::SlowPathInput(i));
                Ok(())
            }
            DataBody::FontMap(_) => Err(Error::Invalid("Font Map from a client")),
            DataBody::Other { pdu_type2, data } => self.on_other_data(pdu_type2, data),
        }
    }

    fn on_other_data(&mut self, pdu_type2: u8, data: Vec<u8>) -> Result<(), Error> {
        let event = match pdu_type2 {
            PDUTYPE2_PERSISTENT_LIST => ServerEvent::PersistentKeyList(data),
            PDUTYPE2_REFRESH_RECT => ServerEvent::RefreshRect(RefreshRect::decode(&data)?),
            PDUTYPE2_SUPPRESS_OUTPUT => ServerEvent::SuppressOutput(SuppressOutput::decode(&data)?),
            PDUTYPE2_SHUTDOWN_REQUEST => ServerEvent::ShutdownRequest,
            _ => ServerEvent::ClientData { pdu_type2, data },
        };
        self.events.push_back(event);
        Ok(())
    }

    /// The finalization order of 1.3.1.1 for the client's PDUs: Synchronize, Control (Cooperate),
    /// Control (Request Control), the optional Persistent Key List, then the Font List. The
    /// Granted Control and the Font Map are the answers to the last two. Input may arrive from
    /// the Confirm Active on and is not part of the order.
    fn track_finalization(&mut self, body: &DataBody) -> Result<(), Error> {
        let (stage, what) = match body {
            DataBody::Synchronize(_) => (0, "Synchronize PDU out of order"),
            DataBody::Control(c) if c.action == ControlAction::Cooperate => {
                (1, "Control (Cooperate) PDU out of order")
            }
            DataBody::Control(c) if c.action == ControlAction::RequestControl => {
                (2, "Control (Request Control) PDU out of order")
            }
            DataBody::Other { pdu_type2, .. } if *pdu_type2 == PDUTYPE2_PERSISTENT_LIST => {
                // Zero or more of them, only after the Request Control.
                if self.final_stage != 3 && self.final_stage != 4 {
                    return Err(Error::Invalid("Persistent Key List PDU out of order"));
                }
                self.final_stage = 4;
                return Ok(());
            }
            DataBody::FontList(_) => (3, "Font List PDU out of order"),
            _ => return Ok(()),
        };
        let in_order = if stage == 3 {
            matches!(self.final_stage, 3 | 4)
        } else {
            self.final_stage == stage
        };
        if !in_order {
            return Err(Error::Invalid(what));
        }
        self.final_stage = stage + 1;
        match stage {
            2 => {
                // 3.3.5.3.21: grantId is the user channel, controlId the server channel.
                self.queue_data_pdu(DataBody::Control(Control {
                    action: ControlAction::GrantedControl,
                    grant_id: self.user_id,
                    control_id: u32::from(SERVER_CHANNEL_ID),
                }))
            }
            3 => {
                self.queue_data_pdu(DataBody::FontMap(FontEntries::FONT_MAP_DEFAULT))?;
                self.state = ServerState::Active;
                self.events.push_back(ServerEvent::Active);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // ---- fast-path input ----------------------------------------------------------------------

    fn on_fast_path(&mut self, frame: &[u8]) -> Result<(), Error> {
        let fips = self
            .sec
            .as_ref()
            .is_some_and(|c| c.method() == EncryptionMethod::Fips);
        let (pdu, _) = FastInputPdu::decode(frame, fips)?;
        let events = match (self.sec.as_mut(), pdu.security.signature) {
            (Some(ctx), Some(signature)) => {
                let mut flags = SEC_ENCRYPT;
                if pdu.security.secure_checksum {
                    flags |= SEC_SECURE_CHECKSUM;
                }
                let mac = match pdu.security.fips {
                    Some(f) => Mac::Fips {
                        version: f.version,
                        pad_len: f.pad_len,
                        data_signature: signature,
                    },
                    None if fips => return Err(Error::Invalid("fast-path FIPS information")),
                    None => Mac::NonFips(signature),
                };
                let mut wire = Vec::with_capacity(16 + pdu.events.len());
                SecurityHeader {
                    flags,
                    flags_hi: 0,
                    mac,
                }
                .encode_into(&mut wire);
                wire.extend_from_slice(&pdu.events);
                let (_, plain) = ctx.unprotect_expecting(&wire, EncryptionPolicy::Required)?;
                if pdu.num_events == 0 {
                    // 2.2.8.1.2: a count above 15 is a separate octet, which for an encrypted PDU
                    // lies inside the ciphertext (unverified reading, see the notes).
                    let (&n, rest) = plain.split_first().ok_or(Error::Truncated)?;
                    decode_fast_path_events(rest, usize::from(n))?
                } else {
                    decode_fast_path_events(&plain, usize::from(pdu.num_events))?
                }
            }
            (Some(_), None) => {
                // 5.3.6: with encryption in force all client-to-server traffic is encrypted.
                return Err(Error::Invalid("fast-path input PDU must be encrypted"));
            }
            (None, Some(_)) => return Err(Error::Unsupported("encrypted fast-path input")),
            _ => pdu.decoded_events()?,
        };
        self.events.push_back(ServerEvent::FastPathInput(events));
        Ok(())
    }

    // ---- output -------------------------------------------------------------------------------

    fn require_active(&self) -> Result<(), Error> {
        if self.state == ServerState::Active {
            Ok(())
        } else {
            Err(Error::Invalid("the connection is not active"))
        }
    }

    /// The MCS `dataPriority` for a PDU on `channel_id`, from the channel's `CHANNEL_OPTION_PRI_*`.
    fn channel_priority(&self, channel_id: u16) -> u8 {
        let options = self
            .static_channels
            .iter()
            .find(|(id, _)| *id == channel_id)
            .map_or(0, |(_, d)| d.options);
        if options & CHANNEL_OPTION_PRI_HIGH != 0 {
            PRIORITY_HIGH
        } else if options & CHANNEL_OPTION_PRI_MED != 0 {
            PRIORITY_MEDIUM
        } else if options & CHANNEL_OPTION_PRI_LOW != 0 {
            PRIORITY_LOW
        } else {
            PRIORITY_HIGH
        }
    }

    /// Wrap `payload` for the server-to-client direction. With keys at level 2 or more it is
    /// encrypted and signed (5.3.6); at level 1 only the client-to-server direction is encrypted,
    /// so it goes out in the clear under a Basic header (2.2.1.13.1: the header is present when
    /// encryption is in force); without Standard RDP Security the payload is bare unless `flags`
    /// asks for a Basic header.
    fn wrap_out(&mut self, flags: u16, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let level = self.level;
        match self.sec.as_mut() {
            Some(ctx) if level >= LEVEL_CLIENT_COMPATIBLE => ctx.protect(flags, payload),
            None if flags == 0 => Ok(payload.to_vec()),
            _ => {
                let mut v = Vec::with_capacity(4 + payload.len());
                SecurityHeader::basic(flags).encode_into(&mut v);
                v.extend_from_slice(payload);
                Ok(v)
            }
        }
    }

    fn queue_protected(
        &mut self,
        channel_id: u16,
        flags: u16,
        payload: &[u8],
        priority: u8,
    ) -> Result<(), Error> {
        // Everything that can refuse the packet is checked before `protect` moves the RC4 stream.
        if payload.len() + 16 + 7 > MAX_USER_DATA {
            return Err(Error::TooLong("userData"));
        }
        let data = self.wrap_out(flags, payload)?;
        self.queue_send_data(channel_id, data, priority)
    }

    fn queue_send_data(
        &mut self,
        channel_id: u16,
        user_data: Vec<u8>,
        priority: u8,
    ) -> Result<(), Error> {
        let pdu = McsPdu::SendData {
            indication: true,
            initiator: SERVER_CHANNEL_ID,
            channel_id,
            data_priority: priority,
            segmentation: SEGMENTATION_BEGIN_END,
            user_data,
        };
        self.tx.push_back(pdu.to_packet()?);
        Ok(())
    }

    fn queue_data_pdu(&mut self, body: DataBody) -> Result<(), Error> {
        let pdu = DataPdu {
            pdu_source: SERVER_CHANNEL_ID,
            share_id: self.config.share_id,
            pad1: 0,
            stream_id: STREAM_LOW,
            uncompressed_length: None,
            body,
        };
        self.queue_protected(self.io_channel_id, 0, &pdu.encode()?, PRIORITY_HIGH)
    }

    /// Queue one message on the static channel `channel_id`, chunked with the Channel PDU Header
    /// at 1600 octets (the server's `VCChunkSize` handling is not built), encrypted under
    /// Standard RDP Security and sent at the channel's priority.
    ///
    /// # Errors
    /// [`Error::Invalid`] before [`ServerState::Active`] or for a channel that is not a granted
    /// static channel.
    pub fn send_static_channel(&mut self, channel_id: u16, message: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        if !self.static_channels.iter().any(|(id, _)| *id == channel_id) {
            return Err(Error::Invalid("not a granted static channel"));
        }
        let priority = self.channel_priority(channel_id);
        for chunk in encode_chunks(message, CHANNEL_CHUNK_LENGTH)? {
            self.queue_protected(channel_id, 0, &chunk, priority)?;
        }
        Ok(())
    }

    /// [`Self::send_static_channel`] by channel name.
    ///
    /// # Errors
    /// As [`Self::send_static_channel`]; [`Error::Invalid`] for an unknown name.
    pub fn send_channel(&mut self, name: &str, message: &[u8]) -> Result<(), Error> {
        let id = self
            .static_channel_id(name)
            .ok_or(Error::Invalid("not a granted static channel"))?;
        self.send_static_channel(id, message)
    }

    /// Queue a slow-path Share Data PDU of `pdu_type2` with the already-encoded `body` (the octets
    /// after the Share Data Header) on the I/O channel.
    ///
    /// # Errors
    /// [`Error::Invalid`] before [`ServerState::Active`]; [`Error::TooLong`] for a body that does
    /// not fit one PDU.
    pub fn send_slow_path_data(&mut self, pdu_type2: u8, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        self.queue_data_pdu(DataBody::Other {
            pdu_type2,
            data: body.to_vec(),
        })
    }

    /// Queue a slow-path Update Data PDU (`PDUTYPE2_UPDATE`) with the already-encoded `body`: the
    /// `updateType` and the update after it (2.2.9.1.1.3).
    ///
    /// # Errors
    /// As [`Self::send_slow_path_data`].
    pub fn send_slow_path_update(&mut self, body: &[u8]) -> Result<(), Error> {
        self.send_slow_path_data(PDUTYPE2_UPDATE, body)
    }

    /// Queue fast-path update array octets (one or more `TS_FP_UPDATE` structures, already
    /// encoded) in one Fast-Path Update PDU, encrypted and signed under Standard RDP Security.
    ///
    /// # Errors
    /// [`Error::Invalid`] before [`ServerState::Active`] or when the client did not advertise
    /// `FASTPATH_OUTPUT_SUPPORTED`; [`Error::TooLong`] when the PDU would exceed 0x7FFF octets.
    pub fn send_fast_path_updates(&mut self, updates: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        if !self.client_fast_path_output {
            return Err(Error::Invalid("client did not advertise fast-path output"));
        }
        if self.sec.is_none() || self.level < LEVEL_CLIENT_COMPATIBLE {
            self.tx.push_back(
                OutputPdu {
                    security: FastSecurity::default(),
                    updates: updates.to_vec(),
                }
                .encode()?,
            );
            return Ok(());
        }
        // Refuse a PDU that cannot be framed before the RC4 stream moves: the largest header is
        // the FIPS one (4 octets of FIPS information, 8 of signature) plus the length field.
        if updates.len() + 7 + 12 + 3 > fastpath::MAX_PDU_LENGTH {
            return Err(Error::TooLong("fast-path PDU"));
        }
        let ctx = self
            .sec
            .as_mut()
            .ok_or(Error::Invalid("no security context"))?;
        let wire = ctx.protect(0, updates)?;
        let form = if ctx.method() == EncryptionMethod::Fips {
            HeaderForm::Fips
        } else {
            HeaderForm::NonFips
        };
        let (header, cipher) = SecurityHeader::decode(&wire, form)?;
        let (fips, signature) = match header.mac {
            Mac::NonFips(s) => (None, s),
            Mac::Fips {
                version,
                pad_len,
                data_signature,
            } => (Some(FipsInfo { version, pad_len }), data_signature),
            Mac::None => return Err(Error::Invalid("security header form")),
        };
        self.tx.push_back(
            OutputPdu {
                security: FastSecurity {
                    secure_checksum: header.flags & SEC_SECURE_CHECKSUM != 0,
                    fips,
                    signature: Some(signature),
                },
                updates: cipher.to_vec(),
            }
            .encode()?,
        );
        Ok(())
    }

    /// Queue one fast-path update of `code` with the already-encoded `body` (2.2.9.1.2.1),
    /// fragmented into Fast-Path Update PDUs of at most 16000 octets of update data each.
    ///
    /// # Errors
    /// As [`Self::send_fast_path_updates`].
    pub fn send_fast_path_update(&mut self, code: UpdateCode, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        for (fragmentation, piece) in fastpath::fragment(body, FAST_PATH_PIECE)? {
            let mut array = Vec::with_capacity(piece.len() + 4);
            fastpath::Update {
                code,
                fragmentation,
                compression_flags: None,
                data: piece,
            }
            .encode_into(&mut array)?;
            self.send_fast_path_updates(&array)?;
        }
        Ok(())
    }

    /// Queue a PDU on the MCS message channel under a Basic security header carrying `flags`
    /// (`SEC_AUTODETECT_REQ`, `SEC_HEARTBEAT`, `SEC_TRANSPORT_REQ`; 2.2.8.1.1.2.1), not encrypted.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no message channel was granted or before [`ServerState::Active`].
    pub fn send_message_channel(&mut self, flags: u16, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        if self.message_channel_id == 0 {
            return Err(Error::Invalid("no message channel was granted"));
        }
        let mut data = Vec::with_capacity(4 + body.len());
        SecurityHeader::basic(flags).encode_into(&mut data);
        data.extend_from_slice(body);
        self.queue_send_data(self.message_channel_id, data, PRIORITY_HIGH)
    }

    /// Queue a Shutdown Request Denied PDU, the answer to a [`ServerEvent::ShutdownRequest`]
    /// (2.2.2.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] before [`ServerState::Active`].
    pub fn deny_shutdown(&mut self) -> Result<(), Error> {
        self.send_slow_path_data(PDUTYPE2_SHUTDOWN_DENIED, &[])
    }

    /// Queue an MCS Disconnect Provider Ultimatum with `rn-provider-initiated` and enter
    /// [`ServerState::Disconnected`] (3.1.5.1.2). The caller sends the packet and closes the
    /// connection.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the MCS connection exists.
    pub fn disconnect(&mut self) -> Result<(), Error> {
        if !matches!(
            self.state,
            ServerState::AwaitAttachUser
                | ServerState::JoiningChannels
                | ServerState::AwaitSecurityExchange
                | ServerState::AwaitClientInfo
                | ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
        ) {
            return Err(Error::Invalid("no MCS connection to disconnect"));
        }
        self.tx.push_back(
            McsPdu::DisconnectProviderUltimatum {
                reason: DisconnectReason::ProviderInitiated,
            }
            .to_packet()?,
        );
        self.state = ServerState::Disconnected;
        self.rx.clear();
        Ok(())
    }
}
