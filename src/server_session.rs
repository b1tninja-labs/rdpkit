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
//! After the Active state the server can also repeat the capability exchange
//! ([`ServerSession::deactivate_all`], [`ServerSession::reactivate`],
//! [`ServerSession::resize_desktop`]), send the Monitor Layout, Set Error Info and Server
//! Redirection PDUs, measure the network with the auto-detect messages ([`ServerAutoDetect`],
//! driven by [`ServerSession::set_time_ms`]), read back `VCChunkSize` for its static channel
//! chunks, compress its output ([`ServerSession::set_compression`]) and read a pre-connection PDU
//! ([`ServerSession::expect_preconnection`]). The Direct Approach (5.4.2.2), where TLS and `CredSSP`
//! come before the X.224 Connection Request, is opt-in ([`ServerSession::expect_direct_approach`]).
//!
//! Credentials never reach a log: the Client Info is handed out as an event whose password is a
//! [`crate::info::Password`], redacted in `Debug`, and the session keeps no copy.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::bulk::{
    L1_COMPRESSED, L1_HISTORY_SIZE, L1_INNER_COMPRESSION, L1_MAX_BLOCK, L1_NO_COMPRESSION,
    L1_PACKET_AT_FRONT, MppcCompressor, MppcDecompressor, MppcKind, PACKET_COMPRESSED,
    Rdp6BitOrder, Rdp6Compressor,
};
use crate::caps::CapabilitySet;
use crate::channel::{
    CHANNEL_CHUNK_LENGTH, CHANNEL_COMPRESSION_TYPE_MASK, CHANNEL_HEADER_LEN,
    CHANNEL_PACKET_AT_FRONT, CHANNEL_PACKET_COMPRESSED, CHANNEL_PACKET_FLUSHED, ChannelPduHeader,
    Reassembler as ChannelReassembler, encode_chunks,
};
use crate::credssp_server::CredSspServer;
use crate::fastpath::{
    self, InputPdu as FastInputPdu, OutputPdu, Security as FastSecurity, UpdateCode,
};
use crate::gcc::{
    ChannelDef, ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse,
    MonitorAttributes as ClientMonitorAttributes, MonitorDef as ClientMonitorDef,
    SC_MCS_MSGCHANNEL, ServerBlock, ServerCoreData, ServerNetworkData, ServerSecurityData,
    UnknownBlock,
};
use crate::info::{
    HeaderForm, InfoPacket, LicenseErrorMessage, LicensePdu, Mac, SEC_ENCRYPT, SEC_EXCHANGE_PKT,
    SEC_INFO_PKT, SEC_LICENSE_ENCRYPT, SEC_LICENSE_PKT, SEC_SECURE_CHECKSUM, SecurityExchange,
    SecurityHeader,
};
use crate::input::{FastPathEvent, InputPduData, decode_fast_path_events};
use crate::mcs::{ConnectInitial, ConnectResponse, DomainParameters, McsResult};
use crate::preconnect::{self, PreconnectionPdu};
use crate::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwStartKind, BwStopKind, DeactivateAll,
    EnhancedServerRedirection, HeartbeatPdu, InitiateMultitransportRequest,
    InitiateMultitransportResponse, MultitransportResult, NetCharForm, RequestedProtocol,
    RttRequestKind, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_HEARTBEAT, SEC_REDIRECTION_PKT,
    SEC_TRANSPORT_REQ, SEC_TRANSPORT_RSP, SOFTSYNC_TCP_TO_UDP, SecurityCookie,
    ServerRedirectionPacket, TRANSPORTTYPE_UDPFECL, TRANSPORTTYPE_UDPFECR,
};
use crate::security::{EncryptionMethod, EncryptionPolicy, Role, RsaPrivateKey, SecurityContext};
use crate::session::{
    DisconnectReason, EarlyUserAuthorization, McsPdu, PDUTYPE2_SHUTDOWN_DENIED,
    PDUTYPE2_SHUTDOWN_REQUEST, default_capabilities,
};
use crate::share::{
    Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries, SERVER_CHANNEL_ID,
    STREAM_LOW, SharePdu, Synchronize,
};
use crate::tunnel::MultitransportRequestData;
use crate::update::{
    ErrorInfo, MonitorDef, MonitorLayout, PDUTYPE2_MONITOR_LAYOUT, PDUTYPE2_REFRESH_RECT,
    PDUTYPE2_SET_ERROR_INFO, PDUTYPE2_SUPPRESS_OUTPUT, PDUTYPE2_UPDATE,
};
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
/// `INCONSISTENT_FLAGS` (2.2.1.2.2): a Direct Approach request without `PROTOCOL_HYBRID`.
pub const INCONSISTENT_FLAGS: u32 = 0x0000_0004;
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
/// A fast-path update of more than this many octets SHOULD be compressed (3.3.5.9.3).
const FASTPATH_COMPRESS_THRESHOLD: usize = 50;
/// `ENCRYPTION_LEVEL_*` (2.2.1.4.3).
const LEVEL_LOW: u32 = 1;
const LEVEL_CLIENT_COMPATIBLE: u32 = 2;
const LEVEL_HIGH: u32 = 3;
const LEVEL_FIPS: u32 = 4;
/// `RNS_UD_CS_SUPPORT_ERRINFO_PDU`, bit 0 of the Client Core Data `earlyCapabilityFlags`: the
/// client understands the Set Error Info PDU (3.3.5.7.1).
const RNS_UD_CS_SUPPORT_ERRINFO_PDU: u16 = 0x0001;
/// The bulk-compression bits of a Channel PDU Header's `flags`.
const CHANNEL_COMPRESSION_BITS: u32 =
    CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_AT_FRONT | CHANNEL_PACKET_FLUSHED;
/// `VCCAPS_COMPR_SC` and `VCCAPS_COMPR_CS_8K` of the Virtual Channel capability set `flags`
/// (2.2.7.1.10).
const VCCAPS_COMPR_SC: u32 = 0x0000_0001;
const VCCAPS_COMPR_CS_8K: u32 = 0x0000_0002;
/// The smallest and largest `VCChunkSize` (2.2.7.1.10).
const VC_CHUNK_MIN: u32 = 1600;
const VC_CHUNK_MAX: u32 = 16256;
/// The most RTT Measure Requests [`ServerAutoDetect`] keeps unanswered.
const MAX_PENDING_RTT: usize = 16;

/// The `INFO_COMPRESSION` type of RDP 6.1 (MS-RDPBCGR 2.2.1.11.1.1).
const COMPRESSION_RDP61: u8 = 3;
/// The largest bandwidth measure payload [`ServerAutoDetect`] builds: what one MCS Send Data PDU
/// carries after the 4-octet Basic Security Header and the 8-octet payload header.
const MAX_BW_PAYLOAD: usize = 16_383 - 4 - 8;
/// The octets of share-control and share-data header that precede a Share Data body (2.2.8.1.1.1.1
/// and 2.2.8.1.1.1.2).
const SHARE_DATA_HEADER_LEN: usize = 18;
/// The four octets after the body that the crate's `uncompressedLength` counts (`DataPdu`).
const LENGTH_OVERHEAD: usize = 4;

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
    /// calls [`ServerSession::security_upgrade_done`]. No octets are accepted meanwhile. Also the
    /// state before the Connection Request in the Direct Approach
    /// ([`ServerSession::expect_direct_approach`]).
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
    /// The Client Info was read and the licensing exchange is held back for the Optional
    /// Connect-Time Auto-Detection phase (1.3.1.1 step 4,
    /// [`ServerSession::hold_for_connect_time_autodetect`]): the auto-detect helpers run until
    /// [`ServerSession::finish_connect_time_autodetect`] lets licensing begin.
    ConnectTimeAutoDetect,
    /// The Demand Active is out; waiting for the Confirm Active.
    AwaitConfirmActive,
    /// The Confirm Active was read; waiting for the client's Control (Request Control), the
    /// optional Persistent Key List and the Font List.
    Finalizing,
    /// The Font Map was sent: the connection is finalized.
    Active,
    /// A Deactivate All PDU went out ([`ServerSession::deactivate_all`]); the client's in-flight
    /// input is still read. [`ServerSession::reactivate`] sends the next Demand Active,
    /// [`ServerSession::disconnect`] ends the connection.
    Deactivated,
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
    /// The pre-connection PDU (MS-RDPEPS 2.2.1) that [`ServerSession::expect_preconnection`]
    /// asked for was read; the X.224 Connection Request follows.
    Preconnection(PreconnectionPdu),
    /// The client's `CS_MONITOR` block (and `CS_MONITOR_EX` when it sent one), read from the
    /// Connect Initial. Only surfaced when the server advertised
    /// [`EXTENDED_CLIENT_DATA_SUPPORTED`], the only case in which a client may send them
    /// (2.2.1.3.6).
    ClientMonitors {
        /// `monitorDefArray`.
        monitors: Vec<ClientMonitorDef>,
        /// `monitorAttributesArray`, empty without `CS_MONITOR_EX`.
        attributes: Vec<ClientMonitorAttributes>,
    },
    /// A Deactivate All PDU went out; the capability exchange is to be repeated or the
    /// connection ended (3.3.5.5.1).
    DeactivateAllSent,
    /// An Auto-Detect Response from the client (2.2.14.4), already applied to the
    /// [`ServerSession`]'s measurement ([`ServerSession::network_characteristics`]).
    AutoDetectResponse(AutoDetectResponse),
    /// The licensing exchange is held for the connect-time auto-detect phase
    /// ([`ServerSession::hold_for_connect_time_autodetect`]); the caller measures and then calls
    /// [`ServerSession::finish_connect_time_autodetect`].
    ConnectTimeAutoDetectStarted,
    /// The client's Initiate Multitransport Response (2.2.15.2), looked up in the store of the
    /// requests sent (3.3.5.15.2).
    MultitransportResponse {
        /// `requestId`.
        request_id: u32,
        /// `hrResponse`.
        result: MultitransportResult,
        /// The protocol of the request with that id, or `None` for an id nobody sent.
        requested_protocol: Option<RequestedProtocol>,
    },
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
    /// [`ServerSession::security_upgrade_done`] (not in the Direct Approach, where that already
    /// happened).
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
// Auto-detect (MS-RDPBCGR 2.2.14, 3.3.5.14)
// ---------------------------------------------------------------------------------------------

/// Whether a measurement belongs to the connect-time phase (`requestType` 0x1001, 0x1014, 0x002B)
/// or runs after the connection sequence (0x0001, 0x0014, 0x0429), 2.2.14.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasureKind {
    /// The Optional Connect-Time Auto-Detection phase (1.3.1.1 step 4, 1.3.9).
    ConnectTime,
    /// Continuous auto-detection after the connection sequence.
    Continuous,
}

/// The round-trip times and bandwidth a [`ServerAutoDetect`] has measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkCharacteristics {
    /// The lowest RTT sample, milliseconds.
    pub base_rtt: Option<u32>,
    /// The mean of the RTT samples (this crate's choice of average; 3.3.5.14 leaves it to the
    /// server), milliseconds.
    pub average_rtt: Option<u32>,
    /// `(byteCount * 8) / timeDelta` of the last Bandwidth Measure Results, kilobits per second.
    pub bandwidth_kbps: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct BandwidthRun {
    kind: MeasureKind,
}

/// A bounded network-characteristics measurement helper for the server side of MS-RDPBCGR 2.2.14
/// and 3.3.5.14. It reads no clock and makes no random data: the caller passes the time of each
/// event in milliseconds on any monotonic scale and supplies the payload octets. Sequence numbers
/// run from zero and wrap. At most 16 RTT Measure Requests are remembered (the oldest is
/// forgotten), a payload is at most 16371 octets (one MCS Send Data PDU), and the sums are 64-bit, so nothing grows with
/// the client's behaviour.
#[derive(Debug, Clone, Default)]
pub struct ServerAutoDetect {
    next_sequence: u16,
    rtt_pending: Vec<(u16, u64)>,
    bw: Option<BandwidthRun>,
    rtt_sum: u64,
    rtt_count: u32,
    base_rtt: Option<u32>,
    bandwidth: Option<u32>,
}

impl ServerAutoDetect {
    /// A helper with nothing measured.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn take_sequence(&mut self) -> u16 {
        let s = self.next_sequence;
        self.next_sequence = s.wrapping_add(1);
        s
    }

    /// Build an RTT Measure Request (2.2.14.1.1) and remember `now_ms` against its sequence number
    /// (3.3.5.14 step 1).
    pub fn rtt_request(&mut self, now_ms: u64, kind: MeasureKind) -> AutoDetectRequest {
        let sequence_number = self.take_sequence();
        if self.rtt_pending.len() >= MAX_PENDING_RTT {
            self.rtt_pending.remove(0);
        }
        self.rtt_pending.push((sequence_number, now_ms));
        AutoDetectRequest::RttRequest {
            sequence_number,
            kind: match kind {
                MeasureKind::ConnectTime => RttRequestKind::ConnectTime,
                MeasureKind::Continuous => RttRequestKind::Continuous,
            },
        }
    }

    /// Build a Bandwidth Measure Start (2.2.14.1.2) and begin a bandwidth measurement.
    pub fn bandwidth_start(&mut self, kind: MeasureKind) -> AutoDetectRequest {
        let sequence_number = self.take_sequence();
        self.bw = Some(BandwidthRun { kind });
        AutoDetectRequest::BwStart {
            sequence_number,
            kind: match kind {
                MeasureKind::ConnectTime => BwStartKind::ConnectTime,
                MeasureKind::Continuous => BwStartKind::Continuous,
            },
        }
    }

    /// Build a Bandwidth Measure Payload (2.2.14.1.3) carrying `payload`, which the caller makes
    /// random.
    ///
    /// # Errors
    /// [`Error::Invalid`] without a running measurement or with an empty payload;
    /// [`Error::TooLong`] above 16371 octets.
    pub fn bandwidth_payload(&mut self, payload: Vec<u8>) -> Result<AutoDetectRequest, Error> {
        // 2.2.14.1.3, 2.2.14.2.2: payload messages belong to the connect-time phase; after the
        // connection sequence "the PDUs sent from server to client (between start and stop
        // messages) replace the payload messages", which the client counts as they arrive.
        match self.bw {
            None => return Err(Error::Invalid("no bandwidth measurement is running")),
            Some(BandwidthRun {
                kind: MeasureKind::Continuous,
            }) => {
                return Err(Error::Invalid(
                    "payload messages belong to the connect-time measurement",
                ));
            }
            Some(_) => {}
        }
        if payload.is_empty() {
            return Err(Error::Invalid("empty bandwidth payload"));
        }
        if payload.len() > MAX_BW_PAYLOAD {
            return Err(Error::TooLong("bandwidth payload"));
        }
        Ok(AutoDetectRequest::BwPayload {
            sequence_number: self.take_sequence(),
            payload,
        })
    }

    /// Build the Bandwidth Measure Stop (2.2.14.1.4) of the running measurement. A connect-time
    /// stop carries `payload` (which MUST be longer than zero); a continuous stop carries none and
    /// `payload` is ignored.
    ///
    /// # Errors
    /// [`Error::Invalid`] without a running measurement or, for a connect-time stop, with an empty
    /// payload; [`Error::TooLong`] above 16371 octets.
    pub fn bandwidth_stop(&mut self, payload: Vec<u8>) -> Result<AutoDetectRequest, Error> {
        let Some(run) = self.bw else {
            return Err(Error::Invalid("no bandwidth measurement is running"));
        };
        let kind = match run.kind {
            MeasureKind::ConnectTime => {
                if payload.is_empty() {
                    return Err(Error::Invalid("connect-time stop needs a payload"));
                }
                if payload.len() > MAX_BW_PAYLOAD {
                    return Err(Error::TooLong("bandwidth payload"));
                }
                BwStopKind::ConnectTime { payload }
            }
            MeasureKind::Continuous => BwStopKind::Continuous,
        };
        Ok(AutoDetectRequest::BwStop {
            sequence_number: self.take_sequence(),
            kind,
        })
    }

    /// Apply a client response (3.3.5.14): an RTT Measure Response gives a sample against the
    /// request it echoes (an unknown sequence number is ignored), Bandwidth Measure Results give
    /// `(byteCount * 8) / timeDelta` (a zero `timeDelta` is ignored), and a Network
    /// Characteristics Sync stops anything in progress and replaces the values.
    pub fn on_response(&mut self, now_ms: u64, response: &AutoDetectResponse) {
        match *response {
            AutoDetectResponse::RttResponse { sequence_number } => {
                let Some(at) = self
                    .rtt_pending
                    .iter()
                    .position(|(s, _)| *s == sequence_number)
                else {
                    return;
                };
                let (_, sent) = self.rtt_pending.remove(at);
                let sample = u32::try_from(now_ms.saturating_sub(sent)).unwrap_or(u32::MAX);
                self.base_rtt = Some(self.base_rtt.map_or(sample, |b| b.min(sample)));
                if self.rtt_count == u32::MAX {
                    self.rtt_sum /= 2;
                    self.rtt_count /= 2;
                }
                self.rtt_sum = self.rtt_sum.saturating_add(u64::from(sample));
                self.rtt_count += 1;
            }
            AutoDetectResponse::BwResults {
                time_delta,
                byte_count,
                ..
            } => {
                if time_delta == 0 {
                    return;
                }
                let kbps = u64::from(byte_count) * 8 / u64::from(time_delta);
                self.bandwidth = Some(u32::try_from(kbps).unwrap_or(u32::MAX));
                self.bw = None;
            }
            AutoDetectResponse::NetCharSync { bandwidth, rtt, .. } => {
                self.bw = None;
                self.rtt_pending.clear();
                self.bandwidth = Some(bandwidth);
                self.base_rtt = Some(rtt);
                self.rtt_sum = u64::from(rtt);
                self.rtt_count = 1;
            }
        }
    }

    /// What has been measured so far.
    #[must_use]
    pub fn network_characteristics(&self) -> NetworkCharacteristics {
        NetworkCharacteristics {
            base_rtt: self.base_rtt,
            average_rtt: (self.rtt_count > 0).then(|| {
                u32::try_from(self.rtt_sum / u64::from(self.rtt_count)).unwrap_or(u32::MAX)
            }),
            bandwidth_kbps: self.bandwidth,
        }
    }

    /// The Network Characteristics Result (2.2.14.1.5) for what is known: all three fields,
    /// bandwidth and average, or base and average RTT. `None` when no average RTT exists.
    pub fn result_message(&mut self) -> Option<AutoDetectRequest> {
        let n = self.network_characteristics();
        let average_rtt = n.average_rtt?;
        let form = match (n.base_rtt, n.bandwidth_kbps) {
            (Some(base_rtt), Some(bandwidth)) => NetCharForm::All {
                base_rtt,
                bandwidth,
                average_rtt,
            },
            (None, Some(bandwidth)) => NetCharForm::BandwidthAndAverageRtt {
                bandwidth,
                average_rtt,
            },
            (Some(base_rtt), None) => NetCharForm::BaseAndAverageRtt {
                base_rtt,
                average_rtt,
            },
            (None, None) => return None,
        };
        Some(AutoDetectRequest::NetCharResult {
            sequence_number: self.take_sequence(),
            form,
        })
    }

    /// RTT Measure Requests still waiting for a response.
    #[must_use]
    pub fn pending_rtt_requests(&self) -> usize {
        self.rtt_pending.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Bulk compression of the server's output (MS-RDPBCGR 3.1.8)
// ---------------------------------------------------------------------------------------------

/// One compressor and its history, the type chosen once (3.1.8: "this compression type is then
/// used when performing all subsequent" compression).
enum Encoder {
    Mppc(MppcCompressor),
    Rdp6(Rdp6Compressor),
    Rdp61(Box<Rdp61Compressor>),
}

impl Encoder {
    fn new(kind: u8, order: Option<Rdp6BitOrder>) -> Option<Self> {
        match kind {
            0 => Some(Self::Mppc(MppcCompressor::new(MppcKind::Rdp4))),
            1 => Some(Self::Mppc(MppcCompressor::new(MppcKind::Rdp5))),
            2 => order.map(|o| Self::Rdp6(Rdp6Compressor::new(o))),
            COMPRESSION_RDP61 => Some(Self::Rdp61(Box::new(Rdp61Compressor::new()))),
            _ => None,
        }
    }

    fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<u8, Error> {
        match self {
            Self::Mppc(c) => c.compress(data, out),
            Self::Rdp6(c) => c.compress(data, out),
            Self::Rdp61(c) => c.compress(data, out),
        }
    }

    fn flush(&mut self) {
        match self {
            Self::Mppc(c) => c.flush(),
            Self::Rdp6(c) => c.flush(),
            Self::Rdp61(c) => c.flush(),
        }
    }
}

/// The history of the compression type `kind`, which bounds the size of one packet.
fn history_size(kind: u8) -> usize {
    match kind {
        0 => MppcKind::Rdp4.history_size(),
        COMPRESSION_RDP61 => L1_MAX_BLOCK,
        _ => MppcKind::Rdp5.history_size(),
    }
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
    /// [`ServerSession::expect_preconnection`]: the PDU has not arrived yet.
    preconnection_pending: bool,
    /// [`ServerSession::expect_direct_approach`].
    direct_approach: bool,
    /// The Direct Approach's TLS and `CredSSP` have not been reported done.
    direct_upgrade_pending: bool,
    /// [`ServerSession::take_direct_surplus`].
    direct_surplus: Vec<u8>,
    /// A Deactivate All went out and the Confirm Active of the second exchange is awaited.
    reactivating: bool,
    /// The capability sets of the next Demand Active, when the caller replaced them.
    caps_override: Option<Vec<CapabilitySet>>,
    /// The client set `RNS_UD_CS_SUPPORT_ERRINFO_PDU`.
    client_errinfo: bool,
    /// The highest compression type the Client Info advertises, when it does.
    client_compression: Option<u8>,
    /// The `flags` of the client's Virtual Channel capability set.
    client_vc_flags: u32,
    /// The largest static channel chunk the server sends (3.1.5.2.1).
    send_chunk: usize,
    /// [`ServerSession::set_compression`].
    compress_out: bool,
    rdp6_order: Option<Rdp6BitOrder>,
    encoder: Option<(u8, Encoder)>,
    decoder: Option<MppcDecompressor>,
    autodetect: ServerAutoDetect,
    now_ms: u64,
    /// [`ServerSession::hold_for_connect_time_autodetect`].
    hold_licensing: bool,
    /// The licensing step the hold keeps back until the caller releases it.
    held_step: Option<LicensingStep>,
    /// The `SC_MULTITRANSPORT` block went out in the Connect Response.
    multitransport_granted: bool,
    /// Every Initiate Multitransport Request sent (3.3.1.14) and what became of it.
    multitransport: Vec<TransportRecord>,
    /// Message-channel PDUs (flags, body) queued before the Demand Active: the licensing phase
    /// is over when they go out (1.3.1.1 step 6).
    before_demand_active: Vec<(u16, Vec<u8>)>,
}

/// One Initiate Multitransport Request the server sent.
#[derive(Debug, Clone, Copy)]
struct TransportRecord {
    data: MultitransportRequestData,
    /// A tunnel matched it ([`ServerSession::multitransport_tunnel_opened`]).
    opened: bool,
    /// The client answered `E_ABORT`.
    aborted: bool,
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
            preconnection_pending: false,
            direct_approach: false,
            direct_upgrade_pending: false,
            direct_surplus: Vec::new(),
            reactivating: false,
            caps_override: None,
            client_errinfo: false,
            client_compression: None,
            client_vc_flags: 0,
            send_chunk: CHANNEL_CHUNK_LENGTH,
            compress_out: false,
            rdp6_order: None,
            encoder: None,
            decoder: None,
            autodetect: ServerAutoDetect::new(),
            now_ms: 0,
            hold_licensing: false,
            held_step: None,
            multitransport_granted: false,
            multitransport: Vec::new(),
            before_demand_active: Vec::new(),
        })
    }

    /// Expect a pre-connection PDU (MS-RDPEPS 2.2.1, V1 or V2) ahead of the X.224 Connection
    /// Request: the first octets fed are read as one, exactly `cbSize` of them and no more
    /// (3.2.5.1), and surfaced as [`ServerEvent::Preconnection`]. Without this call the first
    /// octets are the Connection Request. The session does not map the PDU to a process; the
    /// caller reads the event and decides (3.2.5.1: a PDU that maps to nothing SHOULD be
    /// disconnected).
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Connection Request was read or octets were fed.
    pub fn expect_preconnection(&mut self) -> Result<(), Error> {
        let early = self.state == ServerState::AwaitConnectionRequest
            || (self.state == ServerState::AwaitSecurityUpgrade && self.direct_upgrade_pending);
        if !early || !self.rx.is_empty() {
            return Err(Error::Invalid(
                "pre-connection PDU must precede the Connection Request",
            ));
        }
        self.preconnection_pending = true;
        // The Direct Approach's upgrade waits for the PDU, which is in the clear.
        self.state = ServerState::AwaitConnectionRequest;
        Ok(())
    }

    /// Serve the Direct Approach (MS-RDPBCGR 5.4.2.2): the client runs TLS and `CredSSP` before any
    /// X.224 PDU. Call it before feeding octets. The session is then in
    /// [`ServerState::AwaitSecurityUpgrade`] (with [`Self::expect_preconnection`], once that PDU
    /// has arrived): the caller runs TLS and `CredSSP`, by itself or with [`Self::attach_credssp`],
    /// and reports it with [`Self::security_upgrade_done`], after which the Connection Request is
    /// read from the TLS stream. A request without `PROTOCOL_HYBRID` is refused with
    /// [`INCONSISTENT_FLAGS`]; `PROTOCOL_HYBRID` is selected and no Early User Authorization
    /// Result is sent.
    ///
    /// # Errors
    /// [`Error::Invalid`] if already set, once the Connection Request was read or octets were fed,
    /// or when [`ServerConfig::enhanced_protocols`] lacks `PROTOCOL_HYBRID`.
    pub fn expect_direct_approach(&mut self) -> Result<(), Error> {
        if self.direct_approach
            || self.state != ServerState::AwaitConnectionRequest
            || !self.rx.is_empty()
        {
            return Err(Error::Invalid(
                "Direct Approach must be set once, before any octet",
            ));
        }
        if self.config.enhanced_protocols & PROTOCOL_HYBRID == 0 {
            return Err(Error::Invalid("Direct Approach needs PROTOCOL_HYBRID"));
        }
        self.direct_approach = true;
        self.direct_upgrade_pending = true;
        self.selected_protocol = PROTOCOL_HYBRID;
        if !self.preconnection_pending {
            self.state = ServerState::AwaitSecurityUpgrade;
        }
        Ok(())
    }

    /// The octets that arrived behind the pre-connection PDU in the Direct Approach, once: they are
    /// the start of the client's TLS stream, so give them to the TLS layer first. Empty otherwise.
    pub fn take_direct_surplus(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.direct_surplus)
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
                | ServerState::ConnectTimeAutoDetect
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

    /// The protocol selected in the Connection Confirm, once there is one. In the Direct Approach
    /// it is `PROTOCOL_HYBRID` while the security upgrade is pending, before any confirm.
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
            .find(|(_, d)| name_string(d.name).eq_ignore_ascii_case(name))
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
        if self.direct_upgrade_pending {
            self.direct_upgrade_pending = false;
            self.state = ServerState::AwaitConnectionRequest;
            return Ok(());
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
            if self.preconnection_pending && self.state == ServerState::AwaitConnectionRequest {
                // MS-RDPEPS 3.2.5.1: read the four `cbSize` octets, then exactly that many.
                if self.rx.len() < 4 {
                    return Ok(());
                }
                let size = match preconnect::decode_size(&self.rx) {
                    Ok(s) => s,
                    Err(e) => return self.fail(e),
                };
                if self.rx.len() < size {
                    return Ok(());
                }
                match PreconnectionPdu::decode_prefix(&self.rx) {
                    Ok((pdu, used)) => {
                        self.rx.drain(..used);
                        self.preconnection_pending = false;
                        self.events.push_back(ServerEvent::Preconnection(pdu));
                        if self.direct_upgrade_pending {
                            self.direct_surplus = core::mem::take(&mut self.rx);
                            self.state = ServerState::AwaitSecurityUpgrade;
                        }
                        continue;
                    }
                    Err(e) => return self.fail(e),
                }
            }
            let fast = first.trailing_zeros() >= 2
                && (matches!(
                    self.state,
                    ServerState::Finalizing | ServerState::Active | ServerState::Deactivated
                ) || (self.state == ServerState::AwaitConfirmActive && self.reactivating));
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
        if self.direct_approach {
            // 5.4.2.2: CredSSP and nothing else.
            return if requested.is_some_and(|r| r & PROTOCOL_HYBRID != 0) {
                Selection::Protocol(PROTOCOL_HYBRID)
            } else {
                Selection::Refuse(Some(INCONSISTENT_FLAGS))
            };
        }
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
                // In the Direct Approach the security is already in place.
                self.state = if p == PROTOCOL_RDP || self.direct_approach {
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
        let mut monitors: Option<&[ClientMonitorDef]> = None;
        let mut monitor_attributes: &[ClientMonitorAttributes] = &[];
        for block in &request.blocks {
            match block {
                ClientBlock::Core(c) => core = Some(c),
                ClientBlock::Security(s) => security = Some(*s),
                ClientBlock::Network(n) => network = &n.channels,
                ClientBlock::MessageChannel => wants_message_channel = true,
                ClientBlock::Multitransport(_) => wants_multitransport = true,
                ClientBlock::Monitor(m) => monitors = Some(&m.monitors),
                ClientBlock::MonitorEx(m) => monitor_attributes = &m.attributes,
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
        self.client_errinfo = core
            .optional
            .early_capability_flags
            .is_some_and(|f| f & RNS_UD_CS_SUPPORT_ERRINFO_PDU != 0);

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
            self.multitransport_granted = true;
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
        // 2.2.1.3.6: the monitor blocks are Extended Client Data Blocks, which a client MUST NOT
        // send to a server that did not advertise EXTENDED_CLIENT_DATA_SUPPORTED; they are
        // ignored then.
        if let (true, Some(monitors)) = (self.extended_client_data, monitors) {
            self.events.push_back(ServerEvent::ClientMonitors {
                monitors: monitors.to_vec(),
                attributes: monitor_attributes.to_vec(),
            });
        }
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
                | ServerState::ConnectTimeAutoDetect
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated,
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
                | ServerState::ConnectTimeAutoDetect
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated,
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
            // 2.2.14.4: an Auto-Detect Response carries SEC_AUTODETECT_RSP and is applied to the
            // measurement (3.3.5.14); anything else is handed out whole.
            if let Ok((header, rest)) = SecurityHeader::decode(&data, HeaderForm::Basic) {
                if header.flags & SEC_AUTODETECT_RSP != 0 {
                    if let Ok(rsp) = AutoDetectResponse::decode(rest) {
                        self.autodetect.on_response(self.now_ms, &rsp);
                        self.events.push_back(ServerEvent::AutoDetectResponse(rsp));
                        return Ok(());
                    }
                }
                // 2.2.15.2, 3.3.5.15.2: the response is matched with the request it names.
                if header.flags & SEC_TRANSPORT_RSP != 0 {
                    if let Ok(rsp) = InitiateMultitransportResponse::decode(rest) {
                        self.on_multitransport_response(rsp);
                        return Ok(());
                    }
                }
            }
            self.events.push_back(ServerEvent::MessageChannelData(data));
            return Ok(());
        }
        if !self.static_channels.iter().any(|(id, _)| *id == channel_id) {
            return Err(Error::Invalid("data on a channel that carries none"));
        }
        if !matches!(
            self.state,
            ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated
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
        // 3.1.5.2.2: decompression precedes reassembly; the reassembler sees a chunk whose header
        // has no compression bits.
        let bits = match ChannelPduHeader::decode(chunk) {
            Ok((h, _)) => h.flags & CHANNEL_COMPRESSION_BITS,
            Err(_) => 0,
        };
        let plain;
        let chunk = if bits == 0 {
            chunk
        } else {
            let (header, data) = ChannelPduHeader::decode(chunk)?;
            let data = self.decompress_client_chunk(header.flags, data)?;
            let mut v = Vec::with_capacity(CHANNEL_HEADER_LEN + data.len());
            v.extend_from_slice(
                &ChannelPduHeader {
                    length: header.length,
                    flags: header.flags & !(bits | CHANNEL_COMPRESSION_TYPE_MASK),
                }
                .encode(),
            );
            v.extend_from_slice(&data);
            plain = v;
            plain.as_slice()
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
            ServerState::AwaitConfirmActive
            | ServerState::Finalizing
            | ServerState::Active
            | ServerState::Deactivated => {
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
        self.client_compression = info.compression_type();
        let step = self.licensing.start(&info);
        self.events
            .push_back(ServerEvent::ClientInfo(Box::new(info)));
        if self.hold_licensing && self.message_channel_id != 0 {
            // 1.3.1.1 step 4: the connect-time auto-detect phase sits between the Client Info and
            // the licensing exchange. The policy has decided; its step waits for the caller.
            self.held_step = Some(step);
            self.state = ServerState::ConnectTimeAutoDetect;
            self.events
                .push_back(ServerEvent::ConnectTimeAutoDetectStarted);
            return Ok(());
        }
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
                // 1.3.1.1 step 6 comes between the licensing and the capability exchange.
                for (flags, body) in core::mem::take(&mut self.before_demand_active) {
                    self.queue_message_channel(flags, &body)?;
                }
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

    /// The capability sets this end advertises: the caller's replacement for the next Demand
    /// Active, else the configuration's, else the defaults for 1024x768.
    fn own_capabilities(&self) -> Vec<CapabilitySet> {
        if let Some(c) = &self.caps_override {
            c.clone()
        } else if self.config.capabilities.is_empty() {
            default_capabilities(1024, 768)
        } else {
            self.config.capabilities.clone()
        }
    }

    fn send_demand_active(&mut self) -> Result<(), Error> {
        let capabilities = self.own_capabilities();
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
            (
                ServerState::Finalizing | ServerState::Active | ServerState::Deactivated,
                SharePdu::Data(d),
            ) => self.on_data_pdu(d),
            // Input the client sent before it read the Deactivate All is still in flight.
            (ServerState::AwaitConfirmActive, SharePdu::Data(d)) if self.reactivating => {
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
        let own = self.own_capabilities();
        let ours = salted_flag(&own);
        let salted = ours && salted_flag(&capabilities);
        // 3.1.5.2.1: the data of a chunk is at most 1600 octets unless the server's Virtual Channel
        // set carries a VCChunkSize and so does the client's, then at most the server's value.
        let vc_of = |caps: &[CapabilitySet]| {
            caps.iter().find_map(|c| match c {
                CapabilitySet::VirtualChannel(v) => Some(*v),
                _ => None,
            })
        };
        let theirs = vc_of(&capabilities);
        self.client_vc_flags = theirs.map_or(0, |v| v.flags);
        self.send_chunk = match (
            vc_of(&own).and_then(|v| v.vc_chunk_size),
            theirs.and_then(|v| v.vc_chunk_size),
        ) {
            (Some(s), Some(_)) if (VC_CHUNK_MIN..=VC_CHUNK_MAX).contains(&s) => {
                usize::try_from(s).unwrap_or(CHANNEL_CHUNK_LENGTH)
            }
            _ => CHANNEL_CHUNK_LENGTH,
        };
        self.reactivating = false;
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
        self.queue_data_pdu_from(SERVER_CHANNEL_ID, body)
    }

    /// A Data PDU with the given Share Control `pduSource` (zero for the Set Error Info and
    /// Monitor Layout PDUs, 2.2.5.1.1 and 2.2.12.1).
    fn queue_data_pdu_from(&mut self, pdu_source: u16, body: DataBody) -> Result<(), Error> {
        let pdu = DataPdu {
            pdu_source,
            share_id: self.config.share_id,
            pad1: 0,
            stream_id: STREAM_LOW,
            uncompressed_length: None,
            body,
        };
        self.queue_protected(
            self.io_channel_id,
            0,
            &pdu.encode_from_server()?,
            PRIORITY_HIGH,
        )
    }

    /// Queue one message on the static channel `channel_id`, chunked with the Channel PDU Header
    /// at [`Self::send_chunk_size`] octets (1600, or the server's `VCChunkSize` when both Virtual
    /// Channel sets carry one), compressed when [`Self::set_compression`] is on and the client
    /// advertised `VCCAPS_COMPR_SC` and a compression level, encrypted under Standard RDP
    /// Security and sent at the channel's priority.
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
        for chunk in encode_chunks(message, self.send_chunk)? {
            let chunk = self.compress_chunk(chunk)?;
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
    /// `updateType` and the update after it (2.2.9.1.1.3). With [`Self::set_compression`] on and a
    /// compression level in the Client Info the body is bulk compressed and the Share Data Header
    /// carries `compressedType` (2.2.8.1.1.1.2); a body that does not get smaller goes out as it
    /// is (3.1.8.2).
    ///
    /// # Errors
    /// As [`Self::send_slow_path_data`].
    pub fn send_slow_path_update(&mut self, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        if !self.compress_out || self.client_compression.is_none() {
            return self.send_slow_path_data(PDUTYPE2_UPDATE, body);
        }
        let pdu = DataPdu {
            pdu_source: SERVER_CHANNEL_ID,
            share_id: self.config.share_id,
            pad1: 0,
            stream_id: STREAM_LOW,
            uncompressed_length: None,
            body: DataBody::Other {
                pdu_type2: PDUTYPE2_UPDATE,
                data: body.to_vec(),
            },
        };
        let mut wire = pdu.encode_from_server()?;
        if let Some((octet, packed)) = self.bulk_compress(body)? {
            // totalLength at 0, compressedType at 15 and compressedLength at 16 of the Share
            // Control and Share Data Headers (2.2.8.1.1.1.1, 2.2.8.1.1.1.2). The crate's
            // uncompressedLength counts the body plus four, so compressedLength does too
            // (unverified: peers disagree about what these counts include).
            let total = u16::try_from(SHARE_DATA_HEADER_LEN + packed.len())
                .map_err(|_| Error::TooLong("compressed share data PDU"))?;
            let clen = u16::try_from(packed.len() + LENGTH_OVERHEAD)
                .map_err(|_| Error::TooLong("compressedLength"))?;
            wire.truncate(SHARE_DATA_HEADER_LEN);
            wire[0..2].copy_from_slice(&total.to_le_bytes());
            wire[15] = octet;
            wire[16..18].copy_from_slice(&clen.to_le_bytes());
            wire.extend_from_slice(&packed);
        }
        self.queue_protected(self.io_channel_id, 0, &wire, PRIORITY_HIGH)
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
        let ctx = self
            .sec
            .as_mut()
            .ok_or(Error::Invalid("no security context"))?;
        let pdu = OutputPdu::protect(ctx, updates)?;
        self.tx.push_back(pdu);
        Ok(())
    }

    /// Queue one fast-path update of `code` with the already-encoded `body` (2.2.9.1.2.1),
    /// fragmented into Fast-Path Update PDUs of at most 16000 octets of update data each.
    ///
    /// # Errors
    /// As [`Self::send_fast_path_updates`].
    pub fn send_fast_path_update(&mut self, code: UpdateCode, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        if !self.client_fast_path_output {
            return Err(Error::Invalid("client did not advertise fast-path output"));
        }
        // With compression on, a piece is cut to what the history of the type can take.
        let piece_max = self.compression_type().map_or(FAST_PATH_PIECE, |t| {
            FAST_PATH_PIECE.min(history_size(t) - 1)
        });
        let pieces = fastpath::fragment(body, piece_max)?;
        let fragmented = pieces.len() > 1;
        for (fragmentation, piece) in pieces {
            let (compression_flags, packed) = self.compress_fast_path(piece, fragmented)?;
            let mut array = Vec::with_capacity(piece.len() + 4);
            fastpath::Update {
                code,
                fragmentation,
                compression_flags,
                data: packed.as_deref().unwrap_or(piece),
            }
            .encode_into(&mut array)?;
            self.send_fast_path_updates(&array)?;
        }
        Ok(())
    }

    /// Compress one fast-path update (or fragment) when compression is in force and it is over 50
    /// octets (3.3.5.9.3: it SHOULD be). The `compressionFlags` octet is what the compressor
    /// returned. Every fragment of a sequence carries the same compression field (3.2.5.9.3.1), so
    /// in a fragmented update a piece that does not get smaller is sent as it is with the bare
    /// type as its flags, no `PACKET_COMPRESSED`.
    fn compress_fast_path(
        &mut self,
        piece: &[u8],
        fragmented: bool,
    ) -> Result<(Option<u8>, Option<Vec<u8>>), Error> {
        let Some(kind) = self.compression_type() else {
            return Ok((None, None));
        };
        if !fragmented && piece.len() <= FASTPATH_COMPRESS_THRESHOLD {
            return Ok((None, None));
        }
        match self.bulk_compress(piece)? {
            Some((octet, packed)) => Ok((Some(octet), Some(packed))),
            None if fragmented => Ok((Some(kind), None)),
            None => Ok((None, None)),
        }
    }

    /// Queue a PDU on the MCS message channel under a Basic security header carrying `flags`
    /// (`SEC_AUTODETECT_REQ`, `SEC_HEARTBEAT`, `SEC_TRANSPORT_REQ`; 2.2.8.1.1.2.1), not encrypted.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no message channel was granted or before [`ServerState::Active`].
    pub fn send_message_channel(&mut self, flags: u16, body: &[u8]) -> Result<(), Error> {
        self.require_active()?;
        self.queue_message_channel(flags, body)
    }

    fn queue_message_channel(&mut self, flags: u16, body: &[u8]) -> Result<(), Error> {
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
                | ServerState::ConnectTimeAutoDetect
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated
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

// ---------------------------------------------------------------------------------------------
// Reactivation, monitors, errors, redirection, auto-detect and compression
// ---------------------------------------------------------------------------------------------

impl ServerSession {
    // ---- Deactivation-Reactivation (1.3.1.3, 3.3.5.5.1) ---------------------------------------

    /// Queue a Deactivate All PDU (2.2.3.1.1: `shareID` of the share, `sourceDescriptor` 0x00) and
    /// enter [`ServerState::Deactivated`]. 3.3.5.5.1 then lets the server close the connection
    /// ([`Self::disconnect`]) or start a capability re-exchange ([`Self::reactivate`]).
    ///
    /// # Errors
    /// [`Error::Invalid`] unless [`ServerState::Active`].
    pub fn deactivate_all(&mut self) -> Result<(), Error> {
        self.require_active()?;
        let pdu = DeactivateAll::new(SERVER_CHANNEL_ID, self.config.share_id);
        self.queue_protected(self.io_channel_id, 0, &pdu.encode()?, PRIORITY_HIGH)?;
        self.events.push_back(ServerEvent::DeactivateAllSent);
        self.state = ServerState::Deactivated;
        Ok(())
    }

    /// Re-execute the connection sequence from the Demand Active (3.3.5.5.1, third course): queue a
    /// new Demand Active (the same capability sets as before unless [`Self::set_capabilities`]
    /// replaced them) and await the Confirm Active; the finalization (Synchronize, Cooperate,
    /// Granted Control, Font Map) then runs again and [`ServerEvent::Active`] is repeated.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless [`ServerState::Deactivated`].
    pub fn reactivate(&mut self) -> Result<(), Error> {
        if self.state != ServerState::Deactivated {
            return Err(Error::Invalid("reactivation needs a Deactivate All first"));
        }
        self.reactivating = true;
        self.send_demand_active()
    }

    /// [`Self::deactivate_all`] and [`Self::reactivate`] in one call.
    ///
    /// # Errors
    /// As [`Self::deactivate_all`].
    pub fn begin_reactivation(&mut self) -> Result<(), Error> {
        self.deactivate_all()?;
        self.reactivate()
    }

    /// Replace the capability sets of the next Demand Active (and of every one after it).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty list.
    pub fn set_capabilities(&mut self, capabilities: Vec<CapabilitySet>) -> Result<(), Error> {
        if capabilities.is_empty() {
            return Err(Error::Invalid("no capability sets"));
        }
        self.caps_override = Some(capabilities);
        Ok(())
    }

    /// Change the desktop size the way the specification allows without a Display Control channel:
    /// a Deactivate All, then a Demand Active whose Bitmap set carries `width` and `height`, then
    /// (when `monitors` is given) the Monitor Layout PDU, which 1.3.1.1 places after the Demand
    /// Active. The client answers with a Confirm Active and the finalization runs again.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless [`ServerState::Active`], for a zero size, for a monitor list that
    /// [`Self::send_monitor_layout`] refuses, or when the capability sets have no Bitmap set.
    pub fn resize_desktop(
        &mut self,
        width: u16,
        height: u16,
        monitors: Option<&[MonitorDef]>,
    ) -> Result<(), Error> {
        self.require_active()?;
        if width == 0 || height == 0 {
            return Err(Error::Invalid("desktop size"));
        }
        if let Some(m) = monitors {
            check_monitor_count(m)?;
        }
        let mut caps = self.own_capabilities();
        let mut found = false;
        for c in &mut caps {
            if let CapabilitySet::Bitmap(b) = c {
                b.desktop_width = width;
                b.desktop_height = height;
                found = true;
            }
        }
        if !found {
            return Err(Error::Invalid("no Bitmap capability set to resize"));
        }
        self.caps_override = Some(caps);
        self.begin_reactivation()?;
        if let Some(m) = monitors {
            self.send_monitor_layout(m)?;
        }
        Ok(())
    }

    // ---- Monitor Layout (2.2.12.1) -----------------------------------------------------------

    /// Queue a Monitor Layout PDU (Share Data Header with `pduSource` zero, `monitorCount`, the
    /// `TS_MONITOR_DEF` array). 1.3.1.1 sends it after the Demand Active, so it is allowed from
    /// [`ServerState::AwaitConfirmActive`] on. One to 16 monitors (the `CS_MONITOR` bound, applied
    /// here to the server's PDU too without the text saying so: unverified).
    ///
    /// # Errors
    /// [`Error::Invalid`] before the Demand Active or for a monitor count outside 1 to 16.
    pub fn send_monitor_layout(&mut self, monitors: &[MonitorDef]) -> Result<(), Error> {
        if !matches!(
            self.state,
            ServerState::AwaitConfirmActive | ServerState::Finalizing | ServerState::Active
        ) {
            return Err(Error::Invalid("Monitor Layout before the Demand Active"));
        }
        check_monitor_count(monitors)?;
        let data = MonitorLayout {
            monitors: monitors.to_vec(),
        }
        .encode()?;
        self.queue_data_pdu_from(
            0,
            DataBody::Other {
                pdu_type2: PDUTYPE2_MONITOR_LAYOUT,
                data,
            },
        )
    }

    // ---- Set Error Info (2.2.5.1, 3.3.5.7.1) -------------------------------------------------

    /// Queue a Set Error Info PDU (`pduSource` zero). It MUST NOT go to a client that did not set
    /// `RNS_UD_CS_SUPPORT_ERRINFO_PDU`, and the server MUST disconnect after it
    /// ([`Self::disconnect`], or [`Self::disconnect_with_error`] for both steps).
    ///
    /// # Errors
    /// [`Error::Invalid`] when the client did not advertise support or before the licensing
    /// phase.
    pub fn send_error_info(&mut self, code: ErrorInfo) -> Result<(), Error> {
        if !self.client_errinfo {
            return Err(Error::Invalid(
                "the client did not set RNS_UD_CS_SUPPORT_ERRINFO_PDU",
            ));
        }
        if !matches!(
            self.state,
            ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated
        ) {
            return Err(Error::Invalid("Set Error Info before the licensing phase"));
        }
        self.queue_data_pdu_from(
            0,
            DataBody::Other {
                pdu_type2: PDUTYPE2_SET_ERROR_INFO,
                data: code.encode(),
            },
        )
    }

    /// [`Self::send_error_info`], then the MCS Disconnect Provider Ultimatum
    /// ([`Self::disconnect`]); 1.3.1.4.2 allows an optional Deactivate All between them.
    ///
    /// # Errors
    /// As [`Self::send_error_info`] and [`Self::disconnect`].
    pub fn disconnect_with_error(&mut self, code: ErrorInfo) -> Result<(), Error> {
        self.send_error_info(code)?;
        self.disconnect()
    }

    // ---- Server Redirection (2.2.13, 3.3.5.13.1) ---------------------------------------------

    /// Queue a Server Redirection PDU for `packet`. The form follows the security in force
    /// (3.3.5.13.1): under an External Security Protocol the Enhanced Security form (Share Control
    /// Header of type `PDUTYPE_SERVER_REDIR_PKT`, `pad2Octets`, the packet; no security header);
    /// under Standard RDP Security the Standard Security form, a Basic or Non-FIPS or FIPS
    /// Security Header with `SEC_REDIRECTION_PKT` and always encrypted (2.2.13.2.1), which is
    /// refused at encryption level none. The state does not change: the caller closes the
    /// connection when the client has had time to read it.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the licensing phase or under Standard RDP Security without
    /// keys; [`Error::TooLong`] for a packet that does not fit one PDU.
    pub fn send_redirection(&mut self, packet: &ServerRedirectionPacket) -> Result<(), Error> {
        if !matches!(
            self.state,
            ServerState::Licensing
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated
        ) {
            return Err(Error::Invalid("redirection before the licensing phase"));
        }
        if self.selected_protocol == PROTOCOL_RDP {
            let encoded = packet.encode()?;
            if encoded.len() + 16 + 7 > MAX_USER_DATA {
                return Err(Error::TooLong("userData"));
            }
            let Some(ctx) = self.sec.as_mut() else {
                return Err(Error::Invalid(
                    "the Standard Security redirection PDU needs encryption in force",
                ));
            };
            let data = ctx.protect(SEC_REDIRECTION_PKT, &encoded)?;
            self.queue_send_data(self.io_channel_id, data, PRIORITY_HIGH)
        } else {
            let pdu = EnhancedServerRedirection {
                pdu_source: SERVER_CHANNEL_ID,
                pad2: [0, 0],
                packet: packet.clone(),
                pad1: None,
            }
            .encode()?;
            self.queue_protected(self.io_channel_id, 0, &pdu, PRIORITY_HIGH)
        }
    }

    // ---- auto-detect (2.2.14, 3.3.5.14) ------------------------------------------------------

    /// Set the caller's clock, in milliseconds on any monotonic scale, used for the RTT samples of
    /// the client's responses and for the measurement helpers below. The session reads no clock.
    pub fn set_time_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    fn check_autodetect(&self) -> Result<(), Error> {
        if self.message_channel_id == 0 {
            return Err(Error::Invalid("no message channel was granted"));
        }
        if !matches!(
            self.state,
            ServerState::Licensing
                | ServerState::ConnectTimeAutoDetect
                | ServerState::AwaitConfirmActive
                | ServerState::Finalizing
                | ServerState::Active
                | ServerState::Deactivated
        ) {
            return Err(Error::Invalid("auto-detect before the Client Info"));
        }
        Ok(())
    }

    /// Queue an Auto-Detect Request PDU (`SEC_AUTODETECT_REQ`, on the message channel, 2.2.14.3)
    /// carrying the already-built `request`. Nothing is remembered about it; the helpers below
    /// build and track their own messages.
    ///
    /// # Errors
    /// [`Error::Invalid`] without a message channel or before the Client Info; the encode errors
    /// of [`AutoDetectRequest::encode`].
    pub fn send_autodetect_request(&mut self, request: &AutoDetectRequest) -> Result<(), Error> {
        self.check_autodetect()?;
        let body = request.encode()?;
        self.queue_message_channel(SEC_AUTODETECT_REQ, &body)
    }

    /// Send an RTT Measure Request stamped with the clock ([`Self::set_time_ms`]); the client's
    /// response yields a sample (3.3.5.14).
    ///
    /// # Errors
    /// As [`Self::send_autodetect_request`].
    pub fn autodetect_rtt(&mut self, kind: MeasureKind) -> Result<(), Error> {
        self.check_autodetect()?;
        let request = self.autodetect.rtt_request(self.now_ms, kind);
        self.send_autodetect_request(&request)
    }

    /// Send a Bandwidth Measure Start and begin a bandwidth measurement.
    ///
    /// # Errors
    /// As [`Self::send_autodetect_request`].
    pub fn autodetect_bandwidth_start(&mut self, kind: MeasureKind) -> Result<(), Error> {
        self.check_autodetect()?;
        let request = self.autodetect.bandwidth_start(kind);
        self.send_autodetect_request(&request)
    }

    /// Send a Bandwidth Measure Payload of `payload` (random octets, the caller's).
    ///
    /// # Errors
    /// As [`ServerAutoDetect::bandwidth_payload`] and [`Self::send_autodetect_request`].
    pub fn autodetect_bandwidth_payload(&mut self, payload: Vec<u8>) -> Result<(), Error> {
        self.check_autodetect()?;
        let request = self.autodetect.bandwidth_payload(payload)?;
        self.send_autodetect_request(&request)
    }

    /// Send the Bandwidth Measure Stop of the running measurement.
    ///
    /// # Errors
    /// As [`ServerAutoDetect::bandwidth_stop`] and [`Self::send_autodetect_request`].
    pub fn autodetect_bandwidth_stop(&mut self, payload: Vec<u8>) -> Result<(), Error> {
        self.check_autodetect()?;
        let request = self.autodetect.bandwidth_stop(payload)?;
        self.send_autodetect_request(&request)
    }

    /// Send a Network Characteristics Result for what has been measured; `Ok(false)` when there is
    /// nothing to report yet.
    ///
    /// # Errors
    /// As [`Self::send_autodetect_request`].
    pub fn autodetect_send_result(&mut self) -> Result<bool, Error> {
        self.check_autodetect()?;
        match self.autodetect.result_message() {
            Some(request) => self.send_autodetect_request(&request).map(|()| true),
            None => Ok(false),
        }
    }

    /// What the client's responses have measured so far.
    #[must_use]
    pub fn network_characteristics(&self) -> NetworkCharacteristics {
        self.autodetect.network_characteristics()
    }

    // ---- static channel chunk size and bulk compression (3.1.5.2.1, 3.1.8) --------------------

    /// The largest chunk of static channel data the server sends in one PDU: 1600 until the
    /// Confirm Active, then 1600 or the `VCChunkSize` of the server's Virtual Channel set when both
    /// sets carry one (3.1.5.2.1).
    #[must_use]
    pub fn send_chunk_size(&self) -> usize {
        self.send_chunk
    }

    /// Compress the server's output where the client allows it: static channel data when the
    /// client's Virtual Channel set carries `VCCAPS_COMPR_SC` and its Client Info a compression
    /// level, slow-path updates ([`Self::send_slow_path_update`]) and fast-path updates
    /// ([`Self::send_fast_path_update`]) when the Client Info does. The type is the highest of
    /// RDP 4.0 (0), 5.0 (1), 6.0 (2, once [`Self::set_rdp6_bit_order`] chose its packing) and
    /// 6.1 (3, level-1 matches with RDP 5.0 chained over them) that the client advertised (3.1.8). One
    /// history serves every compressed output of the session (this crate's reading of 3.1.8.1,
    /// unverified). Off by default.
    pub fn set_compression(&mut self, on: bool) {
        self.compress_out = on;
    }

    /// Name the bit packing of RDP 6.0 bulk compression, which the specification does not settle
    /// (`docs/notes/bulk.md`); without a choice type 2 is not used.
    pub fn set_rdp6_bit_order(&mut self, order: Rdp6BitOrder) {
        self.rdp6_order = Some(order);
    }

    /// The compression type the server's output would use now: `None` when compression is off or
    /// the Client Info advertised none.
    #[must_use]
    pub fn compression_type(&self) -> Option<u8> {
        if !self.compress_out {
            return None;
        }
        let max = self.client_compression?;
        (0..=max.min(COMPRESSION_RDP61))
            .rev()
            .find(|t| *t != 2 || self.rdp6_order.is_some())
    }

    /// Compress `data` as one packet of the shared output history. `None` when the packet is
    /// empty, does not fit the history or does not get smaller (the history is flushed then,
    /// 3.1.8.2).
    fn bulk_compress(&mut self, data: &[u8]) -> Result<Option<(u8, Vec<u8>)>, Error> {
        let Some(kind) = self.compression_type() else {
            return Ok(None);
        };
        if data.is_empty() || data.len() >= history_size(kind) {
            return Ok(None);
        }
        if self.encoder.as_ref().map(|(k, _)| *k) != Some(kind) {
            let Some(e) = Encoder::new(kind, self.rdp6_order) else {
                return Ok(None);
            };
            self.encoder = Some((kind, e));
        }
        let Some((_, encoder)) = self.encoder.as_mut() else {
            return Ok(None);
        };
        let mut out = Vec::new();
        let octet = encoder.compress(data, &mut out)?;
        if out.len() >= data.len() {
            encoder.flush();
            return Ok(None);
        }
        Ok(Some((octet, out)))
    }

    /// Compress one chunk (Channel PDU Header and data) of server-to-client static channel data,
    /// when the client can read it.
    fn compress_chunk(&mut self, chunk: Vec<u8>) -> Result<Vec<u8>, Error> {
        if self.client_vc_flags & VCCAPS_COMPR_SC == 0 || self.client_compression.is_none() {
            return Ok(chunk);
        }
        let (header, data) = ChannelPduHeader::decode(&chunk)?;
        let Some((octet, packed)) = self.bulk_compress(data)? else {
            return Ok(chunk);
        };
        let mut v = Vec::with_capacity(CHANNEL_HEADER_LEN + packed.len());
        v.extend_from_slice(
            &ChannelPduHeader {
                length: header.length,
                flags: header.flags | (u32::from(octet) << 16),
            }
            .encode(),
        );
        v.extend_from_slice(&packed);
        Ok(v)
    }

    /// Decompress one client-to-server chunk: RDP 4.0 bulk compression only (3.1.5.2.1), and only
    /// when the server's Virtual Channel set carried `VCCAPS_COMPR_CS_8K`.
    fn decompress_client_chunk(&mut self, flags: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
        let own_flags = self.own_capabilities().iter().find_map(|c| match c {
            CapabilitySet::VirtualChannel(v) => Some(v.flags),
            _ => None,
        });
        if own_flags.unwrap_or(0) & VCCAPS_COMPR_CS_8K == 0 {
            return Err(Error::Unsupported("compressed channel chunk"));
        }
        if flags & CHANNEL_COMPRESSION_TYPE_MASK != 0 {
            return Err(Error::Invalid("channel compression type"));
        }
        let octet = u8::try_from((flags >> 16) & 0xFF).unwrap_or(0);
        let mut out = Vec::new();
        self.decoder
            .get_or_insert_with(|| MppcDecompressor::new(MppcKind::Rdp4))
            .decompress(octet, data, &mut out)?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Connect-time auto-detect, multitransport initiation and the heartbeat
// ---------------------------------------------------------------------------------------------

impl ServerSession {
    // ---- the hold on licensing (1.3.1.1 step 4) -----------------------------------------------

    /// Hold the licensing exchange back for the Optional Connect-Time Auto-Detection phase
    /// (MS-RDPBCGR 1.3.1.1 step 4, 1.3.9). With the hold on and a message channel granted, the
    /// Client Info is read as usual (the [`LicensingPolicy`] decides at once) and the session enters
    /// [`ServerState::ConnectTimeAutoDetect`] instead of sending the licence: the auto-detect
    /// helpers ([`Self::autodetect_rtt`], [`Self::autodetect_bandwidth_start`] and the rest with
    /// [`MeasureKind::ConnectTime`]) run and the client's answers arrive as
    /// [`ServerEvent::AutoDetectResponse`]. [`Self::finish_connect_time_autodetect`] then lets the
    /// held licensing step go out. Without a message channel the hold does nothing. Off by default.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Client Info was read.
    pub fn hold_for_connect_time_autodetect(&mut self, on: bool) -> Result<(), Error> {
        if !matches!(
            self.state,
            ServerState::AwaitConnectionRequest
                | ServerState::AwaitSecurityUpgrade
                | ServerState::AwaitConnectInitial
                | ServerState::AwaitErectDomain
                | ServerState::AwaitAttachUser
                | ServerState::JoiningChannels
                | ServerState::AwaitSecurityExchange
                | ServerState::AwaitClientInfo
        ) {
            return Err(Error::Invalid("the Client Info was already read"));
        }
        self.hold_licensing = on;
        Ok(())
    }

    /// End the connect-time auto-detect phase: the held licensing step is applied, so the licence
    /// (or the first licensing PDU of the policy) goes out, followed by the Demand Active when
    /// the policy has nothing more to say.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the session is in [`ServerState::ConnectTimeAutoDetect`].
    pub fn finish_connect_time_autodetect(&mut self) -> Result<(), Error> {
        if self.state != ServerState::ConnectTimeAutoDetect {
            return Err(Error::Invalid(
                "no connect-time auto-detect phase is running",
            ));
        }
        let step = self
            .held_step
            .take()
            .ok_or(Error::Invalid("no licensing step is held"))?;
        self.apply_license_step(step)
    }

    // ---- multitransport initiation (2.2.15.1, 3.3.5.15) ---------------------------------------

    /// Send an Initiate Multitransport Request (MS-RDPBCGR 2.2.15.1): `request_id` and
    /// `security_cookie` are the caller's (the crate draws no random numbers); the request is
    /// remembered in the Multitransport Request Data store (3.3.1.14) for the later
    /// Tunnel Create Request ([`Self::multitransport_requests`]) and Initiate Multitransport
    /// Response ([`ServerEvent::MultitransportResponse`]).
    ///
    /// It goes out under a Basic Security Header carrying `SEC_TRANSPORT_REQ` on the message
    /// channel, not encrypted. Between the Client Info and the end of licensing it is held and
    /// sent right after the licensing phase and before the Demand Active (1.3.1.1 step 6); from the
    /// Demand Active on it goes out at once.
    ///
    /// # Errors
    /// [`Error::Invalid`] without a message channel or an `SC_MULTITRANSPORT` block in the Connect
    /// Response that names the protocol's transport type, before the Client Info, for a second
    /// request of one protocol (3.3.5.15.1: one request per sideband channel type, so two at most)
    /// or for a repeated `request_id`.
    pub fn send_multitransport_request(
        &mut self,
        request_id: u32,
        requested_protocol: RequestedProtocol,
        security_cookie: SecurityCookie,
    ) -> Result<(), Error> {
        if self.message_channel_id == 0 {
            return Err(Error::Invalid("no message channel was granted"));
        }
        let advertised = if self.multitransport_granted {
            self.config.multitransport.unwrap_or(0)
        } else {
            0
        };
        let wanted = match requested_protocol {
            RequestedProtocol::UdpFecReliable => TRANSPORTTYPE_UDPFECR,
            RequestedProtocol::UdpFecLossy => TRANSPORTTYPE_UDPFECL,
        };
        if advertised & wanted == 0 {
            return Err(Error::Invalid(
                "the Connect Response did not advertise this multitransport type",
            ));
        }
        let held = match self.state {
            ServerState::AwaitClientInfo
            | ServerState::Licensing
            | ServerState::ConnectTimeAutoDetect => true,
            ServerState::AwaitConfirmActive
            | ServerState::Finalizing
            | ServerState::Active
            | ServerState::Deactivated => false,
            _ => {
                return Err(Error::Invalid(
                    "multitransport request before the Client Info",
                ));
            }
        };
        if self.multitransport.iter().any(|r| {
            r.data.requested_protocol == requested_protocol || r.data.request_id == request_id
        }) {
            return Err(Error::Invalid("multitransport request already sent"));
        }
        let body = InitiateMultitransportRequest {
            request_id,
            requested_protocol,
            security_cookie,
        }
        .encode();
        if held {
            self.before_demand_active.push((SEC_TRANSPORT_REQ, body));
        } else {
            self.queue_message_channel(SEC_TRANSPORT_REQ, &body)?;
        }
        self.multitransport.push(TransportRecord {
            data: MultitransportRequestData {
                request_id,
                requested_protocol,
                security_cookie,
            },
            opened: false,
            aborted: false,
        });
        Ok(())
    }

    /// The requests a tunnel may still match: sent, not yet opened and not answered `E_ABORT`
    /// (3.3.1.14, MS-RDPEMT 3.2.1). Hand them to [`crate::tunnel::TunnelServer::new`].
    #[must_use]
    pub fn multitransport_requests(&self) -> Vec<MultitransportRequestData> {
        self.multitransport
            .iter()
            .filter(|r| !r.opened && !r.aborted)
            .map(|r| r.data)
            .collect()
    }

    /// Record that a tunnel matched request `request_id` (a
    /// [`crate::tunnel::TunnelServerEvent::Opened`]): the request no longer matches a second
    /// tunnel. `false` for an id that is not outstanding.
    pub fn multitransport_tunnel_opened(&mut self, request_id: u32) -> bool {
        match self
            .multitransport
            .iter_mut()
            .find(|r| r.data.request_id == request_id && !r.opened && !r.aborted)
        {
            Some(r) => {
                r.opened = true;
                true
            }
            None => false,
        }
    }

    /// Whether `SOFTSYNC_TCP_TO_UDP` went out in the Server Multitransport Channel Data, so a
    /// client may answer `S_OK` (2.2.1.4.6, 2.2.15.2).
    #[must_use]
    pub fn multitransport_softsync(&self) -> bool {
        self.multitransport_granted
            && self.config.multitransport.unwrap_or(0) & SOFTSYNC_TCP_TO_UDP != 0
    }

    fn on_multitransport_response(&mut self, rsp: InitiateMultitransportResponse) {
        let record = self
            .multitransport
            .iter_mut()
            .find(|r| r.data.request_id == rsp.request_id);
        let requested_protocol = record.as_ref().map(|r| r.data.requested_protocol);
        if let Some(r) = record {
            if rsp.result == MultitransportResult::Abort {
                // The client could not build the transport: no Tunnel Create Request will come.
                r.aborted = true;
            }
        }
        self.events.push_back(ServerEvent::MultitransportResponse {
            request_id: rsp.request_id,
            result: rsp.result,
            requested_protocol,
        });
    }

    // ---- the heartbeat (2.2.16.1) -------------------------------------------------------------

    /// Send a Server Heartbeat PDU (MS-RDPBCGR 2.2.16.1): `period` seconds between heartbeats,
    /// `count1` missed ones for a client warning and `count2` more for a reconnection attempt. It
    /// goes on the message channel under a Basic Security Header carrying `SEC_HEARTBEAT`, not
    /// encrypted. The specification says it SHOULD be sent only when no other PDU went out in the
    /// interval; the caller's timer decides that.
    ///
    /// # Errors
    /// [`Error::Invalid`] before [`ServerState::Active`] or without a message channel.
    pub fn send_heartbeat(&mut self, period: u8, count1: u8, count2: u8) -> Result<(), Error> {
        self.require_active()?;
        self.queue_message_channel(
            SEC_HEARTBEAT,
            &HeartbeatPdu {
                period,
                count1,
                count2,
            }
            .encode(),
        )
    }
}

// ---------------------------------------------------------------------------------------------
// RDP 6.1 bulk compression, the sender side (MS-RDPEGDI 3.1.8.2)
// ---------------------------------------------------------------------------------------------

/// Hash table bits of the level-1 match finder.
const RDP61_HASH_BITS: u32 = 15;
/// The shortest match worth its eight octets of `RDP61_MATCH_DETAILS` (2.2.2.4.1.1).
const RDP61_MIN_MATCH: usize = 16;

/// The level-1 sender of RDP 6.1 bulk compression: a 2,000,000 octet history that mirrors the
/// receiver's ([`crate::bulk::Rdp61Level1Decompressor`]), a match finder over four-octet hashes
/// and the `RDP61_COMPRESSED_DATA` writer, with the level-2 stage (RDP 5.0 bulk compression,
/// [`MppcCompressor`]) chained over it. The level-1 history is allocated at the first packet.
///
/// Level 2 is always called, so `L1_INNER_COMPRESSION` is always set (MS-RDPEGDI 3.1.8.2.2.2).
/// When it would expand the level-1 output, that output goes as it is and the level-2 flags carry
/// no `PACKET_COMPRESSED`; the level-2 history is reset and the next level-2 compressed block
/// carries `PACKET_FLUSHED` (3.1.8.2.1).
///
/// MS-RDPEGDI 3.1.8.2.1 asks for the history to restart at offset 0 when a block does not fit
/// and for the receiver to be told (`L1_PACKET_AT_FRONT`); a block that is not sent compressed
/// is not in the receiver's history, so the sender forgets its state ([`Self::flush`]) and the
/// next block restarts both histories.
struct Rdp61Compressor {
    history: Vec<u8>,
    offset: usize,
    /// One past the highest history octet written: the part a restart has to zero.
    high: usize,
    table: Vec<u32>,
    /// The next block carries `L1_PACKET_AT_FRONT`.
    front: bool,
    level2: MppcCompressor,
}

impl Rdp61Compressor {
    fn new() -> Self {
        Self {
            history: Vec::new(),
            offset: 0,
            high: 0,
            table: Vec::new(),
            front: false,
            level2: MppcCompressor::new(MppcKind::Rdp5),
        }
    }

    fn flush(&mut self) {
        self.front = true;
        self.level2.flush();
    }

    fn hash(four: &[u8]) -> usize {
        let v = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
        (v.wrapping_mul(0x9E37_79B1) >> (32 - RDP61_HASH_BITS)) as usize
    }

    /// Compress one block into `out` as an `RDP61_COMPRESSED_DATA` and return the outer
    /// compression octet (type 3 and `PACKET_COMPRESSED`). A block without a worthwhile match is
    /// written as `L1_NO_COMPRESSION`; if level 2 does not shrink it either, the result is larger
    /// than the block and the caller sends the block uncompressed and flushes.
    fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<u8, Error> {
        if data.len() >= L1_MAX_BLOCK {
            return Err(Error::Invalid("level-1 block of 16383 octets or more"));
        }
        if self.history.is_empty() {
            self.history = vec![0; L1_HISTORY_SIZE];
            self.table = vec![0; 1 << RDP61_HASH_BITS];
        }
        let mut l1 = 0u8;
        if self.front || self.offset + data.len() > L1_HISTORY_SIZE {
            self.history[..self.high].fill(0);
            self.high = 0;
            self.table.fill(0);
            self.offset = 0;
            self.front = false;
            l1 |= L1_PACKET_AT_FRONT;
        }
        let base = self.offset;
        self.history[base..base + data.len()].copy_from_slice(data);
        self.high = self.high.max(base + data.len());
        // (length, position in the block, position in the history)
        let mut matches: Vec<(usize, usize, usize)> = Vec::new();
        let mut i = 0;
        while i < data.len() {
            if i + 4 > data.len() {
                break;
            }
            let cur = base + i;
            let h = Self::hash(&data[i..i + 4]);
            let cand = self.table[h] as usize;
            self.table[h] = u32::try_from(cur + 1).unwrap_or(0);
            if cand != 0 {
                let p = cand - 1;
                // A source before the current position; a replicating copy may overlap it.
                let mut n = 0;
                while i + n < data.len() && self.history[p + n] == data[i + n] {
                    n += 1;
                }
                if n >= RDP61_MIN_MATCH {
                    matches.push((n, i, p));
                    i += n;
                    continue;
                }
            }
            i += 1;
        }
        // Positions of the block that the matches do not cover are literals, in order.
        let mut literals = Vec::with_capacity(data.len());
        let mut at = 0;
        for &(n, pos, _) in &matches {
            literals.extend_from_slice(&data[at..pos]);
            at = pos + n;
        }
        literals.extend_from_slice(&data[at..]);
        if matches.is_empty() || matches.len() > usize::from(u16::MAX) {
            out.push(l1 | L1_NO_COMPRESSION);
            out.push(0);
            out.extend_from_slice(data);
        } else {
            out.push(l1 | L1_COMPRESSED);
            out.push(0);
            let count = u16::try_from(matches.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for &(n, pos, p) in &matches {
                let n = u16::try_from(n).map_err(|_| Error::TooLong("level-1 match"))?;
                let pos = u16::try_from(pos).map_err(|_| Error::TooLong("level-1 match"))?;
                let p = u32::try_from(p).map_err(|_| Error::TooLong("level-1 match"))?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&pos.to_le_bytes());
                out.extend_from_slice(&p.to_le_bytes());
            }
            out.extend_from_slice(&literals);
        }
        self.offset = base + data.len();
        self.chain_level2(out)?;
        Ok(COMPRESSION_RDP61 | PACKET_COMPRESSED)
    }

    /// Run level 2 over everything after the two flag octets of `packet`.
    fn chain_level2(&mut self, packet: &mut Vec<u8>) -> Result<(), Error> {
        let mut inner = Vec::new();
        // Output without PACKET_COMPRESSED is the input itself (MPPC sends what would expand
        // uncompressed).
        let flags = self.level2.compress(&packet[2..], &mut inner)?;
        packet[0] |= L1_INNER_COMPRESSION;
        packet[1] = flags;
        packet.truncate(2);
        packet.append(&mut inner);
        if flags & PACKET_COMPRESSED == 0 {
            self.level2.flush();
        }
        Ok(())
    }
}

/// The monitor count bound of `CS_MONITOR` (2.2.1.3.6), applied to the server's Monitor Layout PDU.
fn check_monitor_count(monitors: &[MonitorDef]) -> Result<(), Error> {
    if monitors.is_empty() || monitors.len() > 16 {
        Err(Error::Invalid("monitor count"))
    } else {
        Ok(())
    }
}
