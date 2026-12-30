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
//! An optional pre-connection PDU (MS-RDPEPS, [`crate::preconnect`]) can be queued ahead of the
//! Connection Request with [`Session::set_preconnection`]; it is the one transmit item that is not
//! a whole TPKT.
//! The Connect Initial is sent with the `serverSelectedProtocol` the server returned (2.2.1.3.2).
//! The server's finalization PDUs must arrive in the order of 1.3.1.1.
//!
//! The order above is the Negotiation-Based Approach (MS-RDPBCGR 5.4.2.1). The Direct Approach
//! (5.4.2.2) is opt-in ([`Session::set_direct_approach`]): the pre-connection PDU, if any, goes in
//! the clear, the caller runs TLS and `CredSSP` at once ([`State::AwaitSecurityUpgrade`]), and only
//! after [`Session::security_upgrade_done`] is the Connection Request queued, inside that security.
//!
//! Standard RDP Security (MS-RDPBCGR 5.3, including FIPS: method 0x10 at level 4, Triple DES in CBC
//! mode, the 16-octet FIPS security header on every encrypted PDU and `fipsInformation` on fast-path
//! PDUs) is driven when the server selects
//! `PROTOCOL_RDP` and an encryption method and level: the proprietary certificate of the Server
//! Security Data is parsed and its signature verified, the caller supplies the 32-octet client
//! random ([`Session::provide_client_random`]; the session calls no random number generator), the
//! Security Exchange PDU is sent after the last Channel Join Confirm, the keys are derived with
//! [`crate::security::SecurityContext`], and from then on the Client Info PDU, every other
//! client-to-server PDU (slow path and fast path) is encrypted and signed and every received PDU is
//! decrypted and verified, with the encryption level deciding which server PDUs must arrive
//! encrypted. [`SecurityPolicy`] says whether a server that selects no encryption is accepted.
//! `docs/notes/session.md` lists what was read and what is a decision.
//!
//! Also driven since 2026-12-03: the Early User Authorization Result after `CredSSP` (`PROTOCOL_HYBRID_EX`),
//! Shutdown Request and the MCS Disconnect Provider Ultimatum in both directions, Status Info, and, when
//! the caller opts in, answers to the RTT and bandwidth auto-detect messages with a caller-supplied clock.
//!
//! Multitransport without a transport: an Initiate Multitransport Request is kept for the caller, who accepts it
//! ([`Session::accept_multitransport`] builds a [`crate::tunnel::TunnelClient`]), refuses it or reports the outcome
//! ([`Session::finish_multitransport`] sends the response); a tunnel runs on the session's auto-detect stores
//! ([`Session::handle_tunnel_datagram`]). No socket, DTLS or UDP is here.
//!
//! Bulk compression of the server's output is read when the Client Info advertised a compression
//! level ([`Session::set_client_info`] with `INFO_COMPRESSION`): a slow-path Share Data PDU whose
//! `compressedType` is nonzero (MS-RDPBCGR 2.2.8.1.1.1.2) and a fast-path update with
//! `compressionFlags` (2.2.9.1.2.1) are decompressed with the one history per compression type
//! that the static channels share, then handled as if they had arrived plain. Without the
//! advertisement they are [`Error::Unsupported`]. A Demand Active that changes the desktop size
//! of the Bitmap capability set is an [`Event::DesktopResize`] after the capabilities.
//!
//! Persistent bitmap caches (MS-RDPBCGR 2.2.1.17, 3.2.5.3.16 and .17): the caller owns the cache
//! and hands its keys to [`Session::set_persistent_keys`]; the session advertises them in the
//! Confirm Active and sends the Persistent Key List between the Request Control and the Font List.
//! Drawing-order failures are reported with [`Session::send_drawing_error`] (MS-RDPEGDI 3.2.5.2).
//! The session holds no bitmap cache and detects no such failure itself.
//!
//! Out of scope, stated as such: heartbeat and licensing requests (surfaced as events).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::bulk::{
    MppcCompressor, MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Decompressor,
    Rdp61Level1Decompressor,
};
use crate::caps::{
    BitmapCacheRev2, CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet, INPUT_FLAG_FASTPATH_INPUT,
    INPUT_FLAG_FASTPATH_INPUT2, PERSISTENT_KEYS_EXPECTED_FLAG, TS_BITMAPCACHE_REV2,
};
use crate::channel::{
    CHANNEL_COMPRESSION_TYPE_MASK, CHANNEL_FLAG_RESUME, CHANNEL_FLAG_SHOW_PROTOCOL,
    CHANNEL_FLAG_SUSPEND, CHANNEL_PACKET_AT_FRONT, CHANNEL_PACKET_COMPRESSED,
    CHANNEL_PACKET_FLUSHED, ChannelPduHeader, Reassembler as ChannelReassembler,
};
use crate::display::{UPDATETYPE_BITMAP, UPDATETYPE_PALETTE, parse_bitmap_update};
use crate::dvc::{DvcPdu, DvcReassembler, Sender as DvcSender};
use crate::fastpath::{
    DEFAULT_MAX_REASSEMBLED, FipsInfo, InputPdu as FastInputPdu, OutputPdu,
    Reassembler as FastReassembler, Security as FastSecurity, TSFIPS_VERSION1,
    Update as FastUpdate, UpdateCode, bitmap_rects, parse_updates as parse_fast_updates,
};
use crate::gcc::{
    ChannelDef, ClientBlock, ClientNetworkData, ConferenceCreateRequest, ConferenceCreateResponse,
    MAX_STATIC_CHANNELS, MonitorAttributes, MonitorDef, ServerBlock, ServerSecurityData,
    cluster_reconnect_block, monitor_blocks, requests_message_channel, server_message_channel_id,
    with_client_blocks, with_server_selected_protocol,
};
use crate::info::{
    AF_INET, ArcCsPrivate, ExtendedInfo, HeaderForm, INFO_DISABLECTRLALTDEL, INFO_ENABLEWINDOWSKEY,
    INFO_FORCE_ENCRYPTED_CS_PDU, INFO_HIDEF_RAIL_SUPPORTED, INFO_LOGONNOTIFY, INFO_MOUSE,
    INFO_RAIL, INFO_UNICODE, InfoPacket, LicenseDataPdu, LicensePdu, Mac, Password,
    ReconnectCookie, SEC_ENCRYPT, SEC_INFO_PKT, SEC_LICENSE_PKT, SEC_SECURE_CHECKSUM,
    STATUS_VALID_CLIENT, SecurityHeader, arc_security_verifier,
};
use crate::input::{FastPathEvent, InputPduData};
use crate::mcs::{ConnectInitial, ConnectResponse, McsResult};
use crate::orders::{
    BC_ERR_NEWNUMENTRIES_VALID, ClientErrorPdu, Order, OrderDecoder, UPDATETYPE_ORDERS,
};
use crate::preconnect::PreconnectionPdu;
use crate::rail::{RemoteProgramsCaps, WindowListCaps};
use crate::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwResultsKind, BwStartKind, BwStopKind,
    EnhancedServerRedirection, HeartbeatPdu, InitiateMultitransportRequest,
    InitiateMultitransportResponse, MultitransportResult, NetCharForm, RequestedProtocol,
    SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_HEARTBEAT, SEC_REDIRECTION_PKT, SEC_TRANSPORT_REQ,
    SEC_TRANSPORT_RSP, SOFTSYNC_TCP_TO_UDP, ServerRedirectionPacket,
};
use crate::security::{
    EncryptionMethod, EncryptionPolicy, ProprietaryCertificate, Role, RsaPublicKey,
    SaltedCountMode, SecurityContext,
};
use crate::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries,
    PDUTYPE_CONFIRMACTIVEPDU, PDUTYPE_DATAPDU, PDUTYPE_DEACTIVATEALLPDU, PDUTYPE_DEMANDACTIVEPDU,
    PDUTYPE_SERVER_REDIR_PKT, PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST, PersistentKeyList,
    PersistentKeys, SERVER_CHANNEL_ID, STREAM_LOW, ShareControlHeader, SharePdu, Synchronize,
};
use crate::tunnel::{
    AutoDetectStores, BandwidthMeasure, Subheader, TunnelClient, TunnelKind, TunnelOutput,
    TunnelPdu,
};
use crate::update::{
    ArcScPrivatePacket, AutoReconnectStatus, ErrorInfo, MonitorLayout, PDUTYPE2_ARC_STATUS,
    PDUTYPE2_MONITOR_LAYOUT, PDUTYPE2_PLAY_SOUND, PDUTYPE2_POINTER, PDUTYPE2_SAVE_SESSION_INFO,
    PDUTYPE2_SET_ERROR_INFO, PDUTYPE2_SET_KEYBOARD_IME_STATUS, PDUTYPE2_SET_KEYBOARD_INDICATORS,
    PDUTYPE2_UPDATE, PlaySound, PointerUpdate, SaveSessionInfo, SetKeyboardImeStatus,
    SetKeyboardIndicators, SurfaceCommand, SynchronizeUpdate, UPDATETYPE_SYNCHRONIZE,
};
use crate::x224::{ConnectionConfirm, ConnectionRequest, NegData, NegReq, TPKT_HEADER_LEN};
use crate::x509::{Certificate, ChainError, ServerCertificateChain};

/// The X.224 Data TPDU that follows the TPKT header (`02 f0 80`), as in every section 4 dump.
const X224_DATA: [u8; 3] = [0x02, 0xF0, 0x80];

/// `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` of the Client Core Data `earlyCapabilityFlags`
/// (MS-RDPBCGR 2.2.1.3.2).
const RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN: u16 = 0x0800;
/// `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED` of the Server Core Data `earlyCapabilityFlags`
/// (MS-RDPBCGR 2.2.1.4.2).
const RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED: u32 = 0x0000_0008;

/// `EXTENDED_CLIENT_DATA_SUPPORTED`, bit 0 of the `flags` octet of the RDP Negotiation Response
/// (MS-RDPBCGR 2.2.1.2.1): the server accepts Extended Client Data Blocks.
const EXTENDED_CLIENT_DATA_SUPPORTED: u8 = 0x01;

/// The one error for octets that follow the Connection Confirm that selected TLS or `CredSSP`
/// before [`Session::security_upgrade_done`] is called. Whether they arrive in the same read as
/// the confirm or later, in one piece or one octet at a time, the situation is the same, so the
/// error is the same.
const SECURITY_UPGRADE_OCTETS: &str = "octets before the security upgrade is done";

/// The most input held while [`State::AwaitClientRandom`] waits for the caller: two maximal TPKTs
/// (2 x 65535 octets). The server has little to say before the client's Client Info PDU, so more
/// than this is not a server waiting for the client. More fails the session with
/// [`Error::TooLong`].
pub const MAX_HELD_AWAITING_CLIENT_RANDOM: usize = 2 * 65535;
/// The most static channel identifiers the session keeps a reassembler for that the server did not
/// grant in its `channelIdArray`. Traffic on such a channel is handed out as
/// [`Event::ChannelData`], but each identifier otherwise costs a reassembler that may hold up to
/// 4 MiB, and a server controls sixty-five thousand of them. A message on one more unknown channel
/// fails the session with [`Error::TooLong`].
pub const MAX_UNKNOWN_CHANNELS: usize = 16;
/// The most octets of MCS user data one Send Data PDU carries (the PER length of T.125 is a
/// 14-bit value), the security header included.
const MAX_USER_DATA: usize = 16383;
/// Octets of the non-FIPS security header: flags, `flagsHi` and the 8-octet MAC.
const NON_FIPS_HEADER_LEN: usize = 12;
/// Octets of the FIPS security header (2.2.8.1.1.2.3).
const FIPS_HEADER_LEN: usize = 16;
/// Octets of the Basic security header: flags and `flagsHi`.
const BASIC_HEADER_LEN: usize = 4;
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
/// `PROTOCOL_HYBRID` (MS-RDPBCGR 2.2.1.1.1): `CredSSP`.
const PROTOCOL_HYBRID: u32 = 0x0000_0002;
/// `PROTOCOL_HYBRID_EX` (MS-RDPBCGR 2.2.1.1.1, 2.2.10.2): `CredSSP` followed by the Early User
/// Authorization Result PDU.
pub const PROTOCOL_HYBRID_EX: u32 = 0x0000_0008;
/// `PROTOCOL_RDSTLS` (MS-RDPBCGR 2.2.1.1.1, 5.4.5.3): TLS, then the RDSTLS credential exchange of
/// [`crate::rdstls`], then the Connect Initial.
pub const PROTOCOL_RDSTLS: u32 = 0x0000_0004;
/// `PROTOCOL_RDSAAD` (MS-RDPBCGR 2.2.1.1.1, 5.4.5.4.1): TLS, then the RDS AAD Auth exchange of
/// [`crate::rdsaad`], then the Connect Initial.
pub const PROTOCOL_RDSAAD: u32 = 0x0000_0010;
/// The [`Error::Invalid`] text of [`Session::security_upgrade_done`] when the certificate the
/// server presented ([`Session::set_peer_certificate`]) is not the `TargetCertificate` of the
/// Server Redirection Packet ([`Session::set_rdstls_target_certificate`]), MS-RDPBCGR 5.4.5.3.1.
pub const RDSTLS_CERTIFICATE_MISMATCH: &str =
    "RDSTLS server certificate differs from the TargetCertificate";
/// The [`Error::Invalid`] text of [`Session::security_upgrade_done`] when a `TargetCertificate` was
/// set and no peer certificate was supplied: the comparison could not be made.
pub const RDSTLS_PEER_CERTIFICATE_MISSING: &str =
    "RDSTLS peer certificate not supplied for the TargetCertificate check";
/// The most octets a certificate given to [`Session::set_peer_certificate`] or found in a
/// `TargetCertificate` may have. Not from a specification: a bound on what the session keeps.
pub const MAX_CERTIFICATE_DER: usize = 64 * 1024;
/// `VCCAPS_COMPR_SC` of the Virtual Channel capability set `flags` (MS-RDPBCGR 2.2.7.1.10): the
/// client supports compression of server-to-client virtual channel traffic.
pub const VCCAPS_COMPR_SC: u32 = 0x0000_0001;
/// `VCCAPS_COMPR_CS_8K` of the Virtual Channel capability set `flags` (MS-RDPBCGR 2.2.7.1.10): the
/// server supports compression of client-to-server virtual channel traffic, RDP 4.0 bulk
/// compression only.
pub const VCCAPS_COMPR_CS_8K: u32 = 0x0000_0002;
/// `CHANNEL_OPTION_COMPRESS_RDP` (MS-RDPBCGR 2.2.1.3.4.1).
const CHANNEL_OPTION_COMPRESS_RDP: u32 = 0x0080_0000;
/// The `DomainMCSPDU` choice of `DisconnectProviderUltimatum` (T.125 clause 11.15; the dump of
/// MS-RDPBCGR 4.2.3 shows index 8).
const CHOICE_DISCONNECT_PROVIDER_ULTIMATUM: u8 = 8;
/// `PDUTYPE2_SHUTDOWN_REQUEST` (MS-RDPBCGR 2.2.2.1.1, 2.2.8.1.1.1.2): 36.
pub const PDUTYPE2_SHUTDOWN_REQUEST: u8 = 0x24;
/// `PDUTYPE2_SHUTDOWN_DENIED` (2.2.2.2.1, 2.2.8.1.1.1.2): 37.
pub const PDUTYPE2_SHUTDOWN_DENIED: u8 = 0x25;
/// `PDUTYPE2_STATUS_INFO_PDU` (2.2.5.2): 54.
pub const PDUTYPE2_STATUS_INFO: u8 = 0x36;
/// The header octets counted with a Bandwidth Measure Payload or connect-time Stop: `headerLength`,
/// `headerTypeId`, `sequenceNumber`, `requestType` and `payloadLength` (3.2.5.14: "the size of the
/// header fields (8 bytes)").
const AUTODETECT_PAYLOAD_HEADER: u64 = 8;

/// The Early User Authorization Result PDU (MS-RDPBCGR 2.2.10.2): one 32-bit `authorizationResult`,
/// sent by the server right after the `CredSSP` handshake when the client requested
/// `PROTOCOL_HYBRID_EX`. It is four octets with no TPKT, X.224 or MCS framing (the specification's
/// table has the one field only). The byte order is little-endian by the document's general rule;
/// the specification gives no dump of this PDU, so that is not checked against one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyUserAuthorization {
    /// `AUTHZ_SUCCESS` (0): the user has permission to access the server.
    Success,
    /// `AUTHZ_ACCESS_DENIED` (5): the user does not have permission; the client SHOULD drop the
    /// connection (3.2.5.10.2).
    AccessDenied,
    /// Any other value; the specification lists no other.
    Other(u32),
}

impl EarlyUserAuthorization {
    /// Octets of the PDU.
    pub const LEN: usize = 4;

    /// The 4-octet wire form.
    #[must_use]
    pub fn encode(self) -> [u8; Self::LEN] {
        let v = match self {
            Self::Success => 0,
            Self::AccessDenied => 5,
            Self::Other(v) => v,
        };
        v.to_le_bytes()
    }

    /// Decode a PDU that is exactly `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] for fewer than four octets, [`Error::Invalid`] for more.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let Ok(raw) = <[u8; Self::LEN]>::try_from(buf) else {
            return Err(if buf.len() < Self::LEN {
                Error::Truncated
            } else {
                Error::Invalid("octets after the authorization result")
            });
        };
        Ok(match u32::from_le_bytes(raw) {
            0 => Self::Success,
            5 => Self::AccessDenied,
            v => Self::Other(v),
        })
    }
}

/// The `Reason` of a Disconnect Provider Ultimatum (T.125 Part 10, clause 11.15). The value is the
/// 3-bit PER index: the dump of MS-RDPBCGR 4.2.3 encodes `rn-user-requested` as 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// `rn-domain-disconnected` (0).
    DomainDisconnected = 0,
    /// `rn-provider-initiated` (1): what a server uses for an administrator-initiated disconnection.
    ProviderInitiated = 1,
    /// `rn-token-purged` (2).
    TokenPurged = 2,
    /// `rn-user-requested` (3): what either end uses for a user-initiated disconnection.
    UserRequested = 3,
    /// `rn-channel-purged` (4).
    ChannelPurged = 4,
}

impl DisconnectReason {
    fn from_index(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::DomainDisconnected,
            1 => Self::ProviderInitiated,
            2 => Self::TokenPurged,
            3 => Self::UserRequested,
            4 => Self::ChannelPurged,
            _ => return None,
        })
    }

    /// Whether MS-RDPBCGR 3.1.5.1.2 lets a client act on the reason: only `rn-provider-initiated`
    /// and `rn-user-requested` are used, and a client MUST ignore any other.
    #[must_use]
    pub fn is_meaningful(self) -> bool {
        matches!(self, Self::ProviderInitiated | Self::UserRequested)
    }
}

/// The Status Info PDU body (MS-RDPBCGR 2.2.5.2): one 32-bit `statusCode`, sent only to clients
/// that set `RNS_UD_CS_SUPPORT_STATUSINFO_PDU`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusInfo(pub u32);

impl StatusInfo {
    /// `TS_STATUS_FINDING_DESTINATION` (0x401).
    pub const FINDING_DESTINATION: Self = Self(0x0000_0401);
    /// `TS_STATUS_LOADING_DESTINATION` (0x402).
    pub const LOADING_DESTINATION: Self = Self(0x0000_0402);
    /// `TS_STATUS_BRINGING_SESSION_ONLINE` (0x403).
    pub const BRINGING_SESSION_ONLINE: Self = Self(0x0000_0403);
    /// `TS_STATUS_REDIRECTING_TO_DESTINATION` (0x404).
    pub const REDIRECTING_TO_DESTINATION: Self = Self(0x0000_0404);
    /// `TS_STATUS_VM_LOADING` (0x501).
    pub const VM_LOADING: Self = Self(0x0000_0501);
    /// `TS_STATUS_VM_WAKING` (0x502).
    pub const VM_WAKING: Self = Self(0x0000_0502);
    /// `TS_STATUS_VM_STARTING` (0x503).
    pub const VM_STARTING: Self = Self(0x0000_0503);
    /// `TS_STATUS_VM_STARTING_MONITORING` (0x504).
    pub const VM_STARTING_MONITORING: Self = Self(0x0000_0504);
    /// `TS_STATUS_VM_RETRYING_MONITORING` (0x505).
    pub const VM_RETRYING_MONITORING: Self = Self(0x0000_0505);

    /// Decode the octets after the Share Data Header.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] unless exactly four octets.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        match body {
            [a, b, c, d] => Ok(Self(u32::from_le_bytes([*a, *b, *c, *d]))),
            b if b.len() < 4 => Err(Error::Truncated),
            _ => Err(Error::Invalid("octets after the status code")),
        }
    }

    /// The specification's name of the code (`TS_STATUS_...`), or `None` for one it does not list.
    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x401 => "TS_STATUS_FINDING_DESTINATION",
            0x402 => "TS_STATUS_LOADING_DESTINATION",
            0x403 => "TS_STATUS_BRINGING_SESSION_ONLINE",
            0x404 => "TS_STATUS_REDIRECTING_TO_DESTINATION",
            0x501 => "TS_STATUS_VM_LOADING",
            0x502 => "TS_STATUS_VM_WAKING",
            0x503 => "TS_STATUS_VM_STARTING",
            0x504 => "TS_STATUS_VM_STARTING_MONITORING",
            0x505 => "TS_STATUS_VM_RETRYING_MONITORING",
            _ => return None,
        })
    }
}

/// What the session knows of the network from the server's Network Characteristics Result
/// messages (MS-RDPBCGR 2.2.14.1.5). A field is `None` until a result that carries it arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkCharacteristics {
    /// `baseRTT`: the lowest detected round-trip time, milliseconds.
    pub base_rtt: Option<u32>,
    /// `bandwidth`: kilobits per second.
    pub bandwidth: Option<u32>,
    /// `averageRTT`: milliseconds.
    pub average_rtt: Option<u32>,
}

/// A bandwidth measurement in progress (3.2.5.14): the Network Characteristics Timer and Byte
/// Count stores of 3.2.2.2 and 3.2.1.17, and the sequence number store of 3.2.1.18.
#[derive(Debug, Clone, Copy)]
struct BwMeasure {
    /// Which Bandwidth Measure Start began it.
    kind: BwStartKind,
    /// The caller's clock at the start message, milliseconds.
    started_ms: u64,
    /// The Network Characteristics Byte Count store.
    bytes: u64,
    /// Counts starts, so that the start message's own frame is not counted into its measurement.
    generation: u32,
    /// Set when a Stop has been answered over a tunnel (0x0629): the timer is stopped and the
    /// count no longer grows, as in [`crate::tunnel`].
    stopped_ms: Option<u64>,
}

/// An Initiate Multitransport Request the caller has not finished with
/// ([`Session::accept_multitransport`], [`Session::refuse_multitransport`],
/// [`Session::finish_multitransport`]).
#[derive(Debug, Clone, Copy)]
struct PendingTransport {
    request: InitiateMultitransportRequest,
    /// [`Session::accept_multitransport`] built the tunnel.
    accepted: bool,
}

/// How many unanswered Initiate Multitransport Requests are remembered; the oldest goes first. A
/// server asks for one or two transports.
const MAX_PENDING_TRANSPORTS: usize = 8;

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
    /// `DisconnectProviderUltimatum` (choice 8, T.125 clause 11.15), either direction: the
    /// receiver is to expect the connection to be closed (MS-RDPBCGR 3.1.5.1.1, 3.1.5.1.2).
    DisconnectProviderUltimatum {
        /// `reason`.
        reason: DisconnectReason,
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
            Self::DisconnectProviderUltimatum { reason } => {
                // The choice index, then the 3-bit reason index, then padding to the octet
                // (dump 4.2.3: `21 80` for rn-user-requested).
                let r = *reason as u8;
                out.push((CHOICE_DISCONNECT_PROVIDER_ULTIMATUM << 2) | (r >> 1));
                out.push((r & 1) << 7);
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
            CHOICE_DISCONNECT_PROVIDER_ULTIMATUM => {
                let second = r.u8()?;
                if second & 0x7F != 0 {
                    return Err(Error::Invalid("MCS padding"));
                }
                let index = ((first & 3) << 1) | (second >> 7);
                Self::DisconnectProviderUltimatum {
                    reason: DisconnectReason::from_index(index)
                        .ok_or(Error::Invalid("DisconnectProviderUltimatum reason"))?,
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
/// The `ChannelName` of Remote Programs (MS-RDPERP 2.1), padded with NULs.
const RAIL_NAME: [u8; 8] = *b"rail\0\0\0\0";
/// Options the session gives the "RAIL" channel it adds for [`Session::set_remote_programs`]:
/// `CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP`, both of which the server ignores
/// (MS-RDPBCGR 2.2.1.3.4.1). No compression, no priority bits. The value is this crate's choice.
const RAIL_CHANNEL_OPTIONS: u32 = 0xC000_0000;
/// `CHANNEL_OPTION_COMPRESS`: the channel data MUST be compressed whatever the RDP settings
/// (2.2.1.3.4.1). The session compresses what it sends on such a channel when the server's Virtual
/// Channel set carries `VCCAPS_COMPR_CS_8K` (3.1.5.2.1).
const CHANNEL_OPTION_COMPRESS: u32 = 0x0040_0000;
/// `CHANNEL_OPTION_SHOW_PROTOCOL` (MS-RDPBCGR 2.2.1.3.4.1).
const CHANNEL_OPTION_SHOW_PROTOCOL: u32 = 0x0020_0000;
/// `CHANNEL_OPTION_PRI_HIGH`.
const CHANNEL_OPTION_PRI_HIGH: u32 = 0x0800_0000;
/// `CHANNEL_OPTION_PRI_MED`.
const CHANNEL_OPTION_PRI_MED: u32 = 0x0400_0000;
/// `CHANNEL_OPTION_PRI_LOW`.
const CHANNEL_OPTION_PRI_LOW: u32 = 0x0200_0000;
/// The T.125 `DataPriority` values `medium` and `low` (`top` is 0, `high` is [`PRIORITY_HIGH`]).
const PRIORITY_MEDIUM: u8 = 2;
const PRIORITY_LOW: u8 = 3;
/// The smallest and largest `VCChunkSize` (MS-RDPBCGR 2.2.7.1.10).
const SERVER_VC_CHUNK_MIN: u32 = 1600;
const SERVER_VC_CHUNK_MAX: u32 = 16256;

/// The bulk compression state of the static channels: one history per direction, shared by every
/// channel (3.1.8.1 describes one history buffer; that it spans channels is this crate's reading).
#[derive(Default)]
struct ChannelBulk {
    mppc8: Option<MppcDecompressor>,
    mppc64: Option<MppcDecompressor>,
    rdp6: Option<Rdp6Decompressor>,
    rdp61: Option<Rdp61Level1Decompressor>,
    encoder: Option<MppcCompressor>,
    /// The caller's choice of RDP 6.0 bit packing ([`Session::set_rdp6_bit_order`]).
    rdp6_order: Option<Rdp6BitOrder>,
    /// The highest compression type the Client Info advertises, when it does.
    max_type: Option<u8>,
    /// The `flags` of the server's Virtual Channel set.
    server_flags: u32,
    /// [`Session::set_channel_headers`].
    headers: bool,
    /// What [`Session::bulk_stats`] reports.
    stats: BulkStats,
}

/// What the bulk decompressor of a [`Session`] has handled, by compression type
/// (`PACKET_COMPRESSED` data and uncompressed data under a type), for measuring which compression
/// a server really uses. Counts and octet totals only; no content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BulkStats {
    /// Per compression type (0 RDP 4.0, 1 RDP 5.0, 2 RDP 6.0, 3 RDP 6.1): units seen.
    pub units: [u64; 4],
    /// Of those, units with `PACKET_COMPRESSED` set.
    pub compressed_units: [u64; 4],
    /// Octets in, per type.
    pub octets_in: [u64; 4],
    /// Octets out, per type.
    pub octets_out: [u64; 4],
    /// Units that came from a fast-path update.
    pub fast_path_units: u64,
    /// Units that came from a slow-path Share Data PDU.
    pub share_data_units: u64,
    /// Units that came from a static channel chunk.
    pub channel_units: u64,
}

/// What [`Session::set_remote_programs`] asked for.
#[derive(Debug, Clone, Copy)]
struct RailRequest {
    caps: RemoteProgramsCaps,
    window: WindowListCaps,
    hidef: bool,
}

/// Build one `CHANNEL_DEF` (2.2.1.3.4.1): the name is one to seven printable ASCII characters
/// (no space), NUL padded to eight octets.
fn channel_def(name: &str, options: u32) -> Result<ChannelDef, Error> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 7 || !b.iter().all(|c| (0x21..=0x7E).contains(c)) {
        return Err(Error::Invalid("static channel name"));
    }
    let mut padded = [0u8; 8];
    padded[..b.len()].copy_from_slice(b);
    Ok(ChannelDef {
        name: padded,
        options,
    })
}

/// A channel name as the eight octets of a `CHANNEL_DEF`, or `None` when it cannot be one.
fn padded_name(name: &str) -> Option<[u8; 8]> {
    channel_def(name, 0).ok().map(|d| d.name)
}

/// The text of a `CHANNEL_DEF` name: the octets before the first NUL.
fn name_string(name: [u8; 8]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// `user_data`, a Conference Create Request, with its `CS_NET` block replaced by one listing
/// `defs` (put after the last Core or Security block when it had none).
fn with_network_block(user_data: &[u8], defs: &[ChannelDef]) -> Result<Vec<u8>, Error> {
    let mut request = ConferenceCreateRequest::decode(user_data)?;
    let block = ClientBlock::Network(ClientNetworkData {
        channels: defs.to_vec(),
    });
    let first = request
        .blocks
        .iter()
        .position(|b| matches!(b, ClientBlock::Network(_)));
    request
        .blocks
        .retain(|b| !matches!(b, ClientBlock::Network(_)));
    let at = first.unwrap_or_else(|| {
        request
            .blocks
            .iter()
            .rposition(|b| matches!(b, ClientBlock::Core(_) | ClientBlock::Security(_)))
            .map_or(request.blocks.len(), |i| i + 1)
    });
    request.blocks.insert(at, block);
    request.encode()
}

/// The 16-bit type, 16-bit length and data of a capability set carried as
/// [`CapabilitySet::Unknown`], as [`RemoteProgramsCaps::decode`] reads it.
fn unknown_set_bytes(cap_type: u16, data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(data.len().checked_add(4)?).ok()?;
    let mut v = Vec::with_capacity(usize::from(len));
    v.extend_from_slice(&cap_type.to_le_bytes());
    v.extend_from_slice(&len.to_le_bytes());
    v.extend_from_slice(data);
    Some(v)
}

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

/// What the client demands of the cryptographic negotiation under Standard RDP Security
/// (`PROTOCOL_RDP`). The server's Server Security Data is not authenticated by anything but the
/// certificate it carries, and a network attacker who rewrites the Connect Response to say "no
/// encryption" gets a connection in the clear (MS-RDPBCGR 5.3.2 lets a server pick level none), so
/// whether that is acceptable is the caller's decision. Set with [`Session::set_security_policy`].
///
/// The default accepts a server that selects no encryption and any non-FIPS key strength, and a
/// selected protocol that the client did not request. That default keeps the behaviour of the
/// session before Standard RDP Security was supported; it is not a recommendation. A caller that
/// has no reason to talk to a server in the clear sets [`SecurityPolicy::require_encryption`], one
/// that wants 128-bit keys only clears [`SecurityPolicy::allow_weak_keys`], and one that wants the
/// negotiation checked sets [`SecurityPolicy::require_requested_protocol`].
///
/// What the defaults leave open (review finding F4): the X.224 Connection Confirm is exchanged in
/// the clear, and the Server Security Data of Standard RDP Security is authenticated only by the
/// proprietary certificate, whose signature proves nothing against an attacker because the
/// Terminal Services signing key is published (5.3.3.1.1). An attacker who can rewrite the stream
/// can therefore select `PROTOCOL_RDP` (3.2.5.3.2 lets a client carry on with it) and then level
/// none, and the session runs in the clear unless `require_encryption` is set. A caller that wants
/// no fallback to Standard RDP Security when it requested TLS or `CredSSP` restarts the connection
/// with only the protocols it accepts instead of relying on this policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityPolicy {
    /// Refuse a server that selects encryption method and level none when it also selected
    /// `PROTOCOL_RDP`. The session then fails with [`Error::Invalid`] at the Connect Response. It
    /// has no effect when TLS or `CredSSP` was selected: those carry their own protection.
    pub require_encryption: bool,
    /// Accept the 40-bit and 56-bit methods. When `false` only 128-bit (and FIPS, whose Triple DES
    /// keys are 168 bits) is accepted.
    pub allow_weak_keys: bool,
    /// Refuse a Connection Confirm whose `selectedProtocol` is a protocol the Connection Request did
    /// not ask for. `PROTOCOL_RDP` is always accepted by this check (3.2.5.3.2 lets the client
    /// carry on with it), and a value that is not exactly one protocol flag is refused. The session
    /// then fails with [`Error::Invalid`] at the Connection Confirm. MS-RDPBCGR 3.3.5.3.2 says the
    /// server sends a Negotiation Response when it supports one of the client-requested protocols,
    /// but states no MUST or SHOULD for the client to check it, so this is off by default.
    pub require_requested_protocol: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            require_encryption: false,
            allow_weak_keys: true,
            require_requested_protocol: false,
        }
    }
}

/// What the client does with a server certificate of the X.509 form (`CERT_CHAIN_VERSION_2`,
/// MS-RDPBCGR 2.2.1.4.3.1, 5.3.3.2). Set with [`Session::set_x509_trust`].
///
/// 5.3.3.2 states no rule for the client to verify such a chain, so the decision is the caller's
/// and the default refuses. It is a separate setting, not a field of [`SecurityPolicy`], so that
/// the policy stays `Copy` and existing struct expressions keep compiling.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum X509Trust {
    /// Refuse a server certificate of the X.509 form: the session fails with
    /// [`Error::Unsupported`]. This is what the session did before the form was supported.
    #[default]
    Refuse,
    /// Use the key of the server's certificate without validating the chain. **Unsafe for
    /// authentication**: anyone who can rewrite the stream can present a chain of their own, and
    /// the key then belongs to them. The chain is still parsed and its key must be a usable RSA
    /// key.
    AcceptUnverified,
    /// Validate the chain with [`crate::x509::ServerCertificateChain::validate`] against these DER
    /// trust anchors at this time, then use the server certificate's key. The session never reads
    /// a clock; host name matching, revocation and policies are not checked (see
    /// [`crate::x509`]).
    Anchors {
        /// DER trust anchors; the trust decision is the caller's.
        anchors: Vec<Vec<u8>>,
        /// "Now" in seconds since 1970-01-01T00:00:00Z.
        now_unix: u64,
    },
}

/// The longest `summary` of [`Event::ServerCertificate`], in characters.
const MAX_CERT_SUMMARY: usize = 256;

/// A static, content-free message for a chain validation failure. The caller who wants the index
/// and the reason gets the [`ChainError`] from [`Session::x509_failure`].
fn chain_failure(e: ChainError) -> Error {
    match e {
        ChainError::UnsupportedKey { .. } => {
            Error::Unsupported("RSA key above 2048 bits in the X.509 certificate chain")
        }
        ChainError::UnsupportedSignatureAlgorithm { .. } => {
            Error::Unsupported("signature algorithm in the X.509 certificate chain")
        }
        ChainError::UntrustedRoot => Error::Invalid("X.509 certificate chain: no trusted anchor"),
        ChainError::BadSignature { .. } => Error::Invalid("X.509 certificate chain signature"),
        ChainError::NotYetValid { .. } => Error::Invalid("X.509 certificate not yet valid"),
        ChainError::Expired { .. } => Error::Invalid("X.509 certificate expired"),
        ChainError::IssuerMismatch { .. } => Error::Invalid("X.509 certificate issuer mismatch"),
        ChainError::NotCa { .. } | ChainError::PathLenExceeded { .. } => {
            Error::Invalid("X.509 certificate chain CA constraints")
        }
        ChainError::UnsupportedCriticalExtension { .. } => {
            Error::Unsupported("critical extension in the X.509 certificate chain")
        }
        ChainError::EmptyChain
        | ChainError::ChainTooLong
        | ChainError::Parse { .. }
        | ChainError::AnchorParse { .. } => Error::Invalid("X.509 certificate chain"),
    }
}

/// The client random, overwritten when dropped; `Debug` does not show it.
struct ClientRandom([u8; 32]);

impl core::fmt::Debug for ClientRandom {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ClientRandom(<redacted>)")
    }
}

impl Drop for ClientRandom {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

/// What the Connect Response said about Standard RDP Security, after the certificate was verified.
#[derive(Debug)]
struct ServerSecurity {
    method: EncryptionMethod,
    random: [u8; 32],
    key: RsaPublicKey,
}

/// The encryption level at and above which the server encrypts its own traffic (5.3.6: Client
/// Compatible, 2).
const LEVEL_CLIENT_COMPATIBLE: u32 = 2;
/// `ENCRYPTION_LEVEL_HIGH`.
const LEVEL_HIGH: u32 = 3;
/// `ENCRYPTION_LEVEL_FIPS`.
const LEVEL_FIPS: u32 = 4;
/// `ENC_SALTED_CHECKSUM` of the General capability set's `extraFlags` (2.2.7.1.1).
const ENC_SALTED_CHECKSUM: u16 = 0x0010;

/// A capability list for a Confirm Active, with the values the MS-RDPBCGR 4.1.13 annotated
/// Confirm Active shows for each set it contains (General, Bitmap, Order with no order support,
/// Pointer, Input, Virtual Channel, Share, Color Cache, Sound, Font, Brush, Control, Window
/// Activation). The Input set additionally advertises `INPUT_FLAG_FASTPATH_INPUT2` and the
/// General set carries `FASTPATH_OUTPUT_SUPPORTED` (bit 0 of the dump's `extraFlags`), so the
/// server may use fast-path both ways.
///
/// The General `extraFlags` are the dump's `0x041d` less `ENC_SALTED_CHECKSUM` (0x0010):
/// salted MAC generation belongs to Standard RDP Security, and the session uses it only when
/// both its own capability list and the server's advertise the flag, so the default list leaves it
/// out (a caller that wants it adds it to its own General set). The others are honoured:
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

/// `SURFCMDS_SETSURFACEBITS` (MS-RDPBCGR 2.2.7.2.9): the Set Surface Bits command is supported.
pub const SURFCMDS_SETSURFACEBITS: u32 = 0x0000_0002;
/// `SURFCMDS_FRAMEMARKER` (MS-RDPBCGR 2.2.7.2.9): the Frame Marker command is supported.
pub const SURFCMDS_FRAMEMARKER: u32 = 0x0000_0010;
/// `SURFCMDS_STREAMSURFACEBITS` (MS-RDPBCGR 2.2.7.2.9): the Stream Surface Bits command is
/// supported.
pub const SURFCMDS_STREAMSURFACEBITS: u32 = 0x0000_0040;
/// `FASTPATH_OUTPUT_SUPPORTED`, bit 0 of the General set's `extraFlags` (MS-RDPBCGR 2.2.7.1.1).
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// The least `MaxRequestSize` the specification allows with `LARGE_POINTER_FLAG_96x96` only
/// (MS-RDPBCGR 2.2.7.2.7).
const MAX_REQUEST_96: u32 = 38_055;
/// The least `MaxRequestSize` with `LARGE_POINTER_FLAG_384x384` (MS-RDPBCGR 2.2.7.2.7).
const MAX_REQUEST_384: u32 = 608_299;
/// The smallest `VCChunkSize` the specification allows (`CHANNEL_CHUNK_LENGTH`, 2.2.7.1.10).
const VC_CHUNK_MIN: u32 = 1600;
/// The largest `VCChunkSize` the specification allows (2.2.7.1.10).
const VC_CHUNK_MAX: u32 = 16256;

/// How large a pointer shape the client says it accepts (`largePointerSupportFlags`,
/// MS-RDPBCGR 2.2.7.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargePointerSize {
    /// `LARGE_POINTER_FLAG_96x96`: shapes up to 96 by 96. `MaxRequestSize` is 38,055, the least
    /// the specification allows for it.
    Up96,
    /// `LARGE_POINTER_FLAG_384x384` (with the 96 bit also set, this crate's choice: the text does
    /// not say whether the larger flag implies the smaller): shapes up to 384 by 384 and the
    /// Fast-Path Large Pointer Update. `MaxRequestSize` is 608,299.
    Up384,
}

/// Which bitmap codecs [`CapabilityProfile::with_bitmap_codecs`] advertises. A `None` leaves the
/// codec out. The entries are built with [`crate::caps::BitmapCodec::nscodec`] and
/// [`crate::caps::BitmapCodec::remotefx`], `NSCodec` first with `codecID` 1 and `RemoteFX` with
/// [`crate::caps::CODEC_ID_REMOTEFX`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecSelection {
    /// `NSCodec` (MS-RDPNSC), with its three-octet capability set.
    pub nscodec: Option<crate::caps::NsCodecProperties>,
    /// `RemoteFX` (MS-RDPRFX), with its client capability container.
    pub remotefx: Option<crate::caps::RfxCapsContainer>,
}

impl CodecSelection {
    /// `NSCodec` without lossy fidelity or subsampling
    /// ([`crate::caps::NsCodecProperties::LOSSLESS`]) and `RemoteFX` with both entropy algorithms
    /// ([`crate::caps::RfxCapsContainer::rlgr1_and_rlgr3`]).
    #[must_use]
    pub fn nscodec_and_remotefx() -> Self {
        Self {
            nscodec: Some(crate::caps::NsCodecProperties::LOSSLESS),
            remotefx: Some(crate::caps::RfxCapsContainer::rlgr1_and_rlgr3()),
        }
    }
}

/// A builder for the capability list a client answers a Demand Active with. Every option is off
/// until asked for: [`CapabilityProfile::bitmap_only`] is exactly [`default_capabilities`].
///
/// # What each option advertises, and what the crate can do with the answer
///
/// A capability set is a promise that the peer may send the matching traffic. The crate decodes
/// the traffic below into typed values; it **renders** none of it (the caller applies it, see
/// [`crate::display::Framebuffer`]). Per option:
///
/// | Option | Sets and flags (MS-RDPBCGR) | Server traffic it permits | Decoders in this crate |
/// | --- | --- | --- | --- |
/// | [`bitmap_only`](Self::bitmap_only) | General `FASTPATH_OUTPUT_SUPPORTED` (2.2.7.1.1), Bitmap (2.2.7.1.2), Order with no order (2.2.7.1.3) | slow-path and fast-path Bitmap Updates | [`crate::display`]: uncompressed at 8, 15, 16, 24 and 32 bits, interleaved RLE at 8, 15, 16 and 24, the planar codec at 32. The bulk decompressors of [`crate::bulk`] (MPPC, RDP 6, RDP 8) exist, but the session refuses compressed Data PDUs and fast-path updates and does not ask for compression, so no profile needs them |
/// | [`with_fast_path_output`](Self::with_fast_path_output) `(false)` | clears `FASTPATH_OUTPUT_SUPPORTED` | slow-path output only | as above |
/// | [`with_fast_path_input`](Self::with_fast_path_input) | Input `INPUT_FLAG_FASTPATH_INPUT2` (2.2.7.1.6; on in the default) | lets the client send fast-path input; the text says a client without the flag cannot use it with RDP 5.2 and later servers | [`crate::input`] encoders |
/// | [`with_surface_commands`](Self::with_surface_commands) | Surface Commands (2.2.7.2.9) with `SURFCMDS_SETSURFACEBITS` and `SURFCMDS_FRAMEMARKER`; the text requires `FASTPATH_OUTPUT_SUPPORTED` with it | fast-path Surface Commands updates: Set Surface Bits and Frame Marker | `SurfaceCommand::decode_all` ([`crate::update`]) parses them; the bits are opaque until a codec is advertised |
/// | [`with_stream_surface_bits`](Self::with_stream_surface_bits) | adds `SURFCMDS_STREAMSURFACEBITS` | Stream Surface Bits | parsed by the same decoder |
/// | [`with_bitmap_codecs`](Self::with_bitmap_codecs) | Bitmap Codecs (2.2.7.2.10) with the `NSCodec` and `RemoteFX` GUIDs (2.2.7.2.10.1.1); implies surface commands, since the codecs are used by Set Surface Bits | surface bits and Cache Bitmap Revision 3 data encoded with those codecs | [`crate::nscodec`] decodes an `NSCODEC_BITMAP_STREAM` to RGBA; [`crate::rfx`] parses the message framing and decodes tiles as far as its own module documentation says (check it before advertising `RemoteFX` to a server that will send it) |
/// | [`with_virtual_channel_chunk`](Self::with_virtual_channel_chunk) | Virtual Channel `VCChunkSize` (2.2.7.1.10) | none; the server ignores the client's value and chooses | [`crate::channel`] |
/// | [`with_virtual_channel_compression`](Self::with_virtual_channel_compression) | Virtual Channel `VCCAPS_COMPR_SC` (2.2.7.1.10) | server-to-client static channel chunks compressed up to the level the Client Info advertises | the session decompresses with [`crate::bulk`] (`docs/notes/channel-host.md`) |
/// | [`with_large_pointer`](Self::with_large_pointer) | Large Pointer (2.2.7.2.7) and Multifragment Update (2.2.7.2.6, which the text requires with it, with a `MaxRequestSize` of at least 38,055 or 608,299) | pointer shapes up to 96 or 384 pixels, Fast-Path Large Pointer Update | [`crate::update::PointerUpdate`]; fast-path reassembly up to [`crate::fastpath::DEFAULT_MAX_REASSEMBLED`] |
/// | [`with_orders`](Self::with_orders) | the caller's Order set, plus Bitmap Cache Revision 2 and Glyph Cache sets | drawing orders (primary, secondary, alternate secondary) | [`crate::orders::OrderDecoder`] decodes every order type into [`crate::orders::Order`] |
///
/// Not advertised by any option: Frame Acknowledge (this crate does not send the acknowledgement),
/// Bitmap Codecs for `ClearCodec` and the planar codec (those are graphics-pipeline codecs,
/// negotiated by MS-RDPEGFX over the `drdynvc` channel, [`crate::egfx`], [`crate::clearcodec`]),
/// Desktop Composition, RAIL and Window List. `drdynvc` is a static channel named in the Client
/// Network Data, not a capability set, so no profile adds it.
///
/// # Drawing orders are not rendered
///
/// [`with_orders`](Self::with_orders) makes the server draw with orders. The crate decodes them
/// into typed values and nothing more: it holds no bitmap cache, glyph cache or brush state to
/// execute them. A consumer that turns orders on must expect an incomplete picture unless it
/// renders them itself. Orders are an explicit opt-in for that reason.
///
/// # Not verified against a server
///
/// Which of these a Windows server honours in practice is unverified. The specification text
/// read says what each set means; it does not say which options make a server choose fast-path
/// bitmap updates or `RemoteFX`. `docs/notes/session.md` ("Capability profiles") records that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityProfile {
    fast_path_output: bool,
    fast_path_input: bool,
    surface_commands: Option<u32>,
    codecs: Option<CodecSelection>,
    vc_chunk: Option<u32>,
    vc_compression: bool,
    large_pointer: Option<LargePointerSize>,
    orders: Option<crate::caps::Order>,
}

impl Default for CapabilityProfile {
    fn default() -> Self {
        Self::bitmap_only()
    }
}

impl CapabilityProfile {
    /// Bitmap updates only: [`default_capabilities`], unchanged. Fast-path output and input on, no
    /// orders, no surface commands, no codecs.
    #[must_use]
    pub fn bitmap_only() -> Self {
        Self {
            fast_path_output: true,
            fast_path_input: true,
            surface_commands: None,
            codecs: None,
            vc_chunk: None,
            vc_compression: false,
            large_pointer: None,
            orders: None,
        }
    }

    /// Set `FASTPATH_OUTPUT_SUPPORTED` in the General set (on in [`Self::bitmap_only`]). Turning
    /// it off while surface commands are on makes [`Self::build`] fail, because 2.2.7.2.9 requires
    /// the flag with them.
    #[must_use]
    pub fn with_fast_path_output(mut self, enabled: bool) -> Self {
        self.fast_path_output = enabled;
        self
    }

    /// Set `INPUT_FLAG_FASTPATH_INPUT2` in the Input set (on in [`Self::bitmap_only`]).
    #[must_use]
    pub fn with_fast_path_input(mut self, enabled: bool) -> Self {
        self.fast_path_input = enabled;
        self
    }

    /// Advertise Surface Commands with Set Surface Bits and Frame Marker
    /// ([`SURFCMDS_SETSURFACEBITS`] | [`SURFCMDS_FRAMEMARKER`]).
    #[must_use]
    pub fn with_surface_commands(mut self) -> Self {
        let flags = self.surface_commands.unwrap_or(0);
        self.surface_commands = Some(flags | SURFCMDS_SETSURFACEBITS | SURFCMDS_FRAMEMARKER);
        self
    }

    /// Also advertise Stream Surface Bits ([`SURFCMDS_STREAMSURFACEBITS`]); implies
    /// [`Self::with_surface_commands`].
    #[must_use]
    pub fn with_stream_surface_bits(mut self) -> Self {
        self = self.with_surface_commands();
        let flags = self.surface_commands.unwrap_or(0);
        self.surface_commands = Some(flags | SURFCMDS_STREAMSURFACEBITS);
        self
    }

    /// Advertise the Bitmap Codecs set with the chosen codecs; implies
    /// [`Self::with_surface_commands`]. Choosing no codec at all leaves the set out.
    #[must_use]
    pub fn with_bitmap_codecs(mut self, codecs: CodecSelection) -> Self {
        self = self.with_surface_commands();
        self.codecs = Some(codecs);
        self
    }

    /// Put `VCChunkSize` in the Virtual Channel set. The server ignores the client's value and
    /// the session sends chunks of `CHANNEL_CHUNK_LENGTH` regardless; [`Self::build`] fails
    /// unless the size is 1600 to 16256 (2.2.7.1.10).
    #[must_use]
    pub fn with_virtual_channel_chunk(mut self, size: u32) -> Self {
        self.vc_chunk = Some(size);
        self
    }

    /// Set `VCCAPS_COMPR_SC` in the Virtual Channel set (2.2.7.1.10): this client decompresses
    /// server-to-client static channel traffic. The compression level is the one the Client Info
    /// PDU advertises ([`Session::set_client_info`] with `INFO_COMPRESSION` and a type in
    /// `INFO_COMPRESSION_TYPE_MASK`); the session accepts a compressed chunk only when both are set.
    #[must_use]
    pub fn with_virtual_channel_compression(mut self) -> Self {
        self.vc_compression = true;
        self
    }

    /// Advertise large pointer shapes, with the Multifragment Update set the specification
    /// requires alongside.
    #[must_use]
    pub fn with_large_pointer(mut self, size: LargePointerSize) -> Self {
        self.large_pointer = Some(size);
        self
    }

    /// Opt in to drawing orders: `orders` replaces the Order set (see
    /// [`crate::caps::Order::supporting`]; [`crate::orders::OrderSupport::from_caps`] reads it
    /// back), and a Bitmap Cache Revision 2 set and a Glyph Cache set are added, because order
    /// support without caches is not sound. **The crate does not render orders**; see the type
    /// documentation.
    ///
    /// The cache sets carry the values of the MS-RDPBCGR 4.1.13 dump (three cells of 120, 120 and
    /// 2555 entries, the glyph caches and `GlyphSupportLevel` of the dump), with the cells not
    /// persistent and the waiting list flag only. A caller with a persistent bitmap cache hands
    /// its keys to [`Session::set_persistent_keys`], which changes those two in the Confirm
    /// Active.
    #[must_use]
    pub fn with_orders(mut self, orders: crate::caps::Order) -> Self {
        self.orders = Some(orders);
        self
    }

    /// The capability list for a `desktop_width` by `desktop_height` desktop.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `VCChunkSize` outside 1600 to 16256, surface commands without
    /// fast-path output, or an `NSCodec` level outside 1 to 7; [`Error::TooLong`] if an entry
    /// does not fit its field.
    pub fn build(
        &self,
        desktop_width: u16,
        desktop_height: u16,
    ) -> Result<Vec<CapabilitySet>, Error> {
        use crate::caps::{
            BitmapCodec, BitmapCodecs, LargePointer, MultifragmentUpdate, SurfaceCommands,
        };
        if self.surface_commands.is_some() && !self.fast_path_output {
            return Err(Error::Invalid("surface commands need fast-path output"));
        }
        let mut sets = default_capabilities(desktop_width, desktop_height);
        let mut extra = Vec::new();
        for set in &mut sets {
            match set {
                CapabilitySet::General(g) if !self.fast_path_output => {
                    g.extra_flags &= !FASTPATH_OUTPUT_SUPPORTED;
                }
                CapabilitySet::Input(i) if !self.fast_path_input => {
                    i.input_flags &= !INPUT_FLAG_FASTPATH_INPUT2;
                }
                CapabilitySet::VirtualChannel(v) => {
                    if let Some(size) = self.vc_chunk {
                        if !(VC_CHUNK_MIN..=VC_CHUNK_MAX).contains(&size) {
                            return Err(Error::Invalid("VCChunkSize"));
                        }
                        v.vc_chunk_size = Some(size);
                    }
                    if self.vc_compression {
                        v.flags |= VCCAPS_COMPR_SC;
                    }
                }
                CapabilitySet::Order(o) => {
                    if let Some(orders) = &self.orders {
                        *o = *orders;
                        extra.extend(order_cache_sets());
                    }
                }
                _ => {}
            }
        }
        // The extra sets follow the Order set, as in the dump.
        if let Some(at) = sets
            .iter()
            .position(|s| matches!(s, CapabilitySet::Order(_)))
        {
            for (k, set) in extra.into_iter().enumerate() {
                sets.insert(at + 1 + k, set);
            }
        }
        if let Some(size) = self.large_pointer {
            let (flags, max_request_size) = match size {
                LargePointerSize::Up96 => (0x0001, MAX_REQUEST_96),
                LargePointerSize::Up384 => (0x0003, MAX_REQUEST_384),
            };
            sets.push(CapabilitySet::MultifragmentUpdate(MultifragmentUpdate {
                max_request_size,
            }));
            sets.push(CapabilitySet::LargePointer(LargePointer { flags }));
        }
        if let Some(cmd_flags) = self.surface_commands {
            sets.push(CapabilitySet::SurfaceCommands(SurfaceCommands {
                cmd_flags,
            }));
        }
        if let Some(sel) = &self.codecs {
            let mut codecs = Vec::new();
            if let Some(ns) = &sel.nscodec {
                codecs.push(BitmapCodec::nscodec(ns)?);
            }
            if let Some(rfx) = &sel.remotefx {
                codecs.push(BitmapCodec::remotefx(crate::caps::CODEC_ID_REMOTEFX, rfx)?);
            }
            if !codecs.is_empty() {
                sets.push(CapabilitySet::BitmapCodecs(BitmapCodecs { codecs }));
            }
        }
        Ok(sets)
    }
}

/// The cache sets that go with drawing orders: Bitmap Cache Revision 2 with the cell sizes of the
/// MS-RDPBCGR 4.1.13 dump but not persistent, and the Glyph Cache set of that dump.
fn order_cache_sets() -> [CapabilitySet; 2] {
    use crate::caps::{
        ALLOW_CACHE_WAITING_LIST_FLAG, BitmapCacheRev2, CacheDefinition, CellCacheInfo, GlyphCache,
    };
    let cell = |num_entries| CellCacheInfo {
        num_entries,
        persistent: false,
    };
    let cache = |entries, max_cell_size| CacheDefinition {
        entries,
        max_cell_size,
    };
    [
        CapabilitySet::BitmapCacheRev2(BitmapCacheRev2 {
            cache_flags: ALLOW_CACHE_WAITING_LIST_FLAG,
            cells: alloc::vec![cell(120), cell(120), cell(2555)],
        }),
        CapabilitySet::GlyphCache(GlyphCache {
            glyph_cache: [
                cache(254, 4),
                cache(254, 4),
                cache(254, 8),
                cache(254, 8),
                cache(254, 16),
                cache(254, 32),
                cache(254, 64),
                cache(254, 128),
                cache(254, 256),
                cache(64, 2048),
            ],
            frag_cache: cache(256, 256),
            glyph_support_level: 3,
        }),
    ]
}

/// The bit that records a sent "flush and disable" error; 0 for the Bitmap Cache Error, which
/// disables nothing.
fn disable_bit(error: &ClientErrorPdu) -> u8 {
    match error {
        ClientErrorPdu::BitmapCache(_) => 0,
        ClientErrorPdu::OffscreenCache => 1,
        ClientErrorPdu::DrawNineGrid => 2,
        ClientErrorPdu::GdiPlus => 4,
    }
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
    /// [`Session::security_upgrade_done`]. Also the state from
    /// [`Session::set_direct_approach`] until that call, before any X.224 PDU.
    AwaitSecurityUpgrade,
    /// The server selected `PROTOCOL_HYBRID_EX` and the caller reported the `CredSSP` step done:
    /// the Early User Authorization Result PDU (four octets, no framing) is awaited before the
    /// Connect Initial goes out (MS-RDPBCGR 2.2.10.2, 5.4.2.1).
    AwaitEarlyUserAuthorization,
    /// The server selected `PROTOCOL_RDSTLS` and the caller reported the TLS step done: the
    /// session runs the [`crate::rdstls::Client`] over what [`Session::feed`] receives and
    /// [`Session::poll_transmit`] returns (the octets travel inside the TLS stream, with no TPKT
    /// framing), then sends the Connect Initial.
    AwaitRdstls,
    /// The server selected `PROTOCOL_RDSAAD` and the caller reported the TLS step done: the
    /// session runs the [`crate::rdsaad::Client`]. After [`Event::RdsAadServerNonce`] it waits for
    /// [`Session::provide_rds_aad_assertion`], then for the Authentication Result, then sends the
    /// Connect Initial.
    AwaitRdsaad,
    /// Connect Initial sent, waiting for the Connect Response.
    AwaitConnectResponse,
    /// Erect Domain and Attach User sent, waiting for the Attach User Confirm.
    AwaitAttachUserConfirm,
    /// Channel Join Requests go out one at a time; waiting for the confirm of the current one.
    JoiningChannels,
    /// Standard RDP Security is in force and every channel is joined, but the caller has not yet
    /// supplied the client random: call [`Session::provide_client_random`]. Received octets are
    /// held, not processed, until then, up to [`MAX_HELD_AWAITING_CLIENT_RANDOM`] octets (more fails
    /// the session with [`Error::TooLong`]).
    AwaitClientRandom,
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
    /// An MCS Disconnect Provider Ultimatum was sent ([`Session::disconnect`]) or received
    /// ([`Event::Disconnected`]): the connection is to be closed and the session takes no more
    /// input. Not an error.
    Disconnected,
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
    /// The Early User Authorization Result PDU arrived (`PROTOCOL_HYBRID_EX`). Anything but
    /// [`EarlyUserAuthorization::Success`] fails the session after this event is queued, and the
    /// caller drops the connection (3.2.5.10.2).
    EarlyUserAuthorization(EarlyUserAuthorization),
    /// The RDSTLS exchange ended with a success `ResultCode` (`PROTOCOL_RDSTLS`); the Connect
    /// Initial is queued.
    RdstlsAuthenticated,
    /// The server refused the RDSTLS credential with this `ResultCode`. The session fails after
    /// this event is queued and the caller drops the connection (5.4.5.3.1).
    RdstlsRejected(u32),
    /// The certificate the server presented in the TLS handshake is not the `TargetCertificate`
    /// of the Server Redirection Packet, so RDSTLS did not run (5.4.5.3.1: the client SHOULD NOT
    /// continue). The session fails after this event is queued; the caller drops the connection.
    RdstlsCertificateMismatch,
    /// The Server Nonce PDU of RDS AAD Auth arrived (`PROTOCOL_RDSAAD`). Build and sign the
    /// RDP Assertion over it ([`crate::rdsaad::AssertionInputs`]) and pass it to
    /// [`Session::provide_rds_aad_assertion`].
    RdsAadServerNonce(crate::rdsaad::ServerNonce),
    /// The RDS AAD Auth Authentication Result was `S_OK`; the Connect Initial is queued.
    RdsAadAuthenticated,
    /// The server refused the RDS AAD Auth request with this `HRESULT`. The session fails after
    /// this event is queued and the caller drops the connection.
    RdsAadRejected(u32),
    /// One chunk of a static virtual channel whose Channel PDU Header carried
    /// `CHANNEL_FLAG_SHOW_PROTOCOL`, with the header the endpoint must see (MS-RDPBCGR 3.1.5.2.2).
    /// Only emitted after [`Session::set_channel_headers`]. `header` has the compression bits and
    /// the compression type cleared, because `data` is the chunk after decompression; it precedes
    /// the [`Event::ChannelData`] of the message the chunk completes.
    ChannelChunk {
        /// The channel ID.
        channel_id: u16,
        /// The Channel PDU Header as received, minus the compression bits.
        header: ChannelPduHeader,
        /// The chunk's channel data, decompressed.
        data: Vec<u8>,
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
    /// The Server Security Data carried an X.509 certificate chain and the [`X509Trust`] policy
    /// accepted it; the key of its last certificate is the one the client random goes under.
    /// `summary` is the subject name of that certificate, printable and at most 256 characters
    /// (no raw certificate octets).
    ServerCertificate {
        /// The subject of the server's certificate, for display.
        summary: String,
    },
    /// Standard RDP Security needs the 32-octet client random: the session is in
    /// [`State::AwaitClientRandom`] until [`Session::provide_client_random`] is called.
    ClientRandomRequired,
    /// The Security Exchange PDU was queued and the session keys derived: from here on client
    /// PDUs are encrypted. `level` is the raw `encryptionLevel`.
    EncryptionEstablished {
        /// The selected encryption method.
        method: EncryptionMethod,
        /// The selected encryption level (1 low, 2 client compatible, 3 high).
        level: u32,
    },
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
    /// A Demand Active after a Deactivate All changed the desktop size of the Bitmap capability
    /// set (2.2.7.1.2): the frame buffer the caller keeps must be replaced by one of this size.
    /// Queued after [`Event::ServerCapabilities`] of the same Demand Active; the first
    /// activation of a session is not a resize. Nothing is sent in answer (3.2.5.3.1 asks for
    /// no reply to a changed size, as read here, unverified).
    DesktopResize {
        /// `desktopWidth`.
        width: u16,
        /// `desktopHeight`.
        height: u16,
        /// `preferredBitsPerPixel`.
        bits_per_pixel: u16,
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
    /// An Auto-Detect Request, from the MCS message channel. Always handed out; answered only when
    /// [`Session::set_autodetect_answers`] is on, otherwise see
    /// [`Session::send_autodetect_response`].
    AutoDetect(AutoDetectRequest),
    /// An Initiate Multitransport Request, from the MCS message channel. Not answered by the
    /// session.
    Multitransport(InitiateMultitransportRequest),
    /// A Shutdown Request Denied PDU: the server refused a [`Session::request_shutdown`]. The
    /// client may ask the user, and [`Session::disconnect`] if they choose to leave (3.2.5.4.2).
    ShutdownDenied,
    /// A Status Info PDU: progress while the server prepares the destination (2.2.5.2).
    StatusInfo(StatusInfo),
    /// The peer sent an MCS Disconnect Provider Ultimatum: an orderly end, not a fault. The
    /// connection is about to be closed by the sender and the session is [`State::Disconnected`].
    /// `reason` is `Some` only for `rn-provider-initiated` and `rn-user-requested`; a client
    /// MUST ignore any other (3.1.5.1.2).
    Disconnected {
        /// The reason, when it is one the specification lets a client act on.
        reason: Option<DisconnectReason>,
    },
    /// The Deactivate All PDU arrived; the session waits for a new Demand Active and repeats
    /// the capability exchange and finalization (MS-RDPBCGR 1.3.1.3).
    DeactivateAll,
    /// The connection is finalized.
    Active,
}

/// The client connection state machine.
#[allow(clippy::struct_excessive_bools)]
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
    /// The keys of the caller's persistent bitmap cache ([`Session::set_persistent_keys`]).
    persistent_keys: PersistentKeys,
    /// A Confirm Active went out, so a later one is part of a Deactivation-Reactivation
    /// Sequence, which sends no Persistent Key List (3.2.5.3.16).
    confirm_sent: bool,
    /// The Demand Active carried the Bitmap Cache Host Support set (2.2.7.2.1).
    server_bitmap_host_support: bool,
    /// The disabling error PDUs already sent ([`disable_bit`]).
    drawing_disabled: u8,
    fast_rx: FastReassembler,
    server_fastpath_input: bool,
    policy: SecurityPolicy,
    x509_trust: X509Trust,
    /// The validation failure of the last X.509 chain, if that is why the session failed.
    x509_failure: Option<ChainError>,
    /// The `encryptionMethods` flags of the Connect Initial's Client Security Data, when it decodes.
    offered_methods: Option<u32>,
    /// Whether the Connect Initial's Client Core Data set `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN`.
    client_skip_join: bool,
    /// Both sides set the skip flag: no Channel Join exchange (3.2.5.3.8).
    skip_channel_join: bool,
    /// Set by the Connect Response when Standard RDP Security is to run.
    server_sec: Option<ServerSecurity>,
    /// The raw `encryptionLevel`; zero when nothing is encrypted.
    level: u32,
    client_random: Option<ClientRandom>,
    /// Present from the Security Exchange on.
    sec: Option<SecurityContext>,
    /// What the salted MAC's `EncryptionCount` counts; applied when the context is created.
    count_mode: SaltedCountMode,
    /// A licensing PDU with `STATUS_VALID_CLIENT` was seen: no licensing PDU may follow.
    licensing_done: bool,
    /// [`Session::set_preconnection`] queued a pre-connection PDU.
    preconnection_set: bool,
    /// [`Session::set_direct_approach`].
    direct_approach: bool,
    /// The Direct Approach's Connection Request, held until the security upgrade is done. `Some`
    /// exactly while that upgrade is pending.
    held_request: Option<Vec<u8>>,
    /// [`Session::set_autodetect_answers`]: reply to RTT and bandwidth measure messages.
    autodetect_answers: bool,
    /// The caller's clock, milliseconds ([`Session::set_time_ms`]).
    now_ms: u64,
    /// The bandwidth measurement in progress, if any.
    bw: Option<BwMeasure>,
    /// Starts seen, for [`BwMeasure::generation`].
    bw_generation: u32,
    /// The Network Characteristics Sequence Number store (3.2.1.18).
    bw_sequence: Option<u16>,
    /// Tunnel datagrams answering a 0x0629 that came in on the main connection, for the lossy
    /// tunnel ([`Session::take_lossy_tunnel_datagrams`]).
    lossy_outbox: Vec<Vec<u8>>,
    /// Initiate Multitransport Requests not yet finished.
    transports: Vec<PendingTransport>,
    /// [`Session::set_multitransport_softsync`]: the caller's declaration, which wins over the
    /// flags of the two sides when set.
    softsync: Option<bool>,
    /// [`Session::set_multitransport_request`]: the `flags` of the `CS_MULTITRANSPORT` block to send.
    multitransport_request: Option<u32>,
    /// The Connect Initial carried `CS_MULTITRANSPORT`.
    multitransport_sent: bool,
    /// The `flags` of the server's `SC_MULTITRANSPORT` block, when the Connect Response had one.
    server_multitransport: Option<u32>,
    /// The last Network Characteristics Result values.
    net_chars: NetworkCharacteristics,
    /// [`Session::set_reconnect_network_characteristics`]: previously detected bandwidth (kbit/s)
    /// and round-trip time (ms) for the Network Characteristics Sync.
    reconnect_net: Option<(u32, u32)>,
    /// [`Session::set_reconnect_cookie`]: the server's auto-reconnect cookie (a secret; dropped when
    /// used or on failure).
    reconnect_cookie: Option<ArcScPrivatePacket>,
    /// The verifier derived at security commencement under Standard RDP Security, where the client
    /// random is known only until the Security Exchange is built.
    arc_verifier: Option<[u8; 16]>,
    /// [`Session::set_monitors`]: the `CS_MONITOR` (and `CS_MONITOR_EX`) blocks to send.
    monitor_request: Option<Vec<ClientBlock>>,
    /// [`Session::set_reconnect_session_id`]: the `CS_CLUSTER` block to send.
    cluster_request: Option<ClientBlock>,
    /// The `flags` octet of the server's RDP Negotiation Response; zero without one.
    server_neg_flags: u8,
    /// The Connect Initial carried the monitor blocks.
    monitor_blocks_sent: bool,
    /// The static channels the Connect Initial asks for, in order (`CS_NET`).
    channel_defs: Vec<ChannelDef>,
    /// A setter changed the channel list: the Connect Initial's `CS_NET` block is rewritten.
    channels_changed: bool,
    /// The largest chunk of data this end puts in one static channel PDU (3.1.5.2.1).
    send_chunk: usize,
    /// [`Session::set_raw_dvc`]: `drdynvc` messages are handed out whole as `Event::ChannelData`.
    raw_dvc: bool,
    /// [`Session::set_remote_programs`].
    rail: Option<RailRequest>,
    /// The Remote Programs capability set of the server's Demand Active, when it decoded.
    server_remote_programs: Option<RemoteProgramsCaps>,
    /// The Window List capability set of the server's Demand Active, when it decoded.
    server_window_list: Option<WindowListCaps>,
    /// The last server chunk that carried `CHANNEL_FLAG_SUSPEND` or `CHANNEL_FLAG_RESUME`.
    channels_suspended: bool,
    /// Static channel bulk compression ([`Session::set_channel_headers`],
    /// [`Session::set_rdp6_bit_order`], and what the server's Virtual Channel set allows).
    chan_bulk: ChannelBulk,
    /// The desktop size of the Bitmap capability set of the last Demand Active.
    desktop: Option<(u16, u16)>,
    /// The RDSTLS client, from [`Session::enable_rdstls`] until it ends.
    rdstls: Option<crate::rdstls::Client>,
    /// The DER certificate of the redirection packet's `TargetCertificate`
    /// ([`Session::set_rdstls_target_certificate`]).
    rdstls_target_cert: Option<Vec<u8>>,
    /// The DER certificate the caller's TLS layer saw ([`Session::set_peer_certificate`]).
    peer_cert: Option<Vec<u8>>,
    /// The RDS AAD Auth client, from [`Session::enable_rds_aad`] until it ends.
    rdsaad: Option<crate::rdsaad::Client>,
}

/// `Debug` shows the state and sizes, never a buffer: the queued packets can hold a Client Info
/// PDU in the clear (no encryption in force), and the pending Client Info holds the password.
impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("state", &self.state)
            .field("rx_octets", &self.rx.len())
            .field("tx_packets", &self.tx.len())
            .field("events", &self.events.len())
            .field("user_id", &self.user_id)
            .field("io_channel_id", &self.io_channel_id)
            .field("message_channel_id", &self.message_channel_id)
            .field("requested_protocols", &self.requested_protocols)
            .field("selected_protocol", &self.selected_protocol)
            .field("level", &self.level)
            .field("policy", &self.policy)
            .field(
                "client_info",
                &self.client_info.as_ref().map(|_| "<redacted>"),
            )
            .field("info_sent", &self.info_sent)
            .field("client_random", &self.client_random)
            .field("sec", &self.sec)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Start a session; the Connection Request is queued for [`Self::poll_transmit`].
    ///
    /// # Errors
    /// Errors of encoding the Connection Request.
    #[allow(clippy::too_many_lines)]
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
        let channel_defs: Vec<ChannelDef> = request
            .map(|r| {
                r.blocks
                    .into_iter()
                    .filter_map(|b| match b {
                        ClientBlock::Network(n) => Some(n.channels),
                        _ => None,
                    })
                    .flatten()
                    .collect()
            })
            .unwrap_or_default();
        let requested_channels: Vec<[u8; 8]> = channel_defs.iter().map(|c| c.name).collect();
        let offered_methods = ConferenceCreateRequest::decode(&config.connect_initial.user_data)
            .ok()
            .and_then(|r| {
                r.blocks.into_iter().find_map(|b| match b {
                    ClientBlock::Security(s) => Some(s.encryption_methods),
                    _ => None,
                })
            });
        let client_skip_join = ConferenceCreateRequest::decode(&config.connect_initial.user_data)
            .is_ok_and(|r| {
                r.blocks.iter().any(|b| match b {
                    ClientBlock::Core(c) => c
                        .optional
                        .early_capability_flags
                        .is_some_and(|f| f & RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN != 0),
                    _ => false,
                })
            });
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
            persistent_keys: PersistentKeys::default(),
            confirm_sent: false,
            server_bitmap_host_support: false,
            drawing_disabled: 0,
            fast_rx: FastReassembler::new(DEFAULT_MAX_REASSEMBLED),
            server_fastpath_input: false,
            policy: SecurityPolicy::default(),
            x509_trust: X509Trust::default(),
            x509_failure: None,
            offered_methods,
            client_skip_join,
            skip_channel_join: false,
            server_sec: None,
            level: 0,
            client_random: None,
            sec: None,
            count_mode: SaltedCountMode::Cumulative,
            licensing_done: false,
            preconnection_set: false,
            direct_approach: false,
            held_request: None,
            autodetect_answers: false,
            now_ms: 0,
            bw: None,
            bw_generation: 0,
            bw_sequence: None,
            lossy_outbox: Vec::new(),
            transports: Vec::new(),
            softsync: None,
            multitransport_request: None,
            multitransport_sent: false,
            server_multitransport: None,
            net_chars: NetworkCharacteristics::default(),
            reconnect_net: None,
            reconnect_cookie: None,
            arc_verifier: None,
            monitor_request: None,
            cluster_request: None,
            server_neg_flags: 0,
            monitor_blocks_sent: false,
            channel_defs,
            channels_changed: false,
            send_chunk: SEND_CHUNK,
            raw_dvc: false,
            rail: None,
            server_remote_programs: None,
            server_window_list: None,
            channels_suspended: false,
            chan_bulk: ChannelBulk::default(),
            desktop: None,
            rdstls: None,
            rdstls_target_cert: None,
            peer_cert: None,
            rdsaad: None,
        })
    }

    /// Send a pre-connection PDU (MS-RDPEPS 2.2.1) before the X.224 Connection Request.
    ///
    /// The PDU becomes the first item of [`Self::poll_transmit`], ahead of the Connection Request,
    /// and the two are **separate items**: the pre-connection PDU is not TPKT framed (its own
    /// `cbSize` is its length, see [`crate::preconnect`]) and is a distinct PDU from the X.224
    /// request, which is still one whole TPKT. A caller that writes the items to the stream in
    /// order, back to back, sends what the specification describes; a caller that must not split
    /// them may concatenate the first two items. Nothing is expected back for it: the first
    /// octets fed to the session are still the Connection Confirm. With
    /// [`Self::set_direct_approach`] (in either order) the PDU is the only item until the security
    /// upgrade is done.
    ///
    /// The Hyper-V form is `PreconnectionPdu::hyperv(guid, enhanced_mode)`; the GUID reaches the
    /// wire only in the encoded item, never in `Debug` output or an error.
    ///
    /// # Errors
    /// [`Error::Invalid`] if a pre-connection PDU was already set, or once anything has been
    /// drained with [`Self::poll_transmit`] or the Connection Confirm has been processed; the
    /// encode errors of [`crate::preconnect::PreconnectionPdu::encode`].
    pub fn set_preconnection(&mut self, pdu: &PreconnectionPdu) -> Result<(), Error> {
        if self.preconnection_set {
            return Err(Error::Invalid("pre-connection PDU already set"));
        }
        // The Connection Request is queued, or held by the Direct Approach.
        let queued = usize::from(self.held_request.is_none());
        if !self.confirm_pending() || self.tx.len() != queued {
            return Err(Error::Invalid(
                "pre-connection PDU must precede the Connection Request",
            ));
        }
        self.tx.push_front(pdu.encode()?);
        self.preconnection_set = true;
        Ok(())
    }

    /// Use the Direct Approach (MS-RDPBCGR 5.4.2.2) instead of the Negotiation-Based one: `CredSSP`
    /// starts at once and the whole connection sequence, X.224 included, runs inside it.
    ///
    /// The Connection Request is taken back from the transmit queue and the session moves to
    /// [`State::AwaitSecurityUpgrade`]. The caller then
    ///
    /// 1. writes what [`Self::poll_transmit`] returns in the clear: the pre-connection PDU of
    ///    [`Self::set_preconnection`], or nothing;
    /// 2. runs the TLS handshake and the whole `CredSSP` exchange, as after a negotiated
    ///    `PROTOCOL_HYBRID`;
    /// 3. calls [`Self::security_upgrade_done`], which queues the Connection Request, and from then
    ///    on writes and reads everything through the TLS stream.
    ///
    /// The Connection Request carries `PROTOCOL_HYBRID` (added when the `Config` did not ask for
    /// it) and the Connection Confirm must select exactly that, whatever
    /// [`SecurityPolicy::require_requested_protocol`] says: a confirm with another protocol or no
    /// negotiation data fails the session. No Early User Authorization Result is read (5.4.2.2: the
    /// PDU is not supported here), and the Connect Initial follows the confirm with no second
    /// upgrade. [`Event::ConnectionConfirmed`] arrives after the upgrade, not before it.
    ///
    /// # Errors
    /// [`Error::Invalid`] if already set; once anything was drained or fed; if the request asks
    /// for `PROTOCOL_HYBRID_EX`, `PROTOCOL_RDSTLS` or `PROTOCOL_RDSAAD`; encoding errors of the
    /// request.
    pub fn set_direct_approach(&mut self) -> Result<(), Error> {
        if self.direct_approach {
            return Err(Error::Invalid("Direct Approach already set"));
        }
        if self.state != State::AwaitConnectionConfirm
            || !self.rx.is_empty()
            || self.tx.len() != 1 + usize::from(self.preconnection_set)
        {
            return Err(Error::Invalid(
                "Direct Approach must be set before anything is sent or received",
            ));
        }
        if self.requested_protocols & (PROTOCOL_HYBRID_EX | PROTOCOL_RDSTLS | PROTOCOL_RDSAAD) != 0
        {
            return Err(Error::Invalid("the Direct Approach uses CredSSP only"));
        }
        self.request_protocol(PROTOCOL_HYBRID)?;
        self.held_request = self.tx.pop_back();
        self.direct_approach = true;
        self.state = State::AwaitSecurityUpgrade;
        Ok(())
    }

    /// No Connection Confirm was processed yet, by either approach.
    fn confirm_pending(&self) -> bool {
        self.state == State::AwaitConnectionConfirm || self.held_request.is_some()
    }

    /// Set the [`SecurityPolicy`]. Takes effect at the Connect Response, so call it before
    /// feeding octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Connection Confirm has been processed.
    pub fn set_security_policy(&mut self, policy: SecurityPolicy) -> Result<(), Error> {
        if !self.confirm_pending() {
            return Err(Error::Invalid("security policy set after the negotiation"));
        }
        self.policy = policy;
        Ok(())
    }

    /// Set the [`X509Trust`] that decides about a server certificate of the X.509 form. The
    /// default refuses. Takes effect at the Connect Response, so call it before feeding octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Connection Confirm has been processed.
    pub fn set_x509_trust(&mut self, trust: X509Trust) -> Result<(), Error> {
        if !self.confirm_pending() {
            return Err(Error::Invalid("X.509 trust set after the negotiation"));
        }
        self.x509_trust = trust;
        Ok(())
    }

    /// Why the last X.509 certificate chain failed validation, with the position of the
    /// certificate: the detail behind the static [`Error`] the session failed with. It holds no
    /// certificate content.
    #[must_use]
    pub fn x509_failure(&self) -> Option<ChainError> {
        self.x509_failure
    }

    /// Supply the 32-octet client random (MS-RDPBCGR 5.3.4) for Standard RDP Security. The
    /// session holds no random number generator: the caller fills the array from a
    /// cryptographically secure source, a fresh value per connection. It may be called at any time
    /// before the Security Exchange is due; when the session is already waiting for it
    /// ([`State::AwaitClientRandom`]) the Security Exchange and the Client Info go out at once and
    /// held input is processed. The session's copy is overwritten once the keys are derived. The
    /// array is passed by value, so the caller's own copy is not touched and is the caller's to wipe;
    /// [`Self::provide_client_random_wiping`] zeroes it. The value must be smaller than the server's
    /// RSA modulus (a random 256-bit value always is for the 512-bit and larger moduli accepted
    /// here), else the session fails.
    ///
    /// # Errors
    /// [`Error::Invalid`] after a failure, when a random was already supplied or used, or when
    /// the channels are joined and no Standard RDP Security is in force.
    pub fn provide_client_random(&mut self, random: [u8; 32]) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Invalid("session failed"));
        }
        if self.client_random.is_some() || self.sec.is_some() {
            return Err(Error::Invalid("client random already provided"));
        }
        if matches!(
            self.state,
            State::AwaitDemandActive | State::Finalizing | State::Active
        ) {
            return Err(Error::Invalid("no Standard RDP Security in force"));
        }
        self.client_random = Some(ClientRandom(random));
        if self.state == State::AwaitClientRandom {
            if let Err(e) = self.commence_security() {
                return self.fail(e);
            }
            return self.pump();
        }
        Ok(())
    }

    /// [`Self::provide_client_random`] for a caller that holds the random in an array it wants
    /// wiped: the array is copied into the session and then overwritten with zeroes, whether or not
    /// the call succeeds.
    ///
    /// # Errors
    /// As [`Self::provide_client_random`].
    pub fn provide_client_random_wiping(&mut self, random: &mut [u8; 32]) -> Result<(), Error> {
        let copy = *random;
        random.fill(0);
        core::hint::black_box(&*random);
        self.provide_client_random(copy)
    }

    /// Choose what the `EncryptionCount` of the salted MAC counts (see [`SaltedCountMode`]); the
    /// default is [`SaltedCountMode::Cumulative`]. It is applied to the security context when that
    /// is created and at once when it already exists. Only a real server settles which mode is
    /// right, which is why the default is unchanged (`docs/notes/security.md`).
    pub fn set_salted_count_mode(&mut self, mode: SaltedCountMode) {
        self.count_mode = mode;
        if let Some(ctx) = self.sec.as_mut() {
            ctx.set_salted_count_mode(mode);
        }
    }

    /// Whether Standard RDP Security is in force: the Security Exchange was sent and client PDUs
    /// are being encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.sec.is_some()
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The next packet to send (one whole TPKT or fast-path PDU), if any.
    ///
    /// One exception: when [`Self::set_preconnection`] was called, the first item is the
    /// pre-connection PDU, which is not TPKT framed, and the X.224 Connection Request is the
    /// second item.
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
        self.chan_bulk.max_type = info.compression_type();
        self.client_info = Some(info);
        Ok(())
    }

    /// Tell the session that the TLS or `CredSSP` step the server selected is done; the
    /// Connect Initial is queued. When the server selected `PROTOCOL_HYBRID_EX` the Connect
    /// Initial waits instead: the session moves to [`State::AwaitEarlyUserAuthorization`] and
    /// sends it after an Early User Authorization Result of success (2.2.10.2, 5.4.2.1). With
    /// `PROTOCOL_RDSTLS` or `PROTOCOL_RDSAAD` selected it moves to [`State::AwaitRdstls`] or
    /// [`State::AwaitRdsaad`] ([`Self::enable_rdstls`], [`Self::enable_rds_aad`]) and sends the
    /// Connect Initial when that exchange succeeds. With [`Self::set_direct_approach`] it queues
    /// the Connection Request instead and moves to [`State::AwaitConnectionConfirm`].
    ///
    /// # Errors
    /// [`Error::Invalid`] in any other state, and in the Direct Approach while the pre-connection
    /// PDU has not been drained (it goes in the clear, ahead of TLS).
    pub fn security_upgrade_done(&mut self) -> Result<(), Error> {
        if self.state != State::AwaitSecurityUpgrade {
            return Err(Error::Invalid("no security upgrade pending"));
        }
        if self.held_request.is_some() {
            if !self.tx.is_empty() {
                return Err(Error::Invalid("pre-connection PDU not yet sent"));
            }
            self.tx.extend(self.held_request.take());
            self.state = State::AwaitConnectionConfirm;
            return Ok(());
        }
        if self.selected_protocol == PROTOCOL_HYBRID_EX {
            self.state = State::AwaitEarlyUserAuthorization;
            return Ok(());
        }
        if self.selected_protocol == PROTOCOL_RDSTLS {
            if self.rdstls.is_none() {
                return Err(Error::Invalid("RDSTLS credential not set"));
            }
            // 5.4.5.3.1: the certificate the server presents MUST be the TargetCertificate of the
            // redirection packet, else the client SHOULD NOT continue. Nothing is sent first.
            if let Some(target) = &self.rdstls_target_cert {
                let why = match &self.peer_cert {
                    None => Some(RDSTLS_PEER_CERTIFICATE_MISSING),
                    Some(peer) if peer != target => Some(RDSTLS_CERTIFICATE_MISMATCH),
                    Some(_) => None,
                };
                if let Some(why) = why {
                    self.events.push_back(Event::RdstlsCertificateMismatch);
                    return self.fail(Error::Invalid(why));
                }
            }
            self.state = State::AwaitRdstls;
            return Ok(());
        }
        if self.selected_protocol == PROTOCOL_RDSAAD {
            if self.rdsaad.is_none() {
                return Err(Error::Invalid("RDS AAD Auth not enabled"));
            }
            self.state = State::AwaitRdsaad;
            return Ok(());
        }
        self.send_connect_initial()
    }

    /// Select `PROTOCOL_RDSTLS` and keep `credential` for the RDSTLS exchange (MS-RDPBCGR 5.4.5.3,
    /// [`crate::rdstls`]). Before the Connection Request is sent the protocol is added to the
    /// `requestedProtocols` of its `RDP_NEG_REQ` (created, with no flags, when the request had none)
    /// and the request is encoded again; after that the protocol must already have been requested.
    ///
    /// When the server selects it, the flow is the one of `CredSSP`: the caller runs the TLS
    /// handshake and hands the certificate the server presented to
    /// [`Self::set_peer_certificate`] (with the redirection packet's `TargetCertificate` in
    /// [`Self::set_rdstls_target_certificate`], 5.4.5.3.1 compares the two), then calls
    /// [`Self::security_upgrade_done`]. The session then
    /// runs the [`crate::rdstls::Client`] ([`State::AwaitRdstls`]): the octets of
    /// [`Self::poll_transmit`] go into the TLS stream as they are (no TPKT) and the decrypted
    /// octets the server sends go to [`Self::feed`]. [`Event::RdstlsAuthenticated`] and the
    /// Connect Initial follow a success `ResultCode`; a refusal is [`Event::RdstlsRejected`] and
    /// fails the session.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the Connection Request is out and did not carry the protocol, or in
    /// a state after [`State::AwaitSecurityUpgrade`]; encoding errors of the request.
    pub fn enable_rdstls(&mut self, credential: crate::rdstls::Credential) -> Result<(), Error> {
        self.request_protocol(PROTOCOL_RDSTLS)?;
        self.rdstls = Some(crate::rdstls::Client::new(credential));
        Ok(())
    }

    /// Give the session the `TargetCertificate` field of the Server Redirection Packet
    /// ([`ServerRedirectionPacket::target_certificate`]): the octets as they arrived, Unicode
    /// text of a Base64 Target Certificate Container (MS-RDPBCGR 2.2.13.1, 2.2.13.1.2). The X.509
    /// certificate in it (the element of type 32 and encoding 1, other elements ignored) is kept
    /// and, with [`Self::enable_rdstls`], compared in [`Self::security_upgrade_done`] with the
    /// certificate [`Self::set_peer_certificate`] supplied: a mismatch, or no peer certificate,
    /// fails the session with [`Event::RdstlsCertificateMismatch`] before the RDSTLS client runs
    /// (5.4.5.3.1). Without a target certificate nothing is compared (the redirection packet
    /// had none); the caller's TLS layer then validates the certificate on its own terms.
    ///
    /// # Errors
    /// [`Error::Invalid`] for text that is not Unicode Base64 of a container with a DER
    /// certificate, or one above [`MAX_CERTIFICATE_DER`]; in a state after
    /// [`State::AwaitSecurityUpgrade`].
    pub fn set_rdstls_target_certificate(
        &mut self,
        target_certificate: &[u8],
    ) -> Result<(), Error> {
        self.certificate_state()?;
        let text = crate::redirect::decode_unicode_string(target_certificate)?;
        let container = base64_decode(&text)?;
        let elements = crate::redirect::decode_certificate_container(&container)?;
        let der = crate::redirect::certificate_der(&elements).ok_or(Error::Invalid(
            "TargetCertificate container without a DER certificate",
        ))?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_DER {
            return Err(Error::Invalid("TargetCertificate size"));
        }
        self.rdstls_target_cert = Some(der.to_vec());
        Ok(())
    }

    /// Give the session the DER of the certificate the server presented in the TLS handshake,
    /// which the caller's TLS layer saw and the session never does. Call it before
    /// [`Self::security_upgrade_done`]; it is only used by the RDSTLS comparison
    /// ([`Self::set_rdstls_target_certificate`]).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty certificate or one above [`MAX_CERTIFICATE_DER`], or in a
    /// state after [`State::AwaitSecurityUpgrade`].
    pub fn set_peer_certificate(&mut self, der: &[u8]) -> Result<(), Error> {
        self.certificate_state()?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_DER {
            return Err(Error::Invalid("peer certificate size"));
        }
        self.peer_cert = Some(der.to_vec());
        Ok(())
    }

    fn certificate_state(&self) -> Result<(), Error> {
        if matches!(
            self.state,
            State::AwaitConnectionConfirm | State::AwaitSecurityUpgrade
        ) {
            Ok(())
        } else {
            Err(Error::Invalid("security protocol selection is over"))
        }
    }

    /// Select `PROTOCOL_RDSAAD` (MS-RDPBCGR 5.4.5.4.1, [`crate::rdsaad`]); the request is edited
    /// as for [`Self::enable_rdstls`]. The Azure AD token and nonce acquisition and the signing are
    /// the caller's and come before the TLS handshake. After [`Self::security_upgrade_done`] the
    /// session runs the [`crate::rdsaad::Client`] ([`State::AwaitRdsaad`]): it reports the server's
    /// nonce ([`Event::RdsAadServerNonce`]), the caller answers with
    /// [`Self::provide_rds_aad_assertion`], and the Authentication Result decides
    /// ([`Event::RdsAadAuthenticated`] and the Connect Initial, or [`Event::RdsAadRejected`] and a
    /// failed session).
    ///
    /// # Errors
    /// As [`Self::enable_rdstls`].
    pub fn enable_rds_aad(&mut self) -> Result<(), Error> {
        self.request_protocol(PROTOCOL_RDSAAD)?;
        self.rdsaad = Some(crate::rdsaad::Client::new());
        Ok(())
    }

    /// Queue the RDS AAD Auth Authentication Request carrying `assertion` (the octets go into the
    /// TLS stream as they are).
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the session is in [`State::AwaitRdsaad`] and has reported the
    /// server's nonce.
    pub fn provide_rds_aad_assertion(
        &mut self,
        assertion: &crate::rdsaad::Assertion,
    ) -> Result<(), Error> {
        if self.state != State::AwaitRdsaad {
            return Err(Error::Invalid("no RDS AAD Auth exchange pending"));
        }
        let bytes = self
            .rdsaad
            .as_mut()
            .ok_or(Error::Invalid("no RDS AAD Auth exchange pending"))?
            .send_assertion(assertion)?;
        self.tx.push_back(bytes);
        Ok(())
    }

    /// Add `bit` to the `requestedProtocols` of the Connection Request while it is still queued.
    fn request_protocol(&mut self, bit: u32) -> Result<(), Error> {
        if !matches!(
            self.state,
            State::AwaitConnectionConfirm | State::AwaitSecurityUpgrade
        ) {
            return Err(Error::Invalid("security protocol selection is over"));
        }
        if self.requested_protocols & bit != 0 {
            return Ok(());
        }
        if self.direct_approach {
            return Err(Error::Invalid("the Direct Approach uses CredSSP only"));
        }
        if self.state != State::AwaitConnectionConfirm || self.tx.is_empty() {
            return Err(Error::Invalid("Connection Request already sent"));
        }
        let mut request = self.config.connection_request.clone();
        let mut neg = request.neg_req.unwrap_or(NegReq {
            flags: 0,
            requested_protocols: PROTOCOL_RDP,
        });
        neg.requested_protocols |= bit;
        request.neg_req = Some(neg);
        let encoded = request.encode()?;
        // The Connection Request is the last queued item (a pre-connection PDU goes before it).
        if let Some(last) = self.tx.back_mut() {
            *last = encoded;
        }
        self.config.connection_request = request;
        self.requested_protocols |= bit;
        Ok(())
    }

    /// Hand the static channel Channel PDU Header to the caller when a received chunk sets
    /// `CHANNEL_FLAG_SHOW_PROTOCOL` ([`Event::ChannelChunk`]). The specification says the
    /// header MUST be dispatched to the endpoint (3.1.5.2.2, 3.1.5.2.2.1); the default is off so
    /// that a caller that only wants the reassembled message sees the [`Event::ChannelData`] it
    /// always did.
    pub fn set_channel_headers(&mut self, on: bool) {
        self.chan_bulk.headers = on;
    }

    /// Name the bit packing of the RDP 6.0 bulk compression stream ([`Rdp6BitOrder`]); the
    /// specification does not settle it (`docs/notes/bulk.md`). Without a choice a chunk compressed
    /// with `PACKET_COMPR_TYPE_RDP6` is [`Error::Unsupported`].
    pub fn set_rdp6_bit_order(&mut self, order: Rdp6BitOrder) {
        self.chan_bulk.rdp6_order = Some(order);
    }

    /// Queue a Shutdown Request PDU (a Share Data Header with no body, `PDUTYPE2_SHUTDOWN_REQUEST`)
    /// on the I/O channel: the first step of the user-initiated client disconnection (1.3.1.4.1).
    /// The server answers with a Shutdown Request Denied PDU ([`Event::ShutdownDenied`]) or an
    /// MCS Disconnect Provider Ultimatum ([`Event::Disconnected`]). It is never compressed
    /// (3.2.5.4.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the session is [`State::Active`].
    pub fn request_shutdown(&mut self) -> Result<(), Error> {
        if self.state != State::Active {
            return Err(Error::Invalid(
                "shutdown request before the session is active",
            ));
        }
        self.queue_data_pdu(DataBody::Other {
            pdu_type2: PDUTYPE2_SHUTDOWN_REQUEST,
            data: Vec::new(),
        })
    }

    /// Queue an MCS Disconnect Provider Ultimatum with `rn-user-requested`, the only reason a
    /// client sets for a user-initiated disconnection (3.1.5.1.1), and enter
    /// [`State::Disconnected`]. The caller sends the packet and then MUST close the connection.
    /// Nothing queued before it is dropped, and nothing is encrypted by the session: with
    /// Standard RDP Security the PDU is a bare MCS PDU, with Enhanced RDP Security the external
    /// protocol encrypts it.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the MCS connection exists (before the Attach User Confirm is
    /// awaited) or once the session has failed or disconnected.
    pub fn disconnect(&mut self) -> Result<(), Error> {
        if !matches!(
            self.state,
            State::AwaitAttachUserConfirm
                | State::JoiningChannels
                | State::AwaitClientRandom
                | State::AwaitDemandActive
                | State::Finalizing
                | State::Active
        ) {
            return Err(Error::Invalid("no MCS connection to disconnect"));
        }
        self.tx.push_back(
            McsPdu::DisconnectProviderUltimatum {
                reason: DisconnectReason::UserRequested,
            }
            .to_packet()?,
        );
        self.state = State::Disconnected;
        self.rx.clear();
        Ok(())
    }

    /// Answer the server's network characteristics detection (MS-RDPBCGR 3.2.5.14) instead of only
    /// reporting it as [`Event::AutoDetect`]: an RTT Measure Request is answered at once with an
    /// RTT Measure Response, and a Bandwidth Measure Start, the bytes that follow and the
    /// Bandwidth Measure Stop are measured and answered with Bandwidth Measure Results. Off by
    /// default. The session has no timer: the caller supplies the time with [`Self::set_time_ms`]
    /// before each [`Self::feed`], and the measured `timeDelta` is the difference of the clock
    /// between the Start and Stop messages.
    pub fn set_autodetect_answers(&mut self, on: bool) {
        self.autodetect_answers = on;
    }

    /// Set the caller's clock, in milliseconds on any monotonic scale, for the bandwidth
    /// measurement of [`Self::set_autodetect_answers`]. A clock that is never advanced measures a
    /// `timeDelta` of zero.
    pub fn set_time_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// The round-trip times and bandwidth of the last Network Characteristics Result messages the
    /// server sent (2.2.14.1.5).
    #[must_use]
    pub fn network_characteristics(&self) -> NetworkCharacteristics {
        self.net_chars
    }

    /// Supply previously detected network characteristics (bandwidth in kilobits per second,
    /// round-trip time in milliseconds), normally the values of an earlier connection taken from
    /// [`Self::network_characteristics`], so that connect-time detection is short-circuited in the
    /// case of an auto-reconnect (MS-RDPBCGR 3.2.5.14, 2.2.14.2.3, 1.3.1.5). With these set and
    /// [`Self::set_autodetect_answers`] on, a connect-time Bandwidth Measure Start (`requestType`
    /// 0x1014) is answered with a Network Characteristics Sync and no measurement is started.
    /// The session reads no clock and keeps nothing between connections: the caller stores and
    /// supplies the values.
    pub fn set_reconnect_network_characteristics(&mut self, bandwidth_kbps: u32, rtt_ms: u32) {
        self.reconnect_net = Some((bandwidth_kbps, rtt_ms));
    }

    /// Request a multi-monitor desktop: the Connect Initial then carries `CS_MONITOR` and, when
    /// `attributes` is given, `CS_MONITOR_EX` (MS-RDPBCGR 2.2.1.3.6, 2.2.1.3.10), replacing any
    /// such block already in the caller's Conference Create Request. Both are Extended Client
    /// Data Blocks that MUST NOT be sent to a server that did not set
    /// `EXTENDED_CLIENT_DATA_SUPPORTED` in its RDP Negotiation Response (2.2.1.2.1), so they are
    /// left out when it did not; [`Self::monitor_blocks_sent`] tells which happened. The
    /// `desktopWidth` and `desktopHeight` of the Core Data are not changed.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the Connect Initial was queued, or for a layout that
    /// [`crate::gcc::monitor_blocks`] refuses (monitor count, primary monitor, virtual desktop
    /// size, attribute count).
    pub fn set_monitors(
        &mut self,
        monitors: &[MonitorDef],
        attributes: Option<&[MonitorAttributes]>,
    ) -> Result<(), Error> {
        self.check_before_connect_initial()?;
        self.monitor_request = Some(monitor_blocks(monitors, attributes)?);
        Ok(())
    }

    /// Ask to be connected to the existing session `session_id`: the Connect Initial carries a
    /// `CS_CLUSTER` block with `REDIRECTION_SUPPORTED`, the version mask `redirection_version` (0
    /// to 5) and `REDIRECTED_SESSIONID_FIELD_VALID` (MS-RDPBCGR 2.2.1.3.5). The block is a basic
    /// client data block, so it is not gated on `EXTENDED_CLIENT_DATA_SUPPORTED`.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the Connect Initial was queued or for a version above 5.
    pub fn set_reconnect_session_id(
        &mut self,
        session_id: u32,
        redirection_version: u8,
        smartcard: bool,
    ) -> Result<(), Error> {
        self.check_before_connect_initial()?;
        self.cluster_request = Some(cluster_reconnect_block(
            session_id,
            redirection_version,
            smartcard,
        )?);
        Ok(())
    }

    /// Reconnect with the auto-reconnect cookie the server gave in a Save Session Info PDU
    /// ([`Event::SessionInfo`], `SaveSessionInfo::Extended`): the Client Info PDU then carries a
    /// Client Auto-Reconnect Packet (2.2.4.3) whose `SecurityVerifier` is `HMAC-MD5(ArcRandomBits,
    /// ClientRandom)` (5.5), the client random being 32 zero octets under Enhanced RDP Security and
    /// the random of [`Self::provide_client_random`] under Standard RDP Security. The cookie is
    /// consumed by the Client Info and wiped from the session on failure. The credentials of
    /// [`Self::set_client_info`] are still sent as given; whether the server accepts empty ones is
    /// the server's rule (`docs/notes/live-reconnect.md`). The Connect Initial is not touched: the
    /// caller may add [`Self::set_reconnect_session_id`] as well.
    ///
    /// # Errors
    /// [`Error::Invalid`] once the channels are joined or after a failure.
    pub fn set_reconnect_cookie(&mut self, cookie: ArcScPrivatePacket) -> Result<(), Error> {
        if matches!(
            self.state,
            State::AwaitDemandActive | State::Finalizing | State::Active | State::Failed
        ) {
            return Err(Error::Invalid("channels already joined"));
        }
        self.reconnect_cookie = Some(cookie);
        Ok(())
    }

    /// Whether the Connect Initial carried the blocks of [`Self::set_monitors`]; `false` before
    /// it is sent and when the server did not advertise Extended Client Data Blocks.
    #[must_use]
    pub fn monitor_blocks_sent(&self) -> bool {
        self.monitor_blocks_sent
    }

    /// Request the static virtual channels `channels` (name and `CHANNEL_DEF` option flags) in the
    /// Client Network Data of the Connect Initial, replacing the `CS_NET` block of the caller's
    /// Conference Create Request (MS-RDPBCGR 2.2.1.3.4, 2.2.1.3.4.1). The server answers with one
    /// MCS channel id per channel in the same order (2.2.1.4.4); the session joins them and
    /// [`Self::static_channel_id`] and [`Self::static_channels`] name them.
    ///
    /// A name is one to seven printable ASCII characters without a space, and at most 31 channels
    /// may be requested (the `channelCount` limit). Names are sent as given and
    /// compared without regard to ASCII case. The `rail` channel is
    /// added by [`Self::set_remote_programs`] and need not be listed. `CHANNEL_OPTION_COMPRESS` is
    /// refused ([`Error::Unsupported`]): the session does not compress. The priority options
    /// (`CHANNEL_OPTION_PRI_*`) select the MCS `dataPriority` of what [`Self::send_channel`] sends
    /// on the channel; with none set it is `high`, as it always was.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the Connect Initial was queued, for a Conference Create Request
    /// that does not decode, a bad or repeated name or more than 31 channels;
    /// [`Error::Unsupported`] for `CHANNEL_OPTION_COMPRESS`.
    pub fn set_static_channels(&mut self, channels: &[(&str, u32)]) -> Result<(), Error> {
        self.check_before_connect_initial()?;
        if !self.request_known {
            return Err(Error::Invalid("Conference Create Request does not decode"));
        }
        if channels.len() > MAX_STATIC_CHANNELS {
            return Err(Error::Invalid("more than 31 static channels"));
        }
        let mut defs: Vec<ChannelDef> = Vec::with_capacity(channels.len());
        for (name, options) in channels {
            let def = channel_def(name, *options)?;
            if defs.iter().any(|d| d.name.eq_ignore_ascii_case(&def.name)) {
                return Err(Error::Invalid("static channel requested twice"));
            }
            defs.push(def);
        }
        self.channel_defs = defs;
        self.channels_changed = true;
        self.requested_channels = self.channel_defs.iter().map(|c| c.name).collect();
        Ok(())
    }

    /// Ask for Remote Programs (MS-RDPERP): the Connect Initial gets a `RAIL` static channel (if
    /// the channel list has none), the Client Info PDU carries `INFO_RAIL` (and
    /// `INFO_HIDEF_RAIL_SUPPORTED` when `hidef`, 3.2.5.1.3 and 3.2.5.1.5 of MS-RDPERP), and the
    /// Confirm Active carries the Remote Programs and Window List capability sets (2.2.1.1.1 and
    /// 2.2.1.1.2). The Window List set is confirmed as `WindowListCaps::confirm` computes it from
    /// the server's (the icon cache sizes never above the server's); the sets are sent whether or
    /// not the server advertised them. The server's sets are kept
    /// ([`Self::server_remote_programs`], [`Self::server_window_list`]) for the
    /// [`crate::rail::Policy`] of the client machine.
    ///
    /// The flags need a Client Info PDU the session sends itself ([`Self::set_client_info`]);
    /// a caller that builds its own sets `INFO_RAIL` there.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the Connect Initial was queued, for a Conference Create Request that
    /// does not decode, or for sets [`crate::rail`] refuses to encode.
    pub fn set_remote_programs(
        &mut self,
        caps: RemoteProgramsCaps,
        window: WindowListCaps,
        hidef: bool,
    ) -> Result<(), Error> {
        self.check_before_connect_initial()?;
        if !self.request_known {
            return Err(Error::Invalid("Conference Create Request does not decode"));
        }
        caps.encode()?;
        window.encode()?;
        self.rail = Some(RailRequest {
            caps,
            window,
            hidef,
        });
        Ok(())
    }

    /// Make the channel list final before the Connect Initial is sent: the `RAIL` channel is
    /// appended when [`Self::set_remote_programs`] was called and the list has none.
    fn finalize_channels(&mut self) -> Result<(), Error> {
        if self.rail.is_some()
            && !self
                .channel_defs
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&RAIL_NAME))
        {
            if self.channel_defs.len() >= MAX_STATIC_CHANNELS {
                return Err(Error::TooLong("static channels"));
            }
            self.channel_defs.push(ChannelDef {
                name: RAIL_NAME,
                options: RAIL_CHANNEL_OPTIONS,
            });
            self.channels_changed = true;
        }
        self.requested_channels = self.channel_defs.iter().map(|c| c.name).collect();
        Ok(())
    }

    /// The Remote Programs capability set of the server's Demand Active, once seen and when it
    /// decodes (MS-RDPERP 2.2.1.1.1). Its `rail_support_level` is the `server_rail_level` of
    /// [`crate::rail::Policy`].
    #[must_use]
    pub fn server_remote_programs(&self) -> Option<RemoteProgramsCaps> {
        self.server_remote_programs
    }

    /// The Window List capability set of the server's Demand Active, once seen and when it
    /// decodes (MS-RDPERP 2.2.1.1.2).
    #[must_use]
    pub fn server_window_list(&self) -> Option<WindowListCaps> {
        self.server_window_list
    }

    /// Hand `drdynvc` messages out whole as [`Event::ChannelData`] instead of decoding them into
    /// [`Event::Dvc`] and [`Event::DvcMessage`]: for a caller that attaches a
    /// [`crate::dvc_manager::DvcManager`] (see [`crate::channel_host`]), which does its own
    /// decoding and reassembly. Send with [`Self::send_channel`] then. Off by default.
    pub fn set_raw_dvc(&mut self, on: bool) {
        self.raw_dvc = on;
    }

    /// The MCS channel id the server assigned to the static channel `name`, once the Connect
    /// Response was read; `None` for a name that was not requested.
    #[must_use]
    pub fn static_channel_id(&self, name: &str) -> Option<u16> {
        let padded = padded_name(name)?;
        self.static_channels
            .iter()
            .find(|(_, n)| n.eq_ignore_ascii_case(&padded))
            .map(|(id, _)| *id)
    }

    /// The name of the static channel with MCS channel id `channel_id`.
    #[must_use]
    pub fn static_channel_name(&self, channel_id: u16) -> Option<String> {
        self.static_channels
            .iter()
            .find(|(id, _)| *id == channel_id)
            .map(|(_, n)| name_string(*n))
    }

    /// Every static channel the server assigned an id to, as `(name, id)` in request order.
    #[must_use]
    pub fn static_channels(&self) -> Vec<(String, u16)> {
        self.static_channels
            .iter()
            .map(|(id, n)| (name_string(*n), *id))
            .collect()
    }

    /// Whether the last server chunk that carried `CHANNEL_FLAG_SUSPEND` or `CHANNEL_FLAG_RESUME`
    /// carried the former (MS-RDPBCGR 2.2.6.1.1). Informational: the session does not hold back
    /// what the caller sends, because the text does not say whose traffic it means (unverified).
    #[must_use]
    pub fn channels_suspended(&self) -> bool {
        self.channels_suspended
    }

    /// The largest chunk of channel data this end sends in one PDU: 1600, or the server's
    /// `VCChunkSize` when both Virtual Channel capability sets carried one (3.1.5.2.1).
    #[must_use]
    pub fn send_chunk_size(&self) -> usize {
        self.send_chunk
    }

    /// Whether the channel was requested with `CHANNEL_OPTION_SHOW_PROTOCOL`, which decides whether the chunks it
    /// sends carry `CHANNEL_FLAG_SHOW_PROTOCOL` ([`crate::channel::encode_chunks_with`]).
    fn channel_wants_protocol(&self, channel_id: u16) -> bool {
        let Some((_, name)) = self
            .static_channels
            .iter()
            .find(|(id, _)| *id == channel_id)
        else {
            return false;
        };
        self.channel_defs
            .iter()
            .find(|d| d.name == *name)
            .is_some_and(|d| d.options & CHANNEL_OPTION_SHOW_PROTOCOL != 0)
    }

    /// The MCS `dataPriority` a PDU on `channel_id` goes out with: from the channel's
    /// `CHANNEL_OPTION_PRI_*` option (2.2.1.3.4.1), `high` when it has none.
    fn channel_priority(&self, channel_id: u16) -> u8 {
        let Some((_, name)) = self
            .static_channels
            .iter()
            .find(|(id, _)| *id == channel_id)
        else {
            return PRIORITY_HIGH;
        };
        let options = self
            .channel_defs
            .iter()
            .find(|d| d.name == *name)
            .map_or(0, |d| d.options);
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

    fn check_before_connect_initial(&self) -> Result<(), Error> {
        match self.state {
            State::AwaitConnectionConfirm
            | State::AwaitSecurityUpgrade
            | State::AwaitEarlyUserAuthorization
            | State::AwaitRdstls
            | State::AwaitRdsaad => Ok(()),
            _ => Err(Error::Invalid("Connect Initial already queued")),
        }
    }

    /// Queue `data` as a Send Data Request on `channel_id` (for example a hand-built PDU on the
    /// I/O channel). The octets are sent as given, unchunked. Under Standard RDP Security they
    /// are still sent as given: the caller cannot build the encrypted header, so use
    /// [`Self::send_protected`] there.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or after a failure.
    pub fn send_channel_data(&mut self, channel_id: u16, data: Vec<u8>) -> Result<(), Error> {
        self.check_joined()?;
        self.queue_send_data(channel_id, data)
    }

    /// Queue `payload` on `channel_id` behind the security header the encryption in force calls
    /// for: with Standard RDP Security a non-FIPS (or, for FIPS, 16-octet FIPS) header carrying `flags | SEC_ENCRYPT` and the MAC,
    /// the payload encrypted; without encryption a Basic header when `flags` is non-zero and no
    /// header otherwise. Use it for a Client Info PDU the caller builds itself
    /// (`SEC_INFO_PKT`, with [`InfoPacket::encode`]) or any other PDU the session does not send.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or after a failure; [`Error::TooLong`] when
    /// the payload and its security header exceed one Send Data PDU (16383 octets). The size is
    /// checked before anything is encrypted, so a refused call leaves the session usable.
    pub fn send_protected(
        &mut self,
        channel_id: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.check_joined()?;
        self.queue_protected(channel_id, flags, payload)
    }

    fn check_joined(&self) -> Result<(), Error> {
        if matches!(
            self.state,
            State::AwaitDemandActive | State::Finalizing | State::Active
        ) {
            Ok(())
        } else {
            Err(Error::Invalid("channels not joined"))
        }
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
        self.check_joined()?;
        self.queue_protected(self.message_channel_id, SEC_AUTODETECT_RSP, &rsp.encode())
    }

    /// Queue an Initiate Multitransport Response PDU (security header with `SEC_TRANSPORT_RSP`,
    /// then `requestId` and `hrResponse`, 2.2.15.2) on the MCS message channel, the only channel
    /// it may be sent on. The caller echoes the `requestId` of the
    /// [`Event::Multitransport`] request. `S_OK` is for a server that advertised
    /// `SOFTSYNC_TCP_TO_UDP`; the session does not check that.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or when no message channel was granted.
    pub fn send_multitransport_response(
        &mut self,
        rsp: &InitiateMultitransportResponse,
    ) -> Result<(), Error> {
        if self.message_channel_id == 0 {
            return Err(Error::Invalid("no message channel"));
        }
        self.check_joined()?;
        self.queue_protected(self.message_channel_id, SEC_TRANSPORT_RSP, &rsp.encode())
    }

    /// Declare whether both sides advertised `SOFTSYNC_TCP_TO_UDP` (0x200) in the multitransport
    /// channel data (2.2.1.3.8, 2.2.1.4.6). This overrides what the session derived from
    /// [`Self::set_multitransport_request`] and the server's `SC_MULTITRANSPORT` block
    /// ([`Self::server_multitransport_flags`]); without a call the derived value is used.
    /// With soft-sync the Initiate Multitransport Response MUST be sent whether the sideband channel
    /// came up or not (3.2.5.15.1), and `S_OK` may only go to a server that advertised it
    /// (2.2.15.2); without it only a failure is reported, and that with SHOULD. Off by default.
    pub fn set_multitransport_softsync(&mut self, on: bool) {
        self.softsync = Some(on);
    }

    /// Ask for multitransport: the Connect Initial then carries `CS_MULTITRANSPORT` with `flags`
    /// (`TRANSPORTTYPE_*` and `SOFTSYNC_TCP_TO_UDP`, see [`crate::redirect`]; unknown bits are
    /// sent as given), replacing any such block in the caller's Conference Create Request. It is an
    /// Extended Client Data Block that MUST NOT be sent to a server that did not set
    /// `EXTENDED_CLIENT_DATA_SUPPORTED` (2.2.1.3.8, 2.2.1.2.1), so it is left out when the server
    /// did not; [`Self::multitransport_sent`] tells which happened.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the Connect Initial was queued.
    pub fn set_multitransport_request(&mut self, flags: u32) -> Result<(), Error> {
        self.check_before_connect_initial()?;
        self.multitransport_request = Some(flags);
        Ok(())
    }

    /// Whether the Connect Initial carried `CS_MULTITRANSPORT`.
    #[must_use]
    pub fn multitransport_sent(&self) -> bool {
        self.multitransport_sent
    }

    /// The `flags` of the server's `SC_MULTITRANSPORT` block (2.2.1.4.6), once the Connect
    /// Response was read; `None` when it carried none.
    #[must_use]
    pub fn server_multitransport_flags(&self) -> Option<u32> {
        self.server_multitransport
    }

    /// Soft-sync in force: the caller's declaration when there is one, else both sides having
    /// advertised `SOFTSYNC_TCP_TO_UDP` (this client's block was sent and the server's has the flag).
    fn softsync_in_force(&self) -> bool {
        self.softsync.unwrap_or_else(|| {
            self.multitransport_sent
                && self.multitransport_request.unwrap_or(0) & SOFTSYNC_TCP_TO_UDP != 0
                && self.server_multitransport.unwrap_or(0) & SOFTSYNC_TCP_TO_UDP != 0
        })
    }

    /// An Initiate Multitransport Request that was handed out as [`Event::Multitransport`] and has
    /// not been finished: its `request_id` and `security_cookie` are what the Tunnel Create Request
    /// of [`Self::accept_multitransport`] carries.
    #[must_use]
    pub fn multitransport_request(
        &self,
        request_id: u32,
    ) -> Option<&InitiateMultitransportRequest> {
        self.transports
            .iter()
            .map(|t| &t.request)
            .find(|r| r.request_id == request_id)
    }

    /// The caller will create the sideband channel (3.2.5.15.1: the client MUST attempt it) for a
    /// pending request: build the tunnel client for the requested protocol and the Tunnel Create
    /// Request to send first on it once the transport and its (D)TLS session are up
    /// (2.2.15.1). Nothing is sent on the main connection: call [`Self::finish_multitransport`]
    /// with the outcome.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a request that is not pending (unknown, already finished, refused: the
    /// client MUST NOT create a channel after a failure response, 3.2.5.15.2) or already accepted.
    pub fn accept_multitransport(
        &mut self,
        request_id: u32,
    ) -> Result<(TunnelClient, Vec<u8>), Error> {
        let t = self
            .transports
            .iter_mut()
            .find(|t| t.request.request_id == request_id)
            .ok_or(Error::Invalid("no such pending multitransport request"))?;
        if t.accepted {
            return Err(Error::Invalid("multitransport request already accepted"));
        }
        let kind = match t.request.requested_protocol {
            RequestedProtocol::UdpFecReliable => TunnelKind::Reliable,
            RequestedProtocol::UdpFecLossy => TunnelKind::Lossy,
        };
        let made = TunnelClient::new(kind, t.request.request_id, t.request.security_cookie)?;
        t.accepted = true;
        Ok(made)
    }

    /// Refuse a pending request: send the Initiate Multitransport Response with `E_ABORT`
    /// (2.2.15.2, 3.2.5.15.2) and forget the request. After it no tunnel may be made for the id.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a request that is not pending, and the errors of
    /// [`Self::send_multitransport_response`].
    pub fn refuse_multitransport(&mut self, request_id: u32) -> Result<(), Error> {
        self.finish_multitransport(request_id, false)
    }

    /// Report the outcome of an accepted (or never started) request and forget it. `created` false
    /// sends `E_ABORT`; `created` true sends `S_OK` when [`Self::set_multitransport_softsync`] is
    /// on and nothing otherwise (3.2.5.15.1 asks for a response only on failure unless soft-sync is
    /// in use; MS-RDPEMT 1.3.1 sends it after each transport is created).
    ///
    /// # Errors
    /// [`Error::Invalid`] for a request that is not pending, and the errors of
    /// [`Self::send_multitransport_response`]; a request whose response could not be queued stays
    /// pending.
    pub fn finish_multitransport(&mut self, request_id: u32, created: bool) -> Result<(), Error> {
        let pos = self
            .transports
            .iter()
            .position(|t| t.request.request_id == request_id)
            .ok_or(Error::Invalid("no such pending multitransport request"))?;
        let result = if created {
            self.softsync_in_force().then_some(MultitransportResult::Ok)
        } else {
            Some(MultitransportResult::Abort)
        };
        if let Some(result) = result {
            self.send_multitransport_response(&InitiateMultitransportResponse {
                request_id,
                result,
            })?;
        }
        self.transports.remove(pos);
        Ok(())
    }

    /// Process one datagram that arrived on `tunnel` with this session's auto-detect stores
    /// (3.2.1.17, 3.2.1.18, 3.2.2.2: one set for the client), so that a Bandwidth Measure Start
    /// or Stop on the tunnel and one on the main connection act on the same timer, byte count
    /// and sequence number. The tunnel is given the session's clock ([`Self::set_time_ms`]).
    ///
    /// # Errors
    /// As [`TunnelClient::handle`]; the stores are updated also on an error.
    pub fn handle_tunnel_datagram(
        &mut self,
        tunnel: &mut TunnelClient,
        datagram: &[u8],
    ) -> Result<TunnelOutput, Error> {
        let before = self.bw;
        let mut stores = AutoDetectStores {
            measure: self.bw.map(|b| BandwidthMeasure {
                kind: b.kind,
                started_ms: b.started_ms,
                stopped_ms: b.stopped_ms,
                bytes: b.bytes,
            }),
            sequence_number: self.bw_sequence,
        };
        let result = tunnel.handle_shared(self.now_ms, datagram, &mut stores);
        self.bw_sequence = stores.sequence_number;
        self.bw = stores.measure.map(|m| {
            let same = before.is_some_and(|b| b.kind == m.kind && b.started_ms == m.started_ms);
            if !same {
                self.bw_generation = self.bw_generation.wrapping_add(1);
            }
            BwMeasure {
                kind: m.kind,
                started_ms: m.started_ms,
                bytes: m.bytes,
                generation: self.bw_generation,
                stopped_ms: m.stopped_ms,
            }
        });
        result
    }

    /// The tunnel datagrams the session has made for the lossy tunnel: the Bandwidth Measure Results
    /// that answer a Bandwidth Measure Stop 0x0629 received on the main connection, which 3.2.5.14
    /// says MUST go in an `RDP_TUNNEL_SUBHEADER` over the lossy multitransport channel. Send them
    /// with [`TunnelClient::encode_data`]'s framing, i.e. as they are, on the open lossy tunnel; they
    /// are empty unless [`Self::set_autodetect_answers`] is on.
    pub fn take_lossy_tunnel_datagrams(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.lossy_outbox)
    }

    /// Queue one message on a static virtual channel, chunked with the Channel PDU Header.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the channels are joined or for a channel that was not joined.
    pub fn send_static_channel(&mut self, channel_id: u16, message: &[u8]) -> Result<(), Error> {
        if !self.static_channels.iter().any(|(id, _)| *id == channel_id) {
            return Err(Error::Invalid("not a joined static channel"));
        }
        self.check_joined()?;
        let priority = self.channel_priority(channel_id);
        let show_protocol = self.channel_wants_protocol(channel_id);
        for chunk in crate::channel::encode_chunks_with(message, self.send_chunk, show_protocol)? {
            let chunk = self.compress_chunk(channel_id, chunk)?;
            self.queue_protected_with(channel_id, 0, &chunk, priority)?;
        }
        Ok(())
    }

    /// Queue one message on the static channel `name`, chunked with the Channel PDU Header at
    /// [`Self::send_chunk_size`] octets, encrypted when Standard RDP Security is in force and sent
    /// at the channel's priority. The name-keyed form of [`Self::send_static_channel`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for a name the server assigned no id, before the channels are joined, or
    /// after a failure.
    pub fn send_channel(&mut self, name: &str, message: &[u8]) -> Result<(), Error> {
        let id = self
            .static_channel_id(name)
            .ok_or(Error::Invalid("not a joined static channel"))?;
        self.send_static_channel(id, message)
    }

    /// Queue chunks the caller already built (each a Channel PDU Header and data, as
    /// [`crate::channel::encode_chunks`] or [`crate::clip_session::encode_for_channel`] return
    /// them) on the static channel `name`. Every chunk is checked before any is queued: a header
    /// must be present, the data may not exceed [`Self::send_chunk_size`], and a chunk that claims
    /// bulk compression is [`Error::Unsupported`] (the session compresses by itself, per channel
    /// option and server capability, and a chunk compressed elsewhere would break its history).
    /// The flags are otherwise the caller's.
    ///
    /// # Errors
    /// As [`Self::send_channel`], plus the chunk checks above.
    pub fn send_channel_chunks(&mut self, name: &str, chunks: &[Vec<u8>]) -> Result<(), Error> {
        let id = self
            .static_channel_id(name)
            .ok_or(Error::Invalid("not a joined static channel"))?;
        self.check_joined()?;
        for chunk in chunks {
            let (header, data) = ChannelPduHeader::decode(chunk)?;
            if header.flags
                & (CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_AT_FRONT | CHANNEL_PACKET_FLUSHED)
                != 0
            {
                return Err(Error::Unsupported("compressed channel chunk"));
            }
            if data.len() > self.send_chunk {
                return Err(Error::TooLong("channel chunk"));
            }
        }
        let priority = self.channel_priority(id);
        for chunk in chunks {
            let chunk = self.compress_chunk(id, chunk.clone())?;
            self.queue_protected_with(id, 0, &chunk, priority)?;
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
            .find(|(_, n)| n.eq_ignore_ascii_case(&DRDYNVC))
            .map(|(id, _)| *id)
            .ok_or(Error::Invalid("no drdynvc channel"))?;
        let bytes = pdu.encode()?;
        self.send_static_channel(id, &bytes)
    }

    /// Queue a slow-path input PDU.
    ///
    /// The session has no clock for input and does not pace it. A Windows Server 2025 lost, repeated and reordered keyboard
    /// events sent in a burst of hundreds (`docs/notes/live-input.md`) and kept all of them with 5 ms between PDUs of 16 events:
    /// a caller that types a long string should space its PDUs.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the Confirm Active has been sent; encoding errors.
    pub fn send_input(&mut self, input: InputPduData) -> Result<(), Error> {
        if !matches!(self.state, State::Finalizing | State::Active) {
            return Err(Error::Invalid("capabilities not confirmed"));
        }
        self.queue_data_pdu(DataBody::Input(input))
    }

    /// Queue a Fast-Path Input Event PDU (one PDU for all `events`, at most 255; encrypted and
    /// signed when Standard RDP Security is in force). Allowed only when the server's Input capability set advertised `INPUT_FLAG_FASTPATH_INPUT`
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
        let mut pdu = FastInputPdu::from_events(events)?;
        if self.sec.is_some() {
            // Count and size are checked before the RC4 stream moves: a PDU that cannot be
            // encoded must not cost the connection its keystream. The ciphertext is as long as
            // the plaintext, so a dry encode with a placeholder signature has the final length.
            // Under FIPS the ciphertext is the plaintext padded to a multiple of 8 octets.
            let fips = self
                .sec
                .as_ref()
                .is_some_and(|c| c.method() == EncryptionMethod::Fips);
            let mut dry = pdu.clone();
            if fips {
                dry.events.resize(dry.events.len().div_ceil(8) * 8, 0);
            }
            dry.security = FastSecurity {
                secure_checksum: false,
                fips: fips.then_some(FipsInfo {
                    version: TSFIPS_VERSION1,
                    pad_len: 0,
                }),
                signature: Some([0; 8]),
            };
            dry.encode()?;
        }
        if let Some(ctx) = self.sec.as_mut() {
            // 2.2.8.1.2: `dataSignature` is the MAC of 5.3.6 and the events are encrypted. The
            // events are protected as a slow-path payload would be and the MAC lifted out of the
            // header; the optional `numEvents` octet stays in the clear (see the notes).
            let wire = ctx.protect(0, &pdu.events)?;
            let form = if ctx.method() == EncryptionMethod::Fips {
                HeaderForm::Fips
            } else {
                HeaderForm::NonFips
            };
            let (header, cipher) = SecurityHeader::decode(&wire, form)?;
            let (fips, signature) = match header.mac {
                Mac::NonFips(signature) => (None, signature),
                Mac::Fips {
                    version,
                    pad_len,
                    data_signature,
                } => (Some(FipsInfo { version, pad_len }), data_signature),
                Mac::None => {
                    self.abort();
                    return Err(Error::Invalid("security header form"));
                }
            };
            pdu.security = FastSecurity {
                secure_checksum: header.flags & SEC_SECURE_CHECKSUM != 0,
                fips,
                signature: Some(signature),
            };
            pdu.events = cipher.to_vec();
            return match pdu.encode() {
                Ok(bytes) => {
                    self.tx.push_back(bytes);
                    Ok(())
                }
                Err(e) => {
                    // The RC4 stream already advanced: the connection cannot continue.
                    self.abort();
                    Err(e)
                }
            };
        }
        self.tx.push_back(pdu.encode()?);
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
            State::Disconnected => return Err(Error::Invalid("session disconnected")),
            State::AwaitSecurityUpgrade => {
                return self.fail(Error::Invalid(SECURITY_UPGRADE_OCTETS));
            }
            State::AwaitRdstls | State::AwaitRdsaad => {
                let step = if self.state == State::AwaitRdstls {
                    self.on_rdstls_octets(bytes)
                } else {
                    self.on_rdsaad_octets(bytes)
                };
                if let Err(e) = step {
                    return self.fail(e);
                }
                if matches!(self.state, State::AwaitRdstls | State::AwaitRdsaad) {
                    return Ok(());
                }
                return self.pump();
            }
            _ => {}
        }
        self.rx.extend_from_slice(bytes);
        self.pump()
    }

    /// RDSTLS: feed the TLS plaintext to the client, queue what it answers, and on its final PDU
    /// send the Connect Initial (octets after the response go to the ordinary receive path).
    fn on_rdstls_octets(&mut self, bytes: &[u8]) -> Result<(), Error> {
        use crate::rdstls::Event as E;
        let client = self
            .rdstls
            .as_mut()
            .ok_or(Error::Invalid("no RDSTLS exchange pending"))?;
        let out = client.feed(bytes)?;
        let rest = if out.event.is_some() {
            client.take_remaining()
        } else {
            Vec::new()
        };
        self.tx.extend(out.send);
        match out.event {
            None => Ok(()),
            Some(E::Authenticated) => {
                self.rdstls = None;
                self.events.push_back(Event::RdstlsAuthenticated);
                self.rx.extend_from_slice(&rest);
                self.send_connect_initial()
            }
            Some(E::Rejected(code)) => {
                self.events.push_back(Event::RdstlsRejected(code));
                Err(Error::Invalid("RDSTLS authentication refused"))
            }
        }
    }

    /// RDS AAD Auth: as [`Self::on_rdstls_octets`]; the request waits for the caller's assertion.
    fn on_rdsaad_octets(&mut self, bytes: &[u8]) -> Result<(), Error> {
        use crate::rdsaad::Event as E;
        let client = self
            .rdsaad
            .as_mut()
            .ok_or(Error::Invalid("no RDS AAD Auth exchange pending"))?;
        let event = client.feed(bytes)?;
        let rest = if matches!(event, Some(E::Authenticated | E::Rejected(_))) {
            client.take_remaining()
        } else {
            Vec::new()
        };
        match event {
            None => Ok(()),
            Some(E::ServerNonce(nonce)) => {
                self.events.push_back(Event::RdsAadServerNonce(nonce));
                Ok(())
            }
            Some(E::Authenticated) => {
                self.rdsaad = None;
                self.events.push_back(Event::RdsAadAuthenticated);
                self.rx.extend_from_slice(&rest);
                self.send_connect_initial()
            }
            Some(E::Rejected(code)) => {
                self.events.push_back(Event::RdsAadRejected(code));
                Err(Error::Invalid("RDS AAD Auth refused"))
            }
        }
    }

    /// Process whole PDUs from the receive buffer. Held back while the client random is awaited.
    fn pump(&mut self) -> Result<(), Error> {
        loop {
            if self.state == State::AwaitClientRandom {
                if self.rx.len() > MAX_HELD_AWAITING_CLIENT_RANDOM {
                    return self.fail(Error::TooLong("input held awaiting the client random"));
                }
                return Ok(());
            }
            if self.state == State::AwaitEarlyUserAuthorization {
                // Four octets, no TPKT, X.224 or MCS framing around them (2.2.10.2).
                if self.rx.len() < EarlyUserAuthorization::LEN {
                    return Ok(());
                }
                let raw: Vec<u8> = self.rx.drain(..EarlyUserAuthorization::LEN).collect();
                if let Err(e) = self.on_early_user_authorization(&raw) {
                    return self.fail(e);
                }
                continue;
            }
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
                return self.fail(Error::Invalid(SECURITY_UPGRADE_OCTETS));
            }
        }
    }

    /// The Early User Authorization Result: success sends the Connect Initial that waited for it,
    /// a denial fails the session (3.2.5.10.2: the client SHOULD drop the connection), and so
    /// does a value the specification does not list.
    fn on_early_user_authorization(&mut self, raw: &[u8]) -> Result<(), Error> {
        let result = EarlyUserAuthorization::decode(raw)?;
        self.events.push_back(Event::EarlyUserAuthorization(result));
        match result {
            EarlyUserAuthorization::Success => self.send_connect_initial(),
            EarlyUserAuthorization::AccessDenied => {
                Err(Error::Invalid("early user authorization denied"))
            }
            EarlyUserAuthorization::Other(_) => {
                Err(Error::Invalid("early user authorization result"))
            }
        }
    }

    fn fail(&mut self, e: Error) -> Result<(), Error> {
        self.abort();
        Err(e)
    }

    /// Enter [`State::Failed`] and drop what a dead session must not keep or hand out: the
    /// receive buffer, every queued packet (overwritten first: with no encryption in force a
    /// queued Client Info is the password in the clear), the security context, the client random,
    /// the server's key and the pending Client Info. Events already queued stay readable.
    fn abort(&mut self) {
        self.state = State::Failed;
        self.rx.clear();
        for mut packet in self.tx.drain(..) {
            packet.fill(0);
            core::hint::black_box(&packet);
        }
        self.sec = None;
        self.client_random = None;
        self.reconnect_cookie = None;
        self.arc_verifier = None;
        self.server_sec = None;
        self.client_info = None;
        self.rdstls = None;
        self.rdsaad = None;
        self.rdstls_target_cert = None;
        self.peer_cert = None;
        self.held_request = None;
    }

    fn on_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        match self.state {
            State::AwaitConnectionConfirm => self.on_connection_confirm(frame),
            State::AwaitConnectResponse => self.on_connect_response(frame),
            State::AwaitSecurityUpgrade
            | State::AwaitEarlyUserAuthorization
            | State::AwaitRdstls
            | State::AwaitRdsaad
            | State::Failed
            | State::Disconnected => Err(Error::Invalid("session state")),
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
        let neg = ConnectionConfirm::decode(frame)?.neg_data()?;
        // 5.4.2.2: in the Direct Approach the server MUST indicate CredSSP.
        if self.direct_approach
            && !matches!(
                neg,
                Some(NegData::Response {
                    selected_protocol: PROTOCOL_HYBRID,
                    ..
                })
            )
        {
            return Err(Error::Invalid(
                "Direct Approach: the server did not confirm CredSSP",
            ));
        }
        let selected_protocol = match neg {
            Some(NegData::Failure { .. }) => {
                return Err(Error::Invalid("server refused the negotiation"));
            }
            Some(NegData::Response {
                selected_protocol,
                flags,
            }) => {
                self.server_neg_flags = flags;
                selected_protocol
            }
            None => PROTOCOL_RDP,
        };
        if self.policy.require_requested_protocol
            && selected_protocol != PROTOCOL_RDP
            && (selected_protocol.count_ones() != 1
                || selected_protocol & self.requested_protocols == 0)
        {
            return Err(Error::Invalid(
                "server selected a protocol the client did not request",
            ));
        }
        self.selected_protocol = selected_protocol;
        self.events
            .push_back(Event::ConnectionConfirmed { selected_protocol });
        // In the Direct Approach the security is already in place.
        if selected_protocol == PROTOCOL_RDP || self.direct_approach {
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
        let mut extra = Vec::new();
        if let Some(c) = &self.cluster_request {
            extra.push(c.clone());
        }
        if let Some(m) = &self.monitor_request {
            if self.server_neg_flags & EXTENDED_CLIENT_DATA_SUPPORTED != 0 {
                extra.extend(m.iter().cloned());
                self.monitor_blocks_sent = true;
            }
        }
        if let Some(f) = self.multitransport_request {
            if self.server_neg_flags & EXTENDED_CLIENT_DATA_SUPPORTED != 0 {
                extra.push(ClientBlock::Multitransport(f));
                self.multitransport_sent = true;
            }
        }
        if !extra.is_empty() {
            initial.user_data = with_client_blocks(&initial.user_data, extra)?;
        }
        self.finalize_channels()?;
        if self.channels_changed {
            initial.user_data = with_network_block(&initial.user_data, &self.channel_defs)?;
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
        let mut sec_block = None;
        for block in gcc.blocks {
            match block {
                ServerBlock::Core(c) => {
                    // 3.2.5.3.8: both flags set means the joins are skipped.
                    self.skip_channel_join = self.client_skip_join
                        && c.early_capability_flags
                            .is_some_and(|f| f & RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED != 0);
                    // 3.2.5.3.4: the server echoes the requested protocols, the check that
                    // nothing tampered with the negotiation; absent means PROTOCOL_RDP.
                    if c.client_requested_protocols.unwrap_or(PROTOCOL_RDP)
                        != self.requested_protocols
                    {
                        return Err(Error::Invalid("clientRequestedProtocols"));
                    }
                }
                ServerBlock::Security(s) => sec_block = Some(s),
                ServerBlock::Network(n) => net = Some(n),
                ServerBlock::Multitransport(f) => self.server_multitransport = Some(f),
                ServerBlock::Unknown(_) => {}
            }
        }
        self.setup_security(sec_block)?;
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

    /// Read the Server Security Data (2.2.1.4.3, 5.3.2). With `PROTOCOL_RDP` and method and
    /// level both non-zero Standard RDP Security runs: the pair must agree (5.3.2: level zero if
    /// and only if method zero; 5.3.6 pairs level 4 with FIPS and level 3 with 128-bit), the method
    /// must be one the client offered, FIPS (method 0x10) runs at level 4 only, and the proprietary
    /// certificate must parse and carry a valid Terminal Services signature (5.3.3.1.3). With TLS or
    /// `CredSSP` selected both must be zero (2.2.1.4.3).
    ///
    /// The pairing checks (level 3 needs 128-bit, level 4 or more needs FIPS) and the refusal of any
    /// method under TLS or `CredSSP` are this crate's reading of 5.3.2, 5.3.6 and 2.2.1.4.3, not
    /// something a server was seen to honour: if a real server answers with another pairing, these
    /// are the checks to relax (review finding F8; `docs/notes/session.md`).
    fn setup_security(&mut self, block: Option<ServerSecurityData>) -> Result<(), Error> {
        let (method_raw, level) = block
            .as_ref()
            .map_or((0, 0), |s| (s.encryption_method, s.encryption_level));
        if self.selected_protocol != PROTOCOL_RDP {
            if method_raw != 0 || level != 0 {
                return Err(Error::Invalid(
                    "encryption method or level under Enhanced RDP Security",
                ));
            }
            return Ok(());
        }
        if method_raw == 0 && level == 0 {
            if self.policy.require_encryption {
                return Err(Error::Invalid(
                    "server selected no encryption and the policy requires it",
                ));
            }
            return Ok(());
        }
        if method_raw == 0 || level == 0 {
            return Err(Error::Invalid("encryption method and level disagree"));
        }
        let method = EncryptionMethod::from_u32(method_raw)
            .ok_or(Error::Invalid("unknown encryption method"))?;
        // 5.3.6 pairs level 4 with FIPS: the FIPS method runs at level 4 only and level 4 needs it.
        if (method == EncryptionMethod::Fips) != (level == LEVEL_FIPS) || level > LEVEL_FIPS {
            return Err(Error::Invalid("encryption level does not fit the method"));
        }
        if level == LEVEL_HIGH && method != EncryptionMethod::Bit128 {
            return Err(Error::Invalid("encryption level does not fit the method"));
        }
        if self.offered_methods.is_some_and(|m| m & method_raw == 0) {
            return Err(Error::Invalid("encryption method the client did not offer"));
        }
        if !self.policy.allow_weak_keys
            && !matches!(method, EncryptionMethod::Bit128 | EncryptionMethod::Fips)
        {
            return Err(Error::Invalid("weak key strength refused by the policy"));
        }
        let Some(s) = block else {
            return Err(Error::Invalid("server security data"));
        };
        let random: [u8; 32] = s
            .server_random
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid("serverRandom length"))?;
        // 2.2.1.4.3.1: the low 31 bits of `dwVersion` say which certificate form follows.
        let is_x509 = s.server_certificate.first_chunk::<4>().is_some_and(|v| {
            u32::from_le_bytes(*v) & 0x7fff_ffff == crate::x509::CERT_CHAIN_VERSION_X509
        });
        let key = if is_x509 {
            self.trust_x509_key(&s.server_certificate)?
        } else {
            let cert = ProprietaryCertificate::parse(&s.server_certificate)?;
            cert.verify_signature()?;
            cert.public_key
        };
        self.level = level;
        self.server_sec = Some(ServerSecurity {
            method,
            random,
            key,
        });
        Ok(())
    }

    /// The server's RSA key out of an X.509 `SERVER_CERTIFICATE`, as the [`X509Trust`] allows.
    fn trust_x509_key(&mut self, wire: &[u8]) -> Result<RsaPublicKey, Error> {
        self.x509_failure = None;
        if self.x509_trust == X509Trust::Refuse {
            return Err(Error::Unsupported(
                "X.509 certificate chain (refused: no X509Trust set)",
            ));
        }
        let chain = ServerCertificateChain::parse(wire)?;
        if let X509Trust::Anchors { anchors, now_unix } = &self.x509_trust {
            let now = i64::try_from(*now_unix)
                .map_err(|_| Error::Invalid("X.509 validation time out of range"))?;
            let refs: Vec<&[u8]> = anchors.iter().map(Vec::as_slice).collect();
            if let Err(e) = chain.validate(&refs, now) {
                self.x509_failure = Some(e);
                return Err(chain_failure(e));
            }
        }
        let key = chain.server_public_key()?;
        let mut summary = Certificate::parse(chain.server_certificate())?
            .subject
            .summary();
        if let Some((i, _)) = summary.char_indices().nth(MAX_CERT_SUMMARY) {
            summary.truncate(i);
        }
        self.events.push_back(Event::ServerCertificate { summary });
        Ok(key)
    }

    /// The Security Commencement phase (1.3.1.1): the Security Exchange PDU on the I/O channel,
    /// the session keys, then the Client Info.
    fn commence_security(&mut self) -> Result<(), Error> {
        let (Some(ss), Some(cr)) = (self.server_sec.as_ref(), self.client_random.take()) else {
            return Err(Error::Invalid("security commencement without its inputs"));
        };
        // `SEC_LICENSE_ENCRYPT_SC` (the dump of 4.1.9 sets it): this session can read an
        // encrypted licensing PDU, which `on_secured` decrypts.
        if let Some(c) = &self.reconnect_cookie {
            // 5.5 step 4: the verifier is keyed by the cookie and computed over this client random.
            self.arc_verifier = Some(arc_security_verifier(&c.arc_random_bits, Some(&cr.0)));
        }
        let exchange = ss.key.security_exchange(&cr.0, true)?.encode()?;
        let mut ctx = SecurityContext::new(Role::Client, ss.method, &cr.0, &ss.random)?;
        ctx.set_salted_count_mode(self.count_mode);
        let method = ss.method;
        self.queue_send_data(self.io_channel_id, exchange)?;
        self.sec = Some(ctx);
        self.state = State::AwaitDemandActive;
        self.events.push_back(Event::EncryptionEstablished {
            method,
            level: self.level,
        });
        self.send_client_info()
    }

    /// After the last Channel Join Confirm: Standard RDP Security commences, or the Client Info
    /// goes out as it always did.
    fn on_channels_joined(&mut self) -> Result<(), Error> {
        if self.server_sec.is_none() {
            return self.send_client_info();
        }
        if self.client_random.is_none() {
            self.state = State::AwaitClientRandom;
            self.events.push_back(Event::ClientRandomRequired);
            return Ok(());
        }
        self.commence_security()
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
                if self.skip_channel_join {
                    // 3.2.5.3.8: on the Attach User Confirm every channel counts as joined and no
                    // Channel Join Request is sent; the Security Commencement follows.
                    for channel_id in list {
                        self.events.push_back(Event::ChannelJoined { channel_id });
                    }
                    self.join_list = Vec::new();
                    self.state = State::AwaitDemandActive;
                    self.events.push_back(Event::ChannelsConnected);
                    return self.on_channels_joined();
                }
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
                    self.on_channels_joined()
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
                let counted = self.counted_octets(channel_id, &user_data);
                let measuring = self.bw_generation_if_continuous();
                let result = if self.sec.is_some() {
                    self.on_secured(channel_id, &user_data)
                } else if channel_id == self.io_channel_id {
                    self.on_io_data(user_data)
                } else if self.message_channel_id != 0 && channel_id == self.message_channel_id {
                    self.on_message_channel(user_data)
                } else {
                    self.on_static_channel(channel_id, &user_data)
                };
                // A measurement that was running before this frame and still runs after it
                // counts the frame: the start message is not counted into its own measurement
                // and the stop message is not counted into the one it ends (3.2.5.14).
                if measuring.is_some() && measuring == self.bw_generation_if_continuous() {
                    self.count_octets(counted);
                }
                result
            }
            (
                State::AwaitAttachUserConfirm
                | State::JoiningChannels
                | State::AwaitClientRandom
                | State::AwaitDemandActive
                | State::Finalizing
                | State::Active,
                McsPdu::DisconnectProviderUltimatum { reason },
            ) => {
                // 3.1.5.1.2: the sender is about to close the connection; an orderly end.
                self.events.push_back(Event::Disconnected {
                    reason: Some(reason).filter(|r| r.is_meaningful()),
                });
                self.state = State::Disconnected;
                self.rx.clear();
                Ok(())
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
        // The pending Client Info is taken, not copied: it is dropped (the password is overwritten)
        // as soon as it is encoded.
        let Some(mut info) = self.client_info.take() else {
            return Ok(());
        };
        if self.sec.is_some() {
            // 2.2.1.11.1.1: "all client-to-server traffic is encrypted when encryption is in
            // force"; the flag keeps the server from processing unencrypted client packets.
            info.flags |= INFO_FORCE_ENCRYPTED_CS_PDU;
        }
        if let Some(r) = self.rail {
            // MS-RDPERP 3.2.5.1.3: INFO_RAIL, and INFO_HIDEF_RAIL_SUPPORTED for Enhanced RemoteApp.
            info.flags |= INFO_RAIL;
            if r.hidef {
                info.flags |= INFO_HIDEF_RAIL_SUPPORTED;
            }
        }
        if let Some(cookie) = self.reconnect_cookie.take() {
            // 5.5 step 4: the Client Auto-Reconnect Packet rides in the extended information, whose
            // optional fields each need the one before them (2.2.1.11.1.1.1).
            let verifier = self.arc_verifier.take().unwrap_or_else(|| {
                // Enhanced RDP Security: no client random, so 32 zero octets (5.5).
                arc_security_verifier(&cookie.arc_random_bits, None)
            });
            let ext = info
                .extra
                .get_or_insert_with(|| ExtendedInfo::new(AF_INET, "", ""));
            ext.time_zone.get_or_insert_with(Default::default);
            ext.client_session_id.get_or_insert(0);
            ext.performance_flags.get_or_insert(0);
            ext.auto_reconnect = Some(ReconnectCookie::Present(ArcCsPrivate {
                version: cookie.version,
                logon_id: cookie.logon_id,
                security_verifier: verifier,
            }));
        }
        // 3.2.5.3.11: the header always carries `SEC_INFO_PKT`; with Standard RDP Security the rest
        // is encrypted and signed (2.2.8.1.1.2.1: the PDU "MUST also be encrypted").
        let mut payload = info.encode()?;
        drop(info);
        let queued = self.queue_protected(self.io_channel_id, SEC_INFO_PKT, &payload);
        payload.fill(0);
        core::hint::black_box(&payload);
        queued?;
        self.info_sent = true;
        self.events.push_back(Event::ClientInfoSent);
        Ok(())
    }

    // ---- static and dynamic channels --------------------------------------------------------

    /// The `flags` of this end's Virtual Channel capability set, as the Confirm Active carries it.
    fn own_vc_flags(&self) -> u32 {
        let flags_of = |caps: &[CapabilitySet]| {
            caps.iter().find_map(|c| match c {
                CapabilitySet::VirtualChannel(v) => Some(v.flags),
                _ => None,
            })
        };
        let flags = if self.config.capabilities.is_empty() {
            flags_of(&default_capabilities(1024, 768))
        } else {
            flags_of(&self.config.capabilities)
        };
        flags.unwrap_or(0)
    }

    /// Decompress one received chunk of static channel data (3.1.5.2.2, 3.1.8.3). The compression
    /// type is the `CompressionTypeMask` of the chunk's own flags; one history per type is kept
    /// for all static channels.
    fn decompress_chunk(&mut self, flags: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.chan_bulk.max_type.is_none() || self.own_vc_flags() & VCCAPS_COMPR_SC == 0 {
            return Err(Error::Unsupported("compressed channel chunk"));
        }
        // The compression flags octet of bulk: the type, then 0x20, 0x40 and 0x80.
        let octet = u8::try_from((flags >> 16) & 0xEF).unwrap_or(0);
        self.bulk_inflate(octet, data, "compressed channel chunk")
    }

    /// Decompress `data` under the compression flags octet `octet` (type in the low four bits,
    /// then `PACKET_COMPRESSED`, `PACKET_AT_FRONT`, `PACKET_FLUSHED`), the same octet in a Channel
    /// PDU Header, a Share Data Header and a fast-path update (3.1.8.3). One history per type is
    /// kept for static channel data, slow-path Data PDUs and fast-path updates together, because
    /// the server selects one type for all of its output (3.1.8). `what` names the data in the
    /// error for a client that never advertised compression.
    fn bulk_inflate(
        &mut self,
        octet: u8,
        data: &[u8],
        what: &'static str,
    ) -> Result<Vec<u8>, Error> {
        let Some(max) = self.chan_bulk.max_type else {
            return Err(Error::Unsupported(what));
        };
        let kind = octet & 0x0F;
        if kind > max {
            return Err(Error::Invalid(
                "channel compression type above the one advertised",
            ));
        }
        let octet = octet & 0xEF;
        let mut out = Vec::new();
        match kind {
            0 => self
                .chan_bulk
                .mppc8
                .get_or_insert_with(|| MppcDecompressor::new(MppcKind::Rdp4))
                .decompress(octet, data, &mut out)?,
            1 => self
                .chan_bulk
                .mppc64
                .get_or_insert_with(|| MppcDecompressor::new(MppcKind::Rdp5))
                .decompress(octet, data, &mut out)?,
            2 => {
                let order = self
                    .chan_bulk
                    .rdp6_order
                    .ok_or(Error::Unsupported("RDP 6.0 bit order not chosen"))?;
                self.chan_bulk
                    .rdp6
                    .get_or_insert_with(|| Rdp6Decompressor::new(order))
                    .decompress(octet, data, &mut out)?;
            }
            3 => {
                // The outer flags carry no meaning of their own here: the level 1 and level 2
                // flags of RDP61_COMPRESSED_DATA do the work. Refusing them is the conservative
                // reading (unverified).
                if octet & (crate::bulk::PACKET_AT_FRONT | crate::bulk::PACKET_FLUSHED) != 0 {
                    return Err(Error::Unsupported(
                        "RDP 6.1 channel chunk with history flags",
                    ));
                }
                if octet & crate::bulk::PACKET_COMPRESSED == 0 {
                    out.extend_from_slice(data);
                } else {
                    self.chan_bulk
                        .rdp61
                        .get_or_insert_with(Rdp61Level1Decompressor::new)
                        .decompress_packet(data, &mut out)?;
                }
            }
            _ => return Err(Error::Invalid("channel compression type")),
        }
        let k = usize::from(kind);
        let st = &mut self.chan_bulk.stats;
        st.units[k] += 1;
        if octet & crate::bulk::PACKET_COMPRESSED != 0 {
            st.compressed_units[k] += 1;
        }
        st.octets_in[k] += data.len() as u64;
        st.octets_out[k] += out.len() as u64;
        match what {
            "compressed fast-path update" => st.fast_path_units += 1,
            "compressed share data PDU" => st.share_data_units += 1,
            _ => st.channel_units += 1,
        }
        Ok(out)
    }

    /// What the bulk decompressor has handled so far ([`BulkStats`]); all zero when the Client Info
    /// advertised no compression or the server sent none.
    #[must_use]
    pub fn bulk_stats(&self) -> BulkStats {
        self.chan_bulk.stats
    }

    /// The options of the channel `channel_id` as the Connect Initial asked for them.
    fn channel_options(&self, channel_id: u16) -> u32 {
        let Some((_, name)) = self
            .static_channels
            .iter()
            .find(|(id, _)| *id == channel_id)
        else {
            return 0;
        };
        self.channel_defs
            .iter()
            .find(|d| d.name == *name)
            .map_or(0, |d| d.options)
    }

    /// Compress `chunk` (Channel PDU Header and data) for `channel_id` when the channel asked for it
    /// and the server allows it: `CHANNEL_OPTION_COMPRESS`, or `CHANNEL_OPTION_COMPRESS_RDP` with
    /// the Client Info advertising compression, and `VCCAPS_COMPR_CS_8K` in the server's Virtual
    /// Channel set (3.1.5.2.1: client to server is RDP 4.0 bulk compression). Data that does not
    /// get smaller, is empty or does not fit the 8 KB history goes out as it is, and an expansion
    /// flushes the history (3.1.8.2: "results in a flush and the data is sent uncompressed").
    fn compress_chunk(&mut self, channel_id: u16, chunk: Vec<u8>) -> Result<Vec<u8>, Error> {
        let options = self.channel_options(channel_id);
        let wanted = options & CHANNEL_OPTION_COMPRESS != 0
            || (options & CHANNEL_OPTION_COMPRESS_RDP != 0 && self.chan_bulk.max_type.is_some());
        if !wanted || self.chan_bulk.server_flags & VCCAPS_COMPR_CS_8K == 0 {
            return Ok(chunk);
        }
        let (header, data) = ChannelPduHeader::decode(&chunk)?;
        if data.is_empty() || data.len() >= MppcKind::Rdp4.history_size() {
            return Ok(chunk);
        }
        let encoder = self
            .chan_bulk
            .encoder
            .get_or_insert_with(|| MppcCompressor::new(MppcKind::Rdp4));
        let mut out = Vec::new();
        let octet = encoder.compress(data, &mut out)?;
        if out.len() >= data.len() {
            encoder.flush();
            return Ok(chunk);
        }
        let flags = header.flags | (u32::from(octet) << 16);
        let mut v = Vec::with_capacity(crate::channel::CHANNEL_HEADER_LEN + out.len());
        v.extend_from_slice(
            &ChannelPduHeader {
                length: header.length,
                flags,
            }
            .encode(),
        );
        v.extend_from_slice(&out);
        Ok(v)
    }

    fn on_static_channel(&mut self, channel_id: u16, chunk: &[u8]) -> Result<(), Error> {
        if let Ok((header, data)) = ChannelPduHeader::decode(chunk) {
            let control = header.flags & (CHANNEL_FLAG_SUSPEND | CHANNEL_FLAG_RESUME);
            if control != 0 {
                // RESUME wins when both are set. A chunk with a zero length and no data is a pure
                // control PDU: it is not channel data and starts no message.
                self.channels_suspended = control & CHANNEL_FLAG_RESUME == 0;
                if header.length == 0 && data.is_empty() {
                    return Ok(());
                }
            }
        }
        let at = if let Some(i) = self.chan_rx.iter().position(|(id, _)| *id == channel_id) {
            i
        } else {
            let granted = self.static_channels.iter().any(|(id, _)| *id == channel_id);
            if !granted {
                let unknown = self
                    .chan_rx
                    .iter()
                    .filter(|(id, _)| !self.static_channels.iter().any(|(s, _)| s == id))
                    .count();
                if unknown >= MAX_UNKNOWN_CHANNELS {
                    return Err(Error::TooLong("channels the server did not grant"));
                }
            }
            self.chan_rx
                .push((channel_id, ChannelReassembler::new(MAX_CHANNEL_MESSAGE)));
            self.chan_rx.len() - 1
        };
        // Decompression precedes reassembly (3.1.5.2.2): the reassembler sees a chunk whose header
        // has no compression bits and whose data is the plain text.
        let (header, data) = ChannelPduHeader::decode(chunk)?;
        let bits = header.flags
            & (CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_AT_FRONT | CHANNEL_PACKET_FLUSHED);
        let plain: Vec<u8>;
        let (header, chunk) = if bits == 0 {
            (header, chunk)
        } else {
            let data = self.decompress_chunk(header.flags, data)?;
            let header = ChannelPduHeader {
                length: header.length,
                flags: header.flags & !(bits | CHANNEL_COMPRESSION_TYPE_MASK),
            };
            let mut v = Vec::with_capacity(crate::channel::CHANNEL_HEADER_LEN + data.len());
            v.extend_from_slice(&header.encode());
            v.extend_from_slice(&data);
            plain = v;
            (header, plain.as_slice())
        };
        let pushed = self.chan_rx[at].1.push(chunk)?;
        if self.chan_bulk.headers && header.flags & CHANNEL_FLAG_SHOW_PROTOCOL != 0 {
            self.events.push_back(Event::ChannelChunk {
                channel_id,
                header,
                data: chunk[crate::channel::CHANNEL_HEADER_LEN..].to_vec(),
            });
        }
        let Some(message) = pushed else {
            return Ok(());
        };
        let is_dvc = self
            .static_channels
            .iter()
            .any(|(id, name)| *id == channel_id && name.eq_ignore_ascii_case(&DRDYNVC));
        if is_dvc && !self.raw_dvc {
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

    // ---- Standard RDP Security: received PDUs -----------------------------------------------

    /// A Send Data Indication once the keys exist: every PDU has a security header (5.3.8). The
    /// encryption level decides what must be encrypted (5.3.6): at Client Compatible and above
    /// every server PDU except a licensing PDU on the I/O channel, which is optional (2.2.1.12), and
    /// except the message channel, for which the specification read does not say (so it is
    /// optional, and anything unencrypted there is as unauthenticated as at level none). A
    /// Standard Security Redirection PDU "is encrypted" (2.2.8.1.1.2.1) at any level. With the header
    /// decoded the share PDU, licensing PDU, redirection PDU or channel data is told apart by its
    /// flags, not by shape.
    fn on_secured(&mut self, channel_id: u16, data: &[u8]) -> Result<(), Error> {
        let flags = data
            .get(..2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or(Error::Truncated)?;
        let is_io = channel_id == self.io_channel_id;
        let is_msg = self.message_channel_id != 0 && channel_id == self.message_channel_id;
        let exempt = is_msg || (is_io && flags & SEC_LICENSE_PKT != 0);
        let policy = if (self.level >= LEVEL_CLIENT_COMPATIBLE && !exempt)
            || flags & SEC_REDIRECTION_PKT != 0
        {
            EncryptionPolicy::Required
        } else {
            EncryptionPolicy::Optional
        };
        let ctx = self
            .sec
            .as_mut()
            .ok_or(Error::Invalid("no security context"))?;
        let (header, payload) = ctx.unprotect_expecting(data, policy)?;
        let clear_flags = header.flags & !(SEC_ENCRYPT | SEC_SECURE_CHECKSUM);
        let rebuilt = || {
            let mut v = Vec::with_capacity(4 + payload.len());
            SecurityHeader::basic(clear_flags).encode_into(&mut v);
            v.extend_from_slice(&payload);
            v
        };
        if is_io {
            if header.flags & (SEC_LICENSE_PKT | SEC_REDIRECTION_PKT) != 0 {
                self.on_verified_security_pdu(header.flags, &payload)
            } else {
                self.on_share(payload)
            }
        } else if is_msg {
            let clear = rebuilt();
            self.on_message_channel(clear)
        } else {
            self.on_static_channel(channel_id, &payload)
        }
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
            self.on_security_pdu(data)
        }
    }

    /// A licensing or Standard Security Redirection PDU whose header was authenticated (it came
    /// through [`SecurityContext::unprotect_expecting`]). The flags are not covered by the MAC, so
    /// an attacker can add one to a verified PDU of another kind; such a PDU must therefore decode
    /// as what its flag says, or the session fails rather than hand the payload on as unknown
    /// data. A licensing PDU after the licensing phase (a `STATUS_VALID_CLIENT` alert, or the
    /// Demand Active) is a failure too, and so are both flags together.
    fn on_verified_security_pdu(&mut self, flags: u16, rest: &[u8]) -> Result<(), Error> {
        if flags & SEC_LICENSE_PKT != 0 && flags & SEC_REDIRECTION_PKT != 0 {
            return Err(Error::Invalid("licensing and redirection flags on one PDU"));
        }
        if flags & SEC_LICENSE_PKT != 0 {
            if self.licensing_done || matches!(self.state, State::Finalizing | State::Active) {
                return Err(Error::Invalid("licensing PDU after the licensing phase"));
            }
            let (pdu, tail) = LicensePdu::decode(rest)?;
            if !tail.is_empty() {
                return Err(Error::Invalid("octets after the licensing PDU"));
            }
            let event = Self::license_event(pdu);
            self.licensing_done |= matches!(event, Event::LicensingComplete);
            self.events.push_back(event);
        } else {
            let packet = ServerRedirectionPacket::decode(rest)?;
            self.events.push_back(Event::Redirect(packet));
        }
        Ok(())
    }

    /// A PDU on the I/O channel that starts with a Basic security header when no encryption is in
    /// force: licensing, handed out as an event or, when it does not decode, as unknown data (nothing
    /// here is authenticated). The Standard Security Redirection PDU is refused: 2.2.13.2.1 says it
    /// MUST NOT be sent at encryption level none and that the Enhanced Security form is used instead
    /// (the encrypted one is read in `on_secured`). The heartbeat, auto-detect and multitransport
    /// flags are not accepted here: 2.2.8.1.1.2.1 says they MUST NOT appear off the message channel.
    fn on_security_pdu(&mut self, data: Vec<u8>) -> Result<(), Error> {
        let Ok((header, rest)) = SecurityHeader::decode(&data, HeaderForm::Basic) else {
            self.events.push_back(Event::GlobalChannelData(data));
            return Ok(());
        };
        let flags = header.flags;
        let rest = rest.to_vec();
        if flags & SEC_ENCRYPT != 0 {
            self.events.push_back(Event::GlobalChannelData(data));
            return Ok(());
        }
        if flags & SEC_REDIRECTION_PKT != 0 && flags & SEC_LICENSE_PKT == 0 {
            return Err(Error::Invalid(
                "Standard Security Redirection PDU without encryption",
            ));
        }
        let event = if flags & SEC_LICENSE_PKT != 0 {
            match LicensePdu::decode(&rest) {
                Ok((pdu, [])) => Some(Self::license_event(pdu)),
                _ => None,
            }
        } else {
            None
        };
        self.licensing_done |= matches!(event, Some(Event::LicensingComplete));
        self.events
            .push_back(event.unwrap_or(Event::GlobalChannelData(data)));
        Ok(())
    }

    /// A PDU on the MCS message channel (2.2.1.4.5): the Initiate Multitransport Request
    /// (2.2.15.1), the Auto-Detect Request (2.2.14.3) or the Heartbeat (2.2.16.1), each under a
    /// Basic Security Header carrying its flag. Anything else is handed out whole as
    /// [`Event::ChannelData`].
    fn on_message_channel(&mut self, data: Vec<u8>) -> Result<(), Error> {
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
        let request = match &event {
            Some(Event::AutoDetect(r)) => Some(r.clone()),
            _ => None,
        };
        if let Some(Event::Multitransport(r)) = &event {
            self.transports
                .retain(|t| t.request.request_id != r.request_id);
            if self.transports.len() >= MAX_PENDING_TRANSPORTS {
                self.transports.remove(0);
            }
            self.transports.push(PendingTransport {
                request: *r,
                accepted: false,
            });
        }
        self.events
            .push_back(event.unwrap_or(Event::ChannelData { channel_id, data }));
        match request {
            Some(r) => self.on_autodetect_request(&r),
            None => Ok(()),
        }
    }

    // ---- network characteristics detection (3.2.5.14) ----------------------------------------

    /// The generation of the running bandwidth measurement when it is one that counts every
    /// frame received (`Bandwidth Measure Start` 0x0014).
    fn bw_generation_if_continuous(&self) -> Option<u32> {
        self.bw
            .filter(|b| b.kind == BwStartKind::Continuous && b.stopped_ms.is_none())
            .map(|b| b.generation)
    }

    /// Octets of a received Send Data Indication that count into the Byte Count store: those after
    /// the security header (3.2.5.14, 0x0014 step 3). A header is present when its encryption flag
    /// says so, and on the message channel; this is the crate's reading for the I/O channel
    /// without encryption, where only licensing PDUs carry one.
    fn counted_octets(&self, channel_id: u16, user_data: &[u8]) -> usize {
        let on_message = self.message_channel_id != 0 && channel_id == self.message_channel_id;
        let header = if let Some(ctx) = self.sec.as_ref() {
            let flags = user_data
                .get(..2)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            if flags & SEC_ENCRYPT == 0 {
                BASIC_HEADER_LEN
            } else if ctx.method() == EncryptionMethod::Fips {
                FIPS_HEADER_LEN
            } else {
                NON_FIPS_HEADER_LEN
            }
        } else if on_message {
            BASIC_HEADER_LEN
        } else {
            0
        };
        user_data.len().saturating_sub(header)
    }

    fn count_octets(&mut self, n: usize) {
        if let Some(b) = self.bw.as_mut().filter(|b| b.stopped_ms.is_none()) {
            b.bytes = b.bytes.saturating_add(n as u64);
        }
    }

    /// 3.2.5.14. The message is always handed out as [`Event::AutoDetect`] first; replies are
    /// queued only when [`Session::set_autodetect_answers`] is on. The network metrics of a
    /// result are stored either way.
    fn on_autodetect_request(&mut self, req: &AutoDetectRequest) -> Result<(), Error> {
        if let AutoDetectRequest::NetCharResult { form, .. } = req {
            match *form {
                NetCharForm::BaseAndAverageRtt {
                    base_rtt,
                    average_rtt,
                } => {
                    self.net_chars.base_rtt = Some(base_rtt);
                    self.net_chars.average_rtt = Some(average_rtt);
                }
                NetCharForm::BandwidthAndAverageRtt {
                    bandwidth,
                    average_rtt,
                } => {
                    self.net_chars.bandwidth = Some(bandwidth);
                    self.net_chars.average_rtt = Some(average_rtt);
                }
                NetCharForm::All {
                    base_rtt,
                    bandwidth,
                    average_rtt,
                } => {
                    self.net_chars = NetworkCharacteristics {
                        base_rtt: Some(base_rtt),
                        bandwidth: Some(bandwidth),
                        average_rtt: Some(average_rtt),
                    };
                }
            }
        }
        if !self.autodetect_answers {
            return Ok(());
        }
        match req {
            AutoDetectRequest::RttRequest {
                sequence_number, ..
            } => self.queue_autodetect(&AutoDetectResponse::RttResponse {
                sequence_number: *sequence_number,
            }),
            AutoDetectRequest::BwStart {
                kind: BwStartKind::ConnectTime,
                sequence_number,
            } if self.reconnect_net.is_some() => {
                // 3.2.5.14, 0x1014: the "or" branch. Send the Network Characteristics Sync and
                // skip starting the timer. The sequence number echoes the Start's: the text
                // says the most recent RTT Measure Request or Bandwidth Measure Stop, and
                // neither exists yet at this point (unverified reading).
                self.bw = None;
                let (bandwidth, rtt) = self.reconnect_net.unwrap_or_default();
                self.queue_autodetect(&AutoDetectResponse::NetCharSync {
                    sequence_number: *sequence_number,
                    bandwidth,
                    rtt,
                })
            }
            AutoDetectRequest::BwStart {
                kind,
                sequence_number,
            } => {
                // Every kind clears the stores and starts the timer; the connect-time kind is
                // answered with a Network Characteristics Sync instead when the caller supplied
                // previous values (the arm above). 0x0114 also saves the sequence number
                // (3.2.1.18) for the 0x0629 that is answered over the lossy tunnel.
                if *kind == BwStartKind::LossyUdp {
                    self.bw_sequence = Some(*sequence_number);
                }
                self.bw_generation = self.bw_generation.wrapping_add(1);
                self.bw = Some(BwMeasure {
                    kind: *kind,
                    started_ms: self.now_ms,
                    bytes: 0,
                    generation: self.bw_generation,
                    stopped_ms: None,
                });
                Ok(())
            }
            AutoDetectRequest::BwPayload { payload, .. } => {
                let n = (payload.len() as u64).saturating_add(AUTODETECT_PAYLOAD_HEADER);
                if let Some(b) = self.bw.as_mut().filter(|b| b.stopped_ms.is_none()) {
                    b.bytes = b.bytes.saturating_add(n);
                }
                Ok(())
            }
            AutoDetectRequest::BwStop {
                sequence_number,
                kind,
            } => self.on_bandwidth_stop(*sequence_number, kind),
            AutoDetectRequest::NetCharResult { .. } => Ok(()),
        }
    }

    /// A Bandwidth Measure Stop ends the measurement and, for the two forms that travel on the main
    /// connection, is answered with the timer and byte count. A stop with no measurement running
    /// is ignored. The lossy-UDP stop (0x0629) is answered only when its sequence number is the
    /// stored one, and the answer is a tunnel datagram for the lossy tunnel
    /// ([`Session::take_lossy_tunnel_datagrams`]), never a main-connection PDU.
    fn on_bandwidth_stop(&mut self, sequence_number: u16, kind: &BwStopKind) -> Result<(), Error> {
        if *kind == BwStopKind::LossyUdp {
            return self.answer_lossy_stop(sequence_number);
        }
        let Some(b) = self.bw.take() else {
            return Ok(());
        };
        let (response_kind, extra) = match kind {
            BwStopKind::ConnectTime { payload } => (
                BwResultsKind::ConnectTime,
                (payload.len() as u64).saturating_add(AUTODETECT_PAYLOAD_HEADER),
            ),
            BwStopKind::Continuous => (BwResultsKind::Continuous, 0),
            BwStopKind::LossyUdp => return Ok(()),
        };
        let delta = self.now_ms.saturating_sub(b.started_ms);
        self.queue_autodetect(&AutoDetectResponse::BwResults {
            sequence_number,
            kind: response_kind,
            time_delta: u32::try_from(delta).unwrap_or(u32::MAX),
            byte_count: u32::try_from(b.bytes.saturating_add(extra)).unwrap_or(u32::MAX),
        })
    }

    /// 3.2.5.14, 0x0629: a different sequence number than the store skips the answer (and leaves
    /// the measurement running). The timer stops at the first answer; a repeated Stop with the
    /// stored number is answered again with the same values, as in [`crate::tunnel::TunnelClient`].
    fn answer_lossy_stop(&mut self, sequence_number: u16) -> Result<(), Error> {
        if self.bw_sequence != Some(sequence_number) {
            return Ok(());
        }
        let now = self.now_ms;
        let Some(b) = self.bw.as_mut() else {
            return Ok(());
        };
        let stop = *b.stopped_ms.get_or_insert(now);
        let rsp = AutoDetectResponse::BwResults {
            sequence_number,
            kind: BwResultsKind::Continuous,
            time_delta: u32::try_from(stop.saturating_sub(b.started_ms)).unwrap_or(u32::MAX),
            byte_count: u32::try_from(b.bytes).unwrap_or(u32::MAX),
        };
        let datagram = TunnelPdu::Data {
            subheaders: alloc::vec![Subheader::AutoDetectResponse(rsp)],
            payload: Vec::new(),
        }
        .encode()?;
        self.lossy_outbox.push(datagram);
        Ok(())
    }

    fn queue_autodetect(&mut self, rsp: &AutoDetectResponse) -> Result<(), Error> {
        self.queue_protected(self.message_channel_id, SEC_AUTODETECT_RSP, &rsp.encode())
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

    /// A Data PDU whose Share Data Header carries a nonzero `compressedType` (2.2.8.1.1.1.2): the
    /// body is decompressed and the PDU rebuilt without compression, so everything after reads
    /// it as a plain one. The `compressedLength` is not checked against the data (peers disagree
    /// about what it counts, unverified); the body is everything after the 18 octets of the two
    /// headers.
    fn inflate_share_data(&mut self, mut data: Vec<u8>) -> Result<Vec<u8>, Error> {
        const HEADERS: usize = 18;
        let is_data = data.get(2).is_some_and(|t| t & 0x0F == PDUTYPE_DATAPDU);
        let octet = match data.get(15) {
            Some(&o) if is_data && data.len() >= HEADERS && o != 0 => o,
            _ => return Ok(data),
        };
        let body = self.bulk_inflate(octet, &data[HEADERS..], "compressed share data PDU")?;
        let total = u16::try_from(HEADERS + body.len())
            .map_err(|_| Error::TooLong("decompressed share data PDU"))?;
        data.truncate(HEADERS);
        data[0..2].copy_from_slice(&total.to_le_bytes());
        data[15] = 0;
        data[16] = 0;
        data[17] = 0;
        data.extend_from_slice(&body);
        Ok(data)
    }

    fn on_share(&mut self, data: Vec<u8>) -> Result<(), Error> {
        let data = self.inflate_share_data(data)?;
        if self.state == State::AwaitDemandActive {
            if let Ok(SharePdu::DemandActive(d)) = SharePdu::decode(&data) {
                return self.on_demand_active(d);
            }
            if let Ok(r) = EnhancedServerRedirection::decode(&data) {
                self.events.push_back(Event::Redirect(r.packet));
                return Ok(());
            }
            // A server that takes long to prepare the destination sends Status Info PDUs before
            // the Demand Active (2.2.5.2, 3.2.5.7.2).
            if let Ok(SharePdu::Data(DataPdu {
                body:
                    DataBody::Other {
                        pdu_type2: PDUTYPE2_STATUS_INFO,
                        data: body,
                    },
                ..
            })) = SharePdu::decode(&data)
            {
                if let Ok(status) = StatusInfo::decode(&body) {
                    self.events.push_back(Event::StatusInfo(status));
                    return Ok(());
                }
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
        // 5.3.6.1.1: salted MACs are "dictated by capability flags in the General Capability
        // Set" sent by both sides. Read here as: this end signs salted only when both lists
        // advertise `ENC_SALTED_CHECKSUM` (unverified against a server). The Confirm Active that
        // follows is already signed that way; a receiver follows the flag of each packet.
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
        let salted = ours && salted_flag(&d.capabilities);
        if let Some(ctx) = self.sec.as_mut() {
            ctx.set_salted_mac(salted);
        }
        self.read_server_channel_caps(&d.capabilities);
        let bitmap = d.capabilities.iter().find_map(|c| match c {
            CapabilitySet::Bitmap(b) => Some(*b),
            _ => None,
        });
        self.server_bitmap_host_support = d.capabilities.iter().any(|c| {
            matches!(c, CapabilitySet::BitmapCacheHostSupport(h)
                if h.cache_version == TS_BITMAPCACHE_REV2)
        });
        self.events.push_back(Event::DemandActive {
            share_id: d.share_id,
        });
        self.events.push_back(Event::ServerCapabilities {
            capabilities: d.capabilities,
            session_id: d.session_id,
        });
        if let Some(b) = bitmap {
            let size = (b.desktop_width, b.desktop_height);
            if self.desktop.is_some_and(|old| old != size) {
                self.events.push_back(Event::DesktopResize {
                    width: b.desktop_width,
                    height: b.desktop_height,
                    bits_per_pixel: b.preferred_bits_per_pixel,
                });
            }
            self.desktop = Some(size);
        }
        self.confirm_and_finalize()
    }

    /// Take what the server's Demand Active says about static channels: the Remote Programs and
    /// Window List sets (kept when they decode) and the `VCChunkSize`. 3.1.5.2.1: with no
    /// `VCChunkSize` in either Virtual Channel set the data is at most 1600 octets; with one in
    /// both, at most the server's value. A server value outside 1600..=16256 (2.2.7.1.10) is not
    /// used.
    fn read_server_channel_caps(&mut self, server: &[CapabilitySet]) {
        self.server_remote_programs = None;
        self.server_window_list = None;
        for c in server {
            if let CapabilitySet::Unknown { cap_type, data } = c {
                let Some(bytes) = unknown_set_bytes(*cap_type, data) else {
                    continue;
                };
                if *cap_type == CAPSTYPE_RAIL {
                    self.server_remote_programs = RemoteProgramsCaps::decode(&bytes).ok();
                } else if *cap_type == CAPSTYPE_WINDOW {
                    self.server_window_list = WindowListCaps::decode(&bytes).ok();
                }
            }
        }
        self.chan_bulk.server_flags = server
            .iter()
            .find_map(|c| match c {
                CapabilitySet::VirtualChannel(v) => Some(v.flags),
                _ => None,
            })
            .unwrap_or(0);
        let chunk_of = |caps: &[CapabilitySet]| {
            caps.iter().find_map(|c| match c {
                CapabilitySet::VirtualChannel(v) => Some(v.vc_chunk_size),
                _ => None,
            })
        };
        let ours = if self.config.capabilities.is_empty() {
            chunk_of(&default_capabilities(1024, 768))
        } else {
            chunk_of(&self.config.capabilities)
        };
        self.send_chunk = match (ours.flatten(), chunk_of(server).flatten()) {
            (Some(_), Some(s)) if (SERVER_VC_CHUNK_MIN..=SERVER_VC_CHUNK_MAX).contains(&s) => {
                usize::try_from(s).unwrap_or(SEND_CHUNK)
            }
            _ => SEND_CHUNK,
        };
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
            PDUTYPE2_SHUTDOWN_DENIED => {
                if !body.is_empty() {
                    return Err(Error::Invalid(
                        "octets after the Shutdown Request Denied PDU",
                    ));
                }
                Event::ShutdownDenied
            }
            PDUTYPE2_STATUS_INFO => Event::StatusInfo(StatusInfo::decode(body)?),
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
        let fips = self
            .sec
            .as_ref()
            .is_some_and(|c| c.method() == EncryptionMethod::Fips);
        let (pdu, _) = OutputPdu::decode(frame, fips)?;
        let plain = match (self.sec.as_mut(), pdu.security.signature) {
            (Some(ctx), Some(signature)) if fips => {
                // 2.2.9.1.2.1: the same MAC and padding as the slow-path FIPS header, carried in
                // `fipsInformation` and `dataSignature`; rebuilt into the header the slow path reads.
                let info = pdu
                    .security
                    .fips
                    .ok_or(Error::Invalid("fast-path FIPS information"))?;
                let mut wire = Vec::with_capacity(FIPS_HEADER_LEN + pdu.updates.len());
                SecurityHeader {
                    flags: SEC_ENCRYPT,
                    flags_hi: 0,
                    mac: Mac::Fips {
                        version: info.version,
                        pad_len: info.pad_len,
                        data_signature: signature,
                    },
                }
                .encode_into(&mut wire);
                wire.extend_from_slice(&pdu.updates);
                ctx.unprotect_expecting(&wire, EncryptionPolicy::Required)?
                    .1
            }
            (Some(ctx), Some(signature)) => {
                // 2.2.9.1.2: `dataSignature` is the MAC of 5.3.6 over the decrypted updates. The
                // slow-path routine is reused by rebuilding the header it reads.
                let mut flags = SEC_ENCRYPT;
                if pdu.security.secure_checksum {
                    flags |= SEC_SECURE_CHECKSUM;
                }
                let mut wire = Vec::with_capacity(12 + pdu.updates.len());
                SecurityHeader {
                    flags,
                    flags_hi: 0,
                    mac: Mac::NonFips(signature),
                }
                .encode_into(&mut wire);
                wire.extend_from_slice(&pdu.updates);
                ctx.unprotect_expecting(&wire, EncryptionPolicy::Required)?
                    .1
            }
            (Some(_), None) if self.level >= LEVEL_CLIENT_COMPATIBLE => {
                return Err(Error::Invalid("fast-path update PDU must be encrypted"));
            }
            (None, Some(_)) => return Err(Error::Unsupported("encrypted fast-path updates")),
            _ => pdu.updates,
        };
        if self.bw_generation_if_continuous().is_some() {
            // The octets after the fast-path header and signature (3.2.5.14).
            self.count_octets(plain.len());
        }
        for u in parse_fast_updates(&plain)? {
            // 2.2.9.1.2.1: `compressionFlags` are those of the Share Data Header; `size` counts
            // the compressed data. Each update is decompressed before reassembly (that
            // compression applies per fragment is this crate's reading, unverified).
            let inflated;
            let u = match u.compression_flags {
                Some(flags) => {
                    inflated = self.bulk_inflate(flags, u.data, "compressed fast-path update")?;
                    FastUpdate {
                        compression_flags: None,
                        data: &inflated,
                        ..u
                    }
                }
                None => u,
            };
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
        let mut capabilities = if self.config.capabilities.is_empty() {
            // 2.2.7.1.2: the Bitmap set names "the desktop in the session", which is the size of the Demand Active
            // just answered (`on_demand_active` stored it), not a fixed one.
            let (w, h) = self.desktop.unwrap_or((1024, 768));
            default_capabilities(w, h)
        } else {
            self.config.capabilities.clone()
        };
        if let Some(r) = self.rail {
            capabilities.retain(|c| {
                !matches!(c, CapabilitySet::Unknown { cap_type, .. }
                    if *cap_type == CAPSTYPE_RAIL || *cap_type == CAPSTYPE_WINDOW)
            });
            let window = self
                .server_window_list
                .map_or(r.window, |server| r.window.confirm(&server));
            for (cap_type, encoded) in [
                (CAPSTYPE_RAIL, r.caps.encode()?),
                (CAPSTYPE_WINDOW, window.encode()?),
            ] {
                capabilities.push(CapabilitySet::Unknown {
                    cap_type,
                    data: encoded[4..].to_vec(),
                });
            }
        }
        let send_keys = self.advertise_persistent_keys(&mut capabilities);
        let key_lists = if send_keys {
            PersistentKeyList::sequence(&self.persistent_keys)?
        } else {
            Vec::new()
        };
        let confirm = ConfirmActive {
            pdu_source: self.user_id,
            share_id: self.share_id,
            originator_id: SERVER_CHANNEL_ID,
            source_descriptor: self.config.source_descriptor.clone(),
            capabilities,
        };
        self.queue_protected(self.io_channel_id, 0, &confirm.encode()?)?;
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
        // 3.2.5.3.16 and .17: after the Request Control, before the Font List.
        for list in key_lists {
            self.queue_data_pdu(DataBody::Other {
                pdu_type2: PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST,
                data: list.encode()?,
            })?;
        }
        self.queue_data_pdu(DataBody::FontList(FontEntries::FONT_LIST_DEFAULT))?;
        self.confirm_sent = true;
        self.state = State::Finalizing;
        Ok(())
    }

    /// Make the Bitmap Cache Revision 2 set of a Confirm Active say what the session is about to
    /// do with the caller's persistent keys, and return whether a Persistent Key List follows:
    /// only for the first activation and only to a server with Bitmap Cache Host Support
    /// (2.2.1.17). `PERSISTENT_KEYS_EXPECTED_FLAG` is set exactly then. The persistence bit of
    /// each cache that has keys is set whenever the server has that support, so that it stays
    /// set in a reactivation (this crate's reading: the cache is still persistent). Without keys
    /// the list is left as the caller configured it.
    fn advertise_persistent_keys(&self, capabilities: &mut [CapabilitySet]) -> bool {
        if self.persistent_keys.iter().all(Vec::is_empty) {
            return false;
        }
        let send = !self.confirm_sent && self.server_bitmap_host_support;
        for set in capabilities {
            let CapabilitySet::BitmapCacheRev2(cache) = set else {
                continue;
            };
            if send {
                cache.cache_flags |= PERSISTENT_KEYS_EXPECTED_FLAG;
            } else {
                cache.cache_flags &= !PERSISTENT_KEYS_EXPECTED_FLAG;
            }
            if self.server_bitmap_host_support {
                for (cell, keys) in cache.cells.iter_mut().zip(&self.persistent_keys) {
                    cell.persistent |= !keys.is_empty();
                }
            }
        }
        send
    }

    /// The Bitmap Cache Revision 2 set the Confirm Active is built from.
    fn bitmap_cache_rev2(&self) -> Option<&BitmapCacheRev2> {
        // [`default_capabilities`], used when the configuration is empty, has none.
        self.config.capabilities.iter().find_map(|c| match c {
            CapabilitySet::BitmapCacheRev2(v) => Some(v),
            _ => None,
        })
    }

    /// Hand over the keys of the caller's persistent bitmap cache (MS-RDPBCGR 3.2.1.14 and
    /// .15), by cache and in entry order; empty lists take them back. With a server that
    /// advertises Bitmap Cache Host Support, the Confirm Active of the first activation sets
    /// `PERSISTENT_KEYS_EXPECTED_FLAG` and the persistence bit of each cache with keys, and the
    /// Persistent Key List PDUs follow the Request Control ([`PersistentKeyList::sequence`]).
    /// Nothing is sent to a server without that support, nor in a reactivation.
    ///
    /// The caller's [`Config::capabilities`] must hold a Bitmap Cache Revision 2 set
    /// ([`CapabilityProfile::with_orders`] builds one) with room for the keys.
    ///
    /// # Errors
    /// [`Error::Invalid`] after the first Confirm Active, in a failed or disconnected session,
    /// without that capability set, or for a cache with more keys than the set gives it
    /// entries; [`Error::TooLong`] for more keys than a Persistent Key List can announce.
    pub fn set_persistent_keys(&mut self, keys: PersistentKeys) -> Result<(), Error> {
        if self.confirm_sent || matches!(self.state, State::Failed | State::Disconnected) {
            return Err(Error::Invalid(
                "persistent keys after the capability exchange",
            ));
        }
        if keys.iter().any(|k| !k.is_empty()) {
            let cache = self
                .bitmap_cache_rev2()
                .ok_or(Error::Invalid("persistent keys without a revision 2 cache"))?;
            let fits = keys.iter().enumerate().all(|(i, list)| {
                list.is_empty()
                    || cache.cells.get(i).is_some_and(|c| {
                        u32::try_from(list.len()).is_ok_and(|n| n <= c.num_entries)
                    })
            });
            if !fits {
                return Err(Error::Invalid("more persistent keys than cache entries"));
            }
            PersistentKeyList::sequence(&keys)?;
        }
        self.persistent_keys = keys;
        Ok(())
    }

    /// Queue a client drawing-order error PDU (MS-RDPEGDI 2.2.2.3): the caller, which executes
    /// the orders, decides that one failed. Returns whether a PDU was queued: after an
    /// offscreen, `DrawNineGrid` or GDI+ error the client ignores further errors of that kind
    /// (3.2.5.2.2 to 3.2.5.2.4), so a second call for it queues nothing. A Bitmap Cache Error
    /// is queued every time (a server honours up to five, 3.3.5.2.1). The PDU is not
    /// compressed.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the session is [`State::Active`], or for a Bitmap Cache Error
    /// without a Bitmap Cache Revision 2 set in [`Config::capabilities`], naming a cache the set
    /// does not have or giving it more entries than the set does (2.2.2.3.1.1.1);
    /// [`Error::TooLong`] for more than 255 blocks.
    pub fn send_drawing_error(&mut self, error: &ClientErrorPdu) -> Result<bool, Error> {
        if self.state != State::Active {
            return Err(Error::Invalid("error PDU before the session is active"));
        }
        if let ClientErrorPdu::BitmapCache(infos) = error {
            let cache = self.bitmap_cache_rev2().ok_or(Error::Invalid(
                "bitmap cache error without a revision 2 cache",
            ))?;
            for info in infos {
                let cell = cache
                    .cells
                    .get(usize::from(info.cache_id))
                    .ok_or(Error::Invalid("bitmap cache error for an unknown cache"))?;
                if info.flags & BC_ERR_NEWNUMENTRIES_VALID != 0
                    && info.new_num_entries > cell.num_entries
                {
                    return Err(Error::Invalid("NewNumEntries above the advertised size"));
                }
            }
        }
        let bit = disable_bit(error);
        if self.drawing_disabled & bit != 0 {
            return Ok(false);
        }
        self.queue_data_pdu(DataBody::Other {
            pdu_type2: error.pdu_type2(),
            data: error.encode()?,
        })?;
        self.drawing_disabled |= bit;
        Ok(true)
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
        self.queue_protected(self.io_channel_id, 0, &pdu.encode()?)
    }

    /// Wrap `payload` for the client-to-server direction: encrypted and signed behind a non-FIPS
    /// (or FIPS) header under Standard RDP Security, a Basic header when `flags` is non-zero without it, the
    /// bare payload otherwise.
    fn queue_protected(
        &mut self,
        channel_id: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.queue_protected_with(channel_id, flags, payload, PRIORITY_HIGH)
    }

    /// [`Self::queue_protected`] with the MCS `dataPriority` of the Send Data Request.
    fn queue_protected_with(
        &mut self,
        channel_id: u16,
        flags: u16,
        payload: &[u8],
        priority: u8,
    ) -> Result<(), Error> {
        // Everything that can refuse the packet is checked before `protect` moves the RC4 stream
        // and the MAC counter: a caller error must not cost the connection its keystream.
        let overhead = if let Some(ctx) = self.sec.as_ref() {
            if ctx.method() == EncryptionMethod::Fips {
                // The FIPS header, and up to 7 octets of padding.
                FIPS_HEADER_LEN + 7
            } else {
                NON_FIPS_HEADER_LEN
            }
        } else if flags != 0 {
            BASIC_HEADER_LEN
        } else {
            0
        };
        if payload.len() + overhead > MAX_USER_DATA {
            return Err(Error::TooLong("userData"));
        }
        let data = if let Some(ctx) = self.sec.as_mut() {
            ctx.protect(flags, payload)?
        } else if flags == 0 {
            payload.to_vec()
        } else {
            let mut v = Vec::with_capacity(4 + payload.len());
            SecurityHeader::basic(flags).encode_into(&mut v);
            v.extend_from_slice(payload);
            v
        };
        let encrypted = self.sec.is_some();
        let result = self.queue_send_data_with(channel_id, data, priority);
        if result.is_err() && encrypted {
            // The RC4 stream advanced for a packet that was never queued.
            self.abort();
        }
        result
    }

    fn queue_send_data(&mut self, channel_id: u16, user_data: Vec<u8>) -> Result<(), Error> {
        self.queue_send_data_with(channel_id, user_data, PRIORITY_HIGH)
    }

    fn queue_send_data_with(
        &mut self,
        channel_id: u16,
        user_data: Vec<u8>,
        priority: u8,
    ) -> Result<(), Error> {
        let pdu = McsPdu::SendData {
            indication: false,
            initiator: self.user_id,
            channel_id,
            data_priority: priority,
            segmentation: SEGMENTATION_BEGIN_END,
            user_data,
        };
        self.tx.push_back(pdu.to_packet()?);
        Ok(())
    }
}

/// Decode Base64 text (RFC 4648 section 4: the alphabet of its Table 1, padded to whole quanta of
/// four characters; no whitespace). Non-zero bits in the unused tail of the final quantum are
/// not refused. The size is bounded by [`MAX_CERTIFICATE_DER`] plus the container framing.
fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    let chars = text.as_bytes();
    if chars.len() % 4 != 0 || chars.is_empty() {
        return Err(Error::Invalid("Base64 length"));
    }
    if chars.len() / 4 * 3 > MAX_CERTIFICATE_DER + 64 {
        return Err(Error::TooLong("Base64 text"));
    }
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(chars.len() / 4 * 3);
    let last = chars.len() / 4 - 1;
    for (i, q) in chars.chunks_exact(4).enumerate() {
        let pad = if i == last {
            q.iter().rev().take_while(|&&c| c == b'=').count()
        } else {
            0
        };
        if pad > 2 {
            return Err(Error::Invalid("Base64 padding"));
        }
        let mut acc = 0u32;
        for &c in &q[..4 - pad] {
            acc = (acc << 6) | value(c).ok_or(Error::Invalid("Base64 character"))?;
        }
        acc <<= 6 * u32::try_from(pad).unwrap_or(0);
        let [_, o1, o2, o3] = acc.to_be_bytes();
        out.extend_from_slice(&[o1, o2, o3][..3 - pad]);
    }
    Ok(out)
}
