//! The Remote Desktop Gateway protocol over the RPC transport (RDGSP) of MS-TSGU: the `TsProxy*`
//! calls, the `TSG_PACKET` family of 2.2.9 in NDR, and a sans-I/O [`TsProxyClient`] over
//! [`crate::rpce`].
//!
//! **What was read** (through `openspecs_read`, 2026-12-04): MS-TSGU 2.2.1.1, 2.2.2.1, 2.2.5.2.x
//! (through the full IDL in appendix A, which carries every constant), 2.2.6.2, 2.2.9.1, 2.2.9.2 and
//! 2.2.9.2.1.1 to 2.2.9.2.1.11, 2.2.9.3, 2.2.9.4.1 to 2.2.9.4.3, 3.2.6.1.1 to 3.2.6.3.3, 3.6.4,
//! 3.6.5.1 to 3.6.5.5, 4.1.1 and 6. The IDL is the authority for the NDR layout; the NDR rules
//! themselves (C706 chapter 14) are not in any corpus the tools reach, so every octet layout here is
//! derived from the IDL and **unverified** against a Windows gateway (`docs/notes/tsgu_rpc.md`).
//!
//! # What is here
//!
//! * [`TsgPacket`] and the structures it holds, each with an NDR encoder and decoder.
//! * [`Call`] and [`Return`]: the request and response stubs of opnums 1 to 4 and 6 to 9. The two
//!   pipe calls (8 and 9) bypass NDR (2.2.9.3, 2.2.9.4) and are encoded as the text lays them out.
//! * [`TsProxyClient`]: the client's call sequence of 3.6.4 with the state rules of the return
//!   tables in 3.2.6, the receive pipe, the pending administrative message call and the shutdown
//!   sequence.
//!
//! # What is not here
//!
//! The HTTP carriage of the RPC (MS-RPCH, the `RPC_IN_DATA` and `RPC_OUT_DATA` channels), the TLS
//! connection, the security provider of the RPC bind (a caller [`crate::rpce::Auth`]), the
//! statement of health and its cryptography, and the target server session.
//!
//! # Untrusted data and credentials
//!
//! Every field is the peer's. Errors carry static text. `Debug` of the cookie, response data, relayed
//! data and statement of health prints lengths only.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::ndr::{Reader, Writer, len32, wide_units};
use crate::rpce::{self, CallKind, SyntaxId, Uuid};
use crate::tsgu::Opaque;

/// The interface `44e265dd-7daf-42cd-8560-3cdb6e7a2729` version 1.3 (appendix A).
pub const TS_PROXY_INTERFACE: SyntaxId = SyntaxId::new(
    Uuid::from_fields(
        0x44e2_65dd,
        0x7daf,
        0x42cd,
        [0x85, 0x60, 0x3c, 0xdb, 0x6e, 0x7a, 0x27, 0x29],
    ),
    1,
    3,
);

/// `TSG_PACKET_TYPE_HEADER`.
pub const TSG_PACKET_TYPE_HEADER: u32 = 0x0000_4844;
/// `TSG_PACKET_TYPE_VERSIONCAPS`.
pub const TSG_PACKET_TYPE_VERSIONCAPS: u32 = 0x0000_5643;
/// `TSG_PACKET_TYPE_QUARCONFIGREQUEST`.
pub const TSG_PACKET_TYPE_QUARCONFIGREQUEST: u32 = 0x0000_5143;
/// `TSG_PACKET_TYPE_QUARREQUEST`.
pub const TSG_PACKET_TYPE_QUARREQUEST: u32 = 0x0000_5152;
/// `TSG_PACKET_TYPE_RESPONSE`.
pub const TSG_PACKET_TYPE_RESPONSE: u32 = 0x0000_5052;
/// `TSG_PACKET_TYPE_QUARENC_RESPONSE`.
pub const TSG_PACKET_TYPE_QUARENC_RESPONSE: u32 = 0x0000_4552;
/// `TSG_PACKET_TYPE_CAPS_RESPONSE`.
pub const TSG_PACKET_TYPE_CAPS_RESPONSE: u32 = 0x0000_4350;
/// `TSG_PACKET_TYPE_MSGREQUEST_PACKET`.
pub const TSG_PACKET_TYPE_MSGREQUEST_PACKET: u32 = 0x0000_4752;
/// `TSG_PACKET_TYPE_MESSAGE_PACKET`.
pub const TSG_PACKET_TYPE_MESSAGE_PACKET: u32 = 0x0000_4750;
/// `TSG_PACKET_TYPE_AUTH`.
pub const TSG_PACKET_TYPE_AUTH: u32 = 0x0000_4054;
/// `TSG_PACKET_TYPE_REAUTH`.
pub const TSG_PACKET_TYPE_REAUTH: u32 = 0x0000_5250;
/// `TSG_CAPABILITY_TYPE_NAP`.
pub const TSG_CAPABILITY_TYPE_NAP: u32 = 1;
/// `TSG_ASYNC_MESSAGE_CONSENT_MESSAGE`.
pub const TSG_ASYNC_MESSAGE_CONSENT_MESSAGE: u32 = 1;
/// `TSG_ASYNC_MESSAGE_SERVICE_MESSAGE`.
pub const TSG_ASYNC_MESSAGE_SERVICE_MESSAGE: u32 = 2;
/// `TSG_ASYNC_MESSAGE_REAUTH`.
pub const TSG_ASYNC_MESSAGE_REAUTH: u32 = 3;
/// `TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST`.
pub const TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST: u32 = 1;
/// `TSG_TUNNEL_CANCEL_ASYNC_MSG_REQUEST`.
pub const TSG_TUNNEL_CANCEL_ASYNC_MSG_REQUEST: u32 = 2;
/// `TSG_NAP_CAPABILITY_QUAR_SOH`.
pub const TSG_NAP_CAPABILITY_QUAR_SOH: u32 = 1;
/// `TSG_NAP_CAPABILITY_IDLE_TIMEOUT`.
pub const TSG_NAP_CAPABILITY_IDLE_TIMEOUT: u32 = 2;
/// `TSG_MESSAGING_CAP_CONSENT_SIGN`.
pub const TSG_MESSAGING_CAP_CONSENT_SIGN: u32 = 4;
/// `TSG_MESSAGING_CAP_SERVICE_MSG`.
pub const TSG_MESSAGING_CAP_SERVICE_MSG: u32 = 8;
/// `TSG_MESSAGING_CAP_REAUTH`.
pub const TSG_MESSAGING_CAP_REAUTH: u32 = 0x10;
/// `ComponentId` of `TSG_PACKET_HEADER`, "TS Gateway Transport" (2.2.9.2.1.1).
pub const TSG_COMPONENT_ID: u16 = 0x5452;

/// `MAX_RESOURCE_NAMES`.
pub const MAX_RESOURCE_NAMES: usize = 50;
/// The most alternate resource names (`range(0, 3)`).
pub const MAX_ALTERNATE_NAMES: usize = 3;
/// The most capabilities (`range(0, 32)`).
pub const MAX_CAPABILITIES: usize = 32;
/// The most characters in a `machineName`, with its terminator (`range(0, 512 + 1)`).
pub const MAX_MACHINE_NAME: usize = 513;
/// The most octets of `data` in a `TSG_PACKET_QUARREQUEST` (`range(0, 8000)`).
pub const MAX_QUAR_DATA: usize = 8000;
/// The most octets of `responseData` (`range(0, 24000)`).
pub const MAX_RESPONSE_DATA: usize = 24_000;
/// The most characters of `certChainData` (`range(0, 24000)`).
pub const MAX_CERT_CHAIN: usize = 24_000;
/// The most octets of a `cookie` (`range(0, 65536)`).
pub const MAX_COOKIE: usize = 65_536;
/// The most characters of a message (`range(0, 65536)`).
pub const MAX_MESSAGE_CHARS: usize = 65_536;
/// The longest resource name this module reads: a host name and its terminator, with room.
pub const MAX_RESOURCE_NAME_CHARS: usize = 1024;
/// The largest `pRpcMessage` (`max_is(32767)`, so 32768 octets).
pub const MAX_PIPE_MESSAGE: usize = 32_768;

/// `E_PROXY_INTERNALERROR`.
pub const E_PROXY_INTERNALERROR: u32 = 0x8007_59D8;
/// `E_PROXY_RAP_ACCESSDENIED`.
pub const E_PROXY_RAP_ACCESSDENIED: u32 = 0x8007_59DA;
/// `E_PROXY_NAP_ACCESSDENIED`.
pub const E_PROXY_NAP_ACCESSDENIED: u32 = 0x8007_59DB;
/// `E_PROXY_QUARANTINE_ACCESSDENIED`.
pub const E_PROXY_QUARANTINE_ACCESSDENIED: u32 = 0x8007_59ED;
/// `ERROR_GRACEFUL_DISCONNECT`.
pub const ERROR_GRACEFUL_DISCONNECT: u32 = 0x0000_04CA;
/// `ERROR_ACCESS_DENIED`.
pub const ERROR_ACCESS_DENIED: u32 = 5;
/// `HRESULT_FROM_WIN32(RPC_S_CALL_CANCELLED)`.
pub const RPC_S_CALL_CANCELLED_HRESULT: u32 = 0x8007_071A;

/// The opnum of `TsProxyCreateTunnel`.
pub const OPNUM_CREATE_TUNNEL: u16 = 1;
/// The opnum of `TsProxyAuthorizeTunnel`.
pub const OPNUM_AUTHORIZE_TUNNEL: u16 = 2;
/// The opnum of `TsProxyMakeTunnelCall`.
pub const OPNUM_MAKE_TUNNEL_CALL: u16 = 3;
/// The opnum of `TsProxyCreateChannel`.
pub const OPNUM_CREATE_CHANNEL: u16 = 4;
/// The opnum of `TsProxyCloseChannel`.
pub const OPNUM_CLOSE_CHANNEL: u16 = 6;
/// The opnum of `TsProxyCloseTunnel`.
pub const OPNUM_CLOSE_TUNNEL: u16 = 7;
/// The opnum of `TsProxySetupReceivePipe`.
pub const OPNUM_SETUP_RECEIVE_PIPE: u16 = 8;
/// The opnum of `TsProxySendToServer`.
pub const OPNUM_SEND_TO_SERVER: u16 = 9;

/// An RPC context handle as it crosses the wire: 20 octets, the attributes and a UUID (C706
/// appendix N). Opaque to this module; the client stores and returns it.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct ContextHandle(pub [u8; 20]);

impl ContextHandle {
    /// Whether every octet is zero (the "NULL" handle a server returns from a close).
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

impl fmt::Debug for ContextHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContextHandle({} octets)", self.0.len())
    }
}

fn put_handle(w: &mut Writer, h: &ContextHandle) {
    w.align(4);
    w.raw(&h.0);
}

fn read_handle(r: &mut Reader<'_>) -> Result<ContextHandle, Error> {
    r.align(4)?;
    let mut a = [0u8; 20];
    a.copy_from_slice(r.take(20)?);
    Ok(ContextHandle(a))
}

/// `TSG_PACKET_VERSIONCAPS`: the version and the NAP capability words. Each capability is
/// `TSG_PACKET_CAPABILITIES` with `capabilityType` 1 and a `TSG_CAPABILITY_NAP` (the only union
/// arm).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionCaps {
    /// `tsgHeader.ComponentId`.
    pub component_id: u16,
    /// `tsgHeader.PacketId` (unused).
    pub header_packet_id: u16,
    /// The `capabilities` word of each `TSG_CAPABILITY_NAP`.
    pub capabilities: Vec<u32>,
    /// `majorVersion`.
    pub major: u16,
    /// `minorVersion`.
    pub minor: u16,
    /// `quarantineCapabilities`.
    pub quarantine: u16,
}

impl VersionCaps {
    /// The packet of the 4.1.1 example: version 1.1, one NAP capability `capabilities`.
    #[must_use]
    pub fn new(capabilities: u32) -> Self {
        Self {
            component_id: TSG_COMPONENT_ID,
            header_packet_id: 0,
            capabilities: vec![capabilities],
            major: 1,
            minor: 1,
            quarantine: 0,
        }
    }
}

/// `TSG_REDIRECTION_FLAGS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct RedirectionFlags {
    /// `enableAllRedirections`.
    pub enable_all: bool,
    /// `disableAllRedirections`.
    pub disable_all: bool,
    /// `driveRedirectionDisabled`.
    pub drive_disabled: bool,
    /// `printerRedirectionDisabled`.
    pub printer_disabled: bool,
    /// `portRedirectionDisabled`.
    pub port_disabled: bool,
    /// `reserved`.
    pub reserved: bool,
    /// `clipboardRedirectionDisabled`.
    pub clipboard_disabled: bool,
    /// `pnpRedirectionDisabled`.
    pub pnp_disabled: bool,
}

/// `TSG_PACKET_QUARREQUEST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarRequest {
    /// `flags`: any value on send, ignored on receipt.
    pub flags: u32,
    /// `machineName`; empty is sent as a `NULL` pointer with `nameLength` 0.
    pub machine_name: String,
    /// `data`: the nonce and the encrypted statement of health, or `None`.
    pub data: Option<Opaque>,
}

/// `TSG_PACKET_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketResponse {
    /// `flags`.
    pub flags: u32,
    /// `reserved`.
    pub reserved: u32,
    /// `responseData`, empty for `NULL`.
    pub response_data: Opaque,
    /// `redirectionFlags`.
    pub redirection: RedirectionFlags,
}

/// `TSG_PACKET_QUARENC_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarEncResponse {
    /// `flags` (MUST be 0).
    pub flags: u32,
    /// `certChainData`, `None` for a `NULL` pointer (`certChainLen` 0).
    pub cert_chain: Option<String>,
    /// `nonce`, a GUID in wire order.
    pub nonce: [u8; 16],
    /// `versionCaps`.
    pub version_caps: Option<VersionCaps>,
}

/// `TSG_PACKET_STRING_MESSAGE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringMessage {
    /// `isDisplayMandatory`.
    pub display_mandatory: bool,
    /// `isConsentMandatory`.
    pub consent_mandatory: bool,
    /// `msgBuffer` as text, without its terminator.
    pub text: String,
}

/// The arms of `TSG_PACKET_TYPE_MESSAGE_UNION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageBody {
    /// `consentMessage` (`TSG_ASYNC_MESSAGE_CONSENT_MESSAGE`).
    Consent(StringMessage),
    /// `serviceMessage` (`TSG_ASYNC_MESSAGE_SERVICE_MESSAGE`).
    Service(StringMessage),
    /// `reauthMessage` (`TSG_ASYNC_MESSAGE_REAUTH`): the tunnel context to send back.
    Reauth {
        /// `tunnelContext`.
        tunnel_context: u64,
    },
}

impl MessageBody {
    const fn msg_type(&self) -> u32 {
        match self {
            Self::Consent(_) => TSG_ASYNC_MESSAGE_CONSENT_MESSAGE,
            Self::Service(_) => TSG_ASYNC_MESSAGE_SERVICE_MESSAGE,
            Self::Reauth { .. } => TSG_ASYNC_MESSAGE_REAUTH,
        }
    }
}

/// `TSG_PACKET_MSG_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgResponse {
    /// `msgID` (unused).
    pub msg_id: u32,
    /// `isMsgPresent`.
    pub is_present: bool,
    /// `msgType` and `messagePacket`.
    pub message: MessageBody,
}

/// `TSG_PACKET_AUTH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketAuth {
    /// `TSGVersionCaps`.
    pub version_caps: VersionCaps,
    /// `cookie`.
    pub cookie: Opaque,
}

/// `TSG_INITIAL_PACKET_TYPE_UNION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialPacket {
    /// `packetVersionCaps`.
    VersionCaps(VersionCaps),
    /// `packetAuth`.
    Auth(PacketAuth),
}

impl InitialPacket {
    const fn id(&self) -> u32 {
        match self {
            Self::VersionCaps(_) => TSG_PACKET_TYPE_VERSIONCAPS,
            Self::Auth(_) => TSG_PACKET_TYPE_AUTH,
        }
    }
}

/// `TSG_PACKET_REAUTH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketReauth {
    /// `tunnelContext`.
    pub tunnel_context: u64,
    /// `packetId` and `TSGInitialPacket`.
    pub initial: InitialPacket,
}

/// `TSG_PACKET`: the discriminated union every tunnel call carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsgPacket {
    /// `packetHeader`.
    Header {
        /// `ComponentId`.
        component_id: u16,
        /// `PacketId`.
        packet_id: u16,
    },
    /// `packetVersionCaps`.
    VersionCaps(VersionCaps),
    /// `packetQuarConfigRequest`.
    QuarConfigRequest {
        /// `flags`.
        flags: u32,
    },
    /// `packetQuarRequest`.
    QuarRequest(QuarRequest),
    /// `packetResponse`.
    Response(PacketResponse),
    /// `packetQuarEncResponse`.
    QuarEncResponse(QuarEncResponse),
    /// `packetCapsResponse`: the `QuarEnc` response then the consent message.
    CapsResponse {
        /// `pktQuarEncResponse`.
        quar_enc: QuarEncResponse,
        /// `pktConsentMessage`.
        consent: MsgResponse,
    },
    /// `packetMsgRequest`.
    MsgRequest {
        /// `maxMessagesPerBatch`.
        max_messages_per_batch: u32,
    },
    /// `packetMsgResponse`.
    MsgResponse(MsgResponse),
    /// `packetAuth`.
    Auth(PacketAuth),
    /// `packetReauth`.
    Reauth(PacketReauth),
}

impl TsgPacket {
    /// The `packetId` of this arm.
    #[must_use]
    pub const fn packet_id(&self) -> u32 {
        match self {
            Self::Header { .. } => TSG_PACKET_TYPE_HEADER,
            Self::VersionCaps(_) => TSG_PACKET_TYPE_VERSIONCAPS,
            Self::QuarConfigRequest { .. } => TSG_PACKET_TYPE_QUARCONFIGREQUEST,
            Self::QuarRequest(_) => TSG_PACKET_TYPE_QUARREQUEST,
            Self::Response(_) => TSG_PACKET_TYPE_RESPONSE,
            Self::QuarEncResponse(_) => TSG_PACKET_TYPE_QUARENC_RESPONSE,
            Self::CapsResponse { .. } => TSG_PACKET_TYPE_CAPS_RESPONSE,
            Self::MsgRequest { .. } => TSG_PACKET_TYPE_MSGREQUEST_PACKET,
            Self::MsgResponse(_) => TSG_PACKET_TYPE_MESSAGE_PACKET,
            Self::Auth(_) => TSG_PACKET_TYPE_AUTH,
            Self::Reauth(_) => TSG_PACKET_TYPE_REAUTH,
        }
    }
}

/// `TSENDPOINTINFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInfo {
    /// `resourceName`, one to 50 names.
    pub resource_names: Vec<String>,
    /// `alternateResourceNames`, up to three.
    pub alternate_names: Vec<String>,
    /// `Port`: the protocol id 3 in the low 16 bits and the TCP port in the high 16 bits.
    pub port: u32,
}

impl EndpointInfo {
    /// The `Port` word for TCP port `tcp_port` and protocol id 3 (2.2.9.1; 4.1.1 shows 3389 as
    /// 222101507).
    #[must_use]
    pub const fn port_word(tcp_port: u16) -> u32 {
        ((tcp_port as u32) << 16) | 3
    }
}

// ---------------------------------------------------------------------------------------------
// NDR of the TSG_PACKET family. Each structure has a fixed part (inline) and a deferred part (the
// pointees of its pointers); the pointees come after the outermost structure, in the order of the
// pointers, each followed by the pointees of its own pointers.
// ---------------------------------------------------------------------------------------------

struct VcFixed {
    component_id: u16,
    header_packet_id: u16,
    caps_present: bool,
    count: usize,
    major: u16,
    minor: u16,
    quarantine: u16,
}

fn put_vc_fixed(w: &mut Writer, v: &VersionCaps) -> Result<(), Error> {
    if v.capabilities.len() > MAX_CAPABILITIES {
        return Err(Error::TooLong("capabilities"));
    }
    // A structure starts at the largest alignment of its members (four, for the pointer).
    w.align(4);
    w.u16(v.component_id);
    w.u16(v.header_packet_id);
    w.ptr(!v.capabilities.is_empty());
    w.u32(len32(v.capabilities.len())?);
    w.u16(v.major);
    w.u16(v.minor);
    w.u16(v.quarantine);
    Ok(())
}

fn put_vc_deferred(w: &mut Writer, v: &VersionCaps) -> Result<(), Error> {
    if v.capabilities.is_empty() {
        return Ok(());
    }
    w.u32(len32(v.capabilities.len())?);
    for c in &v.capabilities {
        w.u32(TSG_CAPABILITY_TYPE_NAP);
        w.u32(TSG_CAPABILITY_TYPE_NAP);
        w.u32(*c);
    }
    Ok(())
}

fn read_vc_fixed(r: &mut Reader<'_>) -> Result<VcFixed, Error> {
    r.align(4)?;
    Ok(VcFixed {
        component_id: r.u16()?,
        header_packet_id: r.u16()?,
        caps_present: r.ptr()?,
        count: r.count(MAX_CAPABILITIES)?,
        major: r.u16()?,
        minor: r.u16()?,
        quarantine: r.u16()?,
    })
}

fn read_vc_deferred(r: &mut Reader<'_>, f: &VcFixed) -> Result<VersionCaps, Error> {
    let mut capabilities = Vec::new();
    if f.caps_present {
        if r.u32()? as usize != f.count {
            return Err(Error::Invalid("maximum count differs from the size field"));
        }
        if f.count * 12 > r.remaining() {
            return Err(Error::Truncated);
        }
        for _ in 0..f.count {
            let ty = r.u32()?;
            let disc = r.u32()?;
            if ty != TSG_CAPABILITY_TYPE_NAP || disc != ty {
                return Err(Error::Invalid("capability type"));
            }
            capabilities.push(r.u32()?);
        }
    } else if f.count != 0 {
        // MS-RPCE 3.1.1.5.3.3.1.2: a NULL pointer with a non-zero correlated count is invalid.
        return Err(Error::Invalid("NULL pointer with a non-zero count"));
    }
    Ok(VersionCaps {
        component_id: f.component_id,
        header_packet_id: f.header_packet_id,
        capabilities,
        major: f.major,
        minor: f.minor,
        quarantine: f.quarantine,
    })
}

struct QeFixed {
    flags: u32,
    cert_len: usize,
    cert_present: bool,
    nonce: [u8; 16],
    vc_present: bool,
}

fn put_qe_fixed(w: &mut Writer, q: &QuarEncResponse) -> Result<(), Error> {
    w.u32(q.flags);
    let n = match &q.cert_chain {
        Some(s) => wide_units(s, MAX_CERT_CHAIN)?.len(),
        None => 0,
    };
    w.u32(len32(n)?);
    w.ptr(q.cert_chain.is_some());
    w.guid(&q.nonce);
    w.ptr(q.version_caps.is_some());
    Ok(())
}

fn put_qe_deferred(w: &mut Writer, q: &QuarEncResponse) -> Result<(), Error> {
    if let Some(s) = &q.cert_chain {
        w.wide_string(s, MAX_CERT_CHAIN)?;
    }
    if let Some(v) = &q.version_caps {
        put_vc_fixed(w, v)?;
        put_vc_deferred(w, v)?;
    }
    Ok(())
}

fn read_qe_fixed(r: &mut Reader<'_>) -> Result<QeFixed, Error> {
    Ok(QeFixed {
        flags: r.u32()?,
        cert_len: r.count(MAX_CERT_CHAIN)?,
        cert_present: r.ptr()?,
        nonce: r.guid()?,
        vc_present: r.ptr()?,
    })
}

fn read_qe_deferred(r: &mut Reader<'_>, f: &QeFixed) -> Result<QuarEncResponse, Error> {
    let cert_chain = if f.cert_present {
        Some(r.wide_string(MAX_CERT_CHAIN, Some(f.cert_len))?)
    } else if f.cert_len != 0 {
        return Err(Error::Invalid("NULL pointer with a non-zero count"));
    } else {
        None
    };
    let version_caps = if f.vc_present {
        let vf = read_vc_fixed(r)?;
        Some(read_vc_deferred(r, &vf)?)
    } else {
        None
    };
    Ok(QuarEncResponse {
        flags: f.flags,
        cert_chain,
        nonce: f.nonce,
        version_caps,
    })
}

fn put_msg_fixed(w: &mut Writer, m: &MsgResponse) {
    w.u32(m.msg_id);
    w.u32(m.message.msg_type());
    w.flag(m.is_present);
    w.u32(m.message.msg_type());
    w.ptr(true);
}

fn put_msg_deferred(w: &mut Writer, m: &MsgResponse) -> Result<(), Error> {
    match &m.message {
        MessageBody::Consent(s) | MessageBody::Service(s) => {
            let units = wide_units(&s.text, MAX_MESSAGE_CHARS)?;
            w.flag(s.display_mandatory);
            w.flag(s.consent_mandatory);
            w.u32(len32(units.len())?);
            w.ptr(true);
            w.conformant_wide(&units)
        }
        MessageBody::Reauth { tunnel_context } => {
            w.u64(*tunnel_context);
            Ok(())
        }
    }
}

struct MsgFixed {
    msg_id: u32,
    msg_type: u32,
    is_present: bool,
    arm_present: bool,
}

fn read_msg_fixed(r: &mut Reader<'_>) -> Result<MsgFixed, Error> {
    let msg_id = r.u32()?;
    let msg_type = r.u32()?;
    let is_present = r.flag()?;
    if r.u32()? != msg_type {
        return Err(Error::Invalid("union discriminant"));
    }
    if !(TSG_ASYNC_MESSAGE_CONSENT_MESSAGE..=TSG_ASYNC_MESSAGE_REAUTH).contains(&msg_type) {
        return Err(Error::Invalid("message type"));
    }
    Ok(MsgFixed {
        msg_id,
        msg_type,
        is_present,
        arm_present: r.ptr()?,
    })
}

fn read_msg_deferred(r: &mut Reader<'_>, f: &MsgFixed) -> Result<MsgResponse, Error> {
    if !f.arm_present {
        return Err(Error::Invalid("NULL message pointer"));
    }
    let message = if f.msg_type == TSG_ASYNC_MESSAGE_REAUTH {
        MessageBody::Reauth {
            tunnel_context: r.u64()?,
        }
    } else {
        let display_mandatory = r.flag()?;
        let consent_mandatory = r.flag()?;
        let n = r.count(MAX_MESSAGE_CHARS)?;
        let present = r.ptr()?;
        if !present && n != 0 {
            return Err(Error::Invalid("NULL pointer with a non-zero count"));
        }
        let text = if present {
            r.conformant_wide(n)?
        } else {
            String::new()
        };
        let s = StringMessage {
            display_mandatory,
            consent_mandatory,
            text,
        };
        if f.msg_type == TSG_ASYNC_MESSAGE_CONSENT_MESSAGE {
            MessageBody::Consent(s)
        } else {
            MessageBody::Service(s)
        }
    };
    Ok(MsgResponse {
        msg_id: f.msg_id,
        is_present: f.is_present,
        message,
    })
}

fn put_auth_fixed(w: &mut Writer, a: &PacketAuth) -> Result<(), Error> {
    if a.cookie.0.len() > MAX_COOKIE {
        return Err(Error::TooLong("cookie"));
    }
    put_vc_fixed(w, &a.version_caps)?;
    w.u32(len32(a.cookie.0.len())?);
    w.ptr(!a.cookie.0.is_empty());
    Ok(())
}

fn put_auth_deferred(w: &mut Writer, a: &PacketAuth) -> Result<(), Error> {
    put_vc_deferred(w, &a.version_caps)?;
    if !a.cookie.0.is_empty() {
        w.conformant_bytes(&a.cookie.0)?;
    }
    Ok(())
}

fn read_auth(r: &mut Reader<'_>) -> Result<PacketAuth, Error> {
    let vf = read_vc_fixed(r)?;
    let n = r.count(MAX_COOKIE)?;
    let present = r.ptr()?;
    let version_caps = read_vc_deferred(r, &vf)?;
    let cookie = if present {
        r.conformant_bytes(n)?
    } else if n != 0 {
        return Err(Error::Invalid("NULL pointer with a non-zero count"));
    } else {
        Vec::new()
    };
    Ok(PacketAuth {
        version_caps,
        cookie: Opaque(cookie),
    })
}

/// Write `p` as a `TSG_PACKET`: `packetId`, the discriminant, the arm's pointer, then the pointee.
#[allow(clippy::too_many_lines)] // one flat arm per union arm
fn put_packet(w: &mut Writer, p: &TsgPacket) -> Result<(), Error> {
    w.u32(p.packet_id());
    w.u32(p.packet_id());
    w.ptr(true);
    match p {
        TsgPacket::Header {
            component_id,
            packet_id,
        } => {
            w.u16(*component_id);
            w.u16(*packet_id);
        }
        TsgPacket::VersionCaps(v) => {
            put_vc_fixed(w, v)?;
            put_vc_deferred(w, v)?;
        }
        TsgPacket::QuarConfigRequest { flags } => w.u32(*flags),
        TsgPacket::QuarRequest(q) => {
            let units = wide_units(&q.machine_name, MAX_MACHINE_NAME)?;
            let name_len = if q.machine_name.is_empty() {
                0
            } else {
                units.len()
            };
            let data = q.data.as_ref().map_or(&[][..], |d| d.0.as_slice());
            if data.len() > MAX_QUAR_DATA {
                return Err(Error::TooLong("statement of health"));
            }
            w.u32(q.flags);
            w.ptr(name_len != 0);
            w.u32(len32(name_len)?);
            w.ptr(q.data.is_some());
            w.u32(len32(data.len())?);
            if name_len != 0 {
                w.wide_string(&q.machine_name, MAX_MACHINE_NAME)?;
            }
            if q.data.is_some() {
                w.conformant_bytes(data)?;
            }
        }
        TsgPacket::Response(x) => {
            if x.response_data.0.len() > MAX_RESPONSE_DATA {
                return Err(Error::TooLong("response data"));
            }
            w.u32(x.flags);
            w.u32(x.reserved);
            w.ptr(!x.response_data.0.is_empty());
            w.u32(len32(x.response_data.0.len())?);
            let f = x.redirection;
            for b in [
                f.enable_all,
                f.disable_all,
                f.drive_disabled,
                f.printer_disabled,
                f.port_disabled,
                f.reserved,
                f.clipboard_disabled,
                f.pnp_disabled,
            ] {
                w.flag(b);
            }
            if !x.response_data.0.is_empty() {
                w.conformant_bytes(&x.response_data.0)?;
            }
        }
        TsgPacket::QuarEncResponse(q) => {
            put_qe_fixed(w, q)?;
            put_qe_deferred(w, q)?;
        }
        TsgPacket::CapsResponse { quar_enc, consent } => {
            put_qe_fixed(w, quar_enc)?;
            put_msg_fixed(w, consent);
            put_qe_deferred(w, quar_enc)?;
            put_msg_deferred(w, consent)?;
        }
        TsgPacket::MsgRequest {
            max_messages_per_batch,
        } => w.u32(*max_messages_per_batch),
        TsgPacket::MsgResponse(m) => {
            put_msg_fixed(w, m);
            put_msg_deferred(w, m)?;
        }
        TsgPacket::Auth(a) => {
            put_auth_fixed(w, a)?;
            put_auth_deferred(w, a)?;
        }
        TsgPacket::Reauth(x) => {
            w.u64(x.tunnel_context);
            w.u32(x.initial.id());
            w.u32(x.initial.id());
            w.ptr(true);
            match &x.initial {
                InitialPacket::VersionCaps(v) => {
                    put_vc_fixed(w, v)?;
                    put_vc_deferred(w, v)?;
                }
                InitialPacket::Auth(a) => {
                    put_auth_fixed(w, a)?;
                    put_auth_deferred(w, a)?;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // one flat arm per union arm
fn read_packet(r: &mut Reader<'_>) -> Result<TsgPacket, Error> {
    let id = r.u32()?;
    if r.u32()? != id {
        return Err(Error::Invalid("union discriminant"));
    }
    if !r.ptr()? {
        return Err(Error::Invalid("NULL packet pointer"));
    }
    Ok(match id {
        TSG_PACKET_TYPE_HEADER => TsgPacket::Header {
            component_id: r.u16()?,
            packet_id: r.u16()?,
        },
        TSG_PACKET_TYPE_VERSIONCAPS => {
            let f = read_vc_fixed(r)?;
            TsgPacket::VersionCaps(read_vc_deferred(r, &f)?)
        }
        TSG_PACKET_TYPE_QUARCONFIGREQUEST => TsgPacket::QuarConfigRequest { flags: r.u32()? },
        TSG_PACKET_TYPE_QUARREQUEST => {
            let flags = r.u32()?;
            let name_present = r.ptr()?;
            let name_len = r.count(MAX_MACHINE_NAME)?;
            let data_present = r.ptr()?;
            let data_len = r.count(MAX_QUAR_DATA)?;
            let machine_name = if name_present {
                r.wide_string(MAX_MACHINE_NAME, Some(name_len))?
            } else if name_len != 0 {
                return Err(Error::Invalid("NULL pointer with a non-zero count"));
            } else {
                String::new()
            };
            let data = if data_present {
                Some(Opaque(r.conformant_bytes(data_len)?))
            } else if data_len != 0 {
                return Err(Error::Invalid("NULL pointer with a non-zero count"));
            } else {
                None
            };
            TsgPacket::QuarRequest(QuarRequest {
                flags,
                machine_name,
                data,
            })
        }
        TSG_PACKET_TYPE_RESPONSE => {
            let flags = r.u32()?;
            let reserved = r.u32()?;
            let present = r.ptr()?;
            let n = r.count(MAX_RESPONSE_DATA)?;
            let mut b = [false; 8];
            for x in &mut b {
                *x = r.flag()?;
            }
            let data = if present {
                r.conformant_bytes(n)?
            } else if n != 0 {
                return Err(Error::Invalid("NULL pointer with a non-zero count"));
            } else {
                Vec::new()
            };
            TsgPacket::Response(PacketResponse {
                flags,
                reserved,
                response_data: Opaque(data),
                redirection: RedirectionFlags {
                    enable_all: b[0],
                    disable_all: b[1],
                    drive_disabled: b[2],
                    printer_disabled: b[3],
                    port_disabled: b[4],
                    reserved: b[5],
                    clipboard_disabled: b[6],
                    pnp_disabled: b[7],
                },
            })
        }
        TSG_PACKET_TYPE_QUARENC_RESPONSE => {
            let f = read_qe_fixed(r)?;
            TsgPacket::QuarEncResponse(read_qe_deferred(r, &f)?)
        }
        TSG_PACKET_TYPE_CAPS_RESPONSE => {
            let qf = read_qe_fixed(r)?;
            let mf = read_msg_fixed(r)?;
            let quar_enc = read_qe_deferred(r, &qf)?;
            let consent = read_msg_deferred(r, &mf)?;
            TsgPacket::CapsResponse { quar_enc, consent }
        }
        TSG_PACKET_TYPE_MSGREQUEST_PACKET => TsgPacket::MsgRequest {
            max_messages_per_batch: r.u32()?,
        },
        TSG_PACKET_TYPE_MESSAGE_PACKET => {
            let f = read_msg_fixed(r)?;
            TsgPacket::MsgResponse(read_msg_deferred(r, &f)?)
        }
        TSG_PACKET_TYPE_AUTH => TsgPacket::Auth(read_auth(r)?),
        TSG_PACKET_TYPE_REAUTH => {
            let tunnel_context = r.u64()?;
            let pid = r.u32()?;
            if r.u32()? != pid {
                return Err(Error::Invalid("union discriminant"));
            }
            if !r.ptr()? {
                return Err(Error::Invalid("NULL packet pointer"));
            }
            let initial = match pid {
                TSG_PACKET_TYPE_VERSIONCAPS => {
                    let f = read_vc_fixed(r)?;
                    InitialPacket::VersionCaps(read_vc_deferred(r, &f)?)
                }
                TSG_PACKET_TYPE_AUTH => InitialPacket::Auth(read_auth(r)?),
                _ => return Err(Error::Invalid("reauthentication packet type")),
            };
            TsgPacket::Reauth(PacketReauth {
                tunnel_context,
                initial,
            })
        }
        _ => return Err(Error::Invalid("TSG_PACKET type")),
    })
}

impl TsgPacket {
    /// The octets of this packet as a `[in, ref]` parameter (no referent id for the reference
    /// pointer), from the start of a stub.
    ///
    /// # Errors
    /// [`Error::TooLong`] or [`Error::Invalid`] for a field outside its IDL range.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        put_packet(&mut w, self)?;
        Ok(w.into_bytes())
    }

    /// Decode a packet that is the whole of `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for a count outside its range, a union
    /// discriminant that disagrees, an unknown arm or a `NULL` pointer where a pointee is required.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        read_packet(&mut r)
    }
}

fn put_endpoint(w: &mut Writer, e: &EndpointInfo) -> Result<(), Error> {
    if e.resource_names.is_empty() || e.resource_names.len() > MAX_RESOURCE_NAMES {
        return Err(Error::Invalid("numResourceNames"));
    }
    if e.alternate_names.len() > MAX_ALTERNATE_NAMES {
        return Err(Error::Invalid("numAlternateResourceNames"));
    }
    w.ptr(true);
    w.u32(len32(e.resource_names.len())?);
    w.ptr(!e.alternate_names.is_empty());
    w.u16(u16::try_from(e.alternate_names.len()).map_err(|_| Error::TooLong("alternate names"))?);
    w.u32(e.port);
    for list in [&e.resource_names, &e.alternate_names] {
        if list.is_empty() {
            continue;
        }
        w.u32(len32(list.len())?);
        for _ in list {
            w.ptr(true);
        }
        for s in list {
            w.wide_string(s, MAX_RESOURCE_NAME_CHARS)?;
        }
    }
    Ok(())
}

fn read_endpoint(r: &mut Reader<'_>) -> Result<EndpointInfo, Error> {
    let names_present = r.ptr()?;
    let n = r.count(MAX_RESOURCE_NAMES)?;
    let alt_present = r.ptr()?;
    let na = usize::from(r.u16()?);
    if na > MAX_ALTERNATE_NAMES {
        return Err(Error::Invalid("count outside its range"));
    }
    let port = r.u32()?;
    if !names_present || n == 0 {
        return Err(Error::Invalid("numResourceNames"));
    }
    if !alt_present && na != 0 {
        return Err(Error::Invalid("NULL pointer with a non-zero count"));
    }
    let mut lists = [Vec::new(), Vec::new()];
    for (i, (present, count)) in [(true, n), (alt_present, na)].into_iter().enumerate() {
        if !present {
            continue;
        }
        if r.u32()? as usize != count {
            return Err(Error::Invalid("maximum count differs from the size field"));
        }
        if count * 4 > r.remaining() {
            return Err(Error::Truncated);
        }
        let mut ptrs = Vec::with_capacity(count);
        for _ in 0..count {
            ptrs.push(r.ptr()?);
        }
        for p in ptrs {
            if !p {
                return Err(Error::Invalid("NULL resource name"));
            }
            r.align(4)?;
            lists[i].push(r.wide_string(MAX_RESOURCE_NAME_CHARS, None)?);
        }
    }
    let [resource_names, alternate_names] = lists;
    Ok(EndpointInfo {
        resource_names,
        alternate_names,
        port,
    })
}

// ---------------------------------------------------------------------------------------------
// Calls and returns.
// ---------------------------------------------------------------------------------------------

/// The request of one `TsProxy*` method, as the stub the RPC carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `TsProxyCreateTunnel` (opnum 1).
    CreateTunnel {
        /// `TSGPacket`.
        packet: TsgPacket,
    },
    /// `TsProxyAuthorizeTunnel` (opnum 2).
    AuthorizeTunnel {
        /// `tunnelContext`.
        tunnel: ContextHandle,
        /// `TSGPacket`.
        packet: TsgPacket,
    },
    /// `TsProxyMakeTunnelCall` (opnum 3).
    MakeTunnelCall {
        /// `tunnelContext`.
        tunnel: ContextHandle,
        /// `procId`.
        proc_id: u32,
        /// `TSGPacket`.
        packet: TsgPacket,
    },
    /// `TsProxyCreateChannel` (opnum 4).
    CreateChannel {
        /// `tunnelContext`.
        tunnel: ContextHandle,
        /// `tsEndPointInfo`.
        endpoint: EndpointInfo,
    },
    /// `TsProxyCloseChannel` (opnum 6).
    CloseChannel {
        /// `context`.
        channel: ContextHandle,
    },
    /// `TsProxyCloseTunnel` (opnum 7).
    CloseTunnel {
        /// `context`.
        tunnel: ContextHandle,
    },
    /// `TsProxySetupReceivePipe` (opnum 8): the channel handle only (2.2.9.4.1).
    SetupReceivePipe {
        /// The channel context handle.
        channel: ContextHandle,
    },
    /// `TsProxySendToServer` (opnum 9): the channel handle and one to three buffers (2.2.9.3).
    SendToServer {
        /// The channel context handle.
        channel: ContextHandle,
        /// The buffers; the first is not empty.
        buffers: Vec<Opaque>,
    },
}

impl Call {
    /// The opnum.
    #[must_use]
    pub const fn opnum(&self) -> u16 {
        match self {
            Self::CreateTunnel { .. } => OPNUM_CREATE_TUNNEL,
            Self::AuthorizeTunnel { .. } => OPNUM_AUTHORIZE_TUNNEL,
            Self::MakeTunnelCall { .. } => OPNUM_MAKE_TUNNEL_CALL,
            Self::CreateChannel { .. } => OPNUM_CREATE_CHANNEL,
            Self::CloseChannel { .. } => OPNUM_CLOSE_CHANNEL,
            Self::CloseTunnel { .. } => OPNUM_CLOSE_TUNNEL,
            Self::SetupReceivePipe { .. } => OPNUM_SETUP_RECEIVE_PIPE,
            Self::SendToServer { .. } => OPNUM_SEND_TO_SERVER,
        }
    }

    /// The stub data of the request.
    ///
    /// # Errors
    /// [`Error::TooLong`] or [`Error::Invalid`] for a field outside its range; for
    /// `SendToServer`, a stub over 32768 octets, no buffer, more than three or an empty first.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        match self {
            Self::CreateTunnel { packet } => put_packet(&mut w, packet)?,
            Self::AuthorizeTunnel { tunnel, packet } => {
                put_handle(&mut w, tunnel);
                put_packet(&mut w, packet)?;
            }
            Self::MakeTunnelCall {
                tunnel,
                proc_id,
                packet,
            } => {
                put_handle(&mut w, tunnel);
                w.u32(*proc_id);
                put_packet(&mut w, packet)?;
            }
            Self::CreateChannel { tunnel, endpoint } => {
                put_handle(&mut w, tunnel);
                put_endpoint(&mut w, endpoint)?;
            }
            Self::CloseChannel { channel: h }
            | Self::CloseTunnel { tunnel: h }
            | Self::SetupReceivePipe { channel: h } => put_handle(&mut w, h),
            Self::SendToServer { channel, buffers } => {
                if buffers.is_empty() || buffers.len() > 3 || buffers[0].0.is_empty() {
                    return Err(Error::Invalid("TsProxySendToServer buffers"));
                }
                let data: usize = buffers.iter().map(|b| b.0.len()).sum();
                let total = data + 4 * buffers.len();
                if 20 + 8 + 4 * buffers.len() + data > MAX_PIPE_MESSAGE {
                    return Err(Error::TooLong("pRpcMessage"));
                }
                put_handle(&mut w, channel);
                w.raw(&len32(total)?.to_be_bytes());
                w.raw(&len32(buffers.len())?.to_be_bytes());
                for b in buffers {
                    w.raw(&len32(b.0.len())?.to_be_bytes());
                }
                for b in buffers {
                    w.raw(&b.0);
                }
            }
        }
        Ok(w.into_bytes())
    }

    /// Decode the stub of the request of opnum `opnum` (a server's view; the in-test servers use
    /// it).
    ///
    /// # Errors
    /// [`Error::Unsupported`] for an opnum the interface does not use on the wire; otherwise as the
    /// packet decoders, and [`Error::Invalid`] for the `SendToServer` checks of 3.2.6.2.1.
    pub fn decode(opnum: u16, stub: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(stub);
        let call = match opnum {
            OPNUM_CREATE_TUNNEL => Self::CreateTunnel {
                packet: read_packet(&mut r)?,
            },
            OPNUM_AUTHORIZE_TUNNEL => Self::AuthorizeTunnel {
                tunnel: read_handle(&mut r)?,
                packet: read_packet(&mut r)?,
            },
            OPNUM_MAKE_TUNNEL_CALL => Self::MakeTunnelCall {
                tunnel: read_handle(&mut r)?,
                proc_id: r.u32()?,
                packet: read_packet(&mut r)?,
            },
            OPNUM_CREATE_CHANNEL => Self::CreateChannel {
                tunnel: read_handle(&mut r)?,
                endpoint: read_endpoint(&mut r)?,
            },
            OPNUM_CLOSE_CHANNEL => Self::CloseChannel {
                channel: read_handle(&mut r)?,
            },
            OPNUM_CLOSE_TUNNEL => Self::CloseTunnel {
                tunnel: read_handle(&mut r)?,
            },
            OPNUM_SETUP_RECEIVE_PIPE => Self::SetupReceivePipe {
                channel: read_handle(&mut r)?,
            },
            OPNUM_SEND_TO_SERVER => {
                let channel = read_handle(&mut r)?;
                let total = be32(&mut r)? as usize;
                let n = be32(&mut r)? as usize;
                if total == 0 || !(1..=3).contains(&n) {
                    return Err(Error::Invalid("TsProxySendToServer counts"));
                }
                let mut lens = [0usize; 3];
                for l in lens.iter_mut().take(n) {
                    *l = be32(&mut r)? as usize;
                }
                if lens[0] == 0 {
                    return Err(Error::Invalid("TsProxySendToServer buffer1Length"));
                }
                let sum = lens
                    .iter()
                    .try_fold(4 * n, |a, l| a.checked_add(*l))
                    .ok_or(Error::Invalid("TsProxySendToServer lengths"))?;
                if sum > total {
                    return Err(Error::Invalid("TsProxySendToServer totalDataBytes"));
                }
                let mut buffers = Vec::new();
                for l in lens.iter().take(n) {
                    buffers.push(Opaque(r.take(*l)?.to_vec()));
                }
                Self::SendToServer { channel, buffers }
            }
            _ => return Err(Error::Unsupported("opnum")),
        };
        Ok(call)
    }
}

fn be32(r: &mut Reader<'_>) -> Result<u32, Error> {
    let s = r.take(4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// The response of one `TsProxy*` method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Return {
    /// `TsProxyCreateTunnel`.
    CreateTunnel {
        /// `TSGPacketResponse`, `None` when the server returned `NULL`.
        packet: Option<TsgPacket>,
        /// `tunnelContext`.
        tunnel: ContextHandle,
        /// `tunnelId`.
        tunnel_id: u32,
        /// The `HRESULT`.
        result: u32,
    },
    /// `TsProxyAuthorizeTunnel` and `TsProxyMakeTunnelCall`: a packet and a result.
    Packet {
        /// The opnum these belong to (2 or 3).
        opnum: u16,
        /// `TSGPacketResponse`.
        packet: Option<TsgPacket>,
        /// The `HRESULT`.
        result: u32,
    },
    /// `TsProxyCreateChannel`.
    CreateChannel {
        /// `channelContext`.
        channel: ContextHandle,
        /// `channelId`.
        channel_id: u32,
        /// The `HRESULT`.
        result: u32,
    },
    /// `TsProxyCloseChannel` and `TsProxyCloseTunnel`: the `[in, out]` handle and a result.
    Close {
        /// The opnum (6 or 7).
        opnum: u16,
        /// The handle as returned (all zero after success).
        handle: ContextHandle,
        /// The `HRESULT`.
        result: u32,
    },
    /// `TsProxySendToServer`: the `DWORD`, as a 4-octet little-endian stub (unverified).
    SendToServer {
        /// The return value.
        result: u32,
    },
}

fn put_out_packet(w: &mut Writer, p: Option<&TsgPacket>) -> Result<(), Error> {
    w.ptr(p.is_some());
    p.map_or(Ok(()), |p| put_packet(w, p))
}

fn read_out_packet(r: &mut Reader<'_>) -> Result<Option<TsgPacket>, Error> {
    if r.ptr()? {
        Ok(Some(read_packet(r)?))
    } else {
        Ok(None)
    }
}

impl Return {
    /// The `HRESULT` or `DWORD` the method returned.
    #[must_use]
    pub const fn result(&self) -> u32 {
        match self {
            Self::CreateTunnel { result, .. }
            | Self::Packet { result, .. }
            | Self::CreateChannel { result, .. }
            | Self::Close { result, .. }
            | Self::SendToServer { result } => *result,
        }
    }

    /// The stub data of the response.
    ///
    /// # Errors
    /// As [`TsgPacket::encode`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        match self {
            Self::CreateTunnel {
                packet,
                tunnel,
                tunnel_id,
                result,
            } => {
                put_out_packet(&mut w, packet.as_ref())?;
                put_handle(&mut w, tunnel);
                w.u32(*tunnel_id);
                w.u32(*result);
            }
            Self::Packet { packet, result, .. } => {
                put_out_packet(&mut w, packet.as_ref())?;
                w.u32(*result);
            }
            Self::CreateChannel {
                channel,
                channel_id,
                result,
            } => {
                put_handle(&mut w, channel);
                w.u32(*channel_id);
                w.u32(*result);
            }
            Self::Close { handle, result, .. } => {
                put_handle(&mut w, handle);
                w.u32(*result);
            }
            Self::SendToServer { result } => w.raw(&result.to_le_bytes()),
        }
        Ok(w.into_bytes())
    }

    /// Decode the response of opnum `opnum`.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for opnum 8 (its responses are pipe data, not a stub) and for opnums
    /// the interface does not use; otherwise as the packet decoders.
    pub fn decode(opnum: u16, stub: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(stub);
        Ok(match opnum {
            OPNUM_CREATE_TUNNEL => Self::CreateTunnel {
                packet: read_out_packet(&mut r)?,
                tunnel: read_handle(&mut r)?,
                tunnel_id: r.u32()?,
                result: r.u32()?,
            },
            OPNUM_AUTHORIZE_TUNNEL | OPNUM_MAKE_TUNNEL_CALL => Self::Packet {
                opnum,
                packet: read_out_packet(&mut r)?,
                result: r.u32()?,
            },
            OPNUM_CREATE_CHANNEL => Self::CreateChannel {
                channel: read_handle(&mut r)?,
                channel_id: r.u32()?,
                result: r.u32()?,
            },
            OPNUM_CLOSE_CHANNEL | OPNUM_CLOSE_TUNNEL => Self::Close {
                opnum,
                handle: read_handle(&mut r)?,
                result: r.u32()?,
            },
            OPNUM_SEND_TO_SERVER => {
                let s = r.take(4)?;
                Self::SendToServer {
                    result: u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
                }
            }
            OPNUM_SETUP_RECEIVE_PIPE => return Err(Error::Unsupported("receive pipe stub")),
            _ => return Err(Error::Unsupported("opnum")),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The client.
// ---------------------------------------------------------------------------------------------

/// What the client has done, in the vocabulary of the server states of 3.2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing sent.
    Idle,
    /// The RPC bind is out.
    Binding,
    /// Bound; the tunnel may be created.
    Ready,
    /// The tunnel exists; it may be authorized.
    Connected,
    /// The tunnel is authorized; a channel may be created.
    Authorized,
    /// The channel exists; the receive pipe may be set up.
    ChannelCreated,
    /// The pipe is set up; data flows.
    PipeCreated,
    /// A send failed or the server refused; the channel is to be closed.
    ChannelClosePending,
    /// The channel is closed or the server refused the tunnel; the tunnel is to be closed.
    TunnelClosePending,
    /// The tunnel is closed.
    Closed,
    /// The protocol ended on an error or a protocol violation.
    Failed,
}

/// The call an event or failure belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `TsProxyCreateTunnel`.
    CreateTunnel,
    /// `TsProxyAuthorizeTunnel`.
    AuthorizeTunnel,
    /// `TsProxyMakeTunnelCall` with `TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST`.
    AsyncMessage,
    /// `TsProxyMakeTunnelCall` with `TSG_TUNNEL_CANCEL_ASYNC_MSG_REQUEST`.
    CancelAsyncMessage,
    /// `TsProxyCreateChannel`.
    CreateChannel,
    /// `TsProxySetupReceivePipe`.
    SetupReceivePipe,
    /// `TsProxySendToServer`.
    SendToServer,
    /// `TsProxyCloseChannel`.
    CloseChannel,
    /// `TsProxyCloseTunnel`.
    CloseTunnel,
}

/// What `TsProxyCreateTunnel` established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    /// `tunnelId`.
    pub tunnel_id: u32,
    /// The nonce of the response (`nonce`).
    pub nonce: [u8; 16],
    /// The negotiated NAP capabilities: `TSGCaps[0]`'s word (3.6.4 step 3).
    pub capabilities: u32,
    /// The gateway certificate chain, when sent.
    pub cert_chain: Option<String>,
    /// The consent message, when the capability was negotiated and a message came.
    pub consent: Option<StringMessage>,
}

/// What `TsProxyAuthorizeTunnel` returned (3.6.4 steps 8 and 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeInfo {
    /// The idle timeout in minutes, zero when not negotiated.
    pub idle_timeout_minutes: u32,
    /// The statement of health response bytes.
    pub soh_response: Opaque,
    /// The redirection settings to enforce.
    pub redirection: RedirectionFlags,
}

/// What [`TsProxyClient::feed`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The RPC bind completed.
    Bound,
    /// The RPC bind failed.
    BindRejected(u16),
    /// The tunnel exists.
    TunnelCreated(TunnelInfo),
    /// The tunnel is authorized.
    Authorized(AuthorizeInfo),
    /// The channel exists.
    ChannelCreated {
        /// `channelId`.
        channel_id: u32,
    },
    /// Data from the target server, in order.
    PipeData(Opaque),
    /// The receive pipe ended with this return code (3.2.6.2.2); the protocol is over.
    PipeClosed(u32),
    /// `TsProxySendToServer` succeeded.
    Sent,
    /// An administrative or consent message arrived.
    Message(MsgResponse),
    /// The server asks for reauthentication; the caller starts a new connection with
    /// [`TsgPacket::Reauth`] carrying this tunnel context (3.6.4).
    ReauthRequired {
        /// `tunnelContext`.
        tunnel_context: u64,
    },
    /// The pending administrative message call ended cancelled.
    MessageCancelled,
    /// The channel is closed.
    ChannelClosed,
    /// The tunnel is closed; the protocol is over.
    TunnelClosed,
    /// The server answered a call with a failure `HRESULT`; per the return tables of 3.2.6 the
    /// client ends the protocol (state [`State::TunnelClosePending`] or [`State::Failed`]).
    Refused {
        /// The call.
        op: Op,
        /// The `HRESULT` or `DWORD`.
        result: u32,
    },
    /// The server sent an `rpc_fault` for a call.
    Fault {
        /// The call.
        op: Op,
        /// The `status`.
        status: u32,
    },
}

/// What [`TsProxyClient::feed`] returned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Octets for the transport, in order.
    pub send: Vec<u8>,
    /// Events in the order they happened.
    pub events: Vec<Event>,
}

/// What the client binds to and how it talks.
#[derive(Debug, Clone)]
pub struct TsProxyConfig {
    /// The RPC layer's configuration (the interface is replaced with [`TS_PROXY_INTERFACE`]).
    pub rpc: rpce::ClientConfig,
}

impl Default for TsProxyConfig {
    fn default() -> Self {
        Self {
            rpc: rpce::ClientConfig::new(TS_PROXY_INTERFACE),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    No,
    Cancelling,
    ClosingChannel,
    ClosingTunnel,
}

/// The sans-I/O RPC-transport client of MS-TSGU.
pub struct TsProxyClient {
    rpc: rpce::Client,
    state: State,
    pending: BTreeMap<u32, Op>,
    tunnel: Option<ContextHandle>,
    channel: Option<ContextHandle>,
    capabilities: u32,
    pipe_call: Option<u32>,
    shutdown: Shutdown,
}

impl fmt::Debug for TsProxyClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsProxyClient")
            .field("state", &self.state)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl TsProxyClient {
    /// A client over `auth` (a security provider for the bind, or `None`).
    ///
    /// # Errors
    /// As [`rpce::Client::new`].
    pub fn new(mut cfg: TsProxyConfig, auth: Option<Box<dyn rpce::Auth>>) -> Result<Self, Error> {
        cfg.rpc.interface = TS_PROXY_INTERFACE;
        Ok(Self {
            rpc: rpce::Client::new(cfg.rpc, auth)?,
            state: State::Idle,
            pending: BTreeMap::new(),
            tunnel: None,
            channel: None,
            capabilities: 0,
            pipe_call: None,
            shutdown: Shutdown::No,
        })
    }

    /// The client's state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// The negotiated NAP capabilities (zero before the tunnel exists).
    #[must_use]
    pub const fn negotiated_capabilities(&self) -> u32 {
        self.capabilities
    }

    /// The bind PDU to write first.
    ///
    /// # Errors
    /// As [`rpce::Client::start`].
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        let b = self.rpc.start()?;
        self.state = State::Binding;
        Ok(b)
    }

    fn busy(&self, op: Op) -> bool {
        self.pending.values().any(|o| *o == op)
    }

    fn send(&mut self, call: &Call, op: Op, kind: CallKind) -> Result<Vec<u8>, Error> {
        let stub = call.encode()?;
        let opnum = call.opnum();
        // MS-TSGU 3.6.5: these two pass their stub as it is, without a verification trailer.
        let (id, bytes) = if matches!(opnum, OPNUM_SETUP_RECEIVE_PIPE | OPNUM_SEND_TO_SERVER) {
            self.rpc
                .call_without_verification_trailer(opnum, &stub, kind)?
        } else {
            self.rpc.call(opnum, &stub, kind)?
        };
        self.pending.insert(id, op);
        Ok(bytes)
    }

    /// `TsProxyCreateTunnel`: the request packet is the caller's ([`TsgPacket::VersionCaps`] for
    /// RPC authentication, [`TsgPacket::Auth`] for pluggable authentication, [`TsgPacket::Reauth`]
    /// for reauthentication).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::Ready`]; encoding errors.
    pub fn create_tunnel(&mut self, packet: TsgPacket) -> Result<Vec<u8>, Error> {
        if self.state != State::Ready || self.busy(Op::CreateTunnel) {
            return Err(Error::Invalid("TsProxyCreateTunnel out of sequence"));
        }
        self.send(
            &Call::CreateTunnel { packet },
            Op::CreateTunnel,
            CallKind::Normal,
        )
    }

    /// `TsProxyAuthorizeTunnel` with a `TSG_PACKET_QUARREQUEST` (3.6.4 steps 5 and 6).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::Connected`]; encoding errors.
    pub fn authorize_tunnel(&mut self, request: QuarRequest) -> Result<Vec<u8>, Error> {
        let tunnel = self.tunnel.ok_or(Error::Invalid("no tunnel"))?;
        if self.state != State::Connected || self.busy(Op::AuthorizeTunnel) {
            return Err(Error::Invalid("TsProxyAuthorizeTunnel out of sequence"));
        }
        self.send(
            &Call::AuthorizeTunnel {
                tunnel,
                packet: TsgPacket::QuarRequest(request),
            },
            Op::AuthorizeTunnel,
            CallKind::Normal,
        )
    }

    /// `TsProxyMakeTunnelCall` asking for administrative messages (`procId` 1, 3.6.4 step 13). At
    /// most one is pending (3.2.6.1.3).
    ///
    /// # Errors
    /// [`Error::Invalid`] before authorization, after the tunnel closes or with one already pending.
    pub fn request_message(&mut self, max_messages_per_batch: u32) -> Result<Vec<u8>, Error> {
        let tunnel = self.tunnel.ok_or(Error::Invalid("no tunnel"))?;
        if !self.message_call_allowed() || self.busy(Op::AsyncMessage) {
            return Err(Error::Invalid("TsProxyMakeTunnelCall out of sequence"));
        }
        self.send(
            &Call::MakeTunnelCall {
                tunnel,
                proc_id: TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST,
                packet: TsgPacket::MsgRequest {
                    max_messages_per_batch,
                },
            },
            Op::AsyncMessage,
            CallKind::Normal,
        )
    }

    /// `TsProxyMakeTunnelCall` with `procId` 2, cancelling the pending message call.
    ///
    /// # Errors
    /// [`Error::Invalid`] when none is pending.
    pub fn cancel_message(&mut self) -> Result<Vec<u8>, Error> {
        let tunnel = self.tunnel.ok_or(Error::Invalid("no tunnel"))?;
        if !self.busy(Op::AsyncMessage) || self.busy(Op::CancelAsyncMessage) {
            return Err(Error::Invalid("no pending message call to cancel"));
        }
        self.send(
            &Call::MakeTunnelCall {
                tunnel,
                proc_id: TSG_TUNNEL_CANCEL_ASYNC_MSG_REQUEST,
                packet: TsgPacket::MsgRequest {
                    max_messages_per_batch: 1,
                },
            },
            Op::CancelAsyncMessage,
            CallKind::Normal,
        )
    }

    const fn message_call_allowed(&self) -> bool {
        matches!(
            self.state,
            State::Authorized
                | State::ChannelCreated
                | State::PipeCreated
                | State::ChannelClosePending
                | State::TunnelClosePending
        )
    }

    /// `TsProxyCreateChannel` (3.6.4 step 14).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::Authorized`]; endpoint range errors.
    pub fn create_channel(&mut self, endpoint: EndpointInfo) -> Result<Vec<u8>, Error> {
        let tunnel = self.tunnel.ok_or(Error::Invalid("no tunnel"))?;
        if self.state != State::Authorized || self.busy(Op::CreateChannel) {
            return Err(Error::Invalid("TsProxyCreateChannel out of sequence"));
        }
        self.send(
            &Call::CreateChannel { tunnel, endpoint },
            Op::CreateChannel,
            CallKind::Normal,
        )
    }

    /// `TsProxySetupReceivePipe`: the out pipe whose responses carry the target server's data.
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::ChannelCreated`].
    pub fn setup_receive_pipe(&mut self) -> Result<Vec<u8>, Error> {
        let channel = self.channel.ok_or(Error::Invalid("no channel"))?;
        if self.state != State::ChannelCreated {
            return Err(Error::Invalid("TsProxySetupReceivePipe out of sequence"));
        }
        let b = self.send(
            &Call::SetupReceivePipe { channel },
            Op::SetupReceivePipe,
            CallKind::Pipe,
        )?;
        self.pipe_call = self
            .pending
            .iter()
            .find(|(_, o)| **o == Op::SetupReceivePipe)
            .map(|(k, _)| *k);
        self.state = State::PipeCreated;
        Ok(b)
    }

    /// `TsProxySendToServer`: one to three buffers (the call is sequential: wait for [`Event::Sent`]
    /// before the next, 3.2.6.2.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::PipeCreated`], while one is pending or for bad buffers.
    pub fn send_to_server(&mut self, buffers: Vec<Vec<u8>>) -> Result<Vec<u8>, Error> {
        let channel = self.channel.ok_or(Error::Invalid("no channel"))?;
        if self.state != State::PipeCreated || self.busy(Op::SendToServer) {
            return Err(Error::Invalid("TsProxySendToServer out of sequence"));
        }
        self.send(
            &Call::SendToServer {
                channel,
                buffers: buffers.into_iter().map(Opaque).collect(),
            },
            Op::SendToServer,
            CallKind::Normal,
        )
    }

    /// Begin the shutdown of 3.6.4: cancel a pending message call, close the channel, close the
    /// tunnel, each sent when the one before returns. Returns the first request; later ones come out
    /// of [`TsProxyClient::feed`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when there is no tunnel to close or shutdown has begun.
    pub fn shutdown(&mut self) -> Result<Vec<u8>, Error> {
        if self.tunnel.is_none() || self.shutdown != Shutdown::No {
            return Err(Error::Invalid("nothing to shut down"));
        }
        self.advance_shutdown()
    }

    fn advance_shutdown(&mut self) -> Result<Vec<u8>, Error> {
        if self.busy(Op::AsyncMessage) && !self.busy(Op::CancelAsyncMessage) {
            self.shutdown = Shutdown::Cancelling;
            return self.cancel_message();
        }
        if self.busy(Op::CancelAsyncMessage) {
            self.shutdown = Shutdown::Cancelling;
            return Ok(Vec::new());
        }
        if let Some(channel) = self.channel {
            if !self.busy(Op::CloseChannel) {
                self.shutdown = Shutdown::ClosingChannel;
                return self.send(
                    &Call::CloseChannel { channel },
                    Op::CloseChannel,
                    CallKind::Normal,
                );
            }
            return Ok(Vec::new());
        }
        if let Some(tunnel) = self.tunnel {
            if !self.busy(Op::CloseTunnel) {
                self.shutdown = Shutdown::ClosingTunnel;
                return self.send(
                    &Call::CloseTunnel { tunnel },
                    Op::CloseTunnel,
                    CallKind::Normal,
                );
            }
        }
        Ok(Vec::new())
    }

    /// Feed octets from the transport.
    ///
    /// # Errors
    /// A malformed PDU or stub, a response that does not fit the sequence, or a failure of the RPC
    /// layer ends the protocol ([`State::Failed`]).
    pub fn feed(&mut self, data: &[u8]) -> Result<Output, Error> {
        let r = self.rpc.feed(data);
        let o = match r {
            Ok(o) => o,
            Err(e) => {
                self.state = State::Failed;
                return Err(e);
            }
        };
        let mut out = Output {
            send: o.send,
            events: Vec::new(),
        };
        for ev in o.events {
            if let Err(e) = self.on_event(ev, &mut out) {
                self.state = State::Failed;
                return Err(e);
            }
        }
        Ok(out)
    }

    fn on_event(&mut self, ev: rpce::Event, out: &mut Output) -> Result<(), Error> {
        match ev {
            rpce::Event::Bound { .. } => {
                self.state = State::Ready;
                out.events.push(Event::Bound);
            }
            rpce::Event::BindRejected { reason } => {
                self.state = State::Failed;
                out.events.push(Event::BindRejected(reason));
            }
            rpce::Event::Shutdown => self.state = State::Failed,
            rpce::Event::PipeData { call_id, data } => {
                if self.pipe_call != Some(call_id) {
                    return Err(Error::Invalid("pipe data for another call"));
                }
                out.events.push(Event::PipeData(Opaque(data)));
            }
            rpce::Event::Fault { call_id, status } => {
                let op = self
                    .pending
                    .remove(&call_id)
                    .ok_or(Error::Invalid("fault for an unknown call"))?;
                if self.pipe_call == Some(call_id) {
                    self.pipe_call = None;
                }
                // 3.2.6: every failure of a call that moves the state ends the protocol.
                self.state = State::Failed;
                out.events.push(Event::Fault { op, status });
            }
            rpce::Event::Response { call_id, stub } => {
                let op = self
                    .pending
                    .remove(&call_id)
                    .ok_or(Error::Invalid("response for an unknown call"))?;
                self.on_response(op, &stub, call_id, out)?;
            }
        }
        if self.shutdown != Shutdown::No && self.state != State::Failed {
            let more = self.advance_shutdown()?;
            out.send.extend_from_slice(&more);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one arm per call
    fn on_response(
        &mut self,
        op: Op,
        stub: &[u8],
        call_id: u32,
        out: &mut Output,
    ) -> Result<(), Error> {
        match op {
            Op::SetupReceivePipe => {
                if self.pipe_call == Some(call_id) {
                    self.pipe_call = None;
                }
                let s: [u8; 4] = stub
                    .try_into()
                    .map_err(|_| Error::Invalid("receive pipe final response"))?;
                let code = u32::from_le_bytes(s);
                // 3.2.6.2.2: every return code moves the connection to Tunnel Close Pending.
                self.channel = None;
                self.state = State::TunnelClosePending;
                out.events.push(Event::PipeClosed(code));
            }
            Op::CreateTunnel => {
                let ret = Return::decode(OPNUM_CREATE_TUNNEL, stub)?;
                let Return::CreateTunnel {
                    packet,
                    tunnel,
                    tunnel_id,
                    result,
                } = ret
                else {
                    return Err(Error::Invalid("response"));
                };
                if result != 0 {
                    self.state = State::Failed;
                    out.events.push(Event::Refused { op, result });
                    return Ok(());
                }
                if tunnel.is_null() {
                    return Err(Error::Invalid("NULL tunnel context handle"));
                }
                let (quar, consent) = match packet {
                    Some(TsgPacket::QuarEncResponse(q)) => (q, None),
                    Some(TsgPacket::CapsResponse { quar_enc, consent }) => {
                        (quar_enc, Some(consent))
                    }
                    _ => return Err(Error::Invalid("TsProxyCreateTunnel response packet")),
                };
                self.capabilities = quar
                    .version_caps
                    .as_ref()
                    .and_then(|v| v.capabilities.first().copied())
                    .unwrap_or(0);
                self.tunnel = Some(tunnel);
                self.state = State::Connected;
                let consent = consent.and_then(|m| match m.message {
                    MessageBody::Consent(s) if m.is_present => Some(s),
                    _ => None,
                });
                out.events.push(Event::TunnelCreated(TunnelInfo {
                    tunnel_id,
                    nonce: quar.nonce,
                    capabilities: self.capabilities,
                    cert_chain: quar.cert_chain,
                    consent,
                }));
            }
            Op::AuthorizeTunnel => {
                let Return::Packet { packet, result, .. } =
                    Return::decode(OPNUM_AUTHORIZE_TUNNEL, stub)?
                else {
                    return Err(Error::Invalid("response"));
                };
                if result != 0 && result != E_PROXY_QUARANTINE_ACCESSDENIED {
                    self.state = State::TunnelClosePending;
                    out.events.push(Event::Refused { op, result });
                    return Ok(());
                }
                if let Some(TsgPacket::Response(p)) = packet {
                    let (idle, soh) = if self.capabilities & TSG_NAP_CAPABILITY_IDLE_TIMEOUT != 0
                        && p.response_data.0.len() >= 4
                    {
                        let d = &p.response_data.0;
                        (
                            u32::from_le_bytes([d[0], d[1], d[2], d[3]]),
                            d[4..].to_vec(),
                        )
                    } else {
                        (0, p.response_data.0.clone())
                    };
                    out.events.push(Event::Authorized(AuthorizeInfo {
                        idle_timeout_minutes: idle,
                        soh_response: Opaque(soh),
                        redirection: p.redirection,
                    }));
                } else if result == 0 {
                    return Err(Error::Invalid("TsProxyAuthorizeTunnel response packet"));
                }
                if result == 0 {
                    self.state = State::Authorized;
                } else {
                    self.state = State::TunnelClosePending;
                    out.events.push(Event::Refused { op, result });
                }
            }
            Op::AsyncMessage | Op::CancelAsyncMessage => {
                let Return::Packet { packet, result, .. } =
                    Return::decode(OPNUM_MAKE_TUNNEL_CALL, stub)?
                else {
                    return Err(Error::Invalid("response"));
                };
                if result == RPC_S_CALL_CANCELLED_HRESULT {
                    out.events.push(Event::MessageCancelled);
                } else if result != 0 {
                    // 3.2.6.1.3: ERROR_ACCESS_DENIED here means the client ends the protocol.
                    out.events.push(Event::Refused { op, result });
                    self.state = State::Failed;
                } else if op == Op::AsyncMessage {
                    match packet {
                        Some(TsgPacket::MsgResponse(m)) => match m.message {
                            MessageBody::Reauth { tunnel_context } => {
                                out.events.push(Event::ReauthRequired { tunnel_context });
                            }
                            _ => out.events.push(Event::Message(m)),
                        },
                        _ => return Err(Error::Invalid("TsProxyMakeTunnelCall response packet")),
                    }
                }
            }
            Op::CreateChannel => {
                let Return::CreateChannel {
                    channel,
                    channel_id,
                    result,
                } = Return::decode(OPNUM_CREATE_CHANNEL, stub)?
                else {
                    return Err(Error::Invalid("response"));
                };
                if result != 0 {
                    // 3.6.4 step 15: the client ends the protocol; the tunnel is still to be closed.
                    self.state = State::TunnelClosePending;
                    out.events.push(Event::Refused { op, result });
                    return Ok(());
                }
                if channel.is_null() {
                    return Err(Error::Invalid("NULL channel context handle"));
                }
                self.channel = Some(channel);
                self.state = State::ChannelCreated;
                out.events.push(Event::ChannelCreated { channel_id });
            }
            Op::SendToServer => {
                let Return::SendToServer { result } = Return::decode(OPNUM_SEND_TO_SERVER, stub)?
                else {
                    return Err(Error::Invalid("response"));
                };
                if result == 0 {
                    out.events.push(Event::Sent);
                } else {
                    self.state = State::ChannelClosePending;
                    out.events.push(Event::Refused { op, result });
                }
            }
            Op::CloseChannel => {
                let Return::Close { result, .. } = Return::decode(OPNUM_CLOSE_CHANNEL, stub)?
                else {
                    return Err(Error::Invalid("response"));
                };
                if result == 0 {
                    // The handle is not used again (3.2.6.3.1).
                    self.channel = None;
                    self.state = State::TunnelClosePending;
                    out.events.push(Event::ChannelClosed);
                } else {
                    self.channel = None;
                    out.events.push(Event::Refused { op, result });
                }
            }
            Op::CloseTunnel => {
                let Return::Close { result, .. } = Return::decode(OPNUM_CLOSE_TUNNEL, stub)? else {
                    return Err(Error::Invalid("response"));
                };
                if result == 0 {
                    self.tunnel = None;
                    self.channel = None;
                    self.state = State::Closed;
                    out.events.push(Event::TunnelClosed);
                } else {
                    self.tunnel = None;
                    self.state = State::Failed;
                    out.events.push(Event::Refused { op, result });
                }
            }
        }
        Ok(())
    }
}

/// The text of a message as a `String` for display, or `None` for the reauthentication arm.
#[must_use]
pub fn message_text(m: &MsgResponse) -> Option<&str> {
    match &m.message {
        MessageBody::Consent(s) | MessageBody::Service(s) => Some(&s.text),
        MessageBody::Reauth { .. } => None,
    }
}
