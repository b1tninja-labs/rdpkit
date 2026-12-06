//! The Remote Desktop Gateway protocol over the HTTP transport (RDGHTTP) of MS-TSGU: the packets
//! of 2.2.10 and a sans-I/O client state machine over the entity bodies of the IN and OUT channels.
//!
//! Every layout was read through `openspecs_read` (2.2.5.3.1 to 2.2.5.3.10, 2.2.10.1 to 2.2.10.23,
//! 3.3.5.1 to 3.3.5.4, 3.5.1, 3.7.5.1 to 3.7.5.4, 4.2.1, 1.7.2, 2.2.6.1); `docs/notes/tsgu.md`
//! records what was read, what is this crate's choice and what is unverified. No specification text
//! is held here.
//!
//! # What is here
//!
//! [`Packet`] is every RDGHTTP packet, [`Packet::encode`] and [`Packet::decode`] its framing, and
//! [`Client`] the client's handshake, optional NTLM extended authentication, tunnel creation and
//! authorization, channel creation, data and close sequences.
//!
//! # What is not here
//!
//! * The HTTP layer: the TLS connection, the `RDG_OUT_DATA` and `RDG_IN_DATA` requests, their
//!   headers, the 401 authentication exchange, the 100 octet preamble the server sends, and keeping
//!   two connections. The caller does those and hands this module the octets of the OUT channel's
//!   response entity body ([`Client::feed`]) and writes what it returns to the IN channel's request
//!   entity body.
//! * The RPC transport (`TsProxy*` calls over MS-RPCE, packets of 2.2.9 in NDR) and the RDGUDP side
//!   channel of 2.2.11 (which also needs DTLS). `ROADMAP.md` lists both as open.
//! * The NTLM exchange itself: [`Event::ExtendedAuth`] hands the caller each server blob and
//!   [`Client::send_extended_auth`] takes the next one.
//! * Statement of health: the caller encrypts it and passes the blob to
//!   [`Client::authorize_tunnel`].
//!
//! # Untrusted data and credentials
//!
//! Payloads are the peer's. Errors carry static text. `Debug` of every type that holds a cookie,
//! health blob, NTLM message or relayed data prints lengths only.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;

/// `packetType`: `PKT_TYPE_HANDSHAKE_REQUEST`.
pub const PKT_TYPE_HANDSHAKE_REQUEST: u16 = 0x1;
/// `packetType`: `PKT_TYPE_HANDSHAKE_RESPONSE`.
pub const PKT_TYPE_HANDSHAKE_RESPONSE: u16 = 0x2;
/// `packetType`: `PKT_TYPE_EXTENDED_AUTH_MSG`.
pub const PKT_TYPE_EXTENDED_AUTH_MSG: u16 = 0x3;
/// `packetType`: `PKT_TYPE_TUNNEL_CREATE`.
pub const PKT_TYPE_TUNNEL_CREATE: u16 = 0x4;
/// `packetType`: `PKT_TYPE_TUNNEL_RESPONSE`.
pub const PKT_TYPE_TUNNEL_RESPONSE: u16 = 0x5;
/// `packetType`: `PKT_TYPE_TUNNEL_AUTH`.
pub const PKT_TYPE_TUNNEL_AUTH: u16 = 0x6;
/// `packetType`: `PKT_TYPE_TUNNEL_AUTH_RESPONSE`.
pub const PKT_TYPE_TUNNEL_AUTH_RESPONSE: u16 = 0x7;
/// `packetType`: `PKT_TYPE_CHANNEL_CREATE`.
pub const PKT_TYPE_CHANNEL_CREATE: u16 = 0x8;
/// `packetType`: `PKT_TYPE_CHANNEL_RESPONSE`.
pub const PKT_TYPE_CHANNEL_RESPONSE: u16 = 0x9;
/// `packetType`: `PKT_TYPE_DATA`.
pub const PKT_TYPE_DATA: u16 = 0xA;
/// `packetType`: `PKT_TYPE_SERVICE_MESSAGE`.
pub const PKT_TYPE_SERVICE_MESSAGE: u16 = 0xB;
/// `packetType`: `PKT_TYPE_REAUTH_MESSAGE`.
pub const PKT_TYPE_REAUTH_MESSAGE: u16 = 0xC;
/// `packetType`: `PKT_TYPE_KEEPALIVE`.
pub const PKT_TYPE_KEEPALIVE: u16 = 0xD;
/// `packetType`: `PKT_TYPE_CLOSE_CHANNEL`.
pub const PKT_TYPE_CLOSE_CHANNEL: u16 = 0x10;
/// `packetType`: `PKT_TYPE_CLOSE_CHANNEL_RESPONSE`.
pub const PKT_TYPE_CLOSE_CHANNEL_RESPONSE: u16 = 0x11;

/// `HTTP_EXTENDED_AUTH_NONE`.
pub const HTTP_EXTENDED_AUTH_NONE: u16 = 0x00;
/// `HTTP_EXTENDED_AUTH_SC`.
pub const HTTP_EXTENDED_AUTH_SC: u16 = 0x01;
/// `HTTP_EXTENDED_AUTH_PAA`.
pub const HTTP_EXTENDED_AUTH_PAA: u16 = 0x02;
/// `HTTP_EXTENDED_AUTH_SSPI_NTLM`.
pub const HTTP_EXTENDED_AUTH_SSPI_NTLM: u16 = 0x04;

/// `HTTP_CAPABILITY_TYPE_QUAR_SOH`.
pub const HTTP_CAPABILITY_TYPE_QUAR_SOH: u32 = 0x1;
/// `HTTP_CAPABILITY_IDLE_TIMEOUT`.
pub const HTTP_CAPABILITY_IDLE_TIMEOUT: u32 = 0x2;
/// `HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN`.
pub const HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN: u32 = 0x4;
/// `HTTP_CAPABILITY_MESSAGING_SERVICE_MSG`.
pub const HTTP_CAPABILITY_MESSAGING_SERVICE_MSG: u32 = 0x8;
/// `HTTP_CAPABILITY_REAUTH`.
pub const HTTP_CAPABILITY_REAUTH: u32 = 0x10;
/// `HTTP_CAPABILITY_UDP_TRANSPORT`.
pub const HTTP_CAPABILITY_UDP_TRANSPORT: u32 = 0x20;

/// `HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE`.
pub const HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE: u16 = 0x1;
/// `HTTP_TUNNEL_PACKET_FIELD_REAUTH`.
pub const HTTP_TUNNEL_PACKET_FIELD_REAUTH: u16 = 0x2;
/// `HTTP_TUNNEL_RESPONSE_FIELD_TUNNEL_ID`.
pub const HTTP_TUNNEL_RESPONSE_FIELD_TUNNEL_ID: u16 = 0x1;
/// `HTTP_TUNNEL_RESPONSE_FIELD_CAPS`.
pub const HTTP_TUNNEL_RESPONSE_FIELD_CAPS: u16 = 0x2;
/// `HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ`.
pub const HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ: u16 = 0x4;
/// `HTTP_TUNNEL_RESPONSE_FIELD_CONSENT_MSG`.
pub const HTTP_TUNNEL_RESPONSE_FIELD_CONSENT_MSG: u16 = 0x10;
/// `HTTP_TUNNEL_AUTH_FIELD_SOH`.
pub const HTTP_TUNNEL_AUTH_FIELD_SOH: u16 = 0x1;
/// `HTTP_TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS`.
pub const HTTP_TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS: u16 = 0x1;
/// `HTTP_TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT`.
pub const HTTP_TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT: u16 = 0x2;
/// `HTTP_TUNNEL_AUTH_RESPONSE_FIELD_SOH_RESPONSE`.
pub const HTTP_TUNNEL_AUTH_RESPONSE_FIELD_SOH_RESPONSE: u16 = 0x4;
/// `HTTP_CHANNEL_RESPONSE_FIELD_CHANNELID`.
pub const HTTP_CHANNEL_RESPONSE_FIELD_CHANNELID: u16 = 0x1;
/// `HTTP_CHANNEL_RESPONSE_FIELD_AUTHNCOOKIE`.
pub const HTTP_CHANNEL_RESPONSE_FIELD_AUTHNCOOKIE: u16 = 0x2;
/// `HTTP_CHANNEL_RESPONSE_FIELD_UDPPORT`.
pub const HTTP_CHANNEL_RESPONSE_FIELD_UDPPORT: u16 = 0x4;

/// `ERROR_SUCCESS` / `S_OK`.
pub const ERROR_SUCCESS: u32 = 0;
/// `E_PROXY_QUARANTINE_ACCESSDENIED`.
pub const E_PROXY_QUARANTINE_ACCESSDENIED: u32 = 0x8007_59ED;
/// `SEC_E_LOGON_DENIED`.
pub const SEC_E_LOGON_DENIED: u32 = 0x8009_030C;

/// Length of `HTTP_PACKET_HEADER`.
pub const HEADER_LEN: usize = 8;
/// The `protocol` field of a channel create request MUST be 3.
pub const CHANNEL_PROTOCOL: u16 = 3;
/// Most resource names in a channel create request.
pub const MAX_RESOURCES: usize = 50;
/// Most alternative resource names.
pub const MAX_ALT_RESOURCES: usize = 3;
/// Largest packet this module accepts or builds. The text gives no bound; every length inside a
/// packet is at most 65535 and a packet holds a handful of them (this crate's choice).
pub const MAX_PACKET: usize = 1 << 20;
/// Largest `cbDataLen`.
pub const MAX_DATA: usize = 0xFFFF;
/// Longest client machine name in octets (3.5.1: 513 including the terminator; this crate's reading).
pub const MAX_CLIENT_NAME: usize = 513;

/// A byte string with a Debug that shows only its length.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Opaque(pub Vec<u8>);

impl fmt::Debug for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} octets>", self.0.len())
    }
}

/// Encode text as UTF-16LE without a terminator (the example in 4.2.1 has `cbClientName` 22 for the
/// 11 characters of `RDG-Client1`; a Windows gateway refuses that, see [`utf16le_z`]).
#[must_use]
pub fn utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Encode text as UTF-16LE with the terminating NUL a Windows gateway wants on the names a client sends: `cbLen` counts
/// the terminator (observed against Windows Server 2025, `docs/notes/live-gateway.md`). A text that already ends in
/// U+0000 is not given a second one.
#[must_use]
pub fn utf16le_z(text: &str) -> Vec<u8> {
    let mut out = utf16le(text);
    if !text.ends_with('\0') {
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// A bounds-checked reader over one packet body.
struct Cur<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Truncated)?;
        let s = self
            .buf
            .get(self.at..end)
            .ok_or(Error::Invalid("TSGU packet shorter than its length"))?;
        self.at = end;
        Ok(s)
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
    fn u64(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    /// `cbLen` then that many octets (`HTTP_byte_BLOB`, `HTTP_UNICODE_STRING`).
    fn blob(&mut self) -> Result<Vec<u8>, Error> {
        let n = usize::from(self.u16()?);
        Ok(self.take(n)?.to_vec())
    }
    fn finish(&self) -> Result<(), Error> {
        if self.at == self.buf.len() {
            Ok(())
        } else {
            Err(Error::Invalid("TSGU trailing octets"))
        }
    }
}

fn put_blob(out: &mut Vec<u8>, data: &[u8], what: &'static str) -> Result<(), Error> {
    let n = u16::try_from(data.len()).map_err(|_| Error::TooLong(what))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Optional tunnel creation fields (2.2.10.19).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelCreate {
    /// `capsFlags`: `HTTP_CAPABILITY_*` the client supports.
    pub caps_flags: u32,
    /// `reauthTunnelContext`, present with `HTTP_TUNNEL_PACKET_FIELD_REAUTH`.
    pub reauth_tunnel_context: Option<u64>,
    /// `PAACookie`, present with `HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE`.
    pub paa_cookie: Option<Opaque>,
}

/// Tunnel creation response (2.2.10.20, 2.2.10.21).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelResponse {
    /// `serverVersion` (the text calls it a version of the protocol).
    pub server_version: u16,
    /// `statusCode`: not zero means the server refused.
    pub status_code: u32,
    /// `tunnelId`.
    pub tunnel_id: Option<u32>,
    /// `capsFlags` the server negotiated.
    pub caps_flags: Option<u32>,
    /// `nonce` (a GUID, 16 octets) and `serverCert`, present together (`..._SOH_REQ`).
    pub soh_request: Option<SohRequest>,
    /// `consentMsg`, UTF-16LE.
    pub consent_msg: Option<Vec<u8>>,
}

/// The statement-of-health request half of a tunnel response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SohRequest {
    /// `nonce`: GUID octets as sent.
    pub nonce: [u8; 16],
    /// `serverCert`: a `HTTP_UNICODE_STRING` used for `SoH` encryption.
    pub server_cert: Vec<u8>,
}

/// Tunnel authorization request (2.2.10.14, 2.2.10.15).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelAuth {
    /// `clientName`, UTF-16LE without terminator.
    pub client_name: Vec<u8>,
    /// `statementOfHealth`, present with `HTTP_TUNNEL_AUTH_FIELD_SOH`.
    pub statement_of_health: Option<Opaque>,
}

/// Tunnel authorization response (2.2.10.16, 2.2.10.17).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelAuthResponse {
    /// `errorCode`, an HRESULT.
    pub error_code: u32,
    /// `redirFlags` (`HTTP_TUNNEL_REDIR_*`).
    pub redir_flags: Option<u32>,
    /// `idleTimeout` in minutes.
    pub idle_timeout: Option<u32>,
    /// `SoHResponse`.
    pub soh_response: Option<Opaque>,
}

/// Channel creation request (2.2.10.2, 2.2.10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelCreate {
    /// `port` on the target server.
    pub port: u16,
    /// `protocol`: MUST be 3.
    pub protocol: u16,
    /// `pResource`: 1 to 50 names, each UTF-16LE.
    pub resources: Vec<Vec<u8>>,
    /// `pAltResources`: 0 to 3 names.
    pub alt_resources: Vec<Vec<u8>>,
}

/// Channel creation response (2.2.10.4, 2.2.10.5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelResponse {
    /// `errorCode`, an HRESULT.
    pub error_code: u32,
    /// `channelId`.
    pub channel_id: Option<u32>,
    /// `udpPort` of the RDGUDP listener.
    pub udp_port: Option<u16>,
    /// `authnCookie`: the RDGUDP authentication cookie.
    pub authn_cookie: Option<Opaque>,
}

/// One RDGHTTP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// 2.2.10.10.
    HandshakeRequest {
        /// `verMajor`.
        ver_major: u8,
        /// `verMinor`.
        ver_minor: u8,
        /// `ExtendedAuth`.
        extended_auth: u16,
    },
    /// 2.2.10.11.
    HandshakeResponse {
        /// `errorCode`.
        error_code: u32,
        /// `verMajor`.
        ver_major: u8,
        /// `verMinor`.
        ver_minor: u8,
        /// `ExtendedAuth`.
        extended_auth: u16,
    },
    /// 2.2.10.7.
    ExtendedAuth {
        /// `errorCode`.
        error_code: u32,
        /// `authBlob`: NTLM messages for `HTTP_EXTENDED_AUTH_SSPI_NTLM`.
        auth_blob: Opaque,
    },
    /// 2.2.10.18.
    TunnelCreate(TunnelCreate),
    /// 2.2.10.20.
    TunnelResponse(TunnelResponse),
    /// 2.2.10.14.
    TunnelAuth(TunnelAuth),
    /// 2.2.10.16.
    TunnelAuthResponse(TunnelAuthResponse),
    /// 2.2.10.2.
    ChannelCreate(ChannelCreate),
    /// 2.2.10.4.
    ChannelResponse(ChannelResponse),
    /// 2.2.10.6.
    Data(Opaque),
    /// 2.2.10.13: the message string.
    ServiceMessage(Vec<u8>),
    /// 2.2.10.12: `reauthTunnelContext`.
    ReauthMessage(u64),
    /// 2.2.10.8.
    Keepalive,
    /// 2.2.10.23 with `PKT_TYPE_CLOSE_CHANNEL`.
    CloseChannel {
        /// `statusCode`.
        status_code: u32,
    },
    /// 2.2.10.23 with `PKT_TYPE_CLOSE_CHANNEL_RESPONSE`.
    CloseChannelResponse {
        /// `statusCode`.
        status_code: u32,
    },
}

impl Packet {
    /// The `packetType`.
    #[must_use]
    pub const fn packet_type(&self) -> u16 {
        match self {
            Self::HandshakeRequest { .. } => PKT_TYPE_HANDSHAKE_REQUEST,
            Self::HandshakeResponse { .. } => PKT_TYPE_HANDSHAKE_RESPONSE,
            Self::ExtendedAuth { .. } => PKT_TYPE_EXTENDED_AUTH_MSG,
            Self::TunnelCreate(_) => PKT_TYPE_TUNNEL_CREATE,
            Self::TunnelResponse(_) => PKT_TYPE_TUNNEL_RESPONSE,
            Self::TunnelAuth(_) => PKT_TYPE_TUNNEL_AUTH,
            Self::TunnelAuthResponse(_) => PKT_TYPE_TUNNEL_AUTH_RESPONSE,
            Self::ChannelCreate(_) => PKT_TYPE_CHANNEL_CREATE,
            Self::ChannelResponse(_) => PKT_TYPE_CHANNEL_RESPONSE,
            Self::Data(_) => PKT_TYPE_DATA,
            Self::ServiceMessage(_) => PKT_TYPE_SERVICE_MESSAGE,
            Self::ReauthMessage(_) => PKT_TYPE_REAUTH_MESSAGE,
            Self::Keepalive => PKT_TYPE_KEEPALIVE,
            Self::CloseChannel { .. } => PKT_TYPE_CLOSE_CHANNEL,
            Self::CloseChannelResponse { .. } => PKT_TYPE_CLOSE_CHANNEL_RESPONSE,
        }
    }

    /// Encode with the `HTTP_PACKET_HEADER`; `packetLength` is the whole packet, header included
    /// (the text does not say which; this crate's reading, `docs/notes/tsgu.md`).
    ///
    /// # Errors
    /// `TooLong` when a field exceeds its 16-bit length, `Invalid` for a resource list or protocol
    /// the text forbids.
    #[allow(clippy::too_many_lines)] // one flat arm per layout
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = Vec::new();
        match self {
            Self::HandshakeRequest {
                ver_major,
                ver_minor,
                extended_auth,
            } => {
                b.push(*ver_major);
                b.push(*ver_minor);
                b.extend_from_slice(&0u16.to_le_bytes()); // clientVersion MUST be zero
                b.extend_from_slice(&extended_auth.to_le_bytes());
            }
            Self::HandshakeResponse {
                error_code,
                ver_major,
                ver_minor,
                extended_auth,
            } => {
                b.extend_from_slice(&error_code.to_le_bytes());
                b.push(*ver_major);
                b.push(*ver_minor);
                b.extend_from_slice(&0u16.to_le_bytes()); // serverVersion MUST be zero
                b.extend_from_slice(&extended_auth.to_le_bytes());
            }
            Self::ExtendedAuth {
                error_code,
                auth_blob,
            } => {
                b.extend_from_slice(&error_code.to_le_bytes());
                put_blob(&mut b, &auth_blob.0, "TSGU authBlob")?;
            }
            Self::TunnelCreate(t) => {
                let mut fields = 0u16;
                if t.paa_cookie.is_some() {
                    fields |= HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE;
                }
                if t.reauth_tunnel_context.is_some() {
                    fields |= HTTP_TUNNEL_PACKET_FIELD_REAUTH;
                }
                b.extend_from_slice(&t.caps_flags.to_le_bytes());
                b.extend_from_slice(&fields.to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                if let Some(ctx) = t.reauth_tunnel_context {
                    b.extend_from_slice(&ctx.to_le_bytes());
                }
                if let Some(c) = &t.paa_cookie {
                    put_blob(&mut b, &c.0, "TSGU PAACookie")?;
                }
            }
            Self::TunnelResponse(t) => {
                let mut fields = 0u16;
                if t.tunnel_id.is_some() {
                    fields |= HTTP_TUNNEL_RESPONSE_FIELD_TUNNEL_ID;
                }
                if t.caps_flags.is_some() {
                    fields |= HTTP_TUNNEL_RESPONSE_FIELD_CAPS;
                }
                if t.soh_request.is_some() {
                    fields |= HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ;
                }
                if t.consent_msg.is_some() {
                    fields |= HTTP_TUNNEL_RESPONSE_FIELD_CONSENT_MSG;
                }
                b.extend_from_slice(&t.server_version.to_le_bytes());
                b.extend_from_slice(&t.status_code.to_le_bytes());
                b.extend_from_slice(&fields.to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                if let Some(v) = t.tunnel_id {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(v) = t.caps_flags {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(s) = &t.soh_request {
                    b.extend_from_slice(&s.nonce);
                    put_blob(&mut b, &s.server_cert, "TSGU serverCert")?;
                }
                if let Some(m) = &t.consent_msg {
                    put_blob(&mut b, m, "TSGU consentMsg")?;
                }
            }
            Self::TunnelAuth(t) => {
                if t.client_name.len() > MAX_CLIENT_NAME {
                    return Err(Error::TooLong("TSGU clientName"));
                }
                let fields = if t.statement_of_health.is_some() {
                    HTTP_TUNNEL_AUTH_FIELD_SOH
                } else {
                    0
                };
                b.extend_from_slice(&fields.to_le_bytes());
                put_blob(&mut b, &t.client_name, "TSGU clientName")?;
                if let Some(s) = &t.statement_of_health {
                    put_blob(&mut b, &s.0, "TSGU statementOfHealth")?;
                }
            }
            Self::TunnelAuthResponse(t) => {
                let mut fields = 0u16;
                if t.redir_flags.is_some() {
                    fields |= HTTP_TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS;
                }
                if t.idle_timeout.is_some() {
                    fields |= HTTP_TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT;
                }
                if t.soh_response.is_some() {
                    fields |= HTTP_TUNNEL_AUTH_RESPONSE_FIELD_SOH_RESPONSE;
                }
                b.extend_from_slice(&t.error_code.to_le_bytes());
                b.extend_from_slice(&fields.to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                if let Some(v) = t.redir_flags {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(v) = t.idle_timeout {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(s) = &t.soh_response {
                    put_blob(&mut b, &s.0, "TSGU SoHResponse")?;
                }
            }
            Self::ChannelCreate(c) => {
                if c.resources.is_empty() || c.resources.len() > MAX_RESOURCES {
                    return Err(Error::Invalid("TSGU numResources"));
                }
                if c.alt_resources.len() > MAX_ALT_RESOURCES {
                    return Err(Error::Invalid("TSGU numAltResources"));
                }
                if c.protocol != CHANNEL_PROTOCOL {
                    return Err(Error::Invalid("TSGU channel protocol"));
                }
                b.push(
                    u8::try_from(c.resources.len())
                        .map_err(|_| Error::Invalid("TSGU numResources"))?,
                );
                b.push(
                    u8::try_from(c.alt_resources.len())
                        .map_err(|_| Error::Invalid("TSGU numAltResources"))?,
                );
                b.extend_from_slice(&c.port.to_le_bytes());
                b.extend_from_slice(&c.protocol.to_le_bytes());
                for r in c.resources.iter().chain(c.alt_resources.iter()) {
                    put_blob(&mut b, r, "TSGU resource name")?;
                }
            }
            Self::ChannelResponse(c) => {
                let mut fields = 0u16;
                if c.channel_id.is_some() {
                    fields |= HTTP_CHANNEL_RESPONSE_FIELD_CHANNELID;
                }
                if c.authn_cookie.is_some() {
                    fields |= HTTP_CHANNEL_RESPONSE_FIELD_AUTHNCOOKIE;
                }
                if c.udp_port.is_some() {
                    fields |= HTTP_CHANNEL_RESPONSE_FIELD_UDPPORT;
                }
                b.extend_from_slice(&c.error_code.to_le_bytes());
                b.extend_from_slice(&fields.to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                if let Some(v) = c.channel_id {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(v) = c.udp_port {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                if let Some(s) = &c.authn_cookie {
                    put_blob(&mut b, &s.0, "TSGU authnCookie")?;
                }
            }
            Self::Data(d) => put_blob(&mut b, &d.0, "TSGU data")?,
            Self::ServiceMessage(m) => put_blob(&mut b, m, "TSGU message")?,
            Self::ReauthMessage(ctx) => b.extend_from_slice(&ctx.to_le_bytes()),
            Self::Keepalive => {}
            Self::CloseChannel { status_code } | Self::CloseChannelResponse { status_code } => {
                b.extend_from_slice(&status_code.to_le_bytes());
            }
        }
        let total = HEADER_LEN + b.len();
        if total > MAX_PACKET {
            return Err(Error::TooLong("TSGU packet"));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.packet_type().to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(total)
                .map_err(|_| Error::TooLong("TSGU packet"))?
                .to_le_bytes(),
        );
        out.extend_from_slice(&b);
        Ok(out)
    }

    /// Decode the first packet of `buf`; returns it and the octets it used.
    ///
    /// # Errors
    /// `Truncated` when `buf` holds less than the packet its header announces (wait for more),
    /// `Invalid` for a length below the header or above [`MAX_PACKET`], a body that does not match
    /// its length, or a field value the text forbids, `Unsupported` for an unknown `packetType`.
    #[allow(clippy::too_many_lines)] // one flat arm per layout
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let len = Self::peek_len(buf)?;
        if buf.len() < len {
            return Err(Error::Truncated);
        }
        let ty = u16::from_le_bytes([buf[0], buf[1]]);
        let mut c = Cur {
            buf: &buf[HEADER_LEN..len],
            at: 0,
        };
        let pkt = match ty {
            PKT_TYPE_HANDSHAKE_REQUEST => {
                let ver_major = c.u8()?;
                let ver_minor = c.u8()?;
                let _client_version = c.u16()?;
                Self::HandshakeRequest {
                    ver_major,
                    ver_minor,
                    extended_auth: c.u16()?,
                }
            }
            PKT_TYPE_HANDSHAKE_RESPONSE => {
                let error_code = c.u32()?;
                let ver_major = c.u8()?;
                let ver_minor = c.u8()?;
                let _server_version = c.u16()?;
                Self::HandshakeResponse {
                    error_code,
                    ver_major,
                    ver_minor,
                    extended_auth: c.u16()?,
                }
            }
            PKT_TYPE_EXTENDED_AUTH_MSG => Self::ExtendedAuth {
                error_code: c.u32()?,
                auth_blob: Opaque(c.blob()?),
            },
            PKT_TYPE_TUNNEL_CREATE => {
                let caps_flags = c.u32()?;
                let fields = c.u16()?;
                let _reserved = c.u16()?;
                let reauth_tunnel_context = if fields & HTTP_TUNNEL_PACKET_FIELD_REAUTH != 0 {
                    Some(c.u64()?)
                } else {
                    None
                };
                let paa_cookie = if fields & HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE != 0 {
                    Some(Opaque(c.blob()?))
                } else {
                    None
                };
                Self::TunnelCreate(TunnelCreate {
                    caps_flags,
                    reauth_tunnel_context,
                    paa_cookie,
                })
            }
            PKT_TYPE_TUNNEL_RESPONSE => {
                let server_version = c.u16()?;
                let status_code = c.u32()?;
                let fields = c.u16()?;
                let _reserved = c.u16()?;
                let tunnel_id = if fields & HTTP_TUNNEL_RESPONSE_FIELD_TUNNEL_ID != 0 {
                    Some(c.u32()?)
                } else {
                    None
                };
                let caps_flags = if fields & HTTP_TUNNEL_RESPONSE_FIELD_CAPS != 0 {
                    Some(c.u32()?)
                } else {
                    None
                };
                let soh_request = if fields & HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ != 0 {
                    let mut nonce = [0u8; 16];
                    nonce.copy_from_slice(c.take(16)?);
                    Some(SohRequest {
                        nonce,
                        server_cert: c.blob()?,
                    })
                } else {
                    None
                };
                let consent_msg = if fields & HTTP_TUNNEL_RESPONSE_FIELD_CONSENT_MSG != 0 {
                    Some(c.blob()?)
                } else {
                    None
                };
                Self::TunnelResponse(TunnelResponse {
                    server_version,
                    status_code,
                    tunnel_id,
                    caps_flags,
                    soh_request,
                    consent_msg,
                })
            }
            PKT_TYPE_TUNNEL_AUTH => {
                let fields = c.u16()?;
                let client_name = c.blob()?;
                if client_name.len() > MAX_CLIENT_NAME {
                    return Err(Error::Invalid("TSGU clientName"));
                }
                let statement_of_health = if fields & HTTP_TUNNEL_AUTH_FIELD_SOH != 0 {
                    Some(Opaque(c.blob()?))
                } else {
                    None
                };
                Self::TunnelAuth(TunnelAuth {
                    client_name,
                    statement_of_health,
                })
            }
            PKT_TYPE_TUNNEL_AUTH_RESPONSE => {
                let error_code = c.u32()?;
                let fields = c.u16()?;
                let _reserved = c.u16()?;
                let redir_flags = if fields & HTTP_TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS != 0 {
                    Some(c.u32()?)
                } else {
                    None
                };
                let idle_timeout = if fields & HTTP_TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT != 0 {
                    Some(c.u32()?)
                } else {
                    None
                };
                let soh_response = if fields & HTTP_TUNNEL_AUTH_RESPONSE_FIELD_SOH_RESPONSE != 0 {
                    Some(Opaque(c.blob()?))
                } else {
                    None
                };
                Self::TunnelAuthResponse(TunnelAuthResponse {
                    error_code,
                    redir_flags,
                    idle_timeout,
                    soh_response,
                })
            }
            PKT_TYPE_CHANNEL_CREATE => {
                let n = usize::from(c.u8()?);
                let n_alt = usize::from(c.u8()?);
                let port = c.u16()?;
                let protocol = c.u16()?;
                if n == 0 || n > MAX_RESOURCES {
                    return Err(Error::Invalid("TSGU numResources"));
                }
                if n_alt > MAX_ALT_RESOURCES {
                    return Err(Error::Invalid("TSGU numAltResources"));
                }
                if protocol != CHANNEL_PROTOCOL {
                    return Err(Error::Invalid("TSGU channel protocol"));
                }
                let mut resources = Vec::with_capacity(n);
                for _ in 0..n {
                    resources.push(c.blob()?);
                }
                let mut alt_resources = Vec::with_capacity(n_alt);
                for _ in 0..n_alt {
                    alt_resources.push(c.blob()?);
                }
                Self::ChannelCreate(ChannelCreate {
                    port,
                    protocol,
                    resources,
                    alt_resources,
                })
            }
            PKT_TYPE_CHANNEL_RESPONSE => {
                let error_code = c.u32()?;
                let fields = c.u16()?;
                let _reserved = c.u16()?;
                let channel_id = if fields & HTTP_CHANNEL_RESPONSE_FIELD_CHANNELID != 0 {
                    Some(c.u32()?)
                } else {
                    None
                };
                let udp_port = if fields & HTTP_CHANNEL_RESPONSE_FIELD_UDPPORT != 0 {
                    Some(c.u16()?)
                } else {
                    None
                };
                let authn_cookie = if fields & HTTP_CHANNEL_RESPONSE_FIELD_AUTHNCOOKIE != 0 {
                    Some(Opaque(c.blob()?))
                } else {
                    None
                };
                Self::ChannelResponse(ChannelResponse {
                    error_code,
                    channel_id,
                    udp_port,
                    authn_cookie,
                })
            }
            PKT_TYPE_DATA => Self::Data(Opaque(c.blob()?)),
            PKT_TYPE_SERVICE_MESSAGE => Self::ServiceMessage(c.blob()?),
            PKT_TYPE_REAUTH_MESSAGE => Self::ReauthMessage(c.u64()?),
            PKT_TYPE_KEEPALIVE => Self::Keepalive,
            PKT_TYPE_CLOSE_CHANNEL => Self::CloseChannel {
                status_code: c.u32()?,
            },
            PKT_TYPE_CLOSE_CHANNEL_RESPONSE => Self::CloseChannelResponse {
                status_code: c.u32()?,
            },
            _ => return Err(Error::Unsupported("TSGU packetType")),
        };
        c.finish()?;
        Ok((pkt, len))
    }

    /// The `packetLength` of the packet at the start of `buf`, validated, without needing the whole
    /// packet.
    ///
    /// # Errors
    /// `Truncated` for fewer than 8 octets, `Invalid` for a length outside 8 to [`MAX_PACKET`].
    pub fn peek_len(buf: &[u8]) -> Result<usize, Error> {
        let h = buf.get(..HEADER_LEN).ok_or(Error::Truncated)?;
        let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
        if !(HEADER_LEN..=MAX_PACKET).contains(&len) {
            return Err(Error::Invalid("TSGU packetLength"));
        }
        Ok(len)
    }
}

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

/// What the caller decides before the connection starts.
#[derive(Clone)]
pub struct ClientConfig {
    /// `verMajor` and `verMinor` to offer. The example in 4.2.1 uses 1 and 0.
    pub version: (u8, u8),
    /// `ExtendedAuth` to request in the handshake. When it contains `HTTP_EXTENDED_AUTH_SSPI_NTLM`
    /// the NTLM extended authentication phase runs.
    pub extended_auth: u16,
    /// `capsFlags` for the tunnel create request.
    pub caps_flags: u32,
    /// The pluggable-authentication cookie, when the server runs PAA. Never printed.
    pub paa_cookie: Option<Vec<u8>>,
    /// `reauthTunnelContext` of the tunnel being reauthenticated, if any.
    pub reauth_tunnel_context: Option<u64>,
    /// The name of this machine, sent as `clientName`.
    pub client_name: String,
    /// Target server names (1 to 50), as the `HTTP_UNICODE_STRING` text the caller wants.
    pub resources: Vec<String>,
    /// Alternative names (0 to 3).
    pub alt_resources: Vec<String>,
    /// The target's port (3389 for RDP).
    pub port: u16,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("version", &self.version)
            .field("extended_auth", &self.extended_auth)
            .field("caps_flags", &self.caps_flags)
            .field(
                "paa_cookie",
                &self.paa_cookie.as_ref().map(|_| "<redacted>"),
            )
            .field("client_name", &self.client_name)
            .field("resources", &self.resources)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Where the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Constructed; [`Client::start`] has not been called.
    Idle,
    /// Handshake request sent.
    AwaitHandshakeResponse,
    /// NTLM extended authentication: the first message is due from the caller
    /// ([`Client::send_extended_auth`]).
    AwaitExtendedAuthStart,
    /// NTLM extended authentication in progress.
    ExtendedAuth,
    /// Tunnel create sent.
    AwaitTunnelResponse,
    /// The tunnel exists; waiting for [`Client::authorize_tunnel`].
    AwaitAuthorize,
    /// Tunnel authorization sent.
    AwaitTunnelAuthResponse,
    /// Channel create sent.
    AwaitChannelResponse,
    /// The channel is created; data flows.
    Connected,
    /// [`Client::close`] was called; waiting for the server's close response.
    Closing,
    /// The channel is closed.
    Closed,
    /// The protocol ended on an error.
    Failed,
}

/// What the tunnel response told the caller (2.2.10.20, 2.2.10.21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    /// `tunnelId`.
    pub tunnel_id: Option<u32>,
    /// The negotiated capabilities (`capsFlags` of the response; zero when absent).
    pub negotiated_caps: u32,
    /// The statement-of-health nonce and certificate, when the server asked.
    pub soh_request: Option<SohRequest>,
    /// The consent message, to pass to the higher layer.
    pub consent_msg: Option<Vec<u8>>,
}

/// What the tunnel authorization response told the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeInfo {
    /// `errorCode`: success, or `E_PROXY_QUARANTINE_ACCESSDENIED` (after which the client has ended).
    pub error_code: u32,
    /// `redirFlags`.
    pub redir_flags: Option<u32>,
    /// The idle timeout in minutes: from the packet when `HTTP_CAPABILITY_IDLE_TIMEOUT` was
    /// negotiated, otherwise zero (3.7.5.2 step 8).
    pub idle_timeout: u32,
    /// The statement-of-health response, only when `HTTP_CAPABILITY_TYPE_QUAR_SOH` was negotiated.
    pub soh_response: Option<Opaque>,
}

/// What the channel response told the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    /// `channelId`.
    pub channel_id: Option<u32>,
    /// `udpPort`.
    pub udp_port: Option<u16>,
    /// `authnCookie`.
    pub authn_cookie: Option<Opaque>,
}

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake answer: version and the extended authentication the server supports.
    Handshake {
        /// `verMajor`.
        ver_major: u8,
        /// `verMinor`.
        ver_minor: u8,
        /// `ExtendedAuth`.
        extended_auth: u16,
    },
    /// An NTLM message from the server (`authBlob`); answer with [`Client::send_extended_auth`].
    ExtendedAuth(Opaque),
    /// The tunnel was created; call [`Client::authorize_tunnel`].
    TunnelCreated(TunnelInfo),
    /// The tunnel was authorized.
    TunnelAuthorized(AuthorizeInfo),
    /// The channel to the target exists; RDP octets may flow.
    ChannelCreated(ChannelInfo),
    /// RDP octets from the target.
    Data(Opaque),
    /// A service message from the gateway (UTF-16LE text).
    ServiceMessage(Vec<u8>),
    /// The gateway asks for reauthentication of this tunnel context; the higher layer decides.
    Reauth(u64),
    /// A keep-alive arrived.
    Keepalive,
    /// The server closed the channel with this status; the client answered and is [`State::Closed`].
    ServerClosed(u32),
    /// The server confirmed a close the client began.
    Closed(u32),
    /// The protocol ended: the server refused at a step that requires the client to stop, or sent
    /// a packet that does not fit the sequence. The caller closes the HTTP connections.
    Failed(u32),
}

/// What [`Client::feed`] returned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Octets for the IN channel, in order.
    pub send: Vec<u8>,
    /// Events in the order they happened.
    pub events: Vec<Event>,
}

/// The sans-I/O RDGHTTP client.
#[derive(Debug)]
pub struct Client {
    cfg: ClientConfig,
    state: State,
    buf: Vec<u8>,
    negotiated_caps: u32,
    ntlm: bool,
}

impl Client {
    /// A client for `cfg`. Checks the lists the text bounds.
    ///
    /// # Errors
    /// `Invalid` for no resource names, more than 50, more than 3 alternatives or a client name
    /// longer than [`MAX_CLIENT_NAME`] octets.
    pub fn new(cfg: ClientConfig) -> Result<Self, Error> {
        if cfg.resources.is_empty() || cfg.resources.len() > MAX_RESOURCES {
            return Err(Error::Invalid("TSGU numResources"));
        }
        if cfg.alt_resources.len() > MAX_ALT_RESOURCES {
            return Err(Error::Invalid("TSGU numAltResources"));
        }
        if utf16le_z(&cfg.client_name).len() > MAX_CLIENT_NAME {
            return Err(Error::Invalid("TSGU clientName"));
        }
        Ok(Self {
            cfg,
            state: State::Idle,
            buf: Vec::new(),
            negotiated_caps: 0,
            ntlm: false,
        })
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// The negotiated capabilities, once the tunnel response arrived.
    #[must_use]
    pub const fn negotiated_caps(&self) -> u32 {
        self.negotiated_caps
    }

    /// Begin, after the caller has both HTTP channels open (OUT first, 3.7.5.1) and authenticated:
    /// returns the Handshake Request for the IN channel.
    ///
    /// # Errors
    /// `Invalid` unless the client is [`State::Idle`].
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        if self.state != State::Idle {
            return Err(Error::Invalid("TSGU start out of sequence"));
        }
        self.ntlm = self.cfg.extended_auth & HTTP_EXTENDED_AUTH_SSPI_NTLM != 0;
        let bytes = Packet::HandshakeRequest {
            ver_major: self.cfg.version.0,
            ver_minor: self.cfg.version.1,
            extended_auth: self.cfg.extended_auth,
        }
        .encode()?;
        self.state = State::AwaitHandshakeResponse;
        Ok(bytes)
    }

    /// Send one NTLM message (the first message, or an answer) as an Extended Authentication
    /// packet with `ERROR_SUCCESS`.
    ///
    /// # Errors
    /// `Invalid` outside the extended authentication phase, `TooLong` for a blob over 65535 octets.
    pub fn send_extended_auth(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        if !matches!(
            self.state,
            State::AwaitExtendedAuthStart | State::ExtendedAuth
        ) {
            return Err(Error::Invalid("TSGU extended auth out of sequence"));
        }
        let bytes = Packet::ExtendedAuth {
            error_code: ERROR_SUCCESS,
            auth_blob: Opaque(blob.to_vec()),
        }
        .encode()?;
        self.state = State::ExtendedAuth;
        Ok(bytes)
    }

    /// Send the Tunnel Authorization packet after [`Event::TunnelCreated`]. `statement_of_health`
    /// is the caller's encrypted blob; it is sent only when `HTTP_CAPABILITY_TYPE_QUAR_SOH` was
    /// negotiated (3.7.5.2 step 6) and ignored otherwise.
    ///
    /// # Errors
    /// `Invalid` unless the tunnel exists and awaits authorization.
    pub fn authorize_tunnel(
        &mut self,
        statement_of_health: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        if self.state != State::AwaitAuthorize {
            return Err(Error::Invalid("TSGU authorize out of sequence"));
        }
        let soh = if self.negotiated_caps & HTTP_CAPABILITY_TYPE_QUAR_SOH != 0 {
            statement_of_health.map(Opaque)
        } else {
            None
        };
        let bytes = Packet::TunnelAuth(TunnelAuth {
            client_name: utf16le_z(&self.cfg.client_name),
            statement_of_health: soh,
        })
        .encode()?;
        self.state = State::AwaitTunnelAuthResponse;
        Ok(bytes)
    }

    /// Wrap RDP octets in Data packets (split at 65535 octets each).
    ///
    /// # Errors
    /// `Invalid` unless the channel is created.
    pub fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.state != State::Connected {
            return Err(Error::Invalid("TSGU data out of sequence"));
        }
        let mut out = Vec::new();
        for chunk in data.chunks(MAX_DATA) {
            out.extend_from_slice(&Packet::Data(Opaque(chunk.to_vec())).encode()?);
        }
        Ok(out)
    }

    /// A keep-alive packet, for the caller's timer.
    ///
    /// # Errors
    /// `Invalid` unless the channel is created.
    pub fn keepalive(&self) -> Result<Vec<u8>, Error> {
        if self.state != State::Connected {
            return Err(Error::Invalid("TSGU keepalive out of sequence"));
        }
        Packet::Keepalive.encode()
    }

    /// Begin closing the channel: sends Close Channel (`statusCode` 0, this crate's choice) and
    /// discards channel data until the server's response (3.7.5.4).
    ///
    /// # Errors
    /// `Invalid` unless the channel is created.
    pub fn close(&mut self) -> Result<Vec<u8>, Error> {
        if self.state != State::Connected {
            return Err(Error::Invalid("TSGU close out of sequence"));
        }
        let bytes = Packet::CloseChannel { status_code: 0 }.encode()?;
        self.state = State::Closing;
        Ok(bytes)
    }

    /// Take octets from the OUT channel's entity body, in any split.
    ///
    /// # Errors
    /// A packet that does not decode moves the client to [`State::Failed`] and returns the error;
    /// input after that is `Invalid`. A server refusal is reported as [`Event::Failed`], not as an
    /// error.
    pub fn feed(&mut self, data: &[u8]) -> Result<Output, Error> {
        if matches!(self.state, State::Failed | State::Closed) {
            return Err(Error::Invalid("TSGU input after the end"));
        }
        if self.state == State::Idle {
            return Err(Error::Invalid("TSGU input before start"));
        }
        self.buf.extend_from_slice(data);
        let mut out = Output::default();
        loop {
            if matches!(self.state, State::Failed | State::Closed) {
                self.buf.clear();
                break;
            }
            let (pkt, used) = match Packet::decode(&self.buf) {
                Ok(v) => v,
                Err(Error::Truncated) => {
                    // A header that already announces an impossible length fails early.
                    if let Err(e) = Packet::peek_len(&self.buf) {
                        if e != Error::Truncated {
                            self.fail();
                            return Err(e);
                        }
                    }
                    break;
                }
                Err(e) => {
                    self.fail();
                    return Err(e);
                }
            };
            self.buf.drain(..used);
            if let Err(e) = self.handle(pkt, &mut out) {
                self.fail();
                return Err(e);
            }
        }
        Ok(out)
    }

    fn fail(&mut self) {
        self.state = State::Failed;
        self.buf.clear();
    }

    fn refuse(&mut self, code: u32, out: &mut Output) {
        self.state = State::Failed;
        out.events.push(Event::Failed(code));
    }

    fn send_tunnel_create(&mut self, out: &mut Output) -> Result<(), Error> {
        let bytes = Packet::TunnelCreate(TunnelCreate {
            caps_flags: self.cfg.caps_flags,
            reauth_tunnel_context: self.cfg.reauth_tunnel_context,
            paa_cookie: self.cfg.paa_cookie.clone().map(Opaque),
        })
        .encode()?;
        out.send.extend_from_slice(&bytes);
        self.state = State::AwaitTunnelResponse;
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one arm per (state, packet) pair of the sequence
    fn handle(&mut self, pkt: Packet, out: &mut Output) -> Result<(), Error> {
        match (self.state, pkt) {
            (
                State::AwaitHandshakeResponse,
                Packet::HandshakeResponse {
                    error_code,
                    ver_major,
                    ver_minor,
                    extended_auth,
                },
            ) => {
                if error_code != ERROR_SUCCESS {
                    self.refuse(error_code, out);
                    return Ok(());
                }
                // A version above the one offered is refused (1.7.2: "the RDG client employs the
                // same logic"); a lower one is accepted as the server's lower version mode.
                if (ver_major, ver_minor) > self.cfg.version {
                    self.refuse(0, out);
                    return Ok(());
                }
                if self.ntlm && extended_auth & HTTP_EXTENDED_AUTH_SSPI_NTLM == 0 {
                    // 3.3.5.3.2: the client MUST close the connection.
                    self.refuse(0, out);
                    return Ok(());
                }
                out.events.push(Event::Handshake {
                    ver_major,
                    ver_minor,
                    extended_auth,
                });
                if self.ntlm {
                    self.state = State::AwaitExtendedAuthStart;
                } else {
                    self.send_tunnel_create(out)?;
                }
                Ok(())
            }
            (
                State::AwaitExtendedAuthStart | State::ExtendedAuth,
                Packet::ExtendedAuth {
                    error_code,
                    auth_blob,
                },
            ) => {
                if error_code != ERROR_SUCCESS {
                    // SEC_E_LOGON_DENIED is a logon failure; both end the connection.
                    self.refuse(error_code, out);
                    return Ok(());
                }
                if auth_blob.0.is_empty() {
                    // The server's closing message: the handshake is complete.
                    self.send_tunnel_create(out)?;
                } else {
                    out.events.push(Event::ExtendedAuth(auth_blob));
                }
                Ok(())
            }
            (State::AwaitTunnelResponse, Packet::TunnelResponse(t)) => {
                if t.status_code != ERROR_SUCCESS {
                    self.refuse(t.status_code, out);
                    return Ok(());
                }
                self.negotiated_caps = t.caps_flags.unwrap_or(0);
                out.events.push(Event::TunnelCreated(TunnelInfo {
                    tunnel_id: t.tunnel_id,
                    negotiated_caps: self.negotiated_caps,
                    soh_request: t.soh_request,
                    consent_msg: t.consent_msg,
                }));
                self.state = State::AwaitAuthorize;
                Ok(())
            }
            (State::AwaitTunnelAuthResponse, Packet::TunnelAuthResponse(r)) => {
                let quarantined = r.error_code == E_PROXY_QUARANTINE_ACCESSDENIED;
                if r.error_code != ERROR_SUCCESS && !quarantined {
                    self.refuse(r.error_code, out);
                    return Ok(());
                }
                let idle_timeout = if self.negotiated_caps & HTTP_CAPABILITY_IDLE_TIMEOUT != 0 {
                    r.idle_timeout.unwrap_or(0)
                } else {
                    0
                };
                let soh_response = if self.negotiated_caps & HTTP_CAPABILITY_TYPE_QUAR_SOH != 0 {
                    r.soh_response
                } else {
                    None
                };
                out.events.push(Event::TunnelAuthorized(AuthorizeInfo {
                    error_code: r.error_code,
                    redir_flags: r.redir_flags,
                    idle_timeout,
                    soh_response,
                }));
                if quarantined {
                    // 3.7.5.2 step 11: the client MUST end the protocol.
                    self.state = State::Failed;
                    return Ok(());
                }
                let bytes = Packet::ChannelCreate(ChannelCreate {
                    port: self.cfg.port,
                    protocol: CHANNEL_PROTOCOL,
                    resources: self.cfg.resources.iter().map(|s| utf16le_z(s)).collect(),
                    alt_resources: self
                        .cfg
                        .alt_resources
                        .iter()
                        .map(|s| utf16le_z(s))
                        .collect(),
                })
                .encode()?;
                out.send.extend_from_slice(&bytes);
                self.state = State::AwaitChannelResponse;
                Ok(())
            }
            (State::AwaitChannelResponse, Packet::ChannelResponse(c)) => {
                if c.error_code != ERROR_SUCCESS {
                    self.refuse(c.error_code, out);
                    return Ok(());
                }
                out.events.push(Event::ChannelCreated(ChannelInfo {
                    channel_id: c.channel_id,
                    udp_port: c.udp_port,
                    authn_cookie: c.authn_cookie,
                }));
                self.state = State::Connected;
                Ok(())
            }
            (State::Connected, Packet::Data(d)) => {
                out.events.push(Event::Data(d));
                Ok(())
            }
            (State::Connected, Packet::CloseChannel { status_code }) => {
                let bytes = Packet::CloseChannelResponse { status_code: 0 }.encode()?;
                out.send.extend_from_slice(&bytes);
                out.events.push(Event::ServerClosed(status_code));
                self.state = State::Closed;
                Ok(())
            }
            (State::Connected | State::Closing, Packet::ServiceMessage(m)) => {
                out.events.push(Event::ServiceMessage(m));
                Ok(())
            }
            (State::Connected | State::Closing, Packet::ReauthMessage(c)) => {
                out.events.push(Event::Reauth(c));
                Ok(())
            }
            (State::Connected | State::Closing, Packet::Keepalive) => {
                out.events.push(Event::Keepalive);
                Ok(())
            }
            // 3.7.5.4: after Close Channel the client discards other channel data.
            (State::Closing, Packet::Data(_)) => Ok(()),
            (State::Closing, Packet::CloseChannelResponse { status_code }) => {
                out.events.push(Event::Closed(status_code));
                self.state = State::Closed;
                Ok(())
            }
            _ => Err(Error::Invalid("TSGU packet out of sequence")),
        }
    }
}
