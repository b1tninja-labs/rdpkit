//! RDSTLS, the TLS-based redirection credential exchange of MS-RDPBCGR 5.4.5.3: the four PDUs of
//! 2.2.17.1 to 2.2.17.4 and a sans-I/O client state machine.
//!
//! Every layout was read through `openspecs_read` (2.2.17.1 to 2.2.17.4, 5.4.5.3, 5.4.5.3.1);
//! `docs/notes/rdstls.md` records what was read, what is this crate's choice and what is
//! unverified. No specification text is held here.
//!
//! RDSTLS follows the TLS handshake of `PROTOCOL_RDSTLS` (0x00000004). The TLS stream itself is the
//! caller's: this module takes and returns the octets that travel inside it. The caller checks that
//! the certificate the server presents is the one in the Server Redirection Packet's
//! `TargetCertificate` (5.4.5.3.1) before it feeds anything here.
//!
//! # Credentials
//!
//! [`PasswordCreds`] and [`AutoReconnect`] hold the encrypted password blob and the auto-reconnect
//! cookie. Their `Debug` prints lengths only, an error carries no input data, and [`Client`] drops
//! its copy of the credential as soon as the request is built.

use alloc::vec::Vec;
use core::fmt;

use crate::Error;

/// `Version` of every RDSTLS PDU (`RDSTLS_VERSION_1`).
pub const RDSTLS_VERSION_1: u16 = 0x0001;
/// `PduType` of the Capabilities PDU.
pub const RDSTLS_TYPE_CAPABILITIES: u16 = 0x0001;
/// `PduType` of the Authentication Request PDUs.
pub const RDSTLS_TYPE_AUTHREQ: u16 = 0x0002;
/// `PduType` of the Authentication Response PDU.
pub const RDSTLS_TYPE_AUTHRSP: u16 = 0x0004;
/// `DataType` of the Capabilities PDU.
pub const RDSTLS_DATA_CAPABILITIES: u16 = 0x0001;
/// `DataType` of the password credentials request.
pub const RDSTLS_DATA_PASSWORD_CREDS: u16 = 0x0001;
/// `DataType` of the auto-reconnect cookie request.
pub const RDSTLS_DATA_AUTORECONNECT_COOKIE: u16 = 0x0002;
/// `DataType` of the Authentication Response PDU.
pub const RDSTLS_DATA_RESULT_CODE: u16 = 0x0001;

/// Length of the Capabilities PDU.
pub const CAPABILITIES_LEN: usize = 8;
/// Length of the Authentication Response PDU.
pub const AUTH_RESPONSE_LEN: usize = 10;

/// `ResultCode` value names of 2.2.17.4.
pub mod result {
    /// `RDSTLS_RESULT_SUCCESS`.
    pub const SUCCESS: u32 = 0x0000_0000;
    /// `RDSTLS_RESULT_ACCESS_DENIED`.
    pub const ACCESS_DENIED: u32 = 0x0000_0005;
    /// `RDSTLS_RESULT_LOGON_FAILURE`.
    pub const LOGON_FAILURE: u32 = 0x0000_052e;
    /// `RDSTLS_RESULT_INVALID_LOGON_HOURS`.
    pub const INVALID_LOGON_HOURS: u32 = 0x0000_0530;
    /// `RDSTLS_RESULT_PASSWORD_EXPIRED`.
    pub const PASSWORD_EXPIRED: u32 = 0x0000_0532;
    /// `RDSTLS_RESULT_ACCOUNT_DISABLED`.
    pub const ACCOUNT_DISABLED: u32 = 0x0000_0533;
    /// `RDSTLS_RESULT_PASSWORD_MUST_CHANGE`.
    pub const PASSWORD_MUST_CHANGE: u32 = 0x0000_0773;
    /// `RDSTLS_RESULT_ACCOUNT_LOCKED_OUT`.
    pub const ACCOUNT_LOCKED_OUT: u32 = 0x0000_0775;
}

fn rd_u16(buf: &[u8], at: usize) -> Result<u16, Error> {
    let b = buf.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn rd_u32(buf: &[u8], at: usize) -> Result<u32, Error> {
    let b = buf.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn put_header(out: &mut Vec<u8>, pdu_type: u16, data_type: u16) {
    out.extend_from_slice(&RDSTLS_VERSION_1.to_le_bytes());
    out.extend_from_slice(&pdu_type.to_le_bytes());
    out.extend_from_slice(&data_type.to_le_bytes());
}

fn check_header(buf: &[u8], pdu_type: u16, data_type: u16) -> Result<(), Error> {
    if rd_u16(buf, 0)? != RDSTLS_VERSION_1 {
        return Err(Error::Invalid("RDSTLS Version"));
    }
    if rd_u16(buf, 2)? != pdu_type {
        return Err(Error::Invalid("RDSTLS PduType"));
    }
    if rd_u16(buf, 4)? != data_type {
        return Err(Error::Invalid("RDSTLS DataType"));
    }
    Ok(())
}

fn put_var(out: &mut Vec<u8>, data: &[u8], what: &'static str) -> Result<(), Error> {
    let len = u16::try_from(data.len()).map_err(|_| Error::TooLong(what))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Read a 2-octet length and that many octets at `*at`, advancing it.
fn take_var(buf: &[u8], at: &mut usize) -> Result<Vec<u8>, Error> {
    let len = usize::from(rd_u16(buf, *at)?);
    let start = *at + 2;
    let data = buf.get(start..start + len).ok_or(Error::Truncated)?;
    *at = start + len;
    Ok(data.to_vec())
}

/// RDSTLS Capabilities PDU (2.2.17.1), server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// `SupportedVersions`: MUST be `RDSTLS_VERSION_1`.
    pub supported_versions: u16,
}

impl Capabilities {
    /// The PDU a server sends.
    #[must_use]
    pub const fn version_1() -> Self {
        Self {
            supported_versions: RDSTLS_VERSION_1,
        }
    }

    /// The 8 octets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CAPABILITIES_LEN);
        put_header(&mut out, RDSTLS_TYPE_CAPABILITIES, RDSTLS_DATA_CAPABILITIES);
        out.extend_from_slice(&self.supported_versions.to_le_bytes());
        out
    }

    /// Decode exactly one PDU; extra octets are an error.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` for a wrong `Version`, `PduType`, `DataType` or `SupportedVersions`
    /// (the text says each MUST be 1), or for trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        check_header(buf, RDSTLS_TYPE_CAPABILITIES, RDSTLS_DATA_CAPABILITIES)?;
        let supported_versions = rd_u16(buf, 6)?;
        if supported_versions != RDSTLS_VERSION_1 {
            return Err(Error::Invalid("RDSTLS SupportedVersions"));
        }
        if buf.len() != CAPABILITIES_LEN {
            return Err(Error::Invalid("RDSTLS trailing octets"));
        }
        Ok(Self { supported_versions })
    }
}

/// Password credentials of 2.2.17.2, taken from the Server Redirection Packet (2.2.13.1).
///
/// Every field is the octets of the redirection packet field, passed through unchanged. Whether the
/// `UserName` and `Domain` octets include the null terminator is the redirection packet's choice;
/// the text asks for a terminator on the wire (unverified, `docs/notes/rdstls.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordCreds {
    /// `RedirectionGuid`: Base64 of a GUID in Unicode form.
    pub redirection_guid: Vec<u8>,
    /// `UserName`, Unicode, null terminated.
    pub user_name: Vec<u8>,
    /// `Domain`, Unicode, null terminated.
    pub domain: Vec<u8>,
    /// `Password`: the encrypted password blob. Never printed.
    pub password: Vec<u8>,
}

impl fmt::Debug for PasswordCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordCreds")
            .field("redirection_guid_len", &self.redirection_guid.len())
            .field("user_name_len", &self.user_name.len())
            .field("domain_len", &self.domain.len())
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Auto-reconnect credentials of 2.2.17.3.
#[derive(Clone, PartialEq, Eq)]
pub struct AutoReconnect {
    /// `SessionID` of the session to reconnect to.
    pub session_id: u32,
    /// `AutoReconnectCookie`, generated as in MS-RDPBCGR 5.5. Never printed.
    pub cookie: Vec<u8>,
}

impl fmt::Debug for AutoReconnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutoReconnect")
            .field("session_id", &self.session_id)
            .field("cookie", &"<redacted>")
            .finish()
    }
}

/// RDSTLS Authentication Request PDU, client to server (2.2.17.2 and 2.2.17.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthRequest {
    /// `RDSTLS_DATA_PASSWORD_CREDS`.
    Password(PasswordCreds),
    /// `RDSTLS_DATA_AUTORECONNECT_COOKIE`.
    AutoReconnect(AutoReconnect),
}

impl AuthRequest {
    /// Encode the PDU.
    ///
    /// # Errors
    /// `TooLong` when a variable field exceeds its 16-bit length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Password(p) => {
                put_header(&mut out, RDSTLS_TYPE_AUTHREQ, RDSTLS_DATA_PASSWORD_CREDS);
                put_var(&mut out, &p.redirection_guid, "RDSTLS RedirectionGuid")?;
                put_var(&mut out, &p.user_name, "RDSTLS UserName")?;
                put_var(&mut out, &p.domain, "RDSTLS Domain")?;
                put_var(&mut out, &p.password, "RDSTLS Password")?;
            }
            Self::AutoReconnect(a) => {
                put_header(
                    &mut out,
                    RDSTLS_TYPE_AUTHREQ,
                    RDSTLS_DATA_AUTORECONNECT_COOKIE,
                );
                out.extend_from_slice(&a.session_id.to_le_bytes());
                put_var(&mut out, &a.cookie, "RDSTLS AutoReconnectCookie")?;
            }
        }
        Ok(out)
    }

    /// Decode exactly one PDU; extra octets are an error.
    ///
    /// # Errors
    /// `Truncated`, `Invalid` for a wrong `Version`, `PduType` or `DataType`, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if rd_u16(buf, 0)? != RDSTLS_VERSION_1 {
            return Err(Error::Invalid("RDSTLS Version"));
        }
        if rd_u16(buf, 2)? != RDSTLS_TYPE_AUTHREQ {
            return Err(Error::Invalid("RDSTLS PduType"));
        }
        let (req, end) = match rd_u16(buf, 4)? {
            RDSTLS_DATA_PASSWORD_CREDS => {
                let mut at = 6;
                let redirection_guid = take_var(buf, &mut at)?;
                let user_name = take_var(buf, &mut at)?;
                let domain = take_var(buf, &mut at)?;
                let password = take_var(buf, &mut at)?;
                (
                    Self::Password(PasswordCreds {
                        redirection_guid,
                        user_name,
                        domain,
                        password,
                    }),
                    at,
                )
            }
            RDSTLS_DATA_AUTORECONNECT_COOKIE => {
                let session_id = rd_u32(buf, 6)?;
                let mut at = 10;
                let cookie = take_var(buf, &mut at)?;
                (
                    Self::AutoReconnect(AutoReconnect { session_id, cookie }),
                    at,
                )
            }
            _ => return Err(Error::Invalid("RDSTLS DataType")),
        };
        if end != buf.len() {
            return Err(Error::Invalid("RDSTLS trailing octets"));
        }
        Ok(req)
    }
}

/// RDSTLS Authentication Response PDU (2.2.17.4), server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthResponse {
    /// `ResultCode`; see [`result`]. Values the text does not list are kept as they are.
    pub result_code: u32,
}

impl AuthResponse {
    /// The 10 octets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AUTH_RESPONSE_LEN);
        put_header(&mut out, RDSTLS_TYPE_AUTHRSP, RDSTLS_DATA_RESULT_CODE);
        out.extend_from_slice(&self.result_code.to_le_bytes());
        out
    }

    /// Decode exactly one PDU; extra octets are an error.
    ///
    /// # Errors
    /// `Truncated`, `Invalid` for a wrong `Version`, `PduType` or `DataType`, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        check_header(buf, RDSTLS_TYPE_AUTHRSP, RDSTLS_DATA_RESULT_CODE)?;
        let result_code = rd_u32(buf, 6)?;
        if buf.len() != AUTH_RESPONSE_LEN {
            return Err(Error::Invalid("RDSTLS trailing octets"));
        }
        Ok(Self { result_code })
    }

    /// Whether the server accepted the user.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.result_code == result::SUCCESS
    }
}

/// What the client sends in answer to the Capabilities PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// Redirection credentials (2.2.17.2).
    Password(PasswordCreds),
    /// An auto-reconnect cookie (2.2.17.3).
    AutoReconnect(AutoReconnect),
}

/// Where the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for the server's Capabilities PDU.
    AwaitCapabilities,
    /// The request is sent; waiting for the Authentication Response PDU.
    AwaitResponse,
    /// The server accepted; the TLS stream carries ordinary RDP from here.
    Authenticated,
    /// The server refused with this `ResultCode`; the text says to drop the connection.
    Rejected(u32),
    /// The server sent something this client cannot continue from.
    Failed,
}

/// What a call to [`Client::feed`] produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Octets to write to the TLS stream, in order.
    pub send: Vec<Vec<u8>>,
    /// Set on the step that ends the exchange.
    pub event: Option<Event>,
}

/// The end of the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `ResultCode` was success.
    Authenticated,
    /// `ResultCode` was not success; the caller SHOULD drop the connection (5.4.5.3.1).
    Rejected(u32),
}

/// The sans-I/O RDSTLS client.
///
/// Feed it the decrypted octets as they arrive, in any split. Octets after the Authentication
/// Response belong to the next layer and are returned by [`Client::take_remaining`].
pub struct Client {
    state: State,
    credential: Option<Credential>,
    buf: Vec<u8>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client that will answer with `credential`.
    #[must_use]
    pub fn new(credential: Credential) -> Self {
        Self {
            state: State::AwaitCapabilities,
            credential: Some(credential),
            buf: Vec::new(),
        }
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Octets received after the final PDU (empty before then).
    pub fn take_remaining(&mut self) -> Vec<u8> {
        if matches!(self.state, State::Authenticated | State::Rejected(_)) {
            core::mem::take(&mut self.buf)
        } else {
            Vec::new()
        }
    }

    /// Take received octets.
    ///
    /// # Errors
    /// A PDU that does not decode moves the client to [`State::Failed`] and returns the decode
    /// error; any input after that is `Invalid`.
    pub fn feed(&mut self, data: &[u8]) -> Result<Output, Error> {
        match self.state {
            State::Authenticated | State::Rejected(_) => {
                self.buf.extend_from_slice(data);
                return Ok(Output::default());
            }
            State::Failed => return Err(Error::Invalid("RDSTLS input after failure")),
            State::AwaitCapabilities | State::AwaitResponse => {}
        }
        self.buf.extend_from_slice(data);
        let mut out = Output::default();
        if self.state == State::AwaitCapabilities && self.buf.len() >= CAPABILITIES_LEN {
            let pdu: Vec<u8> = self.buf.drain(..CAPABILITIES_LEN).collect();
            if let Err(e) = Capabilities::decode(&pdu) {
                self.fail();
                return Err(e);
            }
            let request = match self.credential.take() {
                Some(Credential::Password(p)) => AuthRequest::Password(p),
                Some(Credential::AutoReconnect(a)) => AuthRequest::AutoReconnect(a),
                None => {
                    self.fail();
                    return Err(Error::Invalid("RDSTLS credential used twice"));
                }
            };
            match request.encode() {
                Ok(bytes) => out.send.push(bytes),
                Err(e) => {
                    self.fail();
                    return Err(e);
                }
            }
            self.state = State::AwaitResponse;
        }
        if self.state == State::AwaitResponse && self.buf.len() >= AUTH_RESPONSE_LEN {
            let pdu: Vec<u8> = self.buf.drain(..AUTH_RESPONSE_LEN).collect();
            match AuthResponse::decode(&pdu) {
                Ok(r) if r.is_success() => {
                    self.state = State::Authenticated;
                    out.event = Some(Event::Authenticated);
                }
                Ok(r) => {
                    self.state = State::Rejected(r.result_code);
                    out.event = Some(Event::Rejected(r.result_code));
                }
                Err(e) => {
                    self.fail();
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    fn fail(&mut self) {
        self.state = State::Failed;
        self.credential = None;
        self.buf.clear();
    }
}
