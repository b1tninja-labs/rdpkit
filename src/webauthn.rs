//! WebAuthn redirection (MS-RDPEWA): the `WebAuthN_Channel` request and response messages.
//!
//! The channel is a dynamic virtual channel; this module takes and returns whole, already reassembled
//! messages (MS-RDPEWA 2.1: messages are complete and in order). A request is a CBOR map (2.2.1) and a
//! response is a 32-bit HRESULT followed by a command-specific body (2.2.2). The CTAP payload that
//! rides in the `request` byte string and in the `WebAuthn` response body stays opaque: this module
//! does not implement CTAP2 or the inner maps of 2.2.1.2, 2.2.1.3, 2.2.2.1.1 and 2.2.2.1.2.
//!
//! `Debug` for every type here prints byte strings as lengths only, so a log line never carries
//! client data, credentials or attestation bytes. See `docs/notes/webauthn.md`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;

/// The dynamic channel name (MS-RDPEWA 2.1).
pub const CHANNEL_NAME: &str = "WebAuthN_Channel";

/// `CTAPCBOR_CMD_MAKE_CREDENTIAL` (2.2.1): first byte of a `WebAuthn` request payload.
pub const CTAPCBOR_CMD_MAKE_CREDENTIAL: u8 = 0x01;
/// `CTAPCBOR_CMD_GET_ASSERTION` (2.2.1): first byte of a `WebAuthn` request payload.
pub const CTAPCBOR_CMD_GET_ASSERTION: u8 = 0x02;

// Map keys (2.2.1). The examples in section 4 spell the last one `transactionId`; the field table
// spells it `transactionid`. Encoding uses the examples' spelling, decoding accepts both.
const KEY_COMMAND: &str = "command";
const KEY_FLAGS: &str = "flags";
const KEY_TIMEOUT: &str = "timeout";
const KEY_REQUEST: &str = "request";
const KEY_TRANSACTION_ID: &str = "transactionId";

/// Nesting limit when decoding CBOR, so hostile input cannot exhaust the stack.
const MAX_DEPTH: usize = 16;

/// The RPC command type carried in the request's `command` key (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// `CTAPCBOR_RPC_COMMAND_WEB_AUTHN` (5): registration or assertion.
    WebAuthn,
    /// `CTAPCBOR_RPC_COMMAND_IUVPAA` (6): is a user-verifying platform authenticator available.
    Iuvpaa,
    /// `CTAPCBOR_RPC_COMMAND_CANCEL_CUR_OP` (7): cancel the current request.
    CancelCurrentOperation,
    /// `CTAPCBOR_RPC_COMMAND_API_VERSION` (8): platform authenticator API version.
    ApiVersion,
    /// `CTAPCBOR_RPC_COMMAND_GET_CREDENTIAL` (9): credential metadata for a relying party.
    GetCredential,
    /// `CTAPCBOR_RPC_COMMAND_GET_AUTHENTICATOR_LIST` (12): authenticator metadata.
    GetAuthenticatorList,
    /// A value the specification does not list.
    Other(u64),
}

impl Command {
    /// The numeric command value.
    #[must_use]
    pub fn value(self) -> u64 {
        match self {
            Self::WebAuthn => 5,
            Self::Iuvpaa => 6,
            Self::CancelCurrentOperation => 7,
            Self::ApiVersion => 8,
            Self::GetCredential => 9,
            Self::GetAuthenticatorList => 12,
            Self::Other(v) => v,
        }
    }

    /// Map a numeric command value to a command.
    #[must_use]
    pub fn from_value(v: u64) -> Self {
        match v {
            5 => Self::WebAuthn,
            6 => Self::Iuvpaa,
            7 => Self::CancelCurrentOperation,
            8 => Self::ApiVersion,
            9 => Self::GetCredential,
            12 => Self::GetAuthenticatorList,
            other => Self::Other(other),
        }
    }
}

/// The WebAuthn command byte at the start of a `WebAuthn` request payload (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAuthnCommand {
    /// `CTAPCBOR_CMD_MAKE_CREDENTIAL` (0x01).
    MakeCredential,
    /// `CTAPCBOR_CMD_GET_ASSERTION` (0x02).
    GetAssertion,
}

/// A decoded CBOR data item (RFC 8949 major types 0 to 5 and the simple values false, true, null).
///
/// Indefinite lengths, tags and floating point are not decoded.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1: the value is `-1 - n`.
    Negative(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in wire order.
    Map(Vec<(Value, Value)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(n) => write!(f, "Unsigned({n})"),
            Self::Negative(n) => write!(f, "Negative({n})"),
            Self::Bytes(b) => write!(f, "Bytes(<{} bytes>)", b.len()),
            Self::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            Self::Array(a) => f.debug_list().entries(a).finish(),
            Self::Map(m) => f
                .debug_map()
                .entries(m.iter().map(|(k, v)| (k, v)))
                .finish(),
            Self::Bool(b) => write!(f, "Bool({b})"),
            Self::Null => f.write_str("Null"),
        }
    }
}

#[allow(clippy::cast_possible_truncation)] // each narrowing cast is guarded by its arm's range
fn put_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xFF {
        out.push(m | 0x18);
        out.push(n as u8);
    } else if n <= 0xFFFF {
        out.push(m | 0x19);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xFFFF_FFFF {
        out.push(m | 0x1A);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 0x1B);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

impl Value {
    /// Append the shortest-form definite-length encoding of this item.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unsigned(n) => put_head(out, 0, *n),
            Self::Negative(n) => put_head(out, 1, *n),
            Self::Bytes(b) => {
                put_head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Self::Text(t) => {
                put_head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Self::Array(a) => {
                put_head(out, 4, a.len() as u64);
                for v in a {
                    v.encode(out);
                }
            }
            Self::Map(m) => {
                put_head(out, 5, m.len() as u64);
                for (k, v) in m {
                    k.encode(out);
                    v.encode(out);
                }
            }
            Self::Bool(false) => out.push(0xF4),
            Self::Bool(true) => out.push(0xF5),
            Self::Null => out.push(0xF6),
        }
    }

    /// Decode one item; the whole input must be that one item.
    ///
    /// # Errors
    /// `Truncated` if the item runs past the input, `Unsupported` for indefinite lengths, tags,
    /// floats and other simple values, `Invalid` for trailing bytes, bad UTF-8 or excess nesting.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let mut pos = 0;
        let v = decode_item(input, &mut pos, 0)?;
        if pos != input.len() {
            return Err(Error::Invalid("trailing bytes after CBOR item"));
        }
        Ok(v)
    }
}

fn take<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Error> {
    let end = pos.checked_add(n).ok_or(Error::Truncated)?;
    let s = input.get(*pos..end).ok_or(Error::Truncated)?;
    *pos = end;
    Ok(s)
}

fn decode_item(input: &[u8], pos: &mut usize, depth: usize) -> Result<Value, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Invalid("CBOR nesting too deep"));
    }
    let initial = take(input, pos, 1)?[0];
    let major = initial >> 5;
    let info = initial & 0x1F;
    if major == 7 {
        return match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            _ => Err(Error::Unsupported("CBOR simple value or float")),
        };
    }
    let n = match info {
        0..=23 => u64::from(info),
        24 => u64::from(take(input, pos, 1)?[0]),
        25 => u64::from(u16::from_be_bytes(
            take(input, pos, 2)?.try_into().unwrap_or_default(),
        )),
        26 => u64::from(u32::from_be_bytes(
            take(input, pos, 4)?.try_into().unwrap_or_default(),
        )),
        27 => u64::from_be_bytes(take(input, pos, 8)?.try_into().unwrap_or_default()),
        _ => return Err(Error::Unsupported("CBOR indefinite length")),
    };
    match major {
        0 => Ok(Value::Unsigned(n)),
        1 => Ok(Value::Negative(n)),
        2 | 3 => {
            let len = usize::try_from(n).map_err(|_| Error::Truncated)?;
            let b = take(input, pos, len)?;
            if major == 2 {
                Ok(Value::Bytes(b.to_vec()))
            } else {
                let s = core::str::from_utf8(b).map_err(|_| Error::Invalid("CBOR text string"))?;
                Ok(Value::Text(String::from(s)))
            }
        }
        4 => {
            // Each element takes at least one byte, so a count beyond the rest of the input is
            // truncation; checking first keeps a hostile count from reserving memory.
            let count = usize::try_from(n).map_err(|_| Error::Truncated)?;
            if count > input.len() - *pos {
                return Err(Error::Truncated);
            }
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push(decode_item(input, pos, depth + 1)?);
            }
            Ok(Value::Array(v))
        }
        5 => {
            let count = usize::try_from(n).map_err(|_| Error::Truncated)?;
            if count > (input.len() - *pos) / 2 {
                return Err(Error::Truncated);
            }
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                let k = decode_item(input, pos, depth + 1)?;
                let val = decode_item(input, pos, depth + 1)?;
                v.push((k, val));
            }
            Ok(Value::Map(v))
        }
        _ => Err(Error::Unsupported("CBOR tag")),
    }
}

/// A `WebAuthN_Channel` request (2.2.1).
///
/// The keys the codec understands are fields; every other key (`rpId`, `clientDataJSON`,
/// `webAuthNPara`, ...) is kept in `extra`, in wire order, and written back on encode.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// The `command` key.
    pub command: Command,
    /// The `flags` key (the XOR of the `CTAPCLT_*` values of 2.2.1), if present.
    pub flags: Option<u32>,
    /// The `timeout` key in milliseconds, if present.
    pub timeout: Option<u32>,
    /// The `request` byte string: a leading WebAuthn command byte and CBOR map for `WebAuthn`, a GUID
    /// for cancel, absent for the others. Opaque here.
    pub request: Option<Vec<u8>>,
    /// The `transactionId` key: a GUID as a 16-byte string in the examples.
    pub transaction_id: Option<Vec<u8>>,
    /// Keys not listed above, in wire order.
    pub extra: Vec<(String, Value)>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("flags", &self.flags)
            .field("timeout", &self.timeout)
            .field("request_len", &self.request.as_ref().map(Vec::len))
            .field(
                "transaction_id_len",
                &self.transaction_id.as_ref().map(Vec::len),
            )
            .field("extra_keys", &self.extra.len())
            .finish()
    }
}

fn as_u32(v: &Value, what: &'static str) -> Result<u32, Error> {
    match v {
        Value::Unsigned(n) => u32::try_from(*n).map_err(|_| Error::TooLong(what)),
        _ => Err(Error::Invalid(what)),
    }
}

fn as_bytes(v: Value, what: &'static str) -> Result<Vec<u8>, Error> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::Invalid(what)),
    }
}

impl Request {
    /// A request with only a command; all other keys absent.
    #[must_use]
    pub fn new(command: Command) -> Self {
        Self {
            command,
            flags: None,
            timeout: None,
            request: None,
            transaction_id: None,
            extra: Vec::new(),
        }
    }

    /// Encode as a CBOR map: `command`, `flags`, `timeout`, `request`, `transactionId`, then `extra`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut pairs: Vec<(Value, Value)> = Vec::new();
        let key = |s: &str| Value::Text(String::from(s));
        pairs.push((key(KEY_COMMAND), Value::Unsigned(self.command.value())));
        if let Some(f) = self.flags {
            pairs.push((key(KEY_FLAGS), Value::Unsigned(u64::from(f))));
        }
        if let Some(t) = self.timeout {
            pairs.push((key(KEY_TIMEOUT), Value::Unsigned(u64::from(t))));
        }
        if let Some(r) = &self.request {
            pairs.push((key(KEY_REQUEST), Value::Bytes(r.clone())));
        }
        if let Some(t) = &self.transaction_id {
            pairs.push((key(KEY_TRANSACTION_ID), Value::Bytes(t.clone())));
        }
        for (k, v) in &self.extra {
            pairs.push((Value::Text(k.clone()), v.clone()));
        }
        let mut out = Vec::new();
        Value::Map(pairs).encode(&mut out);
        out
    }

    /// Decode a request message.
    ///
    /// # Errors
    /// `Invalid` if the message is not a map with text keys and an unsigned `command`, or a known key
    /// has the wrong type; `TooLong` if `flags` or `timeout` exceed 32 bits; CBOR errors as in
    /// [`Value::decode`].
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let Value::Map(pairs) = Value::decode(input)? else {
            return Err(Error::Invalid("request is not a CBOR map"));
        };
        let mut command = None;
        let mut req = Self::new(Command::Other(0));
        for (k, v) in pairs {
            let Value::Text(k) = k else {
                return Err(Error::Invalid("request key is not a text string"));
            };
            match k.as_str() {
                KEY_COMMAND => match v {
                    Value::Unsigned(n) => command = Some(Command::from_value(n)),
                    _ => return Err(Error::Invalid("command")),
                },
                KEY_FLAGS => req.flags = Some(as_u32(&v, "flags")?),
                KEY_TIMEOUT => req.timeout = Some(as_u32(&v, "timeout")?),
                KEY_REQUEST => req.request = Some(as_bytes(v, "request")?),
                k if k.eq_ignore_ascii_case(KEY_TRANSACTION_ID) => {
                    req.transaction_id = Some(as_bytes(v, "transactionId")?);
                }
                _ => req.extra.push((k, v)),
            }
        }
        req.command = command.ok_or(Error::Invalid("request without command"))?;
        Ok(req)
    }

    /// Split a `WebAuthn` request payload into its command byte and the CBOR map bytes after it.
    ///
    /// # Errors
    /// `Invalid` if this is not a `WebAuthn` request or has no payload, `Unsupported` for a command
    /// byte other than 0x01 and 0x02.
    pub fn web_authn_payload(&self) -> Result<(WebAuthnCommand, &[u8]), Error> {
        if self.command != Command::WebAuthn {
            return Err(Error::Invalid("not a WebAuthn request"));
        }
        let (first, rest) = self
            .request
            .as_deref()
            .and_then(<[u8]>::split_first)
            .ok_or(Error::Invalid("WebAuthn request without payload"))?;
        match *first {
            CTAPCBOR_CMD_MAKE_CREDENTIAL => Ok((WebAuthnCommand::MakeCredential, rest)),
            CTAPCBOR_CMD_GET_ASSERTION => Ok((WebAuthnCommand::GetAssertion, rest)),
            _ => Err(Error::Unsupported("WebAuthn command byte")),
        }
    }

    /// The GUID of the operation to cancel, from a cancel request's `request` key.
    ///
    /// # Errors
    /// `Invalid` if this is not a cancel request or the key is not 16 bytes.
    pub fn cancel_guid(&self) -> Result<[u8; 16], Error> {
        if self.command != Command::CancelCurrentOperation {
            return Err(Error::Invalid("not a cancel request"));
        }
        self.request
            .as_deref()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .ok_or(Error::Invalid("cancel GUID"))
    }
}

/// A `WebAuthN_Channel` response (2.2.2): an HRESULT followed by a command-specific body.
///
/// The HRESULT is written little-endian; the specification calls it a 32-bit value without naming
/// the byte order for it (see the notes).
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    /// The HRESULT; zero is success.
    pub hresult: u32,
    /// The body: a CBOR map, a 4-byte little-endian value, a CBOR array, or empty (2.2.2).
    pub body: Vec<u8>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("hresult", &format_args!("{:#010x}", self.hresult))
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Response {
    /// A response with the given HRESULT and body.
    #[must_use]
    pub fn new(hresult: u32, body: Vec<u8>) -> Self {
        Self { hresult, body }
    }

    /// A successful `API_VERSION` response.
    #[must_use]
    pub fn api_version(version: u32) -> Self {
        Self::new(0, version.to_le_bytes().to_vec())
    }

    /// A successful `IUVPAA` response: a 4-byte little-endian Boolean.
    #[must_use]
    pub fn iuvpaa(available: bool) -> Self {
        Self::new(0, u32::from(available).to_le_bytes().to_vec())
    }

    /// A successful response with no body (cancel).
    #[must_use]
    pub fn empty() -> Self {
        Self::new(0, Vec::new())
    }

    /// Encode: HRESULT then body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.body.len());
        out.extend_from_slice(&self.hresult.to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// Decode: the first four bytes are the HRESULT, the rest is the body.
    ///
    /// # Errors
    /// `Truncated` if there are fewer than four bytes.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let (h, body) = input.split_first_chunk::<4>().ok_or(Error::Truncated)?;
        Ok(Self::new(u32::from_le_bytes(*h), body.to_vec()))
    }

    /// Decode the shape the MS-RDPEWA section 4 CBOR dumps print: two zero octets, then a complete CBOR
    /// map or array, read as a successful response whose HRESULT is zero.
    ///
    /// This is opt-in and never used by [`Response::decode`] or [`respond`]. Section 2.2.2 says the
    /// HRESULT is 32 bits; the dumps of 4.4.1.2, 4.4.2.2 and 4.5.2 show 16. The shape is ambiguous
    /// with a real four-octet HRESULT of `00 00 xx yy` followed by a CBOR body, so a caller should
    /// try this only after [`Response::decode`] has produced a body that does not parse.
    ///
    /// # Errors
    /// `Invalid` if the input is not `00 00` followed by exactly one CBOR map or array.
    pub fn decode_dump_shape(input: &[u8]) -> Result<Self, Error> {
        let rest = input
            .strip_prefix(&[0, 0])
            .ok_or(Error::Invalid("not the two-octet dump shape"))?;
        let major = rest.first().map(|b| b >> 5);
        if !matches!(major, Some(4 | 5)) {
            return Err(Error::Invalid("dump shape body is not a CBOR map or array"));
        }
        Value::decode(rest)?;
        Ok(Self::new(0, rest.to_vec()))
    }

    /// Read the body as a 4-byte little-endian value (`API_VERSION`, `IUVPAA`).
    ///
    /// # Errors
    /// `Invalid` if the body is not exactly four bytes.
    pub fn body_u32(&self) -> Result<u32, Error> {
        <[u8; 4]>::try_from(self.body.as_slice())
            .map(u32::from_le_bytes)
            .map_err(|_| Error::Invalid("response body is not 4 bytes"))
    }
}

/// What an [`Authenticator`] returns for one command.
#[derive(Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HRESULT to send back.
    pub hresult: u32,
    /// The response body for the command (2.2.2); empty on failure.
    pub body: Vec<u8>,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply")
            .field("hresult", &format_args!("{:#010x}", self.hresult))
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// An authenticator that answers redirected requests. CTAP2 lives behind this trait, not in the crate.
pub trait Authenticator {
    /// Answer one command. `payload` is the request's `request` byte string, empty if the key was
    /// absent; for `WebAuthn` it is the command byte followed by the CBOR map (2.2.1).
    fn handle(&mut self, command: Command, payload: &[u8]) -> Reply;
}

/// Decode a request message, ask the authenticator, and encode the matching response.
///
/// On a successful HRESULT the body must have the form 2.2.2 gives for the command: four bytes for
/// `API_VERSION` and `IUVPAA`, none for cancel.
///
/// # Errors
/// Decode errors from [`Request::decode`]; `Unsupported` for a command the specification does not
/// list; `Invalid` if a successful reply has a body of the wrong size for its command.
pub fn respond<A: Authenticator>(auth: &mut A, request: &[u8]) -> Result<Vec<u8>, Error> {
    let req = Request::decode(request)?;
    if let Command::Other(_) = req.command {
        return Err(Error::Unsupported("WebAuthn RPC command"));
    }
    let reply = auth.handle(req.command, req.request.as_deref().unwrap_or(&[]));
    if reply.hresult == 0 {
        let ok = match req.command {
            Command::ApiVersion | Command::Iuvpaa => reply.body.len() == 4,
            Command::CancelCurrentOperation => reply.body.is_empty(),
            _ => true,
        };
        if !ok {
            return Err(Error::Invalid("authenticator reply body for command"));
        }
    }
    Ok(Response::new(reply.hresult, reply.body).encode())
}
