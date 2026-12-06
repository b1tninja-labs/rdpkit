//! RDS AAD Auth (`PROTOCOL_RDSAAD`, 0x00000010), MS-RDPBCGR 5.4.5.4: the three JSON messages of
//! 2.2.18, the RDP Assertion of 2.2.18.2.1 and a sans-I/O client state machine.
//!
//! Every layout was read through `openspecs_read` (2.2.18.1 to 2.2.18.3, 2.2.18.2.1, 5.4.5.4.1,
//! 4.11.1, 4.11.3, 4.11.4); `docs/notes/rdsaad.md` records what was read, what is this crate's
//! choice and what is unverified. No specification text is held here.
//!
//! # What the caller does
//!
//! Everything that needs Azure AD, a clock or a private key is the caller's:
//!
//! 1. Before the TLS handshake: generate the 2048-bit RSA proof-of-possession key, acquire the RDP
//!    Access Token from Azure AD with it (4.11.4) and a fresh AAD Nonce (4.11.3).
//! 2. After the TLS handshake: feed the server's Server Nonce PDU to [`Client::feed`]; it reports
//!    [`Event::ServerNonce`].
//! 3. Build [`AssertionInputs`] with the access token, resource URI, both nonces, the public JWK and
//!    the current time, sign [`AssertionInputs::signing_input`] with `RSASSA-PKCS1-v1_5` over SHA-256
//!    (`RS256`) using the `PoP` key, and join the result with [`assemble_assertion`].
//! 4. Pass the [`Assertion`] to [`Client::send_assertion`] and write the octets it returns to the
//!    TLS stream, then feed the server's Authentication Result PDU.
//!
//! The JSON here is a small reader and writer for exactly these messages; it is not a general JSON
//! library.
//!
//! # Credentials
//!
//! The access token and the assertion are bearer credentials. [`AssertionInputs`] and
//! [`Assertion`] print `<redacted>` for them in `Debug`, and no error carries input data.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;

/// `alg` the text says the JOSE header SHOULD carry.
pub const ALG_RS256: &str = "RS256";

/// Most octets the client buffers for one message.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// Deepest nesting the JSON reader skips through.
const MAX_DEPTH: usize = 16;

/// `authentication_result` values of 2.2.18.3.
pub mod result {
    /// `S_OK`.
    pub const S_OK: u32 = 0x0000_0000;
    /// `SEC_E_INVALID_TOKEN`.
    pub const SEC_E_INVALID_TOKEN: u32 = 0x8009_0308;
    /// `E_ACCESSDENIED`.
    pub const E_ACCESSDENIED: u32 = 0x8007_0005;
    /// `STATUS_LOGON_FAILURE`.
    pub const STATUS_LOGON_FAILURE: u32 = 0xD000_006D;
    /// `STATUS_NO_LOGON_SERVERS`.
    pub const STATUS_NO_LOGON_SERVERS: u32 = 0xD000_005E;
    /// `STATUS_INVALID_LOGON_HOURS`.
    pub const STATUS_INVALID_LOGON_HOURS: u32 = 0xD000_006F;
    /// `STATUS_INVALID_WORKSTATION`.
    pub const STATUS_INVALID_WORKSTATION: u32 = 0xD000_0070;
    /// `STATUS_PASSWORD_EXPIRED`.
    pub const STATUS_PASSWORD_EXPIRED: u32 = 0xD000_0071;
    /// `STATUS_ACCOUNT_DISABLED`.
    pub const STATUS_ACCOUNT_DISABLED: u32 = 0xD000_0072;
}

// ---------------------------------------------------------------------------------------------
// Base64url (RFC 7515 section 2: RFC 4648 section 5, trailing `=` omitted)
// ---------------------------------------------------------------------------------------------

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding.
#[must_use]
pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(char::from(B64URL[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
}

#[allow(clippy::cast_possible_truncation)] // six-bit values and the low octet of a 24-bit group
/// Decode unpadded base64url.
///
/// # Errors
/// `Invalid` for a character outside the alphabet (padding included) or an impossible length.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, Error> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Error::Invalid("base64url length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = B64URL
                .iter()
                .position(|&a| a == c)
                .ok_or(Error::Invalid("base64url character"))?;
            n |= (v as u32) << (18 - 6 * i);
        }
        let take = chunk.len() - 1;
        for i in 0..take {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// A small JSON reader and writer
// ---------------------------------------------------------------------------------------------

/// A member value of a message object.
#[derive(Clone, PartialEq, Eq)]
enum Value {
    Str(String),
    /// The text of a number token.
    Num(String),
    /// `true`, `false`, `null`, an array or an object: skipped, not kept.
    Other,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Result<u8, Error> {
        self.buf.get(self.pos).copied().ok_or(Error::Truncated)
    }

    fn ws(&mut self) {
        while matches!(self.buf.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), Error> {
        if self.peek()? == c {
            self.pos += 1;
            Ok(())
        } else {
            Err(Error::Invalid("JSON syntax"))
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let b = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or(Error::Truncated)?;
        let mut v = 0u32;
        for &c in b {
            let d = char::from(c)
                .to_digit(16)
                .ok_or(Error::Invalid("JSON escape"))?;
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.peek()? != b'\\' {
                                    return Err(Error::Invalid("JSON surrogate"));
                                }
                                self.pos += 1;
                                self.expect(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Error::Invalid("JSON surrogate"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(cp).ok_or(Error::Invalid("JSON surrogate"))?
                        }
                        _ => return Err(Error::Invalid("JSON escape")),
                    };
                    let mut tmp = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
                0x00..=0x1f => return Err(Error::Invalid("JSON control character")),
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| Error::Invalid("UTF-8"))
    }

    fn number(&mut self) -> Result<String, Error> {
        let start = self.pos;
        while matches!(
            self.buf.get(self.pos),
            Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        ) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(Error::Invalid("JSON syntax"));
        }
        // A number at the very end of the buffer may not be finished.
        if self.pos == self.buf.len() {
            return Err(Error::Truncated);
        }
        String::from_utf8(self.buf[start..self.pos].to_vec()).map_err(|_| Error::Invalid("UTF-8"))
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Error> {
        let got = self.buf.get(self.pos..).unwrap_or(&[]);
        let n = word.len().min(got.len());
        if got[..n] != word[..n] {
            return Err(Error::Invalid("JSON syntax"));
        }
        if n < word.len() {
            return Err(Error::Truncated);
        }
        self.pos += word.len();
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Invalid("JSON nesting"));
        }
        self.ws();
        match self.peek()? {
            b'"' => Ok(Value::Str(self.string()?)),
            b'-' | b'0'..=b'9' => Ok(Value::Num(self.number()?)),
            b't' => self.literal(b"true").map(|()| Value::Other),
            b'f' => self.literal(b"false").map(|()| Value::Other),
            b'n' => self.literal(b"null").map(|()| Value::Other),
            b'{' => {
                self.object(depth + 1)?;
                Ok(Value::Other)
            }
            b'[' => {
                self.pos += 1;
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Value::Other);
                }
                loop {
                    self.value(depth + 1)?;
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Value::Other);
                        }
                        _ => return Err(Error::Invalid("JSON syntax")),
                    }
                }
            }
            _ => Err(Error::Invalid("JSON syntax")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Vec<(String, Value)>, Error> {
        self.ws();
        self.expect(b'{')?;
        let mut members = Vec::new();
        self.ws();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(members);
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            self.expect(b':')?;
            let v = self.value(depth)?;
            members.push((key, v));
            self.ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(members);
                }
                _ => return Err(Error::Invalid("JSON syntax")),
            }
        }
    }
}

/// Parse one top-level object; returns its members and the octets consumed.
fn parse_object(buf: &[u8]) -> Result<(Vec<(String, Value)>, usize), Error> {
    let mut r = Reader { buf, pos: 0 };
    let members = r.object(0)?;
    Ok((members, r.pos))
}

/// Append `s` as a JSON string (RFC 8259 escaping).
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                for d in [u32::from(c) >> 4, u32::from(c) & 0xf] {
                    out.push(char::from_digit(d, 16).unwrap_or('0'));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn string_member(members: &[(String, Value)], key: &str) -> Result<String, Error> {
    for (k, v) in members {
        if k == key {
            return match v {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(Error::Invalid("JSON member type")),
            };
        }
    }
    Err(Error::Invalid("JSON member missing"))
}

/// Check that `text` is exactly one JSON object (used for the caller's JWK).
fn check_object(text: &str) -> Result<(), Error> {
    let (_, used) = parse_object(text.as_bytes())?;
    if text.as_bytes()[used..].iter().all(u8::is_ascii_whitespace) {
        Ok(())
    } else {
        Err(Error::Invalid("JSON trailing octets"))
    }
}

// ---------------------------------------------------------------------------------------------
// The messages
// ---------------------------------------------------------------------------------------------

/// Server Nonce PDU (2.2.18.1): `{"ts_nonce":"<nonce_value>"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNonce {
    /// The opaque nonce string.
    pub ts_nonce: String,
}

impl ServerNonce {
    /// The UTF-8 octets of the message.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut s = String::from("{\"ts_nonce\":");
        push_json_string(&mut s, &self.ts_nonce);
        s.push('}');
        s.into_bytes()
    }

    /// Decode one message; returns it and the octets it used.
    ///
    /// # Errors
    /// `Truncated` when the JSON is not finished, `Invalid` for bad JSON or a missing or
    /// non-string `ts_nonce`. Other members are ignored.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, usize), Error> {
        let (members, used) = parse_object(buf)?;
        Ok((
            Self {
                ts_nonce: string_member(&members, "ts_nonce")?,
            },
            used,
        ))
    }

    /// Decode a message that is the whole buffer.
    ///
    /// # Errors
    /// As [`ServerNonce::decode_prefix`], and `Invalid` for trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (v, used) = Self::decode_prefix(buf)?;
        trailing_ok(buf, used)?;
        Ok(v)
    }
}

fn trailing_ok(buf: &[u8], used: usize) -> Result<(), Error> {
    if buf[used..].iter().all(u8::is_ascii_whitespace) {
        Ok(())
    } else {
        Err(Error::Invalid("RDS AAD trailing octets"))
    }
}

/// An RDP Assertion: a JWS in compact serialization (2.2.18.2.1). A bearer credential.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion(String);

impl Assertion {
    /// Wrap an assertion built elsewhere.
    #[must_use]
    pub const fn new(compact_jws: String) -> Self {
        Self(compact_jws)
    }

    /// The compact JWS text. Handle it as a credential.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Assertion(<redacted>)")
    }
}

/// Authentication Request PDU (2.2.18.2): `{"rdp_assertion":"<rdp_assertion_value>"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// The assertion.
    pub assertion: Assertion,
}

impl AuthRequest {
    /// The UTF-8 octets of the message.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut s = String::from("{\"rdp_assertion\":");
        push_json_string(&mut s, &self.assertion.0);
        s.push('}');
        s.into_bytes()
    }

    /// Decode a message that is the whole buffer.
    ///
    /// # Errors
    /// `Truncated`, `Invalid` for bad JSON, a missing or non-string `rdp_assertion`, or trailing
    /// octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (members, used) = parse_object(buf)?;
        trailing_ok(buf, used)?;
        Ok(Self {
            assertion: Assertion(string_member(&members, "rdp_assertion")?),
        })
    }
}

/// Authentication Result PDU (2.2.18.3): `{"authentication_result":"<error_code>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthResult {
    /// The HRESULT as an unsigned 32-bit pattern; see [`result`].
    pub code: u32,
}

impl AuthResult {
    /// The UTF-8 octets of the message. The code is written as a signed decimal string, the way
    /// a 32-bit HRESULT is usually shown (this crate's choice, unverified).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut s = String::from("{\"authentication_result\":");
        // Writing to a String cannot fail.
        let _ = fmt::write(
            &mut s,
            format_args!("\"{}\"", i32::from_le_bytes(self.code.to_le_bytes())),
        );
        s.push('}');
        s.into_bytes()
    }

    /// Decode one message; returns it and the octets it used. The code is accepted as a JSON
    /// number or a string, decimal (signed or unsigned, within 32 bits) or `0x` hexadecimal.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` for bad JSON, a missing member or a code that is not a 32-bit
    /// integer.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, usize), Error> {
        let (members, used) = parse_object(buf)?;
        for (k, v) in &members {
            if k == "authentication_result" {
                let text = match v {
                    Value::Str(s) | Value::Num(s) => s.as_str(),
                    Value::Other => return Err(Error::Invalid("JSON member type")),
                };
                return Ok((
                    Self {
                        code: parse_code(text)?,
                    },
                    used,
                ));
            }
        }
        Err(Error::Invalid("JSON member missing"))
    }

    /// Decode a message that is the whole buffer.
    ///
    /// # Errors
    /// As [`AuthResult::decode_prefix`], and `Invalid` for trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (v, used) = Self::decode_prefix(buf)?;
        trailing_ok(buf, used)?;
        Ok(v)
    }

    /// Whether the server accepted the user (`S_OK`).
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.code == result::S_OK
    }
}

/// Digits of `radix` and nothing else: the standard parsers also take a leading `+` (and, for the
/// negative form below, a second sign), which no token of this message may carry.
fn plain_digits(text: &str, radix: u32) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_digit(radix))
}

fn parse_code(text: &str) -> Result<u32, Error> {
    let bad = Error::Invalid("authentication_result");
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if !plain_digits(hex, 16) {
            return Err(bad);
        }
        return u32::from_str_radix(hex, 16).map_err(|_| bad);
    }
    if let Some(neg) = text.strip_prefix('-') {
        if !plain_digits(neg, 10) {
            return Err(bad);
        }
        let v: i64 = neg.parse().map_err(|_| bad)?;
        let v = -v;
        return i32::try_from(v)
            .map(|x| u32::from_le_bytes(x.to_le_bytes()))
            .map_err(|_| Error::Invalid("authentication_result"));
    }
    if !plain_digits(text, 10) {
        return Err(bad);
    }
    text.parse::<u32>().map_err(|_| bad)
}

// ---------------------------------------------------------------------------------------------
// The RDP Assertion
// ---------------------------------------------------------------------------------------------

/// Everything the JWS Payload and header of 2.2.18.2.1 are made from.
#[derive(Clone)]
pub struct AssertionInputs {
    /// `ts`: whole seconds since 1970-01-01 00:00:00 GMT, from the caller's clock.
    pub timestamp: u64,
    /// `at`: the RDP Access Token from Azure AD. A bearer credential.
    pub access_token: String,
    /// `u`: the resource URI used to acquire the access token (4.11.4's scope).
    pub resource_uri: String,
    /// `nonce`: the Server Nonce.
    pub server_nonce: String,
    /// The public part of the `PoP` key as one JSON object (the members of a JWK), embedded as the
    /// value of `cnf.jwk`.
    pub pop_jwk: String,
    /// `aad_nonce` inside `client_claims`: the nonce from 4.11.3.
    pub aad_nonce: String,
    /// JOSE header `kid`: any string.
    pub kid: String,
    /// JOSE header `alg`; [`ALG_RS256`] unless the caller signs differently.
    pub alg: String,
}

impl fmt::Debug for AssertionInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionInputs")
            .field("timestamp", &self.timestamp)
            .field("access_token", &"<redacted>")
            .field("resource_uri", &self.resource_uri)
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl AssertionInputs {
    /// The JOSE header JSON: `{"alg":...,"kid":...}`.
    #[must_use]
    pub fn header_json(&self) -> String {
        let mut s = String::from("{\"alg\":");
        push_json_string(&mut s, &self.alg);
        s.push_str(",\"kid\":");
        push_json_string(&mut s, &self.kid);
        s.push('}');
        s
    }

    /// The JWS Payload JSON of 2.2.18.2.1. `ts` is a string and `client_claims` is a JSON string
    /// that holds the text `{"aad_nonce":"..."}` (both this crate's reading of the layout,
    /// unverified).
    ///
    /// # Errors
    /// `Invalid` when `pop_jwk` is not one JSON object.
    pub fn payload_json(&self) -> Result<String, Error> {
        check_object(&self.pop_jwk)?;
        let mut claims = String::from("{\"aad_nonce\":");
        push_json_string(&mut claims, &self.aad_nonce);
        claims.push('}');
        let mut s = String::from("{\"ts\":");
        // Writing to a String cannot fail.
        let _ = fmt::write(&mut s, format_args!("\"{}\"", self.timestamp));
        s.push_str(",\"at\":");
        push_json_string(&mut s, &self.access_token);
        s.push_str(",\"u\":");
        push_json_string(&mut s, &self.resource_uri);
        s.push_str(",\"nonce\":");
        push_json_string(&mut s, &self.server_nonce);
        s.push_str(",\"cnf\":{\"jwk\":");
        s.push_str(self.pop_jwk.trim());
        s.push_str("},\"client_claims\":");
        push_json_string(&mut s, &claims);
        s.push('}');
        Ok(s)
    }

    /// The JWS Signing Input: `BASE64URL(header) "." BASE64URL(payload)`. The caller signs these
    /// ASCII octets with RSASSA-PKCS1-v1_5 over SHA-256.
    ///
    /// # Errors
    /// As [`AssertionInputs::payload_json`].
    pub fn signing_input(&self) -> Result<String, Error> {
        let mut s = base64url_encode(self.header_json().as_bytes());
        s.push('.');
        s.push_str(&base64url_encode(self.payload_json()?.as_bytes()));
        Ok(s)
    }
}

/// Join a signing input and its signature into the compact JWS (the RDP Assertion).
#[must_use]
pub fn assemble_assertion(signing_input: &str, signature: &[u8]) -> Assertion {
    let mut s = String::from(signing_input);
    s.push('.');
    s.push_str(&base64url_encode(signature));
    Assertion(s)
}

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

/// Where the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for the Server Nonce PDU.
    AwaitServerNonce,
    /// The nonce was reported; waiting for [`Client::send_assertion`].
    AwaitAssertion,
    /// The request is sent; waiting for the Authentication Result PDU.
    AwaitResult,
    /// `S_OK`.
    Authenticated,
    /// The server refused with this HRESULT.
    Rejected(u32),
    /// The server sent something this client cannot continue from.
    Failed,
}

/// What [`Client::feed`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The Server Nonce arrived: build and sign the assertion.
    ServerNonce(ServerNonce),
    /// `S_OK`.
    Authenticated,
    /// Any other result; the connection should be dropped.
    Rejected(u32),
}

/// The sans-I/O RDS AAD Auth client.
///
/// Feed it decrypted octets as they arrive, in any split: an unfinished JSON message is held until
/// it completes. Octets after the Authentication Result belong to the next layer
/// ([`Client::take_remaining`]).
#[derive(Debug)]
pub struct Client {
    state: State,
    buf: Vec<u8>,
    scan: Scan,
}

/// Incremental framing of one JSON object in the receive buffer: it finds where the object closes
/// without parsing, so a peer that trickles octets costs linear work and the real parse runs once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum StrState {
    #[default]
    Outside,
    Inside,
    Escaped,
}

#[derive(Debug, Clone, Copy, Default)]
struct Scan {
    /// Octets of the buffer already looked at.
    done: usize,
    depth: usize,
    started: bool,
    string: StrState,
    /// The object closed, or the first octet cannot start one (the parser will say which).
    ready: bool,
}

impl Scan {
    fn advance(&mut self, buf: &[u8]) {
        while !self.ready && self.done < buf.len() {
            let b = buf[self.done];
            self.done += 1;
            if !self.started {
                match b {
                    b' ' | b'\t' | b'\r' | b'\n' => {}
                    b'{' => {
                        self.started = true;
                        self.depth = 1;
                    }
                    _ => self.ready = true,
                }
            } else if self.string != StrState::Outside {
                self.string = match (self.string, b) {
                    (StrState::Escaped, _) => StrState::Inside,
                    (_, b'\\') => StrState::Escaped,
                    (_, b'"') => StrState::Outside,
                    (state, _) => state,
                };
            } else {
                match b {
                    b'"' => self.string = StrState::Inside,
                    b'{' | b'[' => self.depth += 1,
                    b'}' | b']' => {
                        self.depth = self.depth.saturating_sub(1);
                        if self.depth == 0 {
                            self.ready = true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client waiting for the Server Nonce.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: State::AwaitServerNonce,
            buf: Vec::new(),
            scan: Scan {
                done: 0,
                depth: 0,
                started: false,
                string: StrState::Outside,
                ready: false,
            },
        }
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Octets received after the Authentication Result (empty before then).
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
    /// A message that is not valid moves the client to [`State::Failed`]; input that arrives
    /// while the client waits for the caller to build the assertion, or after a failure, is
    /// `Invalid` (the first is held and not lost only if the caller did nothing wrong: the server
    /// must wait for the request).
    pub fn feed(&mut self, data: &[u8]) -> Result<Option<Event>, Error> {
        match self.state {
            State::Authenticated | State::Rejected(_) => {
                self.buf.extend_from_slice(data);
                return Ok(None);
            }
            State::Failed => return Err(Error::Invalid("RDS AAD input after failure")),
            State::AwaitAssertion => {
                self.fail();
                return Err(Error::Invalid("RDS AAD input before the request"));
            }
            State::AwaitServerNonce | State::AwaitResult => {}
        }
        if self.buf.len() + data.len() > MAX_MESSAGE {
            self.fail();
            return Err(Error::TooLong("RDS AAD message"));
        }
        self.buf.extend_from_slice(data);
        self.scan.advance(&self.buf);
        if !self.scan.ready {
            return Ok(None);
        }
        if self.state == State::AwaitServerNonce {
            match ServerNonce::decode_prefix(&self.buf) {
                Ok((nonce, used)) => {
                    self.buf.drain(..used);
                    self.scan = Scan::default();
                    self.state = State::AwaitAssertion;
                    Ok(Some(Event::ServerNonce(nonce)))
                }
                Err(Error::Truncated) => Ok(None),
                Err(e) => {
                    self.fail();
                    Err(e)
                }
            }
        } else {
            match AuthResult::decode_prefix(&self.buf) {
                Ok((r, used)) => {
                    self.buf.drain(..used);
                    self.scan = Scan::default();
                    if r.is_success() {
                        self.state = State::Authenticated;
                        Ok(Some(Event::Authenticated))
                    } else {
                        self.state = State::Rejected(r.code);
                        Ok(Some(Event::Rejected(r.code)))
                    }
                }
                Err(Error::Truncated) => Ok(None),
                Err(e) => {
                    self.fail();
                    Err(e)
                }
            }
        }
    }

    /// Encode the Authentication Request PDU for `assertion`.
    ///
    /// # Errors
    /// `Invalid` unless the client is waiting for the assertion.
    pub fn send_assertion(&mut self, assertion: &Assertion) -> Result<Vec<u8>, Error> {
        if self.state != State::AwaitAssertion {
            return Err(Error::Invalid("RDS AAD request out of sequence"));
        }
        let bytes = AuthRequest {
            assertion: assertion.clone(),
        }
        .encode();
        self.state = State::AwaitResult;
        Ok(bytes)
    }

    fn fail(&mut self) {
        self.state = State::Failed;
        self.buf.clear();
    }
}
