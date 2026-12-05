//! The pieces of the MS-RDPBCGR connection sequence between the MCS channel joins and the
//! Demand Active: the security headers, the Security Exchange PDU, the Client Info PDU and the
//! licensing envelope. Read through `openspecs`; see `docs/notes/info.md` for the sections and
//! what was not read.
//!
//! Scope, stated plainly: this module encodes and decodes **plaintext** structures. It performs no
//! cryptography. A Standard RDP Security packet (`SEC_ENCRYPT`) is a header plus ciphertext; the
//! caller decrypts, then hands the plaintext to the decoders here, and the same in reverse. The
//! `SEC_ENCRYPT` flag is therefore refused by [`ClientInfoPdu`] and [`LicenseDataPdu`] rather than
//! silently treated as plaintext. Only the Unicode form of the Info Packet is built (the ANSI form
//! needs a code page table and is [`Error::Unsupported`]).
//!
//! The password never appears in `Debug` output or in an [`Error`]: it lives in [`Password`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;

// ---------------------------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------------------------

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if buf.len() < n {
        return Err(Error::Truncated);
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn take_u8(buf: &mut &[u8]) -> Result<u8, Error> {
    Ok(take(buf, 1)?[0])
}

fn take_u16(buf: &mut &[u8]) -> Result<u16, Error> {
    let b = take(buf, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn take_u32(buf: &mut &[u8]) -> Result<u32, Error> {
    let b = take(buf, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_i32(buf: &mut &[u8]) -> Result<i32, Error> {
    let b = take(buf, 4)?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_array<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], Error> {
    let b = take(buf, N)?;
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    Ok(a)
}

fn put_utf16(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
}

fn utf16_bytes(s: &str) -> usize {
    s.encode_utf16().count() * 2
}

fn decode_utf16(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() % 2 != 0 {
        return Err(Error::Invalid("UTF-16 string length"));
    }
    char::decode_utf16(
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]])),
    )
    .collect::<Result<String, _>>()
    .map_err(|_| Error::Invalid("UTF-16 string"))
}

/// Encoded length in octets of `s` (no terminator), checked against a limit that counts the
/// two-octet terminator, and against what a 16-bit length field can hold.
fn checked_len(s: &str, max_with_nul: usize, what: &'static str) -> Result<u16, Error> {
    let n = utf16_bytes(s);
    if n + 2 > max_with_nul {
        return Err(Error::TooLong(what));
    }
    u16::try_from(n).map_err(|_| Error::TooLong(what))
}

/// Reads a null-terminated UTF-16 field of `total` octets including the terminator.
fn read_terminated(
    buf: &mut &[u8],
    total: usize,
    max_with_nul: usize,
    what: &'static str,
) -> Result<String, Error> {
    if total < 2 || total > max_with_nul {
        return Err(Error::Invalid(what));
    }
    let raw = take(buf, total)?;
    let (text, nul) = raw.split_at(total - 2);
    if nul != [0, 0] {
        return Err(Error::Invalid("string terminator"));
    }
    decode_utf16(text)
}

// ---------------------------------------------------------------------------------------------
// Security headers (2.2.8.1.1.2.1 to 2.2.8.1.1.2.3)
// ---------------------------------------------------------------------------------------------

/// `SEC_EXCHANGE_PKT`: the packet is a Security Exchange PDU.
pub const SEC_EXCHANGE_PKT: u16 = 0x0001;
/// `SEC_TRANSPORT_REQ`: Initiate Multitransport Request PDU.
pub const SEC_TRANSPORT_REQ: u16 = 0x0002;
/// `SEC_TRANSPORT_RSP`: Initiate Multitransport Response PDU.
pub const SEC_TRANSPORT_RSP: u16 = 0x0004;
/// `SEC_ENCRYPT`: the packet is encrypted.
pub const SEC_ENCRYPT: u16 = 0x0008;
/// `SEC_RESET_SEQNO`: ignored by every peer.
pub const SEC_RESET_SEQNO: u16 = 0x0010;
/// `SEC_IGNORE_SEQNO`: ignored by every peer.
pub const SEC_IGNORE_SEQNO: u16 = 0x0020;
/// `SEC_INFO_PKT`: the packet is a Client Info PDU.
pub const SEC_INFO_PKT: u16 = 0x0040;
/// `SEC_LICENSE_PKT`: the packet is a Licensing PDU.
pub const SEC_LICENSE_PKT: u16 = 0x0080;
/// `SEC_LICENSE_ENCRYPT_CS` and `SEC_LICENSE_ENCRYPT_SC`: the specification gives both the value
/// 0x0200 (server to client with licensing PDUs; client to server with `SEC_EXCHANGE_PKT`).
pub const SEC_LICENSE_ENCRYPT: u16 = 0x0200;
/// `SEC_REDIRECTION_PKT`: Standard Security Server Redirection PDU.
pub const SEC_REDIRECTION_PKT: u16 = 0x0400;
/// `SEC_SECURE_CHECKSUM`: the MAC uses the "salted MAC generation".
pub const SEC_SECURE_CHECKSUM: u16 = 0x0800;
/// `SEC_AUTODETECT_REQ`: Auto-Detect Request PDU.
pub const SEC_AUTODETECT_REQ: u16 = 0x1000;
/// `SEC_AUTODETECT_RSP`: Auto-Detect Response PDU.
pub const SEC_AUTODETECT_RSP: u16 = 0x2000;
/// `SEC_HEARTBEAT`: Heartbeat PDU.
pub const SEC_HEARTBEAT: u16 = 0x4000;
/// `SEC_FLAGSHI_VALID`: `flagsHi` holds valid data.
pub const SEC_FLAGSHI_VALID: u16 = 0x8000;

/// Length in octets the FIPS security header declares for itself.
pub const FIPS_HEADER_LEN: u16 = 0x0010;
/// `TSFIPS_VERSION1`.
pub const TSFIPS_VERSION1: u8 = 1;

/// Which of the three header forms a packet carries. The caller knows this from the encryption
/// method in the Server Security Data; see [`HeaderForm::select`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderForm {
    /// `TS_SECURITY_HEADER`: flags and `flagsHi`, 4 octets.
    Basic,
    /// `TS_SECURITY_HEADER1`: basic plus an 8-octet `dataSignature`.
    NonFips,
    /// `TS_SECURITY_HEADER2`: basic plus `length`, `version`, `padlen` and the signature.
    Fips,
}

impl HeaderForm {
    /// The form the licensing text (2.2.1.12) prescribes: Basic when the packet is not encrypted,
    /// otherwise by the encryption method (1, 8 or 128-bit: non-FIPS; FIPS: 0x10). Any other
    /// method with `SEC_ENCRYPT` set is [`Error::Invalid`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown encryption method on an encrypted packet.
    pub fn select(encryption_method: u32, flags: u16) -> Result<Self, Error> {
        if flags & SEC_ENCRYPT == 0 {
            return Ok(Self::Basic);
        }
        match encryption_method {
            0x01 | 0x02 | 0x08 => Ok(Self::NonFips),
            0x10 => Ok(Self::Fips),
            _ => Err(Error::Invalid("encryption method")),
        }
    }
}

/// The MAC-bearing part of a security header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mac {
    /// Basic header: nothing follows `flagsHi`.
    None,
    /// Non-FIPS: the 64-bit `dataSignature`.
    NonFips([u8; 8]),
    /// FIPS: `version`, `padlen` and the 64-bit `dataSignature` (the `length` field is the fixed
    /// 0x0010 and is not stored).
    Fips {
        /// `version`, `TSFIPS_VERSION1` for a SHOULD-conforming sender.
        version: u8,
        /// `padlen`: padding appended before encryption.
        pad_len: u8,
        /// `dataSignature`.
        data_signature: [u8; 8],
    },
}

/// A security header of any of the three forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityHeader {
    /// `flags`.
    pub flags: u16,
    /// `flagsHi`: kept raw; meaningful only with `SEC_FLAGSHI_VALID`. The 4.1.11 dump has
    /// uninitialised octets here.
    pub flags_hi: u16,
    /// The MAC part.
    pub mac: Mac,
}

impl SecurityHeader {
    /// A Basic header with `flagsHi` zero.
    #[must_use]
    pub fn basic(flags: u16) -> Self {
        Self {
            flags,
            flags_hi: 0,
            mac: Mac::None,
        }
    }

    /// Which form this header is.
    #[must_use]
    pub fn form(&self) -> HeaderForm {
        match self.mac {
            Mac::None => HeaderForm::Basic,
            Mac::NonFips(_) => HeaderForm::NonFips,
            Mac::Fips { .. } => HeaderForm::Fips,
        }
    }

    /// Encoded length: 4, 12 or 16 octets.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self.mac {
            Mac::None => 4,
            Mac::NonFips(_) => 12,
            Mac::Fips { .. } => usize::from(FIPS_HEADER_LEN),
        }
    }

    /// Appends the header.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.flags_hi.to_le_bytes());
        match self.mac {
            Mac::None => {}
            Mac::NonFips(sig) => out.extend_from_slice(&sig),
            Mac::Fips {
                version,
                pad_len,
                data_signature,
            } => {
                out.extend_from_slice(&FIPS_HEADER_LEN.to_le_bytes());
                out.push(version);
                out.push(pad_len);
                out.extend_from_slice(&data_signature);
            }
        }
    }

    /// Decodes a header of the given form and returns the octets that follow it.
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Invalid`] when a FIPS header's `length` is not 16.
    pub fn decode(buf: &[u8], form: HeaderForm) -> Result<(Self, &[u8]), Error> {
        let mut r = buf;
        let flags = take_u16(&mut r)?;
        let flags_hi = take_u16(&mut r)?;
        let mac = match form {
            HeaderForm::Basic => Mac::None,
            HeaderForm::NonFips => Mac::NonFips(take_array(&mut r)?),
            HeaderForm::Fips => {
                if take_u16(&mut r)? != FIPS_HEADER_LEN {
                    return Err(Error::Invalid("FIPS security header length"));
                }
                let version = take_u8(&mut r)?;
                let pad_len = take_u8(&mut r)?;
                Mac::Fips {
                    version,
                    pad_len,
                    data_signature: take_array(&mut r)?,
                }
            }
        };
        Ok((
            Self {
                flags,
                flags_hi,
                mac,
            },
            r,
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Security Exchange PDU (2.2.1.10, 2.2.1.10.1)
// ---------------------------------------------------------------------------------------------

/// Octets of zero padding after the encrypted client random. The 4.1.9 dump calls them "rear
/// padding (always present)" and the `length` field counts them.
pub const SECURITY_EXCHANGE_PADDING: usize = 8;

/// The Security Exchange PDU user data: Basic header with `SEC_EXCHANGE_PKT`, `length`, the
/// ciphertext and 8 octets of padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityExchange {
    /// Sets `SEC_LICENSE_ENCRYPT_SC` (0x0200): the client can process encrypted licensing.
    pub license_encrypt: bool,
    /// The client random encrypted with the server's public key, without the padding.
    pub encrypted_client_random: Vec<u8>,
}

impl SecurityExchange {
    /// Encodes the user data (what follows the MCS Send Data Request header).
    ///
    /// # Errors
    /// [`Error::TooLong`] if the length does not fit 32 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(self.encrypted_client_random.len() + SECURITY_EXCHANGE_PADDING)
            .map_err(|_| Error::TooLong("encryptedClientRandom"))?;
        let mut flags = SEC_EXCHANGE_PKT;
        if self.license_encrypt {
            flags |= SEC_LICENSE_ENCRYPT;
        }
        let mut out = Vec::with_capacity(8 + len as usize);
        SecurityHeader::basic(flags).encode_into(&mut out);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.encrypted_client_random);
        out.extend_from_slice(&[0; SECURITY_EXCHANGE_PADDING]);
        Ok(out)
    }

    /// Decodes the user data of a Security Exchange PDU.
    ///
    /// # Errors
    /// [`Error::Truncated`] when `length` exceeds the buffer; [`Error::Invalid`] when the header
    /// lacks `SEC_EXCHANGE_PKT`, when `length` is below the padding, or on trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (hdr, mut r) = SecurityHeader::decode(buf, HeaderForm::Basic)?;
        if hdr.flags & SEC_EXCHANGE_PKT == 0 {
            return Err(Error::Invalid("Security Exchange without SEC_EXCHANGE_PKT"));
        }
        let len = take_u32(&mut r)? as usize;
        if len < SECURITY_EXCHANGE_PADDING {
            return Err(Error::Invalid("Security Exchange length"));
        }
        let body = take(&mut r, len)?;
        if !r.is_empty() {
            return Err(Error::Invalid("trailing octets after Security Exchange"));
        }
        Ok(Self {
            license_encrypt: hdr.flags & SEC_LICENSE_ENCRYPT != 0,
            encrypted_client_random: body[..len - SECURITY_EXCHANGE_PADDING].to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Client Info (2.2.1.11, 2.2.1.11.1, 2.2.1.11.1.1 and its subsections)
// ---------------------------------------------------------------------------------------------

/// `INFO_MOUSE`.
pub const INFO_MOUSE: u32 = 0x0000_0001;
/// `INFO_DISABLECTRLALTDEL`.
pub const INFO_DISABLECTRLALTDEL: u32 = 0x0000_0002;
/// `INFO_AUTOLOGON`.
pub const INFO_AUTOLOGON: u32 = 0x0000_0008;
/// `INFO_UNICODE`: strings are UTF-16LE. The only form this module builds.
pub const INFO_UNICODE: u32 = 0x0000_0010;
/// `INFO_MAXIMIZESHELL`.
pub const INFO_MAXIMIZESHELL: u32 = 0x0000_0020;
/// `INFO_LOGONNOTIFY`.
pub const INFO_LOGONNOTIFY: u32 = 0x0000_0040;
/// `INFO_COMPRESSION`: the `CompressionTypeMask` is valid.
pub const INFO_COMPRESSION: u32 = 0x0000_0080;
/// `INFO_ENABLEWINDOWSKEY`.
pub const INFO_ENABLEWINDOWSKEY: u32 = 0x0000_0100;
/// `CompressionTypeMask`: four bits holding the highest compression package.
pub const INFO_COMPRESSION_TYPE_MASK: u32 = 0x0000_1E00;
/// Bit position of the compression type within the flags (the mask is 0x1E00).
pub const INFO_COMPRESSION_TYPE_SHIFT: u32 = 9;
/// `INFO_REMOTECONSOLEAUDIO`.
pub const INFO_REMOTECONSOLEAUDIO: u32 = 0x0000_2000;
/// `INFO_FORCE_ENCRYPTED_CS_PDU`.
pub const INFO_FORCE_ENCRYPTED_CS_PDU: u32 = 0x0000_4000;
/// `INFO_RAIL`.
pub const INFO_RAIL: u32 = 0x0000_8000;
/// `INFO_LOGONERRORS`.
pub const INFO_LOGONERRORS: u32 = 0x0001_0000;
/// `INFO_MOUSE_HAS_WHEEL`.
pub const INFO_MOUSE_HAS_WHEEL: u32 = 0x0002_0000;
/// `INFO_PASSWORD_IS_SC_PIN`.
pub const INFO_PASSWORD_IS_SC_PIN: u32 = 0x0004_0000;
/// `INFO_NOAUDIOPLAYBACK`.
pub const INFO_NOAUDIOPLAYBACK: u32 = 0x0008_0000;
/// `INFO_USING_SAVED_CREDS`.
pub const INFO_USING_SAVED_CREDS: u32 = 0x0010_0000;
/// `INFO_AUDIOCAPTURE`.
pub const INFO_AUDIOCAPTURE: u32 = 0x0020_0000;
/// `INFO_VIDEO_DISABLE`.
pub const INFO_VIDEO_DISABLE: u32 = 0x0040_0000;
/// `INFO_RESERVED1`: MUST NOT be set.
pub const INFO_RESERVED1: u32 = 0x0080_0000;
/// `INFO_RESERVED2`: MUST NOT be set.
pub const INFO_RESERVED2: u32 = 0x0100_0000;
/// `INFO_HIDEF_RAIL_SUPPORTED`.
pub const INFO_HIDEF_RAIL_SUPPORTED: u32 = 0x0200_0000;

/// `PERF_DISABLE_WALLPAPER`.
pub const PERF_DISABLE_WALLPAPER: u32 = 0x0000_0001;
/// `PERF_DISABLE_FULLWINDOWDRAG`.
pub const PERF_DISABLE_FULLWINDOWDRAG: u32 = 0x0000_0002;
/// `PERF_DISABLE_MENUANIMATIONS`.
pub const PERF_DISABLE_MENUANIMATIONS: u32 = 0x0000_0004;
/// `PERF_DISABLE_THEMING`.
pub const PERF_DISABLE_THEMING: u32 = 0x0000_0008;
/// `PERF_DISABLE_CURSOR_SHADOW`.
pub const PERF_DISABLE_CURSOR_SHADOW: u32 = 0x0000_0020;
/// `PERF_DISABLE_CURSORSETTINGS`.
pub const PERF_DISABLE_CURSORSETTINGS: u32 = 0x0000_0040;
/// `PERF_ENABLE_FONT_SMOOTHING`.
pub const PERF_ENABLE_FONT_SMOOTHING: u32 = 0x0000_0080;
/// `PERF_ENABLE_DESKTOP_COMPOSITION`.
pub const PERF_ENABLE_DESKTOP_COMPOSITION: u32 = 0x0000_0100;

/// `AF_INET`.
pub const AF_INET: u16 = 0x0002;
/// `AF_INET6`.
pub const AF_INET6: u16 = 0x0017;

/// Longest allowed `Domain`, `UserName`, `Password`, `AlternateShell`, `WorkingDir` and `clientDir`, counting
/// the terminator (the RDP 4.0 and 5.0 limits are smaller; the general limit is used).
pub const MAX_INFO_FIELD: usize = 512;
/// Longest `clientAddress`, counting the terminator (RDP 5.0 to 6.0 allow 64).
pub const MAX_CLIENT_ADDRESS: usize = 80;
/// Longest `dynamicDSTTimeZoneKeyName` in octets.
pub const MAX_DYNAMIC_DST_NAME: usize = 254;
/// Code units in a `StandardName` or `DaylightName` field.
pub const TIME_ZONE_NAME_UNITS: usize = 32;
/// Encoded size of `TS_TIME_ZONE_INFORMATION`.
pub const TIME_ZONE_LEN: usize = 172;

/// A password that never prints. `Debug` shows a fixed marker, there is no `Display`, and the
/// buffer is overwritten when the value is dropped (best effort: safe Rust cannot stop the
/// optimiser or earlier copies).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Password(String);

impl Password {
    /// Wraps a password.
    #[must_use]
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The password text, for the encoder and for the caller's own use.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the password is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        let mut bytes = core::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
    }
}

/// `TS_SYSTEMTIME` (2.2.1.11.1.1.1.1.1): eight 16-bit fields. All zero means the client has no
/// daylight saving time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemTime {
    /// `wYear`.
    pub year: u16,
    /// `wMonth`.
    pub month: u16,
    /// `wDayOfWeek`.
    pub day_of_week: u16,
    /// `wDay`.
    pub day: u16,
    /// `wHour`.
    pub hour: u16,
    /// `wMinute`.
    pub minute: u16,
    /// `wSecond`.
    pub second: u16,
    /// `wMilliseconds`.
    pub milliseconds: u16,
}

impl SystemTime {
    fn encode_into(&self, out: &mut Vec<u8>) {
        for v in [
            self.year,
            self.month,
            self.day_of_week,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.milliseconds,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn decode(r: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            year: take_u16(r)?,
            month: take_u16(r)?,
            day_of_week: take_u16(r)?,
            day: take_u16(r)?,
            hour: take_u16(r)?,
            minute: take_u16(r)?,
            second: take_u16(r)?,
            milliseconds: take_u16(r)?,
        })
    }
}

fn put_fixed_name(out: &mut Vec<u8>, s: &str) -> Result<(), Error> {
    let units = s.encode_utf16().count();
    if units > TIME_ZONE_NAME_UNITS {
        return Err(Error::TooLong("time zone name"));
    }
    put_utf16(out, s);
    out.resize(out.len() + (TIME_ZONE_NAME_UNITS - units) * 2, 0);
    Ok(())
}

fn take_fixed_name(r: &mut &[u8]) -> Result<String, Error> {
    let raw = take(r, TIME_ZONE_NAME_UNITS * 2)?;
    let end = raw
        .chunks_exact(2)
        .position(|c| c == [0, 0])
        .map_or(raw.len(), |p| p * 2);
    decode_utf16(&raw[..end])
}

/// `TS_TIME_ZONE_INFORMATION` (2.2.1.11.1.1.1.1), 172 octets. Names are at most 32 UTF-16 code
/// units, zero padded on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TimeZoneInformation {
    /// `Bias`, minutes: UTC = local time + bias.
    pub bias: i32,
    /// `StandardName`.
    pub standard_name: String,
    /// `StandardDate`.
    pub standard_date: SystemTime,
    /// `StandardBias`.
    pub standard_bias: i32,
    /// `DaylightName`.
    pub daylight_name: String,
    /// `DaylightDate`.
    pub daylight_date: SystemTime,
    /// `DaylightBias`.
    pub daylight_bias: i32,
}

impl TimeZoneInformation {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(&self.bias.to_le_bytes());
        put_fixed_name(out, &self.standard_name)?;
        self.standard_date.encode_into(out);
        out.extend_from_slice(&self.standard_bias.to_le_bytes());
        put_fixed_name(out, &self.daylight_name)?;
        self.daylight_date.encode_into(out);
        out.extend_from_slice(&self.daylight_bias.to_le_bytes());
        Ok(())
    }

    fn decode(r: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            bias: take_i32(r)?,
            standard_name: take_fixed_name(r)?,
            standard_date: SystemTime::decode(r)?,
            standard_bias: take_i32(r)?,
            daylight_name: take_fixed_name(r)?,
            daylight_date: SystemTime::decode(r)?,
            daylight_bias: take_i32(r)?,
        })
    }
}

/// The `Version` the specification defines for `ARC_CS_PRIVATE_PACKET`.
pub const AUTO_RECONNECT_VERSION_1: u32 = 1;
const ARC_CS_PRIVATE_LEN: u32 = 0x1C;

/// `ARC_CS_PRIVATE_PACKET` (2.2.4.3): the client's auto-reconnect cookie. The verifier is secret
/// material and is redacted from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ArcCsPrivate {
    /// `Version`.
    pub version: u32,
    /// `LogonId`.
    pub logon_id: u32,
    /// `SecurityVerifier`.
    pub security_verifier: [u8; 16],
}

impl fmt::Debug for ArcCsPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArcCsPrivate")
            .field("version", &self.version)
            .field("logon_id", &self.logon_id)
            .field("security_verifier", &"<redacted>")
            .finish()
    }
}

impl ArcCsPrivate {
    /// The client's cookie for the server cookie (`version`, `logon_id`, `arc_random_bits` of its
    /// `ARC_SC_PRIVATE_PACKET`, 2.2.4.2) and the client random of this connection, with the
    /// verifier of [`arc_security_verifier`].
    #[must_use]
    pub fn derive(
        version: u32,
        logon_id: u32,
        arc_random_bits: &[u8; 16],
        client_random: Option<&[u8; 32]>,
    ) -> Self {
        Self {
            version,
            logon_id,
            security_verifier: arc_security_verifier(arc_random_bits, client_random),
        }
    }
}

/// The `SecurityVerifier` of an auto-reconnect (MS-RDPBCGR 5.5): HMAC-MD5 keyed by the 16-octet
/// `ArcRandomBits` of the server's cookie, over the client random of the new connection. Under
/// Enhanced RDP Security no client random exists (5.3.2) and 5.5 says it "is assumed to be an
/// array of 32 zero bytes": pass `None`. Under Standard RDP Security pass the 32-octet client
/// random that went into the Security Exchange.
#[must_use]
pub fn arc_security_verifier(
    arc_random_bits: &[u8; 16],
    client_random: Option<&[u8; 32]>,
) -> [u8; 16] {
    crate::credssp::crypto::hmac_md5(arc_random_bits, client_random.unwrap_or(&[0u8; 32]))
}

/// The `cbAutoReconnectCookie` choice: zero, or 28 with the cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconnectCookie {
    /// `cbAutoReconnectCookie` is zero.
    Absent,
    /// `cbAutoReconnectCookie` is 0x1C and the packet follows.
    Present(ArcCsPrivate),
}

/// The Dynamic DST tail: `cbDynamicDSTTimeZoneKeyName`, the name (no terminator) and
/// `dynamicDaylightTimeDisabled`, preceded on the wire by the two reserved fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicDst {
    /// `dynamicDSTTimeZoneKeyName`, at most 254 octets encoded.
    pub key_name: String,
    /// `dynamicDaylightTimeDisabled`.
    pub daylight_time_disabled: bool,
}

/// `TS_EXTENDED_INFO_PACKET` (2.2.1.11.1.1.1). Everything after `client_dir` is optional and each
/// optional field requires the one before it; [`ExtendedInfo::encode_into`] refuses a gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedInfo {
    /// `clientAddressFamily`: [`AF_INET`] or [`AF_INET6`].
    pub address_family: u16,
    /// `clientAddress`, textual.
    pub client_address: String,
    /// `clientDir`.
    pub client_dir: String,
    /// `clientTimeZone`.
    pub time_zone: Option<TimeZoneInformation>,
    /// `clientSessionId`.
    pub client_session_id: Option<u32>,
    /// `performanceFlags`, the `PERF_*` values.
    pub performance_flags: Option<u32>,
    /// `cbAutoReconnectCookie` and the cookie.
    pub auto_reconnect: Option<ReconnectCookie>,
    /// `reserved1`, kept when it is the last or the last but one field, or nonzero before the Dynamic DST fields (which
    /// imply it). Optional on its own: the Windows client's own Client Info PDU ends after `reserved2` (observed
    /// 2026-12-05, mstscax from Windows Server 2025, `reserved1` 0x0064), so neither reserved field implies the Dynamic
    /// DST fields. `SHOULD` be zero; any value is accepted on decode.
    pub reserved1: Option<u16>,
    /// `reserved2`: `MUST` be zero, and optional on its own like `reserved1`; kept only as the last field (the Dynamic
    /// DST fields imply it).
    pub reserved2: Option<u16>,
    /// The Dynamic DST fields (`cbDynamicDSTTimeZoneKeyName`, the name and `dynamicDaylightTimeDisabled`).
    pub dynamic_dst: Option<DynamicDst>,
}

impl ExtendedInfo {
    /// The mandatory part only, no optional tail.
    #[must_use]
    pub fn new(address_family: u16, client_address: &str, client_dir: &str) -> Self {
        Self {
            address_family,
            client_address: client_address.into(),
            client_dir: client_dir.into(),
            time_zone: None,
            client_session_id: None,
            performance_flags: None,
            auto_reconnect: None,
            reserved1: None,
            reserved2: None,
            dynamic_dst: None,
        }
    }

    /// Appends the structure.
    ///
    /// # Errors
    /// [`Error::TooLong`] for a field over its limit; [`Error::Invalid`] when an optional field is
    /// set without the one before it.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let chain = [
            self.time_zone.is_some(),
            self.client_session_id.is_some(),
            self.performance_flags.is_some(),
            self.auto_reconnect.is_some(),
            self.reserved1.is_some() || self.reserved2.is_some() || self.dynamic_dst.is_some(),
        ];
        if chain.windows(2).any(|w| w[1] && !w[0]) {
            return Err(Error::Invalid("optional extended info without predecessor"));
        }
        let cb_addr = checked_len(&self.client_address, MAX_CLIENT_ADDRESS, "clientAddress")? + 2;
        let cb_dir = checked_len(&self.client_dir, MAX_INFO_FIELD, "clientDir")? + 2;
        out.extend_from_slice(&self.address_family.to_le_bytes());
        out.extend_from_slice(&cb_addr.to_le_bytes());
        put_utf16(out, &self.client_address);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&cb_dir.to_le_bytes());
        put_utf16(out, &self.client_dir);
        out.extend_from_slice(&[0, 0]);
        let Some(tz) = &self.time_zone else {
            return Ok(());
        };
        tz.encode_into(out)?;
        let Some(session) = self.client_session_id else {
            return Ok(());
        };
        out.extend_from_slice(&session.to_le_bytes());
        let Some(perf) = self.performance_flags else {
            return Ok(());
        };
        out.extend_from_slice(&perf.to_le_bytes());
        let Some(cookie) = &self.auto_reconnect else {
            return Ok(());
        };
        match cookie {
            ReconnectCookie::Absent => out.extend_from_slice(&0u16.to_le_bytes()),
            ReconnectCookie::Present(c) => {
                out.extend_from_slice(&0x1Cu16.to_le_bytes());
                out.extend_from_slice(&ARC_CS_PRIVATE_LEN.to_le_bytes());
                out.extend_from_slice(&c.version.to_le_bytes());
                out.extend_from_slice(&c.logon_id.to_le_bytes());
                out.extend_from_slice(&c.security_verifier);
            }
        }
        if self.reserved1.is_none() && self.reserved2.is_none() && self.dynamic_dst.is_none() {
            return Ok(());
        }
        if self.reserved2.is_some_and(|v| v != 0) {
            return Err(Error::Invalid("reserved2 must be zero"));
        }
        out.extend_from_slice(&self.reserved1.unwrap_or(0).to_le_bytes());
        if self.reserved2.is_none() && self.dynamic_dst.is_none() {
            return Ok(());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        let Some(dst) = &self.dynamic_dst else {
            return Ok(());
        };
        let cb = checked_len(
            &dst.key_name,
            MAX_DYNAMIC_DST_NAME + 2,
            "dynamicDSTTimeZoneKeyName",
        )?;
        out.extend_from_slice(&cb.to_le_bytes());
        put_utf16(out, &dst.key_name);
        out.extend_from_slice(&u16::from(dst.daylight_time_disabled).to_le_bytes());
        Ok(())
    }

    fn decode_from(r: &mut &[u8]) -> Result<Self, Error> {
        let address_family = take_u16(r)?;
        let cb_addr = usize::from(take_u16(r)?);
        let client_address = read_terminated(r, cb_addr, MAX_CLIENT_ADDRESS, "cbClientAddress")?;
        let cb_dir = usize::from(take_u16(r)?);
        let client_dir = read_terminated(r, cb_dir, MAX_INFO_FIELD, "cbClientDir")?;
        let mut ext = Self::new(address_family, "", "");
        ext.client_address = client_address;
        ext.client_dir = client_dir;
        if r.is_empty() {
            return Ok(ext);
        }
        ext.time_zone = Some(TimeZoneInformation::decode(r)?);
        if r.is_empty() {
            return Ok(ext);
        }
        ext.client_session_id = Some(take_u32(r)?);
        if r.is_empty() {
            return Ok(ext);
        }
        ext.performance_flags = Some(take_u32(r)?);
        if r.is_empty() {
            return Ok(ext);
        }
        ext.auto_reconnect = Some(match take_u16(r)? {
            0 => ReconnectCookie::Absent,
            0x1C => {
                if take_u32(r)? != ARC_CS_PRIVATE_LEN {
                    return Err(Error::Invalid("ARC_CS_PRIVATE_PACKET cbLen"));
                }
                ReconnectCookie::Present(ArcCsPrivate {
                    version: take_u32(r)?,
                    logon_id: take_u32(r)?,
                    security_verifier: take_array(r)?,
                })
            }
            _ => return Err(Error::Invalid("cbAutoReconnectCookie")),
        });
        if r.is_empty() {
            return Ok(ext);
        }
        let reserved1 = take_u16(r)?;
        if r.is_empty() {
            ext.reserved1 = Some(reserved1);
            return Ok(ext);
        }
        if take_u16(r)? != 0 {
            return Err(Error::Invalid("reserved2"));
        }
        if r.is_empty() {
            ext.reserved1 = Some(reserved1);
            ext.reserved2 = Some(0);
            return Ok(ext);
        }
        // The Dynamic DST fields follow, and they imply both reserved fields: only a nonzero `reserved1` is kept.
        ext.reserved1 = (reserved1 != 0).then_some(reserved1);
        let cb = usize::from(take_u16(r)?);
        if cb > MAX_DYNAMIC_DST_NAME {
            return Err(Error::Invalid("cbDynamicDSTTimeZoneKeyName"));
        }
        let key_name = decode_utf16(take(r, cb)?)?;
        let daylight_time_disabled = match take_u16(r)? {
            0 => false,
            1 => true,
            _ => return Err(Error::Invalid("dynamicDaylightTimeDisabled")),
        };
        ext.dynamic_dst = Some(DynamicDst {
            key_name,
            daylight_time_disabled,
        });
        Ok(ext)
    }
}

/// `TS_INFO_PACKET` (2.2.1.11.1.1), Unicode form. The plaintext of a Client Info PDU after its
/// security header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoPacket {
    /// `CodePage`: with `INFO_UNICODE` the low word is the active language identifier.
    pub code_page: u32,
    /// `flags`, the `INFO_*` values. `INFO_UNICODE` must be set.
    pub flags: u32,
    /// `Domain`.
    pub domain: String,
    /// `UserName`.
    pub user_name: String,
    /// `Password`, redacted from `Debug`.
    pub password: Password,
    /// `AlternateShell`.
    pub alternate_shell: String,
    /// `WorkingDir`.
    pub working_dir: String,
    /// `extraInfo`: absent only for RDP 4.0.
    pub extra: Option<ExtendedInfo>,
}

impl InfoPacket {
    /// The highest compression package the client supports, when `INFO_COMPRESSION` is set:
    /// 0 is 8K, 1 is 64K, 2 is RDP 6.0, 3 is RDP 6.1.
    #[must_use]
    pub fn compression_type(&self) -> Option<u8> {
        if self.flags & INFO_COMPRESSION == 0 {
            return None;
        }
        u8::try_from((self.flags & INFO_COMPRESSION_TYPE_MASK) >> INFO_COMPRESSION_TYPE_SHIFT).ok()
    }

    /// Encodes the packet.
    ///
    /// # Errors
    /// [`Error::Invalid`] without `INFO_UNICODE` or with a reserved flag set;
    /// [`Error::TooLong`] for a string over 512 octets with its terminator.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.flags & INFO_UNICODE == 0 {
            return Err(Error::Invalid("Info Packet without INFO_UNICODE"));
        }
        if self.flags & (INFO_RESERVED1 | INFO_RESERVED2) != 0 {
            return Err(Error::Invalid("reserved Info Packet flag"));
        }
        let fields = [
            (&*self.domain, "Domain"),
            (&*self.user_name, "UserName"),
            (self.password.expose(), "Password"),
            (&*self.alternate_shell, "AlternateShell"),
            (&*self.working_dir, "WorkingDir"),
        ];
        let mut out = Vec::new();
        out.extend_from_slice(&self.code_page.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        for (s, what) in fields {
            out.extend_from_slice(&checked_len(s, MAX_INFO_FIELD, what)?.to_le_bytes());
        }
        for (s, _) in fields {
            put_utf16(&mut out, s);
            out.extend_from_slice(&[0, 0]);
        }
        if let Some(extra) = &self.extra {
            extra.encode_into(&mut out)?;
        }
        Ok(out)
    }

    /// Decodes a plaintext packet that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Unsupported`] for the ANSI form; [`Error::Invalid`] for a
    /// missing terminator, odd or oversize length, bad UTF-16 or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = buf;
        let code_page = take_u32(&mut r)?;
        let flags = take_u32(&mut r)?;
        if flags & INFO_UNICODE == 0 {
            return Err(Error::Unsupported("ANSI Info Packet"));
        }
        let mut cb = [0usize; 5];
        for c in &mut cb {
            *c = usize::from(take_u16(&mut r)?) + 2;
        }
        let domain = read_terminated(&mut r, cb[0], MAX_INFO_FIELD, "cbDomain")?;
        let user_name = read_terminated(&mut r, cb[1], MAX_INFO_FIELD, "cbUserName")?;
        let password = Password(read_terminated(
            &mut r,
            cb[2],
            MAX_INFO_FIELD,
            "cbPassword",
        )?);
        let alternate_shell = read_terminated(&mut r, cb[3], MAX_INFO_FIELD, "cbAlternateShell")?;
        let working_dir = read_terminated(&mut r, cb[4], MAX_INFO_FIELD, "cbWorkingDir")?;
        let extra = if r.is_empty() {
            None
        } else {
            Some(ExtendedInfo::decode_from(&mut r)?)
        };
        if !r.is_empty() {
            return Err(Error::Invalid("trailing octets after Info Packet"));
        }
        Ok(Self {
            code_page,
            flags,
            domain,
            user_name,
            password,
            alternate_shell,
            working_dir,
            extra,
        })
    }
}

/// `CLIENT_INFO_PDU` (2.2.1.11.1): a security header carrying `SEC_INFO_PKT` and the plaintext
/// Info Packet. With Standard RDP Security the packet is encrypted and signed by the caller, who
/// builds the header and the ciphertext from [`InfoPacket::encode`] directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfoPdu {
    /// The header; its flags must include `SEC_INFO_PKT` and must not include `SEC_ENCRYPT`.
    pub header: SecurityHeader,
    /// The packet.
    pub info: InfoPacket,
}

impl ClientInfoPdu {
    /// Encodes the user data.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `SEC_INFO_PKT` is missing or `SEC_ENCRYPT` is set, plus the errors of
    /// [`InfoPacket::encode`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_plaintext(self.header.flags, SEC_INFO_PKT, "Client Info")?;
        let mut out = Vec::new();
        self.header.encode_into(&mut out);
        out.extend_from_slice(&self.info.encode()?);
        Ok(out)
    }

    /// Decodes user data that holds an unencrypted Client Info PDU.
    ///
    /// # Errors
    /// [`Error::Unsupported`] when `SEC_ENCRYPT` is set (decrypt first); [`Error::Invalid`] when
    /// `SEC_INFO_PKT` is missing; plus the errors of [`InfoPacket::decode`].
    pub fn decode(buf: &[u8], form: HeaderForm) -> Result<Self, Error> {
        let (header, rest) = SecurityHeader::decode(buf, form)?;
        check_plaintext(header.flags, SEC_INFO_PKT, "Client Info")?;
        Ok(Self {
            header,
            info: InfoPacket::decode(rest)?,
        })
    }
}

fn check_plaintext(flags: u16, need: u16, what: &'static str) -> Result<(), Error> {
    if flags & SEC_ENCRYPT != 0 {
        return Err(Error::Unsupported("encrypted PDU: decrypt before decoding"));
    }
    if flags & need == 0 {
        return Err(Error::Invalid(what));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Licensing (2.2.1.12 and subsections; MS-RDPELE bodies stay opaque)
// ---------------------------------------------------------------------------------------------

/// `LICENSE_REQUEST` (server).
pub const LICENSE_REQUEST: u8 = 0x01;
/// `PLATFORM_CHALLENGE` (server).
pub const PLATFORM_CHALLENGE: u8 = 0x02;
/// `NEW_LICENSE` (server).
pub const NEW_LICENSE: u8 = 0x03;
/// `UPGRADE_LICENSE` (server).
pub const UPGRADE_LICENSE: u8 = 0x04;
/// `LICENSE_INFO` (client).
pub const LICENSE_INFO: u8 = 0x12;
/// `NEW_LICENSE_REQUEST` (client).
pub const NEW_LICENSE_REQUEST: u8 = 0x13;
/// `PLATFORM_CHALLENGE_RESPONSE` (client).
pub const PLATFORM_CHALLENGE_RESPONSE: u8 = 0x15;
/// `ERROR_ALERT` (either side).
pub const ERROR_ALERT: u8 = 0xFF;

/// `LicenseProtocolVersionMask`.
pub const LICENSE_VERSION_MASK: u8 = 0x0F;
/// `EXTENDED_ERROR_MSG_SUPPORTED`.
pub const EXTENDED_ERROR_MSG_SUPPORTED: u8 = 0x80;
/// `PREAMBLE_VERSION_2_0` (RDP 4.0).
pub const PREAMBLE_VERSION_2_0: u8 = 0x2;
/// `PREAMBLE_VERSION_3_0` (RDP 5.0 and later).
pub const PREAMBLE_VERSION_3_0: u8 = 0x3;
/// Octets in a `LICENSE_PREAMBLE`.
pub const LICENSE_PREAMBLE_LEN: usize = 4;

/// `ERR_INVALID_SERVER_CERTIFICATE`.
pub const ERR_INVALID_SERVER_CERTIFICATE: u32 = 0x01;
/// `ERR_NO_LICENSE`.
pub const ERR_NO_LICENSE: u32 = 0x02;
/// `ERR_INVALID_MAC`.
pub const ERR_INVALID_MAC: u32 = 0x03;
/// `ERR_INVALID_SCOPE`.
pub const ERR_INVALID_SCOPE: u32 = 0x04;
/// `ERR_NO_LICENSE_SERVER`.
pub const ERR_NO_LICENSE_SERVER: u32 = 0x06;
/// `STATUS_VALID_CLIENT`.
pub const STATUS_VALID_CLIENT: u32 = 0x07;
/// `ERR_INVALID_CLIENT`.
pub const ERR_INVALID_CLIENT: u32 = 0x08;
/// `ERR_INVALID_PRODUCTID`.
pub const ERR_INVALID_PRODUCTID: u32 = 0x0B;
/// `ERR_INVALID_MESSAGE_LEN`.
pub const ERR_INVALID_MESSAGE_LEN: u32 = 0x0C;

/// `ST_TOTAL_ABORT`.
pub const ST_TOTAL_ABORT: u32 = 0x01;
/// `ST_NO_TRANSITION`.
pub const ST_NO_TRANSITION: u32 = 0x02;
/// `ST_RESET_PHASE_TO_START`.
pub const ST_RESET_PHASE_TO_START: u32 = 0x03;
/// `ST_RESEND_LAST_MESSAGE`.
pub const ST_RESEND_LAST_MESSAGE: u32 = 0x04;

/// `BB_DATA_BLOB`.
pub const BB_DATA_BLOB: u16 = 0x0001;
/// `BB_RANDOM_BLOB`.
pub const BB_RANDOM_BLOB: u16 = 0x0002;
/// `BB_CERTIFICATE_BLOB`.
pub const BB_CERTIFICATE_BLOB: u16 = 0x0003;
/// `BB_ERROR_BLOB`.
pub const BB_ERROR_BLOB: u16 = 0x0004;
/// `BB_ENCRYPTED_DATA_BLOB`.
pub const BB_ENCRYPTED_DATA_BLOB: u16 = 0x0009;
/// `BB_KEY_EXCHG_ALG_BLOB`.
pub const BB_KEY_EXCHG_ALG_BLOB: u16 = 0x000D;
/// `BB_SCOPE_BLOB`.
pub const BB_SCOPE_BLOB: u16 = 0x000E;
/// `BB_CLIENT_USER_NAME_BLOB`.
pub const BB_CLIENT_USER_NAME_BLOB: u16 = 0x000F;
/// `BB_CLIENT_MACHINE_NAME_BLOB`.
pub const BB_CLIENT_MACHINE_NAME_BLOB: u16 = 0x0010;

/// `LICENSE_BINARY_BLOB` (2.2.1.12.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseBlob {
    /// `wBlobType`; ignored by a receiver when the data is empty.
    pub blob_type: u16,
    /// `blobData`.
    pub data: Vec<u8>,
}

impl LicenseBlob {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len = u16::try_from(self.data.len()).map_err(|_| Error::TooLong("blobData"))?;
        out.extend_from_slice(&self.blob_type.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.data);
        Ok(())
    }

    fn decode(r: &mut &[u8]) -> Result<Self, Error> {
        let blob_type = take_u16(r)?;
        let len = usize::from(take_u16(r)?);
        Ok(Self {
            blob_type,
            data: take(r, len)?.to_vec(),
        })
    }
}

/// `LICENSE_ERROR_MESSAGE` (2.2.1.12.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseErrorMessage {
    /// `dwErrorCode`.
    pub error_code: u32,
    /// `dwStateTransition`.
    pub state_transition: u32,
    /// `bbErrorInfo`: must be `BB_ERROR_BLOB` when it has data.
    pub error_info: LicenseBlob,
}

impl LicenseErrorMessage {
    /// The no-licence-needed message: `STATUS_VALID_CLIENT`, `ST_NO_TRANSITION`, an empty
    /// `BB_ERROR_BLOB`.
    #[must_use]
    pub fn valid_client() -> Self {
        Self {
            error_code: STATUS_VALID_CLIENT,
            state_transition: ST_NO_TRANSITION,
            error_info: LicenseBlob {
                blob_type: BB_ERROR_BLOB,
                data: Vec::new(),
            },
        }
    }

    fn encode_body(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.error_code.to_le_bytes());
        out.extend_from_slice(&self.state_transition.to_le_bytes());
        self.error_info.encode_into(&mut out)?;
        Ok(out)
    }

    fn decode_body(body: &[u8]) -> Result<Self, Error> {
        let mut r = body;
        let error_code = take_u32(&mut r)?;
        let state_transition = take_u32(&mut r)?;
        let error_info = LicenseBlob::decode(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Invalid("trailing octets after license error"));
        }
        if !error_info.data.is_empty() && error_info.blob_type != BB_ERROR_BLOB {
            return Err(Error::Invalid("bbErrorInfo type"));
        }
        Ok(Self {
            error_code,
            state_transition,
            error_info,
        })
    }
}

/// A licensing packet: `LICENSE_PREAMBLE` plus a body. For `ERROR_ALERT` the body is a
/// [`LicenseErrorMessage`] (see [`LicensePdu::error_message`]); every other message type, the
/// MS-RDPELE ones (License Request, Platform Challenge, New License, and the client replies),
/// is carried as opaque octets because MS-RDPELE was not read for this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicensePdu {
    /// `bMsgType`.
    pub msg_type: u8,
    /// Preamble `flags`: version in the low nibble, `EXTENDED_ERROR_MSG_SUPPORTED` in the top bit.
    pub flags: u8,
    /// The octets after the preamble.
    pub body: Vec<u8>,
}

impl LicensePdu {
    /// Wraps a [`LicenseErrorMessage`] with the version 3.0 preamble.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the message does not fit `wMsgSize`.
    pub fn from_error(msg: &LicenseErrorMessage) -> Result<Self, Error> {
        Ok(Self {
            msg_type: ERROR_ALERT,
            flags: PREAMBLE_VERSION_3_0,
            body: msg.encode_body()?,
        })
    }

    /// The error message when this is an `ERROR_ALERT`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for another message type, plus decoding errors.
    pub fn error_message(&self) -> Result<LicenseErrorMessage, Error> {
        if self.msg_type != ERROR_ALERT {
            return Err(Error::Invalid("not an ERROR_ALERT licensing PDU"));
        }
        LicenseErrorMessage::decode_body(&self.body)
    }

    /// Encodes the preamble and body.
    ///
    /// # Errors
    /// [`Error::TooLong`] if preamble plus body exceed 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let size = u16::try_from(LICENSE_PREAMBLE_LEN + self.body.len())
            .map_err(|_| Error::TooLong("licensing packet"))?;
        let mut out = Vec::with_capacity(usize::from(size));
        out.push(self.msg_type);
        out.push(self.flags);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    /// Decodes one packet from the front of `buf` and returns what follows it (a decrypted
    /// packet may carry padding after `wMsgSize`).
    ///
    /// # Errors
    /// [`Error::Truncated`] when `wMsgSize` exceeds the buffer; [`Error::Invalid`] when it is
    /// below the preamble length.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut r = buf;
        let msg_type = take_u8(&mut r)?;
        let flags = take_u8(&mut r)?;
        let size = usize::from(take_u16(&mut r)?);
        if size < LICENSE_PREAMBLE_LEN {
            return Err(Error::Invalid("wMsgSize"));
        }
        let body = take(&mut r, size - LICENSE_PREAMBLE_LEN)?.to_vec();
        Ok((
            Self {
                msg_type,
                flags,
                body,
            },
            r,
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// MS-RDPELE message bodies (2.2.2.x), typed from the field tables and the 4.1 to 4.7 examples
// ---------------------------------------------------------------------------------------------

/// `KEY_EXCHANGE_ALG_RSA` (MS-RDPELE 2.2.2.1, 2.2.2.2).
pub const KEY_EXCHANGE_ALG_RSA: u32 = 0x0000_0001;

fn put_cb(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let n = u32::try_from(data.len()).map_err(|_| Error::TooLong("licensing field"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn take_cb(r: &mut &[u8], zero_ok: bool) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(take_u32(r)?).map_err(|_| Error::Invalid("licensing length"))?;
    if n == 0 && !zero_ok {
        return Err(Error::Invalid("licensing string length of zero"));
    }
    Ok(take(r, n)?.to_vec())
}

fn finish_body(r: &[u8]) -> Result<(), Error> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(Error::Invalid("trailing octets in licensing message"))
    }
}

/// `PRODUCT_INFO` (MS-RDPELE 2.2.2.1.1). The names are kept as the raw null-terminated UTF-16LE
/// octets so the message re-encodes exactly; each `cb` includes the terminator and must be
/// greater than zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductInfo {
    /// `dwVersion`: major version in the high word, minor in the low word.
    pub version: u32,
    /// `pbCompanyName`.
    pub company_name: Vec<u8>,
    /// `pbProductId`.
    pub product_id: Vec<u8>,
}

impl ProductInfo {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(&self.version.to_le_bytes());
        put_cb(out, &self.company_name)?;
        put_cb(out, &self.product_id)
    }

    fn decode(r: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            version: take_u32(r)?,
            company_name: take_cb(r, false)?,
            product_id: take_cb(r, false)?,
        })
    }
}

/// `SERVER_LICENSE_REQUEST` (MS-RDPELE 2.2.2.1). Blob types are kept as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLicenseRequest {
    /// `ServerRandom`.
    pub server_random: [u8; 32],
    /// `ProductInfo`.
    pub product_info: ProductInfo,
    /// `KeyExchangeList`, `BB_KEY_EXCHG_ALG_BLOB`.
    pub key_exchange_list: LicenseBlob,
    /// `ServerCertificate`, `BB_CERTIFICATE_BLOB`; may be empty (`wBlobLen` 0). Opaque here.
    pub server_certificate: LicenseBlob,
    /// `ScopeList`: one `BB_SCOPE_BLOB` per scope (null-terminated ANSI names).
    pub scopes: Vec<LicenseBlob>,
}

/// `CLIENT_NEW_LICENSE_REQUEST` (MS-RDPELE 2.2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNewLicenseRequest {
    /// `PreferredKeyExchangeAlg`.
    pub preferred_key_exchange_alg: u32,
    /// `PlatformId`.
    pub platform_id: u32,
    /// `ClientRandom`.
    pub client_random: [u8; 32],
    /// `EncryptedPreMasterSecret`, `BB_RANDOM_BLOB`.
    pub encrypted_premaster_secret: LicenseBlob,
    /// `ClientUserName`, `BB_CLIENT_USER_NAME_BLOB`.
    pub client_user_name: LicenseBlob,
    /// `ClientMachineName`, `BB_CLIENT_MACHINE_NAME_BLOB`.
    pub client_machine_name: LicenseBlob,
}

/// `CLIENT_LICENSE_INFO` (MS-RDPELE 2.2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientLicenseInfo {
    /// `PreferredKeyExchangeAlg`.
    pub preferred_key_exchange_alg: u32,
    /// `PlatformId`.
    pub platform_id: u32,
    /// `ClientRandom`.
    pub client_random: [u8; 32],
    /// `EncryptedPreMasterSecret`, `BB_RANDOM_BLOB`.
    pub encrypted_premaster_secret: LicenseBlob,
    /// `LicenseInfo`, `BB_DATA_BLOB`: the stored licence.
    pub license_info: LicenseBlob,
    /// `EncryptedHWID`.
    pub encrypted_hwid: LicenseBlob,
    /// `MACData`.
    pub mac_data: [u8; 16],
}

/// `SERVER_PLATFORM_CHALLENGE` (MS-RDPELE 2.2.2.4). The example in 4.4 shows `ConnectFlags`
/// and the blob type as ignored (0xFFFFFFFF and 0xF750), so neither is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPlatformChallenge {
    /// `ConnectFlags`.
    pub connect_flags: u32,
    /// `EncryptedPlatformChallenge`.
    pub encrypted_challenge: LicenseBlob,
    /// `MACData`.
    pub mac_data: [u8; 16],
}

/// `CLIENT_PLATFORM_CHALLENGE_RESPONSE` (MS-RDPELE 2.2.2.5). The example in 4.5 shows both blob
/// types as `BB_DATA_BLOB` and ignored although the text says `BB_ENCRYPTED_DATA_BLOB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPlatformChallengeResponse {
    /// `EncryptedPlatformChallengeResponse`.
    pub encrypted_response: LicenseBlob,
    /// `EncryptedHWID`.
    pub encrypted_hwid: LicenseBlob,
    /// `MACData`.
    pub mac_data: [u8; 16],
}

/// `SERVER_UPGRADE_LICENSE` and `SERVER_NEW_LICENSE` (MS-RDPELE 2.2.2.6, 2.2.2.7: the same body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLicenseGrant {
    /// `EncryptedLicenseInfo`, `BB_ENCRYPTED_DATA_BLOB`.
    pub encrypted_license_info: LicenseBlob,
    /// `MACData`.
    pub mac_data: [u8; 16],
}

/// A typed MS-RDPELE licensing message; the `bMsgType` of the preamble selects the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum LicenseMessage {
    /// `LICENSE_REQUEST` (0x01).
    LicenseRequest(ServerLicenseRequest),
    /// `PLATFORM_CHALLENGE` (0x02).
    PlatformChallenge(ServerPlatformChallenge),
    /// `NEW_LICENSE` (0x03).
    NewLicense(ServerLicenseGrant),
    /// `UPGRADE_LICENSE` (0x04).
    UpgradeLicense(ServerLicenseGrant),
    /// `LICENSE_INFO` (0x12).
    LicenseInfo(ClientLicenseInfo),
    /// `NEW_LICENSE_REQUEST` (0x13).
    NewLicenseRequest(ClientNewLicenseRequest),
    /// `PLATFORM_CHALLENGE_RESPONSE` (0x15).
    PlatformChallengeResponse(ClientPlatformChallengeResponse),
    /// `ERROR_ALERT` (0xFF).
    Error(LicenseErrorMessage),
}

impl LicenseMessage {
    /// The `bMsgType` of this message.
    #[must_use]
    pub fn msg_type(&self) -> u8 {
        match self {
            Self::LicenseRequest(_) => LICENSE_REQUEST,
            Self::PlatformChallenge(_) => PLATFORM_CHALLENGE,
            Self::NewLicense(_) => NEW_LICENSE,
            Self::UpgradeLicense(_) => UPGRADE_LICENSE,
            Self::LicenseInfo(_) => LICENSE_INFO,
            Self::NewLicenseRequest(_) => NEW_LICENSE_REQUEST,
            Self::PlatformChallengeResponse(_) => PLATFORM_CHALLENGE_RESPONSE,
            Self::Error(_) => ERROR_ALERT,
        }
    }

    fn encode_body(&self) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        match self {
            Self::LicenseRequest(m) => {
                o.extend_from_slice(&m.server_random);
                m.product_info.encode_into(&mut o)?;
                m.key_exchange_list.encode_into(&mut o)?;
                m.server_certificate.encode_into(&mut o)?;
                let n = u32::try_from(m.scopes.len()).map_err(|_| Error::TooLong("ScopeCount"))?;
                o.extend_from_slice(&n.to_le_bytes());
                for s in &m.scopes {
                    s.encode_into(&mut o)?;
                }
            }
            Self::PlatformChallenge(m) => {
                o.extend_from_slice(&m.connect_flags.to_le_bytes());
                m.encrypted_challenge.encode_into(&mut o)?;
                o.extend_from_slice(&m.mac_data);
            }
            Self::NewLicense(m) | Self::UpgradeLicense(m) => {
                m.encrypted_license_info.encode_into(&mut o)?;
                o.extend_from_slice(&m.mac_data);
            }
            Self::LicenseInfo(m) => {
                o.extend_from_slice(&m.preferred_key_exchange_alg.to_le_bytes());
                o.extend_from_slice(&m.platform_id.to_le_bytes());
                o.extend_from_slice(&m.client_random);
                m.encrypted_premaster_secret.encode_into(&mut o)?;
                m.license_info.encode_into(&mut o)?;
                m.encrypted_hwid.encode_into(&mut o)?;
                o.extend_from_slice(&m.mac_data);
            }
            Self::NewLicenseRequest(m) => {
                o.extend_from_slice(&m.preferred_key_exchange_alg.to_le_bytes());
                o.extend_from_slice(&m.platform_id.to_le_bytes());
                o.extend_from_slice(&m.client_random);
                m.encrypted_premaster_secret.encode_into(&mut o)?;
                m.client_user_name.encode_into(&mut o)?;
                m.client_machine_name.encode_into(&mut o)?;
            }
            Self::PlatformChallengeResponse(m) => {
                m.encrypted_response.encode_into(&mut o)?;
                m.encrypted_hwid.encode_into(&mut o)?;
                o.extend_from_slice(&m.mac_data);
            }
            Self::Error(m) => return m.encode_body(),
        }
        Ok(o)
    }

    fn decode_body(msg_type: u8, body: &[u8]) -> Result<Self, Error> {
        let mut r = body;
        let r = &mut r;
        let m = match msg_type {
            LICENSE_REQUEST => {
                let server_random = take_array(r)?;
                let product_info = ProductInfo::decode(r)?;
                let key_exchange_list = LicenseBlob::decode(r)?;
                let server_certificate = LicenseBlob::decode(r)?;
                let count = take_u32(r)?;
                // Every scope is at least a four-octet blob header.
                if usize::try_from(count).map_or(true, |c| c > r.len() / 4) {
                    return Err(Error::Invalid("ScopeCount"));
                }
                let mut scopes = Vec::new();
                for _ in 0..count {
                    scopes.push(LicenseBlob::decode(r)?);
                }
                Self::LicenseRequest(ServerLicenseRequest {
                    server_random,
                    product_info,
                    key_exchange_list,
                    server_certificate,
                    scopes,
                })
            }
            PLATFORM_CHALLENGE => Self::PlatformChallenge(ServerPlatformChallenge {
                connect_flags: take_u32(r)?,
                encrypted_challenge: LicenseBlob::decode(r)?,
                mac_data: take_array(r)?,
            }),
            NEW_LICENSE | UPGRADE_LICENSE => {
                let g = ServerLicenseGrant {
                    encrypted_license_info: LicenseBlob::decode(r)?,
                    mac_data: take_array(r)?,
                };
                if msg_type == NEW_LICENSE {
                    Self::NewLicense(g)
                } else {
                    Self::UpgradeLicense(g)
                }
            }
            LICENSE_INFO => Self::LicenseInfo(ClientLicenseInfo {
                preferred_key_exchange_alg: take_u32(r)?,
                platform_id: take_u32(r)?,
                client_random: take_array(r)?,
                encrypted_premaster_secret: LicenseBlob::decode(r)?,
                license_info: LicenseBlob::decode(r)?,
                encrypted_hwid: LicenseBlob::decode(r)?,
                mac_data: take_array(r)?,
            }),
            NEW_LICENSE_REQUEST => Self::NewLicenseRequest(ClientNewLicenseRequest {
                preferred_key_exchange_alg: take_u32(r)?,
                platform_id: take_u32(r)?,
                client_random: take_array(r)?,
                encrypted_premaster_secret: LicenseBlob::decode(r)?,
                client_user_name: LicenseBlob::decode(r)?,
                client_machine_name: LicenseBlob::decode(r)?,
            }),
            PLATFORM_CHALLENGE_RESPONSE => {
                Self::PlatformChallengeResponse(ClientPlatformChallengeResponse {
                    encrypted_response: LicenseBlob::decode(r)?,
                    encrypted_hwid: LicenseBlob::decode(r)?,
                    mac_data: take_array(r)?,
                })
            }
            ERROR_ALERT => return LicenseErrorMessage::decode_body(body).map(Self::Error),
            _ => return Err(Error::Unsupported("licensing message type")),
        };
        finish_body(r)?;
        Ok(m)
    }
}

impl LicensePdu {
    /// Interprets the body by `bMsgType` (MS-RDPELE 2.2.2).
    ///
    /// # Errors
    /// [`Error::Unsupported`] for an unknown message type, [`Error::Truncated`] or
    /// [`Error::Invalid`] for a body that does not match its layout exactly.
    pub fn message(&self) -> Result<LicenseMessage, Error> {
        LicenseMessage::decode_body(self.msg_type, &self.body)
    }

    /// Wraps a typed message with a preamble whose `flags` are `flags`
    /// (`PREAMBLE_VERSION_3_0`, optionally with `EXTENDED_ERROR_MSG_SUPPORTED`).
    ///
    /// # Errors
    /// [`Error::TooLong`] if a length does not fit its field.
    pub fn from_message(msg: &LicenseMessage, flags: u8) -> Result<Self, Error> {
        Ok(Self {
            msg_type: msg.msg_type(),
            flags,
            body: msg.encode_body()?,
        })
    }
}

/// `CLIENT_HARDWARE_ID` (MS-RDPELE 2.2.2.3.1), the plaintext of an `EncryptedHWID` blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHardwareId {
    /// `PlatformId`.
    pub platform_id: u32,
    /// `Data1` to `Data4`.
    pub data: [u32; 4],
}

impl ClientHardwareId {
    /// Encodes the 20 octets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut o = self.platform_id.to_le_bytes().to_vec();
        for d in self.data {
            o.extend_from_slice(&d.to_le_bytes());
        }
        o
    }

    /// Decodes exactly 20 octets.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] on a wrong length.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = buf;
        let platform_id = take_u32(&mut r)?;
        let mut data = [0u32; 4];
        for d in &mut data {
            *d = take_u32(&mut r)?;
        }
        finish_body(r)?;
        Ok(Self { platform_id, data })
    }
}

/// `PLATFORM_CHALLENGE_RESPONSE_DATA` (MS-RDPELE 2.2.2.5.1), the plaintext of the encrypted
/// challenge response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformChallengeResponseData {
    /// `wVersion`, 0x0100.
    pub version: u16,
    /// `wClientType`.
    pub client_type: u16,
    /// `wLicenseDetailLevel` (1 simple, 2 moderate, 3 detail).
    pub license_detail_level: u16,
    /// `pbChallenge`.
    pub challenge: Vec<u8>,
}

impl PlatformChallengeResponseData {
    /// Encodes the structure.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the challenge exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let cb = u16::try_from(self.challenge.len()).map_err(|_| Error::TooLong("pbChallenge"))?;
        let mut o = Vec::new();
        o.extend_from_slice(&self.version.to_le_bytes());
        o.extend_from_slice(&self.client_type.to_le_bytes());
        o.extend_from_slice(&self.license_detail_level.to_le_bytes());
        o.extend_from_slice(&cb.to_le_bytes());
        o.extend_from_slice(&self.challenge);
        Ok(o)
    }

    /// Decodes the structure; nothing may follow it.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = buf;
        let version = take_u16(&mut r)?;
        let client_type = take_u16(&mut r)?;
        let license_detail_level = take_u16(&mut r)?;
        let cb = usize::from(take_u16(&mut r)?);
        let challenge = take(&mut r, cb)?.to_vec();
        finish_body(r)?;
        Ok(Self {
            version,
            client_type,
            license_detail_level,
            challenge,
        })
    }
}

/// `NEW_LICENSE_INFO` (MS-RDPELE 2.2.2.6.1), the plaintext of `EncryptedLicenseInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLicenseInfo {
    /// `dwVersion`.
    pub version: u32,
    /// `pbScope`, null-terminated ANSI.
    pub scope: Vec<u8>,
    /// `pbCompanyName`, null-terminated UTF-16LE.
    pub company_name: Vec<u8>,
    /// `pbProductId`, null-terminated UTF-16LE.
    pub product_id: Vec<u8>,
    /// `pbLicenseInfo`: the opaque licence (an X.509 chain).
    pub license_info: Vec<u8>,
}

impl NewLicenseInfo {
    /// Encodes the structure.
    ///
    /// # Errors
    /// [`Error::TooLong`] if a field exceeds `u32`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut o = self.version.to_le_bytes().to_vec();
        put_cb(&mut o, &self.scope)?;
        put_cb(&mut o, &self.company_name)?;
        put_cb(&mut o, &self.product_id)?;
        put_cb(&mut o, &self.license_info)?;
        Ok(o)
    }

    /// Decodes the structure; nothing may follow it.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = buf;
        let m = Self {
            version: take_u32(&mut r)?,
            scope: take_cb(&mut r, true)?,
            company_name: take_cb(&mut r, true)?,
            product_id: take_cb(&mut r, true)?,
            license_info: take_cb(&mut r, true)?,
        };
        finish_body(r)?;
        Ok(m)
    }
}

/// A Licensing PDU's user data (2.2.1.12): a security header carrying `SEC_LICENSE_PKT` and the
/// plaintext packet. A packet sent under Standard RDP Security with `SEC_ENCRYPT` is decrypted by
/// the caller; use [`SecurityHeader::decode`] and [`LicensePdu::decode`] separately for that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseDataPdu {
    /// The header: `SEC_LICENSE_PKT` required, `SEC_ENCRYPT` refused.
    pub header: SecurityHeader,
    /// The packet.
    pub pdu: LicensePdu,
}

impl LicenseDataPdu {
    /// Encodes the user data.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `SEC_LICENSE_PKT` is missing or `SEC_ENCRYPT` is set; plus the
    /// errors of [`LicensePdu::encode`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_plaintext(self.header.flags, SEC_LICENSE_PKT, "Licensing")?;
        let mut out = Vec::new();
        self.header.encode_into(&mut out);
        out.extend_from_slice(&self.pdu.encode()?);
        Ok(out)
    }

    /// Decodes unencrypted licensing user data.
    ///
    /// # Errors
    /// [`Error::Unsupported`] when `SEC_ENCRYPT` is set; [`Error::Invalid`] when `SEC_LICENSE_PKT`
    /// is missing or octets trail the packet; plus the errors of [`LicensePdu::decode`].
    pub fn decode(buf: &[u8], form: HeaderForm) -> Result<Self, Error> {
        let (header, rest) = SecurityHeader::decode(buf, form)?;
        check_plaintext(header.flags, SEC_LICENSE_PKT, "Licensing")?;
        let (pdu, tail) = LicensePdu::decode(rest)?;
        if !tail.is_empty() {
            return Err(Error::Invalid("trailing octets after licensing packet"));
        }
        Ok(Self { header, pdu })
    }
}
