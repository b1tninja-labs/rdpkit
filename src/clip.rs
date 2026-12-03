//! Clipboard virtual channel PDUs (MS-RDPECLIP 2.2): the `CLIPRDR_HEADER`, Monitor Ready,
//! Clipboard Capabilities, Temporary Directory, Format List (short and long names), Format List
//! Response, Format Data Request and Format Data Response.
//!
//! Input is one already reassembled channel PDU (static channel chunking is `channel`'s job), and
//! the buffer must be exactly one PDU: `dataLen` must match the bytes present. All fields are
//! little-endian.
//!
//! # Untrusted data
//!
//! Everything the remote peer sends here, format names, the temporary directory and above all
//! the `requestedFormatData` bytes of a Format Data Response, is attacker-controlled input. This
//! module only frames it. Format data is kept as opaque bytes: text, bitmap, metafile, palette and
//! file-list payloads are not interpreted, and nothing here validates, sanitises or limits them. A
//! caller that pastes the bytes, or writes a file name taken from a file list, must do its own
//! validation first.
//!
//! # Format list form
//!
//! Whether a Format List PDU carries short or long names is decided by the negotiated
//! `CB_USE_LONG_FORMAT_NAMES` flag (set by both endpoints), not by anything in the PDU, so
//! [`ClipPdu::decode`] takes it as an argument. See `docs/notes/clip.md`.
//!
//! # Unknown and unimplemented message types
//!
//! A `msgType` this module does not decode (the file contents, lock and unlock PDUs, which are
//! defined but not built here, and any value the specification does not define) is returned as
//! [`ClipPdu::Opaque`] with its flags and body preserved, and re-encodes byte for byte. It is not
//! an error, so a caller can ignore or relay it.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

/// Size of the `CLIPRDR_HEADER` (2.2.1).
pub const HEADER_LEN: usize = 8;

/// `CB_MONITOR_READY` (2.2.1).
pub const CB_MONITOR_READY: u16 = 0x0001;
/// `CB_FORMAT_LIST` (2.2.1).
pub const CB_FORMAT_LIST: u16 = 0x0002;
/// `CB_FORMAT_LIST_RESPONSE` (2.2.1).
pub const CB_FORMAT_LIST_RESPONSE: u16 = 0x0003;
/// `CB_FORMAT_DATA_REQUEST` (2.2.1).
pub const CB_FORMAT_DATA_REQUEST: u16 = 0x0004;
/// `CB_FORMAT_DATA_RESPONSE` (2.2.1).
pub const CB_FORMAT_DATA_RESPONSE: u16 = 0x0005;
/// `CB_TEMP_DIRECTORY` (2.2.1).
pub const CB_TEMP_DIRECTORY: u16 = 0x0006;
/// `CB_CLIP_CAPS` (2.2.1).
pub const CB_CLIP_CAPS: u16 = 0x0007;

/// `CB_RESPONSE_OK` (2.2.1).
pub const CB_RESPONSE_OK: u16 = 0x0001;
/// `CB_RESPONSE_FAIL` (2.2.1).
pub const CB_RESPONSE_FAIL: u16 = 0x0002;
/// `CB_ASCII_NAMES` (2.2.1): the short format names are ASCII 8.
pub const CB_ASCII_NAMES: u16 = 0x0004;

/// `CB_CAPSTYPE_GENERAL` (2.2.2.1.1).
pub const CB_CAPSTYPE_GENERAL: u16 = 0x0001;
/// `CB_CAPS_VERSION_1` (2.2.2.1.1.1).
pub const CB_CAPS_VERSION_1: u32 = 0x0000_0001;
/// `CB_CAPS_VERSION_2` (2.2.2.1.1.1).
pub const CB_CAPS_VERSION_2: u32 = 0x0000_0002;

/// `CB_USE_LONG_FORMAT_NAMES` (2.2.2.1.1.1).
pub const CB_USE_LONG_FORMAT_NAMES: u32 = 0x0000_0002;
/// `CB_STREAM_FILECLIP_ENABLED` (2.2.2.1.1.1).
pub const CB_STREAM_FILECLIP_ENABLED: u32 = 0x0000_0004;
/// `CB_FILECLIP_NO_FILE_PATHS` (2.2.2.1.1.1).
pub const CB_FILECLIP_NO_FILE_PATHS: u32 = 0x0000_0008;
/// `CB_CAN_LOCK_CLIPDATA` (2.2.2.1.1.1).
pub const CB_CAN_LOCK_CLIPDATA: u32 = 0x0000_0010;
/// `CB_HUGE_FILE_SUPPORT_ENABLED` (2.2.2.1.1.1).
pub const CB_HUGE_FILE_SUPPORT_ENABLED: u32 = 0x0000_0020;

/// Size of one `CLIPRDR_SHORT_FORMAT_NAME` (2.2.3.1.1.1): `formatId` and 32 octets of name.
pub const SHORT_FORMAT_NAME_LEN: usize = 36;
/// Size of `wszTempDir` (2.2.2.3) in octets.
pub const TEMP_DIR_LEN: usize = 520;

/// The status carried in `msgFlags` of the three response PDUs (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseStatus {
    /// `CB_RESPONSE_OK`.
    Ok,
    /// `CB_RESPONSE_FAIL`.
    Fail,
}

impl ResponseStatus {
    fn flags(self) -> u16 {
        match self {
            Self::Ok => CB_RESPONSE_OK,
            Self::Fail => CB_RESPONSE_FAIL,
        }
    }

    fn from_flags(flags: u16) -> Result<Self, Error> {
        match flags {
            CB_RESPONSE_OK => Ok(Self::Ok),
            CB_RESPONSE_FAIL => Ok(Self::Fail),
            _ => Err(Error::Invalid("clipboard response msgFlags")),
        }
    }
}

/// One capability set of a Clipboard Capabilities PDU (2.2.2.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilitySet {
    /// The General Capability Set (2.2.2.1.1.1).
    General {
        /// `version`: informational only, the flags decide what is supported.
        version: u32,
        /// `generalFlags` (`CB_USE_LONG_FORMAT_NAMES` and the other `CB_*` flags).
        general_flags: u32,
    },
    /// A set type the specification does not define; its data is kept as is.
    Unknown {
        /// `capabilitySetType`.
        set_type: u16,
        /// `capabilityData`.
        data: Vec<u8>,
    },
}

/// A Clipboard Capabilities PDU (2.2.2.1), sent by both ends. `pad1` is not kept; it is written
/// as zero.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClipCaps {
    /// The capability sets, in order.
    pub sets: Vec<CapabilitySet>,
}

impl ClipCaps {
    /// The `generalFlags` of the first General set, or `0` (the specified default) if there is
    /// none (2.2.2.1.1.1).
    #[must_use]
    pub fn general_flags(&self) -> u32 {
        self.sets
            .iter()
            .find_map(|s| match s {
                CapabilitySet::General { general_flags, .. } => Some(*general_flags),
                CapabilitySet::Unknown { .. } => None,
            })
            .unwrap_or(0)
    }
}

/// One entry of a Short Format Names list (2.2.3.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortFormatName {
    /// `formatId`.
    pub format_id: u32,
    /// `formatName`: the raw 32-octet block (ASCII 8 or UTF-16LE per the list's `ascii` flag, null
    /// terminated and padded; all zero when the format has no name). Not interpreted.
    pub name: [u8; 32],
}

/// One entry of a Long Format Names list (2.2.3.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongFormatName {
    /// `formatId`.
    pub format_id: u32,
    /// `wszFormatName` without its terminating null; empty for an unnamed format.
    pub name: String,
}

/// The `formatListData` of a Format List PDU (2.2.3.1): solely short or solely long names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatList {
    /// Short Format Names.
    Short {
        /// Whether `msgFlags` carried `CB_ASCII_NAMES`.
        ascii: bool,
        /// The entries.
        formats: Vec<ShortFormatName>,
    },
    /// Long Format Names.
    Long(Vec<LongFormatName>),
}

/// A decoded clipboard PDU (the header plus its body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipPdu {
    /// Server Monitor Ready (2.2.2.2).
    MonitorReady,
    /// Clipboard Capabilities (2.2.2.1).
    Capabilities(ClipCaps),
    /// Client Temporary Directory (2.2.2.3): the directory without padding.
    TempDirectory(String),
    /// Format List (2.2.3.1).
    FormatList(FormatList),
    /// Format List Response (2.2.3.2).
    FormatListResponse(ResponseStatus),
    /// Format Data Request (2.2.5.1).
    FormatDataRequest {
        /// `requestedFormatId`.
        format_id: u32,
    },
    /// Format Data Response (2.2.5.2).
    FormatDataResponse {
        /// The status flag.
        status: ResponseStatus,
        /// `requestedFormatData`, opaque and untrusted.
        data: Vec<u8>,
    },
    /// A message type not decoded here; see the module documentation.
    Opaque {
        /// `msgType`.
        msg_type: u16,
        /// `msgFlags`.
        flags: u16,
        /// The body after the header.
        data: Vec<u8>,
    },
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn zero_flags(flags: u16, what: &'static str) -> Result<(), Error> {
    if flags == 0 {
        Ok(())
    } else {
        Err(Error::Invalid(what))
    }
}

/// Decode UTF-16LE up to the first null unit; the null must be present. Returns the string and
/// the number of octets consumed including the terminator.
fn utf16_cstr(b: &[u8]) -> Result<(String, usize), Error> {
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        if i + 2 > b.len() {
            return Err(Error::Invalid("clipboard string without terminator"));
        }
        let u = u16_at(b, i);
        i += 2;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Invalid("clipboard string is not UTF-16"))?;
    Ok((s, i))
}

fn put_header(out: &mut Vec<u8>, msg_type: u16, flags: u16, body_len: usize) -> Result<(), Error> {
    let len = u32::try_from(body_len).map_err(|_| Error::TooLong("clipboard PDU"))?;
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

impl ClipCaps {
    fn decode_body(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 4 {
            return Err(Error::Truncated);
        }
        let count = usize::from(u16_at(b, 0));
        let mut at = 4;
        let mut sets = Vec::new();
        for _ in 0..count {
            if b.len() < at + 4 {
                return Err(Error::Truncated);
            }
            let set_type = u16_at(b, at);
            let len = usize::from(u16_at(b, at + 2));
            if len < 4 {
                return Err(Error::Invalid("lengthCapability"));
            }
            if b.len() < at + len {
                return Err(Error::Truncated);
            }
            let data = &b[at + 4..at + len];
            sets.push(if set_type == CB_CAPSTYPE_GENERAL {
                if data.len() != 8 {
                    return Err(Error::Invalid("general capability length"));
                }
                CapabilitySet::General {
                    version: u32_at(data, 0),
                    general_flags: u32_at(data, 4),
                }
            } else {
                CapabilitySet::Unknown {
                    set_type,
                    data: data.to_vec(),
                }
            });
            at += len;
        }
        if at != b.len() {
            return Err(Error::Invalid("clipboard capabilities dataLen"));
        }
        Ok(Self { sets })
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let count =
            u16::try_from(self.sets.len()).map_err(|_| Error::TooLong("capability set count"))?;
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        for set in &self.sets {
            match set {
                CapabilitySet::General {
                    version,
                    general_flags,
                } => {
                    out.extend_from_slice(&CB_CAPSTYPE_GENERAL.to_le_bytes());
                    out.extend_from_slice(&12u16.to_le_bytes());
                    out.extend_from_slice(&version.to_le_bytes());
                    out.extend_from_slice(&general_flags.to_le_bytes());
                }
                CapabilitySet::Unknown { set_type, data } => {
                    let len = u16::try_from(data.len() + 4)
                        .map_err(|_| Error::TooLong("capability set"))?;
                    out.extend_from_slice(&set_type.to_le_bytes());
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(data);
                }
            }
        }
        Ok(())
    }
}

impl FormatList {
    fn decode_body(flags: u16, b: &[u8], long_names: bool) -> Result<Self, Error> {
        if flags & !CB_ASCII_NAMES != 0 {
            return Err(Error::Invalid("format list msgFlags"));
        }
        if long_names {
            if flags != 0 {
                return Err(Error::Invalid("CB_ASCII_NAMES with long format names"));
            }
            let mut at = 0;
            let mut out = Vec::new();
            while at < b.len() {
                if b.len() < at + 4 {
                    return Err(Error::Truncated);
                }
                let format_id = u32_at(b, at);
                let (name, used) = utf16_cstr(&b[at + 4..])?;
                at += 4 + used;
                out.push(LongFormatName { format_id, name });
            }
            Ok(Self::Long(out))
        } else {
            if b.len() % SHORT_FORMAT_NAME_LEN != 0 {
                return Err(Error::Invalid("short format names length"));
            }
            let formats = b
                .chunks_exact(SHORT_FORMAT_NAME_LEN)
                .map(|c| {
                    let mut name = [0u8; 32];
                    name.copy_from_slice(&c[4..]);
                    ShortFormatName {
                        format_id: u32_at(c, 0),
                        name,
                    }
                })
                .collect();
            Ok(Self::Short {
                ascii: flags & CB_ASCII_NAMES != 0,
                formats,
            })
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            Self::Short { formats, .. } => {
                for f in formats {
                    out.extend_from_slice(&f.format_id.to_le_bytes());
                    out.extend_from_slice(&f.name);
                }
            }
            Self::Long(formats) => {
                for f in formats {
                    out.extend_from_slice(&f.format_id.to_le_bytes());
                    for u in f.name.encode_utf16() {
                        out.extend_from_slice(&u.to_le_bytes());
                    }
                    out.extend_from_slice(&[0, 0]);
                }
            }
        }
    }
}

impl ClipPdu {
    /// Decode one clipboard PDU. `long_names` is whether both endpoints negotiated
    /// `CB_USE_LONG_FORMAT_NAMES`; it selects how a Format List body is read and is ignored for
    /// every other PDU. The buffer must hold the header and exactly `dataLen` further octets.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the buffer is shorter than the header or than `dataLen` says;
    /// [`Error::Invalid`] if `dataLen` is shorter than the buffer, a body is inconsistent with
    /// its own lengths, or flags the specification fixes are wrong.
    pub fn decode(buf: &[u8], long_names: bool) -> Result<Self, Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let msg_type = u16_at(buf, 0);
        let flags = u16_at(buf, 2);
        let data_len = u32_at(buf, 4) as usize;
        let body = &buf[HEADER_LEN..];
        if body.len() < data_len {
            return Err(Error::Truncated);
        }
        if body.len() > data_len {
            return Err(Error::Invalid("clipboard dataLen"));
        }
        match msg_type {
            CB_MONITOR_READY => {
                zero_flags(flags, "Monitor Ready msgFlags")?;
                if !body.is_empty() {
                    return Err(Error::Invalid("Monitor Ready dataLen"));
                }
                Ok(Self::MonitorReady)
            }
            CB_CLIP_CAPS => {
                zero_flags(flags, "Capabilities msgFlags")?;
                Ok(Self::Capabilities(ClipCaps::decode_body(body)?))
            }
            CB_TEMP_DIRECTORY => {
                zero_flags(flags, "Temporary Directory msgFlags")?;
                if body.len() != TEMP_DIR_LEN {
                    return Err(Error::Invalid("Temporary Directory dataLen"));
                }
                // The tail after the terminator SHOULD be null; it is not checked or kept.
                Ok(Self::TempDirectory(utf16_cstr(body)?.0))
            }
            CB_FORMAT_LIST => Ok(Self::FormatList(FormatList::decode_body(
                flags, body, long_names,
            )?)),
            CB_FORMAT_LIST_RESPONSE => {
                if !body.is_empty() {
                    return Err(Error::Invalid("Format List Response dataLen"));
                }
                Ok(Self::FormatListResponse(ResponseStatus::from_flags(flags)?))
            }
            CB_FORMAT_DATA_REQUEST => {
                zero_flags(flags, "Format Data Request msgFlags")?;
                if body.len() != 4 {
                    return Err(Error::Invalid("Format Data Request dataLen"));
                }
                Ok(Self::FormatDataRequest {
                    format_id: u32_at(body, 0),
                })
            }
            CB_FORMAT_DATA_RESPONSE => Ok(Self::FormatDataResponse {
                status: ResponseStatus::from_flags(flags)?,
                data: body.to_vec(),
            }),
            _ => Ok(Self::Opaque {
                msg_type,
                flags,
                data: body.to_vec(),
            }),
        }
    }

    /// Encode the PDU, header included.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if a length does not fit its field, or a Temporary Directory does not
    /// fit 259 UTF-16 units plus the terminator.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        let (msg_type, flags) = match self {
            Self::MonitorReady => (CB_MONITOR_READY, 0),
            Self::Capabilities(c) => {
                c.encode_body(&mut body)?;
                (CB_CLIP_CAPS, 0)
            }
            Self::TempDirectory(dir) => {
                for u in dir.encode_utf16() {
                    body.extend_from_slice(&u.to_le_bytes());
                }
                if body.len() + 2 > TEMP_DIR_LEN {
                    return Err(Error::TooLong("temporary directory"));
                }
                body.resize(TEMP_DIR_LEN, 0);
                (CB_TEMP_DIRECTORY, 0)
            }
            Self::FormatList(list) => {
                list.encode_body(&mut body);
                let flags = match list {
                    FormatList::Short { ascii: true, .. } => CB_ASCII_NAMES,
                    _ => 0,
                };
                (CB_FORMAT_LIST, flags)
            }
            Self::FormatListResponse(status) => (CB_FORMAT_LIST_RESPONSE, status.flags()),
            Self::FormatDataRequest { format_id } => {
                body.extend_from_slice(&format_id.to_le_bytes());
                (CB_FORMAT_DATA_REQUEST, 0)
            }
            Self::FormatDataResponse { status, data } => {
                body.extend_from_slice(data);
                (CB_FORMAT_DATA_RESPONSE, status.flags())
            }
            Self::Opaque {
                msg_type,
                flags,
                data,
            } => {
                body.extend_from_slice(data);
                (*msg_type, *flags)
            }
        };
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        put_header(&mut out, msg_type, flags, body.len())?;
        out.extend_from_slice(&body);
        Ok(out)
    }
}
