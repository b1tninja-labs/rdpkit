//! Clipboard virtual channel PDUs (MS-RDPECLIP 2.2): the `CLIPRDR_HEADER`, Monitor Ready,
//! Clipboard Capabilities, Temporary Directory, Format List (short and long names), Format List
//! Response, Format Data Request and Format Data Response, plus the Lock and Unlock Clipboard Data
//! PDUs (2.2.4), the File Contents Request and Response PDUs (2.2.5.3, 2.2.5.4) and the packed
//! file list, metafile and palette payloads (2.2.5.2.1 to 2.2.5.2.3).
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
//! File lists are the sharpest case. A [`FileDescriptor`] name is whatever the peer put there: it
//! can be a relative path with separators (3.1.1.2 shows `temp\file1.txt`), contain `..`, a drive
//! letter or a device name. This module decodes it to a [`String`] and **never interprets it as a
//! path**; it rejects only a name with no terminating null or with unpaired UTF-16 surrogates.
//! Sizes, offsets and counts are the peer's claims and are not checked against any real file.
//!
//! # Format list form
//!
//! Whether a Format List PDU carries short or long names is decided by the negotiated
//! `CB_USE_LONG_FORMAT_NAMES` flag (set by both endpoints), not by anything in the PDU, so
//! [`ClipPdu::decode`] takes it as an argument. See `docs/notes/clip.md`.
//!
//! # Unknown and unimplemented message types
//!
//! A `msgType` this module does not decode (any value the specification does not define) is returned as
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
/// `CB_FILECONTENTS_REQUEST` (2.2.5.3).
pub const CB_FILECONTENTS_REQUEST: u16 = 0x0008;
/// `CB_FILECONTENTS_RESPONSE` (2.2.5.4).
pub const CB_FILECONTENTS_RESPONSE: u16 = 0x0009;
/// `CB_LOCK_CLIPDATA` (2.2.4.1).
pub const CB_LOCK_CLIPDATA: u16 = 0x000A;
/// `CB_UNLOCK_CLIPDATA` (2.2.4.2).
pub const CB_UNLOCK_CLIPDATA: u16 = 0x000B;

/// `FILECONTENTS_SIZE` (2.2.5.3).
pub const FILECONTENTS_SIZE: u32 = 0x0000_0001;
/// `FILECONTENTS_RANGE` (2.2.5.3).
pub const FILECONTENTS_RANGE: u32 = 0x0000_0002;

/// `FD_ATTRIBUTES` (2.2.5.2.3.1): `fileAttributes` is valid.
pub const FD_ATTRIBUTES: u32 = 0x0000_0004;
/// `FD_FILESIZE` (2.2.5.2.3.1): the size fields are valid.
pub const FD_FILESIZE: u32 = 0x0000_0040;
/// `FD_WRITESTIME` (2.2.5.2.3.1): `lastWriteTime` is valid.
pub const FD_WRITESTIME: u32 = 0x0000_0020;
/// `FD_SHOWPROGRESSUI` (2.2.5.2.3.1).
pub const FD_SHOWPROGRESSUI: u32 = 0x0000_4000;

/// `FILE_ATTRIBUTE_READONLY` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_HIDDEN` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
/// `FILE_ATTRIBUTE_SYSTEM` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
/// `FILE_ATTRIBUTE_DIRECTORY` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_ATTRIBUTE_ARCHIVE` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
/// `FILE_ATTRIBUTE_NORMAL` (2.2.5.2.3.1).
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

/// Size of one `CLIPRDR_FILEDESCRIPTOR` (2.2.5.2.3.1): 4 + 32 + 4 + 16 + 8 + 4 + 4 + 520.
pub const FILE_DESCRIPTOR_LEN: usize = 592;
/// Size of the `fileName` field of a file descriptor, in octets.
pub const FILE_NAME_LEN: usize = 520;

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
#[derive(Clone, PartialEq, Eq)]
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
    /// Lock Clipboard Data (2.2.4.1).
    LockClipData {
        /// `clipDataId`.
        clip_data_id: u32,
    },
    /// Unlock Clipboard Data (2.2.4.2).
    UnlockClipData {
        /// `clipDataId`.
        clip_data_id: u32,
    },
    /// File Contents Request (2.2.5.3).
    FileContentsRequest(FileContentsRequest),
    /// File Contents Response (2.2.5.4).
    FileContentsResponse {
        /// The status flag.
        status: ResponseStatus,
        /// `streamId`, copied from the request.
        stream_id: u32,
        /// `requestedFileContentsData`, opaque and untrusted. For a size request that succeeded it
        /// is the 8-octet size (see [`file_size_from_response`]); a failed response should be empty
        /// (3.1.5.4.7) but is kept as received.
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

/// The operation of a File Contents Request (2.2.5.3 `dwFlags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileContentsOp {
    /// `FILECONTENTS_SIZE`: ask for the size. On the wire `nPositionLow` and `nPositionHigh` are 0
    /// and `cbRequested` is 8; those are fixed, not stored.
    Size,
    /// `FILECONTENTS_RANGE`: ask for up to `length` octets from `offset`.
    Range {
        /// `nPositionHigh << 32 | nPositionLow`.
        offset: u64,
        /// `cbRequested`: the maximum number of octets.
        length: u32,
    },
}

/// A File Contents Request PDU (2.2.5.3). The header flags are 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileContentsRequest {
    /// `streamId`, echoed by the response.
    pub stream_id: u32,
    /// `lindex`: the index into the file list. Signed on the wire; the peer's claim, not checked.
    pub index: i32,
    /// The operation.
    pub op: FileContentsOp,
    /// `clipDataId`, present only when the request refers to locked File Stream data.
    pub clip_data_id: Option<u32>,
}

/// One `CLIPRDR_FILEDESCRIPTOR` (2.2.5.2.3.1). `reserved1` and `reserved2` are ignored on decode
/// and written as zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDescriptor {
    /// `flags` (`FD_*`): which of the following fields are valid. Not enforced.
    pub flags: u32,
    /// `fileAttributes` (`FILE_ATTRIBUTE_*`).
    pub attributes: u32,
    /// `lastWriteTime`: 100 ns intervals since 1601-01-01.
    pub last_write_time: u64,
    /// `fileSizeHigh << 32 | fileSizeLow`.
    pub size: u64,
    /// `fileName` without the terminator and the padding. **Untrusted and never interpreted as a
    /// path**; see the module documentation.
    pub name: String,
}

/// A packed file list, `CLIPRDR_FILELIST` (2.2.5.2.3): the data of a Format Data Response for the
/// file list format.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileList {
    /// The descriptors, `cItems` of them.
    pub files: Vec<FileDescriptor>,
}

impl FileList {
    /// Decode a packed file list. `data` must be exactly `4 + 592 * cItems` octets, and `cItems` is
    /// checked against the data before anything is allocated.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the data is shorter than `cItems` claims; [`Error::Invalid`] if it
    /// is longer, or a name has no terminating null or is not UTF-16.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() < 4 {
            return Err(Error::Truncated);
        }
        let count = usize::try_from(u32_at(data, 0)).map_err(|_| Error::TooLong("cItems"))?;
        let need = count
            .checked_mul(FILE_DESCRIPTOR_LEN)
            .and_then(|n| n.checked_add(4))
            .ok_or(Error::TooLong("cItems"))?;
        if data.len() < need {
            return Err(Error::Truncated);
        }
        if data.len() > need {
            return Err(Error::Invalid("file list length"));
        }
        let mut files = Vec::with_capacity(count);
        for d in data[4..].chunks_exact(FILE_DESCRIPTOR_LEN) {
            files.push(FileDescriptor::decode(d)?);
        }
        Ok(Self { files })
    }

    /// Encode the packed file list.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the count does not fit `cItems` or a name is too long;
    /// [`Error::Invalid`] if a name contains a null.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let count = u32::try_from(self.files.len()).map_err(|_| Error::TooLong("cItems"))?;
        let mut out = Vec::with_capacity(4 + self.files.len() * FILE_DESCRIPTOR_LEN);
        out.extend_from_slice(&count.to_le_bytes());
        for f in &self.files {
            f.encode(&mut out)?;
        }
        Ok(out)
    }
}

impl FileDescriptor {
    /// `d` is exactly one descriptor.
    fn decode(d: &[u8]) -> Result<Self, Error> {
        // flags 0, reserved1 4..36, attributes 36, reserved2 40..56, lastWriteTime 56,
        // fileSizeHigh 64, fileSizeLow 68, fileName 72.
        let size_high = u64::from(u32_at(d, 64));
        let size_low = u64::from(u32_at(d, 68));
        let last_write_time = u64::from(u32_at(d, 56)) | (u64::from(u32_at(d, 60)) << 32);
        let (name, _) = utf16_cstr(&d[72..72 + FILE_NAME_LEN])?;
        Ok(Self {
            flags: u32_at(d, 0),
            attributes: u32_at(d, 36),
            last_write_time,
            size: (size_high << 32) | size_low,
            name,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.name.contains('\0') {
            return Err(Error::Invalid("file name contains a null"));
        }
        let units: Vec<u16> = self.name.encode_utf16().collect();
        if (units.len() + 1) * 2 > FILE_NAME_LEN {
            return Err(Error::TooLong("file name"));
        }
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&[0; 32]);
        out.extend_from_slice(&self.attributes.to_le_bytes());
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&self.last_write_time.to_le_bytes());
        // fileSizeHigh first, then fileSizeLow (2.2.5.2.3.1).
        let size = self.size.to_le_bytes();
        out.extend_from_slice(&size[4..]);
        out.extend_from_slice(&size[..4]);
        let start = out.len();
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.resize(start + FILE_NAME_LEN, 0);
        Ok(())
    }
}

/// Read the size carried by a successful File Contents Response to a `FILECONTENTS_SIZE` request
/// (2.2.5.4, 3.1.5.4.8): exactly one little-endian 64-bit unsigned integer. Which response answers
/// a size request is the caller's state (`streamId`), not something the PDU says.
///
/// # Errors
///
/// [`Error::Invalid`] if `data` is not exactly 8 octets.
pub fn file_size_from_response(data: &[u8]) -> Result<u64, Error> {
    let b: [u8; 8] = data
        .try_into()
        .map_err(|_| Error::Invalid("file size response length"))?;
    Ok(u64::from_le_bytes(b))
}

/// A packed metafile payload, `CLIPRDR_MFPICT` (2.2.5.2.1). The metafile bytes (MS-WMF) are not
/// interpreted and are untrusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedMetafile {
    /// `mappingMode` (`MM_*`, 1 to 8 are defined); kept as received.
    pub mapping_mode: u32,
    /// `xExt`. Declared unsigned, but the text describes negative values for an isotropic aspect
    /// ratio; the raw 32 bits are kept.
    pub x_ext: u32,
    /// `yExt`, as `x_ext`.
    pub y_ext: u32,
    /// `metaFileData`.
    pub data: Vec<u8>,
}

impl PackedMetafile {
    /// Decode a packed metafile payload.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if shorter than the 12 octet fixed part.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 12 {
            return Err(Error::Truncated);
        }
        Ok(Self {
            mapping_mode: u32_at(b, 0),
            x_ext: u32_at(b, 4),
            y_ext: u32_at(b, 8),
            data: b[12..].to_vec(),
        })
    }

    /// Encode the payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.data.len());
        out.extend_from_slice(&self.mapping_mode.to_le_bytes());
        out.extend_from_slice(&self.x_ext.to_le_bytes());
        out.extend_from_slice(&self.y_ext.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

/// One `PALETTEENTRY` (2.2.5.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaletteEntry {
    /// `red`.
    pub red: u8,
    /// `green`.
    pub green: u8,
    /// `blue`.
    pub blue: u8,
    /// `extra`: application specific.
    pub extra: u8,
}

/// Decode a packed palette payload, `CLIPRDR_PALETTE` (2.2.5.2.2): a bare array of 4-octet entries.
///
/// # Errors
///
/// [`Error::Invalid`] if the length is not a multiple of 4.
pub fn decode_palette(b: &[u8]) -> Result<Vec<PaletteEntry>, Error> {
    if b.len() % 4 != 0 {
        return Err(Error::Invalid("palette length"));
    }
    Ok(b.chunks_exact(4)
        .map(|c| PaletteEntry {
            red: c[0],
            green: c[1],
            blue: c[2],
            extra: c[3],
        })
        .collect())
}

/// Encode a palette payload.
#[must_use]
pub fn encode_palette(entries: &[PaletteEntry]) -> Vec<u8> {
    entries
        .iter()
        .flat_map(|e| [e.red, e.green, e.blue, e.extra])
        .collect()
}

impl ClipCaps {
    /// `CB_STREAM_FILECLIP_ENABLED` is set: File Contents PDUs are supported (2.2.2.1.1.1).
    #[must_use]
    pub fn stream_fileclip_enabled(&self) -> bool {
        self.general_flags() & CB_STREAM_FILECLIP_ENABLED != 0
    }

    /// `CB_CAN_LOCK_CLIPDATA` is set: Lock and Unlock PDUs are supported (2.2.2.1.1.1).
    #[must_use]
    pub fn can_lock_clipdata(&self) -> bool {
        self.general_flags() & CB_CAN_LOCK_CLIPDATA != 0
    }

    /// `CB_FILECLIP_NO_FILE_PATHS` is set: file descriptions must not carry the source path.
    #[must_use]
    pub fn no_file_paths(&self) -> bool {
        self.general_flags() & CB_FILECLIP_NO_FILE_PATHS != 0
    }

    /// `CB_HUGE_FILE_SUPPORT_ENABLED` is set: files over 4 GiB - 1 are supported (2.2.2.1.1.1),
    /// and range requests at offsets of 2^31 or more are not discouraged (2.2.5.3).
    #[must_use]
    pub fn huge_file_support(&self) -> bool {
        self.general_flags() & CB_HUGE_FILE_SUPPORT_ENABLED != 0
    }

    /// Whether `pdu` may be sent to a peer that advertised these capabilities (1.7: PDUs the peer
    /// cannot process are not sent). Lock and Unlock need `CB_CAN_LOCK_CLIPDATA`; File Contents
    /// PDUs need `CB_STREAM_FILECLIP_ENABLED`; a File Contents range request whose offset is 2^31
    /// or more also needs `CB_HUGE_FILE_SUPPORT_ENABLED` (a SHOULD in 2.2.5.3, applied here as a
    /// refusal; a request carrying `clipDataId` needs no extra flag because the text does not say
    /// so). Every other PDU is allowed. Receiving is not gated: decode never consults this.
    #[must_use]
    pub fn allows(&self, pdu: &ClipPdu) -> bool {
        match pdu {
            ClipPdu::LockClipData { .. } | ClipPdu::UnlockClipData { .. } => {
                self.can_lock_clipdata()
            }
            ClipPdu::FileContentsRequest(FileContentsRequest {
                op: FileContentsOp::Range { offset, .. },
                ..
            }) => {
                self.stream_fileclip_enabled()
                    && (*offset < 0x8000_0000 || self.huge_file_support())
            }
            ClipPdu::FileContentsRequest(_) | ClipPdu::FileContentsResponse { .. } => {
                self.stream_fileclip_enabled()
            }
            _ => true,
        }
    }
}

impl FileContentsRequest {
    fn decode_body(flags: u16, b: &[u8]) -> Result<Self, Error> {
        zero_flags(flags, "File Contents Request msgFlags")?;
        if b.len() != 24 && b.len() != 28 {
            return Err(Error::Invalid("File Contents Request dataLen"));
        }
        let dw_flags = u32_at(b, 8);
        let pos_low = u32_at(b, 12);
        let pos_high = u32_at(b, 16);
        let cb = u32_at(b, 20);
        let op = match dw_flags {
            FILECONTENTS_SIZE => {
                if pos_low != 0 || pos_high != 0 || cb != 8 {
                    return Err(Error::Invalid("FILECONTENTS_SIZE request fields"));
                }
                FileContentsOp::Size
            }
            FILECONTENTS_RANGE => FileContentsOp::Range {
                offset: (u64::from(pos_high) << 32) | u64::from(pos_low),
                length: cb,
            },
            _ => return Err(Error::Invalid("File Contents Request dwFlags")),
        };
        Ok(Self {
            stream_id: u32_at(b, 0),
            index: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            op,
            clip_data_id: (b.len() == 28).then(|| u32_at(b, 24)),
        })
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        let (dw_flags, offset, cb) = match self.op {
            FileContentsOp::Size => (FILECONTENTS_SIZE, 0, 8),
            FileContentsOp::Range { offset, length } => (FILECONTENTS_RANGE, offset, length),
        };
        out.extend_from_slice(&dw_flags.to_le_bytes());
        // nPositionLow first, then nPositionHigh (2.2.5.3).
        let pos = offset.to_le_bytes();
        out.extend_from_slice(&pos[..4]);
        out.extend_from_slice(&pos[4..]);
        out.extend_from_slice(&cb.to_le_bytes());
        if let Some(id) = self.clip_data_id {
            out.extend_from_slice(&id.to_le_bytes());
        }
    }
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

/// The number of octets Windows Server 2003 to 2012 R2 append to a clipboard PDU without counting them
/// in `dataLen` (MS-RDPECLIP section 6, footnote 1).
pub const TRAILING_OCTETS: usize = 4;

impl ClipPdu {
    /// Decode one clipboard PDU. `long_names` is whether both endpoints negotiated
    /// `CB_USE_LONG_FORMAT_NAMES`; it selects how a Format List body is read and is ignored for
    /// every other PDU. The buffer must hold the header and `dataLen` further octets, optionally
    /// followed by the four uncounted octets that some Windows peers append
    /// ([`TRAILING_OCTETS`]; MS-RDPECLIP section 6, footnote 1). Those are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the buffer is shorter than the header or than `dataLen` says;
    /// [`Error::Invalid`] if the buffer holds anything beyond `dataLen` other than exactly those
    /// four octets, a body is inconsistent with its own lengths, or flags the specification fixes
    /// are wrong.
    pub fn decode(buf: &[u8], long_names: bool) -> Result<Self, Error> {
        Self::decode_counted(buf, long_names).map(|(pdu, _)| pdu)
    }

    /// [`ClipPdu::decode`], also reporting how many trailing octets were ignored: 0, or 4 for a
    /// peer that appends them (MS-RDPECLIP section 6, footnote 1).
    ///
    /// # Errors
    ///
    /// As [`ClipPdu::decode`].
    pub fn decode_counted(buf: &[u8], long_names: bool) -> Result<(Self, usize), Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let data_len = u32_at(buf, 4) as usize;
        let body = &buf[HEADER_LEN..];
        if body.len() < data_len {
            return Err(Error::Truncated);
        }
        let ignored = body.len() - data_len;
        if ignored != 0 && ignored != TRAILING_OCTETS {
            return Err(Error::Invalid("clipboard dataLen"));
        }
        let pdu = Self::decode_exact(&buf[..HEADER_LEN + data_len], long_names)?;
        Ok((pdu, ignored))
    }

    fn decode_exact(buf: &[u8], long_names: bool) -> Result<Self, Error> {
        let msg_type = u16_at(buf, 0);
        let flags = u16_at(buf, 2);
        let body = &buf[HEADER_LEN..];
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
            CB_LOCK_CLIPDATA | CB_UNLOCK_CLIPDATA => {
                zero_flags(flags, "Lock/Unlock msgFlags")?;
                if body.len() != 4 {
                    return Err(Error::Invalid("Lock/Unlock dataLen"));
                }
                let clip_data_id = u32_at(body, 0);
                Ok(if msg_type == CB_LOCK_CLIPDATA {
                    Self::LockClipData { clip_data_id }
                } else {
                    Self::UnlockClipData { clip_data_id }
                })
            }
            CB_FILECONTENTS_REQUEST => Ok(Self::FileContentsRequest(
                FileContentsRequest::decode_body(flags, body)?,
            )),
            CB_FILECONTENTS_RESPONSE => {
                if body.len() < 4 {
                    return Err(Error::Truncated);
                }
                Ok(Self::FileContentsResponse {
                    status: ResponseStatus::from_flags(flags)?,
                    stream_id: u32_at(body, 0),
                    data: body[4..].to_vec(),
                })
            }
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
    /// fit 259 UTF-16 units plus the terminator; [`Error::Invalid`] if the Temporary Directory
    /// contains a NUL, which would end the string early.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        let (msg_type, flags) = match self {
            Self::MonitorReady => (CB_MONITOR_READY, 0),
            Self::Capabilities(c) => {
                c.encode_body(&mut body)?;
                (CB_CLIP_CAPS, 0)
            }
            Self::TempDirectory(dir) => {
                if dir.contains('\0') {
                    return Err(Error::Invalid("temporary directory NUL"));
                }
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
            Self::LockClipData { clip_data_id } => {
                body.extend_from_slice(&clip_data_id.to_le_bytes());
                (CB_LOCK_CLIPDATA, 0)
            }
            Self::UnlockClipData { clip_data_id } => {
                body.extend_from_slice(&clip_data_id.to_le_bytes());
                (CB_UNLOCK_CLIPDATA, 0)
            }
            Self::FileContentsRequest(r) => {
                r.encode_body(&mut body);
                (CB_FILECONTENTS_REQUEST, 0)
            }
            Self::FileContentsResponse {
                status,
                stream_id,
                data,
            } => {
                body.extend_from_slice(&stream_id.to_le_bytes());
                body.extend_from_slice(data);
                (CB_FILECONTENTS_RESPONSE, status.flags())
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

/// `Debug` shows the structure and the length of any payload, never its octets: format data, file
/// contents and unknown bodies are clipboard content.
impl core::fmt::Debug for ClipPdu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MonitorReady => f.write_str("MonitorReady"),
            Self::Capabilities(c) => f.debug_tuple("Capabilities").field(c).finish(),
            Self::TempDirectory(d) => f.debug_tuple("TempDirectory").field(d).finish(),
            Self::FormatList(l) => f.debug_tuple("FormatList").field(l).finish(),
            Self::FormatListResponse(s) => f.debug_tuple("FormatListResponse").field(s).finish(),
            Self::FormatDataRequest { format_id } => f
                .debug_struct("FormatDataRequest")
                .field("format_id", format_id)
                .finish(),
            Self::FormatDataResponse { status, data } => f
                .debug_struct("FormatDataResponse")
                .field("status", status)
                .field("data_len", &data.len())
                .finish(),
            Self::LockClipData { clip_data_id } => f
                .debug_struct("LockClipData")
                .field("clip_data_id", clip_data_id)
                .finish(),
            Self::UnlockClipData { clip_data_id } => f
                .debug_struct("UnlockClipData")
                .field("clip_data_id", clip_data_id)
                .finish(),
            Self::FileContentsRequest(r) => f.debug_tuple("FileContentsRequest").field(r).finish(),
            Self::FileContentsResponse {
                status,
                stream_id,
                data,
            } => f
                .debug_struct("FileContentsResponse")
                .field("status", status)
                .field("stream_id", stream_id)
                .field("data_len", &data.len())
                .finish(),
            Self::Opaque {
                msg_type,
                flags,
                data,
            } => f
                .debug_struct("Opaque")
                .field("msg_type", msg_type)
                .field("flags", flags)
                .field("data_len", &data.len())
                .finish(),
        }
    }
}
