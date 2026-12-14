//! Device redirection, the `RDPDR` static channel (MS-RDPEFS), with the printer-channel PDUs of
//! MS-RDPEPC that share its header, and a sans-I/O client for drive redirection.
//!
//! Two layers:
//!
//! * **PDUs** ([`Pdu`] and the types it holds): the shared header (2.2.1.1), the initialization
//!   messages (2.2.2), the device announce and remove lists (2.2.1.3, 2.2.3.1, 2.2.3.2), the device
//!   I/O request (2.2.1.4, 2.2.3.3) and completion (2.2.1.5, 2.2.3.4) with every major function
//!   MS-RDPEFS names, the file and file-system information classes MS-RDPEFS lists from MS-FSCC
//!   (module-level types such as [`FileBasicInformation`] and [`DirectoryEntry`]), and the printer
//!   cache and XPS PDUs of MS-RDPEPC 2.2.2.2 to 2.2.2.6. All integers are little-endian. A
//!   completion's body is not self-describing (it depends on the request it answers), so
//!   [`Pdu::decode`] returns [`RawIoCompletion`] and [`IoCompletion::decode`] takes a
//!   [`CompletionKind`].
//! * **The client** ([`Session`]): announces caller-described drives ([`DriveSpec`]) and answers
//!   the server's I/O requests by calling a caller-supplied [`DriveBackend`]. The crate performs no
//!   file I/O: the trait is how the caller serves files.
//!
//! # What the client enforces
//!
//! * The initialization order of 3.1.3 and 3.2.5.1: Server Announce, then the Client Announce Reply
//!   and Client Name, then (once the Server Core Capability Request and the Server Client ID
//!   Confirm have both arrived, and the User Logged On if this end advertised it) the Core
//!   Capability Response and the device announcement. A repeated Server Announce resets
//!   everything (3.2.5.1.2): outstanding requests are cancelled, open files released.
//! * **Path traversal refusal.** A create path is parsed into a [`DrivePath`]: `.` and `..`
//!   components, `/`, `:` (drive letters and alternate streams) and embedded NULs are refused with
//!   `STATUS_OBJECT_NAME_INVALID`, and the reserved device names of 3.2.5.2.3 with
//!   `STATUS_ACCESS_DENIED`, before the backend sees the request. The backend never receives a raw
//!   path.
//! * **Bounds** from [`Policy`]: the PDU size, open files, outstanding (pending) requests, read
//!   size, path length and drives. A request over a bound is answered with a failure status, or is
//!   an [`Err`] when no answer is possible.
//! * **Read-only drives** ([`DriveSpec::read_only`]) refuse every request that could change the
//!   backend.
//! * [`Err`], never a panic, for hostile input; the state is unchanged on error.
//!
//! # Untrusted data
//!
//! Write data, read data and control buffers are the peer's or the backend's. `Debug` of the
//! request and completion bodies prints lengths only. Errors carry static text and numeric ids.
//!
//! See `docs/notes/rdpdr.md` for what was read, which transitions the text states and which are
//! this crate's choice.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use crate::Error;
use crate::channel;

pub use fsctl::{AllocatedRange, FileObjectIdBuffer, FsctlReply, FsctlRequest};
pub use notify::{FileAction, FileNotifyInformation};

/// The static virtual channel name (2.1).
pub const CHANNEL_NAME: &str = "RDPDR";

/// Wire constants. The names are the specification's own.
#[allow(missing_docs)]
pub mod code {
    // 2.2.1.1 Component and PacketId.
    pub const RDPDR_CTYP_CORE: u16 = 0x4472;
    pub const RDPDR_CTYP_PRN: u16 = 0x5052;
    pub const PAKID_CORE_SERVER_ANNOUNCE: u16 = 0x496E;
    pub const PAKID_CORE_CLIENTID_CONFIRM: u16 = 0x4343;
    pub const PAKID_CORE_CLIENT_NAME: u16 = 0x434E;
    pub const PAKID_CORE_DEVICELIST_ANNOUNCE: u16 = 0x4441;
    pub const PAKID_CORE_DEVICE_REPLY: u16 = 0x6472;
    pub const PAKID_CORE_DEVICE_IOREQUEST: u16 = 0x4952;
    pub const PAKID_CORE_DEVICE_IOCOMPLETION: u16 = 0x4943;
    pub const PAKID_CORE_SERVER_CAPABILITY: u16 = 0x5350;
    pub const PAKID_CORE_CLIENT_CAPABILITY: u16 = 0x4350;
    pub const PAKID_CORE_DEVICELIST_REMOVE: u16 = 0x444D;
    pub const PAKID_PRN_CACHE_DATA: u16 = 0x5043;
    pub const PAKID_CORE_USER_LOGGEDON: u16 = 0x554C;
    pub const PAKID_PRN_USING_XPS: u16 = 0x5543;

    // 2.2.1.2 capability types and versions.
    pub const CAP_GENERAL_TYPE: u16 = 0x0001;
    pub const CAP_PRINTER_TYPE: u16 = 0x0002;
    pub const CAP_PORT_TYPE: u16 = 0x0003;
    pub const CAP_DRIVE_TYPE: u16 = 0x0004;
    pub const CAP_SMARTCARD_TYPE: u16 = 0x0005;
    pub const GENERAL_CAPABILITY_VERSION_01: u32 = 1;
    pub const GENERAL_CAPABILITY_VERSION_02: u32 = 2;
    pub const PRINT_CAPABILITY_VERSION_01: u32 = 1;
    pub const PORT_CAPABILITY_VERSION_01: u32 = 1;
    pub const DRIVE_CAPABILITY_VERSION_01: u32 = 1;
    pub const DRIVE_CAPABILITY_VERSION_02: u32 = 2;
    pub const SMARTCARD_CAPABILITY_VERSION_01: u32 = 1;

    // 2.2.2.7.1 general capability set.
    pub const RDPDR_IRP_MJ_CREATE: u32 = 0x0000_0001;
    pub const RDPDR_IRP_MJ_CLEANUP: u32 = 0x0000_0002;
    pub const RDPDR_IRP_MJ_CLOSE: u32 = 0x0000_0004;
    pub const RDPDR_IRP_MJ_READ: u32 = 0x0000_0008;
    pub const RDPDR_IRP_MJ_WRITE: u32 = 0x0000_0010;
    pub const RDPDR_IRP_MJ_FLUSH_BUFFERS: u32 = 0x0000_0020;
    pub const RDPDR_IRP_MJ_SHUTDOWN: u32 = 0x0000_0040;
    pub const RDPDR_IRP_MJ_DEVICE_CONTROL: u32 = 0x0000_0080;
    pub const RDPDR_IRP_MJ_QUERY_VOLUME_INFORMATION: u32 = 0x0000_0100;
    pub const RDPDR_IRP_MJ_SET_VOLUME_INFORMATION: u32 = 0x0000_0200;
    pub const RDPDR_IRP_MJ_QUERY_INFORMATION: u32 = 0x0000_0400;
    pub const RDPDR_IRP_MJ_SET_INFORMATION: u32 = 0x0000_0800;
    pub const RDPDR_IRP_MJ_DIRECTORY_CONTROL: u32 = 0x0000_1000;
    pub const RDPDR_IRP_MJ_LOCK_CONTROL: u32 = 0x0000_2000;
    pub const RDPDR_IRP_MJ_QUERY_SECURITY: u32 = 0x0000_4000;
    pub const RDPDR_IRP_MJ_SET_SECURITY: u32 = 0x0000_8000;
    /// The "unused, always set" bits (0x3FFF); the two security bits are not included.
    pub const IO_CODE1_CORE: u32 = 0x0000_3FFF;
    pub const RDPDR_DEVICE_REMOVE_PDUS: u32 = 0x0000_0001;
    pub const RDPDR_CLIENT_DISPLAY_NAME_PDU: u32 = 0x0000_0002;
    pub const RDPDR_USER_LOGGEDON_PDU: u32 = 0x0000_0004;
    pub const ENABLE_ASYNCIO: u32 = 0x0000_0001;

    // 2.2.1.3 device types.
    pub const RDPDR_DTYP_SERIAL: u32 = 0x0000_0001;
    pub const RDPDR_DTYP_PARALLEL: u32 = 0x0000_0002;
    pub const RDPDR_DTYP_PRINT: u32 = 0x0000_0004;
    pub const RDPDR_DTYP_FILESYSTEM: u32 = 0x0000_0008;
    pub const RDPDR_DTYP_SMARTCARD: u32 = 0x0000_0020;

    // 2.2.1.4 major and minor functions.
    pub const IRP_MJ_CREATE: u32 = 0x0000_0000;
    pub const IRP_MJ_CLOSE: u32 = 0x0000_0002;
    pub const IRP_MJ_READ: u32 = 0x0000_0003;
    pub const IRP_MJ_WRITE: u32 = 0x0000_0004;
    pub const IRP_MJ_DEVICE_CONTROL: u32 = 0x0000_000E;
    pub const IRP_MJ_QUERY_VOLUME_INFORMATION: u32 = 0x0000_000A;
    pub const IRP_MJ_SET_VOLUME_INFORMATION: u32 = 0x0000_000B;
    pub const IRP_MJ_QUERY_INFORMATION: u32 = 0x0000_0005;
    pub const IRP_MJ_SET_INFORMATION: u32 = 0x0000_0006;
    pub const IRP_MJ_DIRECTORY_CONTROL: u32 = 0x0000_000C;
    pub const IRP_MJ_LOCK_CONTROL: u32 = 0x0000_0011;
    pub const IRP_MN_QUERY_DIRECTORY: u32 = 0x0000_0001;
    pub const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u32 = 0x0000_0002;

    // 2.2.2.3 and 2.2.2.6 minor versions.
    pub const VERSION_MINOR_2: u16 = 0x0002;
    pub const VERSION_MINOR_5: u16 = 0x0005;
    pub const VERSION_MINOR_10: u16 = 0x000A;
    pub const VERSION_MINOR_12: u16 = 0x000C;
    pub const VERSION_MINOR_13: u16 = 0x000D;

    // MS-SMB2 2.2.13: CreateDisposition and the CreateOptions bits this crate reads.
    pub const FILE_SUPERSEDE: u32 = 0;
    pub const FILE_OPEN: u32 = 1;
    pub const FILE_CREATE: u32 = 2;
    pub const FILE_OPEN_IF: u32 = 3;
    pub const FILE_OVERWRITE: u32 = 4;
    pub const FILE_OVERWRITE_IF: u32 = 5;
    pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

    // 2.2.1.5.1 Information values.
    pub const FILE_SUPERSEDED: u8 = 0;
    pub const FILE_OPENED: u8 = 1;
    pub const FILE_OVERWRITTEN: u8 = 3;

    // MS-SMB2 2.2.13.1.1: the access bits that change a file, directory or its metadata.
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub const FILE_WRITE_EA: u32 = 0x0000_0010;
    pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    pub const DELETE: u32 = 0x0001_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// Every access bit above: a request carrying any of them can change the target.
    pub const WRITE_INTENT_MASK: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE;

    // 2.2.3.3.6 to 2.2.3.3.10: information classes (MS-FSCC 2.4 and 2.5).
    pub const FILE_FS_VOLUME_INFORMATION: u32 = 0x01;
    pub const FILE_FS_LABEL_INFORMATION: u32 = 0x02;
    pub const FILE_FS_SIZE_INFORMATION: u32 = 0x03;
    pub const FILE_FS_DEVICE_INFORMATION: u32 = 0x04;
    pub const FILE_FS_ATTRIBUTE_INFORMATION: u32 = 0x05;
    pub const FILE_FS_FULL_SIZE_INFORMATION: u32 = 0x07;
    pub const FILE_DIRECTORY_INFORMATION: u32 = 0x01;
    pub const FILE_FULL_DIRECTORY_INFORMATION: u32 = 0x02;
    pub const FILE_BOTH_DIRECTORY_INFORMATION: u32 = 0x03;
    pub const FILE_BASIC_INFORMATION: u32 = 0x04;
    pub const FILE_STANDARD_INFORMATION: u32 = 0x05;
    pub const FILE_RENAME_INFORMATION: u32 = 0x0A;
    pub const FILE_NAMES_INFORMATION: u32 = 0x0C;
    pub const FILE_DISPOSITION_INFORMATION: u32 = 0x0D;
    pub const FILE_ALLOCATION_INFORMATION: u32 = 0x13;
    pub const FILE_END_OF_FILE_INFORMATION: u32 = 0x14;
    pub const FILE_ATTRIBUTE_TAG_INFORMATION: u32 = 0x23;

    // 2.2.3.3.12 lock operations.
    pub const RDP_LOWIO_OP_SHAREDLOCK: u32 = 2;
    pub const RDP_LOWIO_OP_EXCLUSIVELOCK: u32 = 3;
    pub const RDP_LOWIO_OP_UNLOCK: u32 = 4;
    pub const RDP_LOWIO_OP_UNLOCK_MULTIPLE: u32 = 5;

    // MS-RDPEPC 2.2.1.1 printer cache events.
    pub const RDPDR_ADD_PRINTER_EVENT: u32 = 1;
    pub const RDPDR_UPDATE_PRINTER_EVENT: u32 = 2;
    pub const RDPDR_DELETE_PRINTER_EVENT: u32 = 3;
    pub const RDPDR_RENAME_PRINTER_EVENT: u32 = 4;
}

use code::{
    CAP_DRIVE_TYPE, CAP_GENERAL_TYPE, CAP_PORT_TYPE, CAP_PRINTER_TYPE, CAP_SMARTCARD_TYPE,
    RDPDR_CTYP_CORE, RDPDR_CTYP_PRN,
};

/// An NTSTATUS value (MS-ERREF 2.3), as carried in `IoStatus` and `ResultCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NtStatus(pub u32);

#[allow(missing_docs)] // the names are the NTSTATUS names
impl NtStatus {
    pub const SUCCESS: Self = Self(0x0000_0000);
    pub const BUFFER_OVERFLOW: Self = Self(0x8000_0005);
    pub const NO_MORE_FILES: Self = Self(0x8000_0006);
    pub const UNSUCCESSFUL: Self = Self(0xC000_0001);
    pub const INVALID_INFO_CLASS: Self = Self(0xC000_0003);
    pub const INFO_LENGTH_MISMATCH: Self = Self(0xC000_0004);
    pub const INVALID_PARAMETER: Self = Self(0xC000_000D);
    pub const NO_SUCH_FILE: Self = Self(0xC000_000F);
    pub const INVALID_DEVICE_REQUEST: Self = Self(0xC000_0010);
    pub const END_OF_FILE: Self = Self(0xC000_0011);
    pub const ACCESS_DENIED: Self = Self(0xC000_0022);
    pub const BUFFER_TOO_SMALL: Self = Self(0xC000_0023);
    pub const OBJECT_NAME_INVALID: Self = Self(0xC000_0033);
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034);
    pub const OBJECT_NAME_COLLISION: Self = Self(0xC000_0035);
    pub const DISK_FULL: Self = Self(0xC000_007F);
    pub const INSUFFICIENT_RESOURCES: Self = Self(0xC000_009A);
    pub const DEVICE_NOT_READY: Self = Self(0xC000_00A3);
    pub const NOT_SUPPORTED: Self = Self(0xC000_00BB);
    pub const DIRECTORY_NOT_EMPTY: Self = Self(0xC000_0101);
    pub const CANCELLED: Self = Self(0xC000_0120);

    /// Whether the value is `STATUS_SUCCESS`.
    #[must_use]
    pub fn is_success(self) -> bool {
        self == Self::SUCCESS
    }
}

// ---------------------------------------------------------------------------------------------
// Byte helpers.
// ---------------------------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.buf.get(self.at..end).ok_or(Error::Truncated)?;
        self.at = end;
        Ok(s)
    }

    fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.take(n).map(|_| ())
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.at..];
        self.at = self.buf.len();
        s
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

    fn i64(&mut self) -> Result<i64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(i64::from_le_bytes(a))
    }
}

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn p64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn pi64(v: &mut Vec<u8>, x: i64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn pad(v: &mut Vec<u8>, n: usize) {
    v.resize(v.len() + n, 0);
}

fn len32(n: usize, what: &'static str) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::TooLong(what))
}

fn header(v: &mut Vec<u8>, component: u16, packet_id: u16) {
    p16(v, component);
    p16(v, packet_id);
}

/// UTF-16LE octets of `s` followed by a NUL unit.
fn utf16z(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16() {
        p16(&mut v, u);
    }
    p16(&mut v, 0);
    v
}

fn utf16_units(b: &[u8]) -> Result<Vec<u16>, Error> {
    if b.len() % 2 != 0 {
        return Err(Error::Invalid("UTF-16 field of odd length"));
    }
    Ok(b.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect())
}

/// Decode a null-terminated UTF-16LE string: the text before the first NUL unit, which must be the
/// last unit if present.
fn utf16_string(b: &[u8]) -> Result<String, Error> {
    let units = utf16_units(b)?;
    let end = match units.iter().position(|&u| u == 0) {
        Some(i) => {
            if units[i..].iter().any(|&u| u != 0) {
                return Err(Error::Invalid("data after the null terminator"));
            }
            i
        }
        None => units.len(),
    };
    char::decode_utf16(units[..end].iter().copied())
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))
}

/// The text of a request `Path` field (a null-terminated UTF-16LE string).
///
/// # Errors
/// [`Error::Invalid`] for an odd length, an unpaired surrogate or data after the terminator.
pub fn path_string(path: &[u8]) -> Result<String, Error> {
    utf16_string(path)
}

// ---------------------------------------------------------------------------------------------
// Initialization messages.
// ---------------------------------------------------------------------------------------------

/// A version and client id triple: the Server Announce Request (2.2.2.2), the Client Announce Reply
/// (2.2.2.3) and the Server Client ID Confirm (2.2.2.6). The last two share a `PacketId` and a
/// layout; the direction tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionInfo {
    /// `VersionMajor`, 1.
    pub major: u16,
    /// `VersionMinor`.
    pub minor: u16,
    /// `ClientId`.
    pub client_id: u32,
}

impl VersionInfo {
    fn encode_into(self, v: &mut Vec<u8>) {
        p16(v, self.major);
        p16(v, self.minor);
        p32(v, self.client_id);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            major: r.u16()?,
            minor: r.u16()?,
            client_id: r.u32()?,
        })
    }
}

/// The Client Name Request (2.2.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientName {
    /// `UnicodeFlag` bit 0: whether the name is UTF-16 (else ASCII).
    pub unicode: bool,
    /// `CodePage`, which MUST be 0.
    pub code_page: u32,
    /// The computer name, without its terminator.
    pub computer_name: String,
}

impl ClientName {
    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let name = if self.unicode {
            utf16z(&self.computer_name)
        } else {
            if !self.computer_name.is_ascii() {
                return Err(Error::Invalid("ASCII computer name with other characters"));
            }
            let mut b = self.computer_name.as_bytes().to_vec();
            b.push(0);
            b
        };
        p32(v, u32::from(self.unicode));
        p32(v, self.code_page);
        p32(v, len32(name.len(), "computer name")?);
        v.extend_from_slice(&name);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let flag = r.u32()?;
        let code_page = r.u32()?;
        let len = r.u32()? as usize;
        let raw = r.take(len)?;
        let unicode = flag & 1 == 1;
        let computer_name = if unicode {
            utf16_string(raw)?
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if raw[end..].iter().any(|&b| b != 0) {
                return Err(Error::Invalid("data after the null terminator"));
            }
            if !raw[..end].is_ascii() {
                return Err(Error::Invalid("ASCII computer name with other characters"));
            }
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        Ok(Self {
            unicode,
            code_page,
            computer_name,
        })
    }
}

/// The General Capability Set (2.2.2.7.1).
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneralCaps {
    /// 1 or 2; version 1 has no `special_type_device_cap` on the wire.
    pub version: u32,
    pub os_type: u32,
    pub os_version: u32,
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub io_code1: u32,
    pub io_code2: u32,
    pub extended_pdu: u32,
    pub extra_flags1: u32,
    pub extra_flags2: u32,
    /// Present on the wire only for version 2.
    pub special_type_device_cap: u32,
}

/// One capability set (2.2.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySet {
    /// `CAP_GENERAL_TYPE`.
    General(GeneralCaps),
    /// `CAP_PRINTER_TYPE`, with its version.
    Printer(u32),
    /// `CAP_PORT_TYPE`, with its version.
    Port(u32),
    /// `CAP_DRIVE_TYPE`, with its version.
    Drive(u32),
    /// `CAP_SMARTCARD_TYPE`, with its version.
    SmartCard(u32),
}

impl CapabilitySet {
    /// The `CapabilityType` of this set.
    #[must_use]
    pub fn capability_type(&self) -> u16 {
        match self {
            Self::General(_) => CAP_GENERAL_TYPE,
            Self::Printer(_) => CAP_PRINTER_TYPE,
            Self::Port(_) => CAP_PORT_TYPE,
            Self::Drive(_) => CAP_DRIVE_TYPE,
            Self::SmartCard(_) => CAP_SMARTCARD_TYPE,
        }
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let simple = |v: &mut Vec<u8>, ty: u16, ver: u32| {
            p16(v, ty);
            p16(v, 8);
            p32(v, ver);
        };
        match *self {
            Self::General(g) => {
                let len: u16 = match g.version {
                    1 => 40,
                    2 => 44,
                    _ => return Err(Error::Invalid("general capability version")),
                };
                p16(v, CAP_GENERAL_TYPE);
                p16(v, len);
                p32(v, g.version);
                p32(v, g.os_type);
                p32(v, g.os_version);
                p16(v, g.protocol_major);
                p16(v, g.protocol_minor);
                p32(v, g.io_code1);
                p32(v, g.io_code2);
                p32(v, g.extended_pdu);
                p32(v, g.extra_flags1);
                p32(v, g.extra_flags2);
                if g.version == 2 {
                    p32(v, g.special_type_device_cap);
                }
            }
            Self::Printer(ver) => simple(v, CAP_PRINTER_TYPE, ver),
            Self::Port(ver) => simple(v, CAP_PORT_TYPE, ver),
            Self::Drive(ver) => simple(v, CAP_DRIVE_TYPE, ver),
            Self::SmartCard(ver) => simple(v, CAP_SMARTCARD_TYPE, ver),
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let ty = r.u16()?;
        let len = usize::from(r.u16()?);
        if len < 8 {
            return Err(Error::Invalid("capability length"));
        }
        let version = r.u32()?;
        let mut body = Reader::new(r.take(len - 8)?);
        match ty {
            CAP_GENERAL_TYPE => {
                let expect = match version {
                    1 => 40,
                    2 => 44,
                    _ => return Err(Error::Invalid("general capability version")),
                };
                if len != expect {
                    return Err(Error::Invalid("general capability length"));
                }
                Ok(Self::General(GeneralCaps {
                    version,
                    os_type: body.u32()?,
                    os_version: body.u32()?,
                    protocol_major: body.u16()?,
                    protocol_minor: body.u16()?,
                    io_code1: body.u32()?,
                    io_code2: body.u32()?,
                    extended_pdu: body.u32()?,
                    extra_flags1: body.u32()?,
                    extra_flags2: body.u32()?,
                    special_type_device_cap: if version == 2 { body.u32()? } else { 0 },
                }))
            }
            CAP_PRINTER_TYPE => Ok(Self::Printer(version)),
            CAP_PORT_TYPE => Ok(Self::Port(version)),
            CAP_DRIVE_TYPE => Ok(Self::Drive(version)),
            CAP_SMARTCARD_TYPE => Ok(Self::SmartCard(version)),
            _ => Err(Error::Invalid("capability type")),
        }
    }
}

/// The body of a Server Core Capability Request (2.2.2.7) or Client Core Capability Response
/// (2.2.2.8): the same layout under two `PacketId`s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// The sets, in order.
    pub sets: Vec<CapabilitySet>,
}

impl Capabilities {
    /// The General Capability Set, if present.
    #[must_use]
    pub fn general(&self) -> Option<&GeneralCaps> {
        self.sets.iter().find_map(|s| match s {
            CapabilitySet::General(g) => Some(g),
            _ => None,
        })
    }

    /// The version of the Drive Capability Set, if present.
    #[must_use]
    pub fn drive_version(&self) -> Option<u32> {
        self.sets.iter().find_map(|s| match s {
            CapabilitySet::Drive(v) => Some(*v),
            _ => None,
        })
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let n = u16::try_from(self.sets.len()).map_err(|_| Error::TooLong("capability sets"))?;
        p16(v, n);
        p16(v, 0);
        for s in &self.sets {
            s.encode_into(v)?;
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let n = usize::from(r.u16()?);
        r.skip(2)?;
        let mut sets = Vec::with_capacity(n.min(r.remaining() / 8));
        for _ in 0..n {
            sets.push(CapabilitySet::decode(r)?);
        }
        Ok(Self { sets })
    }
}

// ---------------------------------------------------------------------------------------------
// Device announce.
// ---------------------------------------------------------------------------------------------

/// The size of the `PreferredDosName` field.
pub const DOS_NAME_LEN: usize = 8;

/// A `DEVICE_ANNOUNCE` entry (2.2.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAnnounce {
    /// `DeviceType` (`RDPDR_DTYP_*`). The decoder keeps any value; the server answers an unknown one
    /// with `STATUS_NOT_SUPPORTED` (3.1.5.2).
    pub device_type: u32,
    /// `DeviceId`.
    pub device_id: u32,
    /// `PreferredDosName`: ASCII, NUL-terminated, at most 7 characters.
    pub preferred_dos_name: [u8; DOS_NAME_LEN],
    /// `DeviceData`; for a drive announced with drive capability version 2, the full name: a
    /// null-terminated 8-bit string when it is ASCII (what Windows Server 2025 reads, see
    /// [`DeviceAnnounce::drive`]), otherwise the null-terminated UTF-16LE string 2.2.3.1 describes.
    pub device_data: Vec<u8>,
}

fn dos_char_ok(c: u8) -> bool {
    c.is_ascii_graphic() || c == b' '
}

/// Whether `name` is a valid `PreferredDosName` field (2.2.1.3): NUL-terminated within eight
/// octets, none of `< > " / \ |`, and `:` only as the last character.
#[must_use]
pub fn dos_name_is_valid(name: &[u8; DOS_NAME_LEN]) -> bool {
    let Some(end) = name.iter().position(|&b| b == 0) else {
        return false;
    };
    let text = &name[..end];
    for (i, &c) in text.iter().enumerate() {
        if !dos_char_ok(c) || matches!(c, b'<' | b'>' | b'"' | b'/' | b'\\' | b'|') {
            return false;
        }
        if c == b':' && i + 1 != text.len() {
            return false;
        }
    }
    true
}

impl DeviceAnnounce {
    /// A file system device. `name` becomes the `PreferredDosName`, cut to seven characters with
    /// any character the field cannot hold replaced by `_`; `full_name` (when given) goes in
    /// `DeviceData`.
    ///
    /// MS-RDPEFS 2.2.3.1 says the full name is a null-terminated Unicode string. A Windows Server 2025
    /// (drive capability version 2) read it as an 8-bit string: with `Xyzzy` as UTF-16 the share became
    /// `\\tsclient\X`, with `Xyzzy` and one NUL as 8-bit octets it became `\\tsclient\Xyzzy`
    /// (`docs/notes/live-channels.md`). So an ASCII name goes out as null-terminated 8-bit octets, and
    /// only a name with a non-ASCII character goes out as UTF-16 as the specification says (not tried
    /// against a server: an 8-bit code page is not known here).
    ///
    /// # Errors
    /// [`Error::Invalid`] when `name` is empty or `full_name` holds a control character or one of
    /// `< > " / \ |`.
    pub fn drive(device_id: u32, name: &str, full_name: Option<&str>) -> Result<Self, Error> {
        if name.is_empty() {
            return Err(Error::Invalid("empty drive name"));
        }
        let mut dos = [0u8; DOS_NAME_LEN];
        for (n, ch) in name.chars().take(DOS_NAME_LEN - 1).enumerate() {
            let b = u8::try_from(u32::from(ch)).ok().filter(|&b| dos_char_ok(b));
            dos[n] = match b {
                Some(b'<' | b'>' | b'"' | b'/' | b'\\' | b'|' | b':') | None => b'_',
                Some(b) => b,
            };
        }
        let device_data = match full_name {
            Some(f) => {
                if f.is_empty()
                    || f.chars()
                        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '/' | '\\' | '|'))
                {
                    return Err(Error::Invalid("drive name"));
                }
                if f.is_ascii() {
                    f.bytes().chain(core::iter::once(0)).collect()
                } else {
                    utf16z(f)
                }
            }
            None => Vec::new(),
        };
        Ok(Self {
            device_type: code::RDPDR_DTYP_FILESYSTEM,
            device_id,
            preferred_dos_name: dos,
            device_data,
        })
    }

    /// A smart card device: `PreferredDosName` is `SCARD` and `DeviceData` is empty (2.2.1.3).
    #[must_use]
    pub fn smart_card(device_id: u32) -> Self {
        let mut dos = [0u8; DOS_NAME_LEN];
        dos[..5].copy_from_slice(b"SCARD");
        Self {
            device_type: code::RDPDR_DTYP_SMARTCARD,
            device_id,
            preferred_dos_name: dos,
            device_data: Vec::new(),
        }
    }

    /// The `PreferredDosName` text up to its terminator.
    #[must_use]
    pub fn dos_name(&self) -> String {
        let end = self
            .preferred_dos_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(DOS_NAME_LEN);
        String::from_utf8_lossy(&self.preferred_dos_name[..end]).into_owned()
    }

    /// The full name in `DeviceData`, when it holds one: a null-terminated 8-bit string (one that has
    /// no null before its last octet, read as Latin-1) or a UTF-16LE string.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `DeviceData` is neither.
    pub fn full_name(&self) -> Result<Option<String>, Error> {
        let d = &self.device_data;
        if d.is_empty() {
            return Ok(None);
        }
        // A UTF-16 name of ASCII characters has a null in every second octet; an 8-bit name has none
        // before its terminator.
        let body = d.strip_suffix(&[0]).unwrap_or(d);
        if d.last() == Some(&0) && !body.contains(&0) {
            return Ok(Some(body.iter().map(|&b| char::from(b)).collect()));
        }
        utf16_string(d).map(Some)
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        p32(v, self.device_type);
        p32(v, self.device_id);
        v.extend_from_slice(&self.preferred_dos_name);
        p32(v, len32(self.device_data.len(), "device data")?);
        v.extend_from_slice(&self.device_data);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let device_type = r.u32()?;
        let device_id = r.u32()?;
        let mut dos = [0u8; DOS_NAME_LEN];
        dos.copy_from_slice(r.take(DOS_NAME_LEN)?);
        let n = r.u32()? as usize;
        let device_data = r.take(n)?.to_vec();
        Ok(Self {
            device_type,
            device_id,
            preferred_dos_name: dos,
            device_data,
        })
    }
}

/// The Server Device Announce Response (2.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceReply {
    /// `DeviceId`.
    pub device_id: u32,
    /// `ResultCode`.
    pub result_code: NtStatus,
}

// ---------------------------------------------------------------------------------------------
// MS-FSCC information classes.
// ---------------------------------------------------------------------------------------------

/// `FILE_BASIC_INFORMATION` without its `Reserved` field (MS-FSCC 2.4.7; MS-RDPEFS 2.2.3.3.8 says
/// the field MUST NOT be present): 36 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileBasicInformation {
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub file_attributes: u32,
}

impl FileBasicInformation {
    /// The encoded size.
    pub const LEN: usize = 36;

    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        pi64(&mut v, self.creation_time);
        pi64(&mut v, self.last_access_time);
        pi64(&mut v, self.last_write_time);
        pi64(&mut v, self.change_time);
        p32(&mut v, self.file_attributes);
        v
    }

    /// Decode; any octets after the 36th (a `Reserved` field some peers send) are ignored.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            creation_time: r.i64()?,
            last_access_time: r.i64()?,
            last_write_time: r.i64()?,
            change_time: r.i64()?,
            file_attributes: r.u32()?,
        })
    }
}

/// `FILE_STANDARD_INFORMATION` without its `Reserved` field (MS-FSCC 2.4.47): 22 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileStandardInformation {
    pub allocation_size: i64,
    pub end_of_file: i64,
    pub number_of_links: u32,
    pub delete_pending: bool,
    pub directory: bool,
}

impl FileStandardInformation {
    /// The encoded size.
    pub const LEN: usize = 22;

    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        pi64(&mut v, self.allocation_size);
        pi64(&mut v, self.end_of_file);
        p32(&mut v, self.number_of_links);
        v.push(u8::from(self.delete_pending));
        v.push(u8::from(self.directory));
        v
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            allocation_size: r.i64()?,
            end_of_file: r.i64()?,
            number_of_links: r.u32()?,
            delete_pending: r.u8()? != 0,
            directory: r.u8()? != 0,
        })
    }
}

/// `FILE_ATTRIBUTE_TAG_INFORMATION` (MS-FSCC 2.4.6): 8 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileAttributeTagInformation {
    pub file_attributes: u32,
    pub reparse_tag: u32,
}

impl FileAttributeTagInformation {
    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(8);
        p32(&mut v, self.file_attributes);
        p32(&mut v, self.reparse_tag);
        v
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            file_attributes: r.u32()?,
            reparse_tag: r.u32()?,
        })
    }
}

/// `FILE_FS_VOLUME_INFORMATION` without `Reserved` (MS-FSCC 2.5.9; MS-RDPEFS 2.2.3.3.6).
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsVolumeInformation {
    pub volume_creation_time: i64,
    pub volume_serial_number: u32,
    pub supports_objects: bool,
    /// The label as UTF-16 units (a trailing NUL, if the caller wants one, is part of it).
    pub volume_label: Vec<u16>,
}

impl FsVolumeInformation {
    /// Encode to the wire form.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        pi64(&mut v, self.volume_creation_time);
        p32(&mut v, self.volume_serial_number);
        p32(&mut v, len32(self.volume_label.len() * 2, "volume label")?);
        v.push(u8::from(self.supports_objects));
        for &u in &self.volume_label {
            p16(&mut v, u);
        }
        Ok(v)
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let volume_creation_time = r.i64()?;
        let volume_serial_number = r.u32()?;
        let n = r.u32()? as usize;
        let supports_objects = r.u8()? != 0;
        Ok(Self {
            volume_creation_time,
            volume_serial_number,
            supports_objects,
            volume_label: utf16_units(r.take(n)?)?,
        })
    }
}

/// `FILE_FS_SIZE_INFORMATION` (MS-FSCC 2.5.8): 24 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsSizeInformation {
    pub total_allocation_units: i64,
    pub available_allocation_units: i64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
}

impl FsSizeInformation {
    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(24);
        pi64(&mut v, self.total_allocation_units);
        pi64(&mut v, self.available_allocation_units);
        p32(&mut v, self.sectors_per_allocation_unit);
        p32(&mut v, self.bytes_per_sector);
        v
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            total_allocation_units: r.i64()?,
            available_allocation_units: r.i64()?,
            sectors_per_allocation_unit: r.u32()?,
            bytes_per_sector: r.u32()?,
        })
    }
}

/// `FILE_FS_FULL_SIZE_INFORMATION` (MS-FSCC 2.5.4): 32 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsFullSizeInformation {
    pub total_allocation_units: i64,
    pub caller_available_allocation_units: i64,
    pub actual_available_allocation_units: i64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
}

impl FsFullSizeInformation {
    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32);
        pi64(&mut v, self.total_allocation_units);
        pi64(&mut v, self.caller_available_allocation_units);
        pi64(&mut v, self.actual_available_allocation_units);
        p32(&mut v, self.sectors_per_allocation_unit);
        p32(&mut v, self.bytes_per_sector);
        v
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            total_allocation_units: r.i64()?,
            caller_available_allocation_units: r.i64()?,
            actual_available_allocation_units: r.i64()?,
            sectors_per_allocation_unit: r.u32()?,
            bytes_per_sector: r.u32()?,
        })
    }
}

/// `FILE_FS_ATTRIBUTE_INFORMATION` (MS-FSCC 2.5.1).
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsAttributeInformation {
    pub file_system_attributes: u32,
    pub maximum_component_name_length: i32,
    /// The file system name as UTF-16 units, not NUL-terminated.
    pub file_system_name: Vec<u16>,
}

impl FsAttributeInformation {
    /// Encode to the wire form.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        p32(&mut v, self.file_system_attributes);
        p32(
            &mut v,
            u32::from_le_bytes(self.maximum_component_name_length.to_le_bytes()),
        );
        p32(
            &mut v,
            len32(self.file_system_name.len() * 2, "file system name")?,
        );
        for &u in &self.file_system_name {
            p16(&mut v, u);
        }
        Ok(v)
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let file_system_attributes = r.u32()?;
        let maximum_component_name_length = i32::from_le_bytes(r.u32()?.to_le_bytes());
        let n = r.u32()? as usize;
        Ok(Self {
            file_system_attributes,
            maximum_component_name_length,
            file_system_name: utf16_units(r.take(n)?)?,
        })
    }
}

/// `FILE_FS_DEVICE_INFORMATION` (MS-FSCC 2.5.10): 8 octets.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsDeviceInformation {
    pub device_type: u32,
    pub characteristics: u32,
}

impl FsDeviceInformation {
    /// Encode to the wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(8);
        p32(&mut v, self.device_type);
        p32(&mut v, self.characteristics);
        v
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        Ok(Self {
            device_type: r.u32()?,
            characteristics: r.u32()?,
        })
    }
}

/// `FILE_FS_LABEL_INFORMATION` (MS-FSCC 2.5.5), the buffer of a Set Volume Information request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsLabelInformation {
    /// The label as UTF-16 units.
    pub volume_label: Vec<u16>,
}

impl FsLabelInformation {
    /// Encode to the wire form.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        p32(&mut v, len32(self.volume_label.len() * 2, "volume label")?);
        for &u in &self.volume_label {
            p16(&mut v, u);
        }
        Ok(v)
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let n = r.u32()? as usize;
        Ok(Self {
            volume_label: utf16_units(r.take(n)?)?,
        })
    }
}

/// `RDP_FILE_RENAME_INFORMATION` (MS-RDPEFS 2.2.3.3.9.1): the buffer of a Set Information request
/// for `FileRenameInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpFileRenameInformation {
    /// `ReplaceIfExists`.
    pub replace_if_exists: bool,
    /// `RootDirectory`, which MUST be zero for network operations.
    pub root_directory: u8,
    /// `FileName` as UTF-16 units (not NUL-terminated unless the peer sent one).
    pub file_name: Vec<u16>,
}

impl RdpFileRenameInformation {
    /// Encode to the wire form.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = vec![u8::from(self.replace_if_exists), self.root_directory];
        p32(&mut v, len32(self.file_name.len() * 2, "file name")?);
        for &u in &self.file_name {
            p16(&mut v, u);
        }
        Ok(v)
    }

    /// Decode.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let replace_if_exists = r.u8()? != 0;
        let root_directory = r.u8()?;
        let n = r.u32()? as usize;
        Ok(Self {
            replace_if_exists,
            root_directory,
            file_name: utf16_units(r.take(n)?)?,
        })
    }

    /// The file name as text, cut at a NUL unit.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unpaired surrogate.
    pub fn file_name_string(&self) -> Result<String, Error> {
        let end = self
            .file_name
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(self.file_name.len());
        char::decode_utf16(self.file_name[..end].iter().copied())
            .collect::<Result<String, _>>()
            .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))
    }
}

/// One directory entry for the four classes a Query Directory request can name (MS-FSCC 2.4.8,
/// 2.4.10, 2.4.15, 2.4.33). Fields a class does not carry are ignored when encoding and zero when
/// decoding.
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectoryEntry {
    pub file_index: u32,
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub end_of_file: i64,
    pub allocation_size: i64,
    pub file_attributes: u32,
    /// `EaSize`: the extended attribute size, or the reparse tag with `FILE_ATTRIBUTE_REPARSE_POINT`.
    pub ea_size: u32,
    /// The 8.3 name (at most 12 units), `FileBothDirectoryInformation` only.
    pub short_name: Vec<u16>,
    pub file_name: Vec<u16>,
}

fn is_dir_class(class: u32) -> bool {
    matches!(
        class,
        code::FILE_DIRECTORY_INFORMATION
            | code::FILE_FULL_DIRECTORY_INFORMATION
            | code::FILE_BOTH_DIRECTORY_INFORMATION
            | code::FILE_NAMES_INFORMATION
    )
}

impl DirectoryEntry {
    /// Encode one entry of `class` with `NextEntryOffset` set to `next`.
    fn encode_with_next(&self, class: u32, next: u32) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        p32(&mut v, next);
        p32(&mut v, self.file_index);
        let name_len = len32(self.file_name.len() * 2, "file name")?;
        match class {
            code::FILE_NAMES_INFORMATION => p32(&mut v, name_len),
            code::FILE_DIRECTORY_INFORMATION
            | code::FILE_FULL_DIRECTORY_INFORMATION
            | code::FILE_BOTH_DIRECTORY_INFORMATION => {
                pi64(&mut v, self.creation_time);
                pi64(&mut v, self.last_access_time);
                pi64(&mut v, self.last_write_time);
                pi64(&mut v, self.change_time);
                pi64(&mut v, self.end_of_file);
                pi64(&mut v, self.allocation_size);
                p32(&mut v, self.file_attributes);
                p32(&mut v, name_len);
                if class != code::FILE_DIRECTORY_INFORMATION {
                    p32(&mut v, self.ea_size);
                }
                if class == code::FILE_BOTH_DIRECTORY_INFORMATION {
                    if self.short_name.len() > 12 {
                        return Err(Error::TooLong("short name"));
                    }
                    v.push(
                        u8::try_from(self.short_name.len() * 2)
                            .map_err(|_| Error::TooLong("short name"))?,
                    );
                    let mut short = [0u8; 24];
                    for (i, &u) in self.short_name.iter().enumerate() {
                        short[2 * i..2 * i + 2].copy_from_slice(&u.to_le_bytes());
                    }
                    v.extend_from_slice(&short);
                }
            }
            _ => return Err(Error::Invalid("directory information class")),
        }
        for &u in &self.file_name {
            p16(&mut v, u);
        }
        Ok(v)
    }

    /// Encode as a buffer holding this one entry (`NextEntryOffset` 0).
    ///
    /// # Errors
    /// [`Error::Invalid`] for a class that is not a directory class, [`Error::TooLong`].
    pub fn encode(&self, class: u32) -> Result<Vec<u8>, Error> {
        self.encode_with_next(class, 0)
    }

    /// Decode the entry at the start of `b`; returns it and its `NextEntryOffset`.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn decode(class: u32, b: &[u8]) -> Result<(Self, u32), Error> {
        if !is_dir_class(class) {
            return Err(Error::Invalid("directory information class"));
        }
        let mut r = Reader::new(b);
        let next = r.u32()?;
        let mut e = Self {
            file_index: r.u32()?,
            ..Self::default()
        };
        let name_len;
        if class == code::FILE_NAMES_INFORMATION {
            name_len = r.u32()? as usize;
        } else {
            e.creation_time = r.i64()?;
            e.last_access_time = r.i64()?;
            e.last_write_time = r.i64()?;
            e.change_time = r.i64()?;
            e.end_of_file = r.i64()?;
            e.allocation_size = r.i64()?;
            e.file_attributes = r.u32()?;
            name_len = r.u32()? as usize;
            if class != code::FILE_DIRECTORY_INFORMATION {
                e.ea_size = r.u32()?;
            }
            if class == code::FILE_BOTH_DIRECTORY_INFORMATION {
                let sl = usize::from(r.u8()?);
                let field = r.take(24)?;
                if sl > 24 {
                    return Err(Error::Invalid("short name length"));
                }
                e.short_name = utf16_units(&field[..sl])?;
            }
        }
        e.file_name = utf16_units(r.take(name_len)?)?;
        Ok((e, next))
    }

    /// Encode several entries into one buffer: each starts on an 8-octet boundary and holds the
    /// offset of the next; the last holds 0 (MS-FSCC 2.4.10 and the other three).
    ///
    /// # Errors
    /// As [`encode`](Self::encode).
    pub fn encode_buffer(class: u32, entries: &[Self]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            let last = i + 1 == entries.len();
            let mut one = e.encode_with_next(class, 0)?;
            if !last {
                let padded = one.len().next_multiple_of(8);
                one.resize(padded, 0);
                one[..4].copy_from_slice(&len32(padded, "directory buffer")?.to_le_bytes());
            }
            out.extend_from_slice(&one);
        }
        Ok(out)
    }

    /// Decode a buffer of entries by following `NextEntryOffset`, at most `max` of them.
    ///
    /// # Errors
    /// As [`decode`](Self::decode); [`Error::Invalid`] for an offset that does not advance, or
    /// more than `max` entries.
    pub fn decode_buffer(class: u32, b: &[u8], max: usize) -> Result<Vec<Self>, Error> {
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            if out.len() >= max {
                return Err(Error::Invalid("too many directory entries"));
            }
            let (e, next) = Self::decode(class, b.get(at..).ok_or(Error::Truncated)?)?;
            out.push(e);
            if next == 0 {
                return Ok(out);
            }
            if next < 8 {
                return Err(Error::Invalid("NextEntryOffset does not advance"));
            }
            at = at.checked_add(next as usize).ok_or(Error::Truncated)?;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MS-FSCC 2.3: typed FSCTL bodies for the drive device control.
// ---------------------------------------------------------------------------------------------

/// Typed bodies for the FSCTLs MS-RDPEFS 2.2.3.3.5 lets a server send on a redirected file system
/// device (MS-FSCC 2.3). The `IoControlCode` and the `InputBuffer` of a device control request stay
/// available as opaque octets ([`RequestBody::DeviceControl`]); [`FsctlRequest::decode`] reads them
/// and [`FsctlReply::encode`] writes the `OutputBuffer`.
///
/// Every FSCTL of that list whose number and layout MS-FSCC 2.3 publishes is typed, but one:
/// `FSCTL_LMR_SET_LINK_TRACKING_INFORMATION` has one layout for SMB and another for SMB2
/// (MS-FSCC 2.3.37) and nothing read says which a redirected device receives, so it stays opaque
/// (both are offered as [`fsctl::RemoteLinkTracking`]). It, and every code the list does not hold,
/// is [`FsctlRequest::Other`] with the octets untouched.
pub mod fsctl {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Reader, p16, p32, pi64, utf16_units};
    use crate::Error;

    /// FSCTL function numbers, MS-FSCC 2.3. The names are the specification's own.
    ///
    /// `FSCTL_LMR_GET_LINK_TRACKING_INFORMATION` and `FSCTL_SET_SHORT_NAME_BEHAVIOR` are named by
    /// MS-RDPEFS 2.2.3.3.5 but are not in the MS-FSCC 2.3 table as read; they have no constant here.
    #[allow(missing_docs)]
    pub mod code {
        pub const FSCTL_CREATE_OR_GET_OBJECT_ID: u32 = 0x0009_00C0;
        pub const FSCTL_DELETE_OBJECT_ID: u32 = 0x0009_00A0;
        pub const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
        pub const FSCTL_FILESYSTEM_GET_STATISTICS: u32 = 0x0009_0060;
        pub const FSCTL_FIND_FILES_BY_SID: u32 = 0x0009_008F;
        pub const FSCTL_GET_COMPRESSION: u32 = 0x0009_003C;
        pub const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;
        pub const FSCTL_GET_OBJECT_ID: u32 = 0x0009_009C;
        pub const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
        pub const FSCTL_GET_RETRIEVAL_POINTERS: u32 = 0x0009_0073;
        pub const FSCTL_IS_PATHNAME_VALID: u32 = 0x0009_002C;
        pub const FSCTL_LMR_SET_LINK_TRACKING_INFORMATION: u32 = 0x0014_00EC;
        pub const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
        pub const FSCTL_PIPE_WAIT: u32 = 0x0011_0018;
        pub const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
        pub const FSCTL_READ_FILE_USN_DATA: u32 = 0x0009_00EB;
        pub const FSCTL_RECALL_FILE: u32 = 0x0009_0117;
        pub const FSCTL_SET_COMPRESSION: u32 = 0x0009_C040;
        pub const FSCTL_SET_ENCRYPTION: u32 = 0x0009_00D7;
        pub const FSCTL_SET_OBJECT_ID: u32 = 0x0009_0098;
        pub const FSCTL_SET_OBJECT_ID_EXTENDED: u32 = 0x0009_00BC;
        pub const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        pub const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
        pub const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;
        pub const FSCTL_SET_ZERO_ON_DEALLOCATION: u32 = 0x0009_0194;
        pub const FSCTL_SIS_COPYFILE: u32 = 0x0009_0100;
        pub const FSCTL_WRITE_USN_CLOSE_RECORD: u32 = 0x0009_00EF;

        // MS-FSCC 2.3.18 and 2.3.67.
        pub const COMPRESSION_FORMAT_NONE: u16 = 0;
        pub const COMPRESSION_FORMAT_DEFAULT: u16 = 1;
        pub const COMPRESSION_FORMAT_LZNT1: u16 = 2;

        // MS-FSCC 2.1.2.1 and 2.1.2.4.
        pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        pub const SYMLINK_FLAG_RELATIVE: u32 = 0x0000_0001;

        // MS-FSCC 2.3.12.1.
        pub const FILESYSTEM_STATISTICS_TYPE_NTFS: u16 = 1;
        pub const FILESYSTEM_STATISTICS_TYPE_FAT: u16 = 2;
        pub const FILESYSTEM_STATISTICS_TYPE_EXFAT: u16 = 3;
        pub const FILESYSTEM_STATISTICS_TYPE_REFS: u16 = 4;

        // MS-FSCC 2.3.71.
        pub const FILE_SET_ENCRYPTION: u32 = 1;
        pub const FILE_CLEAR_ENCRYPTION: u32 = 2;
        pub const STREAM_SET_ENCRYPTION: u32 = 3;
        pub const STREAM_CLEAR_ENCRYPTION: u32 = 4;

        // MS-FSCC 2.3.89.
        pub const COPYFILE_SIS_LINK: u32 = 1;
        pub const COPYFILE_SIS_REPLACE: u32 = 2;
    }

    /// The FSCTLs MS-RDPEFS 2.2.3.3.5 lists whose numbers MS-FSCC 2.3 gives.
    pub const LISTED_BY_RDPEFS: [u32; 27] = [
        code::FSCTL_CREATE_OR_GET_OBJECT_ID,
        code::FSCTL_DELETE_OBJECT_ID,
        code::FSCTL_DELETE_REPARSE_POINT,
        code::FSCTL_FILESYSTEM_GET_STATISTICS,
        code::FSCTL_FIND_FILES_BY_SID,
        code::FSCTL_GET_COMPRESSION,
        code::FSCTL_GET_NTFS_VOLUME_DATA,
        code::FSCTL_GET_OBJECT_ID,
        code::FSCTL_GET_REPARSE_POINT,
        code::FSCTL_GET_RETRIEVAL_POINTERS,
        code::FSCTL_IS_PATHNAME_VALID,
        code::FSCTL_LMR_SET_LINK_TRACKING_INFORMATION,
        code::FSCTL_PIPE_TRANSCEIVE,
        code::FSCTL_PIPE_WAIT,
        code::FSCTL_QUERY_ALLOCATED_RANGES,
        code::FSCTL_READ_FILE_USN_DATA,
        code::FSCTL_RECALL_FILE,
        code::FSCTL_SET_COMPRESSION,
        code::FSCTL_SET_ENCRYPTION,
        code::FSCTL_SET_OBJECT_ID,
        code::FSCTL_SET_OBJECT_ID_EXTENDED,
        code::FSCTL_SET_REPARSE_POINT,
        code::FSCTL_SET_SPARSE,
        code::FSCTL_SET_ZERO_DATA,
        code::FSCTL_SET_ZERO_ON_DEALLOCATION,
        code::FSCTL_SIS_COPYFILE,
        code::FSCTL_WRITE_USN_CLOSE_RECORD,
    ];

    /// `FILE_OBJECTID_BUFFER` (MS-FSCC 2.1.3). The Type 1 and Type 2 layouts are both 64 octets and
    /// nothing on the wire tells them apart ("there is no way for the issuer to determine the returned
    /// buffer type", 2.3.2), so the 48 octets after the object id are kept whole; read them as Type 1
    /// with [`Self::birth_volume_id`], [`Self::birth_object_id`] and [`Self::domain_id`], or as the
    /// Type 2 `ExtendedInfo` with `extended_info`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FileObjectIdBuffer {
        /// `ObjectId`.
        pub object_id: [u8; 16],
        /// Type 1 `BirthVolumeId`, `BirthObjectId` and `DomainId` in order, or Type 2 `ExtendedInfo`.
        pub extended_info: [u8; 48],
    }

    impl FileObjectIdBuffer {
        /// The encoded size of both types.
        pub const LEN: usize = 64;

        /// A Type 1 buffer.
        #[must_use]
        pub fn type1(
            object_id: [u8; 16],
            birth_volume_id: [u8; 16],
            birth_object_id: [u8; 16],
            domain_id: [u8; 16],
        ) -> Self {
            let mut extended_info = [0u8; 48];
            extended_info[..16].copy_from_slice(&birth_volume_id);
            extended_info[16..32].copy_from_slice(&birth_object_id);
            extended_info[32..].copy_from_slice(&domain_id);
            Self {
                object_id,
                extended_info,
            }
        }

        fn part(&self, i: usize) -> [u8; 16] {
            let mut a = [0u8; 16];
            a.copy_from_slice(&self.extended_info[i * 16..i * 16 + 16]);
            a
        }

        /// Read as Type 1: `BirthVolumeId`.
        #[must_use]
        pub fn birth_volume_id(&self) -> [u8; 16] {
            self.part(0)
        }

        /// Read as Type 1: `BirthObjectId`.
        #[must_use]
        pub fn birth_object_id(&self) -> [u8; 16] {
            self.part(1)
        }

        /// Read as Type 1: `DomainId` (unused, SHOULD be zero, MUST be ignored).
        #[must_use]
        pub fn domain_id(&self) -> [u8; 16] {
            self.part(2)
        }

        /// The 64 octets.
        #[must_use]
        pub fn encode(&self) -> Vec<u8> {
            let mut v = Vec::with_capacity(Self::LEN);
            v.extend_from_slice(&self.object_id);
            v.extend_from_slice(&self.extended_info);
            v
        }

        /// Decode the first 64 octets.
        ///
        /// # Errors
        /// [`Error::Truncated`].
        pub fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let mut object_id = [0u8; 16];
            object_id.copy_from_slice(r.take(16)?);
            let mut extended_info = [0u8; 48];
            extended_info.copy_from_slice(r.take(48)?);
            Ok(Self {
                object_id,
                extended_info,
            })
        }
    }

    /// One `FILE_ALLOCATED_RANGE_BUFFER` (MS-FSCC 2.3.51, 2.3.52).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AllocatedRange {
        /// `FileOffset`, at least 0.
        pub file_offset: i64,
        /// `Length`: at least 0 in a request, above 0 in a reply.
        pub length: i64,
    }

    impl AllocatedRange {
        /// The encoded size.
        pub const LEN: usize = 16;
    }

    /// A device control request the drive client understands, read from an `IoControlCode` and an
    /// `InputBuffer`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FsctlRequest {
        /// `FSCTL_CREATE_OR_GET_OBJECT_ID`: no input (2.3.1).
        CreateOrGetObjectId,
        /// `FSCTL_DELETE_OBJECT_ID`: no input (2.3.3).
        DeleteObjectId,
        /// `FSCTL_GET_OBJECT_ID`: no input (2.3.25).
        GetObjectId,
        /// `FSCTL_SET_OBJECT_ID` with a `FILE_OBJECTID_BUFFER` of either type (2.3.77).
        SetObjectId(FileObjectIdBuffer),
        /// `FSCTL_SET_OBJECT_ID_EXTENDED` with the 48 octets of `ExtendedInfo` (2.3.79).
        SetObjectIdExtended([u8; 48]),
        /// `FSCTL_GET_COMPRESSION`: no input (2.3.17).
        GetCompression,
        /// `FSCTL_SET_COMPRESSION`: `COMPRESSION_FORMAT_*` (2.3.67).
        SetCompression(u16),
        /// `FSCTL_SET_SPARSE`: no input means TRUE, else a `FILE_SET_SPARSE_BUFFER` (2.3.83).
        SetSparse(bool),
        /// `FSCTL_SET_ZERO_DATA`: `FILE_ZERO_DATA_INFORMATION` (2.3.85).
        SetZeroData {
            /// `FileOffset`, at least 0.
            file_offset: i64,
            /// `BeyondFinalZero`, at least 0.
            beyond_final_zero: i64,
        },
        /// `FSCTL_SET_ZERO_ON_DEALLOCATION`: no input (2.3.87).
        SetZeroOnDeallocation,
        /// `FSCTL_RECALL_FILE`: no input (2.3.63).
        RecallFile,
        /// `FSCTL_QUERY_ALLOCATED_RANGES`: one `FILE_ALLOCATED_RANGE_BUFFER` (2.3.51).
        QueryAllocatedRanges(AllocatedRange),
        /// `FSCTL_IS_PATHNAME_VALID`: the path (2.3.35).
        IsPathnameValid(String),
        /// `FSCTL_PIPE_WAIT` (2.3.49).
        PipeWait {
            /// `Timeout`, in units of 100 milliseconds; ignored unless `timeout_specified`.
            timeout: i64,
            /// `TimeoutSpecified`: otherwise wait forever.
            timeout_specified: bool,
            /// The pipe name, without `\pipe\`.
            name: String,
        },
        /// `FSCTL_GET_REPARSE_POINT`: no input (2.3.27).
        GetReparsePoint,
        /// `FSCTL_SET_REPARSE_POINT` with a reparse data buffer (2.3.81). The target of a link or
        /// mount point is the peer's choice and can lie outside the drive; a backend that creates
        /// one must confine it.
        SetReparsePoint(ReparseData),
        /// `FSCTL_DELETE_REPARSE_POINT` with a reparse data buffer that holds no data (2.3.5,
        /// 2.3.6).
        DeleteReparsePoint(ReparseData),
        /// `FSCTL_FILESYSTEM_GET_STATISTICS`: no input (2.3.11).
        FilesystemGetStatistics,
        /// `FSCTL_GET_NTFS_VOLUME_DATA`: no input (2.3.21).
        GetNtfsVolumeData,
        /// `FSCTL_GET_RETRIEVAL_POINTERS`: a `STARTING_VCN_INPUT_BUFFER` (2.3.31).
        GetRetrievalPointers {
            /// `StartingVcn`, at least 0.
            starting_vcn: i64,
        },
        /// `FSCTL_READ_FILE_USN_DATA` with its optional `READ_FILE_USN_DATA` (2.3.61).
        ReadFileUsnData(Option<UsnVersions>),
        /// `FSCTL_WRITE_USN_CLOSE_RECORD`: no input (2.3.92).
        WriteUsnCloseRecord,
        /// `FSCTL_SIS_COPYFILE`: an `SI_COPYFILE` (2.3.89).
        SisCopyFile(SisCopyFile),
        /// `FSCTL_FIND_FILES_BY_SID`: a `FIND_BY_SID_DATA` (2.3.15).
        FindFilesBySid {
            /// `Restart`: search from the beginning of the directory.
            restart: bool,
            /// The owner to look for.
            sid: Sid,
        },
        /// `FSCTL_SET_ENCRYPTION`: an `ENCRYPTION_BUFFER` (2.3.71).
        SetEncryption {
            /// `EncryptionOperation`, 1 to 4.
            operation: u32,
            /// `Private`, meaningful only to the Encrypting File System.
            private: u8,
        },
        /// `FSCTL_PIPE_TRANSCEIVE`: octets for the pipe, with no structure (2.3.47).
        PipeTransceive(PipeData),
        /// Any other code: the octets as sent.
        Other {
            /// `IoControlCode`.
            code: u32,
            /// `InputBuffer`.
            input: Vec<u8>,
        },
    }

    fn text(units: &[u8], what: &'static str) -> Result<String, Error> {
        let u = utf16_units(units)?;
        char::decode_utf16(u.iter().copied())
            .collect::<Result<String, _>>()
            .map_err(|_| Error::Invalid(what))
    }

    fn utf16_bytes(s: &str, v: &mut Vec<u8>) {
        for u in s.encode_utf16() {
            p16(v, u);
        }
    }

    impl FsctlRequest {
        /// Read the request from its code and input.
        ///
        /// # Errors
        /// [`Error::Truncated`] or [`Error::Invalid`] when the input of a typed code does not hold
        /// what the structure requires (a negative offset, a compression state that is not 0, 1 or
        /// 2, an odd-length name). The session answers such a request `STATUS_INVALID_PARAMETER`.
        #[allow(clippy::too_many_lines)] // one arm per FSCTL, as in the specification
        pub fn decode(io_control_code: u32, input: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(input);
            Ok(match io_control_code {
                code::FSCTL_CREATE_OR_GET_OBJECT_ID => Self::CreateOrGetObjectId,
                code::FSCTL_DELETE_OBJECT_ID => Self::DeleteObjectId,
                code::FSCTL_GET_OBJECT_ID => Self::GetObjectId,
                code::FSCTL_GET_COMPRESSION => Self::GetCompression,
                code::FSCTL_SET_ZERO_ON_DEALLOCATION => Self::SetZeroOnDeallocation,
                code::FSCTL_RECALL_FILE => Self::RecallFile,
                code::FSCTL_SET_OBJECT_ID => Self::SetObjectId(FileObjectIdBuffer::decode(input)?),
                code::FSCTL_SET_OBJECT_ID_EXTENDED => {
                    let mut a = [0u8; 48];
                    a.copy_from_slice(r.take(48)?);
                    Self::SetObjectIdExtended(a)
                }
                code::FSCTL_SET_COMPRESSION => {
                    let state = r.u16()?;
                    if state > code::COMPRESSION_FORMAT_LZNT1 {
                        return Err(Error::Invalid("compression state"));
                    }
                    Self::SetCompression(state)
                }
                code::FSCTL_SET_SPARSE => {
                    // No data element at all is the same as SetSparse TRUE (2.3.83).
                    Self::SetSparse(if input.is_empty() { true } else { r.u8()? != 0 })
                }
                code::FSCTL_SET_ZERO_DATA => {
                    let file_offset = r.i64()?;
                    let beyond_final_zero = r.i64()?;
                    if file_offset < 0 || beyond_final_zero < 0 {
                        return Err(Error::Invalid("zero data range"));
                    }
                    Self::SetZeroData {
                        file_offset,
                        beyond_final_zero,
                    }
                }
                code::FSCTL_QUERY_ALLOCATED_RANGES => {
                    let file_offset = r.i64()?;
                    let length = r.i64()?;
                    if file_offset < 0 || length < 0 || file_offset.checked_add(length).is_none() {
                        return Err(Error::Invalid("allocated range"));
                    }
                    Self::QueryAllocatedRanges(AllocatedRange {
                        file_offset,
                        length,
                    })
                }
                code::FSCTL_IS_PATHNAME_VALID => {
                    let n = r.u32()? as usize;
                    Self::IsPathnameValid(text(r.take(n)?, "path name")?)
                }
                code::FSCTL_PIPE_WAIT => {
                    let timeout = r.i64()?;
                    let n = r.u32()? as usize;
                    let timeout_specified = r.u8()? != 0;
                    r.skip(1)?;
                    Self::PipeWait {
                        timeout,
                        timeout_specified,
                        name: text(r.take(n)?, "pipe name")?,
                    }
                }
                code::FSCTL_GET_REPARSE_POINT => Self::GetReparsePoint,
                code::FSCTL_SET_REPARSE_POINT => Self::SetReparsePoint(ReparseData::decode(input)?),
                code::FSCTL_DELETE_REPARSE_POINT => {
                    let data = ReparseData::decode(input)?;
                    if !data.data().is_empty() {
                        return Err(Error::Invalid("reparse data on delete"));
                    }
                    Self::DeleteReparsePoint(data)
                }
                code::FSCTL_FILESYSTEM_GET_STATISTICS => Self::FilesystemGetStatistics,
                code::FSCTL_GET_NTFS_VOLUME_DATA => Self::GetNtfsVolumeData,
                code::FSCTL_GET_RETRIEVAL_POINTERS => {
                    let starting_vcn = r.i64()?;
                    if starting_vcn < 0 {
                        return Err(Error::Invalid("starting VCN"));
                    }
                    Self::GetRetrievalPointers { starting_vcn }
                }
                code::FSCTL_READ_FILE_USN_DATA => Self::ReadFileUsnData(if input.is_empty() {
                    None
                } else {
                    Some(UsnVersions {
                        min_major_version: r.u16()?,
                        max_major_version: r.u16()?,
                    })
                }),
                code::FSCTL_WRITE_USN_CLOSE_RECORD => Self::WriteUsnCloseRecord,
                code::FSCTL_SIS_COPYFILE => Self::SisCopyFile(SisCopyFile::decode(input)?),
                code::FSCTL_FIND_FILES_BY_SID => {
                    let restart = r.u32()?;
                    if restart > 1 {
                        return Err(Error::Invalid("restart value"));
                    }
                    Self::FindFilesBySid {
                        restart: restart == 1,
                        sid: Sid::read(&mut r)?,
                    }
                }
                code::FSCTL_SET_ENCRYPTION => {
                    let operation = r.u32()?;
                    let private = r.u8()?;
                    r.skip(3)?;
                    if !(code::FILE_SET_ENCRYPTION..=code::STREAM_CLEAR_ENCRYPTION)
                        .contains(&operation)
                    {
                        return Err(Error::Invalid("encryption operation"));
                    }
                    Self::SetEncryption { operation, private }
                }
                code::FSCTL_PIPE_TRANSCEIVE => Self::PipeTransceive(PipeData(input.to_vec())),
                _ => Self::Other {
                    code: io_control_code,
                    input: input.to_vec(),
                },
            })
        }

        /// The `IoControlCode` this request carries.
        #[must_use]
        pub fn control_code(&self) -> u32 {
            match self {
                Self::CreateOrGetObjectId => code::FSCTL_CREATE_OR_GET_OBJECT_ID,
                Self::DeleteObjectId => code::FSCTL_DELETE_OBJECT_ID,
                Self::GetObjectId => code::FSCTL_GET_OBJECT_ID,
                Self::SetObjectId(_) => code::FSCTL_SET_OBJECT_ID,
                Self::SetObjectIdExtended(_) => code::FSCTL_SET_OBJECT_ID_EXTENDED,
                Self::GetCompression => code::FSCTL_GET_COMPRESSION,
                Self::SetCompression(_) => code::FSCTL_SET_COMPRESSION,
                Self::SetSparse(_) => code::FSCTL_SET_SPARSE,
                Self::SetZeroData { .. } => code::FSCTL_SET_ZERO_DATA,
                Self::SetZeroOnDeallocation => code::FSCTL_SET_ZERO_ON_DEALLOCATION,
                Self::RecallFile => code::FSCTL_RECALL_FILE,
                Self::QueryAllocatedRanges(_) => code::FSCTL_QUERY_ALLOCATED_RANGES,
                Self::IsPathnameValid(_) => code::FSCTL_IS_PATHNAME_VALID,
                Self::PipeWait { .. } => code::FSCTL_PIPE_WAIT,
                Self::GetReparsePoint => code::FSCTL_GET_REPARSE_POINT,
                Self::SetReparsePoint(_) => code::FSCTL_SET_REPARSE_POINT,
                Self::DeleteReparsePoint(_) => code::FSCTL_DELETE_REPARSE_POINT,
                Self::FilesystemGetStatistics => code::FSCTL_FILESYSTEM_GET_STATISTICS,
                Self::GetNtfsVolumeData => code::FSCTL_GET_NTFS_VOLUME_DATA,
                Self::GetRetrievalPointers { .. } => code::FSCTL_GET_RETRIEVAL_POINTERS,
                Self::ReadFileUsnData(_) => code::FSCTL_READ_FILE_USN_DATA,
                Self::WriteUsnCloseRecord => code::FSCTL_WRITE_USN_CLOSE_RECORD,
                Self::SisCopyFile(_) => code::FSCTL_SIS_COPYFILE,
                Self::FindFilesBySid { .. } => code::FSCTL_FIND_FILES_BY_SID,
                Self::SetEncryption { .. } => code::FSCTL_SET_ENCRYPTION,
                Self::PipeTransceive(_) => code::FSCTL_PIPE_TRANSCEIVE,
                Self::Other { code, .. } => *code,
            }
        }

        /// The `InputBuffer` octets. `SetSparse(true)` is written as an explicit one-octet buffer.
        ///
        /// # Errors
        /// [`Error::TooLong`] for a name that does not fit its length field.
        pub fn encode_input(&self) -> Result<Vec<u8>, Error> {
            let mut v = Vec::new();
            match self {
                Self::CreateOrGetObjectId
                | Self::DeleteObjectId
                | Self::GetObjectId
                | Self::GetCompression
                | Self::SetZeroOnDeallocation
                | Self::RecallFile
                | Self::GetReparsePoint
                | Self::FilesystemGetStatistics
                | Self::GetNtfsVolumeData
                | Self::WriteUsnCloseRecord
                | Self::ReadFileUsnData(None) => {}
                Self::SetReparsePoint(d) | Self::DeleteReparsePoint(d) => v = d.encode(),
                Self::GetRetrievalPointers { starting_vcn } => pi64(&mut v, *starting_vcn),
                Self::ReadFileUsnData(Some(u)) => {
                    p16(&mut v, u.min_major_version);
                    p16(&mut v, u.max_major_version);
                }
                Self::SisCopyFile(c) => v = c.encode()?,
                Self::FindFilesBySid { restart, sid } => {
                    p32(&mut v, u32::from(*restart));
                    sid.write(&mut v);
                }
                Self::SetEncryption { operation, private } => {
                    p32(&mut v, *operation);
                    v.push(*private);
                    v.extend_from_slice(&[0; 3]);
                }
                Self::PipeTransceive(d) => v.extend_from_slice(&d.0),
                Self::SetObjectId(b) => v = b.encode(),
                Self::SetObjectIdExtended(a) => v.extend_from_slice(a),
                Self::SetCompression(s) => p16(&mut v, *s),
                Self::SetSparse(b) => v.push(u8::from(*b)),
                Self::SetZeroData {
                    file_offset,
                    beyond_final_zero,
                } => {
                    pi64(&mut v, *file_offset);
                    pi64(&mut v, *beyond_final_zero);
                }
                Self::QueryAllocatedRanges(r) => {
                    pi64(&mut v, r.file_offset);
                    pi64(&mut v, r.length);
                }
                Self::IsPathnameValid(s) => {
                    let mut name = Vec::new();
                    utf16_bytes(s, &mut name);
                    p32(&mut v, super::len32(name.len(), "path name")?);
                    v.extend_from_slice(&name);
                }
                Self::PipeWait {
                    timeout,
                    timeout_specified,
                    name,
                } => {
                    let mut n = Vec::new();
                    utf16_bytes(name, &mut n);
                    pi64(&mut v, *timeout);
                    p32(&mut v, super::len32(n.len(), "pipe name")?);
                    v.push(u8::from(*timeout_specified));
                    v.push(0);
                    v.extend_from_slice(&n);
                }
                Self::Other { input, .. } => v.extend_from_slice(input),
            }
            Ok(v)
        }

        /// Whether the request cannot change the file, so that a read-only drive may serve it.
        /// Creating an object id changes the file; the compression, sparse, zero, recall,
        /// reparse set and delete, encryption, copy and USN close record requests change the file
        /// or volume, and a pipe transceive writes; the rest are queries. An unknown code is not
        /// safe.
        #[must_use]
        pub fn is_read_only_safe(&self) -> bool {
            matches!(
                self,
                Self::GetObjectId
                    | Self::GetCompression
                    | Self::QueryAllocatedRanges(_)
                    | Self::IsPathnameValid(_)
                    | Self::GetReparsePoint
                    | Self::FilesystemGetStatistics
                    | Self::GetNtfsVolumeData
                    | Self::GetRetrievalPointers { .. }
                    | Self::ReadFileUsnData(_)
                    | Self::FindFilesBySid { .. }
            )
        }
    }

    /// The `OutputBuffer` a drive backend answers a device control request with.
    #[derive(Clone, PartialEq, Eq)]
    pub enum FsctlReply {
        /// A `FILE_OBJECTID_BUFFER`: the answer of `FSCTL_CREATE_OR_GET_OBJECT_ID` (2.3.2) and
        /// `FSCTL_GET_OBJECT_ID` (2.3.26).
        ObjectId(FileObjectIdBuffer),
        /// `CompressionState` (2.3.18).
        Compression(u16),
        /// Zero or more `FILE_ALLOCATED_RANGE_BUFFER`s (2.3.52).
        AllocatedRanges(Vec<AllocatedRange>),
        /// The reparse data buffer of `FSCTL_GET_REPARSE_POINT` (2.3.28).
        ReparsePoint(ReparseData),
        /// The `USN_RECORD_V2` or `V3` of `FSCTL_READ_FILE_USN_DATA` (2.3.62).
        UsnRecord(UsnRecord),
        /// The `Usn` of `FSCTL_WRITE_USN_CLOSE_RECORD` (2.3.93), at least 0.
        Usn(i64),
        /// The `RETRIEVAL_POINTERS_BUFFER` of `FSCTL_GET_RETRIEVAL_POINTERS` (2.3.32).
        RetrievalPointers(RetrievalPointers),
        /// The answer of `FSCTL_FILESYSTEM_GET_STATISTICS` (2.3.12).
        Statistics(Statistics),
        /// The `NTFS_VOLUME_DATA_BUFFER` of `FSCTL_GET_NTFS_VOLUME_DATA` (2.3.22).
        NtfsVolumeData(NtfsVolumeData),
        /// The relative path names of `FSCTL_FIND_FILES_BY_SID` (2.3.16). An empty name is not
        /// written.
        FoundFiles(Vec<String>),
        /// `NoEncryptedStreams` of the `DECRYPTION_STATUS_BUFFER` that
        /// `FSCTL_SET_ENCRYPTION` returns when an output buffer is given (2.3.72.1).
        DecryptionStatus(bool),
        /// No output: the answer of the requests that have none, and of a valid path name.
        Empty,
        /// Octets as they go on the wire, for the codes that are not typed.
        Raw(Vec<u8>),
    }

    impl core::fmt::Debug for FsctlReply {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::ObjectId(_) => f.write_str("ObjectId"),
                Self::Compression(s) => f.debug_tuple("Compression").field(s).finish(),
                Self::AllocatedRanges(r) => f
                    .debug_struct("AllocatedRanges")
                    .field("count", &r.len())
                    .finish(),
                Self::ReparsePoint(d) => f
                    .debug_struct("ReparsePoint")
                    .field("tag", &d.tag())
                    .field("len", &d.data().len())
                    .finish(),
                Self::UsnRecord(_) => f.write_str("UsnRecord"),
                Self::Usn(u) => f.debug_tuple("Usn").field(u).finish(),
                Self::RetrievalPointers(p) => f
                    .debug_struct("RetrievalPointers")
                    .field("count", &p.extents.len())
                    .finish(),
                Self::Statistics(s) => f
                    .debug_struct("Statistics")
                    .field("processors", &s.processors())
                    .finish(),
                Self::NtfsVolumeData(_) => f.write_str("NtfsVolumeData"),
                Self::FoundFiles(n) => f
                    .debug_struct("FoundFiles")
                    .field("count", &n.len())
                    .finish(),
                Self::DecryptionStatus(b) => f.debug_tuple("DecryptionStatus").field(b).finish(),
                Self::Empty => f.write_str("Empty"),
                Self::Raw(b) => f.debug_struct("Raw").field("len", &b.len()).finish(),
            }
        }
    }

    impl FsctlReply {
        /// The `OutputBuffer` octets.
        #[must_use]
        pub fn encode(&self) -> Vec<u8> {
            match self {
                Self::ObjectId(b) => b.encode(),
                Self::Compression(s) => s.to_le_bytes().to_vec(),
                Self::AllocatedRanges(rs) => {
                    let mut v = Vec::with_capacity(rs.len() * AllocatedRange::LEN);
                    for r in rs {
                        pi64(&mut v, r.file_offset);
                        pi64(&mut v, r.length);
                    }
                    v
                }
                Self::ReparsePoint(d) => d.encode(),
                Self::UsnRecord(u) => u.encode(),
                Self::Usn(u) => u.to_le_bytes().to_vec(),
                Self::RetrievalPointers(p) => p.encode(),
                Self::Statistics(s) => s.encode(),
                Self::NtfsVolumeData(d) => d.encode(),
                Self::FoundFiles(names) => encode_found(names),
                Self::DecryptionStatus(b) => alloc::vec![u8::from(*b)],
                Self::Empty => Vec::new(),
                Self::Raw(b) => b.clone(),
            }
        }

        /// Read the output of a request with code `io_control_code`.
        ///
        /// # Errors
        /// [`Error::Truncated`] or [`Error::Invalid`] for an output that is not what the structure
        /// allows: a range with a length of 0 or a negative offset, a compression state other than
        /// 0 or 2, a size that is not a whole number of ranges, a length or count that does not
        /// match the octets, a negative USN or VCN.
        pub fn decode(io_control_code: u32, output: &[u8]) -> Result<Self, Error> {
            Ok(match io_control_code {
                code::FSCTL_CREATE_OR_GET_OBJECT_ID | code::FSCTL_GET_OBJECT_ID => {
                    Self::ObjectId(FileObjectIdBuffer::decode(output)?)
                }
                code::FSCTL_GET_COMPRESSION => {
                    let s = Reader::new(output).u16()?;
                    if s != code::COMPRESSION_FORMAT_NONE && s != code::COMPRESSION_FORMAT_LZNT1 {
                        return Err(Error::Invalid("compression state"));
                    }
                    Self::Compression(s)
                }
                code::FSCTL_QUERY_ALLOCATED_RANGES => {
                    if output.len() % AllocatedRange::LEN != 0 {
                        return Err(Error::Invalid("allocated range list length"));
                    }
                    let mut r = Reader::new(output);
                    let mut v = Vec::with_capacity(output.len() / AllocatedRange::LEN);
                    while r.remaining() > 0 {
                        let file_offset = r.i64()?;
                        let length = r.i64()?;
                        if file_offset < 0 || length <= 0 {
                            return Err(Error::Invalid("allocated range"));
                        }
                        v.push(AllocatedRange {
                            file_offset,
                            length,
                        });
                    }
                    Self::AllocatedRanges(v)
                }
                code::FSCTL_GET_REPARSE_POINT => Self::ReparsePoint(ReparseData::decode(output)?),
                code::FSCTL_READ_FILE_USN_DATA => Self::UsnRecord(UsnRecord::decode(output)?),
                code::FSCTL_WRITE_USN_CLOSE_RECORD => {
                    let usn = Reader::new(output).i64()?;
                    if usn < 0 {
                        return Err(Error::Invalid("negative USN"));
                    }
                    Self::Usn(usn)
                }
                code::FSCTL_GET_RETRIEVAL_POINTERS => {
                    Self::RetrievalPointers(RetrievalPointers::decode(output)?)
                }
                code::FSCTL_FILESYSTEM_GET_STATISTICS => {
                    Self::Statistics(Statistics::decode(output)?)
                }
                code::FSCTL_GET_NTFS_VOLUME_DATA => {
                    Self::NtfsVolumeData(NtfsVolumeData::decode(output)?)
                }
                code::FSCTL_FIND_FILES_BY_SID => Self::FoundFiles(decode_found(output)?),
                code::FSCTL_SET_ENCRYPTION if !output.is_empty() => {
                    Self::DecryptionStatus(Reader::new(output).u8()? != 0)
                }
                _ if output.is_empty() => Self::Empty,
                _ => Self::Raw(output.to_vec()),
            })
        }
    }

    // -----------------------------------------------------------------------------------------
    // Structures of the other requests and replies.
    // -----------------------------------------------------------------------------------------

    /// The octets of an `FSCTL_PIPE_TRANSCEIVE` input. `Debug` prints the length only.
    #[derive(Clone, PartialEq, Eq)]
    pub struct PipeData(pub Vec<u8>);

    impl core::fmt::Debug for PipeData {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("PipeData")
                .field("len", &self.0.len())
                .finish()
        }
    }

    /// A `REPARSE_DATA_BUFFER` (MS-FSCC 2.1.2.2), used by the tags with the high bit set, or a
    /// `REPARSE_GUID_DATA_BUFFER` (2.1.2.3), used by the others.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReparseData {
        tag: u32,
        guid: Option<[u8; 16]>,
        data: Vec<u8>,
    }

    const MICROSOFT_TAG: u32 = 0x8000_0000;

    impl ReparseData {
        /// A buffer for `tag`. `guid` is given exactly when the high bit of `tag` is 0.
        ///
        /// # Errors
        /// [`Error::Invalid`] when `guid` does not fit the tag, [`Error::TooLong`] when `data`
        /// does not fit `ReparseDataLength`.
        pub fn new(tag: u32, guid: Option<[u8; 16]>, data: Vec<u8>) -> Result<Self, Error> {
            if guid.is_some() != (tag & MICROSOFT_TAG == 0) {
                return Err(Error::Invalid("reparse GUID does not match the tag"));
            }
            if data.len() > usize::from(u16::MAX) {
                return Err(Error::TooLong("reparse data"));
            }
            Ok(Self { tag, guid, data })
        }

        /// `ReparseTag`.
        #[must_use]
        pub fn tag(&self) -> u32 {
            self.tag
        }

        /// `ReparseGuid`, present for a tag with the high bit clear.
        #[must_use]
        pub fn guid(&self) -> Option<[u8; 16]> {
            self.guid
        }

        /// `DataBuffer`.
        #[must_use]
        pub fn data(&self) -> &[u8] {
            &self.data
        }

        /// The octets, `Reserved` written as 0.
        #[must_use]
        pub fn encode(&self) -> Vec<u8> {
            let mut v = Vec::new();
            p32(&mut v, self.tag);
            // `new` and `decode` keep the length within 16 bits.
            p16(&mut v, u16::try_from(self.data.len()).unwrap_or(u16::MAX));
            p16(&mut v, 0);
            if let Some(g) = self.guid {
                v.extend_from_slice(&g);
            }
            v.extend_from_slice(&self.data);
            v
        }

        /// Decode a whole buffer.
        ///
        /// # Errors
        /// [`Error::Truncated`] when the buffer is shorter than `ReparseDataLength` says,
        /// [`Error::Invalid`] when octets follow the data.
        pub fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let tag = r.u32()?;
            let n = usize::from(r.u16()?);
            r.skip(2)?;
            let guid = if tag & MICROSOFT_TAG == 0 {
                let mut g = [0u8; 16];
                g.copy_from_slice(r.take(16)?);
                Some(g)
            } else {
                None
            };
            let data = r.take(n)?.to_vec();
            if r.remaining() != 0 {
                return Err(Error::Invalid("octets after the reparse data"));
            }
            Ok(Self { tag, guid, data })
        }

        /// The data read as a symbolic link (2.1.2.4).
        ///
        /// # Errors
        /// [`Error::Invalid`] for another tag, unknown flags or a name outside `PathBuffer`;
        /// [`Error::Truncated`].
        pub fn symbolic_link(&self) -> Result<SymbolicLink, Error> {
            if self.tag != code::IO_REPARSE_TAG_SYMLINK {
                return Err(Error::Invalid("not a symbolic link reparse tag"));
            }
            let mut r = Reader::new(&self.data);
            let names = NameOffsets::read(&mut r)?;
            let flags = r.u32()?;
            if flags > code::SYMLINK_FLAG_RELATIVE {
                return Err(Error::Invalid("symbolic link flags"));
            }
            let (substitute_name, print_name) = names.resolve(r.rest())?;
            Ok(SymbolicLink {
                substitute_name,
                print_name,
                relative: flags == code::SYMLINK_FLAG_RELATIVE,
            })
        }

        /// The data read as a mount point (2.1.2.5).
        ///
        /// # Errors
        /// [`Error::Invalid`] for another tag or a name outside `PathBuffer`;
        /// [`Error::Truncated`].
        pub fn mount_point(&self) -> Result<MountPoint, Error> {
            if self.tag != code::IO_REPARSE_TAG_MOUNT_POINT {
                return Err(Error::Invalid("not a mount point reparse tag"));
            }
            let mut r = Reader::new(&self.data);
            let names = NameOffsets::read(&mut r)?;
            let (substitute_name, print_name) = names.resolve(r.rest())?;
            Ok(MountPoint {
                substitute_name,
                print_name,
            })
        }
    }

    /// The four offset and length fields the symbolic link and mount point buffers share.
    struct NameOffsets {
        substitute: (u16, u16),
        print: (u16, u16),
    }

    impl NameOffsets {
        fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
            Ok(Self {
                substitute: (r.u16()?, r.u16()?),
                print: (r.u16()?, r.u16()?),
            })
        }

        fn resolve(&self, path_buffer: &[u8]) -> Result<(String, String), Error> {
            let name = |(offset, length): (u16, u16)| {
                if offset % 2 != 0 {
                    return Err(Error::Invalid("odd name offset"));
                }
                let mut r = Reader::new(path_buffer);
                r.skip(usize::from(offset))?;
                text(r.take(usize::from(length))?, "reparse path name")
            };
            Ok((name(self.substitute)?, name(self.print)?))
        }
    }

    /// The substitute name then the print name, without terminators, after their offsets and
    /// lengths and `flags`.
    fn link_data(
        tag: u32,
        substitute: &str,
        print: &str,
        flags: Option<u32>,
    ) -> Result<ReparseData, Error> {
        let (mut s, mut p) = (Vec::new(), Vec::new());
        utf16_bytes(substitute, &mut s);
        utf16_bytes(print, &mut p);
        let short = |n: usize| u16::try_from(n).map_err(|_| Error::TooLong("reparse path name"));
        let mut v = Vec::new();
        p16(&mut v, 0);
        p16(&mut v, short(s.len())?);
        p16(&mut v, short(s.len())?);
        p16(&mut v, short(p.len())?);
        if let Some(f) = flags {
            p32(&mut v, f);
        }
        v.extend_from_slice(&s);
        v.extend_from_slice(&p);
        ReparseData::new(tag, None, v)
    }

    /// The names of a symbolic link reparse point (MS-FSCC 2.1.2.4).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SymbolicLink {
        /// The path of the target.
        pub substitute_name: String,
        /// The path to show a user.
        pub print_name: String,
        /// `SYMLINK_FLAG_RELATIVE`: the substitute name is relative to the link's directory.
        pub relative: bool,
    }

    impl SymbolicLink {
        /// The reparse data buffer for this link.
        ///
        /// # Errors
        /// [`Error::TooLong`].
        pub fn to_reparse(&self) -> Result<ReparseData, Error> {
            link_data(
                code::IO_REPARSE_TAG_SYMLINK,
                &self.substitute_name,
                &self.print_name,
                Some(u32::from(self.relative)),
            )
        }
    }

    /// The names of a mount point reparse point (MS-FSCC 2.1.2.5).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MountPoint {
        /// The path of the target.
        pub substitute_name: String,
        /// The path to show a user.
        pub print_name: String,
    }

    impl MountPoint {
        /// The reparse data buffer for this mount point.
        ///
        /// # Errors
        /// [`Error::TooLong`].
        pub fn to_reparse(&self) -> Result<ReparseData, Error> {
            link_data(
                code::IO_REPARSE_TAG_MOUNT_POINT,
                &self.substitute_name,
                &self.print_name,
                None,
            )
        }
    }

    /// `READ_FILE_USN_DATA` (MS-FSCC 2.3.61): the record versions the sender accepts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UsnVersions {
        /// `MinMajorVersion`.
        pub min_major_version: u16,
        /// `MaxMajorVersion`.
        pub max_major_version: u16,
    }

    /// The file ids of a USN record, whose width is its major version.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UsnFileIds {
        /// `USN_RECORD_V2`: 64-bit ids (MS-FSCC 2.3.62.2).
        V2 {
            /// `FileReferenceNumber`.
            file: u64,
            /// `ParentFileReferenceNumber`.
            parent: u64,
        },
        /// `USN_RECORD_V3`: 128-bit ids (2.3.62.3).
        V3 {
            /// `FileReferenceNumber`.
            file: [u8; 16],
            /// `ParentFileReferenceNumber`.
            parent: [u8; 16],
        },
    }

    /// A `USN_RECORD_V2` or `USN_RECORD_V3` (MS-FSCC 2.3.62.2, 2.3.62.3), minor version 0.
    ///
    /// 2.3.62.2 says `TimeStamp`, `Reason`, `SourceInfo` and `SecurityId` are 0 in a record this
    /// FSCTL returns. That is the sender's duty; the values are kept as read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UsnRecord {
        /// The major version and the two file ids.
        pub ids: UsnFileIds,
        /// `Usn`, at least 0.
        pub usn: i64,
        /// `TimeStamp`, 100 ns intervals since 1601 (2.1.1).
        pub time_stamp: i64,
        /// `Reason`.
        pub reason: u32,
        /// `SourceInfo`.
        pub source_info: u32,
        /// `SecurityId`.
        pub security_id: u32,
        /// `FileAttributes`.
        pub file_attributes: u32,
        file_name: String,
    }

    impl UsnRecord {
        const V2_HEADER: u16 = 60;
        const V3_HEADER: u16 = 76;

        /// A record with every number zero.
        ///
        /// # Errors
        /// [`Error::TooLong`] when the name does not fit `FileNameLength`.
        pub fn new(ids: UsnFileIds, file_name: &str) -> Result<Self, Error> {
            if file_name.encode_utf16().count() > usize::from(u16::MAX / 2) {
                return Err(Error::TooLong("USN file name"));
            }
            Ok(Self {
                ids,
                usn: 0,
                time_stamp: 0,
                reason: 0,
                source_info: 0,
                security_id: 0,
                file_attributes: 0,
                file_name: String::from(file_name),
            })
        }

        /// `FileName`.
        #[must_use]
        pub fn file_name(&self) -> &str {
            &self.file_name
        }

        /// The record, the name directly after the fixed fields.
        #[must_use]
        pub fn encode(&self) -> Vec<u8> {
            let mut name = Vec::new();
            utf16_bytes(&self.file_name, &mut name);
            let (major, header) = match self.ids {
                UsnFileIds::V2 { .. } => (2u16, Self::V2_HEADER),
                UsnFileIds::V3 { .. } => (3, Self::V3_HEADER),
            };
            let length = usize::from(header) + name.len();
            let mut v = Vec::with_capacity(length);
            // `new` and `decode` keep the name within 16 bits, so neither length saturates.
            p32(&mut v, u32::try_from(length).unwrap_or(u32::MAX));
            p16(&mut v, major);
            p16(&mut v, 0);
            match self.ids {
                UsnFileIds::V2 { file, parent } => {
                    super::p64(&mut v, file);
                    super::p64(&mut v, parent);
                }
                UsnFileIds::V3 { file, parent } => {
                    v.extend_from_slice(&file);
                    v.extend_from_slice(&parent);
                }
            }
            pi64(&mut v, self.usn);
            pi64(&mut v, self.time_stamp);
            p32(&mut v, self.reason);
            p32(&mut v, self.source_info);
            p32(&mut v, self.security_id);
            p32(&mut v, self.file_attributes);
            p16(&mut v, u16::try_from(name.len()).unwrap_or(u16::MAX));
            p16(&mut v, header);
            v.extend_from_slice(&name);
            v
        }

        /// Decode one record that fills the buffer.
        ///
        /// # Errors
        /// [`Error::Truncated`], or [`Error::Invalid`] for a `RecordLength` that is not the
        /// buffer's length, another version, a negative USN or a name outside the record.
        pub fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let record_length = r.u32()? as usize;
            let major = r.u16()?;
            if r.u16()? != 0 {
                return Err(Error::Invalid("USN minor version"));
            }
            let (header, ids) = match major {
                2 => (
                    Self::V2_HEADER,
                    UsnFileIds::V2 {
                        file: r.u64()?,
                        parent: r.u64()?,
                    },
                ),
                3 => {
                    let (mut file, mut parent) = ([0u8; 16], [0u8; 16]);
                    file.copy_from_slice(r.take(16)?);
                    parent.copy_from_slice(r.take(16)?);
                    (Self::V3_HEADER, UsnFileIds::V3 { file, parent })
                }
                _ => return Err(Error::Invalid("USN major version")),
            };
            let usn = r.i64()?;
            if usn < 0 {
                return Err(Error::Invalid("negative USN"));
            }
            let time_stamp = r.i64()?;
            let reason = r.u32()?;
            let source_info = r.u32()?;
            let security_id = r.u32()?;
            let file_attributes = r.u32()?;
            let length = usize::from(r.u16()?);
            let offset = r.u16()?;
            if record_length != b.len() {
                return Err(Error::Invalid("USN record length"));
            }
            if offset < header {
                return Err(Error::Invalid("USN file name offset"));
            }
            let mut name = Reader::new(b);
            name.skip(usize::from(offset))?;
            let file_name = text(name.take(length)?, "USN file name")?;
            Ok(Self {
                ids,
                usn,
                time_stamp,
                reason,
                source_info,
                security_id,
                file_attributes,
                file_name,
            })
        }
    }

    /// One `EXTENTS` element (MS-FSCC 2.3.32.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Extent {
        /// `NextVcn`: where the next extent begins.
        pub next_vcn: i64,
        /// `Lcn`; -1 for a compressed or sparse region.
        pub lcn: i64,
    }

    /// `RETRIEVAL_POINTERS_BUFFER` (MS-FSCC 2.3.32).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RetrievalPointers {
        /// `StartingVcn`, at least 0.
        pub starting_vcn: i64,
        /// `Extents`.
        pub extents: Vec<Extent>,
    }

    impl RetrievalPointers {
        fn encode(&self) -> Vec<u8> {
            let mut v = Vec::with_capacity(16 + self.extents.len() * 16);
            let count = u32::try_from(self.extents.len()).unwrap_or(u32::MAX);
            p32(&mut v, count);
            p32(&mut v, 0);
            pi64(&mut v, self.starting_vcn);
            for e in &self.extents {
                pi64(&mut v, e.next_vcn);
                pi64(&mut v, e.lcn);
            }
            v
        }

        fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let count = r.u32()? as usize;
            r.skip(4)?;
            let starting_vcn = r.i64()?;
            if starting_vcn < 0 {
                return Err(Error::Invalid("starting VCN"));
            }
            // The count is checked against the octets before anything is allocated.
            if count > r.remaining() / 16 {
                return Err(Error::Truncated);
            }
            if r.remaining() != count * 16 {
                return Err(Error::Invalid("octets after the extents"));
            }
            let mut extents = Vec::with_capacity(count);
            for _ in 0..count {
                extents.push(Extent {
                    next_vcn: r.i64()?,
                    lcn: r.i64()?,
                });
            }
            Ok(Self {
                starting_vcn,
                extents,
            })
        }
    }

    /// `NTFS_VOLUME_DATA_BUFFER` (MS-FSCC 2.3.22): 96 octets.
    #[allow(missing_docs)] // field names are the specification's own
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct NtfsVolumeData {
        pub volume_serial_number: i64,
        pub number_sectors: i64,
        pub total_clusters: i64,
        pub free_clusters: i64,
        pub total_reserved: i64,
        pub bytes_per_sector: u32,
        pub bytes_per_cluster: u32,
        pub bytes_per_file_record_segment: u32,
        pub clusters_per_file_record_segment: u32,
        pub mft_valid_data_length: i64,
        pub mft_start_lcn: i64,
        pub mft2_start_lcn: i64,
        pub mft_zone_start: i64,
        pub mft_zone_end: i64,
    }

    impl NtfsVolumeData {
        /// The encoded size.
        pub const LEN: usize = 96;

        fn encode(&self) -> Vec<u8> {
            let mut v = Vec::with_capacity(Self::LEN);
            for x in [
                self.volume_serial_number,
                self.number_sectors,
                self.total_clusters,
                self.free_clusters,
                self.total_reserved,
            ] {
                pi64(&mut v, x);
            }
            for x in [
                self.bytes_per_sector,
                self.bytes_per_cluster,
                self.bytes_per_file_record_segment,
                self.clusters_per_file_record_segment,
            ] {
                p32(&mut v, x);
            }
            for x in [
                self.mft_valid_data_length,
                self.mft_start_lcn,
                self.mft2_start_lcn,
                self.mft_zone_start,
                self.mft_zone_end,
            ] {
                pi64(&mut v, x);
            }
            v
        }

        fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            // Struct fields are evaluated in the order written, which is the wire order.
            Ok(Self {
                volume_serial_number: r.i64()?,
                number_sectors: r.i64()?,
                total_clusters: r.i64()?,
                free_clusters: r.i64()?,
                total_reserved: r.i64()?,
                bytes_per_sector: r.u32()?,
                bytes_per_cluster: r.u32()?,
                bytes_per_file_record_segment: r.u32()?,
                clusters_per_file_record_segment: r.u32()?,
                mft_valid_data_length: r.i64()?,
                mft_start_lcn: r.i64()?,
                mft2_start_lcn: r.i64()?,
                mft_zone_start: r.i64()?,
                mft_zone_end: r.i64()?,
            })
        }
    }

    /// A fixed little-endian layout made of counters.
    trait Wire: Sized {
        const SIZE: usize;
        fn read(r: &mut Reader<'_>) -> Result<Self, Error>;
        fn write(&self, v: &mut Vec<u8>);
    }

    impl Wire for u16 {
        const SIZE: usize = 2;
        fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
            r.u16()
        }
        fn write(&self, v: &mut Vec<u8>) {
            p16(v, *self);
        }
    }

    impl Wire for u32 {
        const SIZE: usize = 4;
        fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
            r.u32()
        }
        fn write(&self, v: &mut Vec<u8>) {
            p32(v, *self);
        }
    }

    /// Two unused octets: written as 0, ignored when read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Padding2;

    impl Wire for Padding2 {
        const SIZE: usize = 2;
        fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
            r.skip(2)?;
            Ok(Self)
        }
        fn write(&self, v: &mut Vec<u8>) {
            p16(v, 0);
        }
    }

    /// A structure whose fields are the specification's counters, in wire order.
    macro_rules! counters {
        ($(#[$doc:meta])* $name:ident { $($field:ident: $ty:ty,)+ }) => {
            $(#[$doc])*
            #[allow(missing_docs)] // field names are the specification's own
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
            pub struct $name {
                $(pub $field: $ty,)+
            }

            impl $name {
                /// The encoded size.
                pub const LEN: usize = <Self as Wire>::SIZE;
            }

            impl Wire for $name {
                const SIZE: usize = 0 $(+ <$ty as Wire>::SIZE)+;
                fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
                    Ok(Self {
                        $($field: <$ty as Wire>::read(r)?,)+
                    })
                }
                fn write(&self, v: &mut Vec<u8>) {
                    $(Wire::write(&self.$field, v);)+
                }
            }
        };
    }

    counters! {
        /// The counters of `FILESYSTEM_STATISTICS` (MS-FSCC 2.3.12.1) after its `FileSystemType`,
        /// `Version` and `SizeOfCompleteStructure`, which [`Statistics`] writes.
        FilesystemStatistics {
            user_file_reads: u32,
            user_file_read_bytes: u32,
            user_disk_reads: u32,
            user_file_writes: u32,
            user_file_write_bytes: u32,
            user_disk_writes: u32,
            meta_data_reads: u32,
            meta_data_read_bytes: u32,
            meta_data_disk_reads: u32,
            meta_data_writes: u32,
            meta_data_write_bytes: u32,
            meta_data_disk_writes: u32,
        }
    }

    counters! {
        /// `MftWritesUserLevel`, `Mft2WritesUserLevel` and `MftBitmapWritesUserLevel`
        /// (MS-FSCC 2.3.12.2.1, 2.3.12.2.2, 2.3.12.2.4), which have one layout.
        UserLevelWrites {
            write: u16,
            create: u16,
            set_info: u16,
            flush: u16,
        }
    }

    counters! {
        /// `BitmapWritesUserLevel` (MS-FSCC 2.3.12.2.3).
        BitmapUserLevelWrites {
            write: u16,
            create: u16,
            set_info: u16,
        }
    }

    counters! {
        /// The `Allocate` structure (MS-FSCC 2.3.12.2.5).
        AllocateStatistics {
            calls: u32,
            clusters: u32,
            hints: u32,
            runs_returned: u32,
            hints_honored: u32,
            hints_clusters: u32,
            cache: u32,
            cache_clusters: u32,
            cache_miss: u32,
            cache_miss_clusters: u32,
        }
    }

    counters! {
        /// `NTFS_STATISTICS` (MS-FSCC 2.3.12.2): 212 octets.
        NtfsStatistics {
            log_file_full_exceptions: u32,
            other_exceptions: u32,
            mft_reads: u32,
            mft_read_bytes: u32,
            mft_writes: u32,
            mft_write_bytes: u32,
            mft_writes_user_level: UserLevelWrites,
            mft_writes_flush_for_log_file_full: u16,
            mft_writes_lazy_writer: u16,
            mft_writes_user_request: u16,
            padding1: Padding2,
            mft2_writes: u32,
            mft2_write_bytes: u32,
            mft2_writes_user_level: UserLevelWrites,
            mft2_writes_flush_for_log_file_full: u16,
            mft2_writes_lazy_writer: u16,
            mft2_writes_user_request: u16,
            padding2: Padding2,
            root_index_reads: u32,
            root_index_read_bytes: u32,
            root_index_writes: u32,
            root_index_write_bytes: u32,
            bitmap_reads: u32,
            bitmap_read_bytes: u32,
            bitmap_writes: u32,
            bitmap_write_bytes: u32,
            bitmap_writes_flush_for_log_file_full: u16,
            bitmap_writes_lazy_writer: u16,
            bitmap_writes_user_request: u16,
            bitmap_writes_user_level: BitmapUserLevelWrites,
            mft_bitmap_reads: u32,
            mft_bitmap_read_bytes: u32,
            mft_bitmap_writes: u32,
            mft_bitmap_write_bytes: u32,
            mft_bitmap_writes_flush_for_log_file_full: u16,
            mft_bitmap_writes_lazy_writer: u16,
            mft_bitmap_writes_user_request: u16,
            mft_bitmap_writes_user_level: UserLevelWrites,
            padding3: Padding2,
            user_index_reads: u32,
            user_index_read_bytes: u32,
            user_index_writes: u32,
            user_index_write_bytes: u32,
            log_file_reads: u32,
            log_file_read_bytes: u32,
            log_file_writes: u32,
            log_file_write_bytes: u32,
            allocate: AllocateStatistics,
        }
    }

    counters! {
        /// `FAT_STATISTICS` (MS-FSCC 2.3.12.3); `EXFAT_STATISTICS` (2.3.12.4) has the same
        /// layout.
        FatStatistics {
            create_hits: u32,
            successful_creates: u32,
            failed_creates: u32,
            non_cached_reads: u32,
            non_cached_read_bytes: u32,
            non_cached_writes: u32,
            non_cached_write_bytes: u32,
            non_cached_disk_reads: u32,
            non_cached_disk_writes: u32,
        }
    }

    /// The statistics of a volume, one entry for each processor (MS-FSCC 2.3.12). The variant is
    /// the `FileSystemType`.
    ///
    /// Each structure starts on a 64-octet boundary and the output is padded to one.
    /// `SizeOfCompleteStructure` is written as 2.3.12.1 defines it, the size of the whole output,
    /// and is not checked when read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Statistics {
        /// NTFS.
        Ntfs(Vec<(FilesystemStatistics, NtfsStatistics)>),
        /// FAT.
        Fat(Vec<(FilesystemStatistics, FatStatistics)>),
        /// exFAT.
        ExFat(Vec<(FilesystemStatistics, FatStatistics)>),
        /// `ReFS`, which has no structure of its own.
        Refs(Vec<FilesystemStatistics>),
    }

    /// `FILESYSTEM_STATISTICS`: eight octets of header and twelve counters.
    const STATISTICS_HEADER: usize = 8 + FilesystemStatistics::LEN;
    const BOUNDARY: usize = 64;

    fn statistics_stride(specific: usize) -> usize {
        STATISTICS_HEADER.next_multiple_of(BOUNDARY) + specific.next_multiple_of(BOUNDARY)
    }

    fn write_statistics<'a, T: Wire + 'a>(
        kind: u16,
        specific: usize,
        entries: impl ExactSizeIterator<Item = (&'a FilesystemStatistics, Option<&'a T>)>,
    ) -> Vec<u8> {
        let stride = statistics_stride(specific);
        let total = entries.len() * stride;
        let mut v = Vec::with_capacity(total);
        for (common, own) in entries {
            let start = v.len();
            p16(&mut v, kind);
            p16(&mut v, 1);
            p32(&mut v, u32::try_from(total).unwrap_or(u32::MAX));
            common.write(&mut v);
            v.resize(start + STATISTICS_HEADER.next_multiple_of(BOUNDARY), 0);
            if let Some(own) = own {
                own.write(&mut v);
            }
            v.resize(start + stride, 0);
        }
        v
    }

    fn read_statistics<T>(
        b: &[u8],
        kind: u16,
        specific: usize,
        own: impl Fn(&mut Reader<'_>) -> Result<T, Error>,
    ) -> Result<Vec<(FilesystemStatistics, T)>, Error> {
        let stride = statistics_stride(specific);
        if b.len() % stride != 0 {
            return Err(Error::Invalid("statistics length"));
        }
        let mut v = Vec::with_capacity(b.len() / stride);
        for chunk in b.chunks_exact(stride) {
            let mut r = Reader::new(chunk);
            if r.u16()? != kind || r.u16()? != 1 {
                return Err(Error::Invalid("statistics type or version"));
            }
            r.skip(4)?;
            let common = FilesystemStatistics::read(&mut r)?;
            r.skip(STATISTICS_HEADER.next_multiple_of(BOUNDARY) - STATISTICS_HEADER)?;
            v.push((common, own(&mut r)?));
        }
        Ok(v)
    }

    impl Statistics {
        /// The number of processors.
        #[must_use]
        pub fn processors(&self) -> usize {
            match self {
                Self::Ntfs(v) => v.len(),
                Self::Fat(v) | Self::ExFat(v) => v.len(),
                Self::Refs(v) => v.len(),
            }
        }

        fn encode(&self) -> Vec<u8> {
            match self {
                Self::Ntfs(v) => write_statistics(
                    code::FILESYSTEM_STATISTICS_TYPE_NTFS,
                    NtfsStatistics::LEN,
                    v.iter().map(|(c, o)| (c, Some(o))),
                ),
                Self::Fat(v) => write_statistics(
                    code::FILESYSTEM_STATISTICS_TYPE_FAT,
                    FatStatistics::LEN,
                    v.iter().map(|(c, o)| (c, Some(o))),
                ),
                Self::ExFat(v) => write_statistics(
                    code::FILESYSTEM_STATISTICS_TYPE_EXFAT,
                    FatStatistics::LEN,
                    v.iter().map(|(c, o)| (c, Some(o))),
                ),
                Self::Refs(v) => write_statistics(
                    code::FILESYSTEM_STATISTICS_TYPE_REFS,
                    0,
                    v.iter().map(|c| (c, None::<&FatStatistics>)),
                ),
            }
        }

        fn decode(b: &[u8]) -> Result<Self, Error> {
            Ok(match Reader::new(b).u16()? {
                k @ code::FILESYSTEM_STATISTICS_TYPE_NTFS => Self::Ntfs(read_statistics(
                    b,
                    k,
                    NtfsStatistics::LEN,
                    NtfsStatistics::read,
                )?),
                k @ code::FILESYSTEM_STATISTICS_TYPE_FAT => Self::Fat(read_statistics(
                    b,
                    k,
                    FatStatistics::LEN,
                    FatStatistics::read,
                )?),
                k @ code::FILESYSTEM_STATISTICS_TYPE_EXFAT => Self::ExFat(read_statistics(
                    b,
                    k,
                    FatStatistics::LEN,
                    FatStatistics::read,
                )?),
                k @ code::FILESYSTEM_STATISTICS_TYPE_REFS => Self::Refs(
                    read_statistics(b, k, 0, |_| Ok(()))?
                        .into_iter()
                        .map(|(c, ())| c)
                        .collect(),
                ),
                _ => return Err(Error::Invalid("file system type")),
            })
        }
    }

    /// Each name as a `FILE_NAME_INFORMATION` (MS-FSCC 2.1.7) on an 8-octet boundary (2.3.16).
    fn encode_found(names: &[String]) -> Vec<u8> {
        let mut v = Vec::new();
        for name in names.iter().filter(|n| !n.is_empty()) {
            v.resize(v.len().next_multiple_of(8), 0);
            let mut n = Vec::new();
            utf16_bytes(name, &mut n);
            p32(&mut v, u32::try_from(n.len()).unwrap_or(u32::MAX));
            v.extend_from_slice(&n);
        }
        v
    }

    /// A zero `FileNameLength` on a boundary is read as padding: a relative path name is never
    /// empty, and Windows puts 2 to 8 octets after each entry (2.3.16, product note 25), which is
    /// a whole 8 octets after a name that ends on a boundary.
    fn decode_found(b: &[u8]) -> Result<Vec<String>, Error> {
        let mut r = Reader::new(b);
        let mut names = Vec::new();
        while r.remaining() >= 4 {
            let n = r.u32()? as usize;
            if n != 0 {
                names.push(text(r.take(n)?, "found file name")?);
            }
            // The next boundary, or the end.
            let at = b.len() - r.remaining();
            r.skip((at.next_multiple_of(8) - at).min(r.remaining()))?;
        }
        Ok(names)
    }

    /// A security identifier in the packet form of MS-DTYP 2.4.2.2, little-endian (MS-FSCC
    /// 2.4.41.1), revision 1.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Sid {
        identifier_authority: [u8; 6],
        sub_authorities: Vec<u32>,
    }

    impl Sid {
        /// The most sub authorities a SID holds.
        pub const MAX_SUB_AUTHORITIES: usize = 15;

        /// A SID from its parts.
        ///
        /// # Errors
        /// [`Error::TooLong`] for more than 15 sub authorities.
        pub fn new(
            identifier_authority: [u8; 6],
            sub_authorities: Vec<u32>,
        ) -> Result<Self, Error> {
            if sub_authorities.len() > Self::MAX_SUB_AUTHORITIES {
                return Err(Error::TooLong("SID sub authorities"));
            }
            Ok(Self {
                identifier_authority,
                sub_authorities,
            })
        }

        /// `IdentifierAuthority`, as on the wire.
        #[must_use]
        pub fn identifier_authority(&self) -> [u8; 6] {
            self.identifier_authority
        }

        /// `SubAuthority`.
        #[must_use]
        pub fn sub_authorities(&self) -> &[u32] {
            &self.sub_authorities
        }

        fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
            if r.u8()? != 1 {
                return Err(Error::Invalid("SID revision"));
            }
            let count = usize::from(r.u8()?);
            if count > Self::MAX_SUB_AUTHORITIES {
                return Err(Error::Invalid("SID sub authority count"));
            }
            let mut identifier_authority = [0u8; 6];
            identifier_authority.copy_from_slice(r.take(6)?);
            let mut sub_authorities = Vec::with_capacity(count);
            for _ in 0..count {
                sub_authorities.push(r.u32()?);
            }
            Ok(Self {
                identifier_authority,
                sub_authorities,
            })
        }

        fn write(&self, v: &mut Vec<u8>) {
            v.push(1);
            // At most 15, by construction.
            v.push(u8::try_from(self.sub_authorities.len()).unwrap_or(u8::MAX));
            v.extend_from_slice(&self.identifier_authority);
            for s in &self.sub_authorities {
                p32(v, *s);
            }
        }
    }

    /// `SI_COPYFILE` (MS-FSCC 2.3.89). The names carry their terminator on the wire and not here.
    ///
    /// Both names are the peer's and, unlike the path of a create or rename, have not passed
    /// [`DrivePath`](super::DrivePath): a backend must confine them to the drive.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SisCopyFile {
        /// `SourceFileName`.
        pub source: String,
        /// `DestinationFileName`.
        pub destination: String,
        /// `Flags` (`COPYFILE_SIS_*`); other bits are to be ignored.
        pub flags: u32,
    }

    impl SisCopyFile {
        fn encode(&self) -> Result<Vec<u8>, Error> {
            let source = super::utf16z(&self.source);
            let destination = super::utf16z(&self.destination);
            let mut v = Vec::new();
            p32(&mut v, super::len32(source.len(), "source name")?);
            p32(&mut v, super::len32(destination.len(), "destination name")?);
            p32(&mut v, self.flags);
            v.extend_from_slice(&source);
            v.extend_from_slice(&destination);
            Ok(v)
        }

        fn decode(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let source_length = r.u32()? as usize;
            let destination_length = r.u32()? as usize;
            let flags = r.u32()?;
            let terminated = |units: &[u8]| {
                let [name @ .., 0, 0] = units else {
                    return Err(Error::Invalid("file name without a terminator"));
                };
                let name = text(name, "file name")?;
                if name.contains('\0') {
                    return Err(Error::Invalid("NUL inside a file name"));
                }
                Ok(name)
            };
            Ok(Self {
                source: terminated(r.take(source_length)?)?,
                destination: terminated(r.take(destination_length)?)?,
                flags,
            })
        }
    }

    /// `TARGET_LINK_TRACKING_INFORMATION_Buffer` (MS-FSCC 2.3.37.3). The form is chosen by its
    /// length: under 36 octets it is a name alone. Names are ASCII; empty means not known.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TargetLinkTracking {
        /// `..._Buffer_1` (2.3.37.3.1).
        Name(String),
        /// `..._Buffer_2` (2.3.37.3.2).
        Ids {
            /// `Type`: 0 for NTFS, 1 for DFS.
            file_system_type: u32,
            /// `VolumeId`.
            volume_id: [u8; 16],
            /// `ObjectId`.
            object_id: [u8; 16],
            /// `NetBIOSName`.
            net_bios_name: String,
        },
    }

    /// The length from which the buffer takes its second form.
    const LINK_TRACKING_IDS: usize = 36;

    fn write_net_bios(name: &str, v: &mut Vec<u8>) -> Result<(), Error> {
        if !name.is_ascii() || name.contains('\0') {
            return Err(Error::Invalid("NetBIOS name"));
        }
        if !name.is_empty() {
            v.extend_from_slice(name.as_bytes());
            v.push(0);
        }
        Ok(())
    }

    fn read_net_bios(b: &[u8]) -> Result<String, Error> {
        match b {
            [] => Ok(String::new()),
            [name @ .., 0] if name.iter().all(|&c| c != 0 && c.is_ascii()) => {
                Ok(name.iter().map(|&c| char::from(c)).collect())
            }
            _ => Err(Error::Invalid("NetBIOS name")),
        }
    }

    impl TargetLinkTracking {
        fn encode(&self) -> Result<Vec<u8>, Error> {
            let mut v = Vec::new();
            match self {
                Self::Name(name) => {
                    write_net_bios(name, &mut v)?;
                    if v.len() >= LINK_TRACKING_IDS {
                        return Err(Error::TooLong("NetBIOS name"));
                    }
                }
                Self::Ids {
                    file_system_type,
                    volume_id,
                    object_id,
                    net_bios_name,
                } => {
                    if *file_system_type > 1 {
                        return Err(Error::Invalid("link tracking file system type"));
                    }
                    p32(&mut v, *file_system_type);
                    v.extend_from_slice(volume_id);
                    v.extend_from_slice(object_id);
                    write_net_bios(net_bios_name, &mut v)?;
                }
            }
            Ok(v)
        }

        fn decode(b: &[u8]) -> Result<Self, Error> {
            if b.len() < LINK_TRACKING_IDS {
                return Ok(Self::Name(read_net_bios(b)?));
            }
            let mut r = Reader::new(b);
            let file_system_type = r.u32()?;
            if file_system_type > 1 {
                return Err(Error::Invalid("link tracking file system type"));
            }
            let (mut volume_id, mut object_id) = ([0u8; 16], [0u8; 16]);
            volume_id.copy_from_slice(r.take(16)?);
            object_id.copy_from_slice(r.take(16)?);
            Ok(Self::Ids {
                file_system_type,
                volume_id,
                object_id,
                net_bios_name: read_net_bios(r.rest())?,
            })
        }
    }

    /// The input of `FSCTL_LMR_SET_LINK_TRACKING_INFORMATION` (MS-FSCC 2.3.37). There is one
    /// layout for SMB and one for SMB2, and nothing read says which a redirected device is sent, so
    /// [`FsctlRequest::decode`] leaves the code opaque and the caller chooses.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RemoteLinkTracking {
        /// `TargetFileObject`: an SMB `Fid`; 0 in the SMB2 form.
        pub target_file_object: u32,
        /// `TargetLinkTrackingInformationBuffer`.
        pub target: TargetLinkTracking,
    }

    impl RemoteLinkTracking {
        /// The `REMOTE_LINK_TRACKING_INFORMATION32` of 2.3.37.1.
        ///
        /// # Errors
        /// [`Error::Invalid`] or [`Error::TooLong`] for a name or type the buffer cannot hold.
        pub fn encode_smb(&self) -> Result<Vec<u8>, Error> {
            let mut v = Vec::new();
            p32(&mut v, self.target_file_object);
            self.write_target(&mut v)?;
            Ok(v)
        }

        /// The `SMB2_REMOTE_LINK_TRACKING_INFORMATION` of 2.3.37.2.
        ///
        /// # Errors
        /// As [`Self::encode_smb`], and [`Error::Invalid`] for a `target_file_object` that is
        /// not 0.
        pub fn encode_smb2(&self) -> Result<Vec<u8>, Error> {
            if self.target_file_object != 0 {
                return Err(Error::Invalid("TargetFileObject"));
            }
            let mut v = Vec::new();
            super::p64(&mut v, 0);
            self.write_target(&mut v)?;
            Ok(v)
        }

        fn write_target(&self, v: &mut Vec<u8>) -> Result<(), Error> {
            let target = self.target.encode()?;
            p32(v, super::len32(target.len(), "link tracking buffer")?);
            v.extend_from_slice(&target);
            Ok(())
        }

        /// Read the SMB form.
        ///
        /// # Errors
        /// [`Error::Truncated`] or [`Error::Invalid`].
        pub fn decode_smb(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            let target_file_object = r.u32()?;
            Ok(Self {
                target_file_object,
                target: Self::read_target(&mut r)?,
            })
        }

        /// Read the SMB2 form.
        ///
        /// # Errors
        /// [`Error::Truncated`] or [`Error::Invalid`].
        pub fn decode_smb2(b: &[u8]) -> Result<Self, Error> {
            let mut r = Reader::new(b);
            if r.u64()? != 0 {
                return Err(Error::Invalid("TargetFileObject"));
            }
            Ok(Self {
                target_file_object: 0,
                target: Self::read_target(&mut r)?,
            })
        }

        fn read_target(r: &mut Reader<'_>) -> Result<TargetLinkTracking, Error> {
            let n = r.u32()? as usize;
            TargetLinkTracking::decode(r.take(n)?)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MS-FSCC 2.7.1 and MS-SMB2 2.2.35: directory change notifications.
// ---------------------------------------------------------------------------------------------

/// The completion filter of a notify change directory request and the buffer that completes it.
///
/// `CompletionFilter` "has the same meaning as" the field of the SMB2 `CHANGE_NOTIFY` Request
/// (MS-RDPEFS 2.2.3.3.11, MS-SMB2 2.2.35) and the response `Buffer` "has the same meaning as" the
/// SMB2 `CHANGE_NOTIFY` Response buffer (2.2.3.4.11, MS-SMB2 2.2.36): an array of
/// `FILE_NOTIFY_INFORMATION` (MS-FSCC 2.7.1).
pub mod notify {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Reader, p32, utf16_units};
    use crate::Error;

    /// MS-SMB2 2.2.35 `CompletionFilter` bits. The names are the specification's own.
    #[allow(missing_docs)]
    pub mod filter {
        pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
        pub const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
        pub const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0000_0004;
        pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
        pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
        pub const FILE_NOTIFY_CHANGE_LAST_ACCESS: u32 = 0x0000_0020;
        pub const FILE_NOTIFY_CHANGE_CREATION: u32 = 0x0000_0040;
        pub const FILE_NOTIFY_CHANGE_EA: u32 = 0x0000_0080;
        pub const FILE_NOTIFY_CHANGE_SECURITY: u32 = 0x0000_0100;
        pub const FILE_NOTIFY_CHANGE_STREAM_NAME: u32 = 0x0000_0200;
        pub const FILE_NOTIFY_CHANGE_STREAM_SIZE: u32 = 0x0000_0400;
        pub const FILE_NOTIFY_CHANGE_STREAM_WRITE: u32 = 0x0000_0800;
        /// Every bit above.
        pub const ALL: u32 = 0x0000_0FFF;
    }

    /// Whether `completion_filter` is "constructed" from the MS-SMB2 2.2.35 values: at least one
    /// bit and no bit outside the twelve defined. A request with any other value is answered
    /// `STATUS_INVALID_PARAMETER` by the session (this crate's reading of "MUST be constructed
    /// using the following values"; the text does not say what a peer does with a bad value).
    #[must_use]
    pub fn filter_is_valid(completion_filter: u32) -> bool {
        completion_filter != 0 && completion_filter & !filter::ALL == 0
    }

    /// `Action` of a `FILE_NOTIFY_INFORMATION` (MS-FSCC 2.7.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[allow(missing_docs)] // the names are the specification's own
    pub enum FileAction {
        Added = 1,
        Removed = 2,
        Modified = 3,
        RenamedOldName = 4,
        RenamedNewName = 5,
        AddedStream = 6,
        RemovedStream = 7,
        ModifiedStream = 8,
        RemovedByDelete = 9,
        IdNotTunnelled = 10,
        TunnelledIdCollision = 11,
    }

    impl FileAction {
        /// The wire value.
        #[must_use]
        pub fn value(self) -> u32 {
            self as u32
        }

        /// The action for a wire value; `None` for a value MS-FSCC 2.7.1 does not list.
        #[must_use]
        pub fn from_value(v: u32) -> Option<Self> {
            Some(match v {
                1 => Self::Added,
                2 => Self::Removed,
                3 => Self::Modified,
                4 => Self::RenamedOldName,
                5 => Self::RenamedNewName,
                6 => Self::AddedStream,
                7 => Self::RemovedStream,
                8 => Self::ModifiedStream,
                9 => Self::RemovedByDelete,
                10 => Self::IdNotTunnelled,
                11 => Self::TunnelledIdCollision,
                _ => return None,
            })
        }
    }

    /// One `FILE_NOTIFY_INFORMATION` record.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FileNotifyInformation {
        /// `Action`.
        pub action: FileAction,
        /// `FileName`, a Unicode string with no terminator (`FileNameLength` counts its octets).
        pub file_name: String,
    }

    impl FileNotifyInformation {
        /// The fixed part: `NextEntryOffset`, `Action`, `FileNameLength`.
        pub const HEADER_LEN: usize = 12;

        /// Encode records into one buffer: each `NextEntryOffset` is the record's padded size
        /// (a multiple of 4), the last is 0, and every `FileName` is padded to the next 4-octet
        /// boundary counted from the start of its record.
        ///
        /// # Errors
        /// [`Error::TooLong`] when a name or the buffer does not fit a 32-bit length.
        pub fn encode_buffer(records: &[Self]) -> Result<Vec<u8>, Error> {
            let mut v = Vec::new();
            for (i, rec) in records.iter().enumerate() {
                let name: Vec<u8> = rec
                    .file_name
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let size = (Self::HEADER_LEN + name.len() + 3) & !3;
                let next = if i + 1 == records.len() { 0 } else { size };
                p32(
                    &mut v,
                    u32::try_from(next).map_err(|_| Error::TooLong("notify record"))?,
                );
                p32(&mut v, rec.action.value());
                p32(
                    &mut v,
                    u32::try_from(name.len()).map_err(|_| Error::TooLong("file name"))?,
                );
                v.extend_from_slice(&name);
                v.resize(v.len() + (size - Self::HEADER_LEN - name.len()), 0);
                if u32::try_from(v.len()).is_err() {
                    return Err(Error::TooLong("notify buffer"));
                }
            }
            Ok(v)
        }

        /// Decode a buffer of records. An empty buffer is no records. `max` bounds the count.
        ///
        /// # Errors
        /// [`Error::Truncated`] when a record or its name runs past the buffer; [`Error::Invalid`]
        /// for an `Action` MS-FSCC 2.7.1 does not list, an odd `FileNameLength`, a
        /// `NextEntryOffset` that is not a multiple of 4 or does not cover its own record, or a
        /// chain that does not end; [`Error::TooLong`] above `max` records.
        pub fn decode_buffer(b: &[u8], max: usize) -> Result<Vec<Self>, Error> {
            let mut out = Vec::new();
            if b.is_empty() {
                return Ok(out);
            }
            let mut at = 0usize;
            loop {
                if out.len() >= max {
                    return Err(Error::TooLong("notify records"));
                }
                let mut r = Reader::new(b.get(at..).ok_or(Error::Truncated)?);
                let next = r.u32()? as usize;
                let action =
                    FileAction::from_value(r.u32()?).ok_or(Error::Invalid("file notify action"))?;
                let n = r.u32()? as usize;
                let name = r.take(n)?;
                let units = utf16_units(name)?;
                let file_name = char::decode_utf16(units.iter().copied())
                    .collect::<Result<String, _>>()
                    .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))?;
                out.push(Self { action, file_name });
                if next == 0 {
                    return Ok(out);
                }
                if next % 4 != 0 || next < Self::HEADER_LEN + n {
                    return Err(Error::Invalid("NextEntryOffset"));
                }
                at = at.checked_add(next).ok_or(Error::Truncated)?;
                if at >= b.len() {
                    return Err(Error::Truncated);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Device I/O request.
// ---------------------------------------------------------------------------------------------

/// A region to lock or unlock, `RDP_LOCK_INFO` (2.2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockInfo {
    /// `Length`; zero is valid.
    pub length: u64,
    /// `Offset`.
    pub offset: u64,
}

/// The Device Create Request body (2.2.1.4.1, 2.2.3.3.1).
#[allow(missing_docs)] // field names are the specification's own
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    pub desired_access: u32,
    pub allocation_size: u64,
    pub file_attributes: u32,
    pub shared_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
    /// The `Path` octets exactly as sent (UTF-16LE with a terminator in normal use; `PathLength`
    /// counts them). Decode with [`path_string`].
    pub path: Vec<u8>,
}

impl CreateRequest {
    /// The path as text.
    ///
    /// # Errors
    /// As [`path_string`].
    pub fn path_string(&self) -> Result<String, Error> {
        utf16_string(&self.path)
    }

    /// `path` set from text (UTF-16LE with a NUL terminator).
    pub fn set_path(&mut self, path: &str) {
        self.path = utf16z(path);
    }
}

/// The function-specific part of a Device I/O Request.
#[derive(Clone, PartialEq, Eq)]
pub enum RequestBody {
    /// `IRP_MJ_CREATE` (2.2.1.4.1).
    Create(CreateRequest),
    /// `IRP_MJ_CLOSE` (2.2.1.4.2).
    Close,
    /// `IRP_MJ_READ` (2.2.1.4.3).
    Read {
        /// `Length`: the most octets to read.
        length: u32,
        /// `Offset`.
        offset: u64,
    },
    /// `IRP_MJ_WRITE` (2.2.1.4.4).
    Write {
        /// `Offset`; `u64::MAX` means append from minor version 13 (2.2.1.4.4).
        offset: u64,
        /// `WriteData` (its length is the `Length` field).
        data: Vec<u8>,
    },
    /// `IRP_MJ_DEVICE_CONTROL` (2.2.1.4.5).
    DeviceControl {
        /// `OutputBufferLength`.
        output_buffer_length: u32,
        /// `IoControlCode`.
        io_control_code: u32,
        /// `InputBuffer`.
        input: Vec<u8>,
    },
    /// `IRP_MJ_QUERY_VOLUME_INFORMATION` (2.2.3.3.6).
    QueryVolumeInformation {
        /// `FsInformationClass`.
        class: u32,
        /// `QueryVolumeBuffer`.
        buffer: Vec<u8>,
    },
    /// `IRP_MJ_SET_VOLUME_INFORMATION` (2.2.3.3.7).
    SetVolumeInformation {
        /// `FsInformationClass`.
        class: u32,
        /// `SetVolumeBuffer`.
        buffer: Vec<u8>,
    },
    /// `IRP_MJ_QUERY_INFORMATION` (2.2.3.3.8).
    QueryInformation {
        /// `FsInformationClass`.
        class: u32,
        /// `QueryBuffer`.
        buffer: Vec<u8>,
    },
    /// `IRP_MJ_SET_INFORMATION` (2.2.3.3.9).
    SetInformation {
        /// `FsInformationClass`.
        class: u32,
        /// `SetBuffer`.
        buffer: Vec<u8>,
    },
    /// `IRP_MJ_DIRECTORY_CONTROL` with `IRP_MN_QUERY_DIRECTORY` (2.2.3.3.10).
    QueryDirectory {
        /// `FsInformationClass`.
        class: u32,
        /// `InitialQuery` is non-zero.
        initial_query: bool,
        /// `Path` octets, empty when `InitialQuery` is zero (the field is then ignored).
        path: Vec<u8>,
    },
    /// `IRP_MJ_DIRECTORY_CONTROL` with `IRP_MN_NOTIFY_CHANGE_DIRECTORY` (2.2.3.3.11).
    NotifyChangeDirectory {
        /// `WatchTree` is non-zero.
        watch_tree: bool,
        /// `CompletionFilter`.
        completion_filter: u32,
    },
    /// `IRP_MJ_LOCK_CONTROL` (2.2.3.3.12).
    LockControl {
        /// `Operation` (`RDP_LOWIO_OP_*`).
        operation: u32,
        /// The `F` bit: wait for the lock.
        wait: bool,
        /// `Locks`.
        locks: Vec<LockInfo>,
    },
    /// A major function this protocol does not describe; the request is to be completed with
    /// `STATUS_UNSUCCESSFUL` (3.1.5.2). The octets after the header are kept.
    Other {
        /// `MajorFunction`.
        major: u32,
        /// `MinorFunction`.
        minor: u32,
        /// The rest of the PDU.
        body: Vec<u8>,
    },
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Write { offset, data } => f
                .debug_struct("Write")
                .field("offset", offset)
                .field("data_len", &data.len())
                .finish(),
            Self::DeviceControl {
                output_buffer_length,
                io_control_code,
                input,
            } => f
                .debug_struct("DeviceControl")
                .field("output_buffer_length", output_buffer_length)
                .field("io_control_code", io_control_code)
                .field("input_len", &input.len())
                .finish(),
            Self::Create(c) => f.debug_tuple("Create").field(c).finish(),
            Self::Close => f.write_str("Close"),
            Self::Read { length, offset } => f
                .debug_struct("Read")
                .field("length", length)
                .field("offset", offset)
                .finish(),
            Self::QueryVolumeInformation { class, buffer } => f
                .debug_struct("QueryVolumeInformation")
                .field("class", class)
                .field("buffer_len", &buffer.len())
                .finish(),
            Self::SetVolumeInformation { class, buffer } => f
                .debug_struct("SetVolumeInformation")
                .field("class", class)
                .field("buffer_len", &buffer.len())
                .finish(),
            Self::QueryInformation { class, buffer } => f
                .debug_struct("QueryInformation")
                .field("class", class)
                .field("buffer_len", &buffer.len())
                .finish(),
            Self::SetInformation { class, buffer } => f
                .debug_struct("SetInformation")
                .field("class", class)
                .field("buffer_len", &buffer.len())
                .finish(),
            Self::QueryDirectory {
                class,
                initial_query,
                path,
            } => f
                .debug_struct("QueryDirectory")
                .field("class", class)
                .field("initial_query", initial_query)
                .field("path_len", &path.len())
                .finish(),
            Self::NotifyChangeDirectory {
                watch_tree,
                completion_filter,
            } => f
                .debug_struct("NotifyChangeDirectory")
                .field("watch_tree", watch_tree)
                .field("completion_filter", completion_filter)
                .finish(),
            Self::LockControl {
                operation,
                wait,
                locks,
            } => f
                .debug_struct("LockControl")
                .field("operation", operation)
                .field("wait", wait)
                .field("locks", locks)
                .finish(),
            Self::Other { major, minor, body } => f
                .debug_struct("Other")
                .field("major", major)
                .field("minor", minor)
                .field("body_len", &body.len())
                .finish(),
        }
    }
}

/// A Device I/O Request (2.2.1.4): the `DR_DEVICE_IOREQUEST` header and the body of its function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoRequest {
    /// `DeviceId`.
    pub device_id: u32,
    /// `FileId`.
    pub file_id: u32,
    /// `CompletionId`.
    pub completion_id: u32,
    /// The function and its body.
    pub body: RequestBody,
}

impl IoRequest {
    /// The `MajorFunction` and `MinorFunction` this request encodes to.
    #[must_use]
    pub fn functions(&self) -> (u32, u32) {
        match &self.body {
            RequestBody::Create(_) => (code::IRP_MJ_CREATE, 0),
            RequestBody::Close => (code::IRP_MJ_CLOSE, 0),
            RequestBody::Read { .. } => (code::IRP_MJ_READ, 0),
            RequestBody::Write { .. } => (code::IRP_MJ_WRITE, 0),
            RequestBody::DeviceControl { .. } => (code::IRP_MJ_DEVICE_CONTROL, 0),
            RequestBody::QueryVolumeInformation { .. } => {
                (code::IRP_MJ_QUERY_VOLUME_INFORMATION, 0)
            }
            RequestBody::SetVolumeInformation { .. } => (code::IRP_MJ_SET_VOLUME_INFORMATION, 0),
            RequestBody::QueryInformation { .. } => (code::IRP_MJ_QUERY_INFORMATION, 0),
            RequestBody::SetInformation { .. } => (code::IRP_MJ_SET_INFORMATION, 0),
            RequestBody::QueryDirectory { .. } => {
                (code::IRP_MJ_DIRECTORY_CONTROL, code::IRP_MN_QUERY_DIRECTORY)
            }
            RequestBody::NotifyChangeDirectory { .. } => (
                code::IRP_MJ_DIRECTORY_CONTROL,
                code::IRP_MN_NOTIFY_CHANGE_DIRECTORY,
            ),
            RequestBody::LockControl { .. } => (code::IRP_MJ_LOCK_CONTROL, 0),
            RequestBody::Other { major, minor, .. } => (*major, *minor),
        }
    }

    /// The kind of completion that answers this request, when this protocol describes one.
    #[must_use]
    pub fn completion_kind(&self) -> Option<CompletionKind> {
        Some(match &self.body {
            RequestBody::Create(_) => CompletionKind::Create,
            RequestBody::Close => CompletionKind::Close,
            RequestBody::Read { .. } => CompletionKind::Read,
            RequestBody::Write { .. } => CompletionKind::Write,
            RequestBody::DeviceControl { .. } => CompletionKind::DeviceControl,
            RequestBody::QueryVolumeInformation { .. } => CompletionKind::QueryVolumeInformation,
            RequestBody::SetVolumeInformation { .. } => CompletionKind::SetVolumeInformation,
            RequestBody::QueryInformation { .. } => CompletionKind::QueryInformation,
            RequestBody::SetInformation { .. } => CompletionKind::SetInformation,
            RequestBody::QueryDirectory { .. } => CompletionKind::QueryDirectory,
            RequestBody::NotifyChangeDirectory { .. } => CompletionKind::NotifyChangeDirectory,
            RequestBody::LockControl { .. } => CompletionKind::LockControl,
            RequestBody::Other { .. } => return None,
        })
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        header(v, RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICE_IOREQUEST);
        let (major, minor) = self.functions();
        p32(v, self.device_id);
        p32(v, self.file_id);
        p32(v, self.completion_id);
        p32(v, major);
        p32(v, minor);
        let info = |v: &mut Vec<u8>, class: u32, buffer: &[u8]| -> Result<(), Error> {
            p32(v, class);
            p32(v, len32(buffer.len(), "information buffer")?);
            pad(v, 24);
            v.extend_from_slice(buffer);
            Ok(())
        };
        match &self.body {
            RequestBody::Create(c) => {
                p32(v, c.desired_access);
                p64(v, c.allocation_size);
                p32(v, c.file_attributes);
                p32(v, c.shared_access);
                p32(v, c.create_disposition);
                p32(v, c.create_options);
                p32(v, len32(c.path.len(), "path")?);
                v.extend_from_slice(&c.path);
            }
            RequestBody::Close => pad(v, 32),
            RequestBody::Read { length, offset } => {
                p32(v, *length);
                p64(v, *offset);
                pad(v, 20);
            }
            RequestBody::Write { offset, data } => {
                p32(v, len32(data.len(), "write data")?);
                p64(v, *offset);
                pad(v, 20);
                v.extend_from_slice(data);
            }
            RequestBody::DeviceControl {
                output_buffer_length,
                io_control_code,
                input,
            } => {
                p32(v, *output_buffer_length);
                p32(v, len32(input.len(), "control input")?);
                p32(v, *io_control_code);
                pad(v, 20);
                v.extend_from_slice(input);
            }
            RequestBody::QueryVolumeInformation { class, buffer }
            | RequestBody::SetVolumeInformation { class, buffer }
            | RequestBody::QueryInformation { class, buffer }
            | RequestBody::SetInformation { class, buffer } => info(v, *class, buffer)?,
            RequestBody::QueryDirectory {
                class,
                initial_query,
                path,
            } => {
                p32(v, *class);
                v.push(u8::from(*initial_query));
                p32(v, len32(path.len(), "path")?);
                pad(v, 23);
                v.extend_from_slice(path);
            }
            RequestBody::NotifyChangeDirectory {
                watch_tree,
                completion_filter,
            } => {
                v.push(u8::from(*watch_tree));
                p32(v, *completion_filter);
                pad(v, 27);
            }
            RequestBody::LockControl {
                operation,
                wait,
                locks,
            } => {
                p32(v, *operation);
                p32(v, u32::from(*wait));
                p32(v, len32(locks.len(), "lock list")?);
                pad(v, 20);
                for l in locks {
                    p64(v, l.length);
                    p64(v, l.offset);
                }
            }
            RequestBody::Other { body, .. } => v.extend_from_slice(body),
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one flat arm per major function, as in the specification
    fn decode_after_header(r: &mut Reader<'_>) -> Result<Self, Error> {
        let device_id = r.u32()?;
        let file_id = r.u32()?;
        let completion_id = r.u32()?;
        let major = r.u32()?;
        let minor = r.u32()?;
        let info = |r: &mut Reader<'_>| -> Result<(u32, Vec<u8>), Error> {
            let class = r.u32()?;
            let n = r.u32()? as usize;
            r.skip(24)?;
            Ok((class, r.take(n)?.to_vec()))
        };
        let body = match major {
            code::IRP_MJ_CREATE => {
                let desired_access = r.u32()?;
                let allocation_size = r.u64()?;
                let file_attributes = r.u32()?;
                let shared_access = r.u32()?;
                let create_disposition = r.u32()?;
                let create_options = r.u32()?;
                let n = r.u32()? as usize;
                RequestBody::Create(CreateRequest {
                    desired_access,
                    allocation_size,
                    file_attributes,
                    shared_access,
                    create_disposition,
                    create_options,
                    path: r.take(n)?.to_vec(),
                })
            }
            code::IRP_MJ_CLOSE => {
                r.skip(32)?;
                RequestBody::Close
            }
            code::IRP_MJ_READ => {
                let length = r.u32()?;
                let offset = r.u64()?;
                r.skip(20)?;
                RequestBody::Read { length, offset }
            }
            code::IRP_MJ_WRITE => {
                let n = r.u32()? as usize;
                let offset = r.u64()?;
                r.skip(20)?;
                RequestBody::Write {
                    offset,
                    data: r.take(n)?.to_vec(),
                }
            }
            code::IRP_MJ_DEVICE_CONTROL => {
                let output_buffer_length = r.u32()?;
                let n = r.u32()? as usize;
                let io_control_code = r.u32()?;
                r.skip(20)?;
                RequestBody::DeviceControl {
                    output_buffer_length,
                    io_control_code,
                    input: r.take(n)?.to_vec(),
                }
            }
            code::IRP_MJ_QUERY_VOLUME_INFORMATION => {
                let (class, buffer) = info(r)?;
                RequestBody::QueryVolumeInformation { class, buffer }
            }
            code::IRP_MJ_SET_VOLUME_INFORMATION => {
                let (class, buffer) = info(r)?;
                RequestBody::SetVolumeInformation { class, buffer }
            }
            code::IRP_MJ_QUERY_INFORMATION => {
                let (class, buffer) = info(r)?;
                RequestBody::QueryInformation { class, buffer }
            }
            code::IRP_MJ_SET_INFORMATION => {
                let (class, buffer) = info(r)?;
                RequestBody::SetInformation { class, buffer }
            }
            code::IRP_MJ_DIRECTORY_CONTROL if minor == code::IRP_MN_QUERY_DIRECTORY => {
                let class = r.u32()?;
                let initial_query = r.u8()? != 0;
                let n = r.u32()? as usize;
                r.skip(23)?;
                // With InitialQuery zero the Path is ignored whatever PathLength says (2.2.3.3.10).
                let path = if initial_query {
                    r.take(n)?.to_vec()
                } else {
                    Vec::new()
                };
                RequestBody::QueryDirectory {
                    class,
                    initial_query,
                    path,
                }
            }
            code::IRP_MJ_DIRECTORY_CONTROL if minor == code::IRP_MN_NOTIFY_CHANGE_DIRECTORY => {
                let watch_tree = r.u8()? != 0;
                let completion_filter = r.u32()?;
                r.skip(27)?;
                RequestBody::NotifyChangeDirectory {
                    watch_tree,
                    completion_filter,
                }
            }
            code::IRP_MJ_LOCK_CONTROL => {
                let operation = r.u32()?;
                let flags = r.u32()?;
                let n = r.u32()? as usize;
                r.skip(20)?;
                if n > r.remaining() / 16 {
                    return Err(Error::Truncated);
                }
                let mut locks = Vec::with_capacity(n);
                for _ in 0..n {
                    locks.push(LockInfo {
                        length: r.u64()?,
                        offset: r.u64()?,
                    });
                }
                RequestBody::LockControl {
                    operation,
                    wait: flags & 1 == 1,
                    locks,
                }
            }
            _ => RequestBody::Other {
                major,
                minor,
                body: r.rest().to_vec(),
            },
        };
        Ok(Self {
            device_id,
            file_id,
            completion_id,
            body,
        })
    }

    /// Decode a whole Device I/O Request PDU, header included.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] when the header is not the request header.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let component = r.u16()?;
        let packet = r.u16()?;
        if component != RDPDR_CTYP_CORE || packet != code::PAKID_CORE_DEVICE_IOREQUEST {
            return Err(Error::Invalid("not a device I/O request"));
        }
        Self::decode_after_header(&mut r)
    }

    /// Encode the whole PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        self.encode_into(&mut v)?;
        Ok(v)
    }
}

// ---------------------------------------------------------------------------------------------
// Device I/O completion.
// ---------------------------------------------------------------------------------------------

/// Which request a completion answers; fixes how its body is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionKind {
    /// Create (2.2.1.5.1, 2.2.3.4.1).
    Create,
    /// Close (2.2.1.5.2, 2.2.3.4.2).
    Close,
    /// Read (2.2.1.5.3, 2.2.3.4.3).
    Read,
    /// Write (2.2.1.5.4, 2.2.3.4.4).
    Write,
    /// Device control (2.2.1.5.5, 2.2.3.4.5).
    DeviceControl,
    /// Query volume information (2.2.3.4.6).
    QueryVolumeInformation,
    /// Set volume information (2.2.3.4.7).
    SetVolumeInformation,
    /// Query information (2.2.3.4.8).
    QueryInformation,
    /// Set information (2.2.3.4.9).
    SetInformation,
    /// Query directory (2.2.3.4.10).
    QueryDirectory,
    /// Notify change directory (2.2.3.4.11).
    NotifyChangeDirectory,
    /// Lock control (2.2.3.4.12).
    LockControl,
}

/// The function-specific part of a Device I/O Completion.
#[derive(Clone, PartialEq, Eq)]
pub enum CompletionBody {
    /// Create: `FileId` and `Information`.
    Create {
        /// `FileId`.
        file_id: u32,
        /// `Information` (`FILE_SUPERSEDED`, `FILE_OPENED`, `FILE_OVERWRITTEN`); ignored on
        /// failure.
        information: u8,
    },
    /// Close: four octets of padding.
    Close,
    /// Read: `ReadData`.
    Read(Vec<u8>),
    /// Write: the number of octets written (and one octet of padding).
    Write {
        /// `Length`.
        length: u32,
    },
    /// Device control: `OutputBuffer`.
    DeviceControl(Vec<u8>),
    /// Query volume information: `Buffer`.
    QueryVolumeInformation(Vec<u8>),
    /// Set volume information: `Length`, which MUST match the request's.
    SetVolumeInformation {
        /// `Length`.
        length: u32,
    },
    /// Query information: `Buffer`.
    QueryInformation(Vec<u8>),
    /// Set information: `Length`, which MUST equal the request's.
    SetInformation {
        /// `Length`.
        length: u32,
    },
    /// Query directory: `Buffer`.
    QueryDirectory(Vec<u8>),
    /// Notify change directory: `Buffer`.
    NotifyChangeDirectory(Vec<u8>),
    /// Lock control: five octets of padding.
    LockControl,
}

impl fmt::Debug for CompletionBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let named = |f: &mut fmt::Formatter<'_>, n: &str, b: &Vec<u8>| {
            f.debug_struct(n).field("len", &b.len()).finish()
        };
        match self {
            Self::Create {
                file_id,
                information,
            } => f
                .debug_struct("Create")
                .field("file_id", file_id)
                .field("information", information)
                .finish(),
            Self::Close => f.write_str("Close"),
            Self::Read(b) => named(f, "Read", b),
            Self::Write { length } => f.debug_struct("Write").field("length", length).finish(),
            Self::DeviceControl(b) => named(f, "DeviceControl", b),
            Self::QueryVolumeInformation(b) => named(f, "QueryVolumeInformation", b),
            Self::SetVolumeInformation { length } => f
                .debug_struct("SetVolumeInformation")
                .field("length", length)
                .finish(),
            Self::QueryInformation(b) => named(f, "QueryInformation", b),
            Self::SetInformation { length } => f
                .debug_struct("SetInformation")
                .field("length", length)
                .finish(),
            Self::QueryDirectory(b) => named(f, "QueryDirectory", b),
            Self::NotifyChangeDirectory(b) => named(f, "NotifyChangeDirectory", b),
            Self::LockControl => f.write_str("LockControl"),
        }
    }
}

impl CompletionBody {
    /// The records of a notify change directory completion, at most `max` of them.
    ///
    /// # Errors
    /// [`Error::Invalid`] when this is not a notify completion; otherwise as
    /// [`FileNotifyInformation::decode_buffer`].
    pub fn notify_changes(&self, max: usize) -> Result<Vec<FileNotifyInformation>, Error> {
        match self {
            Self::NotifyChangeDirectory(b) => FileNotifyInformation::decode_buffer(b, max),
            _ => Err(Error::Invalid("not a notify change directory completion")),
        }
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let sized = |v: &mut Vec<u8>, b: &[u8], pad_if_empty: bool| -> Result<(), Error> {
            p32(v, len32(b.len(), "completion buffer")?);
            v.extend_from_slice(b);
            if b.is_empty() && pad_if_empty {
                v.push(0);
            }
            Ok(())
        };
        match self {
            Self::Create {
                file_id,
                information,
            } => {
                p32(v, *file_id);
                v.push(*information);
            }
            Self::Close => pad(v, 4),
            Self::Read(b) | Self::DeviceControl(b) | Self::QueryInformation(b) => {
                sized(v, b, false)?;
            }
            Self::QueryVolumeInformation(b)
            | Self::QueryDirectory(b)
            | Self::NotifyChangeDirectory(b) => sized(v, b, true)?,
            Self::Write { length }
            | Self::SetVolumeInformation { length }
            | Self::SetInformation { length } => {
                p32(v, *length);
                v.push(0);
            }
            Self::LockControl => pad(v, 5),
        }
        Ok(())
    }

    fn decode(kind: CompletionKind, r: &mut Reader<'_>) -> Result<Self, Error> {
        let sized = |r: &mut Reader<'_>| -> Result<Vec<u8>, Error> {
            let n = r.u32()? as usize;
            Ok(r.take(n)?.to_vec())
        };
        Ok(match kind {
            CompletionKind::Create => {
                let file_id = r.u32()?;
                // `Information` MAY be skipped when the status is success (2.2.1.5.1).
                let information = if r.remaining() > 0 { r.u8()? } else { 0 };
                Self::Create {
                    file_id,
                    information,
                }
            }
            CompletionKind::Close => Self::Close,
            CompletionKind::Read => Self::Read(sized(r)?),
            CompletionKind::Write => Self::Write { length: r.u32()? },
            CompletionKind::DeviceControl => Self::DeviceControl(sized(r)?),
            CompletionKind::QueryVolumeInformation => Self::QueryVolumeInformation(sized(r)?),
            CompletionKind::SetVolumeInformation => Self::SetVolumeInformation { length: r.u32()? },
            CompletionKind::QueryInformation => Self::QueryInformation(sized(r)?),
            CompletionKind::SetInformation => Self::SetInformation { length: r.u32()? },
            CompletionKind::QueryDirectory => Self::QueryDirectory(sized(r)?),
            CompletionKind::NotifyChangeDirectory => Self::NotifyChangeDirectory(sized(r)?),
            CompletionKind::LockControl => Self::LockControl,
        })
    }
}

/// A Device I/O Completion (2.2.1.5, 2.2.3.4) with a typed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoCompletion {
    /// `DeviceId` of the request.
    pub device_id: u32,
    /// `CompletionId` of the request.
    pub completion_id: u32,
    /// `IoStatus`.
    pub io_status: NtStatus,
    /// The body.
    pub body: CompletionBody,
}

impl IoCompletion {
    /// Encode the whole PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        header(
            &mut v,
            RDPDR_CTYP_CORE,
            code::PAKID_CORE_DEVICE_IOCOMPLETION,
        );
        p32(&mut v, self.device_id);
        p32(&mut v, self.completion_id);
        p32(&mut v, self.io_status.0);
        self.body.encode_into(&mut v)?;
        Ok(v)
    }

    /// Decode a whole completion PDU answering a request of `kind`. Optional trailing padding is
    /// not required.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] when the header is not the completion header.
    pub fn decode(buf: &[u8], kind: CompletionKind) -> Result<Self, Error> {
        let Pdu::IoCompletion(raw) = Pdu::decode(buf)? else {
            return Err(Error::Invalid("not a device I/O completion"));
        };
        raw.typed(kind)
    }
}

/// A Device I/O Completion whose body has not been read yet (see [`RawIoCompletion::typed`]).
#[derive(Clone, PartialEq, Eq)]
pub struct RawIoCompletion {
    /// `DeviceId`.
    pub device_id: u32,
    /// `CompletionId`.
    pub completion_id: u32,
    /// `IoStatus`.
    pub io_status: NtStatus,
    /// The octets after the 16-octet header.
    pub body: Vec<u8>,
}

impl fmt::Debug for RawIoCompletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawIoCompletion")
            .field("device_id", &self.device_id)
            .field("completion_id", &self.completion_id)
            .field("io_status", &self.io_status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl RawIoCompletion {
    /// Read the body as the completion of a request of `kind`.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn typed(&self, kind: CompletionKind) -> Result<IoCompletion, Error> {
        let mut r = Reader::new(&self.body);
        Ok(IoCompletion {
            device_id: self.device_id,
            completion_id: self.completion_id,
            io_status: self.io_status,
            body: CompletionBody::decode(kind, &mut r)?,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Printer channel PDUs (MS-RDPEPC), which use the RDPDR header with `RDPDR_CTYP_PRN`.
// ---------------------------------------------------------------------------------------------

/// The Server Printer Set XPS Mode PDU (MS-RDPEPC 2.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrnUsingXps {
    /// `PrinterId`.
    pub printer_id: u32,
    /// `Flags`: unused, any value.
    pub flags: u32,
}

/// The printer cache data PDUs (MS-RDPEPC 2.2.2.3 to 2.2.2.6), `PAKID_PRN_CACHE_DATA`. The
/// configuration blobs stay opaque.
#[derive(Clone, PartialEq, Eq)]
pub enum PrnCacheData {
    /// Add (2.2.2.3).
    Add {
        /// `PortDosName`, 8 octets.
        port_dos_name: [u8; DOS_NAME_LEN],
        /// `PnPName` (ignored on receipt), UTF-16 with its terminator as sent.
        pnp_name: Vec<u8>,
        /// `DriverName`.
        driver_name: Vec<u8>,
        /// `PrinterName`.
        printer_name: Vec<u8>,
        /// `CachedPrinterConfigData`.
        config_data: Vec<u8>,
    },
    /// Update (2.2.2.4).
    Update {
        /// `PrinterName`.
        printer_name: Vec<u8>,
        /// `CachedPrinterConfigData`.
        config_data: Vec<u8>,
    },
    /// Delete (2.2.2.5).
    Delete {
        /// `PrinterName`.
        printer_name: Vec<u8>,
    },
    /// Rename (2.2.2.6).
    Rename {
        /// `OldPrinterName`.
        old_name: Vec<u8>,
        /// `NewPrinterName`.
        new_name: Vec<u8>,
    },
}

impl fmt::Debug for PrnCacheData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Add { config_data, .. } => f
                .debug_struct("Add")
                .field("config_len", &config_data.len())
                .finish_non_exhaustive(),
            Self::Update { config_data, .. } => f
                .debug_struct("Update")
                .field("config_len", &config_data.len())
                .finish_non_exhaustive(),
            Self::Delete { .. } => f.write_str("Delete"),
            Self::Rename { .. } => f.write_str("Rename"),
        }
    }
}

impl PrnCacheData {
    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        header(v, RDPDR_CTYP_PRN, code::PAKID_PRN_CACHE_DATA);
        match self {
            Self::Add {
                port_dos_name,
                pnp_name,
                driver_name,
                printer_name,
                config_data,
            } => {
                p32(v, code::RDPDR_ADD_PRINTER_EVENT);
                v.extend_from_slice(port_dos_name);
                p32(v, len32(pnp_name.len(), "PnPName")?);
                p32(v, len32(driver_name.len(), "DriverName")?);
                p32(v, len32(printer_name.len(), "PrinterName")?);
                p32(v, len32(config_data.len(), "CachedPrinterConfigData")?);
                v.extend_from_slice(pnp_name);
                v.extend_from_slice(driver_name);
                v.extend_from_slice(printer_name);
                v.extend_from_slice(config_data);
            }
            Self::Update {
                printer_name,
                config_data,
            } => {
                p32(v, code::RDPDR_UPDATE_PRINTER_EVENT);
                p32(v, len32(printer_name.len(), "PrinterName")?);
                p32(v, len32(config_data.len(), "ConfigData")?);
                v.extend_from_slice(printer_name);
                v.extend_from_slice(config_data);
            }
            Self::Delete { printer_name } => {
                p32(v, code::RDPDR_DELETE_PRINTER_EVENT);
                p32(v, len32(printer_name.len(), "PrinterName")?);
                v.extend_from_slice(printer_name);
            }
            Self::Rename { old_name, new_name } => {
                p32(v, code::RDPDR_RENAME_PRINTER_EVENT);
                p32(v, len32(old_name.len(), "OldPrinterName")?);
                p32(v, len32(new_name.len(), "NewPrinterName")?);
                v.extend_from_slice(old_name);
                v.extend_from_slice(new_name);
            }
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            code::RDPDR_ADD_PRINTER_EVENT => {
                let mut port_dos_name = [0u8; DOS_NAME_LEN];
                port_dos_name.copy_from_slice(r.take(DOS_NAME_LEN)?);
                let pnp = r.u32()? as usize;
                let drv = r.u32()? as usize;
                let prn = r.u32()? as usize;
                let cfg = r.u32()? as usize;
                Ok(Self::Add {
                    port_dos_name,
                    pnp_name: r.take(pnp)?.to_vec(),
                    driver_name: r.take(drv)?.to_vec(),
                    printer_name: r.take(prn)?.to_vec(),
                    config_data: r.take(cfg)?.to_vec(),
                })
            }
            code::RDPDR_UPDATE_PRINTER_EVENT => {
                let n = r.u32()? as usize;
                let c = r.u32()? as usize;
                Ok(Self::Update {
                    printer_name: r.take(n)?.to_vec(),
                    config_data: r.take(c)?.to_vec(),
                })
            }
            code::RDPDR_DELETE_PRINTER_EVENT => {
                let n = r.u32()? as usize;
                Ok(Self::Delete {
                    printer_name: r.take(n)?.to_vec(),
                })
            }
            code::RDPDR_RENAME_PRINTER_EVENT => {
                let o = r.u32()? as usize;
                let n = r.u32()? as usize;
                Ok(Self::Rename {
                    old_name: r.take(o)?.to_vec(),
                    new_name: r.take(n)?.to_vec(),
                })
            }
            _ => Err(Error::Invalid("printer cache event")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The PDU enum.
// ---------------------------------------------------------------------------------------------

/// One `RDPDR` PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// Server Announce Request (2.2.2.2).
    ServerAnnounce(VersionInfo),
    /// Client Announce Reply (2.2.2.3) or Server Client ID Confirm (2.2.2.6); one layout and one
    /// `PacketId`, told apart by the direction.
    ClientIdConfirm(VersionInfo),
    /// Client Name Request (2.2.2.4).
    ClientName(ClientName),
    /// Server Core Capability Request (2.2.2.7).
    ServerCapability(Capabilities),
    /// Client Core Capability Response (2.2.2.8).
    ClientCapability(Capabilities),
    /// Client Device List Announce Request (2.2.2.9, 2.2.3.1).
    DeviceListAnnounce(Vec<DeviceAnnounce>),
    /// Client Drive Device List Remove (2.2.3.2): the device ids.
    DeviceListRemove(Vec<u32>),
    /// Server Device Announce Response (2.2.2.1).
    DeviceReply(DeviceReply),
    /// Server User Logged On (2.2.2.5).
    UserLoggedOn,
    /// Device I/O Request (2.2.1.4).
    IoRequest(IoRequest),
    /// Device I/O Completion (2.2.1.5), body unread; see [`RawIoCompletion::typed`].
    IoCompletion(RawIoCompletion),
    /// Server Printer Set XPS Mode (MS-RDPEPC 2.2.2.2).
    PrnUsingXps(PrnUsingXps),
    /// Printer cache data (MS-RDPEPC 2.2.2.3 to 2.2.2.6).
    PrnCacheData(PrnCacheData),
}

impl Pdu {
    /// Encode the whole PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`] or [`Error::Invalid`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        match self {
            Self::ServerAnnounce(i) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_SERVER_ANNOUNCE);
                i.encode_into(&mut v);
            }
            Self::ClientIdConfirm(i) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENTID_CONFIRM);
                i.encode_into(&mut v);
            }
            Self::ClientName(n) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENT_NAME);
                n.encode_into(&mut v)?;
            }
            Self::ServerCapability(c) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_SERVER_CAPABILITY);
                c.encode_into(&mut v)?;
            }
            Self::ClientCapability(c) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENT_CAPABILITY);
                c.encode_into(&mut v)?;
            }
            Self::DeviceListAnnounce(devs) => {
                header(
                    &mut v,
                    RDPDR_CTYP_CORE,
                    code::PAKID_CORE_DEVICELIST_ANNOUNCE,
                );
                p32(&mut v, len32(devs.len(), "device list")?);
                for d in devs {
                    d.encode_into(&mut v)?;
                }
            }
            Self::DeviceListRemove(ids) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICELIST_REMOVE);
                p32(&mut v, len32(ids.len(), "device list")?);
                for &id in ids {
                    p32(&mut v, id);
                }
            }
            Self::DeviceReply(d) => {
                header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICE_REPLY);
                p32(&mut v, d.device_id);
                p32(&mut v, d.result_code.0);
            }
            Self::UserLoggedOn => header(&mut v, RDPDR_CTYP_CORE, code::PAKID_CORE_USER_LOGGEDON),
            Self::IoRequest(r) => r.encode_into(&mut v)?,
            Self::IoCompletion(c) => {
                header(
                    &mut v,
                    RDPDR_CTYP_CORE,
                    code::PAKID_CORE_DEVICE_IOCOMPLETION,
                );
                p32(&mut v, c.device_id);
                p32(&mut v, c.completion_id);
                p32(&mut v, c.io_status.0);
                v.extend_from_slice(&c.body);
            }
            Self::PrnUsingXps(x) => {
                header(&mut v, RDPDR_CTYP_PRN, code::PAKID_PRN_USING_XPS);
                p32(&mut v, x.printer_id);
                p32(&mut v, x.flags);
            }
            Self::PrnCacheData(c) => c.encode_into(&mut v)?,
        }
        Ok(v)
    }

    /// Decode one PDU. Octets after a fixed-size PDU are ignored.
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Invalid`] for a component or packet id this protocol does
    /// not define (3.1.5.2: the implementation SHOULD terminate the channel).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let component = r.u16()?;
        let packet = r.u16()?;
        match (component, packet) {
            (RDPDR_CTYP_CORE, code::PAKID_CORE_SERVER_ANNOUNCE) => {
                Ok(Self::ServerAnnounce(VersionInfo::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENTID_CONFIRM) => {
                Ok(Self::ClientIdConfirm(VersionInfo::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENT_NAME) => {
                Ok(Self::ClientName(ClientName::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_SERVER_CAPABILITY) => {
                Ok(Self::ServerCapability(Capabilities::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_CLIENT_CAPABILITY) => {
                Ok(Self::ClientCapability(Capabilities::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICELIST_ANNOUNCE) => {
                let n = r.u32()? as usize;
                let mut devs = Vec::with_capacity(n.min(r.remaining() / 20));
                for _ in 0..n {
                    devs.push(DeviceAnnounce::decode(&mut r)?);
                }
                Ok(Self::DeviceListAnnounce(devs))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICELIST_REMOVE) => {
                let n = r.u32()? as usize;
                if n > r.remaining() / 4 {
                    return Err(Error::Truncated);
                }
                let mut ids = Vec::with_capacity(n);
                for _ in 0..n {
                    ids.push(r.u32()?);
                }
                Ok(Self::DeviceListRemove(ids))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICE_REPLY) => {
                Ok(Self::DeviceReply(DeviceReply {
                    device_id: r.u32()?,
                    result_code: NtStatus(r.u32()?),
                }))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_USER_LOGGEDON) => Ok(Self::UserLoggedOn),
            (RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICE_IOREQUEST) => {
                Ok(Self::IoRequest(IoRequest::decode_after_header(&mut r)?))
            }
            (RDPDR_CTYP_CORE, code::PAKID_CORE_DEVICE_IOCOMPLETION) => {
                Ok(Self::IoCompletion(RawIoCompletion {
                    device_id: r.u32()?,
                    completion_id: r.u32()?,
                    io_status: NtStatus(r.u32()?),
                    body: r.rest().to_vec(),
                }))
            }
            (RDPDR_CTYP_PRN, code::PAKID_PRN_USING_XPS) => Ok(Self::PrnUsingXps(PrnUsingXps {
                printer_id: r.u32()?,
                flags: r.u32()?,
            })),
            (RDPDR_CTYP_PRN, code::PAKID_PRN_CACHE_DATA) => {
                Ok(Self::PrnCacheData(PrnCacheData::decode(&mut r)?))
            }
            (RDPDR_CTYP_CORE | RDPDR_CTYP_PRN, _) => Err(Error::Invalid("packet id")),
            _ => Err(Error::Invalid("component")),
        }
    }
}

/// Chunk an encoded PDU for the static channel (see [`channel::encode_chunks`]).
///
/// # Errors
/// As [`channel::encode_chunks`].
pub fn encode_for_channel(pdu: &[u8], max_chunk: usize) -> Result<Vec<Vec<u8>>, Error> {
    channel::encode_chunks(pdu, max_chunk)
}

// ---------------------------------------------------------------------------------------------
// The client: paths, the backend trait and the session.
// ---------------------------------------------------------------------------------------------

/// A path inside a redirected drive that passed the traversal checks of [`DrivePath::parse`]: a
/// list of plain name components, no `.`, `..`, separators, drive letters or stream markers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrivePath {
    components: Vec<String>,
}

fn is_reserved_name(name: &str) -> bool {
    const PLAIN: [&str; 5] = ["PRN", "AUX", "NUL", "CON", "CLOCK$"];
    if PLAIN.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return true;
    }
    let b = name.as_bytes();
    b.len() == 4
        && (b[..3].eq_ignore_ascii_case(b"LPT") || b[..3].eq_ignore_ascii_case(b"COM"))
        && (b'1'..=b'9').contains(&b[3])
}

fn component_ok(c: &str) -> bool {
    c != "." && c != ".." && !c.contains(['/', ':', '\0'])
}

impl DrivePath {
    /// Parse a request path: backslash-separated, relative to the drive root (a leading backslash
    /// is the root), empty components dropped.
    ///
    /// # Errors
    /// `STATUS_ACCESS_DENIED` for a reserved device name (3.2.5.2.3, compared case-insensitively
    /// against the whole path with or without its leading backslash), and
    /// `STATUS_OBJECT_NAME_INVALID` for a `.` or `..` component, a `/`, `:` or NUL, or a path
    /// longer than `max_units` UTF-16 units.
    pub fn parse(text: &str, max_units: usize) -> Result<Self, NtStatus> {
        if text.encode_utf16().count() > max_units {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        if is_reserved_name(text.strip_prefix('\\').unwrap_or(text)) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let mut components = Vec::new();
        for c in text.split('\\').filter(|c| !c.is_empty()) {
            if !component_ok(c) {
                return Err(NtStatus::OBJECT_NAME_INVALID);
            }
            components.push(c.into());
        }
        Ok(Self { components })
    }

    /// The name components, outermost first.
    #[must_use]
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Whether this is the drive root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.components.is_empty()
    }

    /// The path as `\a\b` (`\` for the root).
    #[must_use]
    pub fn to_backslash_string(&self) -> String {
        if self.components.is_empty() {
            return "\\".into();
        }
        let mut s = String::new();
        for c in &self.components {
            s.push('\\');
            s.push_str(c);
        }
        s
    }
}

/// The search pattern of a Query Directory request: the last component of its `Path`, wildcards
/// allowed, after the same traversal checks as [`DrivePath::parse`] on the part before it.
fn parse_pattern(text: &str, max_units: usize) -> Result<String, NtStatus> {
    if text.encode_utf16().count() > max_units {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    let (dir, last) = match text.rfind('\\') {
        Some(i) => (&text[..i], &text[i + 1..]),
        None => ("", text),
    };
    DrivePath::parse(dir, max_units)?;
    if last == ".." || last.contains(['/', ':', '\0']) {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    Ok(last.into())
}

/// A create request after validation, as the backend sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    /// The drive the request is for.
    pub device_id: u32,
    /// The validated path.
    pub path: DrivePath,
    /// `DesiredAccess` (MS-SMB2 2.2.13.1).
    pub desired_access: u32,
    /// `AllocationSize`.
    pub allocation_size: u64,
    /// `FileAttributes` (MS-FSCC 2.6).
    pub file_attributes: u32,
    /// `SharedAccess`.
    pub shared_access: u32,
    /// `CreateDisposition`, 0 to 5 (`FILE_SUPERSEDE` to `FILE_OVERWRITE_IF`).
    pub create_disposition: u32,
    /// `CreateOptions`.
    pub create_options: u32,
}

impl OpenRequest {
    /// `FILE_DIRECTORY_FILE` is set: a directory is to be opened or created.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.create_options & code::FILE_DIRECTORY_FILE != 0
    }

    /// `FILE_DELETE_ON_CLOSE` is set; the session passes the flag to [`DriveBackend::close`].
    #[must_use]
    pub fn delete_on_close(&self) -> bool {
        self.create_options & code::FILE_DELETE_ON_CLOSE != 0
    }
}

/// Where a write goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOffset {
    /// An absolute offset.
    At(u64),
    /// Append: `0xFFFF_FFFF_FFFF_FFFF` from minor version 13 (2.2.1.4.4).
    Append,
}

/// A lock operation (2.2.3.3.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOperation {
    /// `RDP_LOWIO_OP_SHAREDLOCK`.
    Shared,
    /// `RDP_LOWIO_OP_EXCLUSIVELOCK`.
    Exclusive,
    /// `RDP_LOWIO_OP_UNLOCK`.
    Unlock,
    /// `RDP_LOWIO_OP_UNLOCK_MULTIPLE`.
    UnlockMultiple,
}

/// What [`DriveBackend::notify_change`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyResult {
    /// Nothing has changed yet: the session keeps the request and the caller completes it later
    /// with [`Session::complete_notify`] (or it is cancelled by a close).
    Pending,
    /// A change is already known; the buffer is the `Buffer` of the response (MS-SMB2 2.2.36).
    Ready(Vec<u8>),
    /// A change is already known, as records; the session encodes the buffer
    /// ([`FileNotifyInformation::encode_buffer`]).
    Changes(Vec<FileNotifyInformation>),
}

/// The caller's side of drive redirection: how files are actually served. The crate calls it from
/// [`Session::receive`] and performs no file I/O itself.
///
/// Paths arrive as [`DrivePath`]s that passed the traversal checks. Methods with a default return
/// `STATUS_NOT_SUPPORTED`, so a minimal backend implements `open`, `close`, `read` and `write`.
/// A method that fails returns the [`NtStatus`] to put in the response.
///
/// The methods run to completion: a backend that must wait should return
/// [`NotifyResult::Pending`] where that exists and otherwise answer from what it has.
#[allow(unused_variables)] // the defaulted methods name their arguments for the implementer
pub trait DriveBackend {
    /// What `open` returns and the other methods act on; the session keeps one per `FileId`.
    type Handle;

    /// Open or create a file or directory.
    ///
    /// # Errors
    /// The status for the create response.
    fn open(&mut self, request: &OpenRequest) -> Result<Self::Handle, NtStatus>;

    /// Release a handle. `delete` is set when the file was opened with `FILE_DELETE_ON_CLOSE` or
    /// marked by a `FileDispositionInformation` set; the backend decides whether it can delete.
    ///
    /// # Errors
    /// The status for the close response.
    fn close(&mut self, handle: Self::Handle, delete: bool) -> Result<(), NtStatus>;

    /// Read up to `length` octets at `offset`. An empty answer is sent as success with length 0.
    ///
    /// # Errors
    /// The status for the read response, for example `STATUS_END_OF_FILE`.
    fn read(
        &mut self,
        handle: &mut Self::Handle,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, NtStatus>;

    /// Write `data`; returns the number of octets written.
    ///
    /// # Errors
    /// The status for the write response.
    fn write(
        &mut self,
        handle: &mut Self::Handle,
        offset: WriteOffset,
        data: &[u8],
    ) -> Result<u32, NtStatus>;

    /// A device control request (an FSCTL, 2.2.3.3.5). `max_output` is `OutputBufferLength`.
    ///
    /// # Errors
    /// The status for the control response.
    fn device_control(
        &mut self,
        handle: &mut Self::Handle,
        io_control_code: u32,
        input: &[u8],
        max_output: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// A device control request read as a typed FSCTL (MS-FSCC 2.3). `raw_input` is the
    /// `InputBuffer` as sent and `max_output` is `OutputBufferLength`.
    ///
    /// The default hands the octets to [`device_control`](Self::device_control) and returns its
    /// answer as [`FsctlReply::Raw`], so a backend that only implements `device_control` sees the
    /// request exactly as before. Override this to answer the typed requests without parsing
    /// octets.
    ///
    /// # Errors
    /// The status for the control response.
    fn fsctl(
        &mut self,
        handle: &mut Self::Handle,
        request: &FsctlRequest,
        raw_input: &[u8],
        max_output: u32,
    ) -> Result<FsctlReply, NtStatus> {
        self.device_control(handle, request.control_code(), raw_input, max_output)
            .map(FsctlReply::Raw)
    }

    /// `FileBasicInformation`.
    ///
    /// # Errors
    /// The status for the response.
    fn query_basic(&mut self, handle: &mut Self::Handle) -> Result<FileBasicInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileStandardInformation`.
    ///
    /// # Errors
    /// The status for the response.
    fn query_standard(
        &mut self,
        handle: &mut Self::Handle,
    ) -> Result<FileStandardInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileAttributeTagInformation`. The default answers with the attributes of
    /// [`Self::query_basic`] and no reparse tag: a Windows Server 2025 asked for this class (35) while
    /// copying a file from the redirected drive and ended the channel when the answer was
    /// `STATUS_NOT_SUPPORTED` (`docs/notes/live-channels.md`).
    ///
    /// # Errors
    /// The status for the response.
    fn query_attribute_tag(
        &mut self,
        handle: &mut Self::Handle,
    ) -> Result<FileAttributeTagInformation, NtStatus> {
        let basic = self.query_basic(handle)?;
        Ok(FileAttributeTagInformation {
            file_attributes: basic.file_attributes,
            reparse_tag: 0,
        })
    }

    /// Set `FileBasicInformation` (MS-FSCC 2.4.7: a zero time or attribute word means "do not
    /// change", a negative time is the handle-sticky form).
    ///
    /// # Errors
    /// The status for the response.
    fn set_basic(
        &mut self,
        handle: &mut Self::Handle,
        info: &FileBasicInformation,
    ) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// Set the end of file (`FileEndOfFileInformation`).
    ///
    /// # Errors
    /// The status for the response.
    fn set_end_of_file(&mut self, handle: &mut Self::Handle, size: u64) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// Set the allocation size (`FileAllocationInformation`).
    ///
    /// # Errors
    /// The status for the response.
    fn set_allocation_size(
        &mut self,
        handle: &mut Self::Handle,
        size: u64,
    ) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// Rename the open file to `to` (`FileRenameInformation`).
    ///
    /// # Errors
    /// The status for the response.
    fn rename(
        &mut self,
        handle: &mut Self::Handle,
        to: &DrivePath,
        replace_if_exists: bool,
    ) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// The next directory entry. `pattern` is `Some` on an initial query (the last component of
    /// the request path, wildcards unexpanded, possibly empty) and `None` on a continuation.
    /// `Ok(None)` means there is no such (further) entry; the session picks `STATUS_NO_MORE_FILES`
    /// or `STATUS_NO_SUCH_FILE` as 2.2.3.3.10 requires.
    ///
    /// # Errors
    /// The status for the response.
    fn query_directory(
        &mut self,
        handle: &mut Self::Handle,
        class: u32,
        pattern: Option<&str>,
    ) -> Result<Option<DirectoryEntry>, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// A directory change notification request (2.2.3.3.11).
    ///
    /// # Errors
    /// The status for the response.
    fn notify_change(
        &mut self,
        handle: &mut Self::Handle,
        watch_tree: bool,
        completion_filter: u32,
    ) -> Result<NotifyResult, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// Lock or unlock regions (2.2.3.3.12). `wait` is the `F` bit: the client MUST wait for the
    /// lock when it is set, so a backend that cannot lock at once either blocks or answers a
    /// failure status.
    ///
    /// # Errors
    /// The status for the response.
    fn lock(
        &mut self,
        handle: &mut Self::Handle,
        operation: LockOperation,
        wait: bool,
        locks: &[LockInfo],
    ) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileFsVolumeInformation` of drive `device_id`.
    ///
    /// # Errors
    /// The status for the response.
    fn volume_information(&mut self, device_id: u32) -> Result<FsVolumeInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileFsSizeInformation` of drive `device_id`.
    ///
    /// # Errors
    /// The status for the response.
    fn size_information(&mut self, device_id: u32) -> Result<FsSizeInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileFsFullSizeInformation` of drive `device_id`.
    ///
    /// # Errors
    /// The status for the response.
    fn full_size_information(&mut self, device_id: u32) -> Result<FsFullSizeInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileFsAttributeInformation` of drive `device_id`.
    ///
    /// # Errors
    /// The status for the response.
    fn attribute_information(
        &mut self,
        device_id: u32,
    ) -> Result<FsAttributeInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// `FileFsDeviceInformation` of drive `device_id`.
    ///
    /// # Errors
    /// The status for the response.
    fn device_information(&mut self, device_id: u32) -> Result<FsDeviceInformation, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    /// Set the volume label (`FileFsLabelInformation`).
    ///
    /// # Errors
    /// The status for the response.
    fn set_volume_label(&mut self, device_id: u32, label: &[u16]) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }
}

/// A drive the caller wants redirected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveSpec {
    /// The `DeviceId`; unique among this session's drives. A removed drive's id may be reused.
    pub device_id: u32,
    /// The drive name the server shows. The `PreferredDosName` is its first seven characters; the
    /// full name goes in `DeviceData` for drive capability version 2.
    pub name: String,
    /// Refuse every request that could change the backend (writes, creates other than a plain
    /// open, deletes, renames, attribute and label changes, device controls).
    pub read_only: bool,
}

/// The `CapabilityType` of the set that goes with a device type, `None` for a file system device
/// (a drive's set is tracked apart) and for unknown types.
fn cap_type_of(device_type: u32) -> Option<u16> {
    match device_type {
        code::RDPDR_DTYP_PRINT => Some(code::CAP_PRINTER_TYPE),
        code::RDPDR_DTYP_SERIAL | code::RDPDR_DTYP_PARALLEL => Some(code::CAP_PORT_TYPE),
        code::RDPDR_DTYP_SMARTCARD => Some(code::CAP_SMARTCARD_TYPE),
        _ => None,
    }
}

/// A request a [`DeviceHandler`] left pending: it has no completion yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldRequest {
    /// `DeviceId` of the request.
    pub device_id: u32,
    /// `FileId` of the request.
    pub file_id: u32,
    /// `CompletionId` of the request.
    pub completion_id: u32,
}

/// What an attached device produced for one input.
#[derive(Debug, Default)]
pub struct DeviceOutput {
    /// Completions to send, in order. One may answer a request held earlier (a close cancelling
    /// it, a smart card `Cancel` ending it); the session then forgets it.
    pub completions: Vec<IoCompletion>,
    /// Requests that stay pending.
    pub held: Vec<HeldRequest>,
    /// Events for the caller.
    pub events: Vec<Event>,
}

/// The result of finishing a pending request, for [`Session::complete_request`].
#[derive(Debug)]
pub enum DeferredResult {
    /// The octets read or returned by a device control, or the status to fail with (a port).
    Data(Result<Vec<u8>, NtStatus>),
    /// The return structure of a smart card call that blocked.
    Scard(crate::scard::Return),
}

/// A device other than a drive, served by a sibling module and attached to a [`Session`] with
/// [`Session::attach_device`]. Implemented by [`crate::scard::ScardDevice`],
/// [`crate::rdpepc::PrinterClient`] and [`crate::rdpesp::PortDevice`]; the trait is public so the
/// caller can serve another extension the same way.
///
/// The session has already checked that the device is announced, accepted and has no request with
/// the same `CompletionId` pending.
pub trait DeviceHandler {
    /// The `DEVICE_ANNOUNCE` entries, one per device this handler serves.
    ///
    /// # Errors
    /// What the module refuses to encode.
    fn announces(&self) -> Result<Vec<DeviceAnnounce>, Error>;

    /// Whether this handler serves `device_id`.
    fn serves(&self, device_id: u32) -> bool;

    /// Serve one request for a device of this handler.
    ///
    /// # Errors
    /// A request the handler cannot answer at all.
    fn handle_io(&mut self, req: &IoRequest) -> Result<DeviceOutput, Error>;

    /// Whether Set XPS Mode and the printer cache PDUs are for this handler. Default `false`.
    fn keeps_printer_cache(&self) -> bool {
        false
    }

    /// A Set XPS Mode or printer cache PDU ([`Self::keeps_printer_cache`]).
    ///
    /// # Errors
    /// What the module refuses.
    fn handle_pdu(&mut self, pdu: &Pdu) -> Result<DeviceOutput, Error> {
        let _ = pdu;
        Ok(DeviceOutput::default())
    }

    /// Finish a request that was held.
    ///
    /// # Errors
    /// [`Error::Unsupported`] by default, and what the module refuses.
    fn complete(
        &mut self,
        device_id: u32,
        completion_id: u32,
        result: DeferredResult,
    ) -> Result<DeviceOutput, Error> {
        let _ = (device_id, completion_id, result);
        Err(Error::Unsupported("deferred completion"))
    }

    /// The device was removed by [`Session::remove_device`]. Default: nothing.
    fn remove(&mut self, device_id: u32) {
        let _ = device_id;
    }

    /// The sequence restarted (a repeated Server Announce): end open files, jobs and contexts
    /// through the backend. Default: nothing.
    fn release(&mut self) {}

    /// For [`Session::device_ref`].
    fn as_any(&self) -> &dyn Any;

    /// For [`Session::device_mut`].
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// A [`DriveBackend`] for a [`Session`] that has no drive, only attached devices. Every call is
/// refused; none is made, because no drive is announced.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDrives;

impl DriveBackend for NoDrives {
    type Handle = ();

    fn open(&mut self, _request: &OpenRequest) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn close(&mut self, _handle: (), _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }

    fn read(&mut self, _handle: &mut (), _offset: u64, _length: u32) -> Result<Vec<u8>, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn write(
        &mut self,
        _handle: &mut (),
        _offset: WriteOffset,
        _data: &[u8],
    ) -> Result<u32, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }
}

/// The caller's choices and limits. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The computer name sent in the Client Name Request.
    pub computer_name: String,
    /// The `VersionMinor` sent in the Client Announce Reply: 2, 5, 10, 12 or 13. 13 lets the
    /// server request appending writes. Default 12.
    pub protocol_minor: u16,
    /// The `ClientId` to use when the server's minor version is below 12 (3.2.5.1.3 requires a
    /// random value; the crate has no random source, so the caller supplies it).
    pub client_id: u32,
    /// Advertise `RDPDR_USER_LOGGEDON_PDU` and wait for the Server User Logged On before announcing
    /// drives (3.1.4, 3.2.5.1.5). Default `true`.
    pub user_logged_on_pdu: bool,
    /// The largest PDU accepted, in octets.
    pub max_pdu: usize,
    /// The most files open at once.
    pub max_open_files: usize,
    /// The most requests held pending (change notifications) at once.
    pub max_pending: usize,
    /// The most octets answered to one read; a larger request gets a shorter answer.
    pub max_read: u32,
    /// The longest accepted path, in UTF-16 units.
    pub max_path_units: usize,
    /// The most drives.
    pub max_drives: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            computer_name: "RDPKIT".into(),
            protocol_minor: code::VERSION_MINOR_12,
            client_id: 1,
            user_logged_on_pdu: true,
            max_pdu: 4 << 20,
            max_open_files: 256,
            max_pending: 64,
            max_read: 1 << 20,
            max_path_units: 1024,
            max_drives: 32,
        }
    }
}

/// Why the session refused an input. Carries no file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The bytes did not decode, or a PDU could not be encoded.
    Codec(Error),
    /// A PDU that is not legal in this state; state unchanged.
    Unexpected(&'static str),
    /// A value that does not fit what is known: a client id that does not confirm, a reply for a
    /// device that was not announced.
    Invalid(&'static str),
    /// A [`Policy`] cap was reached.
    LimitExceeded(&'static str),
    /// A duplicate id.
    Duplicate(&'static str),
    /// The referenced device or request does not exist.
    NotAvailable(&'static str),
    /// The peer's capabilities or the drive's mode do not allow it.
    NotAllowed(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "device redirection codec: {e}"),
            Self::Unexpected(w) => write!(f, "unexpected device redirection PDU: {w}"),
            Self::Invalid(w) => write!(f, "invalid device redirection value: {w}"),
            Self::LimitExceeded(w) => write!(f, "device redirection limit exceeded: {w}"),
            Self::Duplicate(w) => write!(f, "duplicate device redirection id: {w}"),
            Self::NotAvailable(w) => write!(f, "device redirection item not available: {w}"),
            Self::NotAllowed(w) => write!(f, "device redirection operation not allowed: {w}"),
        }
    }
}

impl core::error::Error for SessionError {}

impl From<Error> for SessionError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

/// Something the caller may want to know besides the PDUs to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A Server Announce Request arrived while a sequence was running: outstanding requests were
    /// dropped and open files released (3.2.5.1.2).
    Reset,
    /// The Server User Logged On arrived.
    UserLoggedOn,
    /// The initial Client Device List Announce was queued, for this many drives.
    DevicesAnnounced {
        /// The number of drives announced.
        count: usize,
    },
    /// The server's capabilities carry no Drive Capability Set; no drive is announced.
    DrivesNotSupported,
    /// The server accepted or refused a drive (2.2.2.1). A refused drive gets no I/O.
    DeviceReply {
        /// The drive.
        device_id: u32,
        /// `ResultCode`.
        status: NtStatus,
    },
    /// A request for a drive that is unknown, removed or refused was ignored (3.1.5.2).
    IgnoredRequest {
        /// `DeviceId` of the request.
        device_id: u32,
        /// `CompletionId` of the request.
        completion_id: u32,
    },
    /// A change notification is pending; complete it with [`Session::complete_notify`].
    NotifyPending {
        /// `DeviceId` of the request.
        device_id: u32,
        /// `CompletionId` of the request.
        completion_id: u32,
    },
    /// A request on an attached device (smart card, printer, port) is pending; finish it with
    /// [`Session::complete_request`]. A port or printer request is also answered `STATUS_CANCELLED`
    /// when its file closes, and a smart card call when a `Cancel` ends it.
    DevicePending {
        /// `DeviceId` of the request.
        device_id: u32,
        /// `CompletionId` of the request.
        completion_id: u32,
    },
    /// An attached device was not announced because the server's capabilities carry no set for its
    /// type (a chosen reading, see `docs/notes/rdpdr.md`).
    DeviceNotSupported {
        /// The device.
        device_id: u32,
    },
    /// A Server Printer Set XPS Mode was applied to an attached printer (MS-RDPEPC 3.2.5.1.2).
    PrinterXpsMode {
        /// `PrinterId`.
        printer_id: u32,
    },
    /// A printer cache PDU was applied; read the changes with the printer client's
    /// `take_cache_changes` (reach it with [`Session::device_mut`]) and persist them.
    PrinterCacheChanged,
}

/// What a call produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Whole PDUs to send on the channel (chunk each with [`encode_for_channel`]).
    pub send: Vec<Vec<u8>>,
    /// Events for the caller.
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevState {
    /// Announced (or to be), no reply yet.
    Waiting,
    Accepted,
    Rejected,
}

struct Device {
    spec: DriveSpec,
    announced: bool,
    state: DevState,
    /// The index of the attached handler serving the device; `None` for a drive.
    handler: Option<usize>,
    /// The announce entry of an attached device; a drive's is built from `spec`.
    announce: Option<DeviceAnnounce>,
}

struct OpenFile<H> {
    device_id: u32,
    handle: H,
    delete_on_close: bool,
}

#[allow(clippy::struct_field_names)] // the three ids the specification names
struct Pending {
    device_id: u32,
    file_id: u32,
    completion_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Nothing received.
    Idle,
    /// The sequence is running.
    Running,
}

/// The drive redirection client.
///
/// Feed it PDUs with [`receive`](Self::receive); it returns the PDUs to send. It owns the
/// [`DriveBackend`]. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, each set by a different message
pub struct Session<B: DriveBackend> {
    backend: B,
    policy: Policy,
    phase: Phase,
    server_minor: u16,
    sent_client_id: u32,
    caps_received: bool,
    drive_version: u32,
    remove_pdus_ok: bool,
    confirmed: bool,
    logged_on: bool,
    announced: bool,
    devices: BTreeMap<u32, Device>,
    files: BTreeMap<u32, OpenFile<B::Handle>>,
    pending: Vec<Pending>,
    next_file_id: u32,
    handlers: Vec<Box<dyn DeviceHandler>>,
    /// `1 << CapabilityType` for each set in the server's Core Capability Request.
    server_sets: u32,
}

pub(crate) fn failure(body: &RequestBody) -> CompletionBody {
    match body {
        RequestBody::Create(_) => CompletionBody::Create {
            file_id: 0,
            information: 0,
        },
        RequestBody::Read { .. } => CompletionBody::Read(Vec::new()),
        RequestBody::Write { .. } => CompletionBody::Write { length: 0 },
        RequestBody::DeviceControl { .. } => CompletionBody::DeviceControl(Vec::new()),
        RequestBody::QueryVolumeInformation { .. } => {
            CompletionBody::QueryVolumeInformation(Vec::new())
        }
        RequestBody::SetVolumeInformation { buffer, .. } => CompletionBody::SetVolumeInformation {
            length: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        },
        RequestBody::QueryInformation { .. } => CompletionBody::QueryInformation(Vec::new()),
        RequestBody::SetInformation { buffer, .. } => CompletionBody::SetInformation {
            length: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        },
        RequestBody::QueryDirectory { .. } => CompletionBody::QueryDirectory(Vec::new()),
        RequestBody::NotifyChangeDirectory { .. } => {
            CompletionBody::NotifyChangeDirectory(Vec::new())
        }
        RequestBody::LockControl { .. } => CompletionBody::LockControl,
        // Close and the functions this protocol does not describe: the close shape.
        RequestBody::Close | RequestBody::Other { .. } => CompletionBody::Close,
    }
}

fn validate_spec(spec: &DriveSpec) -> Result<(), SessionError> {
    DeviceAnnounce::drive(spec.device_id, &spec.name, Some(&spec.name))
        .map(|_| ())
        .map_err(|_| SessionError::Invalid("drive name"))
}

type Reply = (NtStatus, CompletionBody);

fn file_mut<'a, H>(
    files: &'a mut BTreeMap<u32, OpenFile<H>>,
    req: &IoRequest,
) -> Option<&'a mut OpenFile<H>> {
    let f = files.get_mut(&req.file_id)?;
    (f.device_id == req.device_id).then_some(f)
}

impl<B: DriveBackend> Session<B> {
    /// A session serving `drives` through `backend`.
    ///
    /// # Errors
    /// [`SessionError::Invalid`] for an unknown `protocol_minor`, an empty computer name or a
    /// drive name the announce cannot carry; [`SessionError::Duplicate`] for a repeated device id;
    /// [`SessionError::LimitExceeded`] for more drives than `max_drives`.
    pub fn new(backend: B, policy: Policy, drives: Vec<DriveSpec>) -> Result<Self, SessionError> {
        if !matches!(policy.protocol_minor, 2 | 5 | 10 | 12 | 13) {
            return Err(SessionError::Invalid("protocol minor version"));
        }
        if policy.computer_name.is_empty() {
            return Err(SessionError::Invalid("computer name"));
        }
        let mut s = Self {
            backend,
            policy,
            phase: Phase::Idle,
            server_minor: 0,
            sent_client_id: 0,
            caps_received: false,
            drive_version: 0,
            remove_pdus_ok: false,
            confirmed: false,
            logged_on: false,
            announced: false,
            devices: BTreeMap::new(),
            files: BTreeMap::new(),
            pending: Vec::new(),
            next_file_id: 1,
            handlers: Vec::new(),
            server_sets: 0,
        };
        for d in drives {
            s.register(d)?;
        }
        Ok(s)
    }

    fn register(&mut self, spec: DriveSpec) -> Result<(), SessionError> {
        validate_spec(&spec)?;
        if self.devices.contains_key(&spec.device_id) {
            return Err(SessionError::Duplicate("device id"));
        }
        if self.devices.len() >= self.policy.max_drives {
            return Err(SessionError::LimitExceeded("drives"));
        }
        self.devices.insert(
            spec.device_id,
            Device {
                spec,
                announced: false,
                state: DevState::Waiting,
                handler: None,
                announce: None,
            },
        );
        Ok(())
    }

    /// The backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The number of files open.
    #[must_use]
    pub fn open_files(&self) -> usize {
        self.files.len()
    }

    /// The number of requests held pending.
    #[must_use]
    pub fn pending_requests(&self) -> usize {
        self.pending.len()
    }

    /// Whether the initial device announcement has been queued.
    #[must_use]
    pub fn drives_announced(&self) -> bool {
        self.announced
    }

    /// The `VersionMinor` the server announced, 0 before its Server Announce Request.
    #[must_use]
    pub fn server_minor(&self) -> u16 {
        self.server_minor
    }

    /// Whether the server accepted drive `device_id` (2.2.2.1 with `STATUS_SUCCESS`).
    #[must_use]
    pub fn drive_accepted(&self, device_id: u32) -> bool {
        self.devices
            .get(&device_id)
            .is_some_and(|d| d.state == DevState::Accepted)
    }

    fn encode_send(out: &mut Output, pdu: &Pdu) -> Result<(), SessionError> {
        out.send.push(pdu.encode()?);
        Ok(())
    }

    fn announce_pdu(&self, ids: &[u32]) -> Result<Pdu, SessionError> {
        let mut list = Vec::new();
        for id in ids {
            if let Some(d) = self.devices.get(id) {
                if let Some(a) = &d.announce {
                    list.push(a.clone());
                } else {
                    let full = (self.drive_version >= 2).then_some(d.spec.name.as_str());
                    list.push(DeviceAnnounce::drive(d.spec.device_id, &d.spec.name, full)?);
                }
            }
        }
        Ok(Pdu::DeviceListAnnounce(list))
    }

    /// Whether the server's capabilities allow announcing `d` (always true before the exchange
    /// would happen, that is for a client minor version below 5).
    fn supported(&self, d: &Device) -> bool {
        if self.policy.protocol_minor < code::VERSION_MINOR_5 {
            return true;
        }
        match &d.announce {
            None => self.drive_version > 0,
            Some(a) => match cap_type_of(a.device_type) {
                Some(t) => self.server_sets & (1 << t) != 0,
                None => false,
            },
        }
    }

    /// Announce every registered drive not yet announced, once the preconditions hold.
    fn maybe_announce(&mut self, out: &mut Output) -> Result<(), SessionError> {
        let expect_caps = self.policy.protocol_minor >= code::VERSION_MINOR_5;
        if self.announced || !self.confirmed || (expect_caps && !self.caps_received) {
            return Ok(());
        }
        if expect_caps && self.policy.user_logged_on_pdu && !self.logged_on {
            return Ok(());
        }
        if expect_caps && self.drive_version == 0 {
            out.events.push(Event::DrivesNotSupported);
        }
        let ids: Vec<u32> = self
            .devices
            .values()
            .filter(|d| !d.announced && self.supported(d))
            .map(|d| d.spec.device_id)
            .collect();
        for d in self.devices.values() {
            if d.handler.is_some() && !d.announced && !self.supported(d) {
                out.events.push(Event::DeviceNotSupported {
                    device_id: d.spec.device_id,
                });
            }
        }
        self.announced = true;
        if ids.is_empty() {
            return Ok(());
        }
        let pdu = self.announce_pdu(&ids)?;
        Self::encode_send(out, &pdu)?;
        for id in &ids {
            if let Some(d) = self.devices.get_mut(id) {
                d.announced = true;
            }
        }
        out.events
            .push(Event::DevicesAnnounced { count: ids.len() });
        Ok(())
    }

    fn release_all(&mut self) {
        let files = core::mem::take(&mut self.files);
        for (_, f) in files {
            let _ = self.backend.close(f.handle, false);
        }
        self.pending.clear();
    }

    fn reset(&mut self) {
        self.release_all();
        for h in &mut self.handlers {
            h.release();
        }
        self.server_sets = 0;
        self.caps_received = false;
        self.drive_version = 0;
        self.remove_pdus_ok = false;
        self.confirmed = false;
        self.logged_on = false;
        self.announced = false;
        for d in self.devices.values_mut() {
            d.announced = false;
            d.state = DevState::Waiting;
        }
    }

    /// Add a drive. Before the initial announcement it only registers the drive; afterwards it
    /// queues a Client Device List Announce for it (3.2.5.1.9).
    ///
    /// # Errors
    /// As [`new`](Self::new) for the drive.
    pub fn add_drive(&mut self, spec: DriveSpec) -> Result<Output, SessionError> {
        let id = spec.device_id;
        self.register(spec)?;
        let mut out = Output::default();
        if self.announced {
            let pdu = self.announce_pdu(&[id])?;
            Self::encode_send(&mut out, &pdu)?;
            if let Some(d) = self.devices.get_mut(&id) {
                d.announced = true;
            }
            out.events.push(Event::DevicesAnnounced { count: 1 });
        }
        Ok(out)
    }

    /// Remove a drive: queue a Client Drive Device List Remove, release the drive's open files and
    /// drop its pending requests (3.2.5.2.2: requests to it are then invalid). It also removes an
    /// attached device (see [`remove_device`](Self::remove_device)).
    ///
    /// # Errors
    /// [`SessionError::NotAvailable`] for an unknown drive; [`SessionError::NotAllowed`] when the
    /// drive was announced and the server's General Capability Set did not carry
    /// `RDPDR_DEVICE_REMOVE_PDUS`.
    pub fn remove_drive(&mut self, device_id: u32) -> Result<Output, SessionError> {
        self.remove_device(device_id)
    }

    /// Remove any device, a drive or an attached smart card, printer or port. The attached
    /// handler is told ([`DeviceHandler::remove`]); its pending requests are dropped without
    /// answers, as a drive's are.
    ///
    /// # Errors
    /// As [`remove_drive`](Self::remove_drive).
    pub fn remove_device(&mut self, device_id: u32) -> Result<Output, SessionError> {
        let announced = self
            .devices
            .get(&device_id)
            .ok_or(SessionError::NotAvailable("drive"))?
            .announced;
        if announced && !self.remove_pdus_ok {
            return Err(SessionError::NotAllowed(
                "the server did not allow device removal",
            ));
        }
        let mut out = Output::default();
        if announced {
            Self::encode_send(&mut out, &Pdu::DeviceListRemove(vec![device_id]))?;
        }
        let ids: Vec<u32> = self
            .files
            .iter()
            .filter(|(_, f)| f.device_id == device_id)
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            if let Some(f) = self.files.remove(&id) {
                let _ = self.backend.close(f.handle, false);
            }
        }
        self.pending.retain(|p| p.device_id != device_id);
        if let Some(h) = self.devices.remove(&device_id).and_then(|d| d.handler) {
            self.handlers[h].remove(device_id);
        }
        Ok(out)
    }

    /// Complete a pending change notification: `Ok(buffer)` answers with `STATUS_SUCCESS` and the
    /// buffer (MS-SMB2 2.2.36), `Err(status)` with that status.
    ///
    /// # Errors
    /// [`SessionError::NotAvailable`] when no such request is pending.
    pub fn complete_notify(
        &mut self,
        device_id: u32,
        completion_id: u32,
        result: Result<Vec<u8>, NtStatus>,
    ) -> Result<Output, SessionError> {
        let i = self
            .pending
            .iter()
            .position(|p| p.device_id == device_id && p.completion_id == completion_id)
            .ok_or(SessionError::NotAvailable("pending request"))?;
        self.pending.remove(i);
        let (status, buf) = match result {
            Ok(b) => (NtStatus::SUCCESS, b),
            Err(s) => (s, Vec::new()),
        };
        let mut out = Output::default();
        Self::push_completion(
            &mut out,
            device_id,
            completion_id,
            status,
            CompletionBody::NotifyChangeDirectory(buf),
        )?;
        Ok(out)
    }

    /// Complete a pending change notification with records: they are encoded as the
    /// `FILE_NOTIFY_INFORMATION` array of MS-FSCC 2.7.1 and the request is answered
    /// `STATUS_SUCCESS`. See [`complete_notify`](Self::complete_notify) for opaque buffers.
    ///
    /// # Errors
    /// [`SessionError::Codec`] when the records cannot be encoded (the request stays pending);
    /// [`SessionError::NotAvailable`] when no such request is pending.
    pub fn complete_notify_changes(
        &mut self,
        device_id: u32,
        completion_id: u32,
        changes: &[FileNotifyInformation],
    ) -> Result<Output, SessionError> {
        let buf = FileNotifyInformation::encode_buffer(changes)?;
        self.complete_notify(device_id, completion_id, Ok(buf))
    }

    fn push_completion(
        out: &mut Output,
        device_id: u32,
        completion_id: u32,
        io_status: NtStatus,
        body: CompletionBody,
    ) -> Result<(), SessionError> {
        out.send.push(
            IoCompletion {
                device_id,
                completion_id,
                io_status,
                body,
            }
            .encode()?,
        );
        Ok(())
    }

    /// Process one PDU received on the channel.
    ///
    /// # Errors
    /// See [`SessionError`]. The protocol state is unchanged on error (backend calls already made
    /// are not undone).
    pub fn receive(&mut self, buf: &[u8]) -> Result<Output, SessionError> {
        if buf.len() > self.policy.max_pdu {
            return Err(SessionError::LimitExceeded("PDU size"));
        }
        let pdu = Pdu::decode(buf)?;
        let mut out = Output::default();
        if self.phase == Phase::Idle && !matches!(pdu, Pdu::ServerAnnounce(_)) {
            return Err(SessionError::Unexpected(
                "before the Server Announce Request",
            ));
        }
        match pdu {
            Pdu::ServerAnnounce(v) => self.on_server_announce(v, &mut out)?,
            Pdu::ClientIdConfirm(v) => {
                if v.client_id != self.sent_client_id {
                    return Err(SessionError::Invalid("client id does not match the reply"));
                }
                self.confirmed = true;
                self.maybe_announce(&mut out)?;
            }
            Pdu::ServerCapability(c) => self.on_server_caps(&c, &mut out)?,
            Pdu::UserLoggedOn => {
                if !self.caps_received && self.policy.protocol_minor >= code::VERSION_MINOR_5 {
                    return Err(SessionError::Unexpected(
                        "User Logged On before the capabilities",
                    ));
                }
                self.logged_on = true;
                out.events.push(Event::UserLoggedOn);
                self.maybe_announce(&mut out)?;
            }
            Pdu::DeviceReply(r) => {
                let d = self
                    .devices
                    .get_mut(&r.device_id)
                    .filter(|d| d.announced)
                    .ok_or(SessionError::Invalid(
                        "reply for a device that was not announced",
                    ))?;
                d.state = if r.result_code.is_success() {
                    DevState::Accepted
                } else {
                    DevState::Rejected
                };
                out.events.push(Event::DeviceReply {
                    device_id: r.device_id,
                    status: r.result_code,
                });
            }
            Pdu::IoRequest(req) => self.on_io(&req, &mut out)?,
            // Printer messages go to the attached printer handlers; with none attached there is
            // nothing to apply them to, and they are not an error.
            Pdu::PrnUsingXps(_) | Pdu::PrnCacheData(_) => self.on_printer_pdu(&pdu, &mut out)?,
            Pdu::ClientName(_)
            | Pdu::ClientCapability(_)
            | Pdu::DeviceListAnnounce(_)
            | Pdu::DeviceListRemove(_)
            | Pdu::IoCompletion(_) => {
                return Err(SessionError::Unexpected("a client-to-server PDU"));
            }
        }
        Ok(out)
    }

    /// Route a printer PDU: Set XPS Mode to the handler serving that printer, the cache PDUs to the
    /// first handler that keeps a printer cache.
    fn on_printer_pdu(&mut self, pdu: &Pdu, out: &mut Output) -> Result<(), SessionError> {
        let target = match pdu {
            Pdu::PrnUsingXps(x) => self.handlers.iter().position(|h| h.serves(x.printer_id)),
            _ => self.handlers.iter().position(|h| h.keeps_printer_cache()),
        };
        let any_printer = self.handlers.iter().any(|h| h.keeps_printer_cache());
        match target {
            Some(i) => {
                let r = self.handlers[i].handle_pdu(pdu)?;
                self.absorb(r, out)
            }
            None if any_printer => Err(SessionError::Invalid("XPS mode for an unknown printer")),
            None => Ok(()),
        }
    }

    /// Take what an attached handler produced: completions go out (and end the pending requests
    /// they answer), newly held requests are recorded.
    fn absorb(&mut self, r: DeviceOutput, out: &mut Output) -> Result<(), SessionError> {
        for c in r.completions {
            self.pending
                .retain(|p| !(p.device_id == c.device_id && p.completion_id == c.completion_id));
            out.send.push(c.encode()?);
        }
        for h in r.held {
            self.pending.push(Pending {
                device_id: h.device_id,
                file_id: h.file_id,
                completion_id: h.completion_id,
            });
            out.events.push(Event::DevicePending {
                device_id: h.device_id,
                completion_id: h.completion_id,
            });
        }
        out.events.extend(r.events);
        Ok(())
    }

    /// Attach a smart card ([`crate::scard::ScardDevice`]), printer ([`crate::rdpepc::PrinterClient`])
    /// or port ([`crate::rdpesp::PortDevice`]) handler. Its devices are registered and announced
    /// with the drives, or at once (3.2.5.1.9) when the initial announcement has been queued. A
    /// device whose type the server's capabilities do not list is held back and reported as
    /// [`Event::DeviceNotSupported`].
    ///
    /// # Errors
    /// [`SessionError::Codec`] when the handler cannot build its announce entries;
    /// [`SessionError::Invalid`] for none, for a file system device or a repeated id;
    /// [`SessionError::Duplicate`] for a `DeviceId` already in use;
    /// [`SessionError::LimitExceeded`] beyond [`Policy::max_drives`] devices. The session is
    /// unchanged on error.
    pub fn attach_device<H: DeviceHandler + 'static>(
        &mut self,
        handler: H,
    ) -> Result<Output, SessionError> {
        let announces = handler.announces()?;
        if announces.is_empty() {
            return Err(SessionError::Invalid("handler announces no device"));
        }
        for (i, a) in announces.iter().enumerate() {
            if cap_type_of(a.device_type).is_none() {
                return Err(SessionError::Invalid("attached device type"));
            }
            if announces[..i].iter().any(|b| b.device_id == a.device_id) {
                return Err(SessionError::Invalid("repeated device id"));
            }
            if self.devices.contains_key(&a.device_id) {
                return Err(SessionError::Duplicate("device id"));
            }
        }
        if self.devices.len() + announces.len() > self.policy.max_drives {
            return Err(SessionError::LimitExceeded("drives"));
        }
        let index = self.handlers.len();
        self.handlers.push(Box::new(handler));
        let mut ids = Vec::new();
        for a in announces {
            ids.push(a.device_id);
            self.devices.insert(
                a.device_id,
                Device {
                    spec: DriveSpec {
                        device_id: a.device_id,
                        name: a.dos_name(),
                        read_only: false,
                    },
                    announced: false,
                    state: DevState::Waiting,
                    handler: Some(index),
                    announce: Some(a),
                },
            );
        }
        let mut out = Output::default();
        if self.announced {
            let ok: Vec<u32> = ids
                .iter()
                .copied()
                .filter(|id| self.devices.get(id).is_some_and(|d| self.supported(d)))
                .collect();
            for id in &ids {
                if !ok.contains(id) {
                    out.events
                        .push(Event::DeviceNotSupported { device_id: *id });
                }
            }
            if !ok.is_empty() {
                let pdu = self.announce_pdu(&ok)?;
                Self::encode_send(&mut out, &pdu)?;
                for id in &ok {
                    if let Some(d) = self.devices.get_mut(id) {
                        d.announced = true;
                    }
                }
                out.events.push(Event::DevicesAnnounced { count: ok.len() });
            }
        }
        Ok(out)
    }

    /// The attached handler serving `device_id`, as its concrete type (for example
    /// `PrinterClient<MyBackend>`): to read its cache or reach its backend.
    #[must_use]
    pub fn device_ref<T: 'static>(&self, device_id: u32) -> Option<&T> {
        let h = self.devices.get(&device_id)?.handler?;
        self.handlers[h].as_any().downcast_ref::<T>()
    }

    /// As [`device_ref`](Self::device_ref), mutably.
    pub fn device_mut<T: 'static>(&mut self, device_id: u32) -> Option<&mut T> {
        let h = self.devices.get(&device_id)?.handler?;
        self.handlers[h].as_any_mut().downcast_mut::<T>()
    }

    /// Finish a request an attached device left pending (see [`Event::DevicePending`]): a port
    /// read or control with [`DeferredResult::Data`], a smart card call with
    /// [`DeferredResult::Scard`].
    ///
    /// # Errors
    /// [`SessionError::NotAvailable`] for an unknown attached device or a request that is not
    /// pending; [`SessionError::Codec`] when the handler refuses the result (for example a
    /// return structure of another call, or more data than the request allowed); the request then
    /// stays pending.
    pub fn complete_request(
        &mut self,
        device_id: u32,
        completion_id: u32,
        result: DeferredResult,
    ) -> Result<Output, SessionError> {
        let h = self
            .devices
            .get(&device_id)
            .and_then(|d| d.handler)
            .ok_or(SessionError::NotAvailable("attached device"))?;
        if !self
            .pending
            .iter()
            .any(|p| p.device_id == device_id && p.completion_id == completion_id)
        {
            return Err(SessionError::NotAvailable("pending request"));
        }
        let r = self.handlers[h].complete(device_id, completion_id, result)?;
        let mut out = Output::default();
        self.absorb(r, &mut out)?;
        Ok(out)
    }

    fn on_server_announce(&mut self, v: VersionInfo, out: &mut Output) -> Result<(), SessionError> {
        if v.major != 1 {
            return Err(SessionError::Invalid("server major version"));
        }
        if self.phase == Phase::Running {
            self.reset();
            out.events.push(Event::Reset);
        }
        self.phase = Phase::Running;
        self.server_minor = v.minor;
        // 3.2.5.1.2, 3.2.5.1.3: echo the server's id from minor 12 on, else a fresh one.
        self.sent_client_id = if v.minor >= code::VERSION_MINOR_12 {
            v.client_id
        } else {
            self.policy.client_id
        };
        Self::encode_send(
            out,
            &Pdu::ClientIdConfirm(VersionInfo {
                major: 1,
                minor: self.policy.protocol_minor,
                client_id: self.sent_client_id,
            }),
        )?;
        Self::encode_send(
            out,
            &Pdu::ClientName(ClientName {
                unicode: true,
                code_page: 0,
                computer_name: self.policy.computer_name.clone(),
            }),
        )
    }

    fn on_server_caps(&mut self, c: &Capabilities, out: &mut Output) -> Result<(), SessionError> {
        if self.caps_received {
            return Err(SessionError::Unexpected("a second capability request"));
        }
        self.caps_received = true;
        self.server_sets = 0;
        for set in &c.sets {
            self.server_sets |= 1 << set.capability_type();
        }
        self.remove_pdus_ok = c
            .general()
            .is_some_and(|g| g.extended_pdu & code::RDPDR_DEVICE_REMOVE_PDUS != 0);
        // Drive capability version 2 is ours to claim; use the full name only if the server's set
        // is at least that (a chosen reading, see docs/notes/rdpdr.md).
        self.drive_version = c.drive_version().map_or(0, |v| v.min(2));
        let mut extended = code::RDPDR_DEVICE_REMOVE_PDUS | code::RDPDR_CLIENT_DISPLAY_NAME_PDU;
        if self.policy.user_logged_on_pdu {
            extended |= code::RDPDR_USER_LOGGEDON_PDU;
        }
        let general = GeneralCaps {
            version: code::GENERAL_CAPABILITY_VERSION_02,
            os_type: 0,
            os_version: 0,
            protocol_major: 1,
            protocol_minor: self.policy.protocol_minor,
            io_code1: code::IO_CODE1_CORE,
            io_code2: 0,
            extended_pdu: extended,
            extra_flags1: 0,
            extra_flags2: 0,
            special_type_device_cap: 0,
        };
        let mut sets = vec![
            CapabilitySet::General(general),
            CapabilitySet::Drive(code::DRIVE_CAPABILITY_VERSION_02),
        ];
        // A set for each attached device type the server also advertised.
        for (t, set) in [
            (
                code::CAP_PRINTER_TYPE,
                CapabilitySet::Printer(code::PRINT_CAPABILITY_VERSION_01),
            ),
            (
                code::CAP_PORT_TYPE,
                CapabilitySet::Port(code::PORT_CAPABILITY_VERSION_01),
            ),
            (
                code::CAP_SMARTCARD_TYPE,
                CapabilitySet::SmartCard(code::SMARTCARD_CAPABILITY_VERSION_01),
            ),
        ] {
            let attached = self.devices.values().any(|d| {
                d.announce
                    .as_ref()
                    .is_some_and(|a| cap_type_of(a.device_type) == Some(t))
            });
            if attached && self.server_sets & (1 << t) != 0 {
                sets.push(set);
            }
        }
        Self::encode_send(out, &Pdu::ClientCapability(Capabilities { sets }))?;
        self.maybe_announce(out)
    }

    fn on_io(&mut self, req: &IoRequest, out: &mut Output) -> Result<(), SessionError> {
        let usable = self
            .devices
            .get(&req.device_id)
            .is_some_and(|d| d.announced && d.state != DevState::Rejected);
        if !usable {
            out.events.push(Event::IgnoredRequest {
                device_id: req.device_id,
                completion_id: req.completion_id,
            });
            return Ok(());
        }
        if self
            .pending
            .iter()
            .any(|p| p.device_id == req.device_id && p.completion_id == req.completion_id)
        {
            return Err(SessionError::Duplicate("completion id still pending"));
        }
        if let Some(h) = self.devices.get(&req.device_id).and_then(|d| d.handler) {
            let r = self.handlers[h].handle_io(req)?;
            return self.absorb(r, out);
        }
        match self.serve(req, out)? {
            Some((status, body)) => {
                Self::push_completion(out, req.device_id, req.completion_id, status, body)
            }
            None => Ok(()),
        }
    }

    /// `Ok(None)`: the request is pending and has no answer yet.
    #[allow(clippy::too_many_lines)] // one flat arm per major function, as in the specification
    fn serve(&mut self, req: &IoRequest, out: &mut Output) -> Result<Option<Reply>, SessionError> {
        let read_only = self
            .devices
            .get(&req.device_id)
            .is_some_and(|d| d.spec.read_only);
        let fail = |s: NtStatus| Some((s, failure(&req.body)));
        Ok(match &req.body {
            RequestBody::Create(c) => Some(self.create(req.device_id, c, read_only)),
            RequestBody::Close => Some(self.close(req, out)?),
            RequestBody::Read { length, offset } => {
                let n = (*length).min(self.policy.max_read);
                let Some(f) = file_mut(&mut self.files, req) else {
                    return Ok(fail(NtStatus::UNSUCCESSFUL));
                };
                Some(match self.backend.read(&mut f.handle, *offset, n) {
                    Ok(d) if d.len() <= n as usize => (NtStatus::SUCCESS, CompletionBody::Read(d)),
                    Ok(_) => (NtStatus::UNSUCCESSFUL, failure(&req.body)),
                    Err(s) => (s, failure(&req.body)),
                })
            }
            RequestBody::Write { offset, data } => {
                if read_only {
                    return Ok(fail(NtStatus::ACCESS_DENIED));
                }
                let append_ok = self.policy.protocol_minor >= code::VERSION_MINOR_13;
                let at = match (*offset, append_ok) {
                    (u64::MAX, true) => WriteOffset::Append,
                    (u64::MAX, false) => return Ok(fail(NtStatus::INVALID_PARAMETER)),
                    (o, _) => WriteOffset::At(o),
                };
                let Some(f) = file_mut(&mut self.files, req) else {
                    return Ok(fail(NtStatus::UNSUCCESSFUL));
                };
                Some(match self.backend.write(&mut f.handle, at, data) {
                    Ok(n) if n as usize <= data.len() => {
                        (NtStatus::SUCCESS, CompletionBody::Write { length: n })
                    }
                    Ok(_) => (NtStatus::UNSUCCESSFUL, failure(&req.body)),
                    Err(s) => (s, failure(&req.body)),
                })
            }
            RequestBody::DeviceControl {
                output_buffer_length,
                io_control_code,
                input,
            } => {
                // A typed code with a body that does not hold its structure never reaches the
                // backend. Other codes pass through whole.
                let Ok(typed) = FsctlRequest::decode(*io_control_code, input) else {
                    return Ok(fail(NtStatus::INVALID_PARAMETER));
                };
                if read_only && !typed.is_read_only_safe() {
                    return Ok(fail(NtStatus::ACCESS_DENIED));
                }
                let Some(f) = file_mut(&mut self.files, req) else {
                    return Ok(fail(NtStatus::UNSUCCESSFUL));
                };
                Some(
                    match self
                        .backend
                        .fsctl(&mut f.handle, &typed, input, *output_buffer_length)
                    {
                        Ok(o) => {
                            let o = o.encode();
                            if o.len() <= *output_buffer_length as usize {
                                (NtStatus::SUCCESS, CompletionBody::DeviceControl(o))
                            } else {
                                (NtStatus::BUFFER_TOO_SMALL, failure(&req.body))
                            }
                        }
                        Err(s) => (s, failure(&req.body)),
                    },
                )
            }
            RequestBody::QueryVolumeInformation { class, .. } => {
                Some(self.query_volume(req.device_id, *class))
            }
            RequestBody::SetVolumeInformation { class, buffer } => {
                Some(self.set_volume(req.device_id, *class, buffer, read_only))
            }
            RequestBody::QueryInformation { class, .. } => {
                Some(self.query_information(req, *class))
            }
            RequestBody::SetInformation { class, buffer } => {
                Some(self.set_information(req, *class, buffer, read_only))
            }
            RequestBody::QueryDirectory {
                class,
                initial_query,
                path,
            } => Some(self.query_directory(req, *class, *initial_query, path)),
            RequestBody::NotifyChangeDirectory {
                watch_tree,
                completion_filter,
            } => self.notify(req, *watch_tree, *completion_filter, out),
            RequestBody::LockControl {
                operation,
                wait,
                locks,
            } => {
                let op = match *operation {
                    code::RDP_LOWIO_OP_SHAREDLOCK => LockOperation::Shared,
                    code::RDP_LOWIO_OP_EXCLUSIVELOCK => LockOperation::Exclusive,
                    code::RDP_LOWIO_OP_UNLOCK => LockOperation::Unlock,
                    code::RDP_LOWIO_OP_UNLOCK_MULTIPLE => LockOperation::UnlockMultiple,
                    // "If this field has any other value, the request MUST be failed immediately."
                    _ => return Ok(fail(NtStatus::INVALID_PARAMETER)),
                };
                let Some(f) = file_mut(&mut self.files, req) else {
                    return Ok(fail(NtStatus::UNSUCCESSFUL));
                };
                Some(match self.backend.lock(&mut f.handle, op, *wait, locks) {
                    Ok(()) => (NtStatus::SUCCESS, CompletionBody::LockControl),
                    Err(s) => (s, CompletionBody::LockControl),
                })
            }
            // 3.1.5.2: a function this protocol does not describe fails with STATUS_UNSUCCESSFUL.
            RequestBody::Other { .. } => fail(NtStatus::UNSUCCESSFUL),
        })
    }

    fn allocate_file_id(&mut self) -> u32 {
        loop {
            let id = self.next_file_id;
            self.next_file_id = id.wrapping_add(1).max(1);
            if !self.files.contains_key(&id) {
                return id;
            }
        }
    }

    fn create(&mut self, device_id: u32, c: &CreateRequest, read_only: bool) -> Reply {
        let bad = |s: NtStatus| {
            (
                s,
                CompletionBody::Create {
                    file_id: 0,
                    information: 0,
                },
            )
        };
        if self.files.len() >= self.policy.max_open_files {
            return bad(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let Ok(text) = c.path_string() else {
            return bad(NtStatus::OBJECT_NAME_INVALID);
        };
        let path = match DrivePath::parse(&text, self.policy.max_path_units) {
            Ok(p) => p,
            Err(s) => return bad(s),
        };
        if c.create_disposition > code::FILE_OVERWRITE_IF {
            return bad(NtStatus::INVALID_PARAMETER);
        }
        if read_only
            && (c.create_disposition != code::FILE_OPEN
                || c.desired_access & code::WRITE_INTENT_MASK != 0
                || c.create_options & code::FILE_DELETE_ON_CLOSE != 0)
        {
            return bad(NtStatus::ACCESS_DENIED);
        }
        let request = OpenRequest {
            device_id,
            path,
            desired_access: c.desired_access,
            allocation_size: c.allocation_size,
            file_attributes: c.file_attributes,
            shared_access: c.shared_access,
            create_disposition: c.create_disposition,
            create_options: c.create_options,
        };
        match self.backend.open(&request) {
            Ok(handle) => {
                let file_id = self.allocate_file_id();
                self.files.insert(
                    file_id,
                    OpenFile {
                        device_id,
                        handle,
                        delete_on_close: request.delete_on_close(),
                    },
                );
                // The Information value follows the disposition (2.2.1.5.1, 2.2.3.4.1).
                let information = match c.create_disposition {
                    code::FILE_OPEN_IF => code::FILE_OPENED,
                    code::FILE_OVERWRITE_IF => code::FILE_OVERWRITTEN,
                    _ => code::FILE_SUPERSEDED,
                };
                (
                    NtStatus::SUCCESS,
                    CompletionBody::Create {
                        file_id,
                        information,
                    },
                )
            }
            Err(s) => bad(s),
        }
    }

    fn close(&mut self, req: &IoRequest, out: &mut Output) -> Result<Reply, SessionError> {
        if file_mut(&mut self.files, req).is_none() {
            return Ok((NtStatus::UNSUCCESSFUL, CompletionBody::Close));
        }
        // 3.2.5.2.5: requests pending on the file are cancelled.
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].device_id == req.device_id && self.pending[i].file_id == req.file_id
            {
                let p = self.pending.remove(i);
                Self::push_completion(
                    out,
                    p.device_id,
                    p.completion_id,
                    NtStatus::CANCELLED,
                    CompletionBody::NotifyChangeDirectory(Vec::new()),
                )?;
            } else {
                i += 1;
            }
        }
        let Some(f) = self.files.remove(&req.file_id) else {
            return Ok((NtStatus::UNSUCCESSFUL, CompletionBody::Close));
        };
        let status = match self.backend.close(f.handle, f.delete_on_close) {
            Ok(()) => NtStatus::SUCCESS,
            Err(s) => s,
        };
        Ok((status, CompletionBody::Close))
    }

    fn query_volume(&mut self, id: u32, class: u32) -> Reply {
        let built: Result<Vec<u8>, NtStatus> = match class {
            code::FILE_FS_VOLUME_INFORMATION => {
                self.backend.volume_information(id).and_then(|mut v| {
                    // MS-FSCC 2.5.9: a label over 32 characters is cut to 32.
                    v.volume_label.truncate(32);
                    v.encode().map_err(|_| NtStatus::UNSUCCESSFUL)
                })
            }
            code::FILE_FS_SIZE_INFORMATION => self.backend.size_information(id).map(|v| v.encode()),
            code::FILE_FS_ATTRIBUTE_INFORMATION => self
                .backend
                .attribute_information(id)
                .and_then(|v| v.encode().map_err(|_| NtStatus::UNSUCCESSFUL)),
            code::FILE_FS_FULL_SIZE_INFORMATION => {
                self.backend.full_size_information(id).map(|v| v.encode())
            }
            code::FILE_FS_DEVICE_INFORMATION => {
                self.backend.device_information(id).map(|v| v.encode())
            }
            _ => Err(NtStatus::INVALID_INFO_CLASS),
        };
        match built {
            Ok(b) => (NtStatus::SUCCESS, CompletionBody::QueryVolumeInformation(b)),
            Err(s) => (s, CompletionBody::QueryVolumeInformation(Vec::new())),
        }
    }

    fn set_volume(&mut self, id: u32, class: u32, buffer: &[u8], read_only: bool) -> Reply {
        let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let done = |s: NtStatus| (s, CompletionBody::SetVolumeInformation { length });
        if read_only {
            return done(NtStatus::ACCESS_DENIED);
        }
        if class != code::FILE_FS_LABEL_INFORMATION {
            return done(NtStatus::INVALID_INFO_CLASS);
        }
        let Ok(label) = FsLabelInformation::decode(buffer) else {
            return done(NtStatus::INFO_LENGTH_MISMATCH);
        };
        match self.backend.set_volume_label(id, &label.volume_label) {
            Ok(()) => done(NtStatus::SUCCESS),
            Err(s) => done(s),
        }
    }

    fn query_information(&mut self, req: &IoRequest, class: u32) -> Reply {
        let bad = |s: NtStatus| (s, CompletionBody::QueryInformation(Vec::new()));
        if !matches!(
            class,
            code::FILE_BASIC_INFORMATION
                | code::FILE_STANDARD_INFORMATION
                | code::FILE_ATTRIBUTE_TAG_INFORMATION
        ) {
            return bad(NtStatus::INVALID_INFO_CLASS);
        }
        let Some(f) = file_mut(&mut self.files, req) else {
            return bad(NtStatus::UNSUCCESSFUL);
        };
        let built = match class {
            code::FILE_BASIC_INFORMATION => {
                self.backend.query_basic(&mut f.handle).map(|v| v.encode())
            }
            code::FILE_STANDARD_INFORMATION => self
                .backend
                .query_standard(&mut f.handle)
                .map(|v| v.encode()),
            _ => self
                .backend
                .query_attribute_tag(&mut f.handle)
                .map(|v| v.encode()),
        };
        match built {
            Ok(b) => (NtStatus::SUCCESS, CompletionBody::QueryInformation(b)),
            Err(s) => bad(s),
        }
    }

    fn set_information(
        &mut self,
        req: &IoRequest,
        class: u32,
        buffer: &[u8],
        read_only: bool,
    ) -> Reply {
        let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let done = |s: NtStatus| (s, CompletionBody::SetInformation { length });
        if read_only {
            return done(NtStatus::ACCESS_DENIED);
        }
        let max_path = self.policy.max_path_units;
        let Some(f) = file_mut(&mut self.files, req) else {
            return done(NtStatus::UNSUCCESSFUL);
        };
        let size = |b: &[u8]| -> Result<u64, NtStatus> {
            let v = Reader::new(b)
                .i64()
                .map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
            u64::try_from(v).map_err(|_| NtStatus::INVALID_PARAMETER)
        };
        let result: Result<(), NtStatus> = match class {
            code::FILE_BASIC_INFORMATION => FileBasicInformation::decode(buffer)
                .map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)
                .and_then(|i| self.backend.set_basic(&mut f.handle, &i)),
            code::FILE_END_OF_FILE_INFORMATION => {
                size(buffer).and_then(|n| self.backend.set_end_of_file(&mut f.handle, n))
            }
            code::FILE_ALLOCATION_INFORMATION => {
                size(buffer).and_then(|n| self.backend.set_allocation_size(&mut f.handle, n))
            }
            code::FILE_DISPOSITION_INFORMATION => {
                // 2.2.3.3.9: an empty buffer means DeletePending is 1.
                f.delete_on_close = buffer.first().is_none_or(|&b| b != 0);
                Ok(())
            }
            code::FILE_RENAME_INFORMATION => RdpFileRenameInformation::decode(buffer)
                .map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)
                .and_then(|r| {
                    if r.root_directory != 0 {
                        return Err(NtStatus::INVALID_PARAMETER);
                    }
                    let name = r
                        .file_name_string()
                        .map_err(|_| NtStatus::OBJECT_NAME_INVALID)?;
                    let to = DrivePath::parse(&name, max_path)?;
                    if to.is_root() {
                        return Err(NtStatus::OBJECT_NAME_INVALID);
                    }
                    self.backend.rename(&mut f.handle, &to, r.replace_if_exists)
                }),
            _ => Err(NtStatus::INVALID_INFO_CLASS),
        };
        match result {
            Ok(()) => done(NtStatus::SUCCESS),
            Err(s) => done(s),
        }
    }

    fn query_directory(
        &mut self,
        req: &IoRequest,
        class: u32,
        initial: bool,
        path: &[u8],
    ) -> Reply {
        let bad = |s: NtStatus| (s, CompletionBody::QueryDirectory(Vec::new()));
        if !is_dir_class(class) {
            return bad(NtStatus::INVALID_INFO_CLASS);
        }
        let pattern = if initial {
            let Ok(text) = path_string(path) else {
                return bad(NtStatus::OBJECT_NAME_INVALID);
            };
            match parse_pattern(&text, self.policy.max_path_units) {
                Ok(p) => Some(p),
                Err(s) => return bad(s),
            }
        } else {
            None
        };
        let Some(f) = file_mut(&mut self.files, req) else {
            return bad(NtStatus::UNSUCCESSFUL);
        };
        match self
            .backend
            .query_directory(&mut f.handle, class, pattern.as_deref())
        {
            Ok(Some(e)) => match e.encode(class) {
                Ok(b) => (NtStatus::SUCCESS, CompletionBody::QueryDirectory(b)),
                Err(_) => bad(NtStatus::UNSUCCESSFUL),
            },
            // 2.2.3.3.10: STATUS_NO_MORE_FILES for a continuation, STATUS_NO_SUCH_FILE for an
            // initial query.
            Ok(None) if initial => bad(NtStatus::NO_SUCH_FILE),
            Ok(None) => bad(NtStatus::NO_MORE_FILES),
            Err(s) => bad(s),
        }
    }

    fn notify(
        &mut self,
        req: &IoRequest,
        watch_tree: bool,
        filter: u32,
        out: &mut Output,
    ) -> Option<Reply> {
        let bad = |s: NtStatus| Some((s, CompletionBody::NotifyChangeDirectory(Vec::new())));
        if !notify::filter_is_valid(filter) {
            return bad(NtStatus::INVALID_PARAMETER);
        }
        if self.pending.len() >= self.policy.max_pending {
            return bad(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let Some(f) = file_mut(&mut self.files, req) else {
            return bad(NtStatus::UNSUCCESSFUL);
        };
        match self
            .backend
            .notify_change(&mut f.handle, watch_tree, filter)
        {
            Ok(NotifyResult::Ready(b)) => {
                Some((NtStatus::SUCCESS, CompletionBody::NotifyChangeDirectory(b)))
            }
            Ok(NotifyResult::Changes(c)) => match FileNotifyInformation::encode_buffer(&c) {
                Ok(b) => Some((NtStatus::SUCCESS, CompletionBody::NotifyChangeDirectory(b))),
                Err(_) => bad(NtStatus::UNSUCCESSFUL),
            },
            Ok(NotifyResult::Pending) => {
                self.pending.push(Pending {
                    device_id: req.device_id,
                    file_id: req.file_id,
                    completion_id: req.completion_id,
                });
                out.events.push(Event::NotifyPending {
                    device_id: req.device_id,
                    completion_id: req.completion_id,
                });
                None
            }
            Err(s) => bad(s),
        }
    }
}
