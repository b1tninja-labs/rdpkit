//! Plug and Play device redirection (MS-RDPEPNP): the PDUs of the two sub-protocols, and a sans-I/O
//! client driver over [`crate::dvc_manager`] that redirects the devices the caller describes and
//! serves their I/O through a caller-supplied [`PnpBackend`]. The crate touches no device.
//!
//! Two dynamic channels carry the protocol (2.1):
//!
//! * `PNPDR` ([`INFO_CHANNEL_NAME`]), one active instance: the PNP Device Info sub-protocol.
//!   [`InfoPdu`] has the header of 2.2.1.1 (`Size`, `PacketId`), the Server and Client Version
//!   messages (2.2.1.2.1, 2.2.1.2.2, one layout, told apart by the direction), the Authenticated
//!   Client message (2.2.1.2.3) and the Client Device Addition and Removal messages (2.2.1.3), with
//!   [`DeviceDescription`] (`PNP_DEVICE_DESCRIPTION`, 2.2.1.3.1.1).
//! * `FileRedirectorChannel` ([`IO_CHANNEL_NAME`]), one channel per created file: the PNP Device I/O
//!   sub-protocol. [`ServerRequest`] holds the six requests behind the `SERVER_IO_HEADER` of 2.2.2.1.1
//!   (Capabilities, `CreateFile`, Read, Write, `IOControl`, Specific `IoCancel`) and [`ClientMessage`] the
//!   replies behind the `CLIENT_IO_HEADER` of 2.2.2.1.2 and the Client Device Custom Event
//!   (2.2.2.3.10). A reply's body depends on the request it answers, so [`ClientMessage::decode`]
//!   takes a [`ReplyKind`].
//!
//! All integers are little-endian. The annotated dumps of section 4 are the test vectors.
//!
//! # The driver
//!
//! [`PnpClient`] follows 3.2.5.1 and 3.2.5.2. Register [`PnpClient::info_handler`] under
//! [`INFO_CHANNEL_NAME`] and [`PnpClient::io_handler`] under [`IO_CHANNEL_NAME`], and add devices with
//! [`PnpClient::add_device`]. It answers the Server Version with its own version, sends the Client
//! Device Addition once the Authenticated Client message has arrived (never before: 3.2.5.1.1.3),
//! and on each I/O channel answers the Server Capabilities Request, then serves one `CreateFile` and the
//! reads, writes and controls that follow it. A [`DvcHandler`] cannot return an error, so a protocol
//! violation is an [`Event::ProtocolError`] and the channel is closed (3.2.5.2: a bad function id or a
//! duplicate request id ends the channel). Messages that must go out unprompted wait in
//! [`PnpClient::take_info_outgoing`] and [`PnpClient::take_outgoing`]. Every size is bounded by
//! [`PnpLimits`].
//!
//! See `docs/notes/rdpepnp.md` for what was read and what is this crate's choice.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// The name of the control channel (2.1).
pub const INFO_CHANNEL_NAME: &[u8] = b"PNPDR";
/// The name of the per-file I/O channel (2.1).
pub const IO_CHANNEL_NAME: &[u8] = b"FileRedirectorChannel";

/// `PacketId` values of the PNP Device Info sub-protocol (2.2.1.1).
#[allow(missing_docs)]
pub mod packet_id {
    pub const IRPDR_ID_VERSION: u32 = 0x0000_0065;
    pub const IRPDR_ID_REDIRECT_DEVICES: u32 = 0x0000_0066;
    pub const IRPDR_ID_SERVER_LOGON: u32 = 0x0000_0067;
    pub const IRPDR_ID_UNREDIRECT_DEVICE: u32 = 0x0000_0068;
}

/// `FunctionId` values of the PNP Device I/O sub-protocol (2.2.2.1.1).
#[allow(missing_docs)]
pub mod function_id {
    pub const READ_REQUEST: u32 = 0;
    pub const WRITE_REQUEST: u32 = 1;
    pub const IOCONTROL_REQUEST: u32 = 2;
    pub const CREATE_FILE_REQUEST: u32 = 4;
    pub const CAPABILITIES_REQUEST: u32 = 5;
    pub const SPECIFIC_IOCANCEL_REQUEST: u32 = 6;
}

/// The one capability bit of the Version messages: dynamic addition of devices (2.2.1.2).
pub const CAPABILITY_DYNAMIC_DEVICES: u32 = 0x0000_0001;

/// I/O sub-protocol versions (2.2.2.2): 4 has no custom events, 6 has them.
pub const IO_VERSION_4: u16 = 4;
/// See [`IO_VERSION_4`].
pub const IO_VERSION_6: u16 = 6;

/// `CustomFlag` values (2.2.1.3.1.1).
#[allow(missing_docs)]
pub mod custom_flag {
    pub const REDIRECTABLE: u32 = 0x0000_0000;
    pub const OPTIONAL: u32 = 0x0000_0001;
    pub const REDIRECTABLE_ALT: u32 = 0x0000_0002;
}

/// `DeviceCaps` bits (2.2.1.3.1.1).
#[allow(missing_docs)]
pub mod devcaps {
    pub const LOCKSUPPORTED: u32 = 0x1;
    pub const EJECTSUPPORTED: u32 = 0x2;
    pub const REMOVABLE: u32 = 0x4;
    pub const SURPRISEREMOVALOK: u32 = 0x8;
}

/// The `HRESULTs` this module chooses to answer with (the text expects "no specific `HRESULT` values",
/// 2.2.2.3.2, except `ERROR_INSUFFICIENT_BUFFER` in 3.2.5.2.2.7). Values: MS-ERREF 2.1.1, 2.1.2.
#[allow(missing_docs)]
pub mod hresult {
    pub const S_OK: u32 = 0;
    pub const E_FAIL: u32 = 0x8000_4005;
    pub const E_INVALIDARG: u32 = 0x8007_0057;
    /// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
    pub const FILE_NOT_FOUND: u32 = 0x8007_0002;
    /// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (122, the MS-RDPEXPS 4 annotation).
    pub const INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
    /// `HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)` (995).
    pub const OPERATION_ABORTED: u32 = 0x8007_03E3;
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

    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn guid(&mut self) -> Result<[u8; 16], Error> {
        let mut g = [0u8; 16];
        g.copy_from_slice(self.take(16)?);
        Ok(g)
    }

    /// A length-prefixed run of octets.
    fn counted(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn finish(&self) -> Result<(), Error> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Invalid("octets after the last field"))
        }
    }
}

fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn len32(n: usize, what: &'static str) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::TooLong(what))
}

fn counted(v: &mut Vec<u8>, b: &[u8], what: &'static str) -> Result<(), Error> {
    p32(v, len32(b.len(), what)?);
    v.extend_from_slice(b);
    Ok(())
}

/// A `multisz` string: each text followed by a NUL unit, and a last NUL unit. An empty list is the
/// empty octet string, which the length fields of 2.2.1.3.1.1 allow ("MAY be 0").
#[must_use]
pub fn multisz_encode(texts: &[&str]) -> Vec<u8> {
    if texts.is_empty() {
        return Vec::new();
    }
    let mut v = Vec::new();
    for t in texts {
        for u in t.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v.extend_from_slice(&[0, 0]);
    }
    v.extend_from_slice(&[0, 0]);
    v
}

/// The strings of a `multisz` octet string.
///
/// # Errors
/// [`Error::Invalid`] for an odd length, a missing final NUL or an unpaired surrogate.
pub fn multisz_decode(b: &[u8]) -> Result<Vec<String>, Error> {
    if b.is_empty() {
        return Ok(Vec::new());
    }
    if b.len() % 2 != 0 {
        return Err(Error::Invalid("multisz of odd length"));
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.last() != Some(&0) {
        return Err(Error::Invalid("multisz without its final NUL"));
    }
    let mut out = Vec::new();
    let body = &units[..units.len() - 1];
    // `body` is the strings each followed by a NUL; a lone NUL unit is the end (an empty list).
    for s in body.split(|&u| u == 0) {
        if s.is_empty() {
            continue;
        }
        out.push(
            char::decode_utf16(s.iter().copied())
                .collect::<Result<String, _>>()
                .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))?,
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// PNP Device Info sub-protocol.
// ---------------------------------------------------------------------------------------------

/// The Server or Client Version message (2.2.1.2.1, 2.2.1.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// `MajorVersion`.
    pub major: u32,
    /// `MinorVersion`.
    pub minor: u32,
    /// `Capabilities`: [`CAPABILITY_DYNAMIC_DEVICES`].
    pub capabilities: u32,
}

/// `PNP_DEVICE_DESCRIPTION` (2.2.1.3.1.1). The two strings and the GUIDs are kept as the octets that
/// were sent; [`multisz_decode`] and [`DeviceDescription::description_text`] read them.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceDescription {
    /// `ClientDeviceID`: unique per device, chosen by the client.
    pub client_device_id: u32,
    /// `InterfaceGUIDArray`: GUIDs in the octet order of the wire (MS-DTYP 2.3.4).
    pub interface_guids: Vec<[u8; 16]>,
    /// `HardwareId`: a `multisz` string (UTF-16LE), or empty.
    pub hardware_id: Vec<u8>,
    /// `CompatibilityID`: a `multisz` string, or empty.
    pub compatibility_id: Vec<u8>,
    /// `DeviceDescription`: UTF-16LE, not NUL-terminated, or empty.
    pub device_description: Vec<u8>,
    /// `CustomFlag` ([`custom_flag`]).
    pub custom_flag: u32,
    /// `ContainerId`, when present (RDP 7.0 and later clients).
    pub container_id: Option<[u8; 16]>,
    /// `DeviceCaps` ([`devcaps`]), when present. Only written after a `ContainerId` (the text shows
    /// the optional fields in that order; whether one may appear without the other is unverified).
    pub device_caps: Option<u32>,
}

impl core::fmt::Debug for DeviceDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceDescription")
            .field("client_device_id", &self.client_device_id)
            .field("interfaces", &self.interface_guids.len())
            .field("custom_flag", &self.custom_flag)
            .field("container_id", &self.container_id.is_some())
            .field("device_caps", &self.device_caps)
            .finish_non_exhaustive()
    }
}

impl DeviceDescription {
    /// The `DeviceDescription` text.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an odd length or an unpaired surrogate.
    pub fn description_text(&self) -> Result<String, Error> {
        let b = &self.device_description;
        if b.len() % 2 != 0 {
            return Err(Error::Invalid("UTF-16 field of odd length"));
        }
        char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
            .collect::<Result<String, _>>()
            .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))
    }

    /// Smallest encoding: the ten fixed fields.
    const MIN_LEN: usize = 32;

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let mut body = Vec::new();
        p32(
            &mut body,
            len32(self.interface_guids.len() * 16, "interface GUIDs")?,
        );
        for g in &self.interface_guids {
            body.extend_from_slice(g);
        }
        counted(&mut body, &self.hardware_id, "HardwareId")?;
        counted(&mut body, &self.compatibility_id, "CompatibilityID")?;
        counted(&mut body, &self.device_description, "DeviceDescription")?;
        p32(&mut body, 4); // CustomFlagLength
        p32(&mut body, self.custom_flag);
        match (self.container_id, self.device_caps) {
            (Some(c), caps) => {
                p32(&mut body, 16);
                body.extend_from_slice(&c);
                if let Some(caps) = caps {
                    p32(&mut body, 4);
                    p32(&mut body, caps);
                }
            }
            (None, Some(_)) => return Err(Error::Invalid("DeviceCaps without a ContainerId")),
            (None, None) => {}
        }
        p32(v, self.client_device_id);
        p32(v, len32(body.len(), "device description")?);
        v.extend_from_slice(&body);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let client_device_id = r.u32()?;
        // `DataSize` is the size of what follows it (4.2: 0x56 for the 0x5E octets after the count).
        let size = r.u32()? as usize;
        let mut b = Reader::new(r.take(size)?);
        let guids = b.counted()?;
        if guids.len() % 16 != 0 {
            return Err(Error::Invalid("InterfaceGUIDArray length"));
        }
        let interface_guids = guids
            .chunks_exact(16)
            .map(|c| {
                let mut g = [0u8; 16];
                g.copy_from_slice(c);
                g
            })
            .collect();
        let hardware_id = b.counted()?.to_vec();
        let compatibility_id = b.counted()?.to_vec();
        let device_description = b.counted()?.to_vec();
        if b.u32()? != 4 {
            return Err(Error::Invalid("CustomFlagLength"));
        }
        let custom_flag = b.u32()?;
        let mut container_id = None;
        let mut device_caps = None;
        if b.remaining() > 0 {
            if b.u32()? != 16 {
                return Err(Error::Invalid("cbContainerId"));
            }
            container_id = Some(b.guid()?);
            if b.remaining() > 0 {
                if b.u32()? != 4 {
                    return Err(Error::Invalid("cbDeviceCaps"));
                }
                device_caps = Some(b.u32()?);
            }
        }
        b.finish()?;
        Ok(Self {
            client_device_id,
            interface_guids,
            hardware_id,
            compatibility_id,
            device_description,
            custom_flag,
            container_id,
            device_caps,
        })
    }
}

/// One message of the PNP Device Info sub-protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InfoPdu {
    /// Server Version (2.2.1.2.1) or Client Version (2.2.1.2.2): one layout and one `PacketId`,
    /// told apart by the direction.
    Version(Version),
    /// Authenticated Client (2.2.1.2.3), no payload.
    ServerLogon,
    /// Client Device Addition (2.2.1.3.1).
    RedirectDevices(Vec<DeviceDescription>),
    /// Client Device Removal (2.2.1.3.2).
    UnredirectDevice {
        /// `ClientDeviceID`.
        client_device_id: u32,
    },
}

impl InfoPdu {
    /// Encode the whole message, header included.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a length does not fit its field.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        let id = match self {
            Self::Version(v) => {
                p32(&mut body, v.major);
                p32(&mut body, v.minor);
                p32(&mut body, v.capabilities);
                packet_id::IRPDR_ID_VERSION
            }
            Self::ServerLogon => packet_id::IRPDR_ID_SERVER_LOGON,
            Self::RedirectDevices(list) => {
                p32(&mut body, len32(list.len(), "device count")?);
                for d in list {
                    d.encode_into(&mut body)?;
                }
                packet_id::IRPDR_ID_REDIRECT_DEVICES
            }
            Self::UnredirectDevice { client_device_id } => {
                p32(&mut body, *client_device_id);
                packet_id::IRPDR_ID_UNREDIRECT_DEVICE
            }
        };
        let mut v = Vec::with_capacity(8 + body.len());
        p32(&mut v, len32(8 + body.len(), "PDU")?);
        p32(&mut v, id);
        v.extend_from_slice(&body);
        Ok(v)
    }

    /// Decode one message. `Size` must equal the octets given (a dynamic channel message is whole).
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for a wrong `Size`, an unknown `PacketId`, a
    /// payload that is not exactly the layout, or a device count the octets cannot hold.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let size = r.u32()? as usize;
        let id = r.u32()?;
        if size != buf.len() {
            return Err(Error::Invalid("Size"));
        }
        let pdu = match id {
            packet_id::IRPDR_ID_VERSION => Self::Version(Version {
                major: r.u32()?,
                minor: r.u32()?,
                capabilities: r.u32()?,
            }),
            packet_id::IRPDR_ID_SERVER_LOGON => Self::ServerLogon,
            packet_id::IRPDR_ID_REDIRECT_DEVICES => {
                let n = r.u32()? as usize;
                if n > r.remaining() / DeviceDescription::MIN_LEN {
                    return Err(Error::Invalid("DeviceCount"));
                }
                let mut list = Vec::with_capacity(n);
                for _ in 0..n {
                    list.push(DeviceDescription::decode(&mut r)?);
                }
                Self::RedirectDevices(list)
            }
            packet_id::IRPDR_ID_UNREDIRECT_DEVICE => Self::UnredirectDevice {
                client_device_id: r.u32()?,
            },
            _ => return Err(Error::Invalid("PacketId")),
        };
        r.finish()?;
        Ok(pdu)
    }
}

// ---------------------------------------------------------------------------------------------
// PNP Device I/O sub-protocol.
// ---------------------------------------------------------------------------------------------

/// The largest `RequestId` (24 bits).
pub const MAX_REQUEST_ID: u32 = 0x00FF_FFFF;

/// The `CreateFile` Request (2.2.2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateFile {
    /// `DeviceId`: a `ClientDeviceID` of an announced device.
    pub device_id: u32,
    /// `dwDesiredAccess`.
    pub desired_access: u32,
    /// `dwShareMode`.
    pub share_mode: u32,
    /// `dwCreationDisposition`.
    pub creation_disposition: u32,
    /// `dwFlagsAndAttributes`.
    pub flags_and_attributes: u32,
}

/// The request-specific part of a [`ServerRequest`].
#[derive(Clone, PartialEq, Eq)]
pub enum ServerBody {
    /// Read Request (2.2.2.3.3).
    Read {
        /// `cbBytesToRead`.
        bytes_to_read: u32,
        /// `OffsetHigh` and `OffsetLow` as one value.
        offset: u64,
    },
    /// Write Request (2.2.2.3.5).
    Write {
        /// `OffsetHigh` and `OffsetLow` as one value.
        offset: u64,
        /// `Data` (its length is `cbWrite`).
        data: Vec<u8>,
    },
    /// `IOControl` Request (2.2.2.3.7).
    IoControl {
        /// `IoCode`.
        io_code: u32,
        /// `cbOut`: the output size the reply may hold.
        cb_out: u32,
        /// `DataIn` (its length is `cbIn`).
        data_in: Vec<u8>,
        /// `DataOut`: whatever followed `DataIn` (before the unused octet); normally empty.
        data_out: Vec<u8>,
    },
    /// `CreateFile` Request (2.2.2.3.1).
    CreateFile(CreateFile),
    /// Server Capabilities Request (2.2.2.2.1).
    Capabilities {
        /// `Version`.
        version: u16,
    },
    /// Specific `IoCancel` Request (2.2.2.3.9).
    IoCancel {
        /// `idToCancel`: a `RequestId` (24 bits).
        id_to_cancel: u32,
    },
}

impl core::fmt::Debug for ServerBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read {
                bytes_to_read,
                offset,
            } => f
                .debug_struct("Read")
                .field("bytes_to_read", bytes_to_read)
                .field("offset", offset)
                .finish(),
            Self::Write { offset, data } => f
                .debug_struct("Write")
                .field("offset", offset)
                .field("data_len", &data.len())
                .finish(),
            Self::IoControl {
                io_code,
                cb_out,
                data_in,
                data_out,
            } => f
                .debug_struct("IoControl")
                .field("io_code", io_code)
                .field("cb_out", cb_out)
                .field("data_in_len", &data_in.len())
                .field("data_out_len", &data_out.len())
                .finish(),
            Self::CreateFile(c) => f.debug_tuple("CreateFile").field(c).finish(),
            Self::Capabilities { version } => f
                .debug_struct("Capabilities")
                .field("version", version)
                .finish(),
            Self::IoCancel { id_to_cancel } => f
                .debug_struct("IoCancel")
                .field("id_to_cancel", id_to_cancel)
                .finish(),
        }
    }
}

/// A server-to-client message of the I/O sub-protocol: the `SERVER_IO_HEADER` (2.2.2.1.1) and a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRequest {
    /// `RequestId` (24 bits). A Specific `IoCancel` Request's own id is unused (the 4.4 dump has
    /// `0xFFFFFF`).
    pub request_id: u32,
    /// The request.
    pub body: ServerBody,
}

#[allow(clippy::cast_possible_truncation)] // the two halves of OffsetHigh and OffsetLow
fn split_offset(o: u64) -> (u32, u32) {
    ((o >> 32) as u32, o as u32)
}

impl ServerRequest {
    /// Encode the message. The unused octet that ends the Write and `IOControl` requests is 0.
    ///
    /// # Errors
    /// [`Error::TooLong`] for a `request_id` over 24 bits or a buffer that does not fit its length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.request_id > MAX_REQUEST_ID {
            return Err(Error::TooLong("RequestId"));
        }
        let mut v = Vec::new();
        p32(&mut v, self.request_id);
        match &self.body {
            ServerBody::Read {
                bytes_to_read,
                offset,
            } => {
                p32(&mut v, function_id::READ_REQUEST);
                p32(&mut v, *bytes_to_read);
                let (hi, lo) = split_offset(*offset);
                p32(&mut v, hi);
                p32(&mut v, lo);
            }
            ServerBody::Write { offset, data } => {
                p32(&mut v, function_id::WRITE_REQUEST);
                p32(&mut v, len32(data.len(), "write data")?);
                let (hi, lo) = split_offset(*offset);
                p32(&mut v, hi);
                p32(&mut v, lo);
                v.extend_from_slice(data);
                v.push(0);
            }
            ServerBody::IoControl {
                io_code,
                cb_out,
                data_in,
                data_out,
            } => {
                p32(&mut v, function_id::IOCONTROL_REQUEST);
                p32(&mut v, *io_code);
                p32(&mut v, len32(data_in.len(), "input data")?);
                p32(&mut v, *cb_out);
                v.extend_from_slice(data_in);
                v.extend_from_slice(data_out);
                v.push(0);
            }
            ServerBody::CreateFile(c) => {
                p32(&mut v, function_id::CREATE_FILE_REQUEST);
                p32(&mut v, c.device_id);
                p32(&mut v, c.desired_access);
                p32(&mut v, c.share_mode);
                p32(&mut v, c.creation_disposition);
                p32(&mut v, c.flags_and_attributes);
            }
            ServerBody::Capabilities { version } => {
                p32(&mut v, function_id::CAPABILITIES_REQUEST);
                v.extend_from_slice(&version.to_le_bytes());
            }
            ServerBody::IoCancel { id_to_cancel } => {
                if *id_to_cancel > MAX_REQUEST_ID {
                    return Err(Error::TooLong("idToCancel"));
                }
                p32(&mut v, function_id::SPECIFIC_IOCANCEL_REQUEST);
                p32(&mut v, id_to_cancel << 8);
            }
        }
        Ok(v)
    }

    /// Decode one request. The unused octet at the end of a Write or `IOControl` request is optional.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for a `FunctionId` the text does not list (the
    /// client MUST terminate the channel, 2.2.2.1.1) or octets that are not exactly the layout.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let request_id = r.u32()? & MAX_REQUEST_ID;
        let function = r.u32()?;
        let join = |hi: u32, lo: u32| (u64::from(hi) << 32) | u64::from(lo);
        let body = match function {
            function_id::READ_REQUEST => ServerBody::Read {
                bytes_to_read: r.u32()?,
                offset: {
                    let hi = r.u32()?;
                    join(hi, r.u32()?)
                },
            },
            function_id::WRITE_REQUEST => {
                let cb = r.u32()? as usize;
                let hi = r.u32()?;
                let offset = join(hi, r.u32()?);
                let data = r.take(cb)?.to_vec();
                if r.remaining() > 1 {
                    return Err(Error::Invalid("octets after the write data"));
                }
                r.take(r.remaining())?;
                ServerBody::Write { offset, data }
            }
            function_id::IOCONTROL_REQUEST => {
                let io_code = r.u32()?;
                let cb_in = r.u32()? as usize;
                let cb_out = r.u32()?;
                let data_in = r.take(cb_in)?.to_vec();
                // Everything but the unused octet is DataOut (3.2.5.2.2.7).
                let rest = r.remaining().saturating_sub(1);
                let data_out = r.take(rest)?.to_vec();
                r.take(r.remaining())?;
                ServerBody::IoControl {
                    io_code,
                    cb_out,
                    data_in,
                    data_out,
                }
            }
            function_id::CREATE_FILE_REQUEST => ServerBody::CreateFile(CreateFile {
                device_id: r.u32()?,
                desired_access: r.u32()?,
                share_mode: r.u32()?,
                creation_disposition: r.u32()?,
                flags_and_attributes: r.u32()?,
            }),
            function_id::CAPABILITIES_REQUEST => ServerBody::Capabilities { version: r.u16()? },
            function_id::SPECIFIC_IOCANCEL_REQUEST => ServerBody::IoCancel {
                id_to_cancel: r.u32()? >> 8,
            },
            _ => return Err(Error::Invalid("FunctionId")),
        };
        r.finish()?;
        Ok(Self { request_id, body })
    }
}

/// Which request a reply answers; fixes how its body is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    /// Client Capabilities Reply (2.2.2.2.2).
    Capabilities,
    /// `CreateFile` Reply (2.2.2.3.2).
    CreateFile,
    /// Read Reply (2.2.2.3.4).
    Read,
    /// Write Reply (2.2.2.3.6).
    Write,
    /// `IOControl` Reply (2.2.2.3.8).
    IoControl,
}

/// A client-to-server message of the I/O sub-protocol: the `CLIENT_IO_HEADER` (2.2.2.1.2) and a body.
#[derive(Clone, PartialEq, Eq)]
pub enum ClientMessage {
    /// Client Capabilities Reply.
    Capabilities {
        /// `RequestId` of the request.
        request_id: u32,
        /// `Version`.
        version: u16,
    },
    /// `CreateFile` Reply.
    CreateFile {
        /// `RequestId` of the request.
        request_id: u32,
        /// `Result`, an `HRESULT`.
        result: u32,
    },
    /// Read Reply.
    Read {
        /// `RequestId` of the request.
        request_id: u32,
        /// `Result`, an `HRESULT`.
        result: u32,
        /// `Data` (its length is `cbBytesRead`).
        data: Vec<u8>,
    },
    /// Write Reply.
    Write {
        /// `RequestId` of the request.
        request_id: u32,
        /// `Result`, an `HRESULT`.
        result: u32,
        /// `cbBytesWritten`.
        bytes_written: u32,
    },
    /// `IOControl` Reply.
    IoControl {
        /// `RequestId` of the request.
        request_id: u32,
        /// `Result`, an `HRESULT`.
        result: u32,
        /// `Data` (its length is `cbBytesReadReturned`).
        data: Vec<u8>,
    },
    /// Client Device Custom Event (2.2.2.3.10), `PacketType` 1 and an unused `RequestId`.
    CustomEvent {
        /// `CustomEventGUID`, in wire octet order.
        guid: [u8; 16],
        /// `Data` (its length is `cbData`).
        data: Vec<u8>,
    },
}

impl core::fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Capabilities {
                request_id,
                version,
            } => f
                .debug_struct("Capabilities")
                .field("request_id", request_id)
                .field("version", version)
                .finish(),
            Self::CreateFile { request_id, result } => f
                .debug_struct("CreateFile")
                .field("request_id", request_id)
                .field("result", result)
                .finish(),
            Self::Read {
                request_id,
                result,
                data,
            } => f
                .debug_struct("Read")
                .field("request_id", request_id)
                .field("result", result)
                .field("data_len", &data.len())
                .finish(),
            Self::Write {
                request_id,
                result,
                bytes_written,
            } => f
                .debug_struct("Write")
                .field("request_id", request_id)
                .field("result", result)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::IoControl {
                request_id,
                result,
                data,
            } => f
                .debug_struct("IoControl")
                .field("request_id", request_id)
                .field("result", result)
                .field("data_len", &data.len())
                .finish(),
            Self::CustomEvent { data, .. } => f
                .debug_struct("CustomEvent")
                .field("data_len", &data.len())
                .finish_non_exhaustive(),
        }
    }
}

impl ClientMessage {
    /// Encode the message. The unused octet that ends the Read, `IOControl` and Custom Event messages
    /// is 0.
    ///
    /// # Errors
    /// [`Error::TooLong`] for a `request_id` over 24 bits or data that does not fit its length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        let header = |v: &mut Vec<u8>, id: u32, packet_type: u32| -> Result<(), Error> {
            if id > MAX_REQUEST_ID {
                return Err(Error::TooLong("RequestId"));
            }
            p32(v, id | (packet_type << 24));
            Ok(())
        };
        match self {
            Self::Capabilities {
                request_id,
                version,
            } => {
                header(&mut v, *request_id, 0)?;
                v.extend_from_slice(&version.to_le_bytes());
            }
            Self::CreateFile { request_id, result } => {
                header(&mut v, *request_id, 0)?;
                p32(&mut v, *result);
            }
            Self::Read {
                request_id,
                result,
                data,
            }
            | Self::IoControl {
                request_id,
                result,
                data,
            } => {
                header(&mut v, *request_id, 0)?;
                p32(&mut v, *result);
                p32(&mut v, len32(data.len(), "reply data")?);
                v.extend_from_slice(data);
                v.push(0);
            }
            Self::Write {
                request_id,
                result,
                bytes_written,
            } => {
                header(&mut v, *request_id, 0)?;
                p32(&mut v, *result);
                p32(&mut v, *bytes_written);
            }
            Self::CustomEvent { guid, data } => {
                header(&mut v, 0, 1)?;
                v.extend_from_slice(guid);
                p32(&mut v, len32(data.len(), "event data")?);
                v.extend_from_slice(data);
                v.push(0);
            }
        }
        Ok(v)
    }

    /// Decode one message answering a request of `kind`; a message whose `PacketType` is 1 is a
    /// custom event whatever `kind` says. The unused octet at the end is optional.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for a `PacketType` other than 0 and 1 or octets
    /// that are not exactly the layout.
    pub fn decode(buf: &[u8], kind: ReplyKind) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let w = r.u32()?;
        let request_id = w & MAX_REQUEST_ID;
        let msg = match w >> 24 {
            1 => {
                let guid = r.guid()?;
                let cb = r.u32()? as usize;
                let data = r.take(cb)?.to_vec();
                Self::CustomEvent { guid, data }
            }
            0 => match kind {
                ReplyKind::Capabilities => Self::Capabilities {
                    request_id,
                    version: r.u16()?,
                },
                ReplyKind::CreateFile => Self::CreateFile {
                    request_id,
                    result: r.u32()?,
                },
                ReplyKind::Write => Self::Write {
                    request_id,
                    result: r.u32()?,
                    bytes_written: r.u32()?,
                },
                ReplyKind::Read | ReplyKind::IoControl => {
                    let result = r.u32()?;
                    let cb = r.u32()? as usize;
                    let data = r.take(cb)?.to_vec();
                    if kind == ReplyKind::Read {
                        Self::Read {
                            request_id,
                            result,
                            data,
                        }
                    } else {
                        Self::IoControl {
                            request_id,
                            result,
                            data,
                        }
                    }
                }
            },
            _ => return Err(Error::Invalid("PacketType")),
        };
        if r.remaining() > 1 {
            return Err(Error::Invalid("octets after the last field"));
        }
        Ok(msg)
    }
}

// ---------------------------------------------------------------------------------------------
// The backend.
// ---------------------------------------------------------------------------------------------

/// The answer of a backend call that may not finish at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply<T> {
    /// The call finished: its value or the `HRESULT` to answer with.
    Ready(Result<T, u32>),
    /// Not finished: the caller finishes it with [`PnpClient::complete`], or a Specific `IoCancel`
    /// Request or the closing of the channel ends it.
    Pending,
}

/// A redirected device on the caller's side. One backend serves one device; a call names the dynamic
/// channel (`channel_id`) of the file it belongs to, because a device can be opened more than once.
pub trait PnpBackend {
    /// A `CreateFile` Request arrived on `channel_id` for this device (3.2.5.2.2.1). The `Err` is the
    /// `HRESULT` of the `CreateFile` Reply.
    ///
    /// # Errors
    /// The `HRESULT` to answer with.
    fn create(&mut self, channel_id: u32, request: &CreateFile) -> Result<(), u32>;

    /// Read at most `max` octets at `offset` (3.2.5.2.2.3); a shorter result is allowed.
    fn read(&mut self, channel_id: u32, request_id: u32, max: usize, offset: u64)
    -> Reply<Vec<u8>>;

    /// Write `data` at `offset` (3.2.5.2.2.5); the value is the number of octets written.
    ///
    /// # Errors
    /// The `HRESULT` to answer with.
    fn write(
        &mut self,
        channel_id: u32,
        request_id: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<u32, u32>;

    /// Perform an `IOControl` (3.2.5.2.2.7); the answer may hold at most `max_output` octets.
    fn io_control(
        &mut self,
        channel_id: u32,
        request_id: u32,
        io_code: u32,
        input: &[u8],
        max_output: usize,
    ) -> Reply<Vec<u8>>;

    /// Cancel the pending request `request_id` (3.2.5.2.2.9). The reply is sent by the client.
    fn cancel(&mut self, channel_id: u32, request_id: u32) {
        let _ = (channel_id, request_id);
    }

    /// The file's channel closed: release it and cancel what was pending.
    fn close(&mut self, channel_id: u32) {
        let _ = channel_id;
    }
}

/// A device the caller redirects: its description and its custom events' version needs nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDevice {
    /// What the Client Device Addition carries.
    pub description: DeviceDescription,
}

/// Bounds and version of a [`PnpClient`] (this crate's: the text states none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PnpLimits {
    /// Most devices registered at once.
    pub max_devices: usize,
    /// Most I/O channels open at once.
    pub max_channels: usize,
    /// Most requests pending per channel.
    pub max_pending: usize,
    /// Largest read served and largest output returned, in octets; a bigger read is served as a
    /// partial read.
    pub max_io: usize,
    /// Most events kept; the oldest is dropped beyond it.
    pub max_events: usize,
    /// The version sent in the Client Version message.
    pub version: (u32, u32),
    /// The highest I/O sub-protocol version offered ([`IO_VERSION_4`] or [`IO_VERSION_6`]); the reply
    /// carries the lower of this and the server's.
    pub io_version: u16,
}

impl Default for PnpLimits {
    fn default() -> Self {
        Self {
            max_devices: 64,
            max_channels: 64,
            max_pending: 16,
            max_io: 1 << 20,
            max_events: 256,
            version: (1, 6),
            io_version: IO_VERSION_6,
        }
    }
}

/// What the driver reports; take them with [`PnpClient::take_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The Server Version arrived and the Client Version was sent.
    VersionExchanged {
        /// The server's version.
        server: Version,
    },
    /// The Authenticated Client message arrived.
    Authenticated,
    /// A Client Device Addition holding `count` devices was queued or sent.
    DevicesAnnounced {
        /// The number of devices.
        count: usize,
    },
    /// A Client Device Removal was queued.
    DeviceRemoved {
        /// `ClientDeviceID`.
        client_device_id: u32,
    },
    /// An I/O channel finished the capabilities exchange.
    IoChannelReady {
        /// The dynamic channel id.
        channel_id: u32,
        /// The version both ends use.
        version: u16,
    },
    /// A `CreateFile` was served.
    FileCreated {
        /// The dynamic channel id.
        channel_id: u32,
        /// The device.
        device_id: u32,
        /// Whether the backend accepted it.
        ok: bool,
    },
    /// A channel (`None`: the control channel) broke the protocol and will be closed.
    ProtocolError {
        /// The dynamic channel id.
        channel_id: Option<u32>,
        /// What was wrong.
        reason: &'static str,
    },
}

// ---------------------------------------------------------------------------------------------
// The driver.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Read,
    IoControl,
}

struct DeviceEntry {
    description: DeviceDescription,
    backend: Box<dyn PnpBackend>,
    announced: bool,
}

#[derive(Default)]
struct IoChannel {
    version: Option<u16>,
    custom_events: bool,
    created: Option<u32>,
    pending: BTreeMap<u32, (PendingKind, usize)>,
    outgoing: VecDeque<Vec<u8>>,
    failed: bool,
}

struct Driver {
    limits: PnpLimits,
    devices: BTreeMap<u32, DeviceEntry>,
    info_channel: Option<u32>,
    server: Option<Version>,
    authenticated: bool,
    info_failed: bool,
    info_out: VecDeque<Vec<u8>>,
    channels: BTreeMap<u32, IoChannel>,
    events: VecDeque<Event>,
}

impl Driver {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn info_fail(&mut self, reason: &'static str) -> Vec<Vec<u8>> {
        self.info_failed = true;
        self.event(Event::ProtocolError {
            channel_id: None,
            reason,
        });
        Vec::new()
    }

    fn announce_pending(&mut self) -> Option<Vec<u8>> {
        let list: Vec<DeviceDescription> = self
            .devices
            .values_mut()
            .filter(|d| !d.announced)
            .map(|d| {
                d.announced = true;
                d.description.clone()
            })
            .collect();
        if list.is_empty() {
            return None;
        }
        let count = list.len();
        let bytes = InfoPdu::RedirectDevices(list).encode().ok()?;
        self.event(Event::DevicesAnnounced { count });
        Some(bytes)
    }

    fn info_message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        match InfoPdu::decode(data) {
            Err(_) => self.info_fail("malformed message"),
            Ok(InfoPdu::Version(v)) => {
                if self.server.is_some() {
                    return self.info_fail("repeated Server Version");
                }
                self.server = Some(v);
                self.event(Event::VersionExchanged { server: v });
                InfoPdu::Version(Version {
                    major: self.limits.version.0,
                    minor: self.limits.version.1,
                    capabilities: CAPABILITY_DYNAMIC_DEVICES,
                })
                .encode()
                .into_iter()
                .collect()
            }
            Ok(InfoPdu::ServerLogon) => {
                // The Server Version MUST be the first message the client receives (3.2.5.1.1.1).
                if self.server.is_none() {
                    return self.info_fail("Authenticated Client before Server Version");
                }
                if self.authenticated {
                    return self.info_fail("repeated Authenticated Client");
                }
                self.authenticated = true;
                self.event(Event::Authenticated);
                self.announce_pending().into_iter().collect()
            }
            // Client-to-server messages cannot arrive from the server.
            Ok(_) => self.info_fail("client message from the server"),
        }
    }

    fn io_fail(&mut self, channel_id: u32, reason: &'static str) -> Vec<Vec<u8>> {
        if let Some(c) = self.channels.get_mut(&channel_id) {
            c.failed = true;
        }
        self.event(Event::ProtocolError {
            channel_id: Some(channel_id),
            reason,
        });
        Vec::new()
    }

    fn io_message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(req) = ServerRequest::decode(data) else {
            return self.io_fail(channel_id, "malformed request");
        };
        let id = req.request_id;
        let reply = |m: ClientMessage| m.encode().ok().into_iter().collect::<Vec<_>>();
        let (version, created, dup) = match self.channels.get(&channel_id) {
            Some(c) => (c.version, c.created, c.pending.contains_key(&id)),
            None => return Vec::new(),
        };
        if dup {
            return self.io_fail(channel_id, "duplicate RequestId");
        }
        match req.body {
            ServerBody::Capabilities { version: sv } => {
                if version.is_some() {
                    return self.io_fail(channel_id, "repeated capabilities request");
                }
                let ours = sv.min(self.limits.io_version);
                if let Some(c) = self.channels.get_mut(&channel_id) {
                    c.version = Some(ours);
                    // Custom events need version 6 or later on both sides (2.2.2.3.10).
                    c.custom_events = sv >= IO_VERSION_6 && self.limits.io_version >= IO_VERSION_6;
                }
                self.event(Event::IoChannelReady {
                    channel_id,
                    version: ours,
                });
                reply(ClientMessage::Capabilities {
                    request_id: id,
                    version: ours,
                })
            }
            _ if version.is_none() => {
                self.io_fail(channel_id, "request before the capabilities exchange")
            }
            ServerBody::CreateFile(cf) => {
                if created.is_some() {
                    return self.io_fail(channel_id, "second CreateFile on a channel");
                }
                let result = match self.devices.get_mut(&cf.device_id) {
                    None => hresult::FILE_NOT_FOUND,
                    Some(d) => match d.backend.create(channel_id, &cf) {
                        Ok(()) => {
                            if let Some(c) = self.channels.get_mut(&channel_id) {
                                c.created = Some(cf.device_id);
                            }
                            hresult::S_OK
                        }
                        Err(h) => h,
                    },
                };
                self.event(Event::FileCreated {
                    channel_id,
                    device_id: cf.device_id,
                    ok: result == hresult::S_OK,
                });
                reply(ClientMessage::CreateFile {
                    request_id: id,
                    result,
                })
            }
            // Everything else needs the CreateFile exchange first (3.2.5.2.2.3, .5, .7, .9).
            _ if created.is_none() => self.io_fail(channel_id, "request before CreateFile"),
            body => self.io_request(channel_id, created.unwrap_or(0), id, body),
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per request of 3.2.5.2.2
    fn io_request(
        &mut self,
        channel_id: u32,
        device: u32,
        id: u32,
        body: ServerBody,
    ) -> Vec<Vec<u8>> {
        let limits = self.limits;
        let Some(dev) = self.devices.get_mut(&device) else {
            // The device was removed after the file was created.
            return self.io_fail(channel_id, "device removed");
        };
        let Some(chan) = self.channels.get_mut(&channel_id) else {
            return Vec::new();
        };
        let one = |m: ClientMessage| m.encode().ok().into_iter().collect::<Vec<_>>();
        match body {
            ServerBody::Read {
                bytes_to_read,
                offset,
            } => {
                let max = (bytes_to_read as usize).min(limits.max_io);
                match dev.backend.read(channel_id, id, max, offset) {
                    Reply::Ready(Ok(d)) if d.len() <= max => one(ClientMessage::Read {
                        request_id: id,
                        result: hresult::S_OK,
                        data: d,
                    }),
                    Reply::Ready(Ok(_)) => one(ClientMessage::Read {
                        request_id: id,
                        result: hresult::E_FAIL,
                        data: Vec::new(),
                    }),
                    Reply::Ready(Err(h)) => one(ClientMessage::Read {
                        request_id: id,
                        result: h,
                        data: Vec::new(),
                    }),
                    Reply::Pending => {
                        hold(chan, dev, channel_id, id, PendingKind::Read, max, &limits)
                    }
                }
            }
            ServerBody::Write { offset, data } => {
                let (result, n) = if data.len() > limits.max_io {
                    (hresult::E_INVALIDARG, 0)
                } else {
                    match dev.backend.write(channel_id, id, offset, &data) {
                        Ok(n) if n as usize <= data.len() => (hresult::S_OK, n),
                        Ok(_) => (hresult::E_FAIL, 0),
                        Err(h) => (h, 0),
                    }
                };
                one(ClientMessage::Write {
                    request_id: id,
                    result,
                    bytes_written: n,
                })
            }
            ServerBody::IoControl {
                io_code,
                cb_out,
                data_in,
                data_out,
            } => {
                // A DataOut that is there but not `cbOut` long is completed with
                // ERROR_INSUFFICIENT_BUFFER (3.2.5.2.2.7).
                if !data_out.is_empty() && data_out.len() != cb_out as usize {
                    return one(ClientMessage::IoControl {
                        request_id: id,
                        result: hresult::INSUFFICIENT_BUFFER,
                        data: Vec::new(),
                    });
                }
                let max = (cb_out as usize).min(limits.max_io);
                match dev
                    .backend
                    .io_control(channel_id, id, io_code, &data_in, max)
                {
                    Reply::Ready(Ok(d)) if d.len() <= max => one(ClientMessage::IoControl {
                        request_id: id,
                        result: hresult::S_OK,
                        data: d,
                    }),
                    Reply::Ready(Ok(_)) => one(ClientMessage::IoControl {
                        request_id: id,
                        result: hresult::E_FAIL,
                        data: Vec::new(),
                    }),
                    Reply::Ready(Err(h)) => one(ClientMessage::IoControl {
                        request_id: id,
                        result: h,
                        data: Vec::new(),
                    }),
                    Reply::Pending => hold(
                        chan,
                        dev,
                        channel_id,
                        id,
                        PendingKind::IoControl,
                        max,
                        &limits,
                    ),
                }
            }
            ServerBody::IoCancel { id_to_cancel } => {
                // With nothing pending for that id the request is ignored (3.2.5.2.2.9); otherwise the
                // reply for it is still sent.
                match chan.pending.remove(&id_to_cancel) {
                    None => Vec::new(),
                    Some((kind, _)) => {
                        dev.backend.cancel(channel_id, id_to_cancel);
                        let m = match kind {
                            PendingKind::Read => ClientMessage::Read {
                                request_id: id_to_cancel,
                                result: hresult::OPERATION_ABORTED,
                                data: Vec::new(),
                            },
                            PendingKind::IoControl => ClientMessage::IoControl {
                                request_id: id_to_cancel,
                                result: hresult::OPERATION_ABORTED,
                                data: Vec::new(),
                            },
                        };
                        one(m)
                    }
                }
            }
            // Handled before this point.
            ServerBody::CreateFile(_) | ServerBody::Capabilities { .. } => Vec::new(),
        }
    }
}

fn hold(
    chan: &mut IoChannel,
    dev: &mut DeviceEntry,
    channel_id: u32,
    id: u32,
    kind: PendingKind,
    max: usize,
    limits: &PnpLimits,
) -> Vec<Vec<u8>> {
    if chan.pending.len() >= limits.max_pending {
        dev.backend.cancel(channel_id, id);
        let m = match kind {
            PendingKind::Read => ClientMessage::Read {
                request_id: id,
                result: hresult::E_FAIL,
                data: Vec::new(),
            },
            PendingKind::IoControl => ClientMessage::IoControl {
                request_id: id,
                result: hresult::E_FAIL,
                data: Vec::new(),
            },
        };
        return m.encode().ok().into_iter().collect();
    }
    chan.pending.insert(id, (kind, max));
    Vec::new()
}

/// The Plug and Play device redirection client. Clones share one driver. It is single-threaded
/// (`Rc`); a method that would need the driver while a [`PnpBackend`] call has it borrowed returns
/// its default or an error instead of panicking.
#[derive(Clone)]
pub struct PnpClient {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for PnpClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("PnpClient")
                .field("devices", &d.devices.len())
                .field("channels", &d.channels.len())
                .field("authenticated", &d.authenticated)
                .finish(),
            Err(_) => f.write_str("PnpClient { busy }"),
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Info,
    Io,
}

struct Handler {
    inner: Rc<RefCell<Driver>>,
    role: Role,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return false;
        };
        match self.role {
            // One active instance of the control channel (2.1).
            Role::Info => {
                if d.info_channel.is_some() {
                    return false;
                }
                d.info_channel = Some(channel_id);
                d.server = None;
                d.authenticated = false;
                d.info_failed = false;
                true
            }
            Role::Io => {
                if d.channels.len() >= d.limits.max_channels || d.channels.contains_key(&channel_id)
                {
                    return false;
                }
                d.channels.insert(channel_id, IoChannel::default());
                true
            }
        }
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Info => d.info_message(data),
            Role::Io => d.io_message(channel_id, data),
        }
    }

    fn closed(&mut self, channel_id: u32) {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return;
        };
        match self.role {
            Role::Info => {
                d.info_channel = None;
                d.server = None;
                d.authenticated = false;
                d.info_failed = false;
                // The devices go out again on the next connection after its Authenticated Client.
                for dev in d.devices.values_mut() {
                    dev.announced = false;
                }
                d.info_out.clear();
            }
            Role::Io => {
                if let Some(c) = d.channels.remove(&channel_id) {
                    if let Some(dev) = c.created.and_then(|id| d.devices.get_mut(&id)) {
                        dev.backend.close(channel_id);
                    }
                }
            }
        }
    }

    fn close_requested(&mut self, channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|d| match self.role {
            Role::Info => d.info_failed,
            Role::Io => d.channels.get(&channel_id).is_some_and(|c| c.failed),
        })
    }
}

impl PnpClient {
    /// A client with the default limits and no device.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(PnpLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(limits: PnpLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                devices: BTreeMap::new(),
                info_channel: None,
                server: None,
                authenticated: false,
                info_failed: false,
                info_out: VecDeque::new(),
                channels: BTreeMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler to register under [`INFO_CHANNEL_NAME`].
    #[must_use]
    pub fn info_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Info,
        })
    }

    /// The handler to register under [`IO_CHANNEL_NAME`]; it serves every channel of that name.
    #[must_use]
    pub fn io_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Io,
        })
    }

    /// Add a device to redirect. After the Authenticated Client message the Client Device Addition
    /// waits in [`Self::take_info_outgoing`]; before it, the device goes out with the others once
    /// that message arrives.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a duplicate `ClientDeviceID` or a description that cannot be encoded
    /// or whose text fields are not valid, [`Error::TooLong`] beyond [`PnpLimits::max_devices`], and
    /// [`Error::Invalid`] when the driver is busy.
    pub fn add_device(&self, device: PnpDevice, backend: Box<dyn PnpBackend>) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let id = device.description.client_device_id;
        if d.devices.contains_key(&id) {
            return Err(Error::Invalid("duplicate ClientDeviceID"));
        }
        if d.devices.len() >= d.limits.max_devices {
            return Err(Error::TooLong("device list"));
        }
        // Refuse a description that cannot go on the wire.
        device.description.description_text()?;
        multisz_decode(&device.description.hardware_id)?;
        multisz_decode(&device.description.compatibility_id)?;
        InfoPdu::RedirectDevices(alloc::vec![device.description.clone()]).encode()?;
        d.devices.insert(
            id,
            DeviceEntry {
                description: device.description,
                backend,
                announced: false,
            },
        );
        if d.authenticated {
            if let Some(m) = d.announce_pending() {
                d.info_out.push_back(m);
            }
        }
        Ok(())
    }

    /// Stop redirecting a device. If it was announced, the Client Device Removal waits in
    /// [`Self::take_info_outgoing`] (3.2.5.1.2.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown device or when the driver is busy.
    pub fn remove_device(&self, client_device_id: u32) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let dev = d
            .devices
            .remove(&client_device_id)
            .ok_or(Error::Invalid("unknown device"))?;
        // Close the files that were open on it.
        let open: Vec<u32> = d
            .channels
            .iter()
            .filter(|(_, c)| c.created == Some(client_device_id))
            .map(|(&ch, _)| ch)
            .collect();
        let mut backend = dev.backend;
        for ch in open {
            backend.close(ch);
            if let Some(c) = d.channels.get_mut(&ch) {
                c.failed = true;
                c.pending.clear();
            }
        }
        if dev.announced {
            if let Ok(m) = (InfoPdu::UnredirectDevice { client_device_id }).encode() {
                d.info_out.push_back(m);
            }
            d.event(Event::DeviceRemoved { client_device_id });
        }
        Ok(())
    }

    /// The dynamic channel id of the open control channel.
    #[must_use]
    pub fn info_channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok().and_then(|d| d.info_channel)
    }

    /// Whether the Authenticated Client message arrived on the current control channel.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.authenticated)
    }

    /// Messages to send on the control channel unprompted (devices added or removed later).
    #[must_use]
    pub fn take_info_outgoing(&self) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.info_out.drain(..).collect())
            .unwrap_or_default()
    }

    /// Messages to send on I/O channel `channel_id` unprompted (finished pending requests, custom
    /// events).
    #[must_use]
    pub fn take_outgoing(&self, channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .ok()
            .and_then(|mut d| {
                d.channels
                    .get_mut(&channel_id)
                    .map(|c| c.outgoing.drain(..).collect())
            })
            .unwrap_or_default()
    }

    /// Finish the pending read or `IOControl` `request_id` on `channel_id` (3.2.5.2.2.4, 3.2.5.2.2.8).
    /// The reply waits in [`Self::take_outgoing`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when no such request is pending (finished, cancelled or never held) or the
    /// driver is busy; [`Error::TooLong`] when the data is longer than the request allowed (the
    /// request stays pending).
    pub fn complete(
        &self,
        channel_id: u32,
        request_id: u32,
        result: Result<Vec<u8>, u32>,
    ) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let c = d
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        let &(kind, max) = c
            .pending
            .get(&request_id)
            .ok_or(Error::Invalid("no such pending request"))?;
        if matches!(&result, Ok(v) if v.len() > max) {
            return Err(Error::TooLong("completion data"));
        }
        c.pending.remove(&request_id);
        let (result, data) = match result {
            Ok(v) => (hresult::S_OK, v),
            Err(h) => (h, Vec::new()),
        };
        let m = match kind {
            PendingKind::Read => ClientMessage::Read {
                request_id,
                result,
                data,
            },
            PendingKind::IoControl => ClientMessage::IoControl {
                request_id,
                result,
                data,
            },
        };
        c.outgoing.push_back(m.encode()?);
        Ok(())
    }

    /// Queue a Client Device Custom Event on `channel_id` (3.2.5.2.2.10). It needs version 6 or later
    /// on both ends of that channel.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown channel, a version below 6 or a busy driver;
    /// [`Error::TooLong`] when the data does not fit its length field.
    pub fn send_custom_event(
        &self,
        channel_id: u32,
        guid: [u8; 16],
        data: Vec<u8>,
    ) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let c = d
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        if !c.custom_events {
            return Err(Error::Invalid("custom events need version 6 on both ends"));
        }
        c.outgoing
            .push_back(ClientMessage::CustomEvent { guid, data }.encode()?);
        Ok(())
    }

    /// The events since the last call.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }
}

impl Default for PnpClient {
    fn default() -> Self {
        Self::new()
    }
}
