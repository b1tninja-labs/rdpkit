//! XPS print virtual channel extension (MS-RDPEXPS): the PDUs of the Printer Ticket and Printer
//! Driver interfaces, and a sans-I/O client driver over [`crate::dvc_manager`] that answers the
//! server's printer driver calls through a caller-supplied [`XpsBackend`]. The crate runs no print
//! driver and renders nothing: the XML documents and `DEVMODE` blobs are opaque octets (2.2.5 and the
//! payload remarks of 2.2.3 and 2.2.4).
//!
//! MS-RDPEXPS uses two dynamic channels (2.1): `TSVCTKT` ([`TICKET_CHANNEL_NAME`]) for the Printer
//! Ticket interface and `XPSRD` ([`DRIVER_CHANNEL_NAME`]) for the Printer Driver interface. Every
//! packet has the `SHARED_MSG_HEADER` of 2.2.1: `InterfaceId` and `MessageId`, and in a request a
//! `FunctionId`; a response has no `FunctionId`. The printer redirected this way is the one announced
//! on the `RDPDR` channel with `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT` and put in XPS mode with the
//! Server Printer Set XPS Mode PDU ([`crate::rdpepc`], [`crate::rdpdr::PrnUsingXps`]); its `DeviceId`
//! is the `ClientPrinterId` here.
//!
//! # PDUs
//!
//! * [`Request`]: every message the server sends on either interface (2.2.3.1.1 to 2.2.3.2.11,
//!   2.2.4.1.1 to 2.2.4.3.2.7, the interface query and release of 2.2.2), the two callback requests the
//!   client sends (2.2.4.3.1.3, 2.2.4.3.2.3), with [`Request::encode`] and [`Request::decode`]. A
//!   function id means something only within its interface, so decoding takes the [`Interface`].
//! * [`Response`]: the client's responses (2.2.3.1.2 to 2.2.3.2.12, 2.2.4.1.2 to 2.2.4.3.2.8, 2.2.2.1.2),
//!   with [`Response::encode`] and [`Response::decode`]; a response's body depends on the request it
//!   answers, so decoding takes a [`ResponseKind`]. The header-only response is [`Response::Unsupported`]
//!   (3.1.5.1: the reply to a `FunctionId` the receiver does not know).
//! * [`CallbackAck`]: the server's acknowledgement of a client callback request.
//! * `XML_DOCUMENT`, `TSDEVICE_CAPABILITIES` and `TSPRINTER_PROPERTY` (2.2.5 to 2.2.7) are read inside
//!   the messages that hold them. A `numBytes2` that differs from `numBytes`, or a property whose
//!   `cbPropertyValue` does not match its `PropertyType`, is an error.
//!
//! All integers are little-endian. The annotated sequences of section 4 are the test vectors.
//!
//! # The driver
//!
//! [`XpsClient`] follows 3.1.5 and 3.2.5. Register [`XpsClient::ticket_handler`] under
//! [`TICKET_CHANNEL_NAME`] and [`XpsClient::driver_handler`] under [`DRIVER_CHANNEL_NAME`]; tell it which
//! printers exist with [`XpsClient::add_printer`]. It enforces what the text makes the receiver's job:
//!
//! * an `InterfaceId` that was never issued, or was released, drops the channel; a `FunctionId` the
//!   interface does not list is answered with the header-only failure response; a payload that does not
//!   parse drops the channel (3.1.5.1);
//! * on the driver channel the first message is Initialize Printer (2.2.4.1.1), which binds the channel
//!   to a printer; on the ticket channel Bind Printer does (3.2.5.2.1.3), and the calls that need a
//!   printer are refused with the header-only failure before it;
//! * an interface query from the server is answered with the failure form of the response (3.1.5.2.1.2);
//! * the callback interface ids of the asynchronous property dialogs are remembered until the client's
//!   callback request has been acknowledged, then released with an Interface Release (the 4 sequences);
//! * the sizes the text bounds (`cbOutputBufferSize` against `cbProvided`, the output of a device
//!   capability against `InputBufferSize`, a callback devmode against `OutputDevModeSize`) are checked
//!   on what the backend returns.
//!
//! A [`DvcHandler`] cannot return an error, so a failure is an [`Event`]. Messages that must go out
//! unprompted wait in [`XpsClient::take_outgoing`]. Every size is bounded by [`XpsLimits`].
//!
//! See `docs/notes/rdpexps.md` for what was read and what is this crate's choice.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// The Printer Ticket channel (2.1).
pub const TICKET_CHANNEL_NAME: &[u8] = b"TSVCTKT";
/// The Printer Driver channel (2.1).
pub const DRIVER_CHANNEL_NAME: &[u8] = b"XPSRD";

/// `FunctionId` values (2.2.1).
#[allow(missing_docs)]
pub mod function_id {
    pub const RIMCALL_RELEASE: u32 = 0x0000_0001;
    pub const RIMCALL_QUERYINTERFACE: u32 = 0x0000_0002;
    // Printer Ticket interface.
    pub const GET_SUPPORTED_VERSIONS_REQ: u32 = 0x0000_0100;
    pub const BIND_PRINTER_REQ: u32 = 0x0000_0101;
    pub const QUERY_DEV_NS_REQ: u32 = 0x0000_0102;
    pub const PRINT_TKT_TO_DEVMODE_REQ: u32 = 0x0000_0103;
    pub const DEVMODE_TO_PRINT_TKT_REQ: u32 = 0x0000_0104;
    pub const PRINT_CAPS_REQ: u32 = 0x0000_0105;
    pub const PRINT_CAPS_FROM_PRINT_TKT_REQ: u32 = 0x0000_0106;
    pub const VALIDATE_PRINT_TKT_REQ: u32 = 0x0000_0107;
    // Printer Driver interface.
    pub const INIT_PRINTER_REQ: u32 = 0x0000_0100;
    pub const GET_ALL_DEV_CAPS_REQ: u32 = 0x0000_0101;
    pub const CONVERT_DEVMODE_REQ: u32 = 0x0000_0102;
    pub const GET_DEVICE_CAP_REQ: u32 = 0x0000_0104;
    pub const DOC_PROPERTIES_REQ: u32 = 0x0000_0105;
    pub const ASYNC_DOC_PROPS_REQ: u32 = 0x0000_0106;
    pub const ASYNC_PRINTER_PROPS_REQ: u32 = 0x0000_0107;
    pub const CANCEL_ASYNC_DOC_PROPS_REQ: u32 = 0x0000_0109;
    pub const CANCEL_ASYNC_PRINTER_PROPS_REQ: u32 = 0x0000_010A;
    pub const MOVE_DOC_PROPERTIES_REQ: u32 = 0x0000_010B;
    pub const MXDC_GETPDEV_ADJUSTMENT_REQ: u32 = 0x0000_010C;
    // The two callback interfaces.
    pub const PRINTER_PROPS_CALLBACK_REQ: u32 = 0x0000_0100;
    pub const DOC_PROPS_CALLBACK_REQ: u32 = 0x0000_0100;
}

/// `HRESULTs` this module answers with (MS-ERREF 2.1.1).
#[allow(missing_docs)]
pub mod hresult {
    pub const S_OK: u32 = 0;
    pub const E_FAIL: u32 = 0x8000_4005;
    pub const E_INVALIDARG: u32 = 0x8007_0057;
}

/// Which interface a message belongs to: the `FunctionId` values are valid only within it (3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    /// The Printer Ticket interface (`TSVCTKT`, `InterfaceId` 0).
    PrinterTicket,
    /// The Printer Driver interface (`XPSRD`, `InterfaceId` 0).
    PrinterDriver,
    /// The callback interface of an asynchronous printer properties dialog (2.2.4.3.1.1).
    PrinterPropsCallback,
    /// The callback interface of an asynchronous document properties dialog (2.2.4.3.2.1).
    DocPropsCallback,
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

    /// `cb` then that many octets.
    fn counted(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    /// An `XML_DOCUMENT` (2.2.5): `cbXMLSize` is the length; a NUL is not looked for.
    fn xml(&mut self) -> Result<Vec<u8>, Error> {
        self.counted()
    }

    fn finish(&self) -> Result<(), Error> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Invalid("octets after the last field"))
        }
    }

    /// A null-terminated UTF-16LE string, up to and including the NUL unit.
    fn utf16z(&mut self) -> Result<String, Error> {
        let start = self.at;
        loop {
            let u = self.u16()?;
            if u == 0 {
                break;
            }
        }
        let b = &self.buf[start..self.at - 2];
        char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
            .collect::<Result<String, _>>()
            .map_err(|_| Error::Invalid("unpaired UTF-16 surrogate"))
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

fn utf16z(v: &mut Vec<u8>, s: &str) -> Result<(), Error> {
    if s.contains('\0') {
        return Err(Error::Invalid("string holds NUL"));
    }
    for u in s.encode_utf16().chain(Some(0)) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Embedded structures.
// ---------------------------------------------------------------------------------------------

/// `TSDEVICE_CAPABILITIES` (2.2.6).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCapabilities {
    /// `ReturnValue`: the return code of the driver call.
    pub return_value: u32,
    /// `ErrorCode`: a Win32 error code.
    pub error_code: u32,
    /// `Data` (`numBytes` octets, at most 65535).
    pub data: Vec<u8>,
}

impl core::fmt::Debug for DeviceCapabilities {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceCapabilities")
            .field("return_value", &self.return_value)
            .field("error_code", &self.error_code)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl DeviceCapabilities {
    /// Smallest encoding.
    const MIN_LEN: usize = 12;

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let n =
            u16::try_from(self.data.len()).map_err(|_| Error::TooLong("device capability data"))?;
        p32(v, self.return_value);
        p32(v, self.error_code);
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(&self.data);
        v.extend_from_slice(&n.to_le_bytes());
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let return_value = r.u32()?;
        let error_code = r.u32()?;
        let n = r.u16()?;
        let data = r.take(usize::from(n))?.to_vec();
        if r.u16()? != n {
            return Err(Error::Invalid("numBytes2"));
        }
        Ok(Self {
            return_value,
            error_code,
            data,
        })
    }
}

/// `PropertyType` values of a [`PrinterProperty`] (2.2.7).
#[allow(missing_docs)]
pub mod property_type {
    pub const INT32: u32 = 2;
    pub const INT64: u32 = 3;
    pub const INT8: u32 = 4;
    pub const BUFFER: u32 = 0x0A;
}

/// `TSPRINTER_PROPERTY` (2.2.7).
#[derive(Clone, PartialEq, Eq)]
pub struct PrinterProperty {
    /// `PropertyType` ([`property_type`]).
    pub property_type: u32,
    /// `pPropertyName`: UTF-16LE, not NUL-terminated.
    pub name: Vec<u8>,
    /// `pPropertyValue`: 4, 8 or 1 octets for the integer types, any length for a buffer.
    pub value: Vec<u8>,
}

impl core::fmt::Debug for PrinterProperty {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrinterProperty")
            .field("property_type", &self.property_type)
            .field("name_len", &self.name.len())
            .field("value_len", &self.value.len())
            .finish()
    }
}

impl PrinterProperty {
    /// Smallest encoding.
    const MIN_LEN: usize = 16;

    fn check(&self) -> Result<(), Error> {
        let want = match self.property_type {
            property_type::INT32 => Some(4),
            property_type::INT64 => Some(8),
            property_type::INT8 => Some(1),
            property_type::BUFFER => None,
            _ => return Err(Error::Invalid("PropertyType")),
        };
        if want.is_some_and(|n| n != self.value.len()) {
            return Err(Error::Invalid("cbPropertyValue"));
        }
        Ok(())
    }

    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        self.check()?;
        p32(v, self.property_type);
        counted(v, &self.name, "property name")?;
        counted(v, &self.value, "property value")
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let p = Self {
            property_type: r.u32()?,
            name: r.counted()?,
            value: r.counted()?,
        };
        p.check()?;
        Ok(p)
    }
}

fn props_encode(v: &mut Vec<u8>, props: &[PrinterProperty]) -> Result<(), Error> {
    p32(v, len32(props.len(), "property count")?);
    for p in props {
        p.encode_into(v)?;
    }
    Ok(())
}

fn props_decode(r: &mut Reader<'_>, reserve: usize) -> Result<Vec<PrinterProperty>, Error> {
    let n = r.u32()? as usize;
    if n > r.remaining().saturating_sub(reserve) / PrinterProperty::MIN_LEN {
        return Err(Error::Invalid("property count"));
    }
    (0..n).map(|_| PrinterProperty::decode(r)).collect()
}

// ---------------------------------------------------------------------------------------------
// Requests.
// ---------------------------------------------------------------------------------------------

/// The `Flags` value of an Async Printer Properties Request: query with administrative privilege
/// (2.2.4.3.1.1).
pub const PRINTER_PROPERTIES_WITH_PERMISSION: u32 = 0;
/// As above: query with user privilege.
pub const PRINTER_PROPERTIES_NO_PERMISSION: u32 = 1;

/// A message that opens an exchange: the server's requests on the two interfaces and the callback
/// requests of the client. The `InterfaceId` and `MessageId` of the header are not part of it.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// Query Interface Request (2.2.2.1.1), from either side.
    QueryInterface {
        /// `NewInterfaceGUID`, in wire octet order.
        guid: [u8; 16],
    },
    /// Interface Release (2.2.2.2), one way, no payload.
    Release,
    /// Server Get Supported Versions Request (2.2.3.1.1).
    GetSupportedVersions {
        /// `ClientPrinterId`.
        client_printer_id: u32,
    },
    /// Server Bind Printer Request (2.2.3.1.3).
    BindPrinter {
        /// `ClientPrinterId`.
        client_printer_id: u32,
        /// `Version`: payload for the driver.
        version: u32,
    },
    /// Server Query Device Namespace Request (2.2.3.2.1).
    QueryDevNs,
    /// Server Print Ticket to Devmode Request (2.2.3.2.3).
    PrintTicketToDevmode {
        /// `PrintTicket`: the octets of an `XML_DOCUMENT`.
        print_ticket: Vec<u8>,
        /// `pDevmodeIn`.
        devmode_in: Vec<u8>,
    },
    /// Server Devmode to Print Ticket Request (2.2.3.2.5).
    DevmodeToPrintTicket {
        /// `pDevmodeIn`.
        devmode_in: Vec<u8>,
        /// `PrintTicket`: the octets of an `XML_DOCUMENT`.
        print_ticket: Vec<u8>,
    },
    /// Server Print Caps Request (2.2.3.2.7).
    PrintCaps,
    /// Server Print Caps From Print Ticket Request (2.2.3.2.9).
    PrintCapsFromPrintTicket {
        /// `PrintTicket`.
        print_ticket: Vec<u8>,
    },
    /// Server Validate Print Ticket Request (2.2.3.2.11).
    ValidatePrintTicket {
        /// `PrintTicket`.
        print_ticket: Vec<u8>,
    },
    /// Server Initialize Printer Request (2.2.4.1.1).
    InitPrinter {
        /// `ClientPrinterId`.
        client_printer_id: u32,
    },
    /// Server Get All Dev Caps Request (2.2.4.2.1).
    GetAllDevCaps,
    /// Server Convert Devmode Request (2.2.4.2.3).
    ConvertDevmode {
        /// `fMode`.
        f_mode: u32,
        /// `DevmodeIn`.
        devmode_in: Vec<u8>,
        /// `DevmodeOut`.
        devmode_out: Vec<u8>,
        /// `cbProvided`: the most the response may carry.
        cb_provided: u32,
    },
    /// Server Get Device Capability Request (2.2.4.2.5).
    GetDeviceCap {
        /// `DevmodeIn`.
        devmode_in: Vec<u8>,
        /// `DeviceCap`.
        device_cap: u16,
        /// `InputBufferSize`: the most the response's `OutputBuffer` may carry.
        input_buffer_size: u32,
    },
    /// Server Document Properties Request (2.2.4.2.7).
    DocProperties {
        /// `fMode`.
        f_mode: u32,
        /// `hServerWindow`.
        h_server_window: u64,
        /// `DevmodeIn`.
        devmode_in: Vec<u8>,
        /// `OutputDevModeSizeProvided`.
        output_devmode_size_provided: u32,
    },
    /// Server Async Printer Properties Request (2.2.4.3.1.1).
    AsyncPrinterProps {
        /// `Flags` ([`PRINTER_PROPERTIES_WITH_PERMISSION`], [`PRINTER_PROPERTIES_NO_PERMISSION`]).
        flags: u32,
        /// `hServerWindow`.
        h_server_window: u64,
        /// `Reserved` (the text says the sender sets 1; the 4 dump calls it `NumCallbacks`).
        reserved: u32,
        /// `Callback`: the `InterfaceId` for the client's callback request.
        callback: u32,
    },
    /// Server Cancel Async Printer Properties Request (2.2.4.3.1.5).
    CancelAsyncPrinterProps,
    /// Server Async Document Properties Request (2.2.4.3.2.1).
    AsyncDocProps {
        /// `fMode`.
        f_mode: u32,
        /// `hServerWindow`.
        h_server_window: u64,
        /// `DevmodeIn`.
        devmode_in: Vec<u8>,
        /// `OutputDevModeSize`: the most the callback's devmode may carry.
        output_devmode_size: u32,
        /// `Reserved` (1).
        reserved: u32,
        /// `Callback`.
        callback: u32,
    },
    /// Server Cancel Async Document Properties Request (2.2.4.3.2.5).
    CancelAsyncDocProps,
    /// Server Move Document Properties Window Request (2.2.4.3.2.7).
    MoveDocProperties {
        /// `xPos`.
        x_pos: u32,
        /// `yPos`.
        y_pos: u32,
    },
    /// Server Get Device Adjustment Request (2.2.4.2.9).
    GetDeviceAdjustment {
        /// `pDevmodeIn`.
        devmode_in: Vec<u8>,
        /// `pInBuffer`.
        in_buffer: Vec<u8>,
        /// `pInProps`.
        in_props: Vec<PrinterProperty>,
    },
    /// Client Printer Properties Callback Request (2.2.4.3.1.3), on the callback interface.
    PrinterPropsCallback {
        /// `ReturnValue`.
        return_value: u32,
        /// `ErrorCode`.
        error_code: u32,
    },
    /// Client Document Properties Callback Request (2.2.4.3.2.3), on the callback interface.
    DocPropsCallback {
        /// `ReturnValue`.
        return_value: u32,
        /// `ErrorCode`.
        error_code: u32,
        /// `Devmode`.
        devmode: Vec<u8>,
    },
}

impl core::fmt::Debug for Request {
    /// Names and sizes only: the XML documents and devmodes are the printing subsystem's data.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::QueryInterface { .. } => "QueryInterface",
            Self::Release => "Release",
            Self::GetSupportedVersions { .. } => "GetSupportedVersions",
            Self::BindPrinter { .. } => "BindPrinter",
            Self::QueryDevNs => "QueryDevNs",
            Self::PrintTicketToDevmode { .. } => "PrintTicketToDevmode",
            Self::DevmodeToPrintTicket { .. } => "DevmodeToPrintTicket",
            Self::PrintCaps => "PrintCaps",
            Self::PrintCapsFromPrintTicket { .. } => "PrintCapsFromPrintTicket",
            Self::ValidatePrintTicket { .. } => "ValidatePrintTicket",
            Self::InitPrinter { .. } => "InitPrinter",
            Self::GetAllDevCaps => "GetAllDevCaps",
            Self::ConvertDevmode { .. } => "ConvertDevmode",
            Self::GetDeviceCap { .. } => "GetDeviceCap",
            Self::DocProperties { .. } => "DocProperties",
            Self::AsyncPrinterProps { .. } => "AsyncPrinterProps",
            Self::CancelAsyncPrinterProps => "CancelAsyncPrinterProps",
            Self::AsyncDocProps { .. } => "AsyncDocProps",
            Self::CancelAsyncDocProps => "CancelAsyncDocProps",
            Self::MoveDocProperties { .. } => "MoveDocProperties",
            Self::GetDeviceAdjustment { .. } => "GetDeviceAdjustment",
            Self::PrinterPropsCallback { .. } => "PrinterPropsCallback",
            Self::DocPropsCallback { .. } => "DocPropsCallback",
        };
        f.debug_struct(name).finish_non_exhaustive()
    }
}

impl Request {
    /// The `FunctionId` this request is sent with.
    #[must_use]
    pub fn function_id(&self) -> u32 {
        use function_id as f;
        match self {
            Self::QueryInterface { .. } => f::RIMCALL_QUERYINTERFACE,
            Self::Release => f::RIMCALL_RELEASE,
            Self::GetSupportedVersions { .. } => f::GET_SUPPORTED_VERSIONS_REQ,
            Self::BindPrinter { .. } => f::BIND_PRINTER_REQ,
            Self::QueryDevNs => f::QUERY_DEV_NS_REQ,
            Self::PrintTicketToDevmode { .. } => f::PRINT_TKT_TO_DEVMODE_REQ,
            Self::DevmodeToPrintTicket { .. } => f::DEVMODE_TO_PRINT_TKT_REQ,
            Self::PrintCaps => f::PRINT_CAPS_REQ,
            Self::PrintCapsFromPrintTicket { .. } => f::PRINT_CAPS_FROM_PRINT_TKT_REQ,
            Self::ValidatePrintTicket { .. } => f::VALIDATE_PRINT_TKT_REQ,
            Self::InitPrinter { .. } => f::INIT_PRINTER_REQ,
            Self::GetAllDevCaps => f::GET_ALL_DEV_CAPS_REQ,
            Self::ConvertDevmode { .. } => f::CONVERT_DEVMODE_REQ,
            Self::GetDeviceCap { .. } => f::GET_DEVICE_CAP_REQ,
            Self::DocProperties { .. } => f::DOC_PROPERTIES_REQ,
            Self::AsyncPrinterProps { .. } => f::ASYNC_PRINTER_PROPS_REQ,
            Self::CancelAsyncPrinterProps => f::CANCEL_ASYNC_PRINTER_PROPS_REQ,
            Self::AsyncDocProps { .. } => f::ASYNC_DOC_PROPS_REQ,
            Self::CancelAsyncDocProps => f::CANCEL_ASYNC_DOC_PROPS_REQ,
            Self::MoveDocProperties { .. } => f::MOVE_DOC_PROPERTIES_REQ,
            Self::GetDeviceAdjustment { .. } => f::MXDC_GETPDEV_ADJUSTMENT_REQ,
            Self::PrinterPropsCallback { .. } => f::PRINTER_PROPS_CALLBACK_REQ,
            Self::DocPropsCallback { .. } => f::DOC_PROPS_CALLBACK_REQ,
        }
    }

    /// The kind of response this request is answered with; `None` for the one-way Interface Release
    /// and for the callback requests, which the server answers with a [`CallbackAck`].
    #[must_use]
    pub fn response_kind(&self) -> Option<ResponseKind> {
        Some(match self {
            Self::QueryInterface { .. } => ResponseKind::QueryInterface,
            Self::GetSupportedVersions { .. } => ResponseKind::GetSupportedVersions,
            Self::BindPrinter { .. } => ResponseKind::BindPrinter,
            Self::QueryDevNs => ResponseKind::QueryDevNs,
            Self::PrintTicketToDevmode { .. } => ResponseKind::PrintTicketToDevmode,
            Self::DevmodeToPrintTicket { .. } => ResponseKind::DevmodeToPrintTicket,
            Self::PrintCaps => ResponseKind::PrintCaps,
            Self::PrintCapsFromPrintTicket { .. } => ResponseKind::PrintCapsFromPrintTicket,
            Self::ValidatePrintTicket { .. } => ResponseKind::ValidatePrintTicket,
            Self::InitPrinter { .. } => ResponseKind::InitPrinter,
            Self::GetAllDevCaps => ResponseKind::GetAllDevCaps,
            Self::ConvertDevmode { .. } => ResponseKind::ConvertDevmode,
            Self::GetDeviceCap { .. } => ResponseKind::GetDeviceCap,
            Self::DocProperties { .. } => ResponseKind::DocProperties,
            Self::AsyncPrinterProps { .. } => ResponseKind::AsyncPrinterProps,
            Self::CancelAsyncPrinterProps => ResponseKind::CancelAsyncPrinterProps,
            Self::AsyncDocProps { .. } => ResponseKind::AsyncDocProps,
            Self::CancelAsyncDocProps => ResponseKind::CancelAsyncDocProps,
            Self::MoveDocProperties { .. } => ResponseKind::MoveDocProperties,
            Self::GetDeviceAdjustment { .. } => ResponseKind::GetDeviceAdjustment,
            Self::Release | Self::PrinterPropsCallback { .. } | Self::DocPropsCallback { .. } => {
                return None;
            }
        })
    }

    /// Encode the message with the given header fields. The 2.2.2.2 Interface Release carries a
    /// `MessageId` the receiver may ignore.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a length does not fit its field, [`Error::Invalid`] for a property
    /// whose type and size disagree.
    #[allow(clippy::too_many_lines)] // one flat arm per message, as in the specification
    pub fn encode(&self, interface_id: u32, message_id: u32) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        p32(&mut v, interface_id);
        p32(&mut v, message_id);
        p32(&mut v, self.function_id());
        match self {
            Self::QueryInterface { guid } => v.extend_from_slice(guid),
            Self::Release
            | Self::QueryDevNs
            | Self::PrintCaps
            | Self::GetAllDevCaps
            | Self::CancelAsyncPrinterProps
            | Self::CancelAsyncDocProps => {}
            Self::GetSupportedVersions { client_printer_id }
            | Self::InitPrinter { client_printer_id } => p32(&mut v, *client_printer_id),
            Self::BindPrinter {
                client_printer_id,
                version,
            } => {
                p32(&mut v, *client_printer_id);
                p32(&mut v, *version);
            }
            Self::PrintTicketToDevmode {
                print_ticket,
                devmode_in,
            } => {
                counted(&mut v, print_ticket, "PrintTicket")?;
                counted(&mut v, devmode_in, "pDevmodeIn")?;
            }
            Self::DevmodeToPrintTicket {
                devmode_in,
                print_ticket,
            } => {
                counted(&mut v, devmode_in, "pDevmodeIn")?;
                counted(&mut v, print_ticket, "PrintTicket")?;
            }
            Self::PrintCapsFromPrintTicket { print_ticket }
            | Self::ValidatePrintTicket { print_ticket } => {
                counted(&mut v, print_ticket, "PrintTicket")?;
            }
            Self::ConvertDevmode {
                f_mode,
                devmode_in,
                devmode_out,
                cb_provided,
            } => {
                p32(&mut v, *f_mode);
                counted(&mut v, devmode_in, "DevmodeIn")?;
                counted(&mut v, devmode_out, "DevmodeOut")?;
                p32(&mut v, *cb_provided);
            }
            Self::GetDeviceCap {
                devmode_in,
                device_cap,
                input_buffer_size,
            } => {
                counted(&mut v, devmode_in, "DevmodeIn")?;
                v.extend_from_slice(&device_cap.to_le_bytes());
                p32(&mut v, *input_buffer_size);
            }
            Self::DocProperties {
                f_mode,
                h_server_window,
                devmode_in,
                output_devmode_size_provided,
            } => {
                p32(&mut v, *f_mode);
                v.extend_from_slice(&h_server_window.to_le_bytes());
                counted(&mut v, devmode_in, "DevmodeIn")?;
                p32(&mut v, *output_devmode_size_provided);
            }
            Self::AsyncPrinterProps {
                flags,
                h_server_window,
                reserved,
                callback,
            } => {
                p32(&mut v, *flags);
                v.extend_from_slice(&h_server_window.to_le_bytes());
                p32(&mut v, *reserved);
                p32(&mut v, *callback);
            }
            Self::AsyncDocProps {
                f_mode,
                h_server_window,
                devmode_in,
                output_devmode_size,
                reserved,
                callback,
            } => {
                p32(&mut v, *f_mode);
                v.extend_from_slice(&h_server_window.to_le_bytes());
                counted(&mut v, devmode_in, "DevmodeIn")?;
                p32(&mut v, *output_devmode_size);
                p32(&mut v, *reserved);
                p32(&mut v, *callback);
            }
            Self::MoveDocProperties { x_pos, y_pos } => {
                p32(&mut v, *x_pos);
                p32(&mut v, *y_pos);
            }
            Self::GetDeviceAdjustment {
                devmode_in,
                in_buffer,
                in_props,
            } => {
                counted(&mut v, devmode_in, "pDevmodeIn")?;
                counted(&mut v, in_buffer, "pInBuffer")?;
                props_encode(&mut v, in_props)?;
            }
            Self::PrinterPropsCallback {
                return_value,
                error_code,
            } => {
                p32(&mut v, *return_value);
                p32(&mut v, *error_code);
            }
            Self::DocPropsCallback {
                return_value,
                error_code,
                devmode,
            } => {
                p32(&mut v, *return_value);
                p32(&mut v, *error_code);
                counted(&mut v, devmode, "Devmode")?;
            }
        }
        Ok(v)
    }

    /// Decode a request received on `interface`: `(InterfaceId, MessageId, request)`. The `FunctionId`
    /// must be one of the common ids or one `interface` lists.
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for a `FunctionId` the interface does not list or a
    /// payload that is not exactly the layout. [`peek_request_header`] reads the header of a message
    /// whose body cannot be decoded.
    #[allow(clippy::too_many_lines)] // one flat arm per message, as in the specification
    pub fn decode(buf: &[u8], interface: Interface) -> Result<(u32, u32, Self), Error> {
        use function_id as f;
        let mut r = Reader::new(buf);
        let interface_id = r.u32()?;
        let message_id = r.u32()?;
        let function = r.u32()?;
        let req = match (function, interface) {
            (f::RIMCALL_RELEASE, _) => Self::Release,
            (f::RIMCALL_QUERYINTERFACE, _) => {
                let mut guid = [0u8; 16];
                guid.copy_from_slice(r.take(16)?);
                Self::QueryInterface { guid }
            }
            (f::GET_SUPPORTED_VERSIONS_REQ, Interface::PrinterTicket) => {
                Self::GetSupportedVersions {
                    client_printer_id: r.u32()?,
                }
            }
            (f::BIND_PRINTER_REQ, Interface::PrinterTicket) => Self::BindPrinter {
                client_printer_id: r.u32()?,
                version: r.u32()?,
            },
            (f::QUERY_DEV_NS_REQ, Interface::PrinterTicket) => Self::QueryDevNs,
            (f::PRINT_TKT_TO_DEVMODE_REQ, Interface::PrinterTicket) => Self::PrintTicketToDevmode {
                print_ticket: r.xml()?,
                devmode_in: r.counted()?,
            },
            (f::DEVMODE_TO_PRINT_TKT_REQ, Interface::PrinterTicket) => Self::DevmodeToPrintTicket {
                devmode_in: r.counted()?,
                print_ticket: r.xml()?,
            },
            (f::PRINT_CAPS_REQ, Interface::PrinterTicket) => Self::PrintCaps,
            (f::PRINT_CAPS_FROM_PRINT_TKT_REQ, Interface::PrinterTicket) => {
                Self::PrintCapsFromPrintTicket {
                    print_ticket: r.xml()?,
                }
            }
            (f::VALIDATE_PRINT_TKT_REQ, Interface::PrinterTicket) => Self::ValidatePrintTicket {
                print_ticket: r.xml()?,
            },
            (f::INIT_PRINTER_REQ, Interface::PrinterDriver) => Self::InitPrinter {
                client_printer_id: r.u32()?,
            },
            (f::GET_ALL_DEV_CAPS_REQ, Interface::PrinterDriver) => Self::GetAllDevCaps,
            (f::CONVERT_DEVMODE_REQ, Interface::PrinterDriver) => Self::ConvertDevmode {
                f_mode: r.u32()?,
                devmode_in: r.counted()?,
                devmode_out: r.counted()?,
                cb_provided: r.u32()?,
            },
            (f::GET_DEVICE_CAP_REQ, Interface::PrinterDriver) => Self::GetDeviceCap {
                devmode_in: r.counted()?,
                device_cap: r.u16()?,
                input_buffer_size: r.u32()?,
            },
            (f::DOC_PROPERTIES_REQ, Interface::PrinterDriver) => Self::DocProperties {
                f_mode: r.u32()?,
                h_server_window: r.u64()?,
                devmode_in: r.counted()?,
                output_devmode_size_provided: r.u32()?,
            },
            (f::ASYNC_PRINTER_PROPS_REQ, Interface::PrinterDriver) => Self::AsyncPrinterProps {
                flags: r.u32()?,
                h_server_window: r.u64()?,
                reserved: r.u32()?,
                callback: r.u32()?,
            },
            (f::CANCEL_ASYNC_PRINTER_PROPS_REQ, Interface::PrinterDriver) => {
                Self::CancelAsyncPrinterProps
            }
            (f::ASYNC_DOC_PROPS_REQ, Interface::PrinterDriver) => Self::AsyncDocProps {
                f_mode: r.u32()?,
                h_server_window: r.u64()?,
                devmode_in: r.counted()?,
                output_devmode_size: r.u32()?,
                reserved: r.u32()?,
                callback: r.u32()?,
            },
            (f::CANCEL_ASYNC_DOC_PROPS_REQ, Interface::PrinterDriver) => Self::CancelAsyncDocProps,
            (f::MOVE_DOC_PROPERTIES_REQ, Interface::PrinterDriver) => Self::MoveDocProperties {
                x_pos: r.u32()?,
                y_pos: r.u32()?,
            },
            (f::MXDC_GETPDEV_ADJUSTMENT_REQ, Interface::PrinterDriver) => {
                Self::GetDeviceAdjustment {
                    devmode_in: r.counted()?,
                    in_buffer: r.counted()?,
                    in_props: props_decode(&mut r, 0)?,
                }
            }
            (f::PRINTER_PROPS_CALLBACK_REQ, Interface::PrinterPropsCallback) => {
                Self::PrinterPropsCallback {
                    return_value: r.u32()?,
                    error_code: r.u32()?,
                }
            }
            (f::DOC_PROPS_CALLBACK_REQ, Interface::DocPropsCallback) => Self::DocPropsCallback {
                return_value: r.u32()?,
                error_code: r.u32()?,
                devmode: r.counted()?,
            },
            _ => return Err(Error::Invalid("FunctionId")),
        };
        r.finish()?;
        Ok((interface_id, message_id, req))
    }
}

/// The three fields of a request header: `(InterfaceId, MessageId, FunctionId)`.
///
/// # Errors
/// [`Error::Truncated`] when the message is shorter than the 12 octets of a request header.
pub fn peek_request_header(buf: &[u8]) -> Result<(u32, u32, u32), Error> {
    let mut r = Reader::new(buf);
    Ok((r.u32()?, r.u32()?, r.u32()?))
}

/// The server's acknowledgement of a client callback request (2.2.4.3.1.4, 2.2.4.3.2.4): the header
/// of the callback request and a `Reserved` field that is 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallbackAck {
    /// `InterfaceId` of the callback interface.
    pub interface_id: u32,
    /// `MessageId` of the callback request.
    pub message_id: u32,
    /// `Reserved`.
    pub reserved: u32,
}

impl CallbackAck {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(12);
        p32(&mut v, self.interface_id);
        p32(&mut v, self.message_id);
        p32(&mut v, self.reserved);
        v
    }

    /// Decode exactly 12 octets.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] for octets after `Reserved`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let a = Self {
            interface_id: r.u32()?,
            message_id: r.u32()?,
            reserved: r.u32()?,
        };
        r.finish()?;
        Ok(a)
    }
}

// ---------------------------------------------------------------------------------------------
// Responses.
// ---------------------------------------------------------------------------------------------

/// Which request a response answers; fixes how its body is read.
#[allow(missing_docs)] // one per response, named as its request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseKind {
    QueryInterface,
    GetSupportedVersions,
    BindPrinter,
    QueryDevNs,
    PrintTicketToDevmode,
    DevmodeToPrintTicket,
    PrintCaps,
    PrintCapsFromPrintTicket,
    ValidatePrintTicket,
    InitPrinter,
    GetAllDevCaps,
    ConvertDevmode,
    GetDeviceCap,
    DocProperties,
    AsyncPrinterProps,
    CancelAsyncPrinterProps,
    AsyncDocProps,
    CancelAsyncDocProps,
    MoveDocProperties,
    GetDeviceAdjustment,
}

/// A response: the client's answer to a [`Request`]. The `InterfaceId` and `MessageId` of its header
/// are those of the request and are given to [`Self::encode`].
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// The header-only failure: "the request is not supported by the current protocol
    /// implementation" (3.1.5.1).
    Unsupported,
    /// Query Interface Response (2.2.2.1.2): the new `InterfaceId`, or none when the interface is not
    /// supported.
    QueryInterface {
        /// `NewInterfaceId`.
        new_interface_id: Option<u32>,
    },
    /// Client Get Supported Versions Response (2.2.3.1.2).
    GetSupportedVersions {
        /// `Versions`.
        versions: Vec<u32>,
        /// `Result`, an `HRESULT`.
        result: u32,
    },
    /// Client Bind Printer Response (2.2.3.1.4).
    BindPrinter {
        /// `Options`.
        options: u32,
        /// `DevModeFlags`.
        devmode_flags: u32,
        /// `Namespaces`, each sent as a zero-terminated UTF-16 string.
        namespaces: Vec<String>,
        /// `Result`.
        result: u32,
    },
    /// Client Query Device Namespace Response (2.2.3.2.2).
    QueryDevNs {
        /// `DefaultNamespace`; `None` is sent as `is_null_flag` 1.
        default_namespace: Option<String>,
        /// `Result`.
        result: u32,
    },
    /// Client Print Ticket to Devmode Response (2.2.3.2.4).
    PrintTicketToDevmode {
        /// `pDevmodeOut`.
        devmode_out: Vec<u8>,
        /// `Result`.
        result: u32,
    },
    /// Client Devmode to Print Ticket Response (2.2.3.2.6).
    DevmodeToPrintTicket {
        /// `PrintTicket` (the octets of an `XML_DOCUMENT`); `None` is sent as `is_null_flag` 1.
        print_ticket: Option<Vec<u8>>,
        /// `Result`.
        result: u32,
    },
    /// Client Print Caps Response (2.2.3.2.8).
    PrintCaps {
        /// `Capabilities` (an `XML_DOCUMENT`).
        capabilities: Option<Vec<u8>>,
        /// `Result`.
        result: u32,
    },
    /// Client Print Caps From Print Ticket Response (2.2.3.2.10).
    PrintCapsFromPrintTicket {
        /// `Capabilities`.
        capabilities: Option<Vec<u8>>,
        /// `Result`.
        result: u32,
    },
    /// Client Validate Print Ticket Response (2.2.3.2.12).
    ValidatePrintTicket {
        /// `PrintTicket`.
        print_ticket: Option<Vec<u8>>,
        /// `Result`.
        result: u32,
    },
    /// Client Initialize Printer Response (2.2.4.1.2).
    InitPrinter {
        /// `Result`.
        result: u32,
    },
    /// Client Get All Dev Caps Response (2.2.4.2.2).
    GetAllDevCaps {
        /// `OutCapArray`.
        caps: Vec<DeviceCapabilities>,
        /// `Result`.
        result: u32,
    },
    /// Client Convert Devmode Response (2.2.4.2.4).
    ConvertDevmode {
        /// `OutputBuffer` (`cbOutputBufferSize` octets, at most `cbProvided`).
        output_buffer: Vec<u8>,
        /// `cbNeeded`: at least `cbOutputBufferSize`.
        cb_needed: u32,
        /// `ReturnValue`: 0 failed, 1 succeeded.
        return_value: u32,
        /// `ErrorCode`.
        error_code: u32,
        /// `Result`.
        result: u32,
    },
    /// Client Get Device Capability Response (2.2.4.2.6).
    GetDeviceCap {
        /// `ReturnValue`.
        return_value: u32,
        /// `OutputBuffer`.
        output_buffer: Vec<u8>,
        /// `Result`.
        result: u32,
    },
    /// Client Document Properties Response (2.2.4.2.8).
    DocProperties {
        /// `ReturnValue`, a signed value (2.2.4.2.8).
        return_value: i32,
        /// `ErrorCode`.
        error_code: u32,
        /// `OutDevMode`.
        out_devmode: Vec<u8>,
        /// `Result`.
        result: u32,
    },
    /// Client Get Device Adjustment Reply (2.2.4.2.10).
    GetDeviceAdjustment {
        /// `pOutProps`.
        out_props: Vec<PrinterProperty>,
        /// `Result`.
        result: u32,
    },
    /// Client Async Printer Properties Response (2.2.4.3.1.2).
    AsyncPrinterProps {
        /// `Result`.
        result: u32,
    },
    /// Client Cancel Async Printer Properties Response (2.2.4.3.1.6).
    CancelAsyncPrinterProps {
        /// `Result`.
        result: u32,
    },
    /// Client Async Document Properties Response (2.2.4.3.2.2).
    AsyncDocProps {
        /// `Result`.
        result: u32,
    },
    /// Client Cancel Async Document Properties Response (2.2.4.3.2.6).
    CancelAsyncDocProps {
        /// `Result`.
        result: u32,
    },
    /// Client Move Document Properties Window Reply (2.2.4.3.2.8).
    MoveDocProperties {
        /// `Result`.
        result: u32,
    },
}

impl core::fmt::Debug for Response {
    /// The variant and its `Result` only.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.kind() {
            None => f.write_str("Unsupported"),
            Some(k) => {
                let mut s = f.debug_struct("Response");
                s.field("kind", &k);
                if let Some(r) = self.result() {
                    s.field("result", &r);
                }
                s.finish_non_exhaustive()
            }
        }
    }
}

impl Response {
    /// Which request this answers; `None` for [`Self::Unsupported`].
    #[must_use]
    pub fn kind(&self) -> Option<ResponseKind> {
        Some(match self {
            Self::Unsupported => return None,
            Self::QueryInterface { .. } => ResponseKind::QueryInterface,
            Self::GetSupportedVersions { .. } => ResponseKind::GetSupportedVersions,
            Self::BindPrinter { .. } => ResponseKind::BindPrinter,
            Self::QueryDevNs { .. } => ResponseKind::QueryDevNs,
            Self::PrintTicketToDevmode { .. } => ResponseKind::PrintTicketToDevmode,
            Self::DevmodeToPrintTicket { .. } => ResponseKind::DevmodeToPrintTicket,
            Self::PrintCaps { .. } => ResponseKind::PrintCaps,
            Self::PrintCapsFromPrintTicket { .. } => ResponseKind::PrintCapsFromPrintTicket,
            Self::ValidatePrintTicket { .. } => ResponseKind::ValidatePrintTicket,
            Self::InitPrinter { .. } => ResponseKind::InitPrinter,
            Self::GetAllDevCaps { .. } => ResponseKind::GetAllDevCaps,
            Self::ConvertDevmode { .. } => ResponseKind::ConvertDevmode,
            Self::GetDeviceCap { .. } => ResponseKind::GetDeviceCap,
            Self::DocProperties { .. } => ResponseKind::DocProperties,
            Self::GetDeviceAdjustment { .. } => ResponseKind::GetDeviceAdjustment,
            Self::AsyncPrinterProps { .. } => ResponseKind::AsyncPrinterProps,
            Self::CancelAsyncPrinterProps { .. } => ResponseKind::CancelAsyncPrinterProps,
            Self::AsyncDocProps { .. } => ResponseKind::AsyncDocProps,
            Self::CancelAsyncDocProps { .. } => ResponseKind::CancelAsyncDocProps,
            Self::MoveDocProperties { .. } => ResponseKind::MoveDocProperties,
        })
    }

    /// The `HRESULT` in `Result`, when the message has one.
    #[must_use]
    pub fn result(&self) -> Option<u32> {
        match self {
            Self::Unsupported | Self::QueryInterface { .. } => None,
            Self::GetSupportedVersions { result, .. }
            | Self::BindPrinter { result, .. }
            | Self::QueryDevNs { result, .. }
            | Self::PrintTicketToDevmode { result, .. }
            | Self::DevmodeToPrintTicket { result, .. }
            | Self::PrintCaps { result, .. }
            | Self::PrintCapsFromPrintTicket { result, .. }
            | Self::ValidatePrintTicket { result, .. }
            | Self::InitPrinter { result }
            | Self::GetAllDevCaps { result, .. }
            | Self::ConvertDevmode { result, .. }
            | Self::GetDeviceCap { result, .. }
            | Self::DocProperties { result, .. }
            | Self::GetDeviceAdjustment { result, .. }
            | Self::AsyncPrinterProps { result }
            | Self::CancelAsyncPrinterProps { result }
            | Self::AsyncDocProps { result }
            | Self::CancelAsyncDocProps { result }
            | Self::MoveDocProperties { result } => Some(*result),
        }
    }

    /// A failure answer of `kind` carrying `result` and no data.
    #[must_use]
    pub fn failure(kind: ResponseKind, result: u32) -> Self {
        use ResponseKind as K;
        match kind {
            K::QueryInterface => Self::QueryInterface {
                new_interface_id: None,
            },
            K::GetSupportedVersions => Self::GetSupportedVersions {
                versions: Vec::new(),
                result,
            },
            K::BindPrinter => Self::BindPrinter {
                options: 0,
                devmode_flags: 0,
                namespaces: Vec::new(),
                result,
            },
            K::QueryDevNs => Self::QueryDevNs {
                default_namespace: None,
                result,
            },
            K::PrintTicketToDevmode => Self::PrintTicketToDevmode {
                devmode_out: Vec::new(),
                result,
            },
            K::DevmodeToPrintTicket => Self::DevmodeToPrintTicket {
                print_ticket: None,
                result,
            },
            K::PrintCaps => Self::PrintCaps {
                capabilities: None,
                result,
            },
            K::PrintCapsFromPrintTicket => Self::PrintCapsFromPrintTicket {
                capabilities: None,
                result,
            },
            K::ValidatePrintTicket => Self::ValidatePrintTicket {
                print_ticket: None,
                result,
            },
            K::InitPrinter => Self::InitPrinter { result },
            K::GetAllDevCaps => Self::GetAllDevCaps {
                caps: Vec::new(),
                result,
            },
            K::ConvertDevmode => Self::ConvertDevmode {
                output_buffer: Vec::new(),
                cb_needed: 0,
                return_value: 0,
                error_code: 0,
                result,
            },
            K::GetDeviceCap => Self::GetDeviceCap {
                return_value: 0,
                output_buffer: Vec::new(),
                result,
            },
            K::DocProperties => Self::DocProperties {
                return_value: -1,
                error_code: 0,
                out_devmode: Vec::new(),
                result,
            },
            K::GetDeviceAdjustment => Self::GetDeviceAdjustment {
                out_props: Vec::new(),
                result,
            },
            K::AsyncPrinterProps => Self::AsyncPrinterProps { result },
            K::CancelAsyncPrinterProps => Self::CancelAsyncPrinterProps { result },
            K::AsyncDocProps => Self::AsyncDocProps { result },
            K::CancelAsyncDocProps => Self::CancelAsyncDocProps { result },
            K::MoveDocProperties => Self::MoveDocProperties { result },
        }
    }

    /// Encode with the header of the request it answers.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a length does not fit its field, [`Error::Invalid`] for a string
    /// holding NUL or a property whose type and size disagree.
    #[allow(clippy::too_many_lines)] // one flat arm per message, as in the specification
    pub fn encode(&self, interface_id: u32, message_id: u32) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        p32(&mut v, interface_id);
        p32(&mut v, message_id);
        let opt_xml = |v: &mut Vec<u8>, x: &Option<Vec<u8>>| -> Result<(), Error> {
            if let Some(d) = x {
                v.push(0);
                counted(v, d, "XMLDocument")
            } else {
                v.push(1);
                Ok(())
            }
        };
        match self {
            Self::Unsupported => {}
            Self::QueryInterface { new_interface_id } => {
                if let Some(i) = new_interface_id {
                    p32(&mut v, *i);
                }
            }
            Self::GetSupportedVersions { versions, result } => {
                p32(&mut v, len32(versions.len(), "versions")?);
                for x in versions {
                    p32(&mut v, *x);
                }
                p32(&mut v, *result);
            }
            Self::BindPrinter {
                options,
                devmode_flags,
                namespaces,
                result,
            } => {
                p32(&mut v, *options);
                p32(&mut v, *devmode_flags);
                p32(&mut v, len32(namespaces.len(), "namespaces")?);
                for n in namespaces {
                    utf16z(&mut v, n)?;
                }
                p32(&mut v, *result);
            }
            Self::QueryDevNs {
                default_namespace,
                result,
            } => {
                match default_namespace {
                    Some(s) => {
                        v.push(0);
                        utf16z(&mut v, s)?;
                    }
                    None => v.push(1),
                }
                p32(&mut v, *result);
            }
            Self::PrintTicketToDevmode {
                devmode_out,
                result,
            } => {
                counted(&mut v, devmode_out, "pDevmodeOut")?;
                p32(&mut v, *result);
            }
            Self::DevmodeToPrintTicket {
                print_ticket: x,
                result,
            }
            | Self::PrintCaps {
                capabilities: x,
                result,
            }
            | Self::PrintCapsFromPrintTicket {
                capabilities: x,
                result,
            }
            | Self::ValidatePrintTicket {
                print_ticket: x,
                result,
            } => {
                opt_xml(&mut v, x)?;
                p32(&mut v, *result);
            }
            Self::GetAllDevCaps { caps, result } => {
                p32(&mut v, len32(caps.len(), "capabilities")?);
                for c in caps {
                    c.encode_into(&mut v)?;
                }
                p32(&mut v, *result);
            }
            Self::ConvertDevmode {
                output_buffer,
                cb_needed,
                return_value,
                error_code,
                result,
            } => {
                counted(&mut v, output_buffer, "OutputBuffer")?;
                p32(&mut v, *cb_needed);
                p32(&mut v, *return_value);
                p32(&mut v, *error_code);
                p32(&mut v, *result);
            }
            Self::GetDeviceCap {
                return_value,
                output_buffer,
                result,
            } => {
                p32(&mut v, *return_value);
                counted(&mut v, output_buffer, "OutputBuffer")?;
                p32(&mut v, *result);
            }
            Self::DocProperties {
                return_value,
                error_code,
                out_devmode,
                result,
            } => {
                p32(&mut v, u32::from_le_bytes(return_value.to_le_bytes()));
                p32(&mut v, *error_code);
                counted(&mut v, out_devmode, "OutDevMode")?;
                p32(&mut v, *result);
            }
            Self::GetDeviceAdjustment { out_props, result } => {
                props_encode(&mut v, out_props)?;
                p32(&mut v, *result);
            }
            Self::InitPrinter { result }
            | Self::AsyncPrinterProps { result }
            | Self::CancelAsyncPrinterProps { result }
            | Self::AsyncDocProps { result }
            | Self::CancelAsyncDocProps { result }
            | Self::MoveDocProperties { result } => p32(&mut v, *result),
        }
        Ok(v)
    }

    /// Decode a response to a request of `kind`: `(InterfaceId, MessageId, response)`. A message of
    /// exactly the 8 header octets is [`Self::Unsupported`] (for a Query Interface Response it is the
    /// failure form, `NewInterfaceId` absent).
    ///
    /// # Errors
    /// [`Error::Truncated`], or [`Error::Invalid`] for octets that are not exactly the layout, an
    /// `is_null_flag` other than 0 and 1, or counts the octets cannot hold.
    #[allow(clippy::too_many_lines)] // one flat arm per message, as in the specification
    pub fn decode(buf: &[u8], kind: ResponseKind) -> Result<(u32, u32, Self), Error> {
        use ResponseKind as K;
        let mut r = Reader::new(buf);
        let interface_id = r.u32()?;
        let message_id = r.u32()?;
        if r.remaining() == 0 {
            let resp = if kind == K::QueryInterface {
                Self::QueryInterface {
                    new_interface_id: None,
                }
            } else {
                Self::Unsupported
            };
            return Ok((interface_id, message_id, resp));
        }
        let opt_xml = |r: &mut Reader<'_>| -> Result<Option<Vec<u8>>, Error> {
            match r.u8()? {
                0 => Ok(Some(r.xml()?)),
                1 => Ok(None),
                _ => Err(Error::Invalid("is_null_flag")),
            }
        };
        let resp = match kind {
            K::QueryInterface => Self::QueryInterface {
                new_interface_id: Some(r.u32()?),
            },
            K::GetSupportedVersions => {
                let n = r.u32()? as usize;
                if n > r.remaining().saturating_sub(4) / 4 {
                    return Err(Error::Invalid("NumVersions"));
                }
                let versions = (0..n).map(|_| r.u32()).collect::<Result<_, _>>()?;
                Self::GetSupportedVersions {
                    versions,
                    result: r.u32()?,
                }
            }
            K::BindPrinter => {
                let options = r.u32()?;
                let devmode_flags = r.u32()?;
                let n = r.u32()? as usize;
                if n > r.remaining().saturating_sub(4) / 2 {
                    return Err(Error::Invalid("NumNamespaces"));
                }
                let namespaces = (0..n).map(|_| r.utf16z()).collect::<Result<_, _>>()?;
                Self::BindPrinter {
                    options,
                    devmode_flags,
                    namespaces,
                    result: r.u32()?,
                }
            }
            K::QueryDevNs => {
                let default_namespace = match r.u8()? {
                    0 => Some(r.utf16z()?),
                    1 => None,
                    _ => return Err(Error::Invalid("is_null_flag")),
                };
                Self::QueryDevNs {
                    default_namespace,
                    result: r.u32()?,
                }
            }
            K::PrintTicketToDevmode => Self::PrintTicketToDevmode {
                devmode_out: r.counted()?,
                result: r.u32()?,
            },
            K::DevmodeToPrintTicket => Self::DevmodeToPrintTicket {
                print_ticket: opt_xml(&mut r)?,
                result: r.u32()?,
            },
            K::PrintCaps => Self::PrintCaps {
                capabilities: opt_xml(&mut r)?,
                result: r.u32()?,
            },
            K::PrintCapsFromPrintTicket => Self::PrintCapsFromPrintTicket {
                capabilities: opt_xml(&mut r)?,
                result: r.u32()?,
            },
            K::ValidatePrintTicket => Self::ValidatePrintTicket {
                print_ticket: opt_xml(&mut r)?,
                result: r.u32()?,
            },
            K::InitPrinter => Self::InitPrinter { result: r.u32()? },
            K::GetAllDevCaps => {
                let n = r.u32()? as usize;
                if n > r.remaining().saturating_sub(4) / DeviceCapabilities::MIN_LEN {
                    return Err(Error::Invalid("numCaps"));
                }
                let caps = (0..n)
                    .map(|_| DeviceCapabilities::decode(&mut r))
                    .collect::<Result<_, _>>()?;
                Self::GetAllDevCaps {
                    caps,
                    result: r.u32()?,
                }
            }
            K::ConvertDevmode => Self::ConvertDevmode {
                output_buffer: r.counted()?,
                cb_needed: r.u32()?,
                return_value: r.u32()?,
                error_code: r.u32()?,
                result: r.u32()?,
            },
            K::GetDeviceCap => Self::GetDeviceCap {
                return_value: r.u32()?,
                output_buffer: r.counted()?,
                result: r.u32()?,
            },
            K::DocProperties => Self::DocProperties {
                return_value: i32::from_le_bytes(r.u32()?.to_le_bytes()),
                error_code: r.u32()?,
                out_devmode: r.counted()?,
                result: r.u32()?,
            },
            K::GetDeviceAdjustment => Self::GetDeviceAdjustment {
                out_props: props_decode(&mut r, 4)?,
                result: r.u32()?,
            },
            K::AsyncPrinterProps => Self::AsyncPrinterProps { result: r.u32()? },
            K::CancelAsyncPrinterProps => Self::CancelAsyncPrinterProps { result: r.u32()? },
            K::AsyncDocProps => Self::AsyncDocProps { result: r.u32()? },
            K::CancelAsyncDocProps => Self::CancelAsyncDocProps { result: r.u32()? },
            K::MoveDocProperties => Self::MoveDocProperties { result: r.u32()? },
        };
        r.finish()?;
        Ok((interface_id, message_id, resp))
    }

    /// The size checks the text puts on what the client returns: `cbOutputBufferSize` within
    /// `cbProvided` and below `cbNeeded` (2.2.4.2.4), a capability's `OutputBuffer` within
    /// `InputBufferSize` (2.2.4.2.5), and a Document Properties `OutDevMode` within
    /// `OutputDevModeSizeProvided` when `fMode` is 0 and `ReturnValue` 0 (2.2.4.2.8).
    fn within(&self, request: &Request) -> bool {
        match (request, self) {
            (
                Request::ConvertDevmode { cb_provided, .. },
                Self::ConvertDevmode {
                    output_buffer,
                    cb_needed,
                    ..
                },
            ) => {
                output_buffer.len() <= *cb_provided as usize
                    && *cb_needed as usize >= output_buffer.len()
            }
            (
                Request::GetDeviceCap {
                    input_buffer_size, ..
                },
                Self::GetDeviceCap { output_buffer, .. },
            ) => output_buffer.len() <= *input_buffer_size as usize,
            (
                Request::DocProperties {
                    output_devmode_size_provided,
                    ..
                },
                Self::DocProperties {
                    return_value,
                    out_devmode,
                    ..
                },
            ) => *return_value != 0 || out_devmode.len() <= *output_devmode_size_provided as usize,
            _ => true,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The backend.
// ---------------------------------------------------------------------------------------------

/// What a backend answers a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The response ([`Response::kind`] must be the one [`Request::response_kind`] names).
    Response(Response),
    /// The request is not supported: the header-only failure is sent (3.1.5.1).
    Unsupported,
}

/// The client's print driver, supplied by the caller. The crate calls it for the requests of 3.2.5.2
/// and 3.2.5.3 and does nothing with the printing data itself.
pub trait XpsBackend {
    /// A request arrived for printer `printer_id`: the `ClientPrinterId` of Get Supported Versions,
    /// Bind Printer and Initialize Printer, and for the others the printer the channel is bound to.
    /// The asynchronous property requests are answered at once and finished later with
    /// [`XpsClient::finish_printer_props`] and [`XpsClient::finish_doc_props`]; the cancel requests
    /// reach this call too, to close the dialog.
    fn handle(&mut self, printer_id: u32, request: &Request) -> Outcome;

    /// A channel bound to `printer_id` closed (the interface of 3.2.5.3.1.1 is gone). Default:
    /// nothing.
    fn closed(&mut self, printer_id: u32) {
        let _ = printer_id;
    }
}

/// Bounds of an [`XpsClient`] (this crate's: the text states none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XpsLimits {
    /// Most channels open at once, both names together.
    pub max_channels: usize,
    /// Most callback interfaces issued per channel.
    pub max_interfaces: usize,
    /// Most events kept; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Largest message accepted, in octets; a larger one drops the channel.
    pub max_message: usize,
}

impl Default for XpsLimits {
    fn default() -> Self {
        Self {
            max_channels: 16,
            max_interfaces: 8,
            max_events: 256,
            max_message: 16 << 20,
        }
    }
}

/// What the driver reports; take them with [`XpsClient::take_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A channel was bound to a printer (Initialize Printer or Bind Printer).
    Bound {
        /// The dynamic channel id.
        channel_id: u32,
        /// `ClientPrinterId`.
        printer_id: u32,
    },
    /// A channel broke the protocol and will be closed.
    ProtocolError {
        /// The dynamic channel id.
        channel_id: u32,
        /// What was wrong.
        reason: &'static str,
    },
    /// The backend answered a request with something the text forbids; the header-only failure was
    /// sent instead.
    BackendError {
        /// The dynamic channel id.
        channel_id: u32,
        /// What was wrong.
        reason: &'static str,
    },
}

// ---------------------------------------------------------------------------------------------
// The driver.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Ticket,
    Driver,
}

/// A callback interface the client issued an id for; `awaiting` is the `MessageId` of the callback
/// request sent and not yet acknowledged.
struct Callback {
    iface: Interface,
    /// For a document properties dialog: the most `Devmode` the callback may carry.
    max_devmode: usize,
    awaiting: Option<u32>,
}

struct Chan {
    role: Role,
    printer: Option<u32>,
    callbacks: BTreeMap<u32, Callback>,
    next_message_id: u32,
    outgoing: VecDeque<Vec<u8>>,
    failed: bool,
}

struct Driver {
    limits: XpsLimits,
    backend: Box<dyn XpsBackend>,
    printers: BTreeSet<u32>,
    chans: BTreeMap<u32, Chan>,
    events: VecDeque<Event>,
}

impl Driver {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn fail(&mut self, ch: u32, reason: &'static str) -> Vec<Vec<u8>> {
        if let Some(c) = self.chans.get_mut(&ch) {
            c.failed = true;
        }
        self.event(Event::ProtocolError {
            channel_id: ch,
            reason,
        });
        Vec::new()
    }

    fn message(&mut self, ch: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if data.len() > self.limits.max_message {
            return self.fail(ch, "message too large");
        }
        let Some(role) = self.chans.get(&ch).map(|c| c.role) else {
            return Vec::new();
        };
        let Ok((interface_id, message_id, _)) = peek_request_header(data) else {
            return self.fail(ch, "message shorter than a header");
        };
        // A callback interface issued by this client: the message is the server's acknowledgement
        // (or its release).
        let issued = self
            .chans
            .get(&ch)
            .and_then(|c| c.callbacks.get(&interface_id))
            .map(|cb| cb.iface);
        if interface_id != 0 {
            let Some(iface) = issued else {
                return self.fail(ch, "InterfaceId that was not issued");
            };
            return self.callback_message(ch, iface, interface_id, message_id, data);
        }
        let interface = match role {
            Role::Ticket => Interface::PrinterTicket,
            Role::Driver => Interface::PrinterDriver,
        };
        let request = match Request::decode(data, interface) {
            Ok((_, _, r)) => r,
            Err(Error::Invalid("FunctionId")) => {
                // An unknown function is answered as from a newer protocol version (3.1.5.1).
                return Self::reply(&Response::Unsupported, 0, message_id);
            }
            Err(_) => return self.fail(ch, "payload does not parse"),
        };
        self.request(ch, role, message_id, &request)
    }

    fn reply(resp: &Response, interface_id: u32, message_id: u32) -> Vec<Vec<u8>> {
        resp.encode(interface_id, message_id)
            .ok()
            .into_iter()
            .collect()
    }

    fn callback_message(
        &mut self,
        ch: u32,
        _iface: Interface,
        interface_id: u32,
        message_id: u32,
        data: &[u8],
    ) -> Vec<Vec<u8>> {
        // 12 octets: either the acknowledgement (Reserved 0) or an Interface Release (function 1).
        let Ok(ack) = CallbackAck::decode(data) else {
            return self.fail(ch, "malformed callback message");
        };
        let Some(chan) = self.chans.get_mut(&ch) else {
            return Vec::new();
        };
        if ack.reserved == function_id::RIMCALL_RELEASE {
            chan.callbacks.remove(&interface_id);
            return Vec::new();
        }
        let awaiting = chan.callbacks.get(&interface_id).and_then(|c| c.awaiting);
        if ack.reserved != 0 || awaiting != Some(message_id) {
            return self.fail(ch, "acknowledgement of a request that was not sent");
        }
        // The client releases the interface once the callback has been acknowledged (section 4).
        chan.callbacks.remove(&interface_id);
        Request::Release
            .encode(interface_id, 0)
            .ok()
            .into_iter()
            .collect()
    }

    #[allow(clippy::too_many_lines)] // one linear run of the checks of 3.1.5 and 3.2.5
    fn request(&mut self, ch: u32, role: Role, message_id: u32, request: &Request) -> Vec<Vec<u8>> {
        let bound = self.chans.get(&ch).and_then(|c| c.printer);
        let kind = request.response_kind();
        // Interface manipulation, on any interface.
        match request {
            Request::QueryInterface { .. } => {
                // This client issues no interface on request (3.2.5.1.1.1): the failure form.
                return Self::reply(
                    &Response::QueryInterface {
                        new_interface_id: None,
                    },
                    0,
                    message_id,
                );
            }
            Request::Release => {
                // Releasing the default interface ends what the channel is for.
                return self.fail(ch, "release of the default interface");
            }
            _ => {}
        }
        let Some(kind) = kind else {
            return self.fail(ch, "client-side message from the server");
        };
        // Which message must come first, and which need a printer.
        let printer = match (request, role) {
            (Request::InitPrinter { client_printer_id }, Role::Driver) => {
                if bound.is_some() {
                    return self.fail(ch, "Initialize Printer twice");
                }
                if !self.printers.contains(client_printer_id) {
                    return Self::reply(
                        &Response::failure(kind, hresult::E_INVALIDARG),
                        0,
                        message_id,
                    );
                }
                *client_printer_id
            }
            (_, Role::Driver) if bound.is_none() => {
                return self.fail(ch, "first message is not Initialize Printer");
            }
            (
                Request::GetSupportedVersions { client_printer_id }
                | Request::BindPrinter {
                    client_printer_id, ..
                },
                Role::Ticket,
            ) => {
                if !self.printers.contains(client_printer_id) {
                    return Self::reply(
                        &Response::failure(kind, hresult::E_INVALIDARG),
                        0,
                        message_id,
                    );
                }
                *client_printer_id
            }
            (_, Role::Ticket) => match bound {
                Some(p) => p,
                // Calls that need a printer before Bind Printer: not supported yet.
                None => return Self::reply(&Response::Unsupported, 0, message_id),
            },
            (_, Role::Driver) => bound.unwrap_or(0),
        };
        // The callback of an asynchronous dialog must be a fresh, non-zero interface id.
        if let Request::AsyncPrinterProps { callback, .. }
        | Request::AsyncDocProps { callback, .. } = request
        {
            let chan = self.chans.get(&ch);
            let taken = chan.is_none_or(|c| {
                *callback == 0
                    || c.callbacks.contains_key(callback)
                    || c.callbacks.len() >= self.limits.max_interfaces
            });
            if taken {
                return Self::reply(
                    &Response::failure(kind, hresult::E_INVALIDARG),
                    0,
                    message_id,
                );
            }
        }
        let outcome = self.backend.handle(printer, request);
        let response = match outcome {
            Outcome::Unsupported => Response::Unsupported,
            Outcome::Response(r) => {
                if r.kind() != Some(kind) {
                    self.event(Event::BackendError {
                        channel_id: ch,
                        reason: "response of another kind",
                    });
                    Response::Unsupported
                } else if !r.within(request) {
                    self.event(Event::BackendError {
                        channel_id: ch,
                        reason: "response larger than the request allows",
                    });
                    Response::Unsupported
                } else {
                    r
                }
            }
        };
        let ok = response.result().is_some_and(|h| h & 0x8000_0000 == 0);
        if let Some(chan) = self.chans.get_mut(&ch) {
            if matches!(
                response.kind(),
                Some(ResponseKind::InitPrinter | ResponseKind::BindPrinter)
            ) && ok
            {
                chan.printer = Some(printer);
                self.events.push_back(Event::Bound {
                    channel_id: ch,
                    printer_id: printer,
                });
            }
            // A property dialog that was accepted keeps its callback interface until acknowledged.
            if ok {
                match request {
                    Request::AsyncPrinterProps { callback, .. } => {
                        chan.callbacks.insert(
                            *callback,
                            Callback {
                                iface: Interface::PrinterPropsCallback,
                                max_devmode: 0,
                                awaiting: None,
                            },
                        );
                    }
                    Request::AsyncDocProps {
                        callback,
                        output_devmode_size,
                        ..
                    } => {
                        chan.callbacks.insert(
                            *callback,
                            Callback {
                                iface: Interface::DocPropsCallback,
                                max_devmode: *output_devmode_size as usize,
                                awaiting: None,
                            },
                        );
                    }
                    _ => {}
                }
            }
        }
        Self::reply(&response, 0, message_id)
    }
}

/// The XPS print client. Clones share one driver. It is single-threaded (`Rc`); a method that would
/// need the driver while an [`XpsBackend`] call has it borrowed returns its default or an error
/// instead of panicking.
#[derive(Clone)]
pub struct XpsClient {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for XpsClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("XpsClient")
                .field("printers", &d.printers.len())
                .field("channels", &d.chans.len())
                .finish(),
            Err(_) => f.write_str("XpsClient { busy }"),
        }
    }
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
        if d.chans.len() >= d.limits.max_channels || d.chans.contains_key(&channel_id) {
            return false;
        }
        d.chans.insert(
            channel_id,
            Chan {
                role: self.role,
                printer: None,
                callbacks: BTreeMap::new(),
                next_message_id: 0,
                outgoing: VecDeque::new(),
                failed: false,
            },
        );
        true
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        match self.inner.try_borrow_mut() {
            Ok(mut d) => d.message(channel_id, data),
            Err(_) => Vec::new(),
        }
    }

    fn closed(&mut self, channel_id: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            if let Some(c) = d.chans.remove(&channel_id) {
                if let Some(p) = c.printer {
                    d.backend.closed(p);
                }
            }
        }
    }

    fn close_requested(&mut self, channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|d| d.chans.get(&channel_id).is_some_and(|c| c.failed))
    }
}

impl XpsClient {
    /// A client answering through `backend`, with the default limits and no printer.
    #[must_use]
    pub fn new(backend: Box<dyn XpsBackend>) -> Self {
        Self::with_limits(backend, XpsLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(backend: Box<dyn XpsBackend>, limits: XpsLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                backend,
                printers: BTreeSet::new(),
                chans: BTreeMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler to register under [`TICKET_CHANNEL_NAME`]; it serves every channel of that name.
    #[must_use]
    pub fn ticket_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Ticket,
        })
    }

    /// The handler to register under [`DRIVER_CHANNEL_NAME`]; it serves every channel of that name.
    #[must_use]
    pub fn driver_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Driver,
        })
    }

    /// Tell the client that `printer_id` (a `DeviceId` announced on the `RDPDR` channel, with
    /// [`crate::rdpepc::flags::XPSFORMAT`]) can be bound.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the driver is busy.
    pub fn add_printer(&self, printer_id: u32) -> Result<(), Error> {
        self.inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?
            .printers
            .insert(printer_id);
        Ok(())
    }

    /// Forget a printer. Channels already bound to it stay bound.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the driver is busy.
    pub fn remove_printer(&self, printer_id: u32) -> Result<(), Error> {
        self.inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?
            .printers
            .remove(&printer_id);
        Ok(())
    }

    fn callback_request(
        &self,
        channel_id: u32,
        callback: u32,
        want: Interface,
        build: impl FnOnce(usize) -> Result<Request, Error>,
    ) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let chan = d
            .chans
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        let cb = chan
            .callbacks
            .get_mut(&callback)
            .ok_or(Error::Invalid("no such callback interface"))?;
        if cb.iface != want {
            return Err(Error::Invalid("callback interface of another dialog"));
        }
        if cb.awaiting.is_some() {
            return Err(Error::Invalid("callback already sent"));
        }
        let req = build(cb.max_devmode)?;
        let id = chan.next_message_id;
        let bytes = req.encode(callback, id)?;
        chan.next_message_id = id.wrapping_add(1);
        if let Some(cb) = chan.callbacks.get_mut(&callback) {
            cb.awaiting = Some(id);
        }
        chan.outgoing.push_back(bytes);
        Ok(())
    }

    /// The printer properties dialog of the callback interface `callback` has ended: queue the
    /// Printer Properties Callback Request (3.2.5.3.3.1.3).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown channel or interface, one of the document dialog, a callback
    /// already sent, or a busy driver.
    pub fn finish_printer_props(
        &self,
        channel_id: u32,
        callback: u32,
        return_value: u32,
        error_code: u32,
    ) -> Result<(), Error> {
        self.callback_request(
            channel_id,
            callback,
            Interface::PrinterPropsCallback,
            |_| {
                Ok(Request::PrinterPropsCallback {
                    return_value,
                    error_code,
                })
            },
        )
    }

    /// The document properties dialog of the callback interface `callback` has ended: queue the
    /// Document Properties Callback Request (3.2.5.3.3.2.3) with the `DEVMODE` blob.
    ///
    /// # Errors
    /// As [`Self::finish_printer_props`]; also [`Error::TooLong`] when `devmode` is longer than the
    /// `OutputDevModeSize` of the request (2.2.4.3.2.1).
    pub fn finish_doc_props(
        &self,
        channel_id: u32,
        callback: u32,
        return_value: u32,
        error_code: u32,
        devmode: Vec<u8>,
    ) -> Result<(), Error> {
        self.callback_request(channel_id, callback, Interface::DocPropsCallback, |max| {
            if devmode.len() > max {
                return Err(Error::TooLong("callback devmode"));
            }
            Ok(Request::DocPropsCallback {
                return_value,
                error_code,
                devmode,
            })
        })
    }

    /// Messages to send on `channel_id` unprompted (callback requests).
    #[must_use]
    pub fn take_outgoing(&self, channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .ok()
            .and_then(|mut d| {
                d.chans
                    .get_mut(&channel_id)
                    .map(|c| c.outgoing.drain(..).collect())
            })
            .unwrap_or_default()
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
