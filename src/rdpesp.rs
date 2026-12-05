//! Serial and parallel port redirection (MS-RDPESP): the port device announce, the table of the
//! `IOCTL_SERIAL_*`, `IOCTL_PAR_*` and `IOCTL_IEEE1284_*` codes carried in device control requests,
//! and a sans-I/O client that serves create, close, read, write and device control requests through a
//! caller-supplied [`PortBackend`]. The crate opens no port and does no I/O.
//!
//! MS-RDPESP is an extension of the `RDPDR` channel ([`crate::rdpdr`]) and adds no PDU of its own:
//! the port requests (2.2.2.2 to 2.2.2.6) and responses (2.2.2.7 to 2.2.2.11) are the ordinary Device
//! I/O requests and completions of MS-RDPEFS ([`crate::rdpdr::IoRequest`],
//! [`crate::rdpdr::IoCompletion`]) and are not duplicated here. What the extension fixes is read here:
//!
//! * the device announce (2.2.2.1): [`port_announce`] and [`decode_port_announce`], `DeviceType`
//!   serial or parallel, `DeviceDataLength` 0;
//! * the `IoControlCode` values (2.2.2.6): [`ioctl`] and [`ioctl_info`].
//!
//! # What is opaque, and what that means for the client
//!
//! The buffers of the device control requests are **not** laid out by MS-RDPESP: the text sends the
//! reader to the Windows driver headers (`[MSFT-WDDK]`, `[MSDN-PORTS]`), which `primarysource` does
//! not hold, and says the contents "are opaque to the protocol" (Appendix A, note 2). This module
//! therefore moves them as octets and defines no structure for `SERIAL_TIMEOUTS` and the rest; the one
//! buffer the specification shows (the 4.4 dump of `IOCTL_SERIAL_GET_BAUD_RATE`, four octets holding
//! 9600) is a test vector, not a structure. What the client checks is the frame around the buffer:
//! the code must be one this port kind lists, the sizes are bounded, and the answer may not exceed
//! the request's `OutputBufferLength` (3.2.5.1.6).
//!
//! # The client
//!
//! [`PortClient`] serves one announced port. It follows 3.2.5.1.2 to 3.2.5.1.11:
//!
//! * Create: [`PortBackend::open`], a fresh `FileId`, `Information` 0 (3.2.5.1.7).
//! * Close: pending operations on the file are cancelled with `STATUS_CANCELLED` first, then the
//!   backend closes (3.2.5.1.3).
//! * Read: `Offset` is ignored when non-zero (3.2.5.1.4) and a partial result is allowed; the length
//!   answered never exceeds the length asked (3.2.5.1.9).
//! * Write: `Offset` is ignored (3.2.5.1.5); the answer carries the octets written.
//! * Device control: [`PortClient::handle_device_control`].
//!
//! A read or a device control (`IOCTL_SERIAL_WAIT_ON_MASK` is the usual one) may not finish at once:
//! the backend answers [`Reply::Pending`] and the caller finishes it later with
//! [`PortClient::complete`]. Everything is bounded by [`PortLimits`]; hostile input is an [`Err`] or a
//! failure status, never a panic.
//!
//! See `docs/notes/rdpesp.md` for what was read and what is this crate's choice.

use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use crate::Error;
use crate::rdpdr::{
    CompletionBody, DOS_NAME_LEN, DeferredResult, DeviceAnnounce, DeviceHandler, DeviceOutput,
    HeldRequest, IoCompletion, IoRequest, NtStatus, Pdu, RequestBody, code, dos_name_is_valid,
};

/// Which kind of port a device is (`DeviceType` of 2.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortKind {
    /// `RDPDR_DTYP_SERIAL`: a serial port, named `COM<n>` by Windows.
    Serial,
    /// `RDPDR_DTYP_PARALLEL`: a parallel port, named `LPT<n>` by Windows.
    Parallel,
}

impl PortKind {
    /// The `DeviceType` value.
    #[must_use]
    pub fn device_type(self) -> u32 {
        match self {
            Self::Serial => code::RDPDR_DTYP_SERIAL,
            Self::Parallel => code::RDPDR_DTYP_PARALLEL,
        }
    }
}

/// The `DEVICE_ANNOUNCE` entry of a port: `PreferredDosName` is `name` (the specification enforces no
/// naming convention, 2.2.2.1; Windows uses `COM<n>` and `LPT<n>`), `DeviceData` is empty. A port is
/// never removed with the Client Drive Device List Remove message (2.2.2.1, note).
///
/// # Errors
/// [`Error::Invalid`] when `name` is not a valid `PreferredDosName` (MS-RDPEFS 2.2.1.3: ASCII, at
/// most seven characters, none of `< > " / \ |`, `:` only last).
pub fn port_announce(kind: PortKind, device_id: u32, name: &str) -> Result<DeviceAnnounce, Error> {
    let mut dos = [0u8; DOS_NAME_LEN];
    let b = name.as_bytes();
    if b.is_empty() || b.len() >= DOS_NAME_LEN {
        return Err(Error::Invalid("port name"));
    }
    dos[..b.len()].copy_from_slice(b);
    if !dos_name_is_valid(&dos) {
        return Err(Error::Invalid("port name"));
    }
    Ok(DeviceAnnounce {
        device_type: kind.device_type(),
        device_id,
        preferred_dos_name: dos,
        device_data: Vec::new(),
    })
}

/// Read a received `DEVICE_ANNOUNCE` as a port: its kind, `DeviceId` and name.
///
/// # Errors
/// [`Error::Invalid`] for a device that is neither serial nor parallel, or one whose `DeviceData` is
/// not empty ("For port devices, this value is set to 0").
pub fn decode_port_announce(d: &DeviceAnnounce) -> Result<(PortKind, u32, String), Error> {
    let kind = match d.device_type {
        code::RDPDR_DTYP_SERIAL => PortKind::Serial,
        code::RDPDR_DTYP_PARALLEL => PortKind::Parallel,
        _ => return Err(Error::Invalid("not a port device")),
    };
    if !d.device_data.is_empty() {
        return Err(Error::Invalid("port device data"));
    }
    Ok((kind, d.device_id, d.dos_name()))
}

/// The `IoControlCode` values of 2.2.2.6. The names are the specification's own.
#[allow(missing_docs)]
pub mod ioctl {
    pub const IOCTL_SERIAL_SET_BAUD_RATE: u32 = 0x001B_0004;
    pub const IOCTL_SERIAL_GET_BAUD_RATE: u32 = 0x001B_0050;
    pub const IOCTL_SERIAL_SET_LINE_CONTROL: u32 = 0x001B_000C;
    pub const IOCTL_SERIAL_GET_LINE_CONTROL: u32 = 0x001B_0054;
    pub const IOCTL_SERIAL_SET_TIMEOUTS: u32 = 0x001B_001C;
    pub const IOCTL_SERIAL_GET_TIMEOUTS: u32 = 0x001B_0020;
    // Swapped against the table of MS-RDPESP 2.2.2.6: a Windows Server 2025 sent 0x001B0058 with an output buffer of 6 and no
    // input (a get) and 0x001B005C with the six octets of SERIAL_CHARS as input (a set); `docs/notes/live-devices.md`.
    pub const IOCTL_SERIAL_SET_CHARS: u32 = 0x001B_005C;
    pub const IOCTL_SERIAL_GET_CHARS: u32 = 0x001B_0058;
    pub const IOCTL_SERIAL_SET_DTR: u32 = 0x001B_0024;
    pub const IOCTL_SERIAL_CLR_DTR: u32 = 0x001B_0028;
    pub const IOCTL_SERIAL_RESET_DEVICE: u32 = 0x001B_002C;
    pub const IOCTL_SERIAL_SET_RTS: u32 = 0x001B_0030;
    pub const IOCTL_SERIAL_CLR_RTS: u32 = 0x001B_0034;
    pub const IOCTL_SERIAL_SET_XOFF: u32 = 0x001B_0038;
    pub const IOCTL_SERIAL_SET_XON: u32 = 0x001B_003C;
    pub const IOCTL_SERIAL_SET_BREAK_ON: u32 = 0x001B_0010;
    pub const IOCTL_SERIAL_SET_BREAK_OFF: u32 = 0x001B_0014;
    pub const IOCTL_SERIAL_SET_QUEUE_SIZE: u32 = 0x001B_0008;
    pub const IOCTL_SERIAL_GET_WAIT_MASK: u32 = 0x001B_0040;
    pub const IOCTL_SERIAL_SET_WAIT_MASK: u32 = 0x001B_0044;
    pub const IOCTL_SERIAL_WAIT_ON_MASK: u32 = 0x001B_0048;
    pub const IOCTL_SERIAL_IMMEDIATE_CHAR: u32 = 0x001B_0018;
    pub const IOCTL_SERIAL_PURGE: u32 = 0x001B_004C;
    pub const IOCTL_SERIAL_GET_HANDFLOW: u32 = 0x001B_0060;
    pub const IOCTL_SERIAL_SET_HANDFLOW: u32 = 0x001B_0064;
    pub const IOCTL_SERIAL_GET_MODEMSTATUS: u32 = 0x001B_0068;
    pub const IOCTL_SERIAL_GET_DTRRTS: u32 = 0x001B_0078;
    pub const IOCTL_SERIAL_GET_COMMSTATUS: u32 = 0x001B_006C;
    pub const IOCTL_SERIAL_GET_PROPERTIES: u32 = 0x001B_0074;
    pub const IOCTL_SERIAL_XOFF_COUNTER: u32 = 0x001B_0070;
    pub const IOCTL_SERIAL_LSRMST_INSERT: u32 = 0x001B_007C;
    pub const IOCTL_SERIAL_CONFIG_SIZE: u32 = 0x001B_0080;
    pub const IOCTL_SERIAL_GET_STATS: u32 = 0x001B_008C;
    pub const IOCTL_SERIAL_CLEAR_STATS: u32 = 0x001B_0090;
    pub const IOCTL_SERIAL_GET_MODEM_CONTROL: u32 = 0x001B_0094;
    pub const IOCTL_SERIAL_SET_MODEM_CONTROL: u32 = 0x001B_0098;
    pub const IOCTL_SERIAL_SET_FIFO_CONTROL: u32 = 0x001B_009C;
    pub const IOCTL_PAR_QUERY_INFORMATION: u32 = 0x0016_0004;
    pub const IOCTL_PAR_SET_INFORMATION: u32 = 0x0016_0008;
    pub const IOCTL_PAR_QUERY_DEVICE_ID: u32 = 0x0016_000C;
    pub const IOCTL_PAR_QUERY_DEVICE_ID_SIZE: u32 = 0x0016_0010;
    pub const IOCTL_IEEE1284_GET_MODE: u32 = 0x0016_0014;
    pub const IOCTL_IEEE1284_NEGOTIATE: u32 = 0x0016_0018;
    pub const IOCTL_PAR_SET_WRITE_ADDRESS: u32 = 0x0016_001C;
    pub const IOCTL_PAR_SET_READ_ADDRESS: u32 = 0x0016_0020;
    pub const IOCTL_PAR_GET_DEVICE_CAPS: u32 = 0x0016_0024;
    pub const IOCTL_PAR_GET_DEFAULT_MODES: u32 = 0x0016_0028;
    pub const IOCTL_PAR_QUERY_RAW_DEVICE_ID: u32 = 0x0016_0030;
    pub const IOCTL_PAR_IS_PORT_FREE: u32 = 0x0016_0054;
}

#[allow(clippy::wildcard_imports)] // the table below names every constant
use ioctl::*;

/// The codes of 2.2.2.6 with their names and the port kind they belong to (the serial group is the
/// first 37 rows of the specification's table, the parallel and IEEE 1284 group the last 12).
pub const IOCTLS: [(u32, &str, PortKind); 49] = [
    (
        IOCTL_SERIAL_SET_BAUD_RATE,
        "IOCTL_SERIAL_SET_BAUD_RATE",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_BAUD_RATE,
        "IOCTL_SERIAL_GET_BAUD_RATE",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_LINE_CONTROL,
        "IOCTL_SERIAL_SET_LINE_CONTROL",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_LINE_CONTROL,
        "IOCTL_SERIAL_GET_LINE_CONTROL",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_TIMEOUTS,
        "IOCTL_SERIAL_SET_TIMEOUTS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_TIMEOUTS,
        "IOCTL_SERIAL_GET_TIMEOUTS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_CHARS,
        "IOCTL_SERIAL_SET_CHARS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_CHARS,
        "IOCTL_SERIAL_GET_CHARS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_DTR,
        "IOCTL_SERIAL_SET_DTR",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_CLR_DTR,
        "IOCTL_SERIAL_CLR_DTR",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_RESET_DEVICE,
        "IOCTL_SERIAL_RESET_DEVICE",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_RTS,
        "IOCTL_SERIAL_SET_RTS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_CLR_RTS,
        "IOCTL_SERIAL_CLR_RTS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_XOFF,
        "IOCTL_SERIAL_SET_XOFF",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_XON,
        "IOCTL_SERIAL_SET_XON",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_BREAK_ON,
        "IOCTL_SERIAL_SET_BREAK_ON",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_BREAK_OFF,
        "IOCTL_SERIAL_SET_BREAK_OFF",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_QUEUE_SIZE,
        "IOCTL_SERIAL_SET_QUEUE_SIZE",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_WAIT_MASK,
        "IOCTL_SERIAL_GET_WAIT_MASK",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_WAIT_MASK,
        "IOCTL_SERIAL_SET_WAIT_MASK",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_WAIT_ON_MASK,
        "IOCTL_SERIAL_WAIT_ON_MASK",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_IMMEDIATE_CHAR,
        "IOCTL_SERIAL_IMMEDIATE_CHAR",
        PortKind::Serial,
    ),
    (IOCTL_SERIAL_PURGE, "IOCTL_SERIAL_PURGE", PortKind::Serial),
    (
        IOCTL_SERIAL_GET_HANDFLOW,
        "IOCTL_SERIAL_GET_HANDFLOW",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_HANDFLOW,
        "IOCTL_SERIAL_SET_HANDFLOW",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_MODEMSTATUS,
        "IOCTL_SERIAL_GET_MODEMSTATUS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_DTRRTS,
        "IOCTL_SERIAL_GET_DTRRTS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_COMMSTATUS,
        "IOCTL_SERIAL_GET_COMMSTATUS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_PROPERTIES,
        "IOCTL_SERIAL_GET_PROPERTIES",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_XOFF_COUNTER,
        "IOCTL_SERIAL_XOFF_COUNTER",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_LSRMST_INSERT,
        "IOCTL_SERIAL_LSRMST_INSERT",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_CONFIG_SIZE,
        "IOCTL_SERIAL_CONFIG_SIZE",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_STATS,
        "IOCTL_SERIAL_GET_STATS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_CLEAR_STATS,
        "IOCTL_SERIAL_CLEAR_STATS",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_GET_MODEM_CONTROL,
        "IOCTL_SERIAL_GET_MODEM_CONTROL",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_MODEM_CONTROL,
        "IOCTL_SERIAL_SET_MODEM_CONTROL",
        PortKind::Serial,
    ),
    (
        IOCTL_SERIAL_SET_FIFO_CONTROL,
        "IOCTL_SERIAL_SET_FIFO_CONTROL",
        PortKind::Serial,
    ),
    (
        IOCTL_PAR_QUERY_INFORMATION,
        "IOCTL_PAR_QUERY_INFORMATION",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_SET_INFORMATION,
        "IOCTL_PAR_SET_INFORMATION",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_QUERY_DEVICE_ID,
        "IOCTL_PAR_QUERY_DEVICE_ID",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_QUERY_DEVICE_ID_SIZE,
        "IOCTL_PAR_QUERY_DEVICE_ID_SIZE",
        PortKind::Parallel,
    ),
    (
        IOCTL_IEEE1284_GET_MODE,
        "IOCTL_IEEE1284_GET_MODE",
        PortKind::Parallel,
    ),
    (
        IOCTL_IEEE1284_NEGOTIATE,
        "IOCTL_IEEE1284_NEGOTIATE",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_SET_WRITE_ADDRESS,
        "IOCTL_PAR_SET_WRITE_ADDRESS",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_SET_READ_ADDRESS,
        "IOCTL_PAR_SET_READ_ADDRESS",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_GET_DEVICE_CAPS,
        "IOCTL_PAR_GET_DEVICE_CAPS",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_GET_DEFAULT_MODES,
        "IOCTL_PAR_GET_DEFAULT_MODES",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_QUERY_RAW_DEVICE_ID,
        "IOCTL_PAR_QUERY_RAW_DEVICE_ID",
        PortKind::Parallel,
    ),
    (
        IOCTL_PAR_IS_PORT_FREE,
        "IOCTL_PAR_IS_PORT_FREE",
        PortKind::Parallel,
    ),
];

/// What 2.2.2.6 says of an `IoControlCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoctlInfo {
    /// The name in the table.
    pub name: &'static str,
    /// The port kind the code belongs to.
    pub kind: PortKind,
}

/// The table entry of `code`, when 2.2.2.6 lists it.
#[must_use]
pub fn ioctl_info(code: u32) -> Option<IoctlInfo> {
    IOCTLS
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|&(_, name, kind)| IoctlInfo { name, kind })
}

// ---------------------------------------------------------------------------------------------
// The backend and the client.
// ---------------------------------------------------------------------------------------------

/// The answer of a backend call that may not finish at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply<T> {
    /// The call finished: its value or the NTSTATUS to answer with.
    Ready(Result<T, NtStatus>),
    /// The call has not finished; the caller finishes it with [`PortClient::complete`] (or it is
    /// cancelled when the file closes).
    Pending,
}

/// The local port, supplied by the caller. Every call is one request the server made. All calls name
/// the `file_id` the client assigned at create, so a backend can serve several opens.
pub trait PortBackend {
    /// Open the port (3.2.5.1.2).
    ///
    /// # Errors
    /// The NTSTATUS to answer the create with.
    fn open(&mut self, file_id: u32) -> Result<(), NtStatus>;

    /// Close the port instance. Called after the file's pending operations were cancelled.
    fn close(&mut self, file_id: u32);

    /// Read at most `max` octets (3.2.5.1.4). A partial result is allowed; more than `max` octets is
    /// refused by the client.
    fn read(&mut self, file_id: u32, max: usize) -> Reply<Vec<u8>>;

    /// Write `data` (3.2.5.1.5); the value is the number of octets written.
    ///
    /// # Errors
    /// The NTSTATUS to answer with.
    fn write(&mut self, file_id: u32, data: &[u8]) -> Result<usize, NtStatus>;

    /// Perform the device control `ioctl` (3.2.5.1.6) with `input`; the answer may hold at most
    /// `max_output` octets. The buffers are opaque to the client.
    fn control(
        &mut self,
        file_id: u32,
        ioctl: u32,
        input: &[u8],
        max_output: usize,
    ) -> Reply<Vec<u8>>;

    /// Cancel the pending operation of `completion_id`: its completion has been answered with
    /// `STATUS_CANCELLED` by the client. Default: nothing to do.
    fn cancel(&mut self, file_id: u32, completion_id: u32) {
        let _ = (file_id, completion_id);
    }
}

/// Bounds of a [`PortClient`] (this crate's: the specification states none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortLimits {
    /// Most files open at once.
    pub max_open: usize,
    /// Most operations pending at once.
    pub max_pending: usize,
    /// Largest read served; a larger request is served as a read of this size (partial reads are
    /// allowed, 3.2.5.1.9).
    pub max_read: usize,
    /// Largest write accepted; a larger one is answered `STATUS_INSUFFICIENT_RESOURCES`.
    pub max_write: usize,
    /// Largest device control input accepted, in octets.
    pub max_control_input: usize,
    /// Largest device control output served: the request's `OutputBufferLength` is lowered to it.
    pub max_control_output: usize,
    /// Pass an `IoControlCode` that 2.2.2.6 does not list for this port kind to the backend (what
    /// Windows does, Appendix A note 2). Default `false`: such a code is answered
    /// `STATUS_INVALID_DEVICE_REQUEST` without reaching the backend.
    pub allow_unlisted_ioctls: bool,
}

impl Default for PortLimits {
    fn default() -> Self {
        Self {
            max_open: 4,
            max_pending: 16,
            max_read: 1 << 20,
            max_write: 1 << 20,
            max_control_input: 64 << 10,
            max_control_output: 64 << 10,
            allow_unlisted_ioctls: false,
        }
    }
}

/// What [`PortClient::handle_pdu`] and [`PortClient::complete`] produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    /// Send these completions, in order, on the `RDPDR` channel. Empty when the request is pending.
    Completions(Vec<IoCompletion>),
    /// The PDU is not for this port: route it elsewhere.
    NotMine,
}

#[derive(Clone, Copy)]
enum PendingKind {
    Read,
    Control,
}

struct Pending {
    completion_id: u32,
    file_id: u32,
    kind: PendingKind,
    max: usize,
}

/// The client of one redirected port. Route a `PDU` to it by [`Self::device_id`].
pub struct PortClient<B: PortBackend> {
    kind: PortKind,
    device_id: u32,
    backend: B,
    limits: PortLimits,
    open: Vec<u32>,
    pending: Vec<Pending>,
    next_file_id: u32,
}

impl<B: PortBackend> fmt::Debug for PortClient<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortClient")
            .field("kind", &self.kind)
            .field("device_id", &self.device_id)
            .field("open", &self.open.len())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

fn failure(body: &RequestBody) -> CompletionBody {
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
        RequestBody::Close | RequestBody::Other { .. } => CompletionBody::Close,
    }
}

fn one(req: &IoRequest, status: NtStatus, body: CompletionBody) -> Handled {
    Handled::Completions(alloc::vec![IoCompletion {
        device_id: req.device_id,
        completion_id: req.completion_id,
        io_status: status,
        body,
    }])
}

impl<B: PortBackend> PortClient<B> {
    /// A client for the port announced as `device_id`, with the default limits.
    #[must_use]
    pub fn new(kind: PortKind, device_id: u32, backend: B) -> Self {
        Self::with_limits(kind, device_id, backend, PortLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(kind: PortKind, device_id: u32, backend: B, limits: PortLimits) -> Self {
        Self {
            kind,
            device_id,
            backend,
            limits,
            open: Vec::new(),
            pending: Vec::new(),
            next_file_id: 1,
        }
    }

    /// The port's `DeviceId`.
    #[must_use]
    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    /// The port's kind.
    #[must_use]
    pub fn kind(&self) -> PortKind {
        self.kind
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

    /// The number of open files.
    #[must_use]
    pub fn open_files(&self) -> usize {
        self.open.len()
    }

    /// The number of pending operations.
    #[must_use]
    pub fn pending_requests(&self) -> usize {
        self.pending.len()
    }

    /// End every open file through the backend (cancelling what is pending on it) without answering anything: the
    /// device was removed or the sequence restarted, so the requests are gone (MS-RDPEFS 3.2.5.2.2).
    pub fn close_all(&mut self) {
        for p in core::mem::take(&mut self.pending) {
            self.backend.cancel(p.file_id, p.completion_id);
        }
        for f in core::mem::take(&mut self.open) {
            self.backend.close(f);
        }
    }

    /// The `DEVICE_ANNOUNCE` entry for this port under `name`.
    ///
    /// # Errors
    /// As [`port_announce`].
    pub fn announce(&self, name: &str) -> Result<DeviceAnnounce, Error> {
        port_announce(self.kind, self.device_id, name)
    }

    fn listed(&self, ioctl: u32) -> bool {
        ioctl_info(ioctl).is_some_and(|i| i.kind == self.kind)
    }

    /// Serve a device control: `(IoStatus, OutputBuffer)` for `ioctl` with `in_data`, the output
    /// capped at [`PortLimits::max_control_output`]. A code that 2.2.2.6 does not list for this port
    /// kind is `STATUS_INVALID_DEVICE_REQUEST` unless [`PortLimits::allow_unlisted_ioctls`]; an input
    /// over [`PortLimits::max_control_input`] is `STATUS_INVALID_PARAMETER`; a backend failure is its
    /// status with no output.
    ///
    /// This uses the first open file (the backend's `file_id` 0 when none is open); the I/O path of
    /// [`Self::handle_pdu`] names the file of the request.
    ///
    /// # Errors
    /// [`Error::TooLong`] when the backend returned more octets than the cap (the status and output
    /// cannot be trusted), and [`Error::Unsupported`] when the backend left the call pending (a pending
    /// call needs the request path, which can finish it later).
    pub fn handle_device_control(
        &mut self,
        ioctl: u32,
        in_data: &[u8],
    ) -> Result<(NtStatus, Vec<u8>), Error> {
        let max = self.limits.max_control_output;
        let file = self.open.first().copied().unwrap_or(0);
        self.control_now(file, ioctl, in_data, max)
    }

    /// As [`Self::handle_device_control`] with the request's `OutputBufferLength`.
    ///
    /// # Errors
    /// As [`Self::handle_device_control`].
    pub fn handle_device_control_bounded(
        &mut self,
        ioctl: u32,
        in_data: &[u8],
        output_len: usize,
    ) -> Result<(NtStatus, Vec<u8>), Error> {
        let max = output_len.min(self.limits.max_control_output);
        let file = self.open.first().copied().unwrap_or(0);
        self.control_now(file, ioctl, in_data, max)
    }

    fn control_now(
        &mut self,
        file: u32,
        ioctl: u32,
        in_data: &[u8],
        max: usize,
    ) -> Result<(NtStatus, Vec<u8>), Error> {
        match self.control_call(file, ioctl, in_data, max) {
            Ok(Reply::Ready(Ok(out))) => Ok((NtStatus::SUCCESS, out)),
            Ok(Reply::Ready(Err(s))) | Err(Refusal::Status(s)) => Ok((s, Vec::new())),
            Ok(Reply::Pending) => Err(Error::Unsupported("pending device control")),
            Err(Refusal::Backend) => Err(Error::TooLong("device control output")),
        }
    }

    fn control_call(
        &mut self,
        file: u32,
        ioctl: u32,
        in_data: &[u8],
        max: usize,
    ) -> Result<Reply<Vec<u8>>, Refusal> {
        if !self.limits.allow_unlisted_ioctls && !self.listed(ioctl) {
            return Err(Refusal::Status(NtStatus::INVALID_DEVICE_REQUEST));
        }
        if in_data.len() > self.limits.max_control_input {
            return Err(Refusal::Status(NtStatus::INVALID_PARAMETER));
        }
        let reply = self.backend.control(file, ioctl, in_data, max);
        if let Reply::Ready(Ok(out)) = &reply {
            if out.len() > max {
                return Err(Refusal::Backend);
            }
        }
        Ok(reply)
    }

    /// Handle one `RDPDR` PDU. Only I/O requests for this port's `DeviceId` are served; anything
    /// else is [`Handled::NotMine`].
    ///
    /// # Errors
    /// None today (hostile requests are answered with failure statuses); the type leaves room for
    /// the caller's own policy and matches [`crate::rdpepc::PrinterClient::handle_pdu`].
    pub fn handle_pdu(&mut self, pdu: &Pdu) -> Result<Handled, Error> {
        match pdu {
            Pdu::IoRequest(req) if req.device_id == self.device_id => Ok(self.handle_io(req)),
            _ => Ok(Handled::NotMine),
        }
    }

    fn alloc_file_id(&mut self) -> Option<u32> {
        for _ in 0..=self.open.len() {
            let id = self.next_file_id;
            self.next_file_id = self.next_file_id.checked_add(1).unwrap_or(1);
            if id != 0 && !self.open.contains(&id) {
                return Some(id);
            }
        }
        None
    }

    #[allow(clippy::too_many_lines)] // one arm per function of 3.2.5.1, as in the specification
    fn handle_io(&mut self, req: &IoRequest) -> Handled {
        let unsuccessful = || one(req, NtStatus::UNSUCCESSFUL, failure(&req.body));
        match &req.body {
            // The create parameters are opaque to this protocol (2.2.2.2) and PathLength is 0.
            RequestBody::Create(_) => {
                if self.open.len() >= self.limits.max_open {
                    return one(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                }
                let Some(file_id) = self.alloc_file_id() else {
                    return one(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                };
                match self.backend.open(file_id) {
                    Ok(()) => {
                        self.open.push(file_id);
                        one(
                            req,
                            NtStatus::SUCCESS,
                            CompletionBody::Create {
                                file_id,
                                information: 0, // MUST be 0 (3.2.5.1.7)
                            },
                        )
                    }
                    Err(s) => one(req, s, failure(&req.body)),
                }
            }
            RequestBody::Close => {
                if !self.open.contains(&req.file_id) {
                    return unsuccessful();
                }
                // Pending operations are cancelled first (3.2.5.1.3), each answered on its own.
                let mut out = Vec::new();
                let (gone, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.pending)
                    .into_iter()
                    .partition(|p| p.file_id == req.file_id);
                self.pending = kept;
                for p in gone {
                    self.backend.cancel(p.file_id, p.completion_id);
                    out.push(IoCompletion {
                        device_id: self.device_id,
                        completion_id: p.completion_id,
                        io_status: NtStatus::CANCELLED,
                        body: match p.kind {
                            PendingKind::Read => CompletionBody::Read(Vec::new()),
                            PendingKind::Control => CompletionBody::DeviceControl(Vec::new()),
                        },
                    });
                }
                self.open.retain(|&f| f != req.file_id);
                self.backend.close(req.file_id);
                out.push(IoCompletion {
                    device_id: req.device_id,
                    completion_id: req.completion_id,
                    io_status: NtStatus::SUCCESS,
                    body: CompletionBody::Close,
                });
                Handled::Completions(out)
            }
            // A non-zero `Offset` MUST be ignored (3.2.5.1.4); the length is a request, and a partial
            // result is allowed (3.2.5.1.9).
            RequestBody::Read { length, .. } => {
                if !self.open.contains(&req.file_id) {
                    return unsuccessful();
                }
                let max = (*length as usize).min(self.limits.max_read);
                match self.backend.read(req.file_id, max) {
                    Reply::Ready(Ok(data)) if data.len() <= max => {
                        one(req, NtStatus::SUCCESS, CompletionBody::Read(data))
                    }
                    // More than was asked for: the response MUST NOT say so (3.2.5.1.9).
                    Reply::Ready(Ok(_)) => unsuccessful(),
                    Reply::Ready(Err(s)) => one(req, s, failure(&req.body)),
                    Reply::Pending => self.hold(req, PendingKind::Read, max),
                }
            }
            RequestBody::Write { data, .. } => {
                if !self.open.contains(&req.file_id) {
                    return unsuccessful();
                }
                if data.len() > self.limits.max_write {
                    return one(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                }
                match self.backend.write(req.file_id, data) {
                    Ok(n) if n <= data.len() => one(
                        req,
                        NtStatus::SUCCESS,
                        CompletionBody::Write {
                            length: u32::try_from(n).unwrap_or(u32::MAX),
                        },
                    ),
                    Ok(_) => unsuccessful(),
                    Err(s) => one(req, s, failure(&req.body)),
                }
            }
            RequestBody::DeviceControl {
                output_buffer_length,
                io_control_code,
                input,
            } => {
                if !self.open.contains(&req.file_id) {
                    return unsuccessful();
                }
                let max = (*output_buffer_length as usize).min(self.limits.max_control_output);
                match self.control_call(req.file_id, *io_control_code, input, max) {
                    Ok(Reply::Ready(Ok(out))) => {
                        one(req, NtStatus::SUCCESS, CompletionBody::DeviceControl(out))
                    }
                    Ok(Reply::Ready(Err(s))) | Err(Refusal::Status(s)) => {
                        one(req, s, failure(&req.body))
                    }
                    Ok(Reply::Pending) => self.hold(req, PendingKind::Control, max),
                    Err(Refusal::Backend) => unsuccessful(),
                }
            }
            _ => unsuccessful(),
        }
    }

    fn hold(&mut self, req: &IoRequest, kind: PendingKind, max: usize) -> Handled {
        if self.pending.len() >= self.limits.max_pending
            || self
                .pending
                .iter()
                .any(|p| p.completion_id == req.completion_id)
        {
            self.backend.cancel(req.file_id, req.completion_id);
            return one(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
        }
        self.pending.push(Pending {
            completion_id: req.completion_id,
            file_id: req.file_id,
            kind,
            max,
        });
        Handled::Completions(Vec::new())
    }

    /// Finish the pending operation of `completion_id` with the backend's result. The value is the
    /// octets read or returned by the control; on failure the output is empty.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no operation with that `completion_id` is pending (it was finished,
    /// cancelled by a close, or never held), and [`Error::TooLong`] when the value is longer than the
    /// request allowed (the operation stays pending: finish it again with a valid result).
    pub fn complete(
        &mut self,
        completion_id: u32,
        result: Result<Vec<u8>, NtStatus>,
    ) -> Result<IoCompletion, Error> {
        let at = self
            .pending
            .iter()
            .position(|p| p.completion_id == completion_id)
            .ok_or(Error::Invalid("no such pending request"))?;
        if let Ok(v) = &result {
            if v.len() > self.pending[at].max {
                return Err(Error::TooLong("completion data"));
            }
        }
        let p = self.pending.remove(at);
        let (status, data) = match result {
            Ok(v) => (NtStatus::SUCCESS, v),
            Err(s) => (s, Vec::new()),
        };
        Ok(IoCompletion {
            device_id: self.device_id,
            completion_id,
            io_status: status,
            body: match p.kind {
                PendingKind::Read => CompletionBody::Read(data),
                PendingKind::Control => CompletionBody::DeviceControl(data),
            },
        })
    }
}

enum Refusal {
    /// Answer with this status; the backend was not (or not successfully) called.
    Status(NtStatus),
    /// The backend broke its contract.
    Backend,
}

// ---------------------------------------------------------------------------------------------
// The port device of an `rdpdr::Session`.
// ---------------------------------------------------------------------------------------------

/// A [`PortClient`] with the name it is announced under, for [`crate::rdpdr::Session::attach_device`].
///
/// Requests for the port's `DeviceId` go to the client; a read or device control the backend leaves
/// [`Reply::Pending`] is held by the session and finished with
/// [`crate::rdpdr::Session::complete_request`] and [`crate::rdpdr::DeferredResult::Data`].
pub struct PortDevice<B: PortBackend> {
    client: PortClient<B>,
    name: String,
}

impl<B: PortBackend> fmt::Debug for PortDevice<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortDevice")
            .field("name", &self.name)
            .field("client", &self.client)
            .finish()
    }
}

impl<B: PortBackend> PortDevice<B> {
    /// Announce `client` as `name` (`COM1`, `LPT1`: see [`port_announce`] for what is valid).
    ///
    /// # Errors
    /// As [`port_announce`]: a name the `PreferredDosName` cannot carry.
    pub fn new(client: PortClient<B>, name: &str) -> Result<Self, Error> {
        client.announce(name)?;
        Ok(Self {
            client,
            name: name.into(),
        })
    }

    /// The client.
    #[must_use]
    pub fn client(&self) -> &PortClient<B> {
        &self.client
    }

    /// The client, mutably.
    pub fn client_mut(&mut self) -> &mut PortClient<B> {
        &mut self.client
    }
}

impl<B: PortBackend + 'static> DeviceHandler for PortDevice<B> {
    fn announces(&self) -> Result<Vec<DeviceAnnounce>, Error> {
        Ok(alloc::vec![self.client.announce(&self.name)?])
    }

    fn serves(&self, device_id: u32) -> bool {
        device_id == self.client.device_id
    }

    fn handle_io(&mut self, req: &IoRequest) -> Result<DeviceOutput, Error> {
        match self.client.handle_io(req) {
            Handled::Completions(c) if c.is_empty() => Ok(DeviceOutput {
                held: alloc::vec![HeldRequest {
                    device_id: req.device_id,
                    file_id: req.file_id,
                    completion_id: req.completion_id,
                }],
                ..DeviceOutput::default()
            }),
            Handled::Completions(c) => Ok(DeviceOutput {
                completions: c,
                ..DeviceOutput::default()
            }),
            Handled::NotMine => Err(Error::Invalid("request for another device")),
        }
    }

    fn complete(
        &mut self,
        device_id: u32,
        completion_id: u32,
        result: DeferredResult,
    ) -> Result<DeviceOutput, Error> {
        if device_id != self.client.device_id {
            return Err(Error::Invalid("not this port"));
        }
        let DeferredResult::Data(r) = result else {
            return Err(Error::Invalid(
                "a port request is finished with data or a status",
            ));
        };
        let c = self.client.complete(completion_id, r)?;
        Ok(DeviceOutput {
            completions: alloc::vec![c],
            ..DeviceOutput::default()
        })
    }

    fn remove(&mut self, _device_id: u32) {
        self.client.close_all();
    }

    fn release(&mut self) {
        self.client.close_all();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
