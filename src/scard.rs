//! Smart card redirection (MS-RDPESC): the NDR-encoded call and return structures that ride in `IRP_MJ_DEVICE_CONTROL`
//! requests on a smart card device of the `RDPDR` channel ([`crate::rdpdr`]), typed [`Call`] and [`Return`] enums, and a
//! sans-I/O [`ScardClient`] that hands each decoded call to a caller-supplied [`SmartCardBackend`] and encodes the answer.
//!
//! The crate talks to no card and no reader. The trait is how the caller supplies PC/SC behaviour (a real resource manager,
//! a software token, a test double); the client only decodes, checks, dispatches and encodes. The system's resource manager
//! is served by the separate crate `tools/rdpkit-pcsc`, over `pcsckit`.
//!
//! # Layers
//!
//! 1. **Type serialization version 1** (MS-RPCE 2.2.6): an 8-octet common header (`01 10 08 00 CC CC CC CC`), an 8-octet
//!    private header holding `ObjectBufferLength`, then the NDR body, padded to a multiple of eight octets.
//! 2. **A small NDR 2.0 reader and writer** (private) limited to what 2.2 and Appendix A of MS-RDPESC need: little-endian
//!    unsigned 32-bit integers, `byte` arrays of fixed size, conformant byte arrays and arrays of structures behind
//!    `unique` pointers (the interface's `pointer_default`), conformant and varying strings (`[string]`), the 16-octet UUID,
//!    four-octet alignment, referent ids, and the deferral of every pointee to the end of the top-level structure.
//! 3. **[`Call`] and [`Return`]**: one variant per structure of 2.2.2 and 2.2.3, selected by `IoControlCode` ([`ioctl`]).
//! 4. **[`ScardClient`]**: the protocol server of MS-RDPESC (the RDP client). It keeps `rgSCardContextList` (3.1.1) and
//!    answers every call from the backend's result, applying the buffer-size rules of 2.2.2.3, 2.2.2.4, 2.2.2.17,
//!    2.2.2.18 and 2.2.2.21.
//!
//! # Wiring to `rdpdr`
//!
//! A smart card device is announced with `DeviceAnnounce::smart_card` (`RDPDR_DTYP_SMARTCARD`). Its requests arrive as
//! `RequestBody::DeviceControl { io_control_code, input, output_buffer_length }`. The owner of `rdpdr` forwards them:
//!
//! ```text
//! let (status, out) = match scard.handle_device_control(io_control_code, &input) {
//!     Ok(reply) => reply,
//!     Err(_) => return,                     // an unknown IOCTL: 3.1.4 says "dropped without a reply"
//! };
//! if out.len() > output_buffer_length as usize {
//!     // STATUS_BUFFER_TOO_SMALL with an empty buffer; the server retries with a doubled length (3.2.5.2)
//! }
//! // otherwise complete with `CompletionBody::DeviceControl(out)` and `status`
//! ```
//!
//! `status` is `STATUS_SUCCESS` with the encoded return structure, or an error `NtStatus` with an empty buffer when the
//! input could not be decoded (3.1.4 step 4). The `SCARD_*` result of the call itself is inside the return structure.
//! Calls that block on the real resource manager (`GetStatusChange` with a timeout, `BeginTransaction`) are
//! answered by the backend synchronously; completing them later is not modelled (see `ROADMAP.md`).
//!
//! # Untrusted data
//!
//! Card and reader data (ATRs, command and response APDUs, attributes, cache entries, context and handle tokens) is
//! carried in [`Bytes`], whose `Debug` prints a length only. Every count is checked against the `range` of the IDL
//! before anything is allocated; every pointee is read from the buffer, so no allocation exceeds the input. Errors carry
//! static text. No panic on any input.
//!
//! See `docs/notes/scard.md` for what was read, which readings are this crate's choice and what is unverified.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::rdpdr::{
    self, CompletionBody, DeferredResult, DeviceAnnounce, DeviceHandler, DeviceOutput, HeldRequest,
    IoCompletion, NtStatus, RequestBody,
};
use core::any::Any;

// ---------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------

/// `IoControlCode` values (3.1.4, "IOCTL Processing Rules").
#[allow(missing_docs)] // the names are the specification's own
pub mod ioctl {
    pub const SCARD_IOCTL_ESTABLISHCONTEXT: u32 = 0x0009_0014;
    pub const SCARD_IOCTL_RELEASECONTEXT: u32 = 0x0009_0018;
    pub const SCARD_IOCTL_ISVALIDCONTEXT: u32 = 0x0009_001C;
    pub const SCARD_IOCTL_LISTREADERGROUPSA: u32 = 0x0009_0020;
    pub const SCARD_IOCTL_LISTREADERGROUPSW: u32 = 0x0009_0024;
    pub const SCARD_IOCTL_LISTREADERSA: u32 = 0x0009_0028;
    pub const SCARD_IOCTL_LISTREADERSW: u32 = 0x0009_002C;
    pub const SCARD_IOCTL_INTRODUCEREADERGROUPA: u32 = 0x0009_0050;
    pub const SCARD_IOCTL_INTRODUCEREADERGROUPW: u32 = 0x0009_0054;
    pub const SCARD_IOCTL_FORGETREADERGROUPA: u32 = 0x0009_0058;
    pub const SCARD_IOCTL_FORGETREADERGROUPW: u32 = 0x0009_005C;
    pub const SCARD_IOCTL_INTRODUCEREADERA: u32 = 0x0009_0060;
    pub const SCARD_IOCTL_INTRODUCEREADERW: u32 = 0x0009_0064;
    pub const SCARD_IOCTL_FORGETREADERA: u32 = 0x0009_0068;
    pub const SCARD_IOCTL_FORGETREADERW: u32 = 0x0009_006C;
    pub const SCARD_IOCTL_ADDREADERTOGROUPA: u32 = 0x0009_0070;
    pub const SCARD_IOCTL_ADDREADERTOGROUPW: u32 = 0x0009_0074;
    pub const SCARD_IOCTL_REMOVEREADERFROMGROUPA: u32 = 0x0009_0078;
    pub const SCARD_IOCTL_REMOVEREADERFROMGROUPW: u32 = 0x0009_007C;
    pub const SCARD_IOCTL_LOCATECARDSA: u32 = 0x0009_0098;
    pub const SCARD_IOCTL_LOCATECARDSW: u32 = 0x0009_009C;
    pub const SCARD_IOCTL_GETSTATUSCHANGEA: u32 = 0x0009_00A0;
    pub const SCARD_IOCTL_GETSTATUSCHANGEW: u32 = 0x0009_00A4;
    pub const SCARD_IOCTL_CANCEL: u32 = 0x0009_00A8;
    pub const SCARD_IOCTL_CONNECTA: u32 = 0x0009_00AC;
    pub const SCARD_IOCTL_CONNECTW: u32 = 0x0009_00B0;
    pub const SCARD_IOCTL_RECONNECT: u32 = 0x0009_00B4;
    pub const SCARD_IOCTL_DISCONNECT: u32 = 0x0009_00B8;
    pub const SCARD_IOCTL_BEGINTRANSACTION: u32 = 0x0009_00BC;
    pub const SCARD_IOCTL_ENDTRANSACTION: u32 = 0x0009_00C0;
    pub const SCARD_IOCTL_STATE: u32 = 0x0009_00C4;
    pub const SCARD_IOCTL_STATUSA: u32 = 0x0009_00C8;
    pub const SCARD_IOCTL_STATUSW: u32 = 0x0009_00CC;
    pub const SCARD_IOCTL_TRANSMIT: u32 = 0x0009_00D0;
    pub const SCARD_IOCTL_CONTROL: u32 = 0x0009_00D4;
    pub const SCARD_IOCTL_GETATTRIB: u32 = 0x0009_00D8;
    pub const SCARD_IOCTL_SETATTRIB: u32 = 0x0009_00DC;
    pub const SCARD_IOCTL_ACCESSSTARTEDEVENT: u32 = 0x0009_00E0;
    /// "Not used" (3.1.4.46): not accepted.
    pub const SCARD_IOCTL_RELEASETARTEDEVENT: u32 = 0x0009_00E4;
    pub const SCARD_IOCTL_LOCATECARDSBYATRA: u32 = 0x0009_00E8;
    pub const SCARD_IOCTL_LOCATECARDSBYATRW: u32 = 0x0009_00EC;
    pub const SCARD_IOCTL_READCACHEA: u32 = 0x0009_00F0;
    pub const SCARD_IOCTL_READCACHEW: u32 = 0x0009_00F4;
    pub const SCARD_IOCTL_WRITECACHEA: u32 = 0x0009_00F8;
    pub const SCARD_IOCTL_WRITECACHEW: u32 = 0x0009_00FC;
    pub const SCARD_IOCTL_GETTRANSMITCOUNT: u32 = 0x0009_0100;
    pub const SCARD_IOCTL_GETREADERICON: u32 = 0x0009_0104;
    pub const SCARD_IOCTL_GETDEVICETYPEID: u32 = 0x0009_0108;

    /// Every `IoControlCode` this module accepts, in function-number order (5 to 66, 3.1.4), without function 57: 47 values.
    pub const ALL: &[u32] = &[
        SCARD_IOCTL_ESTABLISHCONTEXT,
        SCARD_IOCTL_RELEASECONTEXT,
        SCARD_IOCTL_ISVALIDCONTEXT,
        SCARD_IOCTL_LISTREADERGROUPSA,
        SCARD_IOCTL_LISTREADERGROUPSW,
        SCARD_IOCTL_LISTREADERSA,
        SCARD_IOCTL_LISTREADERSW,
        SCARD_IOCTL_INTRODUCEREADERGROUPA,
        SCARD_IOCTL_INTRODUCEREADERGROUPW,
        SCARD_IOCTL_FORGETREADERGROUPA,
        SCARD_IOCTL_FORGETREADERGROUPW,
        SCARD_IOCTL_INTRODUCEREADERA,
        SCARD_IOCTL_INTRODUCEREADERW,
        SCARD_IOCTL_FORGETREADERA,
        SCARD_IOCTL_FORGETREADERW,
        SCARD_IOCTL_ADDREADERTOGROUPA,
        SCARD_IOCTL_ADDREADERTOGROUPW,
        SCARD_IOCTL_REMOVEREADERFROMGROUPA,
        SCARD_IOCTL_REMOVEREADERFROMGROUPW,
        SCARD_IOCTL_LOCATECARDSA,
        SCARD_IOCTL_LOCATECARDSW,
        SCARD_IOCTL_GETSTATUSCHANGEA,
        SCARD_IOCTL_GETSTATUSCHANGEW,
        SCARD_IOCTL_CANCEL,
        SCARD_IOCTL_CONNECTA,
        SCARD_IOCTL_CONNECTW,
        SCARD_IOCTL_RECONNECT,
        SCARD_IOCTL_DISCONNECT,
        SCARD_IOCTL_BEGINTRANSACTION,
        SCARD_IOCTL_ENDTRANSACTION,
        SCARD_IOCTL_STATE,
        SCARD_IOCTL_STATUSA,
        SCARD_IOCTL_STATUSW,
        SCARD_IOCTL_TRANSMIT,
        SCARD_IOCTL_CONTROL,
        SCARD_IOCTL_GETATTRIB,
        SCARD_IOCTL_SETATTRIB,
        SCARD_IOCTL_ACCESSSTARTEDEVENT,
        SCARD_IOCTL_LOCATECARDSBYATRA,
        SCARD_IOCTL_LOCATECARDSBYATRW,
        SCARD_IOCTL_READCACHEA,
        SCARD_IOCTL_READCACHEW,
        SCARD_IOCTL_WRITECACHEA,
        SCARD_IOCTL_WRITECACHEW,
        SCARD_IOCTL_GETTRANSMITCOUNT,
        SCARD_IOCTL_GETREADERICON,
        SCARD_IOCTL_GETDEVICETYPEID,
    ];

    /// Whether `code` is one of the accepted `IoControlCode` values.
    #[must_use]
    pub fn is_known(code: u32) -> bool {
        ALL.contains(&code)
    }
}

/// `SCARD_AUTOALLOCATE`: a buffer length meaning "any length" (2.2.2.3, 2.2.2.4, 2.2.2.17, 2.2.2.18, 2.2.2.21).
pub const SCARD_AUTOALLOCATE: u32 = 0xFFFF_FFFF;

/// `SCARD_SCOPE_*` (2.2.2.1).
#[allow(missing_docs)] // the names are the specification's own
pub mod scope {
    pub const SCARD_SCOPE_USER: u32 = 0;
    pub const SCARD_SCOPE_TERMINAL: u32 = 1;
    pub const SCARD_SCOPE_SYSTEM: u32 = 2;
}

/// `SCARD_STATE_*` (2.2.7), the 16-bit `State` subfield (the `Count` subfield is the upper half).
#[allow(missing_docs)] // the names are the specification's own
pub mod reader_state {
    pub const SCARD_STATE_UNAWARE: u32 = 0x0000;
    pub const SCARD_STATE_IGNORE: u32 = 0x0001;
    pub const SCARD_STATE_CHANGED: u32 = 0x0002;
    pub const SCARD_STATE_UNKNOWN: u32 = 0x0004;
    pub const SCARD_STATE_UNAVAILABLE: u32 = 0x0008;
    pub const SCARD_STATE_EMPTY: u32 = 0x0010;
    pub const SCARD_STATE_PRESENT: u32 = 0x0020;
    pub const SCARD_STATE_ATRMATCH: u32 = 0x0040;
    pub const SCARD_STATE_EXCLUSIVE: u32 = 0x0080;
    pub const SCARD_STATE_INUSE: u32 = 0x0100;
    pub const SCARD_STATE_MUTE: u32 = 0x0200;
    pub const SCARD_STATE_UNPOWERED: u32 = 0x0400;
}

/// `SCARD_*` card states (2.2.4), `SCARD_PROTOCOL_*` (2.2.5), `SCARD_SHARE_*` (2.2.6) and the dispositions of 2.2.2.15
/// and 2.2.2.16.
#[allow(missing_docs)] // the names are the specification's own
pub mod value {
    pub const SCARD_UNKNOWN: u32 = 0;
    pub const SCARD_ABSENT: u32 = 1;
    pub const SCARD_PRESENT: u32 = 2;
    pub const SCARD_SWALLOWED: u32 = 3;
    pub const SCARD_POWERED: u32 = 4;
    pub const SCARD_NEGOTIABLE: u32 = 5;
    pub const SCARD_SPECIFICMODE: u32 = 6;

    pub const SCARD_PROTOCOL_UNDEFINED: u32 = 0;
    pub const SCARD_PROTOCOL_T0: u32 = 1;
    pub const SCARD_PROTOCOL_T1: u32 = 2;
    pub const SCARD_PROTOCOL_TX: u32 = 3;
    pub const SCARD_PROTOCOL_RAW: u32 = 0x0001_0000;
    pub const SCARD_PROTOCOL_DEFAULT: u32 = 0x8000_0000;

    pub const SCARD_SHARE_EXCLUSIVE: u32 = 1;
    pub const SCARD_SHARE_SHARED: u32 = 2;
    pub const SCARD_SHARE_DIRECT: u32 = 3;

    pub const SCARD_LEAVE_CARD: u32 = 0;
    pub const SCARD_RESET_CARD: u32 = 1;
    pub const SCARD_UNPOWER_CARD: u32 = 2;
    pub const SCARD_EJECT_CARD: u32 = 3;
}

/// `STATUS_NO_MEMORY` (3.1.4 step 4), used when the input is over the policy limit.
const STATUS_NO_MEMORY: NtStatus = NtStatus(0xC000_0017);

// IDL ranges (Appendix A).
const MAX_CONTEXT: usize = 16;
const MAX_HANDLE: usize = 16;
const MAX_ATR: usize = 36;
const MAX_STATUS_ATR: usize = 32;
const MAX_MSZ: usize = 65_536;
const MAX_IO_EXTRA: usize = 1024;
const MAX_APDU: usize = 66_560;
const MAX_ATTR: usize = 65_536;
const MAX_CACHE: usize = 65_536;
const MAX_ICON: usize = 4_194_304;
const MAX_READERS_STATUS_CHANGE: usize = 11;
const MAX_READERS_LOCATE: usize = 10;
const MAX_ATR_MASKS: usize = 1000;
/// Longest `[string]` accepted, in characters (this crate's bound; the IDL has none).
const MAX_STRING_CHARS: usize = 4096;
/// First referent id; each later one is four higher (the usual NDR practice, not a requirement).
const FIRST_REFERENT: u32 = 0x0002_0000;

// ---------------------------------------------------------------------------------------------
// SCARD_* return codes (2.2.8).
// ---------------------------------------------------------------------------------------------

/// A `ReturnCode` (2.2.8): an `SCARD_*` value, or any Win32 error code the backend passes through (3.1.4: "no
/// specialized error codes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScardCode(pub u32);

macro_rules! scard_codes {
    ($($name:ident = $val:literal;)*) => {
        #[allow(missing_docs)] // the names are the specification's
        impl ScardCode {
            $(pub const $name: Self = Self($val);)*

            /// Every code of the table in 2.2.8, in the order the table lists them.
            pub const TABLE: &'static [Self] = &[$(Self::$name),*];

            /// The `SCARD_*` name of a code in the table of 2.2.8.
            #[must_use]
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($val => Some(concat!("SCARD_", stringify!($name))),)*
                    _ => None,
                }
            }
        }
    };
}

scard_codes! {
    S_SUCCESS = 0x0000_0000;
    F_INTERNAL_ERROR = 0x8010_0001;
    E_CANCELLED = 0x8010_0002;
    E_INVALID_HANDLE = 0x8010_0003;
    E_INVALID_PARAMETER = 0x8010_0004;
    E_INVALID_TARGET = 0x8010_0005;
    E_NO_MEMORY = 0x8010_0006;
    F_WAITED_TOO_LONG = 0x8010_0007;
    E_INSUFFICIENT_BUFFER = 0x8010_0008;
    E_UNKNOWN_READER = 0x8010_0009;
    E_TIMEOUT = 0x8010_000A;
    E_SHARING_VIOLATION = 0x8010_000B;
    E_NO_SMARTCARD = 0x8010_000C;
    E_UNKNOWN_CARD = 0x8010_000D;
    E_CANT_DISPOSE = 0x8010_000E;
    E_PROTO_MISMATCH = 0x8010_000F;
    E_NOT_READY = 0x8010_0010;
    E_INVALID_VALUE = 0x8010_0011;
    E_SYSTEM_CANCELLED = 0x8010_0012;
    F_COMM_ERROR = 0x8010_0013;
    F_UNKNOWN_ERROR = 0x8010_0014;
    E_INVALID_ATR = 0x8010_0015;
    E_NOT_TRANSACTED = 0x8010_0016;
    E_READER_UNAVAILABLE = 0x8010_0017;
    P_SHUTDOWN = 0x8010_0018;
    E_PCI_TOO_SMALL = 0x8010_0019;
    E_ICC_INSTALLATION = 0x8010_0020;
    E_ICC_CREATEORDER = 0x8010_0021;
    E_UNSUPPORTED_FEATURE = 0x8010_0022;
    E_DIR_NOT_FOUND = 0x8010_0023;
    E_FILE_NOT_FOUND = 0x8010_0024;
    E_NO_DIR = 0x8010_0025;
    E_READER_UNSUPPORTED = 0x8010_001A;
    E_DUPLICATE_READER = 0x8010_001B;
    E_CARD_UNSUPPORTED = 0x8010_001C;
    E_NO_SERVICE = 0x8010_001D;
    E_SERVICE_STOPPED = 0x8010_001E;
    E_UNEXPECTED = 0x8010_001F;
    E_NO_FILE = 0x8010_0026;
    E_NO_ACCESS = 0x8010_0027;
    E_WRITE_TOO_MANY = 0x8010_0028;
    E_BAD_SEEK = 0x8010_0029;
    E_INVALID_CHV = 0x8010_002A;
    E_UNKNOWN_RES_MSG = 0x8010_002B;
    E_NO_SUCH_CERTIFICATE = 0x8010_002C;
    E_CERTIFICATE_UNAVAILABLE = 0x8010_002D;
    E_NO_READERS_AVAILABLE = 0x8010_002E;
    E_COMM_DATA_LOST = 0x8010_002F;
    E_NO_KEY_CONTAINER = 0x8010_0030;
    E_SERVER_TOO_BUSY = 0x8010_0031;
    E_PIN_CACHE_EXPIRED = 0x8010_0032;
    E_NO_PIN_CACHE = 0x8010_0033;
    E_READ_ONLY_CARD = 0x8010_0034;
    W_UNSUPPORTED_CARD = 0x8010_0065;
    W_UNRESPONSIVE_CARD = 0x8010_0066;
    W_UNPOWERED_CARD = 0x8010_0067;
    W_RESET_CARD = 0x8010_0068;
    W_REMOVED_CARD = 0x8010_0069;
    W_SECURITY_VIOLATION = 0x8010_006A;
    W_WRONG_CHV = 0x8010_006B;
    W_CHV_BLOCKED = 0x8010_006C;
    W_EOF = 0x8010_006D;
    W_CANCELLED_BY_USER = 0x8010_006E;
    W_CARD_NOT_AUTHENTICATED = 0x8010_006F;
    W_CACHE_ITEM_NOT_FOUND = 0x8010_0070;
    W_CACHE_ITEM_STALE = 0x8010_0071;
    W_CACHE_ITEM_TOO_BIG = 0x8010_0072;
}

impl ScardCode {
    /// Whether the code is `SCARD_S_SUCCESS`.
    #[must_use]
    pub fn is_success(self) -> bool {
        self.0 == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Data types shared by calls and returns.
// ---------------------------------------------------------------------------------------------

/// Octets whose `Debug` prints a length only: card, reader and token data never reaches a log through `{:?}`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    /// The octets.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no octets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<&[u8]> for Bytes {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bytes({} octets)", self.0.len())
    }
}

/// `REDIR_SCARDCONTEXT` (2.2.1.1): an opaque token of at most 16 octets that only the client interprets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScardContext(Bytes);

impl ScardContext {
    /// A context token. At most 16 octets (the `range(0,16)` of `cbContext`).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] over 16 octets.
    pub fn new(token: &[u8]) -> Result<Self, Error> {
        if token.len() > MAX_CONTEXT {
            return Err(Error::TooLong("smart card context"));
        }
        Ok(Self(Bytes(token.to_vec())))
    }

    /// The token.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// `REDIR_SCARDHANDLE` (2.2.1.2): a context and an opaque handle token of at most 16 octets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScardHandle {
    context: ScardContext,
    handle: Bytes,
}

impl ScardHandle {
    /// A handle under `context`. At most 16 octets (the `range(0,16)` of `cbHandle`).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] over 16 octets.
    pub fn new(context: ScardContext, token: &[u8]) -> Result<Self, Error> {
        if token.len() > MAX_HANDLE {
            return Err(Error::TooLong("smart card handle"));
        }
        Ok(Self {
            context,
            handle: Bytes(token.to_vec()),
        })
    }

    /// The context the handle belongs to.
    #[must_use]
    pub fn context(&self) -> &ScardContext {
        &self.context
    }

    /// The handle token.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.handle.as_slice()
    }
}

/// Which string type a call uses: the `A` calls carry `char` strings, the `W` calls `wchar_t` (UTF-16LE).
///
/// `A` strings are mapped octet to character (Latin-1); the text says only "ASCII". **Unverified** for octets above
/// 0x7F.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// The `...A` calls.
    Ascii,
    /// The `...W` calls.
    Unicode,
}

impl Charset {
    /// Octets per character.
    #[must_use]
    pub fn unit(self) -> usize {
        match self {
            Self::Ascii => 1,
            Self::Unicode => 2,
        }
    }
}

/// An `SCardIO_Request` (2.2.1.8): a protocol and up to 1024 octets of extra data.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IoRequest {
    /// `dwProtocol` (2.2.5).
    pub protocol: u32,
    /// `pbExtraBytes`.
    pub extra: Bytes,
}

/// One `ReaderStateA` or `ReaderStateW` (2.2.1.6, 2.2.1.7) with its `ReaderState_Common_Call` (2.2.1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderStateCall {
    /// `szReader`.
    pub reader: String,
    /// `dwCurrentState` (2.2.7).
    pub current_state: u32,
    /// `dwEventState` (2.2.7).
    pub event_state: u32,
    /// The first `cbAtr` octets of `rgbAtr` (at most 36).
    pub atr: Bytes,
}

/// One `ReaderState_Return` (2.2.1.11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReaderStateReturn {
    /// `dwCurrentState` (2.2.7).
    pub current_state: u32,
    /// `dwEventState` (2.2.7).
    pub event_state: u32,
    /// The first `cbAtr` octets of `rgbAtr` (at most 36).
    pub atr: Bytes,
}

/// One `LocateCards_ATRMask` (2.2.1.4): an ATR and its mask, `cbAtr` octets each (at most 36).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtrMask {
    /// `rgbAtr`, the used octets.
    pub atr: Bytes,
    /// `rgbMask`, the used octets; the same length as `atr`.
    pub mask: Bytes,
}

/// A returned variable-size buffer: either the data, or only its length (the pointer is `NULL`), as 2.2.2.3 and its
/// siblings define for the `...IsNULL` flags and a zero buffer length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// The count field holds this length and the pointer is `NULL`.
    LengthOnly(u32),
    /// The count field holds the length of these octets and the pointer is set.
    Data(Bytes),
}

impl Output {
    /// The value of the count field.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::LengthOnly(n) => *n as usize,
            Self::Data(b) => b.len(),
        }
    }

    /// Whether the count field is zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Strings.
// ---------------------------------------------------------------------------------------------

fn len32(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::TooLong("length"))
}

/// The octets of `s`, without a terminator.
fn text_octets(s: &str, cs: Charset) -> Result<Vec<u8>, Error> {
    if s.contains('\0') {
        return Err(Error::Invalid("string with a NUL"));
    }
    match cs {
        Charset::Ascii => s
            .chars()
            .map(|c| {
                u8::try_from(u32::from(c))
                    .map_err(|_| Error::Invalid("character not in an A string"))
            })
            .collect(),
        Charset::Unicode => Ok(s.encode_utf16().flat_map(u16::to_le_bytes).collect()),
    }
}

/// The text of octets without a terminator.
fn octets_text(b: &[u8], cs: Charset) -> Result<String, Error> {
    match cs {
        Charset::Ascii => Ok(b.iter().map(|&c| char::from(c)).collect()),
        Charset::Unicode => {
            if b.len() % 2 != 0 {
                return Err(Error::Invalid("odd length wide string"));
            }
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            String::from_utf16(&units).map_err(|_| Error::Invalid("unpaired surrogate"))
        }
    }
}

/// A multistring (2.2.2.4 and others): each string and its terminator, then one more terminator. An empty list is the
/// terminator pair.
///
/// # Errors
///
/// [`Error::Invalid`] for a string with a NUL or (A) a character above U+00FF.
pub fn encode_multistring(items: &[String], cs: Charset) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let nul = vec![0u8; cs.unit()];
    for s in items {
        let o = text_octets(s, cs)?;
        if o.is_empty() {
            return Err(Error::Invalid("empty string in a multistring"));
        }
        out.extend_from_slice(&o);
        out.extend_from_slice(&nul);
    }
    out.extend_from_slice(&nul);
    if items.is_empty() {
        out.extend_from_slice(&nul);
    }
    Ok(out)
}

/// The strings of a multistring. The list ends at the first empty string or at the end of the data, so a missing
/// final terminator is tolerated (this crate's reading; the text says the list ends with two NULs).
///
/// # Errors
///
/// [`Error::Invalid`] for an odd length (W) or an unpaired surrogate.
pub fn decode_multistring(data: &[u8], cs: Charset) -> Result<Vec<String>, Error> {
    let unit = cs.unit();
    if data.len() % unit != 0 {
        return Err(Error::Invalid("multistring length"));
    }
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for ch in data.chunks_exact(unit) {
        if ch.iter().all(|&b| b == 0) {
            if cur.is_empty() {
                return Ok(out);
            }
            out.push(octets_text(&cur, cs)?);
            cur.clear();
        } else {
            cur.extend_from_slice(ch);
        }
    }
    if !cur.is_empty() {
        out.push(octets_text(&cur, cs)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// NDR reader and writer.
// ---------------------------------------------------------------------------------------------

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.p.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.b.get(self.p..end).ok_or(Error::Truncated)?;
        self.p = end;
        Ok(s)
    }

    fn align4(&mut self) -> Result<(), Error> {
        let pad = (4 - self.p % 4) % 4;
        self.take(pad).map(|_| ())
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// A `long` used as a Boolean: any non-zero value is TRUE.
    fn flag(&mut self) -> Result<bool, Error> {
        Ok(self.u32()? != 0)
    }

    /// A count with an IDL `range(0, max)`.
    fn count(&mut self, max: usize) -> Result<usize, Error> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Invalid("count outside its range"));
        }
        Ok(n)
    }

    /// A pointer field: whether the referent id is non-zero.
    fn ptr(&mut self) -> Result<bool, Error> {
        Ok(self.u32()? != 0)
    }
}

struct Wr {
    v: Vec<u8>,
    next_ref: u32,
}

impl Wr {
    fn new() -> Self {
        Self {
            v: Vec::new(),
            next_ref: FIRST_REFERENT,
        }
    }

    fn align4(&mut self) {
        while self.v.len() % 4 != 0 {
            self.v.push(0);
        }
    }

    fn u32(&mut self, x: u32) {
        self.v.extend_from_slice(&x.to_le_bytes());
    }

    fn flag(&mut self, x: bool) {
        self.u32(u32::from(x));
    }

    fn raw(&mut self, b: &[u8]) {
        self.v.extend_from_slice(b);
    }

    /// A pointer field: a fresh referent id when present, zero when `NULL`.
    fn ptr(&mut self, present: bool) {
        if present {
            let r = self.next_ref;
            self.next_ref = self.next_ref.wrapping_add(4);
            self.u32(r);
        } else {
            self.u32(0);
        }
    }

    /// Wrap the body in the type serialization headers (MS-RPCE 2.2.6.1, 2.2.6.2), padded to eight octets.
    fn pickle(mut self) -> Result<Vec<u8>, Error> {
        while self.v.len() % 8 != 0 {
            self.v.push(0);
        }
        let mut out = Vec::with_capacity(self.v.len() + 16);
        out.extend_from_slice(&[1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC]);
        out.extend_from_slice(&len32(self.v.len())?.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&self.v);
        Ok(out)
    }
}

/// The NDR body inside the type serialization headers.
fn open_pickle(data: &[u8]) -> Result<&[u8], Error> {
    if data.len() < 16 {
        return Err(Error::Truncated);
    }
    if data[0] != 1 {
        return Err(Error::Invalid("type serialization version"));
    }
    match data[1] {
        0x10 => {}
        0x00 => return Err(Error::Unsupported("big-endian type serialization")),
        _ => return Err(Error::Invalid("type serialization endianness")),
    }
    if data[2] != 8 || data[3] != 0 {
        return Err(Error::Invalid("common type header length"));
    }
    let n = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    data[16..].get(..n).ok_or(Error::Truncated)
}

/// The pointee of a unique pointer to a conformant array of octets whose count is `count`.
fn conf_bytes(r: &mut Rd<'_>, count: usize, present: bool) -> Result<Vec<u8>, Error> {
    if !present {
        // MS-RPCE 3.1.1.5.3.3.1.2: a NULL pointer with a non-zero correlated count is an invalid octet stream.
        if count != 0 {
            return Err(Error::Invalid("NULL pointer with a non-zero count"));
        }
        return Ok(Vec::new());
    }
    r.align4()?;
    if r.u32()? as usize != count {
        return Err(Error::Invalid("maximum count differs from the size field"));
    }
    Ok(r.take(count)?.to_vec())
}

fn put_conf_bytes(w: &mut Wr, b: &[u8]) -> Result<(), Error> {
    w.align4();
    w.u32(len32(b.len())?);
    w.raw(b);
    Ok(())
}

/// The pointee of a `[string]` pointer: maximum count, offset, actual count, the characters with their terminator.
fn read_string(r: &mut Rd<'_>, present: bool, cs: Charset) -> Result<String, Error> {
    if !present {
        return Err(Error::Invalid("NULL string pointer"));
    }
    r.align4()?;
    let max = r.u32()? as usize;
    let off = r.u32()? as usize;
    let actual = r.u32()? as usize;
    if off != 0 || actual > max || max > MAX_STRING_CHARS {
        return Err(Error::Invalid("string counts"));
    }
    let raw = r.take(actual * cs.unit())?;
    let unit = cs.unit();
    let end = raw
        .chunks_exact(unit)
        .position(|c| c.iter().all(|&b| b == 0))
        .map_or(raw.len(), |i| i * unit);
    octets_text(&raw[..end], cs)
}

fn put_string(w: &mut Wr, s: &str, cs: Charset) -> Result<(), Error> {
    let mut o = text_octets(s, cs)?;
    let chars = o.len() / cs.unit() + 1;
    if chars > MAX_STRING_CHARS {
        return Err(Error::TooLong("string"));
    }
    o.extend(vec![0u8; cs.unit()]);
    w.align4();
    let n = len32(chars)?;
    w.u32(n);
    w.u32(0);
    w.u32(n);
    w.raw(&o);
    Ok(())
}

// Context and handle: a fixed part (counts and referent ids) and a deferred part (the pointees).

struct CtxF {
    cb: usize,
    ptr: bool,
}

fn ctx_f(r: &mut Rd<'_>) -> Result<CtxF, Error> {
    Ok(CtxF {
        cb: r.count(MAX_CONTEXT)?,
        ptr: r.ptr()?,
    })
}

fn ctx_d(r: &mut Rd<'_>, f: &CtxF) -> Result<ScardContext, Error> {
    Ok(ScardContext(Bytes(conf_bytes(r, f.cb, f.ptr)?)))
}

fn put_ctx_f(w: &mut Wr, c: &ScardContext) -> Result<(), Error> {
    w.u32(len32(c.as_bytes().len())?);
    w.ptr(!c.as_bytes().is_empty());
    Ok(())
}

fn put_ctx_d(w: &mut Wr, c: &ScardContext) -> Result<(), Error> {
    if c.as_bytes().is_empty() {
        return Ok(());
    }
    put_conf_bytes(w, c.as_bytes())
}

struct HandleF {
    ctx: CtxF,
    cb: usize,
    ptr: bool,
}

fn handle_f(r: &mut Rd<'_>) -> Result<HandleF, Error> {
    Ok(HandleF {
        ctx: ctx_f(r)?,
        cb: r.count(MAX_HANDLE)?,
        ptr: r.ptr()?,
    })
}

fn handle_d(r: &mut Rd<'_>, f: &HandleF) -> Result<ScardHandle, Error> {
    let context = ctx_d(r, &f.ctx)?;
    let handle = Bytes(conf_bytes(r, f.cb, f.ptr)?);
    Ok(ScardHandle { context, handle })
}

fn put_handle_f(w: &mut Wr, h: &ScardHandle) -> Result<(), Error> {
    put_ctx_f(w, &h.context)?;
    w.u32(len32(h.handle.len())?);
    w.ptr(!h.handle.is_empty());
    Ok(())
}

fn put_handle_d(w: &mut Wr, h: &ScardHandle) -> Result<(), Error> {
    put_ctx_d(w, &h.context)?;
    if !h.handle.is_empty() {
        put_conf_bytes(w, h.handle.as_slice())?;
    }
    Ok(())
}

/// A structure whose only pointer is its `REDIR_SCARDCONTEXT`.
fn read_context(r: &mut Rd<'_>) -> Result<ScardContext, Error> {
    let f = ctx_f(r)?;
    ctx_d(r, &f)
}

/// The 48 octets of `ReaderState_Common_Call` and `ReaderState_Return`.
fn read_common(r: &mut Rd<'_>) -> Result<(u32, u32, Bytes), Error> {
    let cur = r.u32()?;
    let ev = r.u32()?;
    let cb = r.count(MAX_ATR)?;
    let atr = r.take(MAX_ATR)?;
    Ok((cur, ev, Bytes(atr[..cb].to_vec())))
}

fn put_common(w: &mut Wr, cur: u32, ev: u32, atr: &Bytes) -> Result<(), Error> {
    if atr.len() > MAX_ATR {
        return Err(Error::TooLong("ATR"));
    }
    w.u32(cur);
    w.u32(ev);
    w.u32(len32(atr.len())?);
    w.raw(atr.as_slice());
    w.raw(&[0u8; MAX_ATR][..MAX_ATR - atr.len()]);
    Ok(())
}

/// The pointee of `[size_is(cReaders)] ReaderStateA *`: the array, then the strings its elements point to.
#[allow(clippy::many_single_char_names)] // the field names of one fixed record
fn read_reader_states(
    r: &mut Rd<'_>,
    count: usize,
    present: bool,
    cs: Charset,
) -> Result<Vec<ReaderStateCall>, Error> {
    if !present {
        if count != 0 {
            return Err(Error::Invalid("NULL pointer with a non-zero count"));
        }
        return Ok(Vec::new());
    }
    r.align4()?;
    if r.u32()? as usize != count {
        return Err(Error::Invalid("maximum count differs from the size field"));
    }
    let mut fixed = Vec::with_capacity(count);
    for _ in 0..count {
        let p = r.ptr()?;
        let (c, e, a) = read_common(r)?;
        fixed.push((p, c, e, a));
    }
    let mut out = Vec::with_capacity(count);
    for (p, current_state, event_state, atr) in fixed {
        out.push(ReaderStateCall {
            reader: read_string(r, p, cs)?,
            current_state,
            event_state,
            atr,
        });
    }
    Ok(out)
}

fn put_reader_states(w: &mut Wr, states: &[ReaderStateCall], cs: Charset) -> Result<(), Error> {
    w.align4();
    w.u32(len32(states.len())?);
    for s in states {
        w.ptr(true);
        put_common(w, s.current_state, s.event_state, &s.atr)?;
    }
    for s in states {
        put_string(w, &s.reader, cs)?;
    }
    Ok(())
}

fn read_reader_returns(
    r: &mut Rd<'_>,
    count: usize,
    present: bool,
) -> Result<Vec<ReaderStateReturn>, Error> {
    if !present {
        if count != 0 {
            return Err(Error::Invalid("NULL pointer with a non-zero count"));
        }
        return Ok(Vec::new());
    }
    r.align4()?;
    if r.u32()? as usize != count {
        return Err(Error::Invalid("maximum count differs from the size field"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (current_state, event_state, atr) = read_common(r)?;
        out.push(ReaderStateReturn {
            current_state,
            event_state,
            atr,
        });
    }
    Ok(out)
}

fn read_io_request_fixed(r: &mut Rd<'_>) -> Result<(u32, usize, bool), Error> {
    Ok((r.u32()?, r.count(MAX_IO_EXTRA)?, r.ptr()?))
}

fn put_io_request_fixed(w: &mut Wr, io: &IoRequest) -> Result<(), Error> {
    w.u32(io.protocol);
    w.u32(len32(io.extra.len())?);
    w.ptr(!io.extra.is_empty());
    Ok(())
}

/// A bounded octet buffer with its count and a unique pointer.
fn read_sized(r: &mut Rd<'_>, max: usize) -> Result<(usize, bool), Error> {
    Ok((r.count(max)?, r.ptr()?))
}

// ---------------------------------------------------------------------------------------------
// Calls.
// ---------------------------------------------------------------------------------------------

/// The calls that take a context and one string (2.2.2.5, 2.2.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringOp {
    /// `SCARD_IOCTL_INTRODUCEREADERGROUP*`: `sz` is a reader group name.
    IntroduceReaderGroup,
    /// `SCARD_IOCTL_FORGETREADERGROUP*`: `sz` is a reader group name.
    ForgetReaderGroup,
    /// `SCARD_IOCTL_FORGETREADER*`: `sz` is a reader name.
    ForgetReader,
}

/// The calls that take a context and two strings (2.2.2.7, 2.2.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoStringOp {
    /// `SCARD_IOCTL_INTRODUCEREADER*`: reader name, device name.
    IntroduceReader,
    /// `SCARD_IOCTL_ADDREADERTOGROUP*`: reader name, reader group name.
    AddReaderToGroup,
    /// `SCARD_IOCTL_REMOVEREADERFROMGROUP*`: reader name, reader group name.
    RemoveReaderFromGroup,
}

/// A call structure of 2.2.2, selected by `IoControlCode`. Field names follow the specification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)] // field names are the specification's own
pub enum Call {
    /// `SCARD_IOCTL_ESTABLISHCONTEXT`: `EstablishContext_Call` (2.2.2.1).
    EstablishContext { scope: u32 },
    /// `SCARD_IOCTL_RELEASECONTEXT`: `Context_Call` (2.2.2.2).
    ReleaseContext { context: ScardContext },
    /// `SCARD_IOCTL_ISVALIDCONTEXT`: `Context_Call`.
    IsValidContext { context: ScardContext },
    /// `SCARD_IOCTL_CANCEL`: `Context_Call`.
    Cancel { context: ScardContext },
    /// `SCARD_IOCTL_ACCESSSTARTEDEVENT`: four unstructured octets (2.2.2.30); nothing is decoded.
    AccessStartedEvent,
    /// `SCARD_IOCTL_LISTREADERGROUPS*`: `ListReaderGroups_Call` (2.2.2.3).
    ListReaderGroups {
        charset: Charset,
        context: ScardContext,
        groups_is_null: bool,
        cch_groups: u32,
    },
    /// `SCARD_IOCTL_LISTREADERS*`: `ListReaders_Call` (2.2.2.4); `groups` is the decoded `mszGroups`.
    ListReaders {
        charset: Charset,
        context: ScardContext,
        groups: Vec<String>,
        readers_is_null: bool,
        cch_readers: u32,
    },
    /// `SCARD_IOCTL_INTRODUCEREADERGROUP*`, `FORGETREADERGROUP*` and `FORGETREADER*` (2.2.2.5, 2.2.2.6).
    ContextAndString {
        op: StringOp,
        charset: Charset,
        context: ScardContext,
        sz: String,
    },
    /// `SCARD_IOCTL_INTRODUCEREADER*`, `ADDREADERTOGROUP*` and `REMOVEREADERFROMGROUP*` (2.2.2.7, 2.2.2.8).
    ContextAndTwoStrings {
        op: TwoStringOp,
        charset: Charset,
        context: ScardContext,
        sz1: String,
        sz2: String,
    },
    /// `SCARD_IOCTL_LOCATECARDS*` (2.2.2.9, 2.2.2.10); `cards` is the decoded `mszCards`.
    LocateCards {
        charset: Charset,
        context: ScardContext,
        cards: Vec<String>,
        readers: Vec<ReaderStateCall>,
    },
    /// `SCARD_IOCTL_LOCATECARDSBYATR*` (2.2.2.23, 2.2.2.24).
    LocateCardsByAtr {
        charset: Charset,
        context: ScardContext,
        atr_masks: Vec<AtrMask>,
        readers: Vec<ReaderStateCall>,
    },
    /// `SCARD_IOCTL_GETSTATUSCHANGE*` (2.2.2.11, 2.2.2.12).
    GetStatusChange {
        charset: Charset,
        context: ScardContext,
        timeout: u32,
        readers: Vec<ReaderStateCall>,
    },
    /// `SCARD_IOCTL_CONNECT*` (2.2.2.13, 2.2.2.14).
    Connect {
        charset: Charset,
        context: ScardContext,
        reader: String,
        share_mode: u32,
        preferred_protocols: u32,
    },
    /// `SCARD_IOCTL_RECONNECT` (2.2.2.15).
    Reconnect {
        handle: ScardHandle,
        share_mode: u32,
        preferred_protocols: u32,
        initialization: u32,
    },
    /// `SCARD_IOCTL_DISCONNECT` (`HCardAndDisposition_Call`, 2.2.2.16).
    Disconnect {
        handle: ScardHandle,
        disposition: u32,
    },
    /// `SCARD_IOCTL_BEGINTRANSACTION` (`HCardAndDisposition_Call`; the disposition is ignored).
    BeginTransaction {
        handle: ScardHandle,
        disposition: u32,
    },
    /// `SCARD_IOCTL_ENDTRANSACTION` (`HCardAndDisposition_Call`).
    EndTransaction {
        handle: ScardHandle,
        disposition: u32,
    },
    /// `SCARD_IOCTL_STATE` (2.2.2.17).
    State {
        handle: ScardHandle,
        atr_is_null: bool,
        cb_atr_len: u32,
    },
    /// `SCARD_IOCTL_STATUS*` (2.2.2.18); `cbAtrLen` is unused and ignored.
    Status {
        charset: Charset,
        handle: ScardHandle,
        reader_names_is_null: bool,
        cch_reader_len: u32,
    },
    /// `SCARD_IOCTL_TRANSMIT` (2.2.2.19).
    Transmit {
        handle: ScardHandle,
        send_pci: IoRequest,
        send: Bytes,
        recv_pci: Option<IoRequest>,
        recv_buffer_is_null: bool,
        cb_recv_length: u32,
    },
    /// `SCARD_IOCTL_CONTROL` (2.2.2.20).
    Control {
        handle: ScardHandle,
        control_code: u32,
        input: Bytes,
        out_buffer_is_null: bool,
        cb_out_buffer_size: u32,
    },
    /// `SCARD_IOCTL_GETATTRIB` (2.2.2.21).
    GetAttrib {
        handle: ScardHandle,
        attr_id: u32,
        attr_is_null: bool,
        cb_attr_len: u32,
    },
    /// `SCARD_IOCTL_SETATTRIB` (2.2.2.22).
    SetAttrib {
        handle: ScardHandle,
        attr_id: u32,
        attr: Bytes,
    },
    /// `SCARD_IOCTL_READCACHE*` (2.2.2.25, 2.2.2.26, 2.2.1.9); `card_identifier` is the 16 octets of the UUID.
    ReadCache {
        charset: Charset,
        lookup_name: String,
        context: ScardContext,
        card_identifier: Bytes,
        freshness_counter: u32,
        data_is_null: bool,
        cb_data_len: u32,
    },
    /// `SCARD_IOCTL_WRITECACHE*` (2.2.2.27, 2.2.2.28, 2.2.1.10).
    WriteCache {
        charset: Charset,
        lookup_name: String,
        context: ScardContext,
        card_identifier: Bytes,
        freshness_counter: u32,
        data: Bytes,
    },
    /// `SCARD_IOCTL_GETTRANSMITCOUNT` (2.2.2.29).
    GetTransmitCount { handle: ScardHandle },
    /// `SCARD_IOCTL_GETREADERICON` (2.2.2.31).
    GetReaderIcon {
        context: ScardContext,
        reader: String,
    },
    /// `SCARD_IOCTL_GETDEVICETYPEID` (2.2.2.32).
    GetDeviceTypeId {
        context: ScardContext,
        reader: String,
    },
}

fn pick(ioctl: u32, a: u32, w: u32) -> Option<Charset> {
    if ioctl == a {
        Some(Charset::Ascii)
    } else if ioctl == w {
        Some(Charset::Unicode)
    } else {
        None
    }
}

fn read_uuid(r: &mut Rd<'_>, present: bool) -> Result<Bytes, Error> {
    if !present {
        return Err(Error::Invalid("NULL CardIdentifier"));
    }
    r.align4()?;
    Ok(Bytes(r.take(16)?.to_vec()))
}

fn put_uuid(w: &mut Wr, id: &Bytes) -> Result<(), Error> {
    if id.len() != 16 {
        return Err(Error::Invalid("CardIdentifier length"));
    }
    w.align4();
    w.raw(id.as_slice());
    Ok(())
}

impl Call {
    /// Decode the `InputBuffer` of a device control request with the given `IoControlCode` (3.1.4 steps 1 and 2).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an unknown code (the packet is dropped without a reply, 3.1.4), [`Error::Truncated`],
    /// [`Error::Invalid`] for a count outside its IDL range, a maximum count that differs from its size field, a `NULL`
    /// pointer with a non-zero count, or a malformed string.
    #[allow(clippy::too_many_lines)] // one flat arm per structure, as in the specification
    pub fn decode(io: u32, data: &[u8]) -> Result<Self, Error> {
        use ioctl as c;
        if !c::is_known(io) {
            return Err(Error::Unsupported("smart card IOCTL"));
        }
        if io == c::SCARD_IOCTL_ACCESSSTARTEDEVENT {
            return Ok(Self::AccessStartedEvent);
        }
        let mut r = Rd::new(open_pickle(data)?);
        let r = &mut r;
        Ok(match io {
            c::SCARD_IOCTL_ESTABLISHCONTEXT => Self::EstablishContext { scope: r.u32()? },
            c::SCARD_IOCTL_RELEASECONTEXT => Self::ReleaseContext {
                context: read_context(r)?,
            },
            c::SCARD_IOCTL_ISVALIDCONTEXT => Self::IsValidContext {
                context: read_context(r)?,
            },
            c::SCARD_IOCTL_CANCEL => Self::Cancel {
                context: read_context(r)?,
            },
            c::SCARD_IOCTL_LISTREADERGROUPSA | c::SCARD_IOCTL_LISTREADERGROUPSW => {
                let cf = ctx_f(r)?;
                let groups_is_null = r.flag()?;
                let cch_groups = r.u32()?;
                Self::ListReaderGroups {
                    charset: pick(
                        io,
                        c::SCARD_IOCTL_LISTREADERGROUPSA,
                        c::SCARD_IOCTL_LISTREADERGROUPSW,
                    )
                    .unwrap_or(Charset::Unicode),
                    context: ctx_d(r, &cf)?,
                    groups_is_null,
                    cch_groups,
                }
            }
            c::SCARD_IOCTL_LISTREADERSA | c::SCARD_IOCTL_LISTREADERSW => {
                let charset = pick(io, c::SCARD_IOCTL_LISTREADERSA, c::SCARD_IOCTL_LISTREADERSW)
                    .unwrap_or(Charset::Unicode);
                let cf = ctx_f(r)?;
                let (cb, p) = read_sized(r, MAX_MSZ)?;
                let readers_is_null = r.flag()?;
                let cch_readers = r.u32()?;
                let context = ctx_d(r, &cf)?;
                let groups = decode_multistring(&conf_bytes(r, cb, p)?, charset)?;
                Self::ListReaders {
                    charset,
                    context,
                    groups,
                    readers_is_null,
                    cch_readers,
                }
            }
            c::SCARD_IOCTL_INTRODUCEREADERGROUPA
            | c::SCARD_IOCTL_INTRODUCEREADERGROUPW
            | c::SCARD_IOCTL_FORGETREADERGROUPA
            | c::SCARD_IOCTL_FORGETREADERGROUPW
            | c::SCARD_IOCTL_FORGETREADERA
            | c::SCARD_IOCTL_FORGETREADERW => {
                let (op, charset) = string_op(io);
                let cf = ctx_f(r)?;
                let p = r.ptr()?;
                let context = ctx_d(r, &cf)?;
                Self::ContextAndString {
                    op,
                    charset,
                    context,
                    sz: read_string(r, p, charset)?,
                }
            }
            c::SCARD_IOCTL_INTRODUCEREADERA
            | c::SCARD_IOCTL_INTRODUCEREADERW
            | c::SCARD_IOCTL_ADDREADERTOGROUPA
            | c::SCARD_IOCTL_ADDREADERTOGROUPW
            | c::SCARD_IOCTL_REMOVEREADERFROMGROUPA
            | c::SCARD_IOCTL_REMOVEREADERFROMGROUPW => {
                let (op, charset) = two_string_op(io);
                let cf = ctx_f(r)?;
                let p1 = r.ptr()?;
                let p2 = r.ptr()?;
                let context = ctx_d(r, &cf)?;
                let sz1 = read_string(r, p1, charset)?;
                let sz2 = read_string(r, p2, charset)?;
                Self::ContextAndTwoStrings {
                    op,
                    charset,
                    context,
                    sz1,
                    sz2,
                }
            }
            c::SCARD_IOCTL_LOCATECARDSA | c::SCARD_IOCTL_LOCATECARDSW => {
                let charset = pick(io, c::SCARD_IOCTL_LOCATECARDSA, c::SCARD_IOCTL_LOCATECARDSW)
                    .unwrap_or(Charset::Unicode);
                let cf = ctx_f(r)?;
                let (cb, p) = read_sized(r, MAX_MSZ)?;
                let (n, rp) = read_sized(r, MAX_READERS_LOCATE)?;
                let context = ctx_d(r, &cf)?;
                let cards = decode_multistring(&conf_bytes(r, cb, p)?, charset)?;
                Self::LocateCards {
                    charset,
                    context,
                    cards,
                    readers: read_reader_states(r, n, rp, charset)?,
                }
            }
            c::SCARD_IOCTL_LOCATECARDSBYATRA | c::SCARD_IOCTL_LOCATECARDSBYATRW => {
                let charset = pick(
                    io,
                    c::SCARD_IOCTL_LOCATECARDSBYATRA,
                    c::SCARD_IOCTL_LOCATECARDSBYATRW,
                )
                .unwrap_or(Charset::Unicode);
                let cf = ctx_f(r)?;
                let (na, pa) = read_sized(r, MAX_ATR_MASKS)?;
                let (n, rp) = read_sized(r, MAX_READERS_LOCATE)?;
                let context = ctx_d(r, &cf)?;
                let atr_masks = read_atr_masks(r, na, pa)?;
                Self::LocateCardsByAtr {
                    charset,
                    context,
                    atr_masks,
                    readers: read_reader_states(r, n, rp, charset)?,
                }
            }
            c::SCARD_IOCTL_GETSTATUSCHANGEA | c::SCARD_IOCTL_GETSTATUSCHANGEW => {
                let charset = pick(
                    io,
                    c::SCARD_IOCTL_GETSTATUSCHANGEA,
                    c::SCARD_IOCTL_GETSTATUSCHANGEW,
                )
                .unwrap_or(Charset::Unicode);
                let cf = ctx_f(r)?;
                let timeout = r.u32()?;
                let (n, rp) = read_sized(r, MAX_READERS_STATUS_CHANGE)?;
                let context = ctx_d(r, &cf)?;
                Self::GetStatusChange {
                    charset,
                    context,
                    timeout,
                    readers: read_reader_states(r, n, rp, charset)?,
                }
            }
            c::SCARD_IOCTL_CONNECTA | c::SCARD_IOCTL_CONNECTW => {
                let charset = pick(io, c::SCARD_IOCTL_CONNECTA, c::SCARD_IOCTL_CONNECTW)
                    .unwrap_or(Charset::Unicode);
                let p = r.ptr()?;
                let cf = ctx_f(r)?;
                let share_mode = r.u32()?;
                let preferred_protocols = r.u32()?;
                let reader = read_string(r, p, charset)?;
                Self::Connect {
                    charset,
                    context: ctx_d(r, &cf)?,
                    reader,
                    share_mode,
                    preferred_protocols,
                }
            }
            c::SCARD_IOCTL_RECONNECT => {
                let hf = handle_f(r)?;
                let share_mode = r.u32()?;
                let preferred_protocols = r.u32()?;
                let initialization = r.u32()?;
                Self::Reconnect {
                    handle: handle_d(r, &hf)?,
                    share_mode,
                    preferred_protocols,
                    initialization,
                }
            }
            c::SCARD_IOCTL_DISCONNECT
            | c::SCARD_IOCTL_BEGINTRANSACTION
            | c::SCARD_IOCTL_ENDTRANSACTION => {
                let hf = handle_f(r)?;
                let disposition = r.u32()?;
                let handle = handle_d(r, &hf)?;
                match io {
                    c::SCARD_IOCTL_DISCONNECT => Self::Disconnect {
                        handle,
                        disposition,
                    },
                    c::SCARD_IOCTL_BEGINTRANSACTION => Self::BeginTransaction {
                        handle,
                        disposition,
                    },
                    _ => Self::EndTransaction {
                        handle,
                        disposition,
                    },
                }
            }
            c::SCARD_IOCTL_STATE => {
                let hf = handle_f(r)?;
                let atr_is_null = r.flag()?;
                let cb_atr_len = r.u32()?;
                Self::State {
                    handle: handle_d(r, &hf)?,
                    atr_is_null,
                    cb_atr_len,
                }
            }
            c::SCARD_IOCTL_STATUSA | c::SCARD_IOCTL_STATUSW => {
                let hf = handle_f(r)?;
                let reader_names_is_null = r.flag()?;
                let cch_reader_len = r.u32()?;
                let _cb_atr_len = r.u32()?; // "Unused. MUST be ignored upon receipt."
                Self::Status {
                    charset: pick(io, c::SCARD_IOCTL_STATUSA, c::SCARD_IOCTL_STATUSW)
                        .unwrap_or(Charset::Unicode),
                    handle: handle_d(r, &hf)?,
                    reader_names_is_null,
                    cch_reader_len,
                }
            }
            c::SCARD_IOCTL_TRANSMIT => {
                let hf = handle_f(r)?;
                let (proto, cbx, px) = read_io_request_fixed(r)?;
                let (cbs, ps) = read_sized(r, MAX_APDU)?;
                let pr = r.ptr()?;
                let recv_buffer_is_null = r.flag()?;
                let cb_recv_length = r.u32()?;
                let handle = handle_d(r, &hf)?;
                let send_pci = IoRequest {
                    protocol: proto,
                    extra: Bytes(conf_bytes(r, cbx, px)?),
                };
                let send = Bytes(conf_bytes(r, cbs, ps)?);
                let recv_pci = if pr { Some(read_io_request(r)?) } else { None };
                Self::Transmit {
                    handle,
                    send_pci,
                    send,
                    recv_pci,
                    recv_buffer_is_null,
                    cb_recv_length,
                }
            }
            c::SCARD_IOCTL_CONTROL => {
                let hf = handle_f(r)?;
                let control_code = r.u32()?;
                let (cb, p) = read_sized(r, MAX_APDU)?;
                let out_buffer_is_null = r.flag()?;
                let cb_out_buffer_size = r.u32()?;
                let handle = handle_d(r, &hf)?;
                Self::Control {
                    handle,
                    control_code,
                    input: Bytes(conf_bytes(r, cb, p)?),
                    out_buffer_is_null,
                    cb_out_buffer_size,
                }
            }
            c::SCARD_IOCTL_GETATTRIB => {
                let hf = handle_f(r)?;
                let attr_id = r.u32()?;
                let attr_is_null = r.flag()?;
                let cb_attr_len = r.u32()?;
                Self::GetAttrib {
                    handle: handle_d(r, &hf)?,
                    attr_id,
                    attr_is_null,
                    cb_attr_len,
                }
            }
            c::SCARD_IOCTL_SETATTRIB => {
                let hf = handle_f(r)?;
                let attr_id = r.u32()?;
                let (cb, p) = read_sized(r, MAX_ATTR)?;
                let handle = handle_d(r, &hf)?;
                Self::SetAttrib {
                    handle,
                    attr_id,
                    attr: Bytes(conf_bytes(r, cb, p)?),
                }
            }
            c::SCARD_IOCTL_READCACHEA | c::SCARD_IOCTL_READCACHEW => {
                let charset = pick(io, c::SCARD_IOCTL_READCACHEA, c::SCARD_IOCTL_READCACHEW)
                    .unwrap_or(Charset::Unicode);
                let pn = r.ptr()?;
                let cf = ctx_f(r)?;
                let pu = r.ptr()?;
                let freshness_counter = r.u32()?;
                let data_is_null = r.flag()?;
                let cb_data_len = r.u32()?;
                let lookup_name = read_string(r, pn, charset)?;
                let context = ctx_d(r, &cf)?;
                Self::ReadCache {
                    charset,
                    lookup_name,
                    context,
                    card_identifier: read_uuid(r, pu)?,
                    freshness_counter,
                    data_is_null,
                    cb_data_len,
                }
            }
            c::SCARD_IOCTL_WRITECACHEA | c::SCARD_IOCTL_WRITECACHEW => {
                let charset = pick(io, c::SCARD_IOCTL_WRITECACHEA, c::SCARD_IOCTL_WRITECACHEW)
                    .unwrap_or(Charset::Unicode);
                let pn = r.ptr()?;
                let cf = ctx_f(r)?;
                let pu = r.ptr()?;
                let freshness_counter = r.u32()?;
                let (cb, pd) = read_sized(r, MAX_CACHE)?;
                let lookup_name = read_string(r, pn, charset)?;
                let context = ctx_d(r, &cf)?;
                let card_identifier = read_uuid(r, pu)?;
                Self::WriteCache {
                    charset,
                    lookup_name,
                    context,
                    card_identifier,
                    freshness_counter,
                    data: Bytes(conf_bytes(r, cb, pd)?),
                }
            }
            c::SCARD_IOCTL_GETTRANSMITCOUNT => {
                let hf = handle_f(r)?;
                Self::GetTransmitCount {
                    handle: handle_d(r, &hf)?,
                }
            }
            c::SCARD_IOCTL_GETREADERICON | c::SCARD_IOCTL_GETDEVICETYPEID => {
                let cf = ctx_f(r)?;
                let p = r.ptr()?;
                let context = ctx_d(r, &cf)?;
                let reader = read_string(r, p, Charset::Unicode)?;
                if io == c::SCARD_IOCTL_GETREADERICON {
                    Self::GetReaderIcon { context, reader }
                } else {
                    Self::GetDeviceTypeId { context, reader }
                }
            }
            _ => return Err(Error::Unsupported("smart card IOCTL")),
        })
    }

    /// The `IoControlCode` this call is sent with.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one flat arm per structure
    pub fn ioctl(&self) -> u32 {
        use ioctl as c;
        let ab = |cs: &Charset, a: u32, w: u32| if *cs == Charset::Ascii { a } else { w };
        match self {
            Self::EstablishContext { .. } => c::SCARD_IOCTL_ESTABLISHCONTEXT,
            Self::ReleaseContext { .. } => c::SCARD_IOCTL_RELEASECONTEXT,
            Self::IsValidContext { .. } => c::SCARD_IOCTL_ISVALIDCONTEXT,
            Self::Cancel { .. } => c::SCARD_IOCTL_CANCEL,
            Self::AccessStartedEvent => c::SCARD_IOCTL_ACCESSSTARTEDEVENT,
            Self::ListReaderGroups { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_LISTREADERGROUPSA,
                c::SCARD_IOCTL_LISTREADERGROUPSW,
            ),
            Self::ListReaders { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_LISTREADERSA,
                c::SCARD_IOCTL_LISTREADERSW,
            ),
            Self::ContextAndString { op, charset, .. } => match op {
                StringOp::IntroduceReaderGroup => ab(
                    charset,
                    c::SCARD_IOCTL_INTRODUCEREADERGROUPA,
                    c::SCARD_IOCTL_INTRODUCEREADERGROUPW,
                ),
                StringOp::ForgetReaderGroup => ab(
                    charset,
                    c::SCARD_IOCTL_FORGETREADERGROUPA,
                    c::SCARD_IOCTL_FORGETREADERGROUPW,
                ),
                StringOp::ForgetReader => ab(
                    charset,
                    c::SCARD_IOCTL_FORGETREADERA,
                    c::SCARD_IOCTL_FORGETREADERW,
                ),
            },
            Self::ContextAndTwoStrings { op, charset, .. } => match op {
                TwoStringOp::IntroduceReader => ab(
                    charset,
                    c::SCARD_IOCTL_INTRODUCEREADERA,
                    c::SCARD_IOCTL_INTRODUCEREADERW,
                ),
                TwoStringOp::AddReaderToGroup => ab(
                    charset,
                    c::SCARD_IOCTL_ADDREADERTOGROUPA,
                    c::SCARD_IOCTL_ADDREADERTOGROUPW,
                ),
                TwoStringOp::RemoveReaderFromGroup => ab(
                    charset,
                    c::SCARD_IOCTL_REMOVEREADERFROMGROUPA,
                    c::SCARD_IOCTL_REMOVEREADERFROMGROUPW,
                ),
            },
            Self::LocateCards { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_LOCATECARDSA,
                c::SCARD_IOCTL_LOCATECARDSW,
            ),
            Self::LocateCardsByAtr { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_LOCATECARDSBYATRA,
                c::SCARD_IOCTL_LOCATECARDSBYATRW,
            ),
            Self::GetStatusChange { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_GETSTATUSCHANGEA,
                c::SCARD_IOCTL_GETSTATUSCHANGEW,
            ),
            Self::Connect { charset, .. } => {
                ab(charset, c::SCARD_IOCTL_CONNECTA, c::SCARD_IOCTL_CONNECTW)
            }
            Self::Reconnect { .. } => c::SCARD_IOCTL_RECONNECT,
            Self::Disconnect { .. } => c::SCARD_IOCTL_DISCONNECT,
            Self::BeginTransaction { .. } => c::SCARD_IOCTL_BEGINTRANSACTION,
            Self::EndTransaction { .. } => c::SCARD_IOCTL_ENDTRANSACTION,
            Self::State { .. } => c::SCARD_IOCTL_STATE,
            Self::Status { charset, .. } => {
                ab(charset, c::SCARD_IOCTL_STATUSA, c::SCARD_IOCTL_STATUSW)
            }
            Self::Transmit { .. } => c::SCARD_IOCTL_TRANSMIT,
            Self::Control { .. } => c::SCARD_IOCTL_CONTROL,
            Self::GetAttrib { .. } => c::SCARD_IOCTL_GETATTRIB,
            Self::SetAttrib { .. } => c::SCARD_IOCTL_SETATTRIB,
            Self::ReadCache { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_READCACHEA,
                c::SCARD_IOCTL_READCACHEW,
            ),
            Self::WriteCache { charset, .. } => ab(
                charset,
                c::SCARD_IOCTL_WRITECACHEA,
                c::SCARD_IOCTL_WRITECACHEW,
            ),
            Self::GetTransmitCount { .. } => c::SCARD_IOCTL_GETTRANSMITCOUNT,
            Self::GetReaderIcon { .. } => c::SCARD_IOCTL_GETREADERICON,
            Self::GetDeviceTypeId { .. } => c::SCARD_IOCTL_GETDEVICETYPEID,
        }
    }

    /// The `InputBuffer` for this call (the protocol client's side, used by tests and by a future server role).
    /// `AccessStartedEvent` is four zero octets (2.2.2.30 says they SHOULD be random and MUST be ignored).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] or [`Error::Invalid`] for a field outside its IDL range or a string that cannot be encoded.
    #[allow(clippy::too_many_lines)] // one flat arm per structure
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if matches!(self, Self::AccessStartedEvent) {
            return Ok(vec![0; 4]);
        }
        let mut w = Wr::new();
        self.write(&mut w)?;
        w.pickle()
    }

    #[allow(clippy::too_many_lines)] // one flat arm per structure
    fn write(&self, w: &mut Wr) -> Result<(), Error> {
        match self {
            Self::AccessStartedEvent => {}
            Self::EstablishContext { scope } => w.u32(*scope),
            Self::ReleaseContext { context }
            | Self::IsValidContext { context }
            | Self::Cancel { context } => {
                put_ctx_f(w, context)?;
                put_ctx_d(w, context)?;
            }
            Self::ListReaderGroups {
                context,
                groups_is_null,
                cch_groups,
                ..
            } => {
                put_ctx_f(w, context)?;
                w.flag(*groups_is_null);
                w.u32(*cch_groups);
                put_ctx_d(w, context)?;
            }
            Self::ListReaders {
                charset,
                context,
                groups,
                readers_is_null,
                cch_readers,
            } => {
                let msz = encode_multistring(groups, *charset)?;
                check_max(msz.len(), MAX_MSZ)?;
                put_ctx_f(w, context)?;
                w.u32(len32(msz.len())?);
                w.ptr(!msz.is_empty());
                w.flag(*readers_is_null);
                w.u32(*cch_readers);
                put_ctx_d(w, context)?;
                if !msz.is_empty() {
                    put_conf_bytes(w, &msz)?;
                }
            }
            Self::ContextAndString {
                charset,
                context,
                sz,
                ..
            } => {
                put_ctx_f(w, context)?;
                w.ptr(true);
                put_ctx_d(w, context)?;
                put_string(w, sz, *charset)?;
            }
            Self::ContextAndTwoStrings {
                charset,
                context,
                sz1,
                sz2,
                ..
            } => {
                put_ctx_f(w, context)?;
                w.ptr(true);
                w.ptr(true);
                put_ctx_d(w, context)?;
                put_string(w, sz1, *charset)?;
                put_string(w, sz2, *charset)?;
            }
            Self::LocateCards {
                charset,
                context,
                cards,
                readers,
            } => {
                let msz = encode_multistring(cards, *charset)?;
                check_max(msz.len(), MAX_MSZ)?;
                check_max(readers.len(), MAX_READERS_LOCATE)?;
                put_ctx_f(w, context)?;
                w.u32(len32(msz.len())?);
                w.ptr(!msz.is_empty());
                w.u32(len32(readers.len())?);
                w.ptr(!readers.is_empty());
                put_ctx_d(w, context)?;
                if !msz.is_empty() {
                    put_conf_bytes(w, &msz)?;
                }
                if !readers.is_empty() {
                    put_reader_states(w, readers, *charset)?;
                }
            }
            Self::LocateCardsByAtr {
                charset,
                context,
                atr_masks,
                readers,
            } => {
                check_max(atr_masks.len(), MAX_ATR_MASKS)?;
                check_max(readers.len(), MAX_READERS_LOCATE)?;
                put_ctx_f(w, context)?;
                w.u32(len32(atr_masks.len())?);
                w.ptr(!atr_masks.is_empty());
                w.u32(len32(readers.len())?);
                w.ptr(!readers.is_empty());
                put_ctx_d(w, context)?;
                if !atr_masks.is_empty() {
                    w.align4();
                    w.u32(len32(atr_masks.len())?);
                    for m in atr_masks {
                        if m.atr.len() != m.mask.len() || m.atr.len() > MAX_ATR {
                            return Err(Error::Invalid("ATR mask length"));
                        }
                        w.u32(len32(m.atr.len())?);
                        w.raw(m.atr.as_slice());
                        w.raw(&[0u8; MAX_ATR][..MAX_ATR - m.atr.len()]);
                        w.raw(m.mask.as_slice());
                        w.raw(&[0u8; MAX_ATR][..MAX_ATR - m.mask.len()]);
                    }
                }
                if !readers.is_empty() {
                    put_reader_states(w, readers, *charset)?;
                }
            }
            Self::GetStatusChange {
                charset,
                context,
                timeout,
                readers,
            } => {
                check_max(readers.len(), MAX_READERS_STATUS_CHANGE)?;
                put_ctx_f(w, context)?;
                w.u32(*timeout);
                w.u32(len32(readers.len())?);
                w.ptr(!readers.is_empty());
                put_ctx_d(w, context)?;
                if !readers.is_empty() {
                    put_reader_states(w, readers, *charset)?;
                }
            }
            Self::Connect {
                charset,
                context,
                reader,
                share_mode,
                preferred_protocols,
            } => {
                w.ptr(true);
                put_ctx_f(w, context)?;
                w.u32(*share_mode);
                w.u32(*preferred_protocols);
                put_string(w, reader, *charset)?;
                put_ctx_d(w, context)?;
            }
            Self::Reconnect {
                handle,
                share_mode,
                preferred_protocols,
                initialization,
            } => {
                put_handle_f(w, handle)?;
                w.u32(*share_mode);
                w.u32(*preferred_protocols);
                w.u32(*initialization);
                put_handle_d(w, handle)?;
            }
            Self::Disconnect {
                handle,
                disposition,
            }
            | Self::BeginTransaction {
                handle,
                disposition,
            }
            | Self::EndTransaction {
                handle,
                disposition,
            } => {
                put_handle_f(w, handle)?;
                w.u32(*disposition);
                put_handle_d(w, handle)?;
            }
            Self::State {
                handle,
                atr_is_null,
                cb_atr_len,
            } => {
                put_handle_f(w, handle)?;
                w.flag(*atr_is_null);
                w.u32(*cb_atr_len);
                put_handle_d(w, handle)?;
            }
            Self::Status {
                handle,
                reader_names_is_null,
                cch_reader_len,
                ..
            } => {
                put_handle_f(w, handle)?;
                w.flag(*reader_names_is_null);
                w.u32(*cch_reader_len);
                w.u32(0); // cbAtrLen: unused
                put_handle_d(w, handle)?;
            }
            Self::Transmit {
                handle,
                send_pci,
                send,
                recv_pci,
                recv_buffer_is_null,
                cb_recv_length,
            } => {
                check_max(send_pci.extra.len(), MAX_IO_EXTRA)?;
                check_max(send.len(), MAX_APDU)?;
                put_handle_f(w, handle)?;
                put_io_request_fixed(w, send_pci)?;
                w.u32(len32(send.len())?);
                w.ptr(!send.is_empty());
                w.ptr(recv_pci.is_some());
                w.flag(*recv_buffer_is_null);
                w.u32(*cb_recv_length);
                put_handle_d(w, handle)?;
                if !send_pci.extra.is_empty() {
                    put_conf_bytes(w, send_pci.extra.as_slice())?;
                }
                if !send.is_empty() {
                    put_conf_bytes(w, send.as_slice())?;
                }
                if let Some(p) = recv_pci {
                    put_io_request(w, p)?;
                }
            }
            Self::Control {
                handle,
                control_code,
                input,
                out_buffer_is_null,
                cb_out_buffer_size,
            } => {
                check_max(input.len(), MAX_APDU)?;
                put_handle_f(w, handle)?;
                w.u32(*control_code);
                w.u32(len32(input.len())?);
                w.ptr(!input.is_empty());
                w.flag(*out_buffer_is_null);
                w.u32(*cb_out_buffer_size);
                put_handle_d(w, handle)?;
                if !input.is_empty() {
                    put_conf_bytes(w, input.as_slice())?;
                }
            }
            Self::GetAttrib {
                handle,
                attr_id,
                attr_is_null,
                cb_attr_len,
            } => {
                put_handle_f(w, handle)?;
                w.u32(*attr_id);
                w.flag(*attr_is_null);
                w.u32(*cb_attr_len);
                put_handle_d(w, handle)?;
            }
            Self::SetAttrib {
                handle,
                attr_id,
                attr,
            } => {
                check_max(attr.len(), MAX_ATTR)?;
                put_handle_f(w, handle)?;
                w.u32(*attr_id);
                w.u32(len32(attr.len())?);
                w.ptr(!attr.is_empty());
                put_handle_d(w, handle)?;
                if !attr.is_empty() {
                    put_conf_bytes(w, attr.as_slice())?;
                }
            }
            Self::ReadCache {
                charset,
                lookup_name,
                context,
                card_identifier,
                freshness_counter,
                data_is_null,
                cb_data_len,
            } => {
                w.ptr(true);
                put_ctx_f(w, context)?;
                w.ptr(true);
                w.u32(*freshness_counter);
                w.flag(*data_is_null);
                w.u32(*cb_data_len);
                put_string(w, lookup_name, *charset)?;
                put_ctx_d(w, context)?;
                put_uuid(w, card_identifier)?;
            }
            Self::WriteCache {
                charset,
                lookup_name,
                context,
                card_identifier,
                freshness_counter,
                data,
            } => {
                check_max(data.len(), MAX_CACHE)?;
                w.ptr(true);
                put_ctx_f(w, context)?;
                w.ptr(true);
                w.u32(*freshness_counter);
                w.u32(len32(data.len())?);
                w.ptr(!data.is_empty());
                put_string(w, lookup_name, *charset)?;
                put_ctx_d(w, context)?;
                put_uuid(w, card_identifier)?;
                if !data.is_empty() {
                    put_conf_bytes(w, data.as_slice())?;
                }
            }
            Self::GetTransmitCount { handle } => {
                put_handle_f(w, handle)?;
                put_handle_d(w, handle)?;
            }
            Self::GetReaderIcon { context, reader } | Self::GetDeviceTypeId { context, reader } => {
                put_ctx_f(w, context)?;
                w.ptr(true);
                put_ctx_d(w, context)?;
                put_string(w, reader, Charset::Unicode)?;
            }
        }
        Ok(())
    }
}

fn check_max(n: usize, max: usize) -> Result<(), Error> {
    if n > max {
        Err(Error::TooLong("field over its IDL range"))
    } else {
        Ok(())
    }
}

fn string_op(io: u32) -> (StringOp, Charset) {
    use ioctl as c;
    match io {
        c::SCARD_IOCTL_INTRODUCEREADERGROUPA => (StringOp::IntroduceReaderGroup, Charset::Ascii),
        c::SCARD_IOCTL_INTRODUCEREADERGROUPW => (StringOp::IntroduceReaderGroup, Charset::Unicode),
        c::SCARD_IOCTL_FORGETREADERGROUPA => (StringOp::ForgetReaderGroup, Charset::Ascii),
        c::SCARD_IOCTL_FORGETREADERGROUPW => (StringOp::ForgetReaderGroup, Charset::Unicode),
        c::SCARD_IOCTL_FORGETREADERA => (StringOp::ForgetReader, Charset::Ascii),
        _ => (StringOp::ForgetReader, Charset::Unicode),
    }
}

fn two_string_op(io: u32) -> (TwoStringOp, Charset) {
    use ioctl as c;
    match io {
        c::SCARD_IOCTL_INTRODUCEREADERA => (TwoStringOp::IntroduceReader, Charset::Ascii),
        c::SCARD_IOCTL_INTRODUCEREADERW => (TwoStringOp::IntroduceReader, Charset::Unicode),
        c::SCARD_IOCTL_ADDREADERTOGROUPA => (TwoStringOp::AddReaderToGroup, Charset::Ascii),
        c::SCARD_IOCTL_ADDREADERTOGROUPW => (TwoStringOp::AddReaderToGroup, Charset::Unicode),
        c::SCARD_IOCTL_REMOVEREADERFROMGROUPA => {
            (TwoStringOp::RemoveReaderFromGroup, Charset::Ascii)
        }
        _ => (TwoStringOp::RemoveReaderFromGroup, Charset::Unicode),
    }
}

fn read_atr_masks(r: &mut Rd<'_>, count: usize, present: bool) -> Result<Vec<AtrMask>, Error> {
    if !present {
        if count != 0 {
            return Err(Error::Invalid("NULL pointer with a non-zero count"));
        }
        return Ok(Vec::new());
    }
    r.align4()?;
    if r.u32()? as usize != count {
        return Err(Error::Invalid("maximum count differs from the size field"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let cb = r.count(MAX_ATR)?;
        let atr = r.take(MAX_ATR)?;
        let mask = r.take(MAX_ATR)?;
        out.push(AtrMask {
            atr: Bytes(atr[..cb].to_vec()),
            mask: Bytes(mask[..cb].to_vec()),
        });
    }
    Ok(out)
}

/// A pointee `SCardIO_Request`: its fixed part, then its own pointee.
fn read_io_request(r: &mut Rd<'_>) -> Result<IoRequest, Error> {
    r.align4()?;
    let (protocol, cb, p) = read_io_request_fixed(r)?;
    Ok(IoRequest {
        protocol,
        extra: Bytes(conf_bytes(r, cb, p)?),
    })
}

fn put_io_request(w: &mut Wr, io: &IoRequest) -> Result<(), Error> {
    check_max(io.extra.len(), MAX_IO_EXTRA)?;
    w.align4();
    put_io_request_fixed(w, io)?;
    if !io.extra.is_empty() {
        put_conf_bytes(w, io.extra.as_slice())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Returns.
// ---------------------------------------------------------------------------------------------

/// A return structure of 2.2.3, selected by the `IoControlCode` it answers. When `code` is not success every other field
/// is zero on the wire and ignored on receipt (2.2.3), so the failure form carries no data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)] // field names are the specification's own
pub enum Return {
    /// `Long_Return` (2.2.3.3): release, is-valid, cancel, introduce, forget, add, remove, disconnect, begin and end
    /// transaction, set attribute, access started event and write cache.
    Long { code: ScardCode },
    /// `EstablishContext_Return` (2.2.3.2).
    EstablishContext {
        code: ScardCode,
        context: ScardContext,
    },
    /// `ListReaderGroups_Return` and `ListReaders_Return` (2.2.3.4): the raw multistring.
    List { code: ScardCode, msz: Output },
    /// `LocateCards_Return` and `GetStatusChange_Return` (2.2.3.5).
    StatusChange {
        code: ScardCode,
        readers: Vec<ReaderStateReturn>,
    },
    /// `Connect_Return` (2.2.3.8).
    Connect {
        code: ScardCode,
        handle: ScardHandle,
        active_protocol: u32,
    },
    /// `Reconnect_Return` (2.2.3.7).
    Reconnect {
        code: ScardCode,
        active_protocol: u32,
    },
    /// `State_Return` (2.2.3.9).
    State {
        code: ScardCode,
        state: u32,
        protocol: u32,
        atr: Output,
    },
    /// `Status_Return` (2.2.3.10): `names` is the raw multistring, `atr` at most 32 octets.
    Status {
        code: ScardCode,
        names: Output,
        state: u32,
        protocol: u32,
        atr: Bytes,
    },
    /// `Transmit_Return` (2.2.3.11).
    Transmit {
        code: ScardCode,
        recv_pci: Option<IoRequest>,
        recv: Output,
    },
    /// `Control_Return` (2.2.3.6).
    Control { code: ScardCode, out: Output },
    /// `GetAttrib_Return` (2.2.3.12).
    GetAttrib { code: ScardCode, attr: Output },
    /// `ReadCache_Return` (2.2.3.1).
    ReadCache { code: ScardCode, data: Output },
    /// `GetTransmitCount_Return` (2.2.3.13).
    GetTransmitCount { code: ScardCode, count: u32 },
    /// `GetReaderIcon_Return` (2.2.3.14).
    GetReaderIcon { code: ScardCode, data: Output },
    /// `GetDeviceTypeId_Return` (2.2.3.15).
    GetDeviceTypeId { code: ScardCode, device_id: u32 },
}

#[derive(Clone, Copy)]
enum Shape {
    Long,
    Establish,
    List,
    StatusChange,
    Connect,
    Reconnect,
    State,
    Status,
    Transmit,
    Control,
    GetAttrib,
    ReadCache,
    TransmitCount,
    Icon,
    DeviceType,
}

fn shape_of(io: u32) -> Option<Shape> {
    use ioctl as c;
    Some(match io {
        c::SCARD_IOCTL_ESTABLISHCONTEXT => Shape::Establish,
        c::SCARD_IOCTL_LISTREADERGROUPSA
        | c::SCARD_IOCTL_LISTREADERGROUPSW
        | c::SCARD_IOCTL_LISTREADERSA
        | c::SCARD_IOCTL_LISTREADERSW => Shape::List,
        c::SCARD_IOCTL_LOCATECARDSA
        | c::SCARD_IOCTL_LOCATECARDSW
        | c::SCARD_IOCTL_GETSTATUSCHANGEA
        | c::SCARD_IOCTL_GETSTATUSCHANGEW
        | c::SCARD_IOCTL_LOCATECARDSBYATRA
        | c::SCARD_IOCTL_LOCATECARDSBYATRW => Shape::StatusChange,
        c::SCARD_IOCTL_CONNECTA | c::SCARD_IOCTL_CONNECTW => Shape::Connect,
        c::SCARD_IOCTL_RECONNECT => Shape::Reconnect,
        c::SCARD_IOCTL_STATE => Shape::State,
        c::SCARD_IOCTL_STATUSA | c::SCARD_IOCTL_STATUSW => Shape::Status,
        c::SCARD_IOCTL_TRANSMIT => Shape::Transmit,
        c::SCARD_IOCTL_CONTROL => Shape::Control,
        c::SCARD_IOCTL_GETATTRIB => Shape::GetAttrib,
        c::SCARD_IOCTL_READCACHEA | c::SCARD_IOCTL_READCACHEW => Shape::ReadCache,
        c::SCARD_IOCTL_GETTRANSMITCOUNT => Shape::TransmitCount,
        c::SCARD_IOCTL_GETREADERICON => Shape::Icon,
        c::SCARD_IOCTL_GETDEVICETYPEID => Shape::DeviceType,
        c::SCARD_IOCTL_RELEASECONTEXT
        | c::SCARD_IOCTL_ISVALIDCONTEXT
        | c::SCARD_IOCTL_INTRODUCEREADERGROUPA
        | c::SCARD_IOCTL_INTRODUCEREADERGROUPW
        | c::SCARD_IOCTL_FORGETREADERGROUPA
        | c::SCARD_IOCTL_FORGETREADERGROUPW
        | c::SCARD_IOCTL_INTRODUCEREADERA
        | c::SCARD_IOCTL_INTRODUCEREADERW
        | c::SCARD_IOCTL_FORGETREADERA
        | c::SCARD_IOCTL_FORGETREADERW
        | c::SCARD_IOCTL_ADDREADERTOGROUPA
        | c::SCARD_IOCTL_ADDREADERTOGROUPW
        | c::SCARD_IOCTL_REMOVEREADERFROMGROUPA
        | c::SCARD_IOCTL_REMOVEREADERFROMGROUPW
        | c::SCARD_IOCTL_CANCEL
        | c::SCARD_IOCTL_DISCONNECT
        | c::SCARD_IOCTL_BEGINTRANSACTION
        | c::SCARD_IOCTL_ENDTRANSACTION
        | c::SCARD_IOCTL_SETATTRIB
        | c::SCARD_IOCTL_ACCESSSTARTEDEVENT
        | c::SCARD_IOCTL_WRITECACHEA
        | c::SCARD_IOCTL_WRITECACHEW => Shape::Long,
        _ => return None,
    })
}

/// The pointee of an `Output` field: written when the pointer is set.
fn put_output_f(w: &mut Wr, o: &Output, max: usize) -> Result<(), Error> {
    check_max(o.len(), max)?;
    w.u32(len32(o.len())?);
    w.ptr(matches!(o, Output::Data(_)));
    Ok(())
}

fn put_output_d(w: &mut Wr, o: &Output) -> Result<(), Error> {
    if let Output::Data(b) = o {
        put_conf_bytes(w, b.as_slice())?;
    }
    Ok(())
}

fn read_output(r: &mut Rd<'_>, cb: usize, present: bool) -> Result<Output, Error> {
    if present {
        Ok(Output::Data(Bytes(conf_bytes(r, cb, true)?)))
    } else {
        Ok(Output::LengthOnly(len32(cb)?))
    }
}

impl Return {
    /// The `ReturnCode` of the structure.
    #[must_use]
    pub fn code(&self) -> ScardCode {
        match self {
            Self::Long { code }
            | Self::EstablishContext { code, .. }
            | Self::List { code, .. }
            | Self::StatusChange { code, .. }
            | Self::Connect { code, .. }
            | Self::Reconnect { code, .. }
            | Self::State { code, .. }
            | Self::Status { code, .. }
            | Self::Transmit { code, .. }
            | Self::Control { code, .. }
            | Self::GetAttrib { code, .. }
            | Self::ReadCache { code, .. }
            | Self::GetTransmitCount { code, .. }
            | Self::GetReaderIcon { code, .. }
            | Self::GetDeviceTypeId { code, .. } => *code,
        }
    }

    /// The failure form of the structure that answers `ioctl`: `code` and zero everywhere else (2.2.3). An unknown
    /// `ioctl` gives `Long_Return`.
    #[must_use]
    pub fn failure(ioctl: u32, code: ScardCode) -> Self {
        let none = Output::LengthOnly(0);
        match shape_of(ioctl).unwrap_or(Shape::Long) {
            Shape::Long => Self::Long { code },
            Shape::Establish => Self::EstablishContext {
                code,
                context: ScardContext::default(),
            },
            Shape::List => Self::List { code, msz: none },
            Shape::StatusChange => Self::StatusChange {
                code,
                readers: Vec::new(),
            },
            Shape::Connect => Self::Connect {
                code,
                handle: ScardHandle::default(),
                active_protocol: 0,
            },
            Shape::Reconnect => Self::Reconnect {
                code,
                active_protocol: 0,
            },
            Shape::State => Self::State {
                code,
                state: 0,
                protocol: 0,
                atr: none,
            },
            Shape::Status => Self::Status {
                code,
                names: none,
                state: 0,
                protocol: 0,
                atr: Bytes::default(),
            },
            Shape::Transmit => Self::Transmit {
                code,
                recv_pci: None,
                recv: none,
            },
            Shape::Control => Self::Control { code, out: none },
            Shape::GetAttrib => Self::GetAttrib { code, attr: none },
            Shape::ReadCache => Self::ReadCache { code, data: none },
            Shape::TransmitCount => Self::GetTransmitCount { code, count: 0 },
            Shape::Icon => Self::GetReaderIcon { code, data: none },
            Shape::DeviceType => Self::GetDeviceTypeId { code, device_id: 0 },
        }
    }

    /// Whether this structure is the failure form (a non-success code with nothing else).
    fn is_failure_form(&self) -> bool {
        !self.code().is_success()
    }

    /// The `OutputBuffer` of the device control response for this return structure. A non-success code encodes the
    /// failure form whatever the other fields hold.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] or [`Error::Invalid`] for a field outside its IDL range.
    #[allow(clippy::too_many_lines)] // one flat arm per structure
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Wr::new();
        self.write(&mut w)?;
        w.pickle()
    }

    #[allow(clippy::too_many_lines)] // one flat arm per structure
    fn write(&self, w: &mut Wr) -> Result<(), Error> {
        let code = self.code();
        w.u32(code.0);
        let fail = self.is_failure_form();
        let none = Output::LengthOnly(0);
        let no_ctx = ScardContext::default();
        let no_handle = ScardHandle::default();
        let no_atr = Bytes::default();
        let no_pci: Option<IoRequest> = None;
        match self {
            Self::Long { .. } => {}
            Self::EstablishContext { context, .. } => {
                let ctx = if fail { &no_ctx } else { context };
                put_ctx_f(w, ctx)?;
                put_ctx_d(w, ctx)?;
            }
            Self::List { msz, .. } => {
                let o = if fail { &none } else { msz };
                put_output_f(w, o, MAX_MSZ)?;
                put_output_d(w, o)?;
            }
            Self::StatusChange { readers, .. } => {
                let rs: &[ReaderStateReturn] = if fail { &[] } else { readers };
                check_max(rs.len(), MAX_READERS_STATUS_CHANGE)?;
                w.u32(len32(rs.len())?);
                w.ptr(!rs.is_empty());
                if !rs.is_empty() {
                    w.align4();
                    w.u32(len32(rs.len())?);
                    for s in rs {
                        put_common(w, s.current_state, s.event_state, &s.atr)?;
                    }
                }
            }
            Self::Connect {
                handle,
                active_protocol,
                ..
            } => {
                let (h, p) = if fail {
                    (&no_handle, 0)
                } else {
                    (handle, *active_protocol)
                };
                put_handle_f(w, h)?;
                w.u32(p);
                put_handle_d(w, h)?;
            }
            Self::Reconnect {
                active_protocol, ..
            } => w.u32(if fail { 0 } else { *active_protocol }),
            Self::State {
                state,
                protocol,
                atr,
                ..
            } => {
                let o = if fail { &none } else { atr };
                w.u32(if fail { 0 } else { *state });
                w.u32(if fail { 0 } else { *protocol });
                put_output_f(w, o, MAX_ATR)?;
                put_output_d(w, o)?;
            }
            Self::Status {
                names,
                state,
                protocol,
                atr,
                ..
            } => {
                let (n, a) = if fail { (&none, &no_atr) } else { (names, atr) };
                if a.len() > MAX_STATUS_ATR {
                    return Err(Error::TooLong("ATR"));
                }
                check_max(n.len(), MAX_MSZ)?;
                w.u32(len32(n.len())?);
                w.ptr(matches!(n, Output::Data(_)));
                w.u32(if fail { 0 } else { *state });
                w.u32(if fail { 0 } else { *protocol });
                w.raw(a.as_slice());
                w.raw(&[0u8; MAX_STATUS_ATR][..MAX_STATUS_ATR - a.len()]);
                w.u32(len32(a.len())?);
                put_output_d(w, n)?;
            }
            Self::Transmit { recv_pci, recv, .. } => {
                let (p, o) = if fail {
                    (&no_pci, &none)
                } else {
                    (recv_pci, recv)
                };
                check_max(o.len(), MAX_APDU)?;
                w.ptr(p.is_some());
                w.u32(len32(o.len())?);
                w.ptr(matches!(o, Output::Data(_)));
                if let Some(io) = p {
                    put_io_request(w, io)?;
                }
                put_output_d(w, o)?;
            }
            Self::Control { out, .. } => {
                let o = if fail { &none } else { out };
                put_output_f(w, o, MAX_APDU)?;
                put_output_d(w, o)?;
            }
            Self::GetAttrib { attr, .. } => {
                let o = if fail { &none } else { attr };
                put_output_f(w, o, MAX_ATTR)?;
                put_output_d(w, o)?;
            }
            Self::ReadCache { data, .. } => {
                let o = if fail { &none } else { data };
                put_output_f(w, o, MAX_CACHE)?;
                put_output_d(w, o)?;
            }
            Self::GetTransmitCount { count, .. } => w.u32(if fail { 0 } else { *count }),
            Self::GetReaderIcon { data, .. } => {
                let o = if fail { &none } else { data };
                put_output_f(w, o, MAX_ICON)?;
                put_output_d(w, o)?;
            }
            Self::GetDeviceTypeId { device_id, .. } => {
                w.u32(if fail { 0 } else { *device_id });
            }
        }
        Ok(())
    }

    /// Decode the `OutputBuffer` of the response to a call with the given `IoControlCode`. A non-success code gives the
    /// failure form without reading the rest (2.2.3: "MUST be ignored on receipt").
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an `ioctl` that has no return structure, [`Error::Truncated`] or [`Error::Invalid`].
    #[allow(clippy::too_many_lines)] // one flat arm per structure
    pub fn decode(io: u32, data: &[u8]) -> Result<Self, Error> {
        let shape = shape_of(io).ok_or(Error::Unsupported("smart card IOCTL"))?;
        let mut r = Rd::new(open_pickle(data)?);
        let r = &mut r;
        let code = ScardCode(r.u32()?);
        if !code.is_success() {
            return Ok(Self::failure(io, code));
        }
        Ok(match shape {
            Shape::Long => Self::Long { code },
            Shape::Establish => Self::EstablishContext {
                code,
                context: read_context(r)?,
            },
            Shape::List => {
                let (cb, p) = read_sized(r, MAX_MSZ)?;
                Self::List {
                    code,
                    msz: read_output(r, cb, p)?,
                }
            }
            Shape::StatusChange => {
                let (n, p) = read_sized(r, MAX_READERS_STATUS_CHANGE)?;
                Self::StatusChange {
                    code,
                    readers: read_reader_returns(r, n, p)?,
                }
            }
            Shape::Connect => {
                let hf = handle_f(r)?;
                let active_protocol = r.u32()?;
                Self::Connect {
                    code,
                    handle: handle_d(r, &hf)?,
                    active_protocol,
                }
            }
            Shape::Reconnect => Self::Reconnect {
                code,
                active_protocol: r.u32()?,
            },
            Shape::State => {
                let state = r.u32()?;
                let protocol = r.u32()?;
                let (cb, p) = read_sized(r, MAX_ATR)?;
                Self::State {
                    code,
                    state,
                    protocol,
                    atr: read_output(r, cb, p)?,
                }
            }
            Shape::Status => {
                let (cb, p) = read_sized(r, MAX_MSZ)?;
                let state = r.u32()?;
                let protocol = r.u32()?;
                let atr = r.take(MAX_STATUS_ATR)?;
                let cb_atr = r.count(MAX_STATUS_ATR)?;
                Self::Status {
                    code,
                    state,
                    protocol,
                    atr: Bytes(atr[..cb_atr].to_vec()),
                    names: read_output(r, cb, p)?,
                }
            }
            Shape::Transmit => {
                let pp = r.ptr()?;
                let (cb, p) = read_sized(r, MAX_APDU)?;
                let recv_pci = if pp { Some(read_io_request(r)?) } else { None };
                Self::Transmit {
                    code,
                    recv_pci,
                    recv: read_output(r, cb, p)?,
                }
            }
            Shape::Control => {
                let (cb, p) = read_sized(r, MAX_APDU)?;
                Self::Control {
                    code,
                    out: read_output(r, cb, p)?,
                }
            }
            Shape::GetAttrib => {
                let (cb, p) = read_sized(r, MAX_ATTR)?;
                Self::GetAttrib {
                    code,
                    attr: read_output(r, cb, p)?,
                }
            }
            Shape::ReadCache => {
                let (cb, p) = read_sized(r, MAX_CACHE)?;
                Self::ReadCache {
                    code,
                    data: read_output(r, cb, p)?,
                }
            }
            Shape::TransmitCount => Self::GetTransmitCount {
                code,
                count: r.u32()?,
            },
            Shape::Icon => {
                let (cb, p) = read_sized(r, MAX_ICON)?;
                Self::GetReaderIcon {
                    code,
                    data: read_output(r, cb, p)?,
                }
            }
            Shape::DeviceType => Self::GetDeviceTypeId {
                code,
                device_id: r.u32()?,
            },
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The backend trait and the client.
// ---------------------------------------------------------------------------------------------

/// What `State` returns (2.2.3.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CardState {
    /// `dwState` (2.2.4).
    pub state: u32,
    /// `dwProtocol` (2.2.5).
    pub protocol: u32,
    /// The ATR, at most 36 octets.
    pub atr: Bytes,
}

/// What `Status` returns (2.2.3.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CardStatus {
    /// The names the reader is known by (`mszReaderNames`).
    pub reader_names: Vec<String>,
    /// `dwState` (2.2.4).
    pub state: u32,
    /// `dwProtocol` (2.2.5).
    pub protocol: u32,
    /// The ATR, at most 32 octets.
    pub atr: Bytes,
}

/// What `Transmit` returns (2.2.3.11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransmitResponse {
    /// `pioRecvPci`, only if the call asked for it.
    pub recv_pci: Option<IoRequest>,
    /// `pbRecvBuffer`, at most 66560 octets.
    pub data: Bytes,
}

/// The answer of a backend call the resource manager may block (`GetStatusChange`, `BeginTransaction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocking<T> {
    /// The call finished.
    Ready(Result<T, ScardCode>),
    /// The call has not finished: the client answers nothing yet and the caller completes it later with
    /// [`ScardClient::complete`], or a `Cancel` on its context ends it with `SCARD_E_CANCELLED`.
    Pending,
}

/// Names a call a [`ScardClient`] left pending (a ticket for [`ScardClient::complete`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingToken(u32);

impl PendingToken {
    /// The number, for logging.
    #[must_use]
    pub fn value(self) -> u32 {
        self.0
    }
}

/// What dispatching a call produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dispatched {
    /// The return structure.
    Done(Return),
    /// The call stays pending under this token.
    Pending(PendingToken),
}

/// A pending call that a `Cancel` (or a release of its context) ended: answer its request with `STATUS_SUCCESS` and
/// `out`, the failure form of its return structure carrying `SCARD_E_CANCELLED`.
#[derive(Clone, PartialEq, Eq)]
pub struct Cancelled {
    /// The call that was pending.
    pub token: PendingToken,
    /// The `OutputBuffer` of its response.
    pub out: Vec<u8>,
}

impl fmt::Debug for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancelled")
            .field("token", &self.token)
            .field("out_len", &self.out.len())
            .finish()
    }
}

/// What [`ScardClient::handle_device_control_deferred`] decided for the request itself.
#[derive(Clone, PartialEq, Eq)]
pub enum ControlOutcome {
    /// Answer with this `IoStatus` and `OutputBuffer` (as [`ScardClient::handle_device_control`]).
    Done {
        /// `IoStatus`.
        status: NtStatus,
        /// `OutputBuffer`.
        out: Vec<u8>,
    },
    /// The call blocks: send nothing yet.
    Pending(PendingToken),
}

impl fmt::Debug for ControlOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Done { status, out } => f
                .debug_struct("Done")
                .field("status", status)
                .field("out_len", &out.len())
                .finish(),
            Self::Pending(t) => f.debug_tuple("Pending").field(t).finish(),
        }
    }
}

/// The result of one device control request on the deferred path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResult {
    /// What to do with the request.
    pub outcome: ControlOutcome,
    /// Earlier pending calls this request ended (a `Cancel` or a release of their context).
    pub cancelled: Vec<Cancelled>,
}

/// The PC/SC behaviour the caller supplies. The client calls it once per decoded call, with the strings decoded and the
/// buffer-size flags already applied to the answer. An `Err` is the `ReturnCode` of the answer and is passed to the
/// server unchanged (3.1.4: "MUST NOT be modified by the TS client").
///
/// Methods are synchronous: a call that the real resource manager would block (`get_status_change` with a timeout,
/// `begin_transaction`) either blocks inside the implementation or returns `SCARD_E_TIMEOUT` and the like. The default
/// methods answer `SCARD_E_UNSUPPORTED_FEATURE`.
#[allow(unused_variables)] // the defaulted methods name their arguments for the implementer
#[allow(clippy::missing_errors_doc)] // every method returns the `ReturnCode` of its call
pub trait SmartCardBackend {
    /// `SCardEstablishContext` (3.1.4.1). The token is at most 16 octets.
    fn establish_context(&mut self, scope: u32) -> Result<ScardContext, ScardCode>;
    /// `SCardReleaseContext` (3.1.4.2).
    fn release_context(&mut self, context: &ScardContext) -> Result<(), ScardCode>;
    /// `SCardIsValidContext` (3.1.4.3), after the client has checked its own list. The default is success.
    fn is_valid_context(&mut self, context: &ScardContext) -> Result<(), ScardCode> {
        Ok(())
    }
    /// `SCardCancel` (3.1.4.27): cancel outstanding calls on the context.
    fn cancel(&mut self, context: &ScardContext) -> Result<(), ScardCode>;
    /// `SCardAccessStartedEvent` (3.1.4.4): wait until the resource manager is running. The default is success.
    fn access_started_event(&mut self) -> Result<(), ScardCode> {
        Ok(())
    }
    /// `SCardListReaderGroups` (3.1.4.5, 3.1.4.6).
    fn list_reader_groups(&mut self, context: &ScardContext) -> Result<Vec<String>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardListReaders` (3.1.4.7, 3.1.4.8). Groups the system does not know are ignored.
    fn list_readers(
        &mut self,
        context: &ScardContext,
        groups: &[String],
    ) -> Result<Vec<String>, ScardCode>;
    /// `SCardIntroduceReaderGroup` (3.1.4.9, 3.1.4.10).
    fn introduce_reader_group(
        &mut self,
        context: &ScardContext,
        group: &str,
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardForgetReaderGroup` (3.1.4.11, 3.1.4.12).
    fn forget_reader_group(
        &mut self,
        context: &ScardContext,
        group: &str,
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardIntroduceReader` (3.1.4.13, 3.1.4.14).
    fn introduce_reader(
        &mut self,
        context: &ScardContext,
        reader: &str,
        device: &str,
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardForgetReader` (3.1.4.15, 3.1.4.16).
    fn forget_reader(&mut self, context: &ScardContext, reader: &str) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardAddReaderToGroup` (3.1.4.17, 3.1.4.18).
    fn add_reader_to_group(
        &mut self,
        context: &ScardContext,
        reader: &str,
        group: &str,
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardRemoveReaderFromGroup` (3.1.4.19, 3.1.4.20).
    fn remove_reader_from_group(
        &mut self,
        context: &ScardContext,
        reader: &str,
        group: &str,
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardLocateCards` (3.1.4.21, 3.1.4.22): one state per entry of `readers`. Unknown card names are ignored.
    fn locate_cards(
        &mut self,
        context: &ScardContext,
        cards: &[String],
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardLocateCardsByATR` (3.1.4.25, 3.1.4.26): one state per entry of `readers`.
    fn locate_cards_by_atr(
        &mut self,
        context: &ScardContext,
        atr_masks: &[AtrMask],
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardGetStatusChange` (3.1.4.23, 3.1.4.24): one state per entry of `readers`.
    fn get_status_change(
        &mut self,
        context: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode>;
    /// `SCardConnect` (3.1.4.28, 3.1.4.29): the handle and the active protocol.
    fn connect(
        &mut self,
        context: &ScardContext,
        reader: &str,
        share_mode: u32,
        preferred_protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode>;
    /// `SCardReconnect` (3.1.4.36): the active protocol.
    fn reconnect(
        &mut self,
        handle: &ScardHandle,
        share_mode: u32,
        preferred_protocols: u32,
        initialization: u32,
    ) -> Result<u32, ScardCode>;
    /// `SCardDisconnect` (3.1.4.30).
    fn disconnect(&mut self, handle: &ScardHandle, disposition: u32) -> Result<(), ScardCode>;
    /// `SCardBeginTransaction` (3.1.4.31); the disposition is ignored by the protocol.
    fn begin_transaction(&mut self, handle: &ScardHandle) -> Result<(), ScardCode>;
    /// The deferred form of [`Self::get_status_change`], used by [`ScardClient::dispatch_deferred`] and
    /// [`ScardClient::handle_device_control_deferred`]. Return [`Blocking::Pending`] to leave the call unanswered (the
    /// caller finishes it with [`ScardClient::complete`]); the default answers at once from `get_status_change`.
    fn get_status_change_deferred(
        &mut self,
        context: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        Blocking::Ready(self.get_status_change(context, timeout, readers))
    }
    /// The client holds the call just answered [`Blocking::Pending`] under `token`: the one to hand back to
    /// [`ScardClient::complete`] with its result. The default does nothing.
    fn call_pending(&mut self, token: PendingToken) {}
    /// The pending call of `token` was dropped without an answer ([`ScardClient::abandon`], as when its file closes):
    /// stop waiting for it and undo what it may already have taken. A `Cancel` or a release of the context is told to
    /// the backend through [`Self::cancel`] and [`Self::release_context`] instead. The default does nothing.
    fn call_abandoned(&mut self, token: PendingToken) {}
    /// The deferred form of [`Self::begin_transaction`] (3.1.4.31: "this call MUST block until the request can be
    /// met"); the default answers at once.
    fn begin_transaction_deferred(&mut self, handle: &ScardHandle) -> Blocking<()> {
        Blocking::Ready(self.begin_transaction(handle))
    }
    /// `SCardEndTransaction` (3.1.4.32).
    fn end_transaction(&mut self, handle: &ScardHandle, disposition: u32) -> Result<(), ScardCode>;
    /// `SCardState` (3.1.4.40).
    fn state(&mut self, handle: &ScardHandle) -> Result<CardState, ScardCode>;
    /// `SCardStatus` (3.1.4.33, 3.1.4.34).
    fn status(&mut self, handle: &ScardHandle) -> Result<CardStatus, ScardCode>;
    /// `SCardTransmit` (3.1.4.35). `want_recv_pci` is whether the call carried a `pioRecvPci`.
    fn transmit(
        &mut self,
        handle: &ScardHandle,
        send_pci: &IoRequest,
        send: &[u8],
        recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode>;
    /// `SCardControl` (3.1.4.37).
    fn control(
        &mut self,
        handle: &ScardHandle,
        control_code: u32,
        input: &[u8],
    ) -> Result<Vec<u8>, ScardCode>;
    /// `SCardGetAttrib` (3.1.4.38).
    fn get_attrib(&mut self, handle: &ScardHandle, attr_id: u32) -> Result<Vec<u8>, ScardCode>;
    /// `SCardSetAttrib` (3.1.4.39).
    fn set_attrib(
        &mut self,
        handle: &ScardHandle,
        attr_id: u32,
        attr: &[u8],
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardReadCache` (3.1.4.42, 3.1.4.43). The card id, the lookup name and the freshness counter must all match.
    fn read_cache(
        &mut self,
        context: &ScardContext,
        lookup_name: &str,
        card_identifier: &[u8],
        freshness_counter: u32,
    ) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardWriteCache` (3.1.4.44, 3.1.4.45).
    fn write_cache(
        &mut self,
        context: &ScardContext,
        lookup_name: &str,
        card_identifier: &[u8],
        freshness_counter: u32,
        data: &[u8],
    ) -> Result<(), ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardGetTransmitCount` (3.1.4.41).
    fn get_transmit_count(&mut self, handle: &ScardHandle) -> Result<u32, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardGetReaderIcon` (3.1.4.47): the icon from the reader's INF file.
    fn get_reader_icon(
        &mut self,
        context: &ScardContext,
        reader: &str,
    ) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    /// `SCardGetDeviceTypeId` (3.1.4.48).
    fn get_device_type_id(
        &mut self,
        context: &ScardContext,
        reader: &str,
    ) -> Result<u32, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
}

/// Limits of the client (this crate's, not the specification's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Most contexts held at once in `rgSCardContextList`; one more `EstablishContext` is answered
    /// `SCARD_E_NO_MEMORY` without calling the backend.
    pub max_contexts: usize,
    /// Largest `InputBuffer` accepted; a larger one is answered `STATUS_NO_MEMORY` and not decoded.
    pub max_input: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_contexts: 64,
            max_input: 1 << 20,
        }
    }
}

/// The smart card redirection protocol server (the RDP client's side) over a [`SmartCardBackend`].
pub struct ScardClient<B> {
    backend: B,
    contexts: Vec<ScardContext>,
    policy: Policy,
    pending: Vec<PendingCall>,
    next_token: u32,
    max_pending: usize,
}

/// A call the backend left pending.
struct PendingCall {
    token: PendingToken,
    ioctl: u32,
    context: ScardContext,
    /// The number of reader states the call asked for, for a status change.
    asked: usize,
}

/// The most calls held pending at once (this crate's bound; see [`ScardClient::set_max_pending`]).
pub const DEFAULT_MAX_PENDING: usize = 64;

impl<B> fmt::Debug for ScardClient<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScardClient")
            .field("contexts", &self.contexts.len())
            .field("pending", &self.pending.len())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// The `IoStatus` and `OutputBuffer` of the response for a return structure. A structure outside an IDL range (a
/// backend that broke its contract) becomes the client's own failure, `SCARD_F_INTERNAL_ERROR`.
fn encode_return(ioctl: u32, ret: &Return) -> (NtStatus, Vec<u8>) {
    match ret.encode() {
        Ok(out) => (NtStatus::SUCCESS, out),
        Err(_) => match Return::failure(ioctl, ScardCode::F_INTERNAL_ERROR).encode() {
            Ok(out) => (NtStatus::SUCCESS, out),
            Err(_) => (NtStatus::UNSUCCESSFUL, Vec::new()),
        },
    }
}

/// Apply the size rules of 2.2.2.3 and its siblings to a buffer the backend produced.
///
/// `limit` is the caller's buffer length in `unit`-octet characters; `SCARD_AUTOALLOCATE` means any length. With
/// `zero_is_length` a zero limit is a request for the length only (stated for the multistring calls, `State` and
/// `GetAttrib`; this crate applies the plain "may not exceed" rule to `Transmit`, `Control` and `ReadCache`).
fn sized(
    data: Vec<u8>,
    is_null: bool,
    limit: u32,
    unit: usize,
    zero_is_length: bool,
) -> Result<Output, ScardCode> {
    let len = len32(data.len()).map_err(|_| ScardCode::F_INTERNAL_ERROR)?;
    if is_null || (zero_is_length && limit == 0) {
        return Ok(Output::LengthOnly(len));
    }
    if limit != SCARD_AUTOALLOCATE && data.len() / unit > limit as usize {
        return Err(ScardCode::E_INSUFFICIENT_BUFFER);
    }
    Ok(Output::Data(Bytes(data)))
}

fn multi(names: &[String], cs: Charset, is_null: bool, limit: u32) -> Result<Output, ScardCode> {
    let d = encode_multistring(names, cs).map_err(|_| ScardCode::F_INTERNAL_ERROR)?;
    if is_null {
        // 2.2.2.4 says only the length is returned (`msz` NULL) and `cchReaders` is ignored; a Windows Server 2025
        // answered that with RPC_X_NULL_REF_POINTER (0x6F7) and accepted the data (`docs/notes/live-devices.md`).
        return Ok(Output::Data(Bytes(d)));
    }
    sized(d, false, limit, cs.unit(), true)
}

impl<B: SmartCardBackend> ScardClient<B> {
    /// A client with the default [`Policy`].
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self::with_policy(backend, Policy::default())
    }

    /// A client with the given limits.
    #[must_use]
    pub fn with_policy(backend: B, policy: Policy) -> Self {
        Self {
            backend,
            contexts: Vec::new(),
            policy,
            pending: Vec::new(),
            next_token: 1,
            max_pending: DEFAULT_MAX_PENDING,
        }
    }

    /// Bound the calls held pending at once (default [`DEFAULT_MAX_PENDING`]). One more blocking call is answered
    /// `SCARD_E_NO_MEMORY` without calling the backend.
    pub fn set_max_pending(&mut self, max: usize) {
        self.max_pending = max;
    }

    /// The number of calls pending.
    #[must_use]
    pub fn pending_calls(&self) -> usize {
        self.pending.len()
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

    /// The backend, consuming the client.
    #[must_use]
    pub fn into_backend(self) -> B {
        self.backend
    }

    /// `rgSCardContextList` (3.1.1): the contexts established and not yet released.
    #[must_use]
    pub fn contexts(&self) -> &[ScardContext] {
        &self.contexts
    }

    /// Release every held context through the backend (for example when the device is removed or the channel closes) and
    /// empty the list. Errors from the backend are not reported: the list is emptied either way.
    /// Calls left pending are forgotten without an answer.
    pub fn release_all(&mut self) {
        self.pending.clear();
        for c in core::mem::take(&mut self.contexts) {
            let _ = self.backend.release_context(&c);
        }
    }

    /// Handle one `IRP_MJ_DEVICE_CONTROL` request on the smart card device: decode `input` as the call named by `ioctl`,
    /// run it, and return the `IoStatus` and `OutputBuffer` of the response (3.1.4).
    ///
    /// - `Ok((STATUS_SUCCESS, out))`: `out` is the encoded return structure; the call's own `SCARD_*` result is inside it.
    /// - `Ok((error, vec![]))`: the input could not be decoded (`STATUS_UNSUCCESSFUL`) or is over [`Policy::max_input`]
    ///   (`STATUS_NO_MEMORY`); the buffer is empty (3.1.4 steps 4 and 5).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] when `ioctl` is not one of [`ioctl::ALL`]: 3.1.4 says such a packet MUST be dropped without
    /// a reply, so the caller sends no completion.
    pub fn handle_device_control(
        &mut self,
        ioctl: u32,
        input: &[u8],
    ) -> Result<(NtStatus, Vec<u8>), Error> {
        if !ioctl::is_known(ioctl) {
            return Err(Error::Unsupported("smart card IOCTL"));
        }
        if input.len() > self.policy.max_input {
            return Ok((STATUS_NO_MEMORY, Vec::new()));
        }
        let Ok(call) = Call::decode(ioctl, input) else {
            return Ok((NtStatus::UNSUCCESSFUL, Vec::new()));
        };
        let ret = self.dispatch(call);
        Ok(encode_return(ioctl, &ret))
    }

    /// As [`Self::handle_device_control`], but `GetStatusChange` and `BeginTransaction` may stay pending
    /// ([`SmartCardBackend::get_status_change_deferred`], [`SmartCardBackend::begin_transaction_deferred`]), and a
    /// `Cancel` (or a `ReleaseContext`) on a context ends the calls pending on it with `SCARD_E_CANCELLED`
    /// ([`ControlResult::cancelled`]).
    ///
    /// # Errors
    ///
    /// As [`Self::handle_device_control`].
    pub fn handle_device_control_deferred(
        &mut self,
        ioctl: u32,
        input: &[u8],
    ) -> Result<ControlResult, Error> {
        if !ioctl::is_known(ioctl) {
            return Err(Error::Unsupported("smart card IOCTL"));
        }
        let done = |status, out| ControlResult {
            outcome: ControlOutcome::Done { status, out },
            cancelled: Vec::new(),
        };
        if input.len() > self.policy.max_input {
            return Ok(done(STATUS_NO_MEMORY, Vec::new()));
        }
        let Ok(call) = Call::decode(ioctl, input) else {
            return Ok(done(NtStatus::UNSUCCESSFUL, Vec::new()));
        };
        let (d, cancelled) = self.dispatch_deferred(call);
        let outcome = match d {
            Dispatched::Done(ret) => {
                let (status, out) = encode_return(ioctl, &ret);
                ControlOutcome::Done { status, out }
            }
            Dispatched::Pending(t) => ControlOutcome::Pending(t),
        };
        Ok(ControlResult { outcome, cancelled })
    }

    /// As [`Self::dispatch`], with the blocking calls deferred. Returns the calls a `Cancel` or `ReleaseContext` ended.
    ///
    /// `Cancel` (3.1.4.27: "MUST instruct Smart Cards for Windows to cancel any outstanding calls by using the
    /// context") calls the backend's `cancel` and, when it succeeds, ends every pending call on that context with
    /// `SCARD_E_CANCELLED` (2.2.8: "canceled by a Cancel request"). A successful `ReleaseContext` ends them the same way
    /// (this crate's choice: the context is gone, and a call must not outlive it).
    pub fn dispatch_deferred(&mut self, call: Call) -> (Dispatched, Vec<Cancelled>) {
        let io = call.ioctl();
        let ended = match &call {
            Call::Cancel { context } | Call::ReleaseContext { context } => Some(context.clone()),
            _ => None,
        };
        let refuse = |c: ScardCode| (Dispatched::Done(Return::failure(io, c)), Vec::new());
        match call {
            Call::GetStatusChange {
                context,
                timeout,
                readers,
                ..
            } => {
                if !self.known(&context) {
                    return refuse(ScardCode::E_INVALID_HANDLE);
                }
                if self.pending.len() >= self.max_pending {
                    return refuse(ScardCode::E_NO_MEMORY);
                }
                let asked = readers.len();
                match self
                    .backend
                    .get_status_change_deferred(&context, timeout, &readers)
                {
                    Blocking::Ready(r) => (
                        Dispatched::Done(self.state_return(io, |_| r, asked)),
                        Vec::new(),
                    ),
                    Blocking::Pending => {
                        let token = self.hold(io, context, asked);
                        self.backend.call_pending(token);
                        (Dispatched::Pending(token), Vec::new())
                    }
                }
            }
            Call::BeginTransaction { handle, .. } => {
                if !self.known(handle.context()) {
                    return refuse(ScardCode::E_INVALID_HANDLE);
                }
                if self.pending.len() >= self.max_pending {
                    return refuse(ScardCode::E_NO_MEMORY);
                }
                match self.backend.begin_transaction_deferred(&handle) {
                    Blocking::Ready(r) => (
                        Dispatched::Done(Return::Long {
                            code: r.err().unwrap_or(ScardCode::S_SUCCESS),
                        }),
                        Vec::new(),
                    ),
                    Blocking::Pending => {
                        let token = self.hold(io, handle.context().clone(), 0);
                        self.backend.call_pending(token);
                        (Dispatched::Pending(token), Vec::new())
                    }
                }
            }
            other => {
                let ret = self.dispatch(other);
                let cancelled = match ended {
                    Some(c) if ret.code().is_success() => self.drain_context(&c),
                    _ => Vec::new(),
                };
                (Dispatched::Done(ret), cancelled)
            }
        }
    }

    fn hold(&mut self, ioctl: u32, context: ScardContext, asked: usize) -> PendingToken {
        let token = PendingToken(self.next_token);
        self.next_token = self.next_token.wrapping_add(1).max(1);
        self.pending.push(PendingCall {
            token,
            ioctl,
            context,
            asked,
        });
        token
    }

    fn cancelled(p: &PendingCall) -> Cancelled {
        Cancelled {
            token: p.token,
            out: Return::failure(p.ioctl, ScardCode::E_CANCELLED)
                .encode()
                .unwrap_or_default(),
        }
    }

    fn drain_context(&mut self, context: &ScardContext) -> Vec<Cancelled> {
        let (gone, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.context == *context);
        self.pending = kept;
        gone.iter().map(Self::cancelled).collect()
    }

    /// Finish a pending call with its return structure: the `OutputBuffer` of the response, sent with `STATUS_SUCCESS`
    /// (the `SCARD_*` result is inside it; a non-success code is encoded in the failure form, 2.2.3). A status change
    /// that answers a different number of readers than the call asked for is the client's own failure
    /// (`SCARD_F_INTERNAL_ERROR`), as for a synchronous backend.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no call is pending under `token`, or when `result` is the structure of another call (the
    /// call stays pending).
    pub fn complete(&mut self, token: PendingToken, result: Return) -> Result<Vec<u8>, Error> {
        let at = self
            .pending
            .iter()
            .position(|p| p.token == token)
            .ok_or(Error::Invalid("no such pending smart card call"))?;
        let want = Return::failure(self.pending[at].ioctl, ScardCode::F_INTERNAL_ERROR);
        if core::mem::discriminant(&want) != core::mem::discriminant(&result) {
            return Err(Error::Invalid("return structure of another call"));
        }
        let p = self.pending.remove(at);
        let result = match &result {
            Return::StatusChange { code, readers }
                if code.is_success() && readers.len() != p.asked =>
            {
                want
            }
            _ => result,
        };
        let (_, out) = encode_return(p.ioctl, &result);
        Ok(out)
    }

    /// Forget a pending call without an answer (its request is gone, for example because the file closed). The backend is
    /// told through [`SmartCardBackend::call_abandoned`]. Returns whether the call was pending.
    pub fn abandon(&mut self, token: PendingToken) -> bool {
        let before = self.pending.len();
        self.pending.retain(|p| p.token != token);
        let was_pending = self.pending.len() != before;
        if was_pending {
            self.backend.call_abandoned(token);
        }
        was_pending
    }

    /// Protocol termination (3.1.6): `Cancel` is called on every context so the outstanding calls are answered, then each
    /// context is released and removed. Returns the calls that were pending, ended with `SCARD_E_CANCELLED`.
    pub fn terminate(&mut self) -> Vec<Cancelled> {
        for c in self.contexts.clone() {
            let _ = self.backend.cancel(&c);
        }
        let ended: Vec<Cancelled> = self.pending.iter().map(Self::cancelled).collect();
        self.release_all();
        ended
    }

    fn known(&self, c: &ScardContext) -> bool {
        self.contexts.contains(c)
    }

    /// Run a decoded call and build its return structure. A context the client did not establish is
    /// `SCARD_E_INVALID_HANDLE` and does not reach the backend (3.1.1 keeps the list; 3.1.4.2 and 3.1.4.3 say the context
    /// MUST exist in it; applying that to every call is this crate's choice).
    #[allow(clippy::too_many_lines)] // one flat arm per structure
    pub fn dispatch(&mut self, call: Call) -> Return {
        let io = call.ioctl();
        let fail = |c: ScardCode| Return::failure(io, c);
        let bad = fail(ScardCode::E_INVALID_HANDLE);
        let long = |r: Result<(), ScardCode>| Return::Long {
            code: r.err().unwrap_or(ScardCode::S_SUCCESS),
        };
        match call {
            Call::EstablishContext { scope } => {
                if self.contexts.len() >= self.policy.max_contexts {
                    return fail(ScardCode::E_NO_MEMORY);
                }
                match self.backend.establish_context(scope) {
                    Ok(context) => {
                        self.contexts.push(context.clone());
                        Return::EstablishContext {
                            code: ScardCode::S_SUCCESS,
                            context,
                        }
                    }
                    Err(c) => fail(c),
                }
            }
            Call::ReleaseContext { context } => {
                let Some(at) = self.contexts.iter().position(|c| *c == context) else {
                    return bad;
                };
                let r = self.backend.release_context(&context);
                if r.is_ok() {
                    self.contexts.remove(at);
                }
                long(r)
            }
            Call::IsValidContext { context } => {
                if !self.known(&context) {
                    return bad;
                }
                long(self.backend.is_valid_context(&context))
            }
            Call::Cancel { context } => {
                if !self.known(&context) {
                    return bad;
                }
                long(self.backend.cancel(&context))
            }
            Call::AccessStartedEvent => long(self.backend.access_started_event()),
            Call::ListReaderGroups {
                charset,
                context,
                groups_is_null,
                cch_groups,
            } => {
                if !self.known(&context) {
                    return bad;
                }
                match self
                    .backend
                    .list_reader_groups(&context)
                    .and_then(|g| multi(&g, charset, groups_is_null, cch_groups))
                {
                    Ok(msz) => Return::List {
                        code: ScardCode::S_SUCCESS,
                        msz,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::ListReaders {
                charset,
                context,
                groups,
                readers_is_null,
                cch_readers,
            } => {
                if !self.known(&context) {
                    return bad;
                }
                match self
                    .backend
                    .list_readers(&context, &groups)
                    .and_then(|g| multi(&g, charset, readers_is_null, cch_readers))
                {
                    Ok(msz) => Return::List {
                        code: ScardCode::S_SUCCESS,
                        msz,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::ContextAndString {
                op, context, sz, ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                long(match op {
                    StringOp::IntroduceReaderGroup => {
                        self.backend.introduce_reader_group(&context, &sz)
                    }
                    StringOp::ForgetReaderGroup => self.backend.forget_reader_group(&context, &sz),
                    StringOp::ForgetReader => self.backend.forget_reader(&context, &sz),
                })
            }
            Call::ContextAndTwoStrings {
                op,
                context,
                sz1,
                sz2,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                long(match op {
                    TwoStringOp::IntroduceReader => {
                        self.backend.introduce_reader(&context, &sz1, &sz2)
                    }
                    TwoStringOp::AddReaderToGroup => {
                        self.backend.add_reader_to_group(&context, &sz1, &sz2)
                    }
                    TwoStringOp::RemoveReaderFromGroup => {
                        self.backend.remove_reader_from_group(&context, &sz1, &sz2)
                    }
                })
            }
            Call::LocateCards {
                context,
                cards,
                readers,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                self.state_return(
                    io,
                    |b| b.locate_cards(&context, &cards, &readers),
                    readers.len(),
                )
            }
            Call::LocateCardsByAtr {
                context,
                atr_masks,
                readers,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                self.state_return(
                    io,
                    |b| b.locate_cards_by_atr(&context, &atr_masks, &readers),
                    readers.len(),
                )
            }
            Call::GetStatusChange {
                context,
                timeout,
                readers,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                self.state_return(
                    io,
                    |b| b.get_status_change(&context, timeout, &readers),
                    readers.len(),
                )
            }
            Call::Connect {
                context,
                reader,
                share_mode,
                preferred_protocols,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                match self
                    .backend
                    .connect(&context, &reader, share_mode, preferred_protocols)
                {
                    Ok((handle, active_protocol)) => Return::Connect {
                        code: ScardCode::S_SUCCESS,
                        handle,
                        active_protocol,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::Reconnect {
                handle,
                share_mode,
                preferred_protocols,
                initialization,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                match self.backend.reconnect(
                    &handle,
                    share_mode,
                    preferred_protocols,
                    initialization,
                ) {
                    Ok(active_protocol) => Return::Reconnect {
                        code: ScardCode::S_SUCCESS,
                        active_protocol,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::Disconnect {
                handle,
                disposition,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                long(self.backend.disconnect(&handle, disposition))
            }
            Call::BeginTransaction { handle, .. } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                long(self.backend.begin_transaction(&handle))
            }
            Call::EndTransaction {
                handle,
                disposition,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                long(self.backend.end_transaction(&handle, disposition))
            }
            Call::State {
                handle,
                atr_is_null,
                cb_atr_len,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                let r = self.backend.state(&handle).and_then(|s| {
                    if s.atr.len() > MAX_ATR {
                        return Err(ScardCode::F_INTERNAL_ERROR);
                    }
                    let atr = sized(s.atr.0, atr_is_null, cb_atr_len, 1, true)?;
                    Ok((s.state, s.protocol, atr))
                });
                match r {
                    Ok((state, protocol, atr)) => Return::State {
                        code: ScardCode::S_SUCCESS,
                        state,
                        protocol,
                        atr,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::Status {
                charset,
                handle,
                reader_names_is_null,
                cch_reader_len,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                let r = self.backend.status(&handle).and_then(|s| {
                    if s.atr.len() > MAX_STATUS_ATR {
                        return Err(ScardCode::F_INTERNAL_ERROR);
                    }
                    let names = multi(
                        &s.reader_names,
                        charset,
                        reader_names_is_null,
                        cch_reader_len,
                    )?;
                    Ok((names, s))
                });
                match r {
                    Ok((names, s)) => Return::Status {
                        code: ScardCode::S_SUCCESS,
                        names,
                        state: s.state,
                        protocol: s.protocol,
                        atr: s.atr,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::Transmit {
                handle,
                send_pci,
                send,
                recv_pci,
                recv_buffer_is_null,
                cb_recv_length,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                let r = self
                    .backend
                    .transmit(&handle, &send_pci, send.as_slice(), recv_pci.as_ref())
                    .and_then(|t| {
                        let recv = sized(t.data.0, recv_buffer_is_null, cb_recv_length, 1, false)?;
                        Ok((t.recv_pci.filter(|_| recv_pci.is_some()), recv))
                    });
                match r {
                    Ok((recv_pci, recv)) => Return::Transmit {
                        code: ScardCode::S_SUCCESS,
                        recv_pci,
                        recv,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::Control {
                handle,
                control_code,
                input,
                out_buffer_is_null,
                cb_out_buffer_size,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                match self
                    .backend
                    .control(&handle, control_code, input.as_slice())
                    .and_then(|o| sized(o, out_buffer_is_null, cb_out_buffer_size, 1, false))
                {
                    Ok(out) => Return::Control {
                        code: ScardCode::S_SUCCESS,
                        out,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::GetAttrib {
                handle,
                attr_id,
                attr_is_null,
                cb_attr_len,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                match self
                    .backend
                    .get_attrib(&handle, attr_id)
                    .and_then(|a| sized(a, attr_is_null, cb_attr_len, 1, true))
                {
                    Ok(attr) => Return::GetAttrib {
                        code: ScardCode::S_SUCCESS,
                        attr,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::SetAttrib {
                handle,
                attr_id,
                attr,
            } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                long(self.backend.set_attrib(&handle, attr_id, attr.as_slice()))
            }
            Call::ReadCache {
                lookup_name,
                context,
                card_identifier,
                freshness_counter,
                data_is_null,
                cb_data_len,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                match self
                    .backend
                    .read_cache(
                        &context,
                        &lookup_name,
                        card_identifier.as_slice(),
                        freshness_counter,
                    )
                    .and_then(|d| sized(d, data_is_null, cb_data_len, 1, false))
                {
                    Ok(data) => Return::ReadCache {
                        code: ScardCode::S_SUCCESS,
                        data,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::WriteCache {
                lookup_name,
                context,
                card_identifier,
                freshness_counter,
                data,
                ..
            } => {
                if !self.known(&context) {
                    return bad;
                }
                long(self.backend.write_cache(
                    &context,
                    &lookup_name,
                    card_identifier.as_slice(),
                    freshness_counter,
                    data.as_slice(),
                ))
            }
            Call::GetTransmitCount { handle } => {
                if !self.known(handle.context()) {
                    return bad;
                }
                match self.backend.get_transmit_count(&handle) {
                    Ok(count) => Return::GetTransmitCount {
                        code: ScardCode::S_SUCCESS,
                        count,
                    },
                    Err(c) => fail(c),
                }
            }
            Call::GetReaderIcon { context, reader } => {
                if !self.known(&context) {
                    return bad;
                }
                match self.backend.get_reader_icon(&context, &reader) {
                    Ok(d) => Return::GetReaderIcon {
                        code: ScardCode::S_SUCCESS,
                        data: Output::Data(Bytes(d)),
                    },
                    Err(c) => fail(c),
                }
            }
            Call::GetDeviceTypeId { context, reader } => {
                if !self.known(&context) {
                    return bad;
                }
                match self.backend.get_device_type_id(&context, &reader) {
                    Ok(device_id) => Return::GetDeviceTypeId {
                        code: ScardCode::S_SUCCESS,
                        device_id,
                    },
                    Err(c) => fail(c),
                }
            }
        }
    }

    /// The `StatusChange` return for the three reader-state calls: the backend must answer one state per reader asked.
    fn state_return(
        &mut self,
        io: u32,
        f: impl FnOnce(&mut B) -> Result<Vec<ReaderStateReturn>, ScardCode>,
        asked: usize,
    ) -> Return {
        match f(&mut self.backend) {
            Ok(readers) if readers.len() == asked => Return::StatusChange {
                code: ScardCode::S_SUCCESS,
                readers,
            },
            Ok(_) => Return::failure(io, ScardCode::F_INTERNAL_ERROR),
            Err(c) => Return::failure(io, c),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The smart card device of an `rdpdr::Session`.
// ---------------------------------------------------------------------------------------------

/// A call that stays pending on the smart card device.
struct HeldCall {
    token: PendingToken,
    file_id: u32,
    completion_id: u32,
    output_buffer_length: u32,
}

/// The `DeviceId` of a smart card redirection device with its [`ScardClient`], for [`rdpdr::Session::attach_device`].
///
/// The device serves the requests of MS-RDPEFS on a smart card device: create and close of the device file, and the
/// device control requests that carry the calls. Anything else (read, write, query, set, directory, notify, lock) is
/// completed with `STATUS_UNSUCCESSFUL` (MS-RDPEFS 3.1.5.2). A device control is served whether or not a file was
/// created: a Windows Server 2025 sends every call on `FileId` 1 without a create (`docs/notes/live-devices.md`). An
/// `IoControlCode` outside [`ioctl::ALL`] is dropped without a completion (3.1.4).
///
/// The response follows the rule of 3.2.5.2 (`docs/notes/scard.md`): a return structure longer than the request's
/// `OutputBufferLength` is completed with `STATUS_BUFFER_TOO_SMALL` and an empty buffer, and the server retries with a
/// doubled length.
pub struct ScardDevice<B> {
    device_id: u32,
    client: ScardClient<B>,
    files: Vec<u32>,
    next_file_id: u32,
    held: Vec<HeldCall>,
    max_open: usize,
}

impl<B> fmt::Debug for ScardDevice<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScardDevice")
            .field("device_id", &self.device_id)
            .field("files", &self.files.len())
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl<B: SmartCardBackend> ScardDevice<B> {
    /// The most device files open at once (this crate's bound).
    pub const MAX_OPEN: usize = 16;

    /// A smart card device announced as `device_id`.
    #[must_use]
    pub fn new(device_id: u32, client: ScardClient<B>) -> Self {
        Self {
            device_id,
            client,
            files: Vec::new(),
            next_file_id: 1,
            held: Vec::new(),
            max_open: Self::MAX_OPEN,
        }
    }

    /// The `DeviceId`.
    #[must_use]
    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    /// The client.
    #[must_use]
    pub fn client(&self) -> &ScardClient<B> {
        &self.client
    }

    /// The client, mutably: reach the backend, or release contexts.
    pub fn client_mut(&mut self) -> &mut ScardClient<B> {
        &mut self.client
    }

    /// The number of device files open.
    #[must_use]
    pub fn open_files(&self) -> usize {
        self.files.len()
    }

    fn alloc_file_id(&mut self) -> u32 {
        loop {
            let id = self.next_file_id;
            self.next_file_id = id.wrapping_add(1).max(1);
            if !self.files.contains(&id) {
                return id;
            }
        }
    }

    fn io_completion(
        req: &rdpdr::IoRequest,
        status: NtStatus,
        body: CompletionBody,
    ) -> IoCompletion {
        IoCompletion {
            device_id: req.device_id,
            completion_id: req.completion_id,
            io_status: status,
            body,
        }
    }

    /// The completion of a finished call, with the buffer-too-small rule.
    fn finished(
        device_id: u32,
        completion_id: u32,
        output_buffer_length: u32,
        status: NtStatus,
        out: Vec<u8>,
    ) -> IoCompletion {
        let (io_status, out) = if out.len() > output_buffer_length as usize {
            (NtStatus::BUFFER_TOO_SMALL, Vec::new())
        } else {
            (status, out)
        };
        IoCompletion {
            device_id,
            completion_id,
            io_status,
            body: CompletionBody::DeviceControl(out),
        }
    }

    /// The completion of a held call a `Cancel` ended.
    fn end_held(&mut self, c: &Cancelled, out: &mut DeviceOutput) {
        if let Some(at) = self.held.iter().position(|h| h.token == c.token) {
            let h = self.held.remove(at);
            out.completions.push(Self::finished(
                self.device_id,
                h.completion_id,
                h.output_buffer_length,
                NtStatus::SUCCESS,
                c.out.clone(),
            ));
        }
    }

    /// The `CompletionId` of the request held under `token`, for a backend that learns only the token of a call it
    /// left pending ([`SmartCardBackend::call_pending`]).
    #[must_use]
    pub fn completion_of(&self, token: PendingToken) -> Option<u32> {
        self.held
            .iter()
            .find(|h| h.token == token)
            .map(|h| h.completion_id)
    }

    /// Finish the held call of `completion_id` with its return structure.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no call with that `CompletionId` is held or `result` answers another call.
    pub fn complete(&mut self, completion_id: u32, result: Return) -> Result<IoCompletion, Error> {
        let at = self
            .held
            .iter()
            .position(|h| h.completion_id == completion_id)
            .ok_or(Error::Invalid("no such pending smart card request"))?;
        let out = self.client.complete(self.held[at].token, result)?;
        let h = self.held.remove(at);
        Ok(Self::finished(
            self.device_id,
            h.completion_id,
            h.output_buffer_length,
            NtStatus::SUCCESS,
            out,
        ))
    }
}

impl<B: SmartCardBackend + 'static> DeviceHandler for ScardDevice<B> {
    fn announces(&self) -> Result<Vec<DeviceAnnounce>, Error> {
        Ok(alloc::vec![DeviceAnnounce::smart_card(self.device_id)])
    }

    fn serves(&self, device_id: u32) -> bool {
        device_id == self.device_id
    }

    fn handle_io(&mut self, req: &rdpdr::IoRequest) -> Result<DeviceOutput, Error> {
        let mut out = DeviceOutput::default();
        let fail = || Self::io_completion(req, NtStatus::UNSUCCESSFUL, rdpdr::failure(&req.body));
        match &req.body {
            RequestBody::Create(_) => {
                let c = if self.files.len() >= self.max_open {
                    Self::io_completion(
                        req,
                        NtStatus::INSUFFICIENT_RESOURCES,
                        rdpdr::failure(&req.body),
                    )
                } else {
                    let file_id = self.alloc_file_id();
                    self.files.push(file_id);
                    Self::io_completion(
                        req,
                        NtStatus::SUCCESS,
                        CompletionBody::Create {
                            file_id,
                            information: 0,
                        },
                    )
                };
                out.completions.push(c);
            }
            RequestBody::Close => {
                if !self.files.contains(&req.file_id) {
                    out.completions.push(fail());
                    return Ok(out);
                }
                // The calls pending on the file are cancelled before the close is answered (the rule drives and ports
                // follow, MS-RDPEFS 3.2.5.2.5).
                let (gone, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.held)
                    .into_iter()
                    .partition(|h| h.file_id == req.file_id);
                self.held = kept;
                for h in gone {
                    self.client.abandon(h.token);
                    out.completions.push(IoCompletion {
                        device_id: self.device_id,
                        completion_id: h.completion_id,
                        io_status: NtStatus::CANCELLED,
                        body: CompletionBody::DeviceControl(Vec::new()),
                    });
                }
                self.files.retain(|&f| f != req.file_id);
                out.completions.push(Self::io_completion(
                    req,
                    NtStatus::SUCCESS,
                    CompletionBody::Close,
                ));
            }
            RequestBody::DeviceControl {
                output_buffer_length,
                io_control_code,
                input,
            } => {
                // No create is required: a Windows Server 2025 sent the calls on `FileId` 1 without ever creating a
                // file on the device (`docs/notes/live-devices.md`), and a request on a `FileId` this device did not
                // hand out is served like any other.
                // An unknown IoControlCode is an `Err`: dropped without a completion (3.1.4).
                let Ok(r) = self
                    .client
                    .handle_device_control_deferred(*io_control_code, input)
                else {
                    return Ok(out);
                };
                for c in &r.cancelled {
                    self.end_held(c, &mut out);
                }
                match r.outcome {
                    ControlOutcome::Done { status, out: buf } => {
                        out.completions.push(Self::finished(
                            req.device_id,
                            req.completion_id,
                            *output_buffer_length,
                            status,
                            buf,
                        ));
                    }
                    ControlOutcome::Pending(token) => {
                        self.held.push(HeldCall {
                            token,
                            file_id: req.file_id,
                            completion_id: req.completion_id,
                            output_buffer_length: *output_buffer_length,
                        });
                        out.held.push(HeldRequest {
                            device_id: req.device_id,
                            file_id: req.file_id,
                            completion_id: req.completion_id,
                        });
                    }
                }
            }
            _ => out.completions.push(fail()),
        }
        Ok(out)
    }

    fn complete(
        &mut self,
        device_id: u32,
        completion_id: u32,
        result: DeferredResult,
    ) -> Result<DeviceOutput, Error> {
        if device_id != self.device_id {
            return Err(Error::Invalid("not this smart card device"));
        }
        let DeferredResult::Scard(ret) = result else {
            return Err(Error::Invalid(
                "a smart card call is finished with a return structure",
            ));
        };
        let c = ScardDevice::complete(self, completion_id, ret)?;
        Ok(DeviceOutput {
            completions: alloc::vec![c],
            ..DeviceOutput::default()
        })
    }

    fn remove(&mut self, _device_id: u32) {
        self.release();
    }

    fn release(&mut self) {
        self.client.release_all();
        self.held.clear();
        self.files.clear();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
