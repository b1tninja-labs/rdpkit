//! Remote Programs (RAIL, MS-RDPERP): the PDUs of the static virtual channel named
//! [`CHANNEL_NAME`], the windowing alternate secondary drawing orders, the two capability sets, and
//! a sans-I/O client state machine for the handshake and the execute exchange ([`RailClient`]).
//!
//! # Layouts
//!
//! - **Channel PDUs** (2.2.2): the 4-octet header (`orderType`, `orderLength`; the length counts
//!   the whole PDU) and every PDU of 2.2.2.2 to 2.2.2.15. [`ClientPdu`] holds what the client
//!   sends and [`ServerPdu`] what the server sends; the PDUs that travel both ways (Handshake,
//!   Language Bar Information, Compartment Status, Window Cloak State Change) are in both. The
//!   direction decides how `orderType` 0x0003 (system parameters) is read, which is why decoding
//!   is per direction.
//! - **Window orders** (2.2.1.3): [`WindowOrder`] is one Windowing Alternate Secondary Drawing
//!   Order: window information, window icon, cached window icon, deleted window, notification
//!   icon, deleted notification icon and the two desktop forms. The caller hands in the octets
//!   from the control octet (0x2E) on; the order framing of MS-RDPEGDI (`orders.rs`) is not used.
//! - **Capability sets** (2.2.1.1): [`RemoteProgramsCaps`] and [`WindowListCaps`], including their
//!   2-octet type and 2-octet length.
//!
//! # What is refused
//!
//! Decoding and encoding refuse: an `orderLength` that disagrees with the buffer; a fixed-size
//! PDU with octets after its body; the string length limits of 2.2.2.3.1 (520, 520, 16000) and
//! 2.2.1.3 (title 520, balloon text 510, balloon title 126); a zero-length `ExeOrFile` in a Client
//! Execute; `TS_RAIL_EXEC_FLAG_TRANSLATE_FILES` without `TS_RAIL_EXEC_FLAG_FILE`; values the text
//! says MUST be one of a list (show state, `SC_*` command, `TS_RAIL_ORDER_TASKBARINFO` message,
//! move/size type, cloak and power-display state, notification `Version`, `AppBarEdge`,
//! `RPContent`, `WndSupportLevel`, icon colour depth, text scale 100 to 225); the GUID rule of
//! 2.2.2.10.1 for keyboard-layout profiles; and a window order flag this crate does not know,
//! because an unknown flag announces a field of unknown size. Counts that size an allocation are
//! checked against the octets that remain before anything is allocated.
//!
//! The Window Information order accepts every optional field; whether the three fields that need
//! `TS_WINDOW_LEVEL_SUPPORTED_EX` are legal depends on the negotiated level, which a decoder does
//! not know: [`WindowInfo::needs_supported_ex`] reports it for the caller to check.
//!
//! # Untrusted data
//!
//! Strings are the peer's. [`WString`] keeps the UTF-16 units exactly (an unpaired surrogate
//! survives a round trip) and its `Debug` prints a length only, because the arguments of a Client
//! Execute can carry a secret. Errors carry static text.
//!
//! See `docs/notes/rail.md` for what was read, which readings are this crate's choice and what
//! stays unverified.

#![allow(missing_docs)] // field and constant names are the specification's own
#![allow(
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::doc_markdown,
    clippy::match_same_arms,
    clippy::large_enum_variant,
    clippy::similar_names,
    clippy::trivially_copy_pass_by_ref
)]

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;

/// The static virtual channel name (MS-RDPERP 2.2.2), the `name` of its `CHANNEL_DEF`.
pub const CHANNEL_NAME: &str = "RAIL";
/// Octets of `TS_RAIL_PDU_HEADER` (2.2.2.1).
pub const HEADER_LEN: usize = 4;

/// `orderType` values of `TS_RAIL_PDU_HEADER` (2.2.2.1).
pub mod order_type {
    pub const EXEC: u16 = 0x0001;
    pub const ACTIVATE: u16 = 0x0002;
    pub const SYSPARAM: u16 = 0x0003;
    pub const SYSCOMMAND: u16 = 0x0004;
    pub const HANDSHAKE: u16 = 0x0005;
    pub const NOTIFY_EVENT: u16 = 0x0006;
    pub const WINDOWMOVE: u16 = 0x0008;
    pub const LOCALMOVESIZE: u16 = 0x0009;
    pub const MINMAXINFO: u16 = 0x000A;
    pub const CLIENTSTATUS: u16 = 0x000B;
    pub const SYSMENU: u16 = 0x000C;
    pub const LANGBARINFO: u16 = 0x000D;
    pub const GET_APPID_REQ: u16 = 0x000E;
    pub const GET_APPID_RESP: u16 = 0x000F;
    pub const TASKBARINFO: u16 = 0x0010;
    pub const LANGUAGEIMEINFO: u16 = 0x0011;
    pub const COMPARTMENTINFO: u16 = 0x0012;
    pub const HANDSHAKE_EX: u16 = 0x0013;
    pub const ZORDER_SYNC: u16 = 0x0014;
    pub const CLOAK: u16 = 0x0015;
    pub const POWER_DISPLAY_REQUEST: u16 = 0x0016;
    pub const SNAP_ARRANGE: u16 = 0x0017;
    pub const GET_APPID_RESP_EX: u16 = 0x0018;
    pub const TEXTSCALEINFO: u16 = 0x0019;
    pub const CARETBLINKINFO: u16 = 0x001A;
    pub const EXEC_RESULT: u16 = 0x0080;
}

/// `RailSupportLevel` bits of the Remote Programs Capability Set (2.2.1.1.1).
pub mod level {
    pub const SUPPORTED: u32 = 0x01;
    pub const DOCKED_LANGBAR_SUPPORTED: u32 = 0x02;
    pub const SHELL_INTEGRATION_SUPPORTED: u32 = 0x04;
    pub const LANGUAGE_IME_SYNC_SUPPORTED: u32 = 0x08;
    pub const SERVER_TO_CLIENT_IME_SYNC_SUPPORTED: u32 = 0x10;
    pub const HIDE_MINIMIZED_APPS_SUPPORTED: u32 = 0x20;
    pub const WINDOW_CLOAKING_SUPPORTED: u32 = 0x40;
    pub const HANDSHAKE_EX_SUPPORTED: u32 = 0x80;
}

/// `WndSupportLevel` values of the Window List Capability Set (2.2.1.1.2).
pub mod window_level {
    pub const NOT_SUPPORTED: u32 = 0;
    pub const SUPPORTED: u32 = 1;
    pub const SUPPORTED_EX: u32 = 2;
}

/// `Flags` of the Client Information PDU (2.2.2.2.2).
pub mod client_status {
    pub const ALLOWLOCALMOVESIZE: u32 = 0x0000_0001;
    pub const AUTORECONNECT: u32 = 0x0000_0002;
    pub const ZORDER_SYNC: u32 = 0x0000_0004;
    pub const WINDOW_RESIZE_MARGIN_SUPPORTED: u32 = 0x0000_0010;
    pub const HIGH_DPI_ICONS_SUPPORTED: u32 = 0x0000_0020;
    pub const APPBAR_REMOTING_SUPPORTED: u32 = 0x0000_0040;
    pub const POWER_DISPLAY_REQUEST_SUPPORTED: u32 = 0x0000_0080;
    pub const BIDIRECTIONAL_CLOAK_SUPPORTED: u32 = 0x0000_0200;
    pub const SUPPRESS_ICON_ORDERS: u32 = 0x0000_0400;
}

/// `railHandshakeFlags` of the HandshakeEx PDU (2.2.2.2.3).
pub mod handshake_ex {
    pub const HIDEF: u32 = 0x0000_0001;
    pub const EXTENDED_SPI_SUPPORTED: u32 = 0x0000_0002;
    pub const SNAP_ARRANGE_SUPPORTED: u32 = 0x0000_0004;
    pub const TEXT_SCALE_SUPPORTED: u32 = 0x0000_0008;
    pub const CARET_BLINK_SUPPORTED: u32 = 0x0000_0010;
    pub const EXTENDED_SPI_2_SUPPORTED: u32 = 0x0000_0020;
    pub const EXTENDED_SPI_3_SUPPORTED: u32 = 0x0000_0040;
}

/// `Flags` of the Client Execute PDU (2.2.2.3.1).
pub mod exec_flag {
    pub const EXPAND_WORKINGDIRECTORY: u16 = 0x0001;
    pub const TRANSLATE_FILES: u16 = 0x0002;
    pub const FILE: u16 = 0x0004;
    pub const EXPAND_ARGUMENTS: u16 = 0x0008;
    pub const APP_USER_MODEL_ID: u16 = 0x0010;
}

/// `ExecResult` values of the Server Execute Result PDU (2.2.2.3.2).
pub mod exec_result {
    pub const S_OK: u16 = 0x0000;
    pub const E_HOOK_NOT_LOADED: u16 = 0x0001;
    pub const E_DECODE_FAILED: u16 = 0x0002;
    pub const E_NOT_IN_ALLOWLIST: u16 = 0x0003;
    pub const E_FILE_NOT_FOUND: u16 = 0x0005;
    pub const E_FAIL: u16 = 0x0006;
    pub const E_SESSION_LOCKED: u16 = 0x0007;
}

/// `SystemParam` values of the System Parameters Update PDUs (2.2.2.4.1, 2.2.2.5.1).
pub mod spi {
    pub const SETDRAGFULLWINDOWS: u32 = 0x0000_0025;
    pub const SETKEYBOARDCUES: u32 = 0x0000_100B;
    pub const SETKEYBOARDPREF: u32 = 0x0000_0045;
    pub const SETWORKAREA: u32 = 0x0000_002F;
    pub const RAIL_DISPLAYCHANGE: u32 = 0x0000_F001;
    pub const SETMOUSEBUTTONSWAP: u32 = 0x0000_0021;
    pub const RAIL_TASKBARPOS: u32 = 0x0000_F000;
    pub const SETHIGHCONTRAST: u32 = 0x0000_0043;
    pub const SETCARETWIDTH: u32 = 0x0000_2007;
    pub const SETSTICKYKEYS: u32 = 0x0000_003B;
    pub const SETTOGGLEKEYS: u32 = 0x0000_0035;
    pub const SETFILTERKEYS: u32 = 0x0000_0033;
    pub const RAIL_DISPLAY_ANIMATIONS_ENABLED: u32 = 0x0000_F002;
    pub const RAIL_DISPLAY_ADVANCED_EFFECTS_ENABLED: u32 = 0x0000_F003;
    pub const RAIL_DISPLAY_AUTO_HIDE_SCROLLBARS: u32 = 0x0000_F004;
    pub const RAIL_DISPLAY_MESSAGE_DURATION: u32 = 0x0000_F005;
    pub const RAIL_CLOSED_CAPTION_FONT_COLOR: u32 = 0x0000_F006;
    pub const RAIL_CLOSED_CAPTION_FONT_OPACITY: u32 = 0x0000_F007;
    pub const RAIL_CLOSED_CAPTION_FONT_SIZE: u32 = 0x0000_F008;
    pub const RAIL_CLOSED_CAPTION_FONT_STYLE: u32 = 0x0000_F009;
    pub const RAIL_CLOSED_CAPTION_FONT_EDGE_EFFECT: u32 = 0x0000_F00A;
    pub const RAIL_CLOSED_CAPTION_BACKGROUND_COLOR: u32 = 0x0000_F00B;
    pub const RAIL_CLOSED_CAPTION_BACKGROUND_OPACITY: u32 = 0x0000_F00C;
    pub const RAIL_CLOSED_CAPTION_REGION_COLOR: u32 = 0x0000_F00D;
    pub const RAIL_CLOSED_CAPTION_REGION_OPACITY: u32 = 0x0000_F00E;
    pub const RAIL_ACCENT_COLOR: u32 = 0x0000_F00F;
    pub const RAIL_SYSTEM_USES_LIGHT_THEME: u32 = 0x0000_F010;
    pub const RAIL_APPS_USE_LIGHT_THEME: u32 = 0x0000_F011;
    /// Server to client only (2.2.2.5.1).
    pub const SETSCREENSAVEACTIVE: u32 = 0x0000_0011;
    /// Server to client only (2.2.2.5.1).
    pub const SETSCREENSAVESECURE: u32 = 0x0000_0077;
}

/// `Command` values of the Client System Command PDU (2.2.2.6.3).
pub mod sys_command {
    pub const SC_SIZE: u16 = 0xF000;
    pub const SC_MOVE: u16 = 0xF010;
    pub const SC_MINIMIZE: u16 = 0xF020;
    pub const SC_MAXIMIZE: u16 = 0xF030;
    pub const SC_CLOSE: u16 = 0xF060;
    pub const SC_KEYMENU: u16 = 0xF100;
    pub const SC_RESTORE: u16 = 0xF120;
    pub const SC_DEFAULT: u16 = 0xF160;
}

/// `MoveSizeType` values of the Server Move/Size PDUs (2.2.2.7.2).
pub mod wmsz {
    pub const LEFT: u16 = 1;
    pub const RIGHT: u16 = 2;
    pub const TOP: u16 = 3;
    pub const TOPLEFT: u16 = 4;
    pub const TOPRIGHT: u16 = 5;
    pub const BOTTOM: u16 = 6;
    pub const BOTTOMLEFT: u16 = 7;
    pub const BOTTOMRIGHT: u16 = 8;
    pub const MOVE: u16 = 9;
    pub const KEYMOVE: u16 = 10;
    pub const KEYSIZE: u16 = 11;
}

/// `TaskbarMessage` values of the Taskbar Tab Info PDU (2.2.2.14.1).
pub mod taskbar_msg {
    pub const TAB_REGISTER: u32 = 1;
    pub const TAB_UNREGISTER: u32 = 2;
    pub const TAB_ORDER: u32 = 3;
    pub const TAB_ACTIVE: u32 = 4;
    pub const TAB_PROPERTIES: u32 = 5;
}

/// Field-present and type flags of the windowing orders (2.2.1.3.1 to 2.2.1.3.3).
pub mod order_flag {
    pub const TYPE_WINDOW: u32 = 0x0100_0000;
    pub const TYPE_NOTIFY: u32 = 0x0200_0000;
    pub const TYPE_DESKTOP: u32 = 0x0400_0000;
    pub const STATE_NEW: u32 = 0x1000_0000;
    pub const STATE_DELETED: u32 = 0x2000_0000;
    pub const ICON: u32 = 0x4000_0000;
    pub const CACHEDICON: u32 = 0x8000_0000;
    pub const ICON_BIG: u32 = 0x0000_2000;
    pub const ICON_OVERLAY: u32 = 0x0010_0000;

    pub const FIELD_OWNER: u32 = 0x0000_0002;
    pub const FIELD_STYLE: u32 = 0x0000_0008;
    pub const FIELD_SHOW: u32 = 0x0000_0010;
    pub const FIELD_TITLE: u32 = 0x0000_0004;
    pub const FIELD_CLIENTAREAOFFSET: u32 = 0x0000_4000;
    pub const FIELD_CLIENTAREASIZE: u32 = 0x0001_0000;
    pub const FIELD_RESIZE_MARGIN_X: u32 = 0x0000_0080;
    pub const FIELD_RESIZE_MARGIN_Y: u32 = 0x0800_0000;
    pub const FIELD_RPCONTENT: u32 = 0x0002_0000;
    pub const FIELD_ROOTPARENT: u32 = 0x0004_0000;
    pub const FIELD_WNDOFFSET: u32 = 0x0000_0800;
    pub const FIELD_CLIENTDELTA: u32 = 0x0000_8000;
    pub const FIELD_WNDSIZE: u32 = 0x0000_0400;
    pub const FIELD_WNDRECTS: u32 = 0x0000_0100;
    pub const FIELD_VISOFFSET: u32 = 0x0000_1000;
    pub const FIELD_VISIBILITY: u32 = 0x0000_0200;
    pub const FIELD_OVERLAY_DESCRIPTION: u32 = 0x0040_0000;
    pub const FIELD_ICON_OVERLAY_NULL: u32 = 0x0020_0000;
    pub const FIELD_TASKBAR_BUTTON: u32 = 0x0080_0000;
    pub const FIELD_ENFORCE_SERVER_ZORDER: u32 = 0x0008_0000;
    pub const FIELD_APPBAR_STATE: u32 = 0x0000_0040;
    pub const FIELD_APPBAR_EDGE: u32 = 0x0000_0001;

    pub const FIELD_NOTIFY_VERSION: u32 = 0x0000_0008;
    pub const FIELD_NOTIFY_TIP: u32 = 0x0000_0001;
    pub const FIELD_NOTIFY_INFO_TIP: u32 = 0x0000_0002;
    pub const FIELD_NOTIFY_STATE: u32 = 0x0000_0004;

    pub const FIELD_DESKTOP_NONE: u32 = 0x0000_0001;
    pub const FIELD_DESKTOP_HOOKED: u32 = 0x0000_0002;
    pub const FIELD_DESKTOP_ARC_COMPLETED: u32 = 0x0000_0004;
    pub const FIELD_DESKTOP_ARC_BEGAN: u32 = 0x0000_0008;
    pub const FIELD_DESKTOP_ZORDER: u32 = 0x0000_0010;
    pub const FIELD_DESKTOP_ACTIVEWND: u32 = 0x0000_0020;
}

/// The control octet of every windowing order: class `TS_SECONDARY` (0x02) and `orderType`
/// `TS_ALTSEC_WINDOW` (0x0B) shifted left by two (MS-RDPEGDI 2.2.2.2.1.3.1.1, MS-RDPERP 2.2.1.3.1.1).
pub const ALTSEC_WINDOW_CONTROL: u8 = (0x0B << 2) | 0x02;

const MAX_PATH_BYTES: usize = 520;
const MAX_ARGS_BYTES: usize = 16_000;
const MAX_TITLE_BYTES: usize = 520;
const MAX_INFOTIP_TEXT_BYTES: usize = 510;
const MAX_INFOTIP_TITLE_BYTES: usize = 126;
/// The width of `ApplicationId` and `ProcessImageName` in the specification's own dump (4.5.7).
pub const APP_ID_FIELD_BYTES: usize = 512;
/// The width 2.2.2.8.1 and 2.2.2.8.2 print for the same fields; accepted on decode.
pub const APP_ID_FIELD_BYTES_TEXT: usize = 520;

// ---------------------------------------------------------------------------------------------
// Octet helpers
// ---------------------------------------------------------------------------------------------

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn i16(&mut self) -> Result<i16, Error> {
        let b = self.take(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i32(&mut self) -> Result<i32, Error> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn done(&self, what: &'static str) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid(what))
        }
    }
    /// `n` octets as UTF-16 units; `n` must be even.
    fn wstr(&mut self, n: usize, what: &'static str) -> Result<WString, Error> {
        if n % 2 != 0 {
            return Err(Error::Invalid(what));
        }
        let b = self.take(n)?;
        Ok(WString(
            b.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
        ))
    }
    /// A `UNICODE_STRING`: `CbString` then the units (2.2.1.2.1).
    fn ustring(&mut self, max: usize, what: &'static str) -> Result<WString, Error> {
        let n = usize::from(self.u16()?);
        if n > max {
            return Err(Error::Invalid(what));
        }
        self.wstr(n, what)
    }
    fn guid(&mut self) -> Result<Guid, Error> {
        let b = self.take(16)?;
        let mut g = [0u8; 16];
        g.copy_from_slice(b);
        Ok(Guid(g))
    }
    fn rect16(&mut self) -> Result<Rect16, Error> {
        Ok(Rect16 {
            left: self.u16()?,
            top: self.u16()?,
            right: self.u16()?,
            bottom: self.u16()?,
        })
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i16(out: &mut Vec<u8>, v: i16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_wstr(out: &mut Vec<u8>, s: &WString) {
    for u in &s.0 {
        put_u16(out, *u);
    }
}
fn put_rect16(out: &mut Vec<u8>, r: &Rect16) {
    put_u16(out, r.left);
    put_u16(out, r.top);
    put_u16(out, r.right);
    put_u16(out, r.bottom);
}
/// The length in octets of `s`, checked against `max` and the 16-bit field.
fn cb(s: &WString, max: usize, what: &'static str) -> Result<u16, Error> {
    let n = s.0.len() * 2;
    if n > max {
        return Err(Error::TooLong(what));
    }
    u16::try_from(n).map_err(|_| Error::TooLong(what))
}
fn put_ustring(
    out: &mut Vec<u8>,
    s: &WString,
    max: usize,
    what: &'static str,
) -> Result<(), Error> {
    put_u16(out, cb(s, max, what)?);
    put_wstr(out, s);
    Ok(())
}

fn begin(order_type: u16) -> Vec<u8> {
    let mut v = Vec::new();
    put_u16(&mut v, order_type);
    put_u16(&mut v, 0);
    v
}

fn finish(mut v: Vec<u8>) -> Result<Vec<u8>, Error> {
    let n = u16::try_from(v.len()).map_err(|_| Error::TooLong("rail pdu"))?;
    v[2..4].copy_from_slice(&n.to_le_bytes());
    Ok(v)
}

/// Split a whole PDU into its `orderType` and body. `orderLength` must equal the buffer.
fn open(buf: &[u8]) -> Result<(u16, Reader<'_>), Error> {
    if buf.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    let order_type = u16::from_le_bytes([buf[0], buf[1]]);
    let len = usize::from(u16::from_le_bytes([buf[2], buf[3]]));
    if len < HEADER_LEN {
        return Err(Error::Invalid("rail orderLength"));
    }
    if len > buf.len() {
        return Err(Error::Truncated);
    }
    if len < buf.len() {
        return Err(Error::Invalid("rail orderLength"));
    }
    Ok((order_type, Reader(&buf[HEADER_LEN..])))
}

/// Split the first PDU off `message`: the octets `orderLength` names, and what follows them. The
/// specification's 4.3.1 dump is two octets longer than its `orderLength`, so a receiver that
/// wants to tolerate such a tail uses this and ignores the rest.
pub fn split_pdu(message: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if message.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    let len = usize::from(u16::from_le_bytes([message[2], message[3]]));
    if len < HEADER_LEN {
        return Err(Error::Invalid("rail orderLength"));
    }
    message.split_at_checked(len).ok_or(Error::Truncated)
}

fn flag_byte(b: bool) -> u8 {
    u8::from(b)
}

// ---------------------------------------------------------------------------------------------
// Common types
// ---------------------------------------------------------------------------------------------

/// A string of UTF-16 code units as the specification carries them (not NUL-terminated unless
/// stated). The units are kept exactly, so a round trip is lossless. `Debug` prints only a
/// length: a Client Execute's arguments may hold a secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WString(Vec<u16>);

impl WString {
    /// Wrap UTF-16 units.
    #[must_use]
    pub fn new(units: Vec<u16>) -> Self {
        Self(units)
    }
    /// Encode `s` as UTF-16.
    #[must_use]
    pub fn from_text(s: &str) -> Self {
        Self(s.encode_utf16().collect())
    }
    /// The units.
    #[must_use]
    pub fn units(&self) -> &[u16] {
        &self.0
    }
    /// Length in UTF-16 units.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether there are no units.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The text, with U+FFFD for an unpaired surrogate. Untrusted.
    #[must_use]
    pub fn to_string_lossy(&self) -> String {
        char::decode_utf16(self.0.iter().copied())
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }
}

impl fmt::Debug for WString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WString({} units, redacted)", self.0.len())
    }
}

/// `TS_RECTANGLE_16` (2.2.1.2.2): left, top, right, bottom, each unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect16 {
    pub left: u16,
    pub top: u16,
    pub right: u16,
    pub bottom: u16,
}

/// A GUID in its wire form (2.2.2.10.1.1): `Data1` 4 octets, `Data2` 2, `Data3` 2 (all
/// little-endian), then 8 octets in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Build from the 11 components of the specification's notation.
    #[must_use]
    pub const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }
    /// Whether this is `GUID_NULL`.
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0 == [0; 16]
    }
}

/// `GUID_NULL`.
pub const GUID_NULL: Guid = Guid([0; 16]);
/// `GUID_MSIME_JPN` (2.2.2.10.1, `LanguageProfileCLSID`).
pub const GUID_MSIME_JPN: Guid = Guid::new(
    0x03B5_835F,
    0xF03C,
    0x411B,
    [0x9C, 0xE2, 0xAA, 0x23, 0xE1, 0x17, 0x1E, 0x36],
);
/// `GUID_MSIME_KOR`.
pub const GUID_MSIME_KOR: Guid = Guid::new(
    0xA028_AE76,
    0x01B1,
    0x46C2,
    [0x99, 0xC4, 0xAC, 0xD9, 0x85, 0x8A, 0xE0, 0x02],
);
/// `GUID_CHSIME`.
pub const GUID_CHSIME: Guid = Guid::new(
    0x81D4_E9C9,
    0x1D3B,
    0x41BC,
    [0x9E, 0x6C, 0x4B, 0x40, 0xBF, 0x79, 0xE3, 0x5E],
);
/// `GUID_CHTIME`.
pub const GUID_CHTIME: Guid = Guid::new(
    0x531F_DEBF,
    0x9B4C,
    0x4A43,
    [0xA2, 0xAA, 0x96, 0x0E, 0x8F, 0xCD, 0xC7, 0x32],
);
/// `GUID_PROFILE_NEWPHONETIC` (2.2.2.10.1, `ProfileGUID`).
pub const GUID_PROFILE_NEWPHONETIC: Guid = Guid::new(
    0xB2F9_C502,
    0x1742,
    0x11D4,
    [0x97, 0x90, 0x00, 0x80, 0xC8, 0x82, 0x68, 0x7E],
);
/// `GUID_PROFILE_CHANGJIE`.
pub const GUID_PROFILE_CHANGJIE: Guid = Guid::new(
    0x4BDF_9F03,
    0xC7D3,
    0x11D4,
    [0xB2, 0xAB, 0x00, 0x80, 0xC8, 0x82, 0x68, 0x7E],
);
/// `GUID_PROFILE_QUICK`.
pub const GUID_PROFILE_QUICK: Guid = Guid::new(
    0x6024_B45F,
    0x5C54,
    0x11D4,
    [0xB9, 0x21, 0x00, 0x80, 0xC8, 0x82, 0x68, 0x7E],
);
/// `GUID_PROFILE_CANTONESE`.
pub const GUID_PROFILE_CANTONESE: Guid = Guid::new(
    0x0AEC_109C,
    0x7E96,
    0x11D4,
    [0xB2, 0xEF, 0x00, 0x80, 0xC8, 0x82, 0x68, 0x7E],
);
/// `GUID_PROFILE_PINYIN`.
pub const GUID_PROFILE_PINYIN: Guid = Guid::new(
    0xF3BA_9077,
    0x6C7E,
    0x11D4,
    [0x97, 0xFA, 0x00, 0x80, 0xC8, 0x82, 0x68, 0x7E],
);
/// `GUID_PROFILE_SIMPLEFAST`.
pub const GUID_PROFILE_SIMPLEFAST: Guid = Guid::new(
    0xFA55_0B04,
    0x5AD7,
    0x411F,
    [0xA5, 0xAC, 0xCA, 0x03, 0x8E, 0xC5, 0x15, 0xD7],
);
/// `GUID_GUID_PROFILE_MSIME_JPN` (the name as 2.2.2.10.1 prints it).
pub const GUID_PROFILE_MSIME_JPN: Guid = Guid::new(
    0xA76C_93D9,
    0x5523,
    0x4E90,
    [0xAA, 0xFA, 0x4D, 0xB1, 0x12, 0xF9, 0xAC, 0x76],
);
/// `GUID_PROFILE_MSIME_KOR`.
pub const GUID_PROFILE_MSIME_KOR: Guid = Guid::new(
    0xB5FE_1F02,
    0xD5F2,
    0x4445,
    [0x9C, 0x03, 0xC5, 0x68, 0xF2, 0x3C, 0x99, 0xA1],
);

// ---------------------------------------------------------------------------------------------
// Capability sets (2.2.1.1)
// ---------------------------------------------------------------------------------------------

/// `CAPSTYPE_RAIL`.
pub const CAPSTYPE_RAIL: u16 = 0x0017;
/// `CAPSTYPE_WINDOW`.
pub const CAPSTYPE_WINDOW: u16 = 0x0018;

/// The Remote Programs Capability Set (2.2.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteProgramsCaps {
    /// `RailSupportLevel`, the bits of [`level`].
    pub rail_support_level: u32,
}

impl RemoteProgramsCaps {
    /// Octets on the wire, type and length included.
    pub const LEN: usize = 8;

    /// Whether `level::SUPPORTED` is set.
    #[must_use]
    pub fn supported(&self) -> bool {
        self.rail_support_level & level::SUPPORTED != 0
    }

    fn check(&self) -> Result<(), Error> {
        let known = level::SUPPORTED
            | level::DOCKED_LANGBAR_SUPPORTED
            | level::SHELL_INTEGRATION_SUPPORTED
            | level::LANGUAGE_IME_SYNC_SUPPORTED
            | level::SERVER_TO_CLIENT_IME_SYNC_SUPPORTED
            | level::HIDE_MINIMIZED_APPS_SUPPORTED
            | level::WINDOW_CLOAKING_SUPPORTED
            | level::HANDSHAKE_EX_SUPPORTED;
        if self.rail_support_level & !known != 0 {
            return Err(Error::Invalid("rail support level reserved bits"));
        }
        if !self.supported() && self.rail_support_level != 0 {
            return Err(Error::Invalid("rail support level without SUPPORTED"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut v = Vec::with_capacity(Self::LEN);
        put_u16(&mut v, CAPSTYPE_RAIL);
        put_u16(&mut v, 8);
        put_u32(&mut v, self.rail_support_level);
        Ok(v)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        if r.u16()? != CAPSTYPE_RAIL {
            return Err(Error::Invalid("remote programs capability type"));
        }
        if r.u16()? != 8 {
            return Err(Error::Invalid("remote programs capability length"));
        }
        let caps = Self {
            rail_support_level: r.u32()?,
        };
        r.done("remote programs capability trailing octets")?;
        caps.check()?;
        Ok(caps)
    }
}

/// The Window List Capability Set (2.2.1.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowListCaps {
    /// `WndSupportLevel`, one of [`window_level`].
    pub wnd_support_level: u32,
    /// `NumIconCaches`.
    pub num_icon_caches: u8,
    /// `NumIconCacheEntries`.
    pub num_icon_cache_entries: u16,
}

impl WindowListCaps {
    /// Octets on the wire, type and length included.
    pub const LEN: usize = 11;

    fn check(&self) -> Result<(), Error> {
        if self.wnd_support_level > window_level::SUPPORTED_EX {
            return Err(Error::Invalid("window support level"));
        }
        Ok(())
    }

    /// The caps a client confirms: the level it supports and the icon cache sizes limited to the
    /// server's (3.2.5.1.4: the minimum of both, never above the server's).
    #[must_use]
    pub fn confirm(&self, server: &Self) -> Self {
        Self {
            wnd_support_level: self.wnd_support_level.min(server.wnd_support_level),
            num_icon_caches: self.num_icon_caches.min(server.num_icon_caches),
            num_icon_cache_entries: self
                .num_icon_cache_entries
                .min(server.num_icon_cache_entries),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut v = Vec::with_capacity(Self::LEN);
        put_u16(&mut v, CAPSTYPE_WINDOW);
        put_u16(&mut v, 11);
        put_u32(&mut v, self.wnd_support_level);
        v.push(self.num_icon_caches);
        put_u16(&mut v, self.num_icon_cache_entries);
        Ok(v)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        if r.u16()? != CAPSTYPE_WINDOW {
            return Err(Error::Invalid("window list capability type"));
        }
        if r.u16()? != 11 {
            return Err(Error::Invalid("window list capability length"));
        }
        let caps = Self {
            wnd_support_level: r.u32()?,
            num_icon_caches: r.u8()?,
            num_icon_cache_entries: r.u16()?,
        };
        r.done("window list capability trailing octets")?;
        caps.check()?;
        Ok(caps)
    }
}

// ---------------------------------------------------------------------------------------------
// Channel PDU bodies
// ---------------------------------------------------------------------------------------------

/// The Handshake PDU (2.2.2.2.1), both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshake {
    pub build_number: u32,
}

/// The HandshakeEx PDU (2.2.2.2.3), server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeEx {
    pub build_number: u32,
    /// `railHandshakeFlags`, the bits of [`handshake_ex`].
    pub flags: u32,
}

/// The Client Information PDU (2.2.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientStatus {
    /// `Flags`, the bits of [`client_status`].
    pub flags: u32,
}

/// The Client Execute PDU (2.2.2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientExec {
    /// `Flags`, the bits of [`exec_flag`].
    pub flags: u16,
    /// `ExeOrFile`, nonzero length, at most 520 octets.
    pub exe_or_file: WString,
    /// `WorkingDir`, at most 520 octets; empty means absent.
    pub working_dir: WString,
    /// `Arguments`, at most 16000 octets; empty means absent.
    pub arguments: WString,
}

impl ClientExec {
    fn check(&self) -> Result<(), Error> {
        if self.exe_or_file.is_empty() {
            return Err(Error::Invalid("execute ExeOrFile empty"));
        }
        if self.flags & exec_flag::TRANSLATE_FILES != 0 && self.flags & exec_flag::FILE == 0 {
            return Err(Error::Invalid("execute TRANSLATE_FILES without FILE"));
        }
        Ok(())
    }
}

/// The Server Execute Result PDU (2.2.2.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// `Flags`, copied from the Client Execute so the client can match them.
    pub flags: u16,
    /// `ExecResult`, one of [`exec_result`].
    pub exec_result: u16,
    /// `RawResult`, an operating-system specific code.
    pub raw_result: u32,
    /// `ExeOrFile`, copied from the Client Execute; at most 520 octets.
    pub exe_or_file: WString,
}

/// `TS_HIGHCONTRAST` (2.2.2.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighContrast {
    /// `Flags` (`HCF_*`).
    pub flags: u32,
    /// `ColorScheme`: the units as sent, a terminating NUL included if the sender wrote one (the
    /// 4.4.1 dump has a single NUL unit).
    pub color_scheme: WString,
}

/// `TS_FILTERKEYS` (2.2.2.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterKeys {
    pub flags: u32,
    pub wait_time: u32,
    pub delay_time: u32,
    pub repeat_time: u32,
    pub bounce_time: u32,
}

/// `TS_ACCENTCOLOR` (2.2.2.4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccentColor {
    /// `FieldsValidFlags` (`RACF_*`).
    pub fields_valid_flags: u32,
    pub accent_color: u32,
    pub colorization_color: u32,
    pub colorization_color_balance: u32,
    pub colorization_afterglow: u32,
    pub colorization_afterglow_balance: u32,
    pub colorization_blur_balance: u32,
    pub colorization_glass_attribute: u32,
    pub color_prevalence: u32,
    pub enable_window_colorization: u32,
    pub accent_color_menu: u32,
    pub start_color_menu: u32,
    /// `AccentPalette`, its length in octets is `AccentPaletteLength`.
    pub accent_palette: Vec<u8>,
}

/// The Client System Parameters Update PDU (2.2.2.4.1): one system parameter and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientSysParam {
    DragFullWindows(bool),
    KeyboardCues(bool),
    KeyboardPref(bool),
    MouseButtonSwap(bool),
    WorkArea(Rect16),
    DisplayChange(Rect16),
    TaskbarPos(Rect16),
    HighContrast(HighContrast),
    CaretWidth(u32),
    /// `TS_STICKYKEYS`: its only field is `Flags` (`SKF_*`).
    StickyKeys(u32),
    /// `TS_TOGGLEKEYS`: its only field is `Flags` (`TKF_*`).
    ToggleKeys(u32),
    FilterKeys(FilterKeys),
    DisplayAnimationsEnabled(bool),
    DisplayAdvancedEffectsEnabled(bool),
    DisplayAutoHideScrollbars(bool),
    DisplayMessageDuration(u32),
    /// One of the nine closed-caption parameters: `param` is `spi::RAIL_CLOSED_CAPTION_*`
    /// (0xF006 to 0xF00E) and `value` the one-octet enumeration value.
    ClosedCaption {
        param: u32,
        value: u8,
    },
    AccentColor(AccentColor),
    SystemUsesLightTheme(bool),
    AppsUseLightTheme(bool),
}

impl ClientSysParam {
    /// The `SystemParam` value.
    #[must_use]
    pub fn param_id(&self) -> u32 {
        match self {
            Self::DragFullWindows(_) => spi::SETDRAGFULLWINDOWS,
            Self::KeyboardCues(_) => spi::SETKEYBOARDCUES,
            Self::KeyboardPref(_) => spi::SETKEYBOARDPREF,
            Self::MouseButtonSwap(_) => spi::SETMOUSEBUTTONSWAP,
            Self::WorkArea(_) => spi::SETWORKAREA,
            Self::DisplayChange(_) => spi::RAIL_DISPLAYCHANGE,
            Self::TaskbarPos(_) => spi::RAIL_TASKBARPOS,
            Self::HighContrast(_) => spi::SETHIGHCONTRAST,
            Self::CaretWidth(_) => spi::SETCARETWIDTH,
            Self::StickyKeys(_) => spi::SETSTICKYKEYS,
            Self::ToggleKeys(_) => spi::SETTOGGLEKEYS,
            Self::FilterKeys(_) => spi::SETFILTERKEYS,
            Self::DisplayAnimationsEnabled(_) => spi::RAIL_DISPLAY_ANIMATIONS_ENABLED,
            Self::DisplayAdvancedEffectsEnabled(_) => spi::RAIL_DISPLAY_ADVANCED_EFFECTS_ENABLED,
            Self::DisplayAutoHideScrollbars(_) => spi::RAIL_DISPLAY_AUTO_HIDE_SCROLLBARS,
            Self::DisplayMessageDuration(_) => spi::RAIL_DISPLAY_MESSAGE_DURATION,
            Self::ClosedCaption { param, .. } => *param,
            Self::AccentColor(_) => spi::RAIL_ACCENT_COLOR,
            Self::SystemUsesLightTheme(_) => spi::RAIL_SYSTEM_USES_LIGHT_THEME,
            Self::AppsUseLightTheme(_) => spi::RAIL_APPS_USE_LIGHT_THEME,
        }
    }

    /// The [`handshake_ex`] flag the server must have advertised before this parameter is sent
    /// (the "SHOULD NOT be sent" notes of 2.2.2.4.1), or `None` if none is needed.
    #[must_use]
    pub fn required_handshake_flag(&self) -> Option<u32> {
        match self.param_id() {
            spi::SETCARETWIDTH | spi::SETSTICKYKEYS | spi::SETTOGGLEKEYS | spi::SETFILTERKEYS => {
                Some(handshake_ex::EXTENDED_SPI_SUPPORTED)
            }
            spi::RAIL_DISPLAY_ANIMATIONS_ENABLED..=spi::RAIL_CLOSED_CAPTION_REGION_OPACITY => {
                Some(handshake_ex::EXTENDED_SPI_2_SUPPORTED)
            }
            spi::RAIL_ACCENT_COLOR..=spi::RAIL_APPS_USE_LIGHT_THEME => {
                Some(handshake_ex::EXTENDED_SPI_3_SUPPORTED)
            }
            _ => None,
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::DragFullWindows(b)
            | Self::KeyboardCues(b)
            | Self::KeyboardPref(b)
            | Self::MouseButtonSwap(b)
            | Self::DisplayAnimationsEnabled(b)
            | Self::DisplayAdvancedEffectsEnabled(b)
            | Self::DisplayAutoHideScrollbars(b) => out.push(flag_byte(*b)),
            Self::WorkArea(r) | Self::DisplayChange(r) | Self::TaskbarPos(r) => put_rect16(out, r),
            Self::HighContrast(h) => {
                put_u32(out, h.flags);
                let n = u32::try_from(h.color_scheme.len() * 2)
                    .map_err(|_| Error::TooLong("high contrast color scheme"))?;
                put_u32(out, n);
                put_wstr(out, &h.color_scheme);
            }
            Self::CaretWidth(v)
            | Self::StickyKeys(v)
            | Self::ToggleKeys(v)
            | Self::DisplayMessageDuration(v) => {
                if matches!(self, Self::CaretWidth(0)) {
                    return Err(Error::Invalid("caret width below 1"));
                }
                put_u32(out, *v);
            }
            Self::FilterKeys(k) => {
                put_u32(out, k.flags);
                put_u32(out, k.wait_time);
                put_u32(out, k.delay_time);
                put_u32(out, k.repeat_time);
                put_u32(out, k.bounce_time);
            }
            Self::ClosedCaption { param, value } => {
                if !(spi::RAIL_CLOSED_CAPTION_FONT_COLOR..=spi::RAIL_CLOSED_CAPTION_REGION_OPACITY)
                    .contains(param)
                {
                    return Err(Error::Invalid("closed caption system parameter"));
                }
                out.push(*value);
            }
            Self::AccentColor(a) => {
                for v in [
                    a.fields_valid_flags,
                    a.accent_color,
                    a.colorization_color,
                    a.colorization_color_balance,
                    a.colorization_afterglow,
                    a.colorization_afterglow_balance,
                    a.colorization_blur_balance,
                    a.colorization_glass_attribute,
                    a.color_prevalence,
                    a.enable_window_colorization,
                    a.accent_color_menu,
                    a.start_color_menu,
                ] {
                    put_u32(out, v);
                }
                let n = u32::try_from(a.accent_palette.len())
                    .map_err(|_| Error::TooLong("accent palette"))?;
                put_u32(out, n);
                out.extend_from_slice(&a.accent_palette);
            }
            Self::SystemUsesLightTheme(b) | Self::AppsUseLightTheme(b) => {
                put_u32(out, u32::from(*b));
            }
        }
        Ok(())
    }

    fn decode_body(param: u32, r: &mut Reader<'_>) -> Result<Self, Error> {
        let flag = |r: &mut Reader<'_>| -> Result<bool, Error> { Ok(r.u8()? != 0) };
        let v = match param {
            spi::SETDRAGFULLWINDOWS => Self::DragFullWindows(flag(r)?),
            spi::SETKEYBOARDCUES => Self::KeyboardCues(flag(r)?),
            spi::SETKEYBOARDPREF => Self::KeyboardPref(flag(r)?),
            spi::SETMOUSEBUTTONSWAP => Self::MouseButtonSwap(flag(r)?),
            spi::SETWORKAREA => Self::WorkArea(r.rect16()?),
            spi::RAIL_DISPLAYCHANGE => Self::DisplayChange(r.rect16()?),
            spi::RAIL_TASKBARPOS => Self::TaskbarPos(r.rect16()?),
            spi::SETHIGHCONTRAST => {
                let flags = r.u32()?;
                let n = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
                Self::HighContrast(HighContrast {
                    flags,
                    color_scheme: r.wstr(n, "high contrast color scheme length")?,
                })
            }
            spi::SETCARETWIDTH => {
                let w = r.u32()?;
                if w == 0 {
                    return Err(Error::Invalid("caret width below 1"));
                }
                Self::CaretWidth(w)
            }
            spi::SETSTICKYKEYS => Self::StickyKeys(r.u32()?),
            spi::SETTOGGLEKEYS => Self::ToggleKeys(r.u32()?),
            spi::SETFILTERKEYS => Self::FilterKeys(FilterKeys {
                flags: r.u32()?,
                wait_time: r.u32()?,
                delay_time: r.u32()?,
                repeat_time: r.u32()?,
                bounce_time: r.u32()?,
            }),
            spi::RAIL_DISPLAY_ANIMATIONS_ENABLED => Self::DisplayAnimationsEnabled(flag(r)?),
            spi::RAIL_DISPLAY_ADVANCED_EFFECTS_ENABLED => {
                Self::DisplayAdvancedEffectsEnabled(flag(r)?)
            }
            spi::RAIL_DISPLAY_AUTO_HIDE_SCROLLBARS => Self::DisplayAutoHideScrollbars(flag(r)?),
            spi::RAIL_DISPLAY_MESSAGE_DURATION => Self::DisplayMessageDuration(r.u32()?),
            p if (spi::RAIL_CLOSED_CAPTION_FONT_COLOR
                ..=spi::RAIL_CLOSED_CAPTION_REGION_OPACITY)
                .contains(&p) =>
            {
                Self::ClosedCaption {
                    param: p,
                    value: r.u8()?,
                }
            }
            spi::RAIL_ACCENT_COLOR => {
                let mut f = [0u32; 12];
                for slot in &mut f {
                    *slot = r.u32()?;
                }
                let n = usize::try_from(r.u32()?).map_err(|_| Error::Truncated)?;
                Self::AccentColor(AccentColor {
                    fields_valid_flags: f[0],
                    accent_color: f[1],
                    colorization_color: f[2],
                    colorization_color_balance: f[3],
                    colorization_afterglow: f[4],
                    colorization_afterglow_balance: f[5],
                    colorization_blur_balance: f[6],
                    colorization_glass_attribute: f[7],
                    color_prevalence: f[8],
                    enable_window_colorization: f[9],
                    accent_color_menu: f[10],
                    start_color_menu: f[11],
                    accent_palette: r.take(n)?.to_vec(),
                })
            }
            spi::RAIL_SYSTEM_USES_LIGHT_THEME => Self::SystemUsesLightTheme(r.u32()? != 0),
            spi::RAIL_APPS_USE_LIGHT_THEME => Self::AppsUseLightTheme(r.u32()? != 0),
            _ => return Err(Error::Unsupported("client system parameter")),
        };
        Ok(v)
    }
}

/// The Server System Parameters Update PDU (2.2.2.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSysParam {
    /// `SPI_SETSCREENSAVEACTIVE`.
    ScreenSaveActive(bool),
    /// `SPI_SETSCREENSAVESECURE`.
    ScreenSaveSecure(bool),
}

/// The Client Activate PDU (2.2.2.6.1) is [`ClientPdu::Activate`]; this is the System Menu PDU
/// (2.2.2.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysMenu {
    pub window_id: u32,
    pub left: i16,
    pub top: i16,
}

/// The Client System Command PDU (2.2.2.6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysCommand {
    pub window_id: u32,
    /// `Command`, one of [`sys_command`].
    pub command: u16,
}

/// The Client Notify Event PDU (2.2.2.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyEvent {
    pub window_id: u32,
    pub notify_icon_id: u32,
    /// `Message` (`WM_*`, `NIN_*`).
    pub message: u32,
}

/// The Client Window Move PDU (2.2.2.7.4, `orderType` 0x0008) and the Client Window Snap PDU
/// (2.2.2.7.5, 0x0017) share this body; which one it is is the [`ClientPdu`] variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowRect {
    pub window_id: u32,
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
}

/// The Language Bar Information PDU (2.2.2.9.1) is [`ClientPdu::LangBar`] and
/// [`ServerPdu::LangBar`]. The Language Profile Information PDU (2.2.2.10.1), client to server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageImeInfo {
    /// `ProfileType`: 1 input processor, 2 keyboard layout.
    pub profile_type: u32,
    pub language_id: u16,
    pub language_profile_clsid: Guid,
    pub profile_guid: Guid,
    pub keyboard_layout: u32,
}

/// `TF_PROFILETYPE_INPUTPROCESSOR`.
pub const TF_PROFILETYPE_INPUTPROCESSOR: u32 = 1;
/// `TF_PROFILETYPE_KEYBOARDLAYOUT`.
pub const TF_PROFILETYPE_KEYBOARDLAYOUT: u32 = 2;

/// The Compartment Status Information PDU (2.2.2.10.2), both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compartment {
    pub ime_state: u32,
    pub ime_conv_mode: u32,
    pub ime_sentence_mode: u32,
    pub kana_mode: u32,
}

/// The Server Min Max Info PDU (2.2.2.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinMaxInfo {
    pub window_id: u32,
    pub max_width: i16,
    pub max_height: i16,
    pub max_pos_x: i16,
    pub max_pos_y: i16,
    pub min_track_width: i16,
    pub min_track_height: i16,
    pub max_track_width: i16,
    pub max_track_height: i16,
}

/// The Server Move/Size Start PDU and Server Move/Size End PDU (2.2.2.7.2, 2.2.2.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalMoveSize {
    pub window_id: u32,
    /// `IsMoveSizeStart`: nonzero (start) or zero (end).
    pub start: bool,
    /// `MoveSizeType`, one of [`wmsz`].
    pub move_size_type: u16,
    /// `PosX` (start) or `TopLeftX` (end).
    pub x: i16,
    /// `PosY` (start) or `TopLeftY` (end).
    pub y: i16,
}

/// The Server Get Application ID Response PDU (2.2.2.8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdResponse {
    pub window_id: u32,
    /// `ApplicationId`, up to its first NUL.
    pub application_id: WString,
}

/// The Server Get Application ID Extended Response PDU (2.2.2.8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdResponseEx {
    pub window_id: u32,
    pub application_id: WString,
    pub process_id: u32,
    /// `ProcessImageName`, up to its first NUL.
    pub process_image_name: WString,
}

/// The Taskbar Tab Info PDU (2.2.2.14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskbarInfo {
    /// `TaskbarMessage`, one of [`taskbar_msg`].
    pub message: u32,
    pub window_id_tab: u32,
    /// `Body`, whose meaning depends on `message`.
    pub body: u32,
}

// ---------------------------------------------------------------------------------------------
// Direction enums
// ---------------------------------------------------------------------------------------------

/// A PDU the client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientPdu {
    Handshake(Handshake),
    Status(ClientStatus),
    Exec(ClientExec),
    SysParam(ClientSysParam),
    Activate {
        window_id: u32,
        enabled: bool,
    },
    SysMenu(SysMenu),
    SysCommand(SysCommand),
    NotifyEvent(NotifyEvent),
    GetAppId {
        window_id: u32,
    },
    WindowMove(WindowRect),
    WindowSnap(WindowRect),
    LangBar {
        status: u32,
    },
    LanguageImeInfo(LanguageImeInfo),
    Compartment(Compartment),
    Cloak {
        window_id: u32,
        cloaked: bool,
    },
    /// `TextScaleFactor`, 100 to 225.
    TextScale {
        factor: u32,
    },
    /// `CaretBlinkRate`, milliseconds; `0xFFFF_FFFF` is no blinking.
    CaretBlink {
        rate: u32,
    },
}

fn simple(order_type: u16, window_id: u32) -> Vec<u8> {
    let mut v = begin(order_type);
    put_u32(&mut v, window_id);
    v
}

impl ClientPdu {
    /// The PDU as octets, header included.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let v = match self {
            Self::Handshake(h) => {
                let mut v = begin(order_type::HANDSHAKE);
                put_u32(&mut v, h.build_number);
                v
            }
            Self::Status(s) => {
                let mut v = begin(order_type::CLIENTSTATUS);
                put_u32(&mut v, s.flags);
                v
            }
            Self::Exec(e) => {
                e.check()?;
                let mut v = begin(order_type::EXEC);
                put_u16(&mut v, e.flags);
                put_u16(
                    &mut v,
                    cb(&e.exe_or_file, MAX_PATH_BYTES, "execute ExeOrFile")?,
                );
                put_u16(
                    &mut v,
                    cb(&e.working_dir, MAX_PATH_BYTES, "execute WorkingDir")?,
                );
                put_u16(
                    &mut v,
                    cb(&e.arguments, MAX_ARGS_BYTES, "execute Arguments")?,
                );
                put_wstr(&mut v, &e.exe_or_file);
                put_wstr(&mut v, &e.working_dir);
                put_wstr(&mut v, &e.arguments);
                v
            }
            Self::SysParam(p) => {
                let mut v = begin(order_type::SYSPARAM);
                put_u32(&mut v, p.param_id());
                p.encode_body(&mut v)?;
                v
            }
            Self::Activate { window_id, enabled } => {
                let mut v = simple(order_type::ACTIVATE, *window_id);
                v.push(flag_byte(*enabled));
                v
            }
            Self::SysMenu(m) => {
                let mut v = simple(order_type::SYSMENU, m.window_id);
                put_i16(&mut v, m.left);
                put_i16(&mut v, m.top);
                v
            }
            Self::SysCommand(c) => {
                check_sys_command(c.command)?;
                let mut v = simple(order_type::SYSCOMMAND, c.window_id);
                put_u16(&mut v, c.command);
                v
            }
            Self::NotifyEvent(n) => {
                let mut v = simple(order_type::NOTIFY_EVENT, n.window_id);
                put_u32(&mut v, n.notify_icon_id);
                put_u32(&mut v, n.message);
                v
            }
            Self::GetAppId { window_id } => simple(order_type::GET_APPID_REQ, *window_id),
            Self::WindowMove(w) => encode_window_rect(order_type::WINDOWMOVE, w),
            Self::WindowSnap(w) => encode_window_rect(order_type::SNAP_ARRANGE, w),
            Self::LangBar { status } => encode_langbar(*status),
            Self::LanguageImeInfo(l) => {
                l.check()?;
                let mut v = begin(order_type::LANGUAGEIMEINFO);
                put_u32(&mut v, l.profile_type);
                put_u16(&mut v, l.language_id);
                v.extend_from_slice(&l.language_profile_clsid.0);
                v.extend_from_slice(&l.profile_guid.0);
                put_u32(&mut v, l.keyboard_layout);
                v
            }
            Self::Compartment(c) => encode_compartment(c),
            Self::Cloak { window_id, cloaked } => encode_cloak(*window_id, *cloaked),
            Self::TextScale { factor } => {
                check_text_scale(*factor)?;
                let mut v = begin(order_type::TEXTSCALEINFO);
                put_u32(&mut v, *factor);
                v
            }
            Self::CaretBlink { rate } => {
                let mut v = begin(order_type::CARETBLINKINFO);
                put_u32(&mut v, *rate);
                v
            }
        };
        finish(v)
    }

    /// Decode one whole client-to-server PDU.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (ot, mut r) = open(buf)?;
        let pdu = match ot {
            order_type::HANDSHAKE => Self::Handshake(Handshake {
                build_number: r.u32()?,
            }),
            order_type::CLIENTSTATUS => Self::Status(ClientStatus { flags: r.u32()? }),
            order_type::EXEC => {
                let flags = r.u16()?;
                let exe_len = usize::from(r.u16()?);
                let wd_len = usize::from(r.u16()?);
                let args_len = usize::from(r.u16()?);
                if exe_len == 0 || exe_len > MAX_PATH_BYTES {
                    return Err(Error::Invalid("execute ExeOrFileLength"));
                }
                if wd_len > MAX_PATH_BYTES {
                    return Err(Error::Invalid("execute WorkingDirLength"));
                }
                if args_len > MAX_ARGS_BYTES {
                    return Err(Error::Invalid("execute ArgumentsLen"));
                }
                let e = ClientExec {
                    flags,
                    exe_or_file: r.wstr(exe_len, "execute ExeOrFileLength")?,
                    working_dir: r.wstr(wd_len, "execute WorkingDirLength")?,
                    arguments: r.wstr(args_len, "execute ArgumentsLen")?,
                };
                e.check()?;
                Self::Exec(e)
            }
            order_type::SYSPARAM => {
                let param = r.u32()?;
                Self::SysParam(ClientSysParam::decode_body(param, &mut r)?)
            }
            order_type::ACTIVATE => Self::Activate {
                window_id: r.u32()?,
                enabled: r.u8()? != 0,
            },
            order_type::SYSMENU => Self::SysMenu(SysMenu {
                window_id: r.u32()?,
                left: r.i16()?,
                top: r.i16()?,
            }),
            order_type::SYSCOMMAND => {
                let c = SysCommand {
                    window_id: r.u32()?,
                    command: r.u16()?,
                };
                check_sys_command(c.command)?;
                Self::SysCommand(c)
            }
            order_type::NOTIFY_EVENT => Self::NotifyEvent(NotifyEvent {
                window_id: r.u32()?,
                notify_icon_id: r.u32()?,
                message: r.u32()?,
            }),
            order_type::GET_APPID_REQ => Self::GetAppId {
                window_id: r.u32()?,
            },
            order_type::WINDOWMOVE => Self::WindowMove(decode_window_rect(&mut r)?),
            order_type::SNAP_ARRANGE => Self::WindowSnap(decode_window_rect(&mut r)?),
            order_type::LANGBARINFO => Self::LangBar { status: r.u32()? },
            order_type::LANGUAGEIMEINFO => {
                let l = LanguageImeInfo {
                    profile_type: r.u32()?,
                    language_id: r.u16()?,
                    language_profile_clsid: r.guid()?,
                    profile_guid: r.guid()?,
                    keyboard_layout: r.u32()?,
                };
                l.check()?;
                Self::LanguageImeInfo(l)
            }
            order_type::COMPARTMENTINFO => Self::Compartment(decode_compartment(&mut r)?),
            order_type::CLOAK => {
                let (window_id, cloaked) = decode_cloak(&mut r)?;
                Self::Cloak { window_id, cloaked }
            }
            order_type::TEXTSCALEINFO => {
                let factor = r.u32()?;
                check_text_scale(factor)?;
                Self::TextScale { factor }
            }
            order_type::CARETBLINKINFO => Self::CaretBlink { rate: r.u32()? },
            _ => return Err(Error::Unsupported("client rail orderType")),
        };
        r.done("rail pdu trailing octets")?;
        Ok(pdu)
    }
}

impl LanguageImeInfo {
    fn check(&self) -> Result<(), Error> {
        if self.profile_type == TF_PROFILETYPE_KEYBOARDLAYOUT
            && !(self.language_profile_clsid.is_null() && self.profile_guid.is_null())
        {
            return Err(Error::Invalid(
                "language profile GUID for a keyboard layout",
            ));
        }
        Ok(())
    }
}

fn check_sys_command(c: u16) -> Result<(), Error> {
    use sys_command as s;
    if matches!(
        c,
        s::SC_SIZE
            | s::SC_MOVE
            | s::SC_MINIMIZE
            | s::SC_MAXIMIZE
            | s::SC_CLOSE
            | s::SC_KEYMENU
            | s::SC_RESTORE
            | s::SC_DEFAULT
    ) {
        Ok(())
    } else {
        Err(Error::Invalid("system command"))
    }
}

fn check_text_scale(f: u32) -> Result<(), Error> {
    if (100..=225).contains(&f) {
        Ok(())
    } else {
        Err(Error::Invalid("text scale factor"))
    }
}

fn encode_window_rect(ot: u16, w: &WindowRect) -> Vec<u8> {
    let mut v = simple(ot, w.window_id);
    put_i16(&mut v, w.left);
    put_i16(&mut v, w.top);
    put_i16(&mut v, w.right);
    put_i16(&mut v, w.bottom);
    v
}

fn decode_window_rect(r: &mut Reader<'_>) -> Result<WindowRect, Error> {
    Ok(WindowRect {
        window_id: r.u32()?,
        left: r.i16()?,
        top: r.i16()?,
        right: r.i16()?,
        bottom: r.i16()?,
    })
}

fn encode_langbar(status: u32) -> Vec<u8> {
    let mut v = begin(order_type::LANGBARINFO);
    put_u32(&mut v, status);
    v
}

fn encode_compartment(c: &Compartment) -> Vec<u8> {
    let mut v = begin(order_type::COMPARTMENTINFO);
    put_u32(&mut v, c.ime_state);
    put_u32(&mut v, c.ime_conv_mode);
    put_u32(&mut v, c.ime_sentence_mode);
    put_u32(&mut v, c.kana_mode);
    v
}

fn decode_compartment(r: &mut Reader<'_>) -> Result<Compartment, Error> {
    Ok(Compartment {
        ime_state: r.u32()?,
        ime_conv_mode: r.u32()?,
        ime_sentence_mode: r.u32()?,
        kana_mode: r.u32()?,
    })
}

fn encode_cloak(window_id: u32, cloaked: bool) -> Vec<u8> {
    let mut v = simple(order_type::CLOAK, window_id);
    v.push(flag_byte(cloaked));
    v
}

fn decode_cloak(r: &mut Reader<'_>) -> Result<(u32, bool), Error> {
    let id = r.u32()?;
    let c = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Invalid("cloak state")),
    };
    Ok((id, c))
}

/// A PDU the server sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerPdu {
    Handshake(Handshake),
    HandshakeEx(HandshakeEx),
    ExecResult(ExecResult),
    SysParam(ServerSysParam),
    MinMaxInfo(MinMaxInfo),
    LocalMoveSize(LocalMoveSize),
    AppId(AppIdResponse),
    AppIdEx(AppIdResponseEx),
    LangBar { status: u32 },
    Compartment(Compartment),
    ZOrderSync { window_id_marker: u32 },
    Cloak { window_id: u32, cloaked: bool },
    PowerDisplayRequest { active: bool },
    TaskbarInfo(TaskbarInfo),
}

/// Write `s` into a field of exactly `width` octets: the units, a NUL, zero padding.
fn put_fixed_wstr(
    out: &mut Vec<u8>,
    s: &WString,
    width: usize,
    what: &'static str,
) -> Result<(), Error> {
    if s.0.contains(&0) {
        return Err(Error::Invalid(what));
    }
    if (s.0.len() + 1) * 2 > width {
        return Err(Error::TooLong(what));
    }
    put_wstr(out, s);
    out.resize(out.len() + (width - s.0.len() * 2), 0);
    Ok(())
}

/// Read a field of `width` octets as the units before the first NUL (or all of them).
fn fixed_wstr(r: &mut Reader<'_>, width: usize, what: &'static str) -> Result<WString, Error> {
    let w = r.wstr(width, what)?;
    let end = w.0.iter().position(|u| *u == 0).unwrap_or(w.0.len());
    Ok(WString(w.0[..end].to_vec()))
}

impl ServerPdu {
    /// The PDU as octets, header included. The application-ID PDUs use the 512-octet field of
    /// the specification's dump (4.5.7).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let v = match self {
            Self::Handshake(h) => {
                let mut v = begin(order_type::HANDSHAKE);
                put_u32(&mut v, h.build_number);
                v
            }
            Self::HandshakeEx(h) => {
                let mut v = begin(order_type::HANDSHAKE_EX);
                put_u32(&mut v, h.build_number);
                put_u32(&mut v, h.flags);
                v
            }
            Self::ExecResult(e) => {
                let mut v = begin(order_type::EXEC_RESULT);
                put_u16(&mut v, e.flags);
                put_u16(&mut v, e.exec_result);
                put_u32(&mut v, e.raw_result);
                put_u16(&mut v, 0);
                put_u16(
                    &mut v,
                    cb(&e.exe_or_file, MAX_PATH_BYTES, "execute result ExeOrFile")?,
                );
                put_wstr(&mut v, &e.exe_or_file);
                v
            }
            Self::SysParam(p) => {
                let mut v = begin(order_type::SYSPARAM);
                let (id, b) = match p {
                    ServerSysParam::ScreenSaveActive(b) => (spi::SETSCREENSAVEACTIVE, *b),
                    ServerSysParam::ScreenSaveSecure(b) => (spi::SETSCREENSAVESECURE, *b),
                };
                put_u32(&mut v, id);
                v.push(flag_byte(b));
                v
            }
            Self::MinMaxInfo(m) => {
                let mut v = simple(order_type::MINMAXINFO, m.window_id);
                for x in [
                    m.max_width,
                    m.max_height,
                    m.max_pos_x,
                    m.max_pos_y,
                    m.min_track_width,
                    m.min_track_height,
                    m.max_track_width,
                    m.max_track_height,
                ] {
                    put_i16(&mut v, x);
                }
                v
            }
            Self::LocalMoveSize(m) => {
                check_wmsz(m.move_size_type)?;
                let mut v = simple(order_type::LOCALMOVESIZE, m.window_id);
                put_u16(&mut v, u16::from(m.start));
                put_u16(&mut v, m.move_size_type);
                put_i16(&mut v, m.x);
                put_i16(&mut v, m.y);
                v
            }
            Self::AppId(a) => {
                let mut v = simple(order_type::GET_APPID_RESP, a.window_id);
                put_fixed_wstr(
                    &mut v,
                    &a.application_id,
                    APP_ID_FIELD_BYTES,
                    "application id",
                )?;
                v
            }
            Self::AppIdEx(a) => {
                let mut v = simple(order_type::GET_APPID_RESP_EX, a.window_id);
                put_fixed_wstr(
                    &mut v,
                    &a.application_id,
                    APP_ID_FIELD_BYTES,
                    "application id",
                )?;
                put_u32(&mut v, a.process_id);
                put_fixed_wstr(
                    &mut v,
                    &a.process_image_name,
                    APP_ID_FIELD_BYTES,
                    "process image name",
                )?;
                v
            }
            Self::LangBar { status } => encode_langbar(*status),
            Self::Compartment(c) => encode_compartment(c),
            Self::ZOrderSync { window_id_marker } => {
                simple(order_type::ZORDER_SYNC, *window_id_marker)
            }
            Self::Cloak { window_id, cloaked } => encode_cloak(*window_id, *cloaked),
            Self::PowerDisplayRequest { active } => {
                let mut v = begin(order_type::POWER_DISPLAY_REQUEST);
                put_u32(&mut v, u32::from(*active));
                v
            }
            Self::TaskbarInfo(t) => {
                check_taskbar(t.message)?;
                let mut v = begin(order_type::TASKBARINFO);
                put_u32(&mut v, t.message);
                put_u32(&mut v, t.window_id_tab);
                put_u32(&mut v, t.body);
                v
            }
        };
        finish(v)
    }

    /// Decode one whole server-to-client PDU.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (ot, mut r) = open(buf)?;
        let pdu = match ot {
            order_type::HANDSHAKE => Self::Handshake(Handshake {
                build_number: r.u32()?,
            }),
            order_type::HANDSHAKE_EX => Self::HandshakeEx(HandshakeEx {
                build_number: r.u32()?,
                flags: r.u32()?,
            }),
            order_type::EXEC_RESULT => {
                let flags = r.u16()?;
                let exec_result = r.u16()?;
                let raw_result = r.u32()?;
                let _padding = r.u16()?;
                let n = usize::from(r.u16()?);
                if n > MAX_PATH_BYTES {
                    return Err(Error::Invalid("execute result ExeOrFileLength"));
                }
                Self::ExecResult(ExecResult {
                    flags,
                    exec_result,
                    raw_result,
                    exe_or_file: r.wstr(n, "execute result ExeOrFileLength")?,
                })
            }
            order_type::SYSPARAM => {
                let id = r.u32()?;
                let b = r.u8()? != 0;
                match id {
                    spi::SETSCREENSAVEACTIVE => Self::SysParam(ServerSysParam::ScreenSaveActive(b)),
                    spi::SETSCREENSAVESECURE => Self::SysParam(ServerSysParam::ScreenSaveSecure(b)),
                    _ => return Err(Error::Unsupported("server system parameter")),
                }
            }
            order_type::MINMAXINFO => Self::MinMaxInfo(MinMaxInfo {
                window_id: r.u32()?,
                max_width: r.i16()?,
                max_height: r.i16()?,
                max_pos_x: r.i16()?,
                max_pos_y: r.i16()?,
                min_track_width: r.i16()?,
                min_track_height: r.i16()?,
                max_track_width: r.i16()?,
                max_track_height: r.i16()?,
            }),
            order_type::LOCALMOVESIZE => {
                let m = LocalMoveSize {
                    window_id: r.u32()?,
                    start: r.u16()? != 0,
                    move_size_type: r.u16()?,
                    x: r.i16()?,
                    y: r.i16()?,
                };
                check_wmsz(m.move_size_type)?;
                Self::LocalMoveSize(m)
            }
            order_type::GET_APPID_RESP => {
                let window_id = r.u32()?;
                let width = r.len();
                if width != APP_ID_FIELD_BYTES && width != APP_ID_FIELD_BYTES_TEXT {
                    return Err(Error::Invalid("application id field size"));
                }
                Self::AppId(AppIdResponse {
                    window_id,
                    application_id: fixed_wstr(&mut r, width, "application id")?,
                })
            }
            order_type::GET_APPID_RESP_EX => {
                let window_id = r.u32()?;
                // application id, process id, process image name: two fields of one width.
                let rest = r.len();
                let width = match rest {
                    n if n == 2 * APP_ID_FIELD_BYTES + 4 => APP_ID_FIELD_BYTES,
                    n if n == 2 * APP_ID_FIELD_BYTES_TEXT + 4 => APP_ID_FIELD_BYTES_TEXT,
                    _ => return Err(Error::Invalid("application id field size")),
                };
                let application_id = fixed_wstr(&mut r, width, "application id")?;
                let process_id = r.u32()?;
                Self::AppIdEx(AppIdResponseEx {
                    window_id,
                    application_id,
                    process_id,
                    process_image_name: fixed_wstr(&mut r, width, "process image name")?,
                })
            }
            order_type::LANGBARINFO => Self::LangBar { status: r.u32()? },
            order_type::COMPARTMENTINFO => Self::Compartment(decode_compartment(&mut r)?),
            order_type::ZORDER_SYNC => Self::ZOrderSync {
                window_id_marker: r.u32()?,
            },
            order_type::CLOAK => {
                let (window_id, cloaked) = decode_cloak(&mut r)?;
                Self::Cloak { window_id, cloaked }
            }
            order_type::POWER_DISPLAY_REQUEST => Self::PowerDisplayRequest {
                active: match r.u32()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Invalid("power display request state")),
                },
            },
            order_type::TASKBARINFO => {
                let t = TaskbarInfo {
                    message: r.u32()?,
                    window_id_tab: r.u32()?,
                    body: r.u32()?,
                };
                check_taskbar(t.message)?;
                Self::TaskbarInfo(t)
            }
            _ => return Err(Error::Unsupported("server rail orderType")),
        };
        r.done("rail pdu trailing octets")?;
        Ok(pdu)
    }
}

fn check_wmsz(t: u16) -> Result<(), Error> {
    if (wmsz::LEFT..=wmsz::KEYSIZE).contains(&t) {
        Ok(())
    } else {
        Err(Error::Invalid("move/size type"))
    }
}

fn check_taskbar(m: u32) -> Result<(), Error> {
    if (taskbar_msg::TAB_REGISTER..=taskbar_msg::TAB_PROPERTIES).contains(&m) {
        Ok(())
    } else {
        Err(Error::Invalid("taskbar message"))
    }
}

// ---------------------------------------------------------------------------------------------
// Windowing orders (2.2.1.3)
// ---------------------------------------------------------------------------------------------

/// `TS_ICON_INFO` (2.2.1.2.3).
#[derive(Clone, PartialEq, Eq)]
pub struct IconInfo {
    pub cache_entry: u16,
    pub cache_id: u8,
    /// 1, 4, 8, 16, 24 or 32.
    pub bpp: u8,
    pub width: u16,
    pub height: u16,
    /// Present exactly when `bpp` is 1, 4 or 8.
    pub color_table: Option<Vec<u8>>,
    pub bits_mask: Vec<u8>,
    pub bits_color: Vec<u8>,
}

impl fmt::Debug for IconInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IconInfo")
            .field("cache_entry", &self.cache_entry)
            .field("cache_id", &self.cache_id)
            .field("bpp", &self.bpp)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("mask_octets", &self.bits_mask.len())
            .field("color_octets", &self.bits_color.len())
            .finish_non_exhaustive()
    }
}

fn has_color_table(bpp: u8) -> bool {
    matches!(bpp, 1 | 4 | 8)
}

impl IconInfo {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if !matches!(self.bpp, 1 | 4 | 8 | 16 | 24 | 32) {
            return Err(Error::Invalid("icon color depth"));
        }
        if has_color_table(self.bpp) != self.color_table.is_some() {
            return Err(Error::Invalid("icon color table presence"));
        }
        put_u16(out, self.cache_entry);
        out.push(self.cache_id);
        out.push(self.bpp);
        put_u16(out, self.width);
        put_u16(out, self.height);
        let n16 = |n: usize| u16::try_from(n).map_err(|_| Error::TooLong("icon data"));
        if let Some(t) = &self.color_table {
            put_u16(out, n16(t.len())?);
        }
        put_u16(out, n16(self.bits_mask.len())?);
        put_u16(out, n16(self.bits_color.len())?);
        out.extend_from_slice(&self.bits_mask);
        if let Some(t) = &self.color_table {
            out.extend_from_slice(t);
        }
        out.extend_from_slice(&self.bits_color);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let cache_entry = r.u16()?;
        let cache_id = r.u8()?;
        let bpp = r.u8()?;
        if !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) {
            return Err(Error::Invalid("icon color depth"));
        }
        let width = r.u16()?;
        let height = r.u16()?;
        let cb_table = if has_color_table(bpp) {
            Some(usize::from(r.u16()?))
        } else {
            None
        };
        let cb_mask = usize::from(r.u16()?);
        let cb_color = usize::from(r.u16()?);
        let bits_mask = r.take(cb_mask)?.to_vec();
        let color_table = match cb_table {
            Some(n) => Some(r.take(n)?.to_vec()),
            None => None,
        };
        let bits_color = r.take(cb_color)?.to_vec();
        Ok(Self {
            cache_entry,
            cache_id,
            bpp,
            width,
            height,
            color_table,
            bits_mask,
            bits_color,
        })
    }
}

/// `TS_CACHED_ICON_INFO` (2.2.1.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedIconInfo {
    pub cache_entry: u16,
    pub cache_id: u8,
}

impl CachedIconInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        put_u16(out, self.cache_entry);
        out.push(self.cache_id);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            cache_entry: r.u16()?,
            cache_id: r.u8()?,
        })
    }
}

/// The Window Information order (2.2.1.3.1.2.1): every optional field is `Some` exactly when its
/// field-present flag is set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowInfo {
    pub window_id: u32,
    /// `WINDOW_ORDER_STATE_NEW`.
    pub is_new: bool,
    pub owner_window_id: Option<u32>,
    /// `Style` and `ExtendedStyle`.
    pub style: Option<(u32, u32)>,
    /// `ShowState`: 0, 2, 3 or 5.
    pub show_state: Option<u8>,
    /// `TitleInfo`, at most 520 octets.
    pub title: Option<WString>,
    pub client_offset: Option<(i32, i32)>,
    /// `ClientAreaWidth` and `ClientAreaHeight` (`TS_WINDOW_LEVEL_SUPPORTED_EX`).
    pub client_area_size: Option<(u32, u32)>,
    /// `WindowLeftResizeMargin` and `WindowRightResizeMargin`.
    pub resize_margin_x: Option<(u32, u32)>,
    /// `WindowTopResizeMargin` and `WindowBottomResizeMargin`.
    pub resize_margin_y: Option<(u32, u32)>,
    /// `RPContent`: 0 or 1 (`TS_WINDOW_LEVEL_SUPPORTED_EX`).
    pub rp_content: Option<u8>,
    /// `RootParentHandle` (`TS_WINDOW_LEVEL_SUPPORTED_EX`).
    pub root_parent_handle: Option<u32>,
    pub window_offset: Option<(i32, i32)>,
    pub window_client_delta: Option<(i32, i32)>,
    pub window_size: Option<(u32, u32)>,
    pub window_rects: Option<Vec<Rect16>>,
    pub visible_offset: Option<(i32, i32)>,
    pub visibility_rects: Option<Vec<Rect16>>,
    pub overlay_description: Option<WString>,
    /// `WINDOW_ORDER_FIELD_ICON_OVERLAY_NULL`.
    pub icon_overlay_null: bool,
    pub taskbar_button: Option<u8>,
    pub enforce_server_zorder: Option<u8>,
    pub app_bar_state: Option<u8>,
    /// `AppBarEdge`: 0 left, 1 top, 2 right, 3 bottom.
    pub app_bar_edge: Option<u8>,
}

impl WindowInfo {
    /// Whether a field that needs `TS_WINDOW_LEVEL_SUPPORTED_EX` (client area size, `RPContent`,
    /// root parent) is present.
    #[must_use]
    pub fn needs_supported_ex(&self) -> bool {
        self.client_area_size.is_some()
            || self.rp_content.is_some()
            || self.root_parent_handle.is_some()
    }

    fn flags(&self) -> u32 {
        use order_flag as f;
        let mut fl = f::TYPE_WINDOW;
        let mut set = |c: bool, bit: u32| {
            if c {
                fl |= bit;
            }
        };
        set(self.is_new, f::STATE_NEW);
        set(self.owner_window_id.is_some(), f::FIELD_OWNER);
        set(self.style.is_some(), f::FIELD_STYLE);
        set(self.show_state.is_some(), f::FIELD_SHOW);
        set(self.title.is_some(), f::FIELD_TITLE);
        set(self.client_offset.is_some(), f::FIELD_CLIENTAREAOFFSET);
        set(self.client_area_size.is_some(), f::FIELD_CLIENTAREASIZE);
        set(self.resize_margin_x.is_some(), f::FIELD_RESIZE_MARGIN_X);
        set(self.resize_margin_y.is_some(), f::FIELD_RESIZE_MARGIN_Y);
        set(self.rp_content.is_some(), f::FIELD_RPCONTENT);
        set(self.root_parent_handle.is_some(), f::FIELD_ROOTPARENT);
        set(self.window_offset.is_some(), f::FIELD_WNDOFFSET);
        set(self.window_client_delta.is_some(), f::FIELD_CLIENTDELTA);
        set(self.window_size.is_some(), f::FIELD_WNDSIZE);
        set(self.window_rects.is_some(), f::FIELD_WNDRECTS);
        set(self.visible_offset.is_some(), f::FIELD_VISOFFSET);
        set(self.visibility_rects.is_some(), f::FIELD_VISIBILITY);
        set(
            self.overlay_description.is_some(),
            f::FIELD_OVERLAY_DESCRIPTION,
        );
        set(self.icon_overlay_null, f::FIELD_ICON_OVERLAY_NULL);
        set(self.taskbar_button.is_some(), f::FIELD_TASKBAR_BUTTON);
        set(
            self.enforce_server_zorder.is_some(),
            f::FIELD_ENFORCE_SERVER_ZORDER,
        );
        set(self.app_bar_state.is_some(), f::FIELD_APPBAR_STATE);
        set(self.app_bar_edge.is_some(), f::FIELD_APPBAR_EDGE);
        fl
    }

    fn encode_fields(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(v) = self.owner_window_id {
            put_u32(out, v);
        }
        if let Some((s, e)) = self.style {
            put_u32(out, s);
            put_u32(out, e);
        }
        if let Some(s) = self.show_state {
            if !matches!(s, 0 | 2 | 3 | 5) {
                return Err(Error::Invalid("window show state"));
            }
            out.push(s);
        }
        if let Some(t) = &self.title {
            put_ustring(out, t, MAX_TITLE_BYTES, "window title")?;
        }
        if let Some((x, y)) = self.client_offset {
            put_i32(out, x);
            put_i32(out, y);
        }
        if let Some((w, h)) = self.client_area_size {
            put_u32(out, w);
            put_u32(out, h);
        }
        if let Some((l, r)) = self.resize_margin_x {
            put_u32(out, l);
            put_u32(out, r);
        }
        if let Some((t, b)) = self.resize_margin_y {
            put_u32(out, t);
            put_u32(out, b);
        }
        if let Some(c) = self.rp_content {
            if c > 1 {
                return Err(Error::Invalid("window RPContent"));
            }
            out.push(c);
        }
        if let Some(h) = self.root_parent_handle {
            put_u32(out, h);
        }
        for p in [self.window_offset, self.window_client_delta]
            .into_iter()
            .flatten()
        {
            put_i32(out, p.0);
            put_i32(out, p.1);
        }
        if let Some((w, h)) = self.window_size {
            put_u32(out, w);
            put_u32(out, h);
        }
        if let Some(rects) = &self.window_rects {
            put_rects(out, rects)?;
        }
        if let Some((x, y)) = self.visible_offset {
            put_i32(out, x);
            put_i32(out, y);
        }
        if let Some(rects) = &self.visibility_rects {
            put_rects(out, rects)?;
        }
        if let Some(d) = &self.overlay_description {
            put_ustring(out, d, usize::from(u16::MAX), "overlay description")?;
        }
        if let Some(b) = self.taskbar_button {
            out.push(b);
        }
        if let Some(z) = self.enforce_server_zorder {
            out.push(z);
        }
        if let Some(s) = self.app_bar_state {
            out.push(s);
        }
        if let Some(e) = self.app_bar_edge {
            if e > 3 {
                return Err(Error::Invalid("app bar edge"));
            }
            out.push(e);
        }
        Ok(())
    }

    fn decode_fields(window_id: u32, flags: u32, r: &mut Reader<'_>) -> Result<Self, Error> {
        use order_flag as f;
        let known = f::TYPE_WINDOW
            | f::STATE_NEW
            | f::FIELD_OWNER
            | f::FIELD_STYLE
            | f::FIELD_SHOW
            | f::FIELD_TITLE
            | f::FIELD_CLIENTAREAOFFSET
            | f::FIELD_CLIENTAREASIZE
            | f::FIELD_RESIZE_MARGIN_X
            | f::FIELD_RESIZE_MARGIN_Y
            | f::FIELD_RPCONTENT
            | f::FIELD_ROOTPARENT
            | f::FIELD_WNDOFFSET
            | f::FIELD_CLIENTDELTA
            | f::FIELD_WNDSIZE
            | f::FIELD_WNDRECTS
            | f::FIELD_VISOFFSET
            | f::FIELD_VISIBILITY
            | f::FIELD_OVERLAY_DESCRIPTION
            | f::FIELD_ICON_OVERLAY_NULL
            | f::FIELD_TASKBAR_BUTTON
            | f::FIELD_ENFORCE_SERVER_ZORDER
            | f::FIELD_APPBAR_STATE
            | f::FIELD_APPBAR_EDGE;
        if flags & !known != 0 {
            return Err(Error::Unsupported("window order flag"));
        }
        let has = |bit: u32| flags & bit != 0;
        let pair_i32 =
            |r: &mut Reader<'_>| -> Result<(i32, i32), Error> { Ok((r.i32()?, r.i32()?)) };
        let pair_u32 =
            |r: &mut Reader<'_>| -> Result<(u32, u32), Error> { Ok((r.u32()?, r.u32()?)) };
        let mut w = Self {
            window_id,
            is_new: has(f::STATE_NEW),
            icon_overlay_null: has(f::FIELD_ICON_OVERLAY_NULL),
            ..Self::default()
        };
        if has(f::FIELD_OWNER) {
            w.owner_window_id = Some(r.u32()?);
        }
        if has(f::FIELD_STYLE) {
            w.style = Some(pair_u32(r)?);
        }
        if has(f::FIELD_SHOW) {
            let s = r.u8()?;
            if !matches!(s, 0 | 2 | 3 | 5) {
                return Err(Error::Invalid("window show state"));
            }
            w.show_state = Some(s);
        }
        if has(f::FIELD_TITLE) {
            w.title = Some(r.ustring(MAX_TITLE_BYTES, "window title")?);
        }
        if has(f::FIELD_CLIENTAREAOFFSET) {
            w.client_offset = Some(pair_i32(r)?);
        }
        if has(f::FIELD_CLIENTAREASIZE) {
            w.client_area_size = Some(pair_u32(r)?);
        }
        if has(f::FIELD_RESIZE_MARGIN_X) {
            w.resize_margin_x = Some(pair_u32(r)?);
        }
        if has(f::FIELD_RESIZE_MARGIN_Y) {
            w.resize_margin_y = Some(pair_u32(r)?);
        }
        if has(f::FIELD_RPCONTENT) {
            let c = r.u8()?;
            if c > 1 {
                return Err(Error::Invalid("window RPContent"));
            }
            w.rp_content = Some(c);
        }
        if has(f::FIELD_ROOTPARENT) {
            w.root_parent_handle = Some(r.u32()?);
        }
        if has(f::FIELD_WNDOFFSET) {
            w.window_offset = Some(pair_i32(r)?);
        }
        if has(f::FIELD_CLIENTDELTA) {
            w.window_client_delta = Some(pair_i32(r)?);
        }
        if has(f::FIELD_WNDSIZE) {
            w.window_size = Some(pair_u32(r)?);
        }
        if has(f::FIELD_WNDRECTS) {
            w.window_rects = Some(get_rects(r)?);
        }
        if has(f::FIELD_VISOFFSET) {
            w.visible_offset = Some(pair_i32(r)?);
        }
        if has(f::FIELD_VISIBILITY) {
            w.visibility_rects = Some(get_rects(r)?);
        }
        if has(f::FIELD_OVERLAY_DESCRIPTION) {
            w.overlay_description = Some(r.ustring(usize::from(u16::MAX), "overlay description")?);
        }
        if has(f::FIELD_TASKBAR_BUTTON) {
            w.taskbar_button = Some(r.u8()?);
        }
        if has(f::FIELD_ENFORCE_SERVER_ZORDER) {
            w.enforce_server_zorder = Some(r.u8()?);
        }
        if has(f::FIELD_APPBAR_STATE) {
            w.app_bar_state = Some(r.u8()?);
        }
        if has(f::FIELD_APPBAR_EDGE) {
            let e = r.u8()?;
            if e > 3 {
                return Err(Error::Invalid("app bar edge"));
            }
            w.app_bar_edge = Some(e);
        }
        Ok(w)
    }
}

fn put_rects(out: &mut Vec<u8>, rects: &[Rect16]) -> Result<(), Error> {
    put_u16(
        out,
        u16::try_from(rects.len()).map_err(|_| Error::TooLong("window rectangles"))?,
    );
    for r in rects {
        put_rect16(out, r);
    }
    Ok(())
}

/// A count and that many rectangles; the count is checked against the octets left before the
/// vector is allocated.
fn get_rects(r: &mut Reader<'_>) -> Result<Vec<Rect16>, Error> {
    let n = usize::from(r.u16()?);
    if n * 8 > r.len() {
        return Err(Error::Truncated);
    }
    (0..n).map(|_| r.rect16()).collect()
}

/// The Window Icon order (2.2.1.3.1.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowIcon {
    pub window_id: u32,
    pub is_new: bool,
    /// `WINDOW_ORDER_FIELD_ICON_BIG`.
    pub big: bool,
    /// `WINDOW_ORDER_FIELD_ICON_OVERLAY`.
    pub overlay: bool,
    pub icon: IconInfo,
}

/// The Cached Icon Window Information order (2.2.1.3.1.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowCachedIcon {
    pub window_id: u32,
    pub is_new: bool,
    pub big: bool,
    pub overlay: bool,
    pub cached: CachedIconInfo,
}

/// `TS_NOTIFY_ICON_INFOTIP` (2.2.1.3.2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoTip {
    /// `Timeout`, milliseconds.
    pub timeout: u32,
    /// `InfoFlags` (`NIIF_*`).
    pub info_flags: u32,
    /// `InfoTipText`, at most 510 octets.
    pub text: WString,
    /// `Title`, at most 126 octets.
    pub title: WString,
}

/// The Notification Icon Information order (2.2.1.3.2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyIconInfo {
    pub window_id: u32,
    pub notify_icon_id: u32,
    /// `WINDOW_ORDER_STATE_NEW`: then exactly one of `icon` and `cached_icon` is present.
    pub is_new: bool,
    /// `Version`: 0, 3 or 4.
    pub version: Option<u32>,
    pub tool_tip: Option<WString>,
    pub info_tip: Option<InfoTip>,
    /// `State` (1 means hidden).
    pub state: Option<u32>,
    pub icon: Option<IconInfo>,
    pub cached_icon: Option<CachedIconInfo>,
}

/// The Actively Monitored Desktop order (2.2.1.3.3.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MonitoredDesktop {
    /// `WINDOW_ORDER_FIELD_DESKTOP_HOOKED`.
    pub hooked: bool,
    /// `WINDOW_ORDER_FIELD_DESKTOP_ARC_BEGAN`; needs `hooked`.
    pub arc_began: bool,
    /// `WINDOW_ORDER_FIELD_DESKTOP_ARC_COMPLETED`; only combined with the desktop type.
    pub arc_completed: bool,
    pub active_window_id: Option<u32>,
    /// `WindowIds` in Z-order; at most 255.
    pub window_ids: Option<Vec<u32>>,
}

/// One Windowing Alternate Secondary Drawing Order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowOrder {
    Window(WindowInfo),
    Icon(WindowIcon),
    CachedIcon(WindowCachedIcon),
    /// Deleted Window (2.2.1.3.1.2.4).
    DeletedWindow {
        window_id: u32,
    },
    NotifyIcon(NotifyIconInfo),
    /// Deleted Notification Icon (2.2.1.3.2.2.2).
    DeletedNotifyIcon {
        window_id: u32,
        notify_icon_id: u32,
    },
    /// Actively Monitored Desktop.
    Desktop(MonitoredDesktop),
    /// Non-Monitored Desktop (2.2.1.3.3.2.2).
    NonMonitoredDesktop,
}

fn altsec_header(flags: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(ALTSEC_WINDOW_CONTROL);
    put_u16(&mut v, 0);
    put_u32(&mut v, flags);
    v
}

fn altsec_finish(mut v: Vec<u8>) -> Result<Vec<u8>, Error> {
    let n = u16::try_from(v.len()).map_err(|_| Error::TooLong("window order"))?;
    v[1..3].copy_from_slice(&n.to_le_bytes());
    Ok(v)
}

fn icon_flags(is_new: bool, big: bool, overlay: bool) -> u32 {
    let mut f = order_flag::TYPE_WINDOW;
    if is_new {
        f |= order_flag::STATE_NEW;
    }
    if big {
        f |= order_flag::ICON_BIG;
    }
    if overlay {
        f |= order_flag::ICON_OVERLAY;
    }
    f
}

impl WindowOrder {
    /// The order as octets, from the control octet on.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        use order_flag as f;
        let v = match self {
            Self::Window(w) => {
                let mut v = altsec_header(w.flags());
                put_u32(&mut v, w.window_id);
                w.encode_fields(&mut v)?;
                v
            }
            Self::Icon(i) => {
                let mut v = altsec_header(icon_flags(i.is_new, i.big, i.overlay) | f::ICON);
                put_u32(&mut v, i.window_id);
                i.icon.encode(&mut v)?;
                v
            }
            Self::CachedIcon(c) => {
                let mut v = altsec_header(icon_flags(c.is_new, c.big, c.overlay) | f::CACHEDICON);
                put_u32(&mut v, c.window_id);
                c.cached.encode(&mut v);
                v
            }
            Self::DeletedWindow { window_id } => {
                let mut v = altsec_header(f::TYPE_WINDOW | f::STATE_DELETED);
                put_u32(&mut v, *window_id);
                v
            }
            Self::NotifyIcon(n) => {
                if n.icon.is_some() && n.cached_icon.is_some() {
                    return Err(Error::Invalid("notification icon and cached icon"));
                }
                if n.is_new && n.icon.is_none() && n.cached_icon.is_none() {
                    return Err(Error::Invalid("new notification icon without an icon"));
                }
                if let Some(ver) = n.version {
                    if !matches!(ver, 0 | 3 | 4) {
                        return Err(Error::Invalid("notification icon version"));
                    }
                }
                let mut fl = f::TYPE_NOTIFY;
                if n.is_new {
                    fl |= f::STATE_NEW;
                }
                if n.version.is_some() {
                    fl |= f::FIELD_NOTIFY_VERSION;
                }
                if n.tool_tip.is_some() {
                    fl |= f::FIELD_NOTIFY_TIP;
                }
                if n.info_tip.is_some() {
                    fl |= f::FIELD_NOTIFY_INFO_TIP;
                }
                if n.state.is_some() {
                    fl |= f::FIELD_NOTIFY_STATE;
                }
                if n.icon.is_some() {
                    fl |= f::ICON;
                }
                if n.cached_icon.is_some() {
                    fl |= f::CACHEDICON;
                }
                let mut v = altsec_header(fl);
                put_u32(&mut v, n.window_id);
                put_u32(&mut v, n.notify_icon_id);
                if let Some(ver) = n.version {
                    put_u32(&mut v, ver);
                }
                if let Some(t) = &n.tool_tip {
                    put_ustring(&mut v, t, MAX_TITLE_BYTES, "notification tooltip")?;
                }
                if let Some(i) = &n.info_tip {
                    put_u32(&mut v, i.timeout);
                    put_u32(&mut v, i.info_flags);
                    put_ustring(&mut v, &i.text, MAX_INFOTIP_TEXT_BYTES, "balloon text")?;
                    put_ustring(&mut v, &i.title, MAX_INFOTIP_TITLE_BYTES, "balloon title")?;
                }
                if let Some(s) = n.state {
                    put_u32(&mut v, s);
                }
                if let Some(i) = &n.icon {
                    i.encode(&mut v)?;
                }
                if let Some(c) = &n.cached_icon {
                    c.encode(&mut v);
                }
                v
            }
            Self::DeletedNotifyIcon {
                window_id,
                notify_icon_id,
            } => {
                let mut v = altsec_header(f::TYPE_NOTIFY | f::STATE_DELETED);
                put_u32(&mut v, *window_id);
                put_u32(&mut v, *notify_icon_id);
                v
            }
            Self::Desktop(d) => {
                if d.arc_began && !d.hooked {
                    return Err(Error::Invalid("desktop ARC_BEGAN without HOOKED"));
                }
                let others = d.hooked
                    || d.arc_began
                    || d.active_window_id.is_some()
                    || d.window_ids.is_some();
                if d.arc_completed && others {
                    return Err(Error::Invalid("desktop ARC_COMPLETED combined"));
                }
                let mut fl = f::TYPE_DESKTOP;
                for (c, bit) in [
                    (d.hooked, f::FIELD_DESKTOP_HOOKED),
                    (d.arc_began, f::FIELD_DESKTOP_ARC_BEGAN),
                    (d.arc_completed, f::FIELD_DESKTOP_ARC_COMPLETED),
                    (d.active_window_id.is_some(), f::FIELD_DESKTOP_ACTIVEWND),
                    (d.window_ids.is_some(), f::FIELD_DESKTOP_ZORDER),
                ] {
                    if c {
                        fl |= bit;
                    }
                }
                let mut v = altsec_header(fl);
                if let Some(a) = d.active_window_id {
                    put_u32(&mut v, a);
                }
                if let Some(ids) = &d.window_ids {
                    v.push(
                        u8::try_from(ids.len())
                            .map_err(|_| Error::TooLong("desktop window ids"))?,
                    );
                    for id in ids {
                        put_u32(&mut v, *id);
                    }
                }
                v
            }
            Self::NonMonitoredDesktop => altsec_header(f::TYPE_DESKTOP | f::FIELD_DESKTOP_NONE),
        };
        altsec_finish(v)
    }

    /// Decode the order at the start of `buf` and report how many octets it used (`OrderSize`).
    /// Octets inside `OrderSize` after the last defined field are skipped.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        use order_flag as f;
        let mut hdr = Reader(buf);
        if hdr.u8()? != ALTSEC_WINDOW_CONTROL {
            return Err(Error::Invalid("windowing order control octet"));
        }
        let size = usize::from(hdr.u16()?);
        let flags = hdr.u32()?;
        let kind = flags & (f::TYPE_WINDOW | f::TYPE_NOTIFY | f::TYPE_DESKTOP);
        let fixed = match kind {
            f::TYPE_WINDOW => 11,
            f::TYPE_NOTIFY => 15,
            f::TYPE_DESKTOP => 7,
            _ => return Err(Error::Invalid("windowing order type flags")),
        };
        if size < fixed {
            return Err(Error::Invalid("windowing order OrderSize"));
        }
        if buf.len() < size {
            return Err(Error::Truncated);
        }
        let mut r = Reader(&buf[7..size]);
        let deleted = flags & f::STATE_DELETED != 0;
        let order = match kind {
            f::TYPE_WINDOW => {
                let window_id = r.u32()?;
                let is_new = flags & f::STATE_NEW != 0;
                if deleted {
                    Self::DeletedWindow { window_id }
                } else if flags & (f::ICON | f::CACHEDICON) == (f::ICON | f::CACHEDICON) {
                    return Err(Error::Invalid("window icon and cached icon"));
                } else if flags & (f::ICON | f::CACHEDICON) != 0 {
                    let allowed = f::TYPE_WINDOW
                        | f::STATE_NEW
                        | f::ICON
                        | f::CACHEDICON
                        | f::ICON_BIG
                        | f::ICON_OVERLAY;
                    if flags & !allowed != 0 {
                        return Err(Error::Unsupported("window icon order flag"));
                    }
                    let big = flags & f::ICON_BIG != 0;
                    let overlay = flags & f::ICON_OVERLAY != 0;
                    if flags & f::ICON != 0 {
                        Self::Icon(WindowIcon {
                            window_id,
                            is_new,
                            big,
                            overlay,
                            icon: IconInfo::decode(&mut r)?,
                        })
                    } else {
                        Self::CachedIcon(WindowCachedIcon {
                            window_id,
                            is_new,
                            big,
                            overlay,
                            cached: CachedIconInfo::decode(&mut r)?,
                        })
                    }
                } else {
                    Self::Window(WindowInfo::decode_fields(window_id, flags, &mut r)?)
                }
            }
            f::TYPE_NOTIFY => {
                let window_id = r.u32()?;
                let notify_icon_id = r.u32()?;
                if deleted {
                    Self::DeletedNotifyIcon {
                        window_id,
                        notify_icon_id,
                    }
                } else {
                    let known = f::TYPE_NOTIFY
                        | f::STATE_NEW
                        | f::FIELD_NOTIFY_VERSION
                        | f::FIELD_NOTIFY_TIP
                        | f::FIELD_NOTIFY_INFO_TIP
                        | f::FIELD_NOTIFY_STATE
                        | f::ICON
                        | f::CACHEDICON;
                    if flags & !known != 0 {
                        return Err(Error::Unsupported("notification order flag"));
                    }
                    let has = |bit: u32| flags & bit != 0;
                    let is_new = has(f::STATE_NEW);
                    if has(f::ICON) && has(f::CACHEDICON) {
                        return Err(Error::Invalid("notification icon and cached icon"));
                    }
                    if is_new && !has(f::ICON) && !has(f::CACHEDICON) {
                        return Err(Error::Invalid("new notification icon without an icon"));
                    }
                    let version = if has(f::FIELD_NOTIFY_VERSION) {
                        let v = r.u32()?;
                        if !matches!(v, 0 | 3 | 4) {
                            return Err(Error::Invalid("notification icon version"));
                        }
                        Some(v)
                    } else {
                        None
                    };
                    let tool_tip = if has(f::FIELD_NOTIFY_TIP) {
                        Some(r.ustring(MAX_TITLE_BYTES, "notification tooltip")?)
                    } else {
                        None
                    };
                    let info_tip = if has(f::FIELD_NOTIFY_INFO_TIP) {
                        Some(InfoTip {
                            timeout: r.u32()?,
                            info_flags: r.u32()?,
                            text: r.ustring(MAX_INFOTIP_TEXT_BYTES, "balloon text")?,
                            title: r.ustring(MAX_INFOTIP_TITLE_BYTES, "balloon title")?,
                        })
                    } else {
                        None
                    };
                    let state = if has(f::FIELD_NOTIFY_STATE) {
                        Some(r.u32()?)
                    } else {
                        None
                    };
                    let icon = if has(f::ICON) {
                        Some(IconInfo::decode(&mut r)?)
                    } else {
                        None
                    };
                    let cached_icon = if has(f::CACHEDICON) {
                        Some(CachedIconInfo::decode(&mut r)?)
                    } else {
                        None
                    };
                    Self::NotifyIcon(NotifyIconInfo {
                        window_id,
                        notify_icon_id,
                        is_new,
                        version,
                        tool_tip,
                        info_tip,
                        state,
                        icon,
                        cached_icon,
                    })
                }
            }
            _ => {
                let known = f::TYPE_DESKTOP
                    | f::FIELD_DESKTOP_NONE
                    | f::FIELD_DESKTOP_HOOKED
                    | f::FIELD_DESKTOP_ARC_COMPLETED
                    | f::FIELD_DESKTOP_ARC_BEGAN
                    | f::FIELD_DESKTOP_ZORDER
                    | f::FIELD_DESKTOP_ACTIVEWND;
                if flags & !known != 0 {
                    return Err(Error::Unsupported("desktop order flag"));
                }
                let has = |bit: u32| flags & bit != 0;
                if has(f::FIELD_DESKTOP_NONE) {
                    Self::NonMonitoredDesktop
                } else {
                    let hooked = has(f::FIELD_DESKTOP_HOOKED);
                    let arc_began = has(f::FIELD_DESKTOP_ARC_BEGAN);
                    let arc_completed = has(f::FIELD_DESKTOP_ARC_COMPLETED);
                    if arc_began && !hooked {
                        return Err(Error::Invalid("desktop ARC_BEGAN without HOOKED"));
                    }
                    if arc_completed && flags != (f::TYPE_DESKTOP | f::FIELD_DESKTOP_ARC_COMPLETED)
                    {
                        return Err(Error::Invalid("desktop ARC_COMPLETED combined"));
                    }
                    let active_window_id = if has(f::FIELD_DESKTOP_ACTIVEWND) {
                        Some(r.u32()?)
                    } else {
                        None
                    };
                    let window_ids = if has(f::FIELD_DESKTOP_ZORDER) {
                        let n = usize::from(r.u8()?);
                        if n * 4 > r.len() {
                            return Err(Error::Truncated);
                        }
                        Some((0..n).map(|_| r.u32()).collect::<Result<Vec<_>, _>>()?)
                    } else {
                        None
                    };
                    Self::Desktop(MonitoredDesktop {
                        hooked,
                        arc_began,
                        arc_completed,
                        active_window_id,
                        window_ids,
                    })
                }
            }
        };
        Ok((order, size))
    }
}

// ---------------------------------------------------------------------------------------------
// The client's window table (3.1.1.2, 3.2.5.1.6 to 3.2.5.1.8)
// ---------------------------------------------------------------------------------------------

/// Which icon of a window an icon order set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconSlot {
    /// Neither `ICON_BIG` nor `ICON_OVERLAY`.
    Small,
    /// `WINDOW_ORDER_FIELD_ICON_BIG`.
    Big,
    /// `WINDOW_ORDER_FIELD_ICON_OVERLAY`.
    Overlay,
}

impl IconSlot {
    fn of(big: bool, overlay: bool) -> Self {
        if overlay {
            Self::Overlay
        } else if big {
            Self::Big
        } else {
            Self::Small
        }
    }
}

/// Bounds of a [`WindowTable`]. The specification states none; every one is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowLimits {
    /// The most windows held at once.
    pub max_windows: usize,
    /// The most notification icons held at once.
    pub max_notify_icons: usize,
    /// The most octets of icon data held (the cache, the windows' icons and the notification icons
    /// together; an icon shared by the cache and a window counts twice, so the bound is conservative).
    pub max_icon_octets: usize,
}

impl Default for WindowLimits {
    fn default() -> Self {
        Self {
            max_windows: 256,
            max_notify_icons: 256,
            max_icon_octets: 16 << 20,
        }
    }
}

/// One window of the table: what the server told the client, merged over the orders received. The
/// `info` fields are `Some` once an order carried them; `is_new` and `icon_overlay_null` are not state
/// and read false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowState {
    pub info: WindowInfo,
    pub icon_small: Option<IconInfo>,
    pub icon_big: Option<IconInfo>,
    pub icon_overlay: Option<IconInfo>,
}

/// One notification icon of the table, merged over the orders received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyIconState {
    pub version: Option<u32>,
    pub tool_tip: Option<WString>,
    /// The last balloon tip the server sent.
    pub info_tip: Option<InfoTip>,
    pub state: Option<u32>,
    pub icon: Option<IconInfo>,
}

impl NotifyIconState {
    fn empty() -> Self {
        Self {
            version: None,
            tool_tip: None,
            info_tip: None,
            state: None,
            icon: None,
        }
    }
}

fn icon_octets(i: &IconInfo) -> usize {
    i.bits_mask.len() + i.bits_color.len() + i.color_table.as_ref().map_or(0, Vec::len)
}

/// The windows, notification icons and icon caches a RAIL client keeps from the windowing orders
/// (2.2.1.3), and the desktop state of the Desktop Information orders. No I/O: the orders arrive with
/// [`WindowTable::apply`] and the result is [`Event`]s. See `docs/notes/rail.md` for the rules.
#[derive(Debug, Clone)]
pub struct WindowTable {
    limits: WindowLimits,
    level: u32,
    num_caches: u8,
    num_entries: u16,
    caches: BTreeMap<(u8, u16), IconInfo>,
    windows: BTreeMap<u32, WindowState>,
    notify: BTreeMap<(u32, u32), NotifyIconState>,
    z_order: Vec<u32>,
    active: Option<u32>,
    hooked: bool,
}

impl Default for WindowTable {
    fn default() -> Self {
        Self::new(WindowLimits::default())
    }
}

impl WindowTable {
    /// An empty table: windowing at `TS_WINDOW_LEVEL_SUPPORTED_EX`, no icon caches (set them with
    /// [`Self::set_caps`], from the Window List capability set this client confirmed).
    #[must_use]
    pub fn new(limits: WindowLimits) -> Self {
        Self {
            limits,
            level: window_level::SUPPORTED_EX,
            num_caches: 0,
            num_entries: 0,
            caches: BTreeMap::new(),
            windows: BTreeMap::new(),
            notify: BTreeMap::new(),
            z_order: Vec::new(),
            active: None,
            hooked: false,
        }
    }

    /// Take the windowing level and the icon cache dimensions from the Window List capability set
    /// the client confirmed (3.1.1.2: `NumIconCaches` and `NumIconCacheEntries`). Entries outside the
    /// new dimensions are dropped.
    pub fn set_caps(&mut self, caps: &WindowListCaps) {
        self.level = caps.wnd_support_level;
        self.num_caches = caps.num_icon_caches;
        self.num_entries = caps.num_icon_cache_entries;
        let (nc, ne) = (self.num_caches, self.num_entries);
        self.caches.retain(|&(c, e), _| c < nc && e < ne);
    }

    pub fn set_limits(&mut self, limits: WindowLimits) {
        self.limits = limits;
    }

    #[must_use]
    pub fn window(&self, window_id: u32) -> Option<&WindowState> {
        self.windows.get(&window_id)
    }
    /// The window ids held, ascending.
    #[must_use]
    pub fn window_ids(&self) -> Vec<u32> {
        self.windows.keys().copied().collect()
    }
    #[must_use]
    pub fn window_count(&self) -> usize {
        self.windows.len()
    }
    #[must_use]
    pub fn notify_icon(&self, window_id: u32, notify_icon_id: u32) -> Option<&NotifyIconState> {
        self.notify.get(&(window_id, notify_icon_id))
    }
    #[must_use]
    pub fn notify_icon_count(&self) -> usize {
        self.notify.len()
    }
    /// The cached icon at `cache_id`, `cache_entry`.
    #[must_use]
    pub fn cached_icon(&self, cache_id: u8, cache_entry: u16) -> Option<&IconInfo> {
        self.caches.get(&(cache_id, cache_entry))
    }
    /// Icons held in the cache.
    #[must_use]
    pub fn cached_icon_count(&self) -> usize {
        self.caches.len()
    }
    /// The window ids of the last Desktop Information order that carried them, as sent (a window it
    /// names that was never created is kept; one deleted since is removed).
    #[must_use]
    pub fn z_order(&self) -> &[u32] {
        &self.z_order
    }
    /// The window the server last said is active, when the table held it.
    #[must_use]
    pub fn active_window(&self) -> Option<u32> {
        self.active
    }
    /// Whether the last Desktop Information order with an opinion said the desktop is monitored
    /// (`WINDOW_ORDER_FIELD_DESKTOP_HOOKED`).
    #[must_use]
    pub fn desktop_hooked(&self) -> bool {
        self.hooked
    }
    /// The octets of icon data held; the figure [`WindowLimits::max_icon_octets`] bounds.
    #[must_use]
    pub fn icon_octets(&self) -> usize {
        let w = self.windows.values().flat_map(|w| {
            [&w.icon_small, &w.icon_big, &w.icon_overlay]
                .into_iter()
                .flatten()
                .map(icon_octets)
        });
        let n = self
            .notify
            .values()
            .filter_map(|n| n.icon.as_ref())
            .map(icon_octets);
        self.caches
            .values()
            .map(icon_octets)
            .chain(w)
            .chain(n)
            .sum()
    }

    fn clear(&mut self) {
        self.windows.clear();
        self.notify.clear();
        self.z_order.clear();
        self.active = None;
    }

    /// Where an icon is stored: `None` for "do not cache" (this crate reads `CacheId` 0xFF, the one
    /// octet form of the 0xFFFF 2.2.1.2.3 names, so), an error for a location outside the negotiated
    /// dimensions.
    fn slot(&self, i: &IconInfo) -> Result<Option<(u8, u16)>, RailError> {
        if i.cache_id == 0xFF {
            return Ok(None);
        }
        if i.cache_id >= self.num_caches || i.cache_entry >= self.num_entries {
            return Err(RailError::LimitExceeded("icon cache location"));
        }
        Ok(Some((i.cache_id, i.cache_entry)))
    }

    /// Check an icon about to be stored: its location and the octet budget, given the octets of the
    /// icon it replaces on its owner (`replaced`) and the cache entry it overwrites.
    fn admit(&self, i: &IconInfo, replaced: usize) -> Result<Option<(u8, u16)>, RailError> {
        let slot = self.slot(i)?;
        let in_cache = slot
            .and_then(|s| self.caches.get(&s))
            .map_or(0, icon_octets);
        let copies = if slot.is_some() { 2 } else { 1 };
        let total = self
            .icon_octets()
            .saturating_sub(replaced)
            .saturating_sub(in_cache)
            .saturating_add(copies * icon_octets(i));
        if total > self.limits.max_icon_octets {
            return Err(RailError::LimitExceeded("icon octets"));
        }
        Ok(slot)
    }

    fn lookup(&self, c: &CachedIconInfo) -> Result<IconInfo, RailError> {
        self.caches
            .get(&(c.cache_id, c.cache_entry))
            .cloned()
            .ok_or(RailError::Unsolicited("cached icon"))
    }

    fn admit_copy(&self, icon: &IconInfo, replaced: usize) -> Result<(), RailError> {
        let total = self
            .icon_octets()
            .saturating_sub(replaced)
            .saturating_add(icon_octets(icon));
        if total > self.limits.max_icon_octets {
            return Err(RailError::LimitExceeded("icon octets"));
        }
        Ok(())
    }

    /// Apply one windowing order (3.2.5.1.6 to 3.2.5.1.8). An order for a window or notification icon
    /// the table does not hold is valid and ignored (the text says SHOULD ignore), reported as
    /// [`Event::Ignored`]. On an error the table is unchanged.
    ///
    /// # Errors
    /// [`RailError::NotAllowed`] when the confirmed level is `TS_WINDOW_LEVEL_NOT_SUPPORTED`;
    /// [`RailError::LimitExceeded`] for a bound of [`WindowLimits`] or an icon cache location outside
    /// the negotiated caches; [`RailError::Unsolicited`] for a Cached Icon the cache does not hold.
    pub fn apply(&mut self, order: &WindowOrder) -> Result<Vec<Event>, RailError> {
        if self.level == window_level::NOT_SUPPORTED {
            return Err(RailError::NotAllowed("windowing not negotiated"));
        }
        let mut ev = Vec::new();
        match order {
            WindowOrder::Window(w) => self.window_info(w, &mut ev)?,
            WindowOrder::Icon(i) => {
                if self.windows.contains_key(&i.window_id) {
                    let slot = IconSlot::of(i.big, i.overlay);
                    let replaced = self.window_icon(i.window_id, slot).map_or(0, icon_octets);
                    let cache = self.admit(&i.icon, replaced)?;
                    if let Some(c) = cache {
                        self.caches.insert(c, i.icon.clone());
                    }
                    self.set_window_icon(i.window_id, slot, i.icon.clone());
                    ev.push(Event::WindowIcon {
                        window_id: i.window_id,
                        slot,
                    });
                } else {
                    ev.push(Event::Ignored("icon for an unknown window"));
                }
            }
            WindowOrder::CachedIcon(c) => {
                if self.windows.contains_key(&c.window_id) {
                    let icon = self.lookup(&c.cached)?;
                    let slot = IconSlot::of(c.big, c.overlay);
                    let replaced = self.window_icon(c.window_id, slot).map_or(0, icon_octets);
                    self.admit_copy(&icon, replaced)?;
                    self.set_window_icon(c.window_id, slot, icon);
                    ev.push(Event::WindowIcon {
                        window_id: c.window_id,
                        slot,
                    });
                } else {
                    ev.push(Event::Ignored("icon for an unknown window"));
                }
            }
            WindowOrder::DeletedWindow { window_id } => {
                if self.windows.remove(window_id).is_some() {
                    self.z_order.retain(|id| id != window_id);
                    if self.active == Some(*window_id) {
                        self.active = None;
                    }
                    ev.push(Event::WindowDeleted {
                        window_id: *window_id,
                    });
                } else {
                    ev.push(Event::Ignored("deleted window not held"));
                }
            }
            WindowOrder::NotifyIcon(n) => self.notify_info(n, &mut ev)?,
            WindowOrder::DeletedNotifyIcon {
                window_id,
                notify_icon_id,
            } => {
                if self.notify.remove(&(*window_id, *notify_icon_id)).is_some() {
                    ev.push(Event::NotifyIconDeleted {
                        window_id: *window_id,
                        notify_icon_id: *notify_icon_id,
                    });
                } else {
                    ev.push(Event::Ignored("deleted notification icon not held"));
                }
            }
            WindowOrder::Desktop(d) => {
                if d.hooked && d.arc_began {
                    self.clear();
                    ev.push(Event::DesktopReset);
                }
                if d.hooked {
                    self.hooked = true;
                    ev.push(Event::DesktopHooked);
                }
                if let Some(ids) = &d.window_ids {
                    self.z_order.clone_from(ids);
                    ev.push(Event::ZOrder {
                        window_ids: ids.clone(),
                    });
                }
                if let Some(id) = d.active_window_id {
                    if self.windows.contains_key(&id) {
                        self.active = Some(id);
                        ev.push(Event::ActiveWindow { window_id: id });
                    } else {
                        ev.push(Event::Ignored("active window not held"));
                    }
                }
                if d.arc_completed {
                    ev.push(Event::DesktopSyncCompleted);
                }
            }
            WindowOrder::NonMonitoredDesktop => {
                self.clear();
                self.hooked = false;
                ev.push(Event::DesktopReset);
            }
        }
        Ok(ev)
    }

    fn window_icon(&self, id: u32, slot: IconSlot) -> Option<&IconInfo> {
        let w = self.windows.get(&id)?;
        match slot {
            IconSlot::Small => w.icon_small.as_ref(),
            IconSlot::Big => w.icon_big.as_ref(),
            IconSlot::Overlay => w.icon_overlay.as_ref(),
        }
    }

    fn set_window_icon(&mut self, id: u32, slot: IconSlot, icon: IconInfo) {
        if let Some(w) = self.windows.get_mut(&id) {
            match slot {
                IconSlot::Small => w.icon_small = Some(icon),
                IconSlot::Big => w.icon_big = Some(icon),
                IconSlot::Overlay => w.icon_overlay = Some(icon),
            }
        }
    }

    fn window_info(&mut self, w: &WindowInfo, ev: &mut Vec<Event>) -> Result<(), RailError> {
        if w.is_new {
            if !self.windows.contains_key(&w.window_id)
                && self.windows.len() >= self.limits.max_windows
            {
                return Err(RailError::LimitExceeded("windows"));
            }
            let mut st = WindowState {
                info: WindowInfo {
                    window_id: w.window_id,
                    ..WindowInfo::default()
                },
                icon_small: None,
                icon_big: None,
                icon_overlay: None,
            };
            merge_window(&mut st, w);
            self.windows.insert(w.window_id, st);
            ev.push(Event::WindowCreated {
                window_id: w.window_id,
            });
        } else if let Some(st) = self.windows.get_mut(&w.window_id) {
            merge_window(st, w);
            ev.push(Event::WindowUpdated {
                window_id: w.window_id,
            });
        } else {
            ev.push(Event::Ignored("window information for an unknown window"));
        }
        Ok(())
    }

    fn notify_info(&mut self, n: &NotifyIconInfo, ev: &mut Vec<Event>) -> Result<(), RailError> {
        let key = (n.window_id, n.notify_icon_id);
        let held = self.notify.get(&key);
        if n.is_new {
            if held.is_none() && self.notify.len() >= self.limits.max_notify_icons {
                return Err(RailError::LimitExceeded("notification icons"));
            }
        } else if held.is_none() {
            ev.push(Event::Ignored(
                "notification icon information for an unknown icon",
            ));
            return Ok(());
        }
        // Resolve and admit the icon before anything changes.
        let replaced = held.and_then(|h| h.icon.as_ref()).map_or(0, icon_octets);
        let mut new_icon = None;
        if let Some(i) = &n.icon {
            let slot = self.admit(i, replaced)?;
            new_icon = Some((i.clone(), slot));
        } else if let Some(c) = &n.cached_icon {
            let icon = self.lookup(c)?;
            self.admit_copy(&icon, replaced)?;
            new_icon = Some((icon, None));
        }
        let mut st = if n.is_new {
            NotifyIconState::empty()
        } else {
            self.notify
                .remove(&key)
                .unwrap_or_else(NotifyIconState::empty)
        };
        if let Some(v) = n.version {
            st.version = Some(v);
        }
        if let Some(t) = &n.tool_tip {
            st.tool_tip = Some(t.clone());
        }
        if let Some(t) = &n.info_tip {
            st.info_tip = Some(t.clone());
        }
        if let Some(s) = n.state {
            st.state = Some(s);
        }
        if let Some((icon, slot)) = new_icon {
            if let Some(s) = slot {
                self.caches.insert(s, icon.clone());
            }
            st.icon = Some(icon);
        }
        self.notify.insert(key, st);
        let (window_id, notify_icon_id) = key;
        ev.push(if n.is_new {
            Event::NotifyIconCreated {
                window_id,
                notify_icon_id,
            }
        } else {
            Event::NotifyIconUpdated {
                window_id,
                notify_icon_id,
            }
        });
        if n.info_tip.is_some() {
            ev.push(Event::NotifyBalloon {
                window_id,
                notify_icon_id,
            });
        }
        Ok(())
    }
}

fn merge_window(st: &mut WindowState, w: &WindowInfo) {
    macro_rules! merge {
        ($($f:ident),*) => {$(
            if w.$f.is_some() {
                st.info.$f.clone_from(&w.$f);
            }
        )*};
    }
    merge!(
        owner_window_id,
        style,
        show_state,
        title,
        client_offset,
        client_area_size,
        resize_margin_x,
        resize_margin_y,
        rp_content,
        root_parent_handle,
        window_offset,
        window_client_delta,
        window_size,
        window_rects,
        visible_offset,
        visibility_rects,
        overlay_description,
        taskbar_button,
        enforce_server_zorder,
        app_bar_state,
        app_bar_edge
    );
    if w.icon_overlay_null {
        st.icon_overlay = None;
        st.info.overlay_description = None;
    }
}

// ---------------------------------------------------------------------------------------------
// The client state machine
// ---------------------------------------------------------------------------------------------

/// The caller's choices and limits. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// `buildNumber` of the Handshake the client answers with (3.1.5.1).
    pub build_number: u32,
    /// `Flags` of the Client Information PDU sent right after the handshake.
    pub client_status: u32,
    /// The `RailSupportLevel` this client put in its Confirm Active.
    pub rail_level: u32,
    /// The `RailSupportLevel` the server put in its Demand Active.
    pub server_rail_level: u32,
    /// How long to wait for the server's Handshake, from [`RailClient::start`]; `None` means no
    /// timer (3.1.2 says a timer MAY be used).
    pub handshake_timeout_ms: Option<u64>,
    /// How long an execute request may wait for its result; `None` means for ever (the text
    /// states no timeout; this is the caller's).
    pub exec_timeout_ms: Option<u64>,
    /// The most execute requests awaiting a result.
    pub max_pending_exec: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            build_number: 0,
            client_status: 0,
            rail_level: level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
            server_rail_level: level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
            handshake_timeout_ms: None,
            exec_timeout_ms: None,
            max_pending_exec: 8,
        }
    }
}

/// Why the client machine refused an input. Carries no PDU content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailError {
    /// The bytes did not decode, or a PDU could not be encoded.
    Codec(Error),
    /// A PDU that is not legal in this state; state unchanged.
    Unexpected(&'static str),
    /// The machine has not completed the handshake (or was not started).
    NotReady,
    /// The peer's advertised support, or this end's, does not allow it.
    NotAllowed(&'static str),
    /// A [`Policy`] cap was reached.
    LimitExceeded(&'static str),
    /// A result with no matching request.
    Unsolicited(&'static str),
}

impl fmt::Display for RailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "rail codec: {e}"),
            Self::Unexpected(w) => write!(f, "unexpected rail PDU: {w}"),
            Self::NotReady => f.write_str("rail channel not ready"),
            Self::NotAllowed(w) => write!(f, "rail operation not allowed: {w}"),
            Self::LimitExceeded(w) => write!(f, "rail limit exceeded: {w}"),
            Self::Unsolicited(w) => write!(f, "unsolicited rail result: {w}"),
        }
    }
}

impl core::error::Error for RailError {}

impl From<Error> for RailError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

/// Where the client machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Before [`RailClient::start`].
    Idle,
    /// Started; waiting for the server's Handshake or HandshakeEx.
    AwaitingHandshake,
    /// The handshake is done; other PDUs flow.
    Active,
    /// The handshake timer ran out; the channel is not usable.
    Failed,
}

/// The outcome of an execute request, from `ExecResult` (2.2.2.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecStatus {
    Ok,
    HookNotLoaded,
    DecodeFailed,
    NotInAllowlist,
    FileNotFound,
    Fail,
    SessionLocked,
    /// A value the text does not list.
    Other(u16),
}

impl ExecStatus {
    fn from_code(c: u16) -> Self {
        match c {
            exec_result::S_OK => Self::Ok,
            exec_result::E_HOOK_NOT_LOADED => Self::HookNotLoaded,
            exec_result::E_DECODE_FAILED => Self::DecodeFailed,
            exec_result::E_NOT_IN_ALLOWLIST => Self::NotInAllowlist,
            exec_result::E_FILE_NOT_FOUND => Self::FileNotFound,
            exec_result::E_FAIL => Self::Fail,
            exec_result::E_SESSION_LOCKED => Self::SessionLocked,
            other => Self::Other(other),
        }
    }
}

/// What happened, for the caller to act on. Window data and strings are the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server's handshake arrived; the answer and the Client Information are queued. `flags`
    /// is `Some` for a HandshakeEx.
    Handshake {
        build_number: u32,
        flags: Option<u32>,
    },
    /// A request's result.
    ExecResult {
        flags: u16,
        status: ExecStatus,
        raw_result: u32,
        exe_or_file: WString,
    },
    /// An execute request got no result within [`Policy::exec_timeout_ms`]; it is forgotten.
    ExecTimedOut {
        flags: u16,
        exe_or_file: WString,
    },
    /// No handshake within [`Policy::handshake_timeout_ms`]; the machine is [`ClientState::Failed`].
    HandshakeTimedOut,
    SysParam(ServerSysParam),
    MinMaxInfo(MinMaxInfo),
    LocalMoveSize(LocalMoveSize),
    AppId(AppIdResponse),
    AppIdEx(AppIdResponseEx),
    LangBar {
        status: u32,
    },
    Compartment(Compartment),
    /// The marker window id is stored ([`RailClient::marker_window_id`]).
    ZOrderSync {
        window_id_marker: u32,
    },
    Cloak {
        window_id: u32,
        cloaked: bool,
    },
    PowerDisplayRequest {
        active: bool,
    },
    TaskbarInfo(TaskbarInfo),
    /// The PDU was valid and is ignored for the stated reason (the text says SHOULD ignore).
    Ignored(&'static str),
    /// A window order made a window (a new order for a held id replaces it).
    WindowCreated {
        window_id: u32,
    },
    /// A window order changed a held window.
    WindowUpdated {
        window_id: u32,
    },
    WindowDeleted {
        window_id: u32,
    },
    /// An icon (or cached icon) order set one of a window's icons.
    WindowIcon {
        window_id: u32,
        slot: IconSlot,
    },
    NotifyIconCreated {
        window_id: u32,
        notify_icon_id: u32,
    },
    NotifyIconUpdated {
        window_id: u32,
        notify_icon_id: u32,
    },
    NotifyIconDeleted {
        window_id: u32,
        notify_icon_id: u32,
    },
    /// A notification icon order carried a balloon tip (read it from the table).
    NotifyBalloon {
        window_id: u32,
        notify_icon_id: u32,
    },
    /// All windows and notification icons were discarded (3.2.5.1.8: the begin of a synchronisation
    /// with the desktop hooked, or a non-monitored desktop).
    DesktopReset,
    /// A Desktop Information order said the desktop is monitored.
    DesktopHooked,
    /// The Z-order the server sent (3.2.5.1.8), also in [`WindowTable::z_order`].
    ZOrder {
        window_ids: Vec<u32>,
    },
    ActiveWindow {
        window_id: u32,
    },
    /// `WINDOW_ORDER_FIELD_DESKTOP_ARC_COMPLETED`: the synchronisation of 1.3.2.3 is done.
    DesktopSyncCompleted,
}

/// The result of one received PDU.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// PDUs to send, in order.
    pub send: Vec<ClientPdu>,
    pub events: Vec<Event>,
}

/// As [`Output`], with the PDUs already encoded: each element of `send` is one channel message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OutputOctets {
    pub send: Vec<Vec<u8>>,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingExec {
    flags: u16,
    exe_or_file: WString,
    sent_ms: u64,
}

/// The RAIL client for one connection: the handshake and the execute exchange, plus the gating
/// the capability exchange imposes on what may be sent and received. No I/O, no clock of its own.
#[derive(Debug, Clone)]
pub struct RailClient {
    policy: Policy,
    state: ClientState,
    started_ms: u64,
    server_build: Option<u32>,
    server_flags: u32,
    pending: Vec<PendingExec>,
    marker_window: Option<u32>,
    windows: WindowTable,
}

impl RailClient {
    /// A machine in [`ClientState::Idle`].
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            state: ClientState::Idle,
            started_ms: 0,
            server_build: None,
            server_flags: 0,
            pending: Vec::new(),
            marker_window: None,
            windows: WindowTable::default(),
        }
    }

    /// Record the `RailSupportLevel` of the server's Remote Programs capability set, known only after
    /// the Demand Active (`Policy::server_rail_level` is that value when the policy is built after it).
    /// It gates the language bar, IME and cloak PDUs from the next PDU on.
    pub fn set_server_rail_level(&mut self, level: u32) {
        self.policy.server_rail_level = level;
    }

    /// The `RailSupportLevel` recorded for the server.
    #[must_use]
    pub fn server_rail_level(&self) -> u32 {
        self.policy.server_rail_level
    }

    /// Set the Window List capability set this client confirmed ([`WindowListCaps::confirm`]): the
    /// windowing level and the icon cache dimensions of the window table.
    pub fn set_window_caps(&mut self, caps: &WindowListCaps) {
        self.windows.set_caps(caps);
    }

    /// Replace the bounds of the window table.
    pub fn set_window_limits(&mut self, limits: WindowLimits) {
        self.windows.set_limits(limits);
    }

    /// The windows, notification icons, icon caches and desktop state the orders applied so far made.
    #[must_use]
    pub fn windows(&self) -> &WindowTable {
        &self.windows
    }

    /// Apply one windowing order. The orders arrive in the graphics update stream, not on the RAIL
    /// channel, so this does not depend on the handshake. See [`WindowTable::apply`].
    pub fn window_order(&mut self, order: &WindowOrder) -> Result<Vec<Event>, RailError> {
        self.windows.apply(order)
    }

    /// Apply the windowing orders in `buf`, each from its control octet on, one after the other
    /// ([`WindowOrder::decode`] gives each size). Every order is decoded before any is applied, so a
    /// buffer that does not decode changes nothing; an order that is then refused by the table leaves
    /// the orders before it applied.
    pub fn window_orders(&mut self, buf: &[u8]) -> Result<Vec<Event>, RailError> {
        let mut orders = Vec::new();
        let mut rest = buf;
        while !rest.is_empty() {
            let (o, n) = WindowOrder::decode(rest)?;
            if n == 0 || n > rest.len() {
                return Err(RailError::Codec(Error::Invalid("window order size")));
            }
            orders.push(o);
            rest = &rest[n..];
        }
        let mut ev = Vec::new();
        for o in &orders {
            ev.extend(self.windows.apply(o)?);
        }
        Ok(ev)
    }

    /// As [`Self::receive`], with each PDU to send already encoded.
    pub fn receive_octets(
        &mut self,
        now_ms: u64,
        message: &[u8],
    ) -> Result<OutputOctets, RailError> {
        let out = self.receive(now_ms, message)?;
        let send = out
            .send
            .iter()
            .map(ClientPdu::encode)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(OutputOctets {
            send,
            events: out.events,
        })
    }

    /// The channel is open: start waiting for the server's handshake (3.1.3).
    pub fn start(&mut self, now_ms: u64) -> Result<(), RailError> {
        if self.state != ClientState::Idle {
            return Err(RailError::Unexpected("already started"));
        }
        self.state = ClientState::AwaitingHandshake;
        self.started_ms = now_ms;
        Ok(())
    }

    #[must_use]
    pub fn state(&self) -> ClientState {
        self.state
    }
    /// The server's `buildNumber`, once its handshake arrived.
    #[must_use]
    pub fn server_build_number(&self) -> Option<u32> {
        self.server_build
    }
    /// The `railHandshakeFlags` of a HandshakeEx (zero after a plain Handshake).
    #[must_use]
    pub fn server_handshake_flags(&self) -> u32 {
        self.server_flags
    }
    /// Whether the server's HandshakeEx set `TS_RAIL_ORDER_HANDSHAKEEX_FLAGS_HIDEF` (Enhanced
    /// RemoteApp, 3.2.5.2.1.2).
    #[must_use]
    pub fn enhanced_remote_app(&self) -> bool {
        self.server_flags & handshake_ex::HIDEF != 0
    }
    /// The marker window id of the last Z-Order Sync Information PDU (3.2.5.2.9.2).
    #[must_use]
    pub fn marker_window_id(&self) -> Option<u32> {
        self.marker_window
    }
    /// Execute requests awaiting a result.
    #[must_use]
    pub fn pending_executions(&self) -> usize {
        self.pending.len()
    }

    fn both(&self, bit: u32) -> bool {
        self.policy.rail_level & bit != 0 && self.policy.server_rail_level & bit != 0
    }

    /// Timers: the handshake timer and the execute timeout. Call whenever the caller's clock
    /// moves; a clock that goes backwards expires nothing.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Event> {
        let mut out = Vec::new();
        if self.state == ClientState::AwaitingHandshake {
            if let Some(t) = self.policy.handshake_timeout_ms {
                if now_ms.saturating_sub(self.started_ms) >= t {
                    self.state = ClientState::Failed;
                    out.push(Event::HandshakeTimedOut);
                }
            }
        }
        if let Some(t) = self.policy.exec_timeout_ms {
            let mut i = 0;
            while i < self.pending.len() {
                if now_ms.saturating_sub(self.pending[i].sent_ms) >= t {
                    let p = self.pending.remove(i);
                    out.push(Event::ExecTimedOut {
                        flags: p.flags,
                        exe_or_file: p.exe_or_file,
                    });
                } else {
                    i += 1;
                }
            }
        }
        out
    }

    /// Feed one whole channel message from the server. An error leaves the state unchanged.
    pub fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Output, RailError> {
        match self.state {
            ClientState::Idle => return Err(RailError::NotReady),
            ClientState::Failed => return Err(RailError::Unexpected("channel failed")),
            ClientState::AwaitingHandshake | ClientState::Active => {}
        }
        let (whole, _tail) = split_pdu(message)?;
        let pdu = ServerPdu::decode(whole)?;
        let mut out = Output::default();
        if self.state == ClientState::AwaitingHandshake {
            let (build_number, flags) = match pdu {
                ServerPdu::Handshake(h) => (h.build_number, None),
                ServerPdu::HandshakeEx(h) => (h.build_number, Some(h.flags)),
                _ => return Err(RailError::Unexpected("PDU before the handshake")),
            };
            self.state = ClientState::Active;
            self.server_build = Some(build_number);
            self.server_flags = flags.unwrap_or(0);
            out.send.push(ClientPdu::Handshake(Handshake {
                build_number: self.policy.build_number,
            }));
            out.send.push(ClientPdu::Status(ClientStatus {
                flags: self.policy.client_status,
            }));
            out.events.push(Event::Handshake {
                build_number,
                flags,
            });
            return Ok(out);
        }
        let status = self.policy.client_status;
        let event = match pdu {
            ServerPdu::Handshake(_) | ServerPdu::HandshakeEx(_) => {
                return Err(RailError::Unexpected("repeated handshake"));
            }
            ServerPdu::ExecResult(r) => {
                let pos = self
                    .pending
                    .iter()
                    .position(|p| p.flags == r.flags && p.exe_or_file == r.exe_or_file)
                    .ok_or(RailError::Unsolicited("execute result"))?;
                self.pending.remove(pos);
                Event::ExecResult {
                    flags: r.flags,
                    status: ExecStatus::from_code(r.exec_result),
                    raw_result: r.raw_result,
                    exe_or_file: r.exe_or_file,
                }
            }
            ServerPdu::SysParam(p) => Event::SysParam(p),
            ServerPdu::MinMaxInfo(m) => {
                if status & client_status::ALLOWLOCALMOVESIZE == 0 {
                    Event::Ignored("local move/size not supported")
                } else {
                    Event::MinMaxInfo(m)
                }
            }
            ServerPdu::LocalMoveSize(m) => {
                if status & client_status::ALLOWLOCALMOVESIZE == 0 {
                    Event::Ignored("local move/size not supported")
                } else {
                    Event::LocalMoveSize(m)
                }
            }
            ServerPdu::AppId(a) => Event::AppId(a),
            ServerPdu::AppIdEx(a) => Event::AppIdEx(a),
            ServerPdu::LangBar { status } => {
                if !self.both(level::DOCKED_LANGBAR_SUPPORTED) {
                    return Err(RailError::NotAllowed("language bar not negotiated"));
                }
                Event::LangBar { status }
            }
            ServerPdu::Compartment(c) => {
                if !self.both(level::LANGUAGE_IME_SYNC_SUPPORTED) {
                    return Err(RailError::NotAllowed("language IME sync not negotiated"));
                }
                Event::Compartment(c)
            }
            ServerPdu::ZOrderSync { window_id_marker } => {
                if status & client_status::ZORDER_SYNC == 0 {
                    return Err(RailError::NotAllowed("Z-order sync not requested"));
                }
                self.marker_window = Some(window_id_marker);
                Event::ZOrderSync { window_id_marker }
            }
            ServerPdu::Cloak { window_id, cloaked } => {
                if status & client_status::BIDIRECTIONAL_CLOAK_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed("bidirectional cloak not advertised"));
                }
                Event::Cloak { window_id, cloaked }
            }
            ServerPdu::PowerDisplayRequest { active } => {
                if status & client_status::POWER_DISPLAY_REQUEST_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed(
                        "power display request not advertised",
                    ));
                }
                Event::PowerDisplayRequest { active }
            }
            ServerPdu::TaskbarInfo(t) => {
                if self.policy.rail_level & level::SHELL_INTEGRATION_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed("shell integration not advertised"));
                }
                Event::TaskbarInfo(t)
            }
        };
        out.events.push(event);
        Ok(out)
    }

    /// Check and encode one PDU for the server. The handshake and the Client Information are
    /// sent by the machine itself and are refused here. An execute request is remembered until
    /// its result arrives.
    pub fn send(&mut self, now_ms: u64, pdu: &ClientPdu) -> Result<Vec<u8>, RailError> {
        if self.state != ClientState::Active {
            return Err(RailError::NotReady);
        }
        match pdu {
            ClientPdu::Handshake(_) | ClientPdu::Status(_) => {
                return Err(RailError::Unexpected("sent by the machine"));
            }
            ClientPdu::Exec(_) if self.pending.len() >= self.policy.max_pending_exec => {
                return Err(RailError::LimitExceeded("pending execute requests"));
            }
            ClientPdu::SysParam(p) => {
                if let Some(flag) = p.required_handshake_flag() {
                    if self.server_flags & flag == 0 {
                        return Err(RailError::NotAllowed(
                            "system parameter the server did not advertise",
                        ));
                    }
                }
            }
            ClientPdu::WindowSnap(_)
                if self.server_flags & handshake_ex::SNAP_ARRANGE_SUPPORTED == 0 =>
            {
                return Err(RailError::NotAllowed("window snap not advertised"));
            }
            ClientPdu::TextScale { .. }
                if self.server_flags & handshake_ex::TEXT_SCALE_SUPPORTED == 0 =>
            {
                return Err(RailError::NotAllowed("text scale not advertised"));
            }
            ClientPdu::CaretBlink { .. }
                if self.server_flags & handshake_ex::CARET_BLINK_SUPPORTED == 0 =>
            {
                return Err(RailError::NotAllowed("caret blink not advertised"));
            }
            ClientPdu::LangBar { .. } if !self.both(level::DOCKED_LANGBAR_SUPPORTED) => {
                return Err(RailError::NotAllowed("language bar not negotiated"));
            }
            ClientPdu::LanguageImeInfo(_) | ClientPdu::Compartment(_)
                if !self.both(level::LANGUAGE_IME_SYNC_SUPPORTED) =>
            {
                return Err(RailError::NotAllowed("language IME sync not negotiated"));
            }
            ClientPdu::Cloak { .. } if !self.both(level::WINDOW_CLOAKING_SUPPORTED) => {
                return Err(RailError::NotAllowed("window cloaking not negotiated"));
            }
            _ => {}
        }
        let bytes = pdu.encode()?;
        if let ClientPdu::Exec(e) = pdu {
            self.pending.push(PendingExec {
                flags: e.flags,
                exe_or_file: e.exe_or_file.clone(),
                sent_ms: now_ms,
            });
        }
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------------------------
// Local windows: the association of a window of the table with a local window, resize margins
// ---------------------------------------------------------------------------------------------

/// A rectangle in screen coordinates: the top-left corner and the size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

fn clamp_i32(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

fn clamp_u32(v: i64) -> u32 {
    u32::try_from(v).unwrap_or(if v < 0 { 0 } else { u32::MAX })
}

impl LocalRect {
    /// Whether the point is inside (the right and bottom edges are outside).
    #[must_use]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        let (x, y) = (i64::from(self.x), i64::from(self.y));
        let (px, py) = (i64::from(px), i64::from(py));
        px >= x && py >= y && px < x + i64::from(self.width) && py < y + i64::from(self.height)
    }

    /// The rectangle grown by the resize margins on every side (they extend the window geometry, 1.3.4,
    /// 2.2.1.3.1.2.1); values that do not fit saturate.
    #[must_use]
    pub fn expand(&self, m: &ResizeMargins) -> Self {
        Self {
            x: clamp_i32(i64::from(self.x) - i64::from(m.left)),
            y: clamp_i32(i64::from(self.y) - i64::from(m.top)),
            width: clamp_u32(i64::from(self.width) + i64::from(m.left) + i64::from(m.right)),
            height: clamp_u32(i64::from(self.height) + i64::from(m.top) + i64::from(m.bottom)),
        }
    }

    /// The rectangle of a Client Window Move or Window Snap PDU for this one (left, top, and right and
    /// bottom as left plus width and top plus height). Unverified: whether the PDU's right and bottom
    /// are exclusive; this crate reads them as exclusive. A value outside 16 bits is `LimitExceeded`.
    pub fn to_window_rect(&self, window_id: u32) -> Result<WindowRect, RailError> {
        let f = |v: i64| {
            i16::try_from(v).map_err(|_| RailError::LimitExceeded("window coordinate over 16 bits"))
        };
        Ok(WindowRect {
            window_id,
            left: f(i64::from(self.x))?,
            top: f(i64::from(self.y))?,
            right: f(i64::from(self.x) + i64::from(self.width))?,
            bottom: f(i64::from(self.y) + i64::from(self.height))?,
        })
    }

    /// The reverse of [`Self::to_window_rect`]; `None` when right or bottom is before left or top.
    #[must_use]
    pub fn from_window_rect(r: &WindowRect) -> Option<Self> {
        let w = i32::from(r.right) - i32::from(r.left);
        let h = i32::from(r.bottom) - i32::from(r.top);
        Some(Self {
            x: i32::from(r.left),
            y: i32::from(r.top),
            width: u32::try_from(w).ok()?,
            height: u32::try_from(h).ok()?,
        })
    }
}

/// The transparent hit-testable margins around a window (1.3.4): input inside them goes to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResizeMargins {
    pub left: u32,
    pub right: u32,
    pub top: u32,
    pub bottom: u32,
}

impl ResizeMargins {
    /// No margins.
    pub const NONE: Self = Self {
        left: 0,
        right: 0,
        top: 0,
        bottom: 0,
    };

    /// The margins a Window Information order set (each pair is zero until an order carries it).
    #[must_use]
    pub fn of(info: &WindowInfo) -> Self {
        let (left, right) = info.resize_margin_x.unwrap_or((0, 0));
        let (top, bottom) = info.resize_margin_y.unwrap_or((0, 0));
        Self {
            left,
            right,
            top,
            bottom,
        }
    }
}

/// Which edges of the visible area a point in the margins is beyond (a corner is two).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Edges {
    pub left: bool,
    pub right: bool,
    pub top: bool,
    pub bottom: bool,
}

/// Where an input point falls on a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitTest {
    /// Not on the window or its margins.
    Outside,
    /// On the visible area.
    Window,
    /// In a resize margin (send the input to the server, 1.3.4).
    Margin(Edges),
}

/// The local geometry of a window: the visible area the server reported, the margins and the
/// rectangle with the margins, which is what the local window is (2.2.2.7.4: Move PDUs include them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalGeometry {
    /// `WindowOffsetX`, `WindowOffsetY`, `WindowWidth` and `WindowHeight`: without the margins
    /// (3.2.5.1.6).
    pub visible: LocalRect,
    pub margins: ResizeMargins,
    /// `visible` grown by `margins`.
    pub outer: LocalRect,
}

impl LocalGeometry {
    /// The geometry of a window from its merged information; `None` until both its offset and its size
    /// have been sent. The margins are zero when `use_margins` is false (the client did not advertise
    /// `TS_RAIL_CLIENTSTATUS_WINDOW_RESIZE_MARGIN_SUPPORTED`). The shape in `window_rects` is not used:
    /// the bounding rectangle is the geometry (unverified).
    #[must_use]
    pub fn of(info: &WindowInfo, use_margins: bool) -> Option<Self> {
        let (x, y) = info.window_offset?;
        let (width, height) = info.window_size?;
        let visible = LocalRect {
            x,
            y,
            width,
            height,
        };
        let margins = if use_margins {
            ResizeMargins::of(info)
        } else {
            ResizeMargins::NONE
        };
        Some(Self {
            visible,
            margins,
            outer: visible.expand(&margins),
        })
    }

    /// Hit-test a point (3.2.5.1.6, 1.3.4): the visible area, a margin (with the edges it is beyond) or
    /// neither.
    #[must_use]
    pub fn hit_test(&self, px: i32, py: i32) -> HitTest {
        if self.visible.contains(px, py) {
            return HitTest::Window;
        }
        let (px, py) = (i64::from(px), i64::from(py));
        let (vx, vy) = (i64::from(self.visible.x), i64::from(self.visible.y));
        let (vr, vb) = (
            vx + i64::from(self.visible.width),
            vy + i64::from(self.visible.height),
        );
        let m = &self.margins;
        let inside = px >= vx - i64::from(m.left)
            && px < vr + i64::from(m.right)
            && py >= vy - i64::from(m.top)
            && py < vb + i64::from(m.bottom);
        if !inside {
            return HitTest::Outside;
        }
        HitTest::Margin(Edges {
            left: px < vx,
            right: px >= vr,
            top: py < vy,
            bottom: py >= vb,
        })
    }
}

/// The result of reconciling the boundaries the server reported with what the client last sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconciliation {
    /// The rectangle the local window should have: the reported visible area plus the margins.
    pub target: LocalRect,
    /// Whether it differs from the rectangle of the last Window Move or Window Snap PDU sent for the window.
    /// Expected, never an error (3.2.5.1.6: do not expect the two to match).
    pub differs_from_last_move: bool,
}

/// What the host's windowing system does for the association. The crate makes no windows: it tells the
/// backend what the server's orders mean, and keeps the handle the backend returns. Every method runs
/// synchronously inside [`LocalWindows`]; none may call back into it.
pub trait LocalWindowBackend {
    /// The host's handle for one local window.
    type Handle;
    /// Make the local RAIL window for a new server window (3.2.5.1.6). `None` means it could not be made;
    /// no association is stored.
    fn create_window(
        &mut self,
        window_id: u32,
        window: &WindowState,
        geometry: Option<&LocalGeometry>,
    ) -> Option<Self::Handle>;
    /// Apply the merged state of an updated window.
    fn update_window(
        &mut self,
        handle: &Self::Handle,
        window_id: u32,
        window: &WindowState,
        geometry: Option<&LocalGeometry>,
    );
    /// An icon of the window was set.
    fn window_icon_changed(
        &mut self,
        _handle: &Self::Handle,
        _window_id: u32,
        _slot: IconSlot,
        _window: &WindowState,
    ) {
    }
    /// Destroy the local window (a deleted window, or a desktop reset).
    fn destroy_window(&mut self, handle: Self::Handle);
    /// Register the window as an application desktop toolbar, anchored to `edge` when known.
    fn register_toolbar(&mut self, _handle: &Self::Handle, _edge: Option<u8>) {}
    /// Deregister the application desktop toolbar.
    fn deregister_toolbar(&mut self, _handle: &Self::Handle) {}
    /// The toolbar's anchored edge changed (0 left, 1 top, 2 right, 3 bottom).
    fn toolbar_edge(&mut self, _handle: &Self::Handle, _edge: u8) {}
    /// A Server Move/Size End PDU: move the local window so that its top-left corner is at (`x`, `y`)
    /// (3.2.5.2.7.4). Whether that corner includes the resize margins is not stated.
    fn move_window(&mut self, _handle: &Self::Handle, _window_id: u32, _x: i16, _y: i16) {}
}

/// What [`LocalWindows`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEvent {
    Created {
        window_id: u32,
    },
    /// The backend could not make the window, or the cap was reached: no association is held.
    CreateFailed {
        window_id: u32,
    },
    Updated {
        window_id: u32,
    },
    IconUpdated {
        window_id: u32,
        slot: IconSlot,
    },
    Destroyed {
        window_id: u32,
    },
    ToolbarRegistered {
        window_id: u32,
    },
    ToolbarDeregistered {
        window_id: u32,
    },
    ToolbarEdge {
        window_id: u32,
        edge: u8,
    },
    /// A Server Move/Size End PDU moved the local window to the coordinates it carried.
    MovedToEnd {
        window_id: u32,
        x: i16,
        y: i16,
    },
    /// A desktop reset destroyed this many local windows.
    Reset {
        destroyed: usize,
    },
    /// Valid and ignored (3.2.5.1.6: no such window).
    Ignored(&'static str),
}

/// Which end of the Z-order list of a Desktop Information order is the topmost window. The text says
/// only that the ids are "ordered by their Z-order on the server" (2.2.1.3.3.2.1) and does not say
/// which end is in front, so the caller names it (unverified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZOrderFront {
    /// The first id of the list is the topmost window.
    First,
    /// The last id of the list is the topmost window.
    Last,
}

/// Bounds and choices of [`LocalWindows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalWindowPolicy {
    /// Apply the resize margins the server sends (the client advertised
    /// `TS_RAIL_CLIENTSTATUS_WINDOW_RESIZE_MARGIN_SUPPORTED`); otherwise they count as zero.
    pub resize_margins: bool,
    /// The most local windows held at once.
    pub max_windows: usize,
}

impl Default for LocalWindowPolicy {
    fn default() -> Self {
        Self {
            resize_margins: true,
            max_windows: 256,
        }
    }
}

struct Association<H> {
    handle: H,
    last_move: Option<LocalRect>,
    toolbar: bool,
}

/// The association of the server's windows (a [`WindowTable`]) with local windows made by a
/// [`LocalWindowBackend`]. No I/O of its own.
pub struct LocalWindows<B: LocalWindowBackend> {
    backend: B,
    policy: LocalWindowPolicy,
    windows: BTreeMap<u32, Association<B::Handle>>,
}

impl<B: LocalWindowBackend> LocalWindows<B> {
    #[must_use]
    pub fn new(backend: B, policy: LocalWindowPolicy) -> Self {
        Self {
            backend,
            policy,
            windows: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Local windows held.
    #[must_use]
    pub fn count(&self) -> usize {
        self.windows.len()
    }

    /// The handle of the local window of a server window.
    #[must_use]
    pub fn handle(&self, window_id: u32) -> Option<&B::Handle> {
        self.windows.get(&window_id).map(|a| &a.handle)
    }

    /// The geometry of a window of `table` with this policy's margins.
    #[must_use]
    pub fn geometry(&self, table: &WindowTable, window_id: u32) -> Option<LocalGeometry> {
        let w = table.window(window_id)?;
        LocalGeometry::of(&w.info, self.policy.resize_margins)
    }

    /// Hit-test a point against a window; `None` when the table does not hold it or has no geometry for it.
    #[must_use]
    pub fn hit_test(
        &self,
        table: &WindowTable,
        window_id: u32,
        px: i32,
        py: i32,
    ) -> Option<HitTest> {
        Some(self.geometry(table, window_id)?.hit_test(px, py))
    }

    /// Hit-test a point across the top-level windows of the table's Z-order list: the topmost window whose
    /// visible area or resize margin holds the point (margins are hit-testable, 3.2.5.1.6), with where on
    /// it. Windows the list names that the table does not hold, or that have no geometry yet, are
    /// skipped; `None` when no window holds the point. Which end of the list is the front is the caller's
    /// (`front`); the text does not say. Windows are tested as rectangles of the bounding area: no
    /// overlap beyond the Z-order list is modelled.
    #[must_use]
    pub fn hit_test_desktop(
        &self,
        table: &WindowTable,
        px: i32,
        py: i32,
        front: ZOrderFront,
    ) -> Option<(u32, HitTest)> {
        let ids = table.z_order();
        let probe = |id: &u32| match self.hit_test(table, *id, px, py) {
            Some(HitTest::Outside) | None => None,
            Some(h) => Some((*id, h)),
        };
        match front {
            ZOrderFront::First => ids.iter().find_map(probe),
            ZOrderFront::Last => ids.iter().rev().find_map(probe),
        }
    }

    /// A Server Move/Size End PDU (3.2.5.2.7.4): move the local window of `m.window_id` to (`m.x`,
    /// `m.y`), the `TopLeftX` and `TopLeftY` fields. Call it only for an event the client let through
    /// (it ignores the PDU when local move/size was not advertised). A Start PDU, or a window with no
    /// local window, is valid and ignored. The position is passed as it came: whether it includes the
    /// resize margins, and whether the size is to be adjusted too (1.3.2.5 says "position and size",
    /// the PDU carries only the corner), are not stated.
    pub fn move_size_end(&mut self, m: &LocalMoveSize) -> LocalEvent {
        if m.start {
            return LocalEvent::Ignored("not a move/size end");
        }
        match self.windows.get(&m.window_id) {
            Some(a) => {
                self.backend.move_window(&a.handle, m.window_id, m.x, m.y);
                LocalEvent::MovedToEnd {
                    window_id: m.window_id,
                    x: m.x,
                    y: m.y,
                }
            }
            None => LocalEvent::Ignored("no local window"),
        }
    }

    /// Apply one windowing order to `table` and then to the local windows. If the table refuses the order,
    /// nothing changes here.
    pub fn apply(
        &mut self,
        table: &mut WindowTable,
        order: &WindowOrder,
    ) -> Result<(Vec<Event>, Vec<LocalEvent>), RailError> {
        let events = table.apply(order)?;
        let local = self.reconcile(table, order, &events);
        Ok((events, local))
    }

    /// Bring the local windows in step with `table` after `order` produced `events` there (for a caller that
    /// drives the table itself, such as [`RailClient::window_order`]).
    pub fn reconcile(
        &mut self,
        table: &WindowTable,
        order: &WindowOrder,
        events: &[Event],
    ) -> Vec<LocalEvent> {
        let mut out = Vec::new();
        for ev in events {
            match ev {
                Event::WindowCreated { window_id } => {
                    self.created(table, order, *window_id, &mut out);
                }
                Event::WindowUpdated { window_id } => {
                    let id = *window_id;
                    let geometry = self.geometry(table, id);
                    match (self.windows.get(&id), table.window(id)) {
                        (Some(a), Some(w)) => {
                            self.backend
                                .update_window(&a.handle, id, w, geometry.as_ref());
                            out.push(LocalEvent::Updated { window_id: id });
                            self.toolbar(order, id, &mut out);
                        }
                        _ => out.push(LocalEvent::Ignored("no local window")),
                    }
                }
                Event::WindowDeleted { window_id } => match self.windows.remove(window_id) {
                    Some(a) => {
                        self.backend.destroy_window(a.handle);
                        out.push(LocalEvent::Destroyed {
                            window_id: *window_id,
                        });
                    }
                    None => out.push(LocalEvent::Ignored("no local window")),
                },
                Event::WindowIcon { window_id, slot } => {
                    match (self.windows.get(window_id), table.window(*window_id)) {
                        (Some(a), Some(w)) => {
                            self.backend
                                .window_icon_changed(&a.handle, *window_id, *slot, w);
                            out.push(LocalEvent::IconUpdated {
                                window_id: *window_id,
                                slot: *slot,
                            });
                        }
                        _ => out.push(LocalEvent::Ignored("no local window")),
                    }
                }
                Event::DesktopReset => {
                    let all = core::mem::take(&mut self.windows);
                    let destroyed = all.len();
                    for (_, a) in all {
                        self.backend.destroy_window(a.handle);
                    }
                    out.push(LocalEvent::Reset { destroyed });
                }
                Event::Ignored(why) => out.push(LocalEvent::Ignored(why)),
                _ => {}
            }
        }
        out
    }

    fn created(
        &mut self,
        table: &WindowTable,
        order: &WindowOrder,
        id: u32,
        out: &mut Vec<LocalEvent>,
    ) {
        // A new order for a held id replaces the window (the table does), so the local one goes too.
        if let Some(old) = self.windows.remove(&id) {
            self.backend.destroy_window(old.handle);
        }
        let Some(w) = table.window(id) else {
            out.push(LocalEvent::CreateFailed { window_id: id });
            return;
        };
        if self.windows.len() >= self.policy.max_windows {
            out.push(LocalEvent::CreateFailed { window_id: id });
            return;
        }
        let geometry = LocalGeometry::of(&w.info, self.policy.resize_margins);
        match self.backend.create_window(id, w, geometry.as_ref()) {
            Some(handle) => {
                self.windows.insert(
                    id,
                    Association {
                        handle,
                        last_move: None,
                        toolbar: false,
                    },
                );
                out.push(LocalEvent::Created { window_id: id });
                self.toolbar(order, id, out);
            }
            None => out.push(LocalEvent::CreateFailed { window_id: id }),
        }
    }

    /// The toolbar registration, deregistration and edge fields the order carried (3.2.5.1.6).
    fn toolbar(&mut self, order: &WindowOrder, id: u32, out: &mut Vec<LocalEvent>) {
        let WindowOrder::Window(w) = order else {
            return;
        };
        if w.window_id != id {
            return;
        }
        let Some(a) = self.windows.get_mut(&id) else {
            return;
        };
        match w.app_bar_state {
            Some(0) => {
                if a.toolbar {
                    a.toolbar = false;
                    self.backend.deregister_toolbar(&a.handle);
                    out.push(LocalEvent::ToolbarDeregistered { window_id: id });
                }
            }
            Some(_) => {
                a.toolbar = true;
                self.backend.register_toolbar(&a.handle, w.app_bar_edge);
                out.push(LocalEvent::ToolbarRegistered { window_id: id });
            }
            None => {
                if let (true, Some(edge)) = (a.toolbar, w.app_bar_edge) {
                    self.backend.toolbar_edge(&a.handle, edge);
                    out.push(LocalEvent::ToolbarEdge {
                        window_id: id,
                        edge,
                    });
                }
            }
        }
    }

    fn local_pdu(
        &mut self,
        window_id: u32,
        outer: LocalRect,
        snap: bool,
    ) -> Result<ClientPdu, RailError> {
        let rect = outer.to_window_rect(window_id)?;
        let a = self
            .windows
            .get_mut(&window_id)
            .ok_or(RailError::Unexpected("no local window"))?;
        a.last_move = Some(outer);
        Ok(if snap {
            ClientPdu::WindowSnap(rect)
        } else {
            ClientPdu::WindowMove(rect)
        })
    }

    /// The Client Window Move PDU for a local window that was moved or resized to `outer`, which includes
    /// its resize margins (2.2.2.7.4), and remember it as the last rectangle sent. Pass the PDU to
    /// [`RailClient::send`].
    pub fn window_move(
        &mut self,
        window_id: u32,
        outer: LocalRect,
    ) -> Result<ClientPdu, RailError> {
        self.local_pdu(window_id, outer, false)
    }

    /// As [`Self::window_move`], the Client Window Snap PDU (2.2.2.7.5).
    pub fn window_snap(
        &mut self,
        window_id: u32,
        outer: LocalRect,
    ) -> Result<ClientPdu, RailError> {
        self.local_pdu(window_id, outer, true)
    }

    /// Reconcile the boundaries the server reported for a window with the last Window Move or Snap PDU sent
    /// for it (3.2.5.1.6): the local window should be the reported visible area plus its margins, and the
    /// difference from the last rectangle sent is information, not an error.
    #[must_use]
    pub fn reconcile_boundaries(
        &self,
        table: &WindowTable,
        window_id: u32,
    ) -> Option<Reconciliation> {
        let a = self.windows.get(&window_id)?;
        let g = self.geometry(table, window_id)?;
        Some(Reconciliation {
            target: g.outer,
            differs_from_last_move: a.last_move.is_some_and(|m| m != g.outer),
        })
    }
}
