//! Input virtual channel extension, touch and pen (MS-RDPEI): the PDUs of the
//! `Microsoft::Windows::RDS::Input` dynamic virtual channel.
//!
//! The channel is a dynamic virtual channel (MS-RDPEI 2.1); this module takes and returns whole, already
//! reassembled messages. Layouts: 2.2.2.1 to 2.2.2.5 (the variable-length integers), 2.2.2.6 (the header),
//! 2.2.3.1 and 2.2.3.2 (ready), 2.2.3.3 (touch event, frame, contact), 2.2.3.4 and 2.2.3.5 (suspend and
//! resume), 2.2.3.6 (dismiss hovering contact), 2.2.3.7 (pen event, frame, contact). Fixed-width fields are
//! little-endian (2.2); the variable-length integers put the most significant bits first.
//!
//! Decoding is strict: `pduLength` must equal the buffer length, no byte may be left over, flag
//! combinations and value ranges the specification marks MUST are enforced, and a count that cannot fit in
//! the remaining bytes is refused before anything is allocated. The contact lifetime of 3.1.1.1 (Figure 2) is
//! a separate, opt-in validator, [`ContactTracker`]; decoding itself stays stateless. Not implemented: any
//! transport.
//!
//! The specification has no hex dumps for these PDUs; the vectors are the integer examples of 2.2.2.1 to
//! 2.2.2.5, and the PDU vectors in `tests/touch.rs` are derived from the field tables. See
//! `docs/notes/touch.md`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Error;

/// The dynamic channel name (MS-RDPEI 2.1), without its terminating NUL.
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Input";

/// Size of `RDPINPUT_HEADER` (2.2.2.6).
pub const HEADER_LEN: usize = 6;

/// `EVENTID_SC_READY`.
pub const EVENTID_SC_READY: u16 = 0x0001;
/// `EVENTID_CS_READY`.
pub const EVENTID_CS_READY: u16 = 0x0002;
/// `EVENTID_TOUCH`.
pub const EVENTID_TOUCH: u16 = 0x0003;
/// `EVENTID_SUSPEND_INPUT`.
pub const EVENTID_SUSPEND_INPUT: u16 = 0x0004;
/// `EVENTID_RESUME_INPUT`.
pub const EVENTID_RESUME_INPUT: u16 = 0x0005;
/// `EVENTID_DISMISS_HOVERING_TOUCH_CONTACT`.
pub const EVENTID_DISMISS_HOVERING_TOUCH_CONTACT: u16 = 0x0006;
/// `EVENTID_PEN`.
pub const EVENTID_PEN: u16 = 0x0008;

/// `RDPINPUT_PROTOCOL_V100`.
pub const RDPINPUT_PROTOCOL_V100: u32 = 0x0001_0000;
/// `RDPINPUT_PROTOCOL_V101`.
pub const RDPINPUT_PROTOCOL_V101: u32 = 0x0001_0001;
/// `RDPINPUT_PROTOCOL_V200`.
pub const RDPINPUT_PROTOCOL_V200: u32 = 0x0002_0000;
/// `RDPINPUT_PROTOCOL_V300`.
pub const RDPINPUT_PROTOCOL_V300: u32 = 0x0003_0000;

/// `SC_READY_MULTIPEN_INJECTION_SUPPORTED`.
pub const SC_READY_MULTIPEN_INJECTION_SUPPORTED: u32 = 0x0000_0001;

/// `CS_READY_FLAGS_SHOW_TOUCH_VISUALS`.
pub const CS_READY_FLAGS_SHOW_TOUCH_VISUALS: u32 = 0x0000_0001;
/// `CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION`.
pub const CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION: u32 = 0x0000_0002;
/// `CS_READY_FLAGS_ENABLE_MULTIPEN_INJECTION`.
pub const CS_READY_FLAGS_ENABLE_MULTIPEN_INJECTION: u32 = 0x0000_0004;

/// `CONTACT_FLAG_DOWN`.
pub const CONTACT_FLAG_DOWN: u32 = 0x0001;
/// `CONTACT_FLAG_UPDATE`.
pub const CONTACT_FLAG_UPDATE: u32 = 0x0002;
/// `CONTACT_FLAG_UP`.
pub const CONTACT_FLAG_UP: u32 = 0x0004;
/// `CONTACT_FLAG_INRANGE`.
pub const CONTACT_FLAG_INRANGE: u32 = 0x0008;
/// `CONTACT_FLAG_INCONTACT`.
pub const CONTACT_FLAG_INCONTACT: u32 = 0x0010;
/// `CONTACT_FLAG_CANCELED`.
pub const CONTACT_FLAG_CANCELED: u32 = 0x0020;

/// `PEN_FLAG_BARREL_PRESSED`.
pub const PEN_FLAG_BARREL_PRESSED: u32 = 0x0001;
/// `PEN_FLAG_ERASER_PRESSED`.
pub const PEN_FLAG_ERASER_PRESSED: u32 = 0x0002;
/// `PEN_FLAG_INVERTED`.
pub const PEN_FLAG_INVERTED: u32 = 0x0004;

const TOUCH_CONTACT_CONTACTRECT_PRESENT: u16 = 0x0001;
const TOUCH_CONTACT_ORIENTATION_PRESENT: u16 = 0x0002;
const TOUCH_CONTACT_PRESSURE_PRESENT: u16 = 0x0004;
const TOUCH_CONTACT_KNOWN: u16 = 0x0007;

const PEN_CONTACT_PENFLAGS_PRESENT: u16 = 0x0001;
const PEN_CONTACT_PRESSURE_PRESENT: u16 = 0x0002;
const PEN_CONTACT_ROTATION_PRESENT: u16 = 0x0004;
const PEN_CONTACT_TILTX_PRESENT: u16 = 0x0008;
const PEN_CONTACT_TILTY_PRESENT: u16 = 0x0010;
const PEN_CONTACT_KNOWN: u16 = 0x001F;

/// Largest orientation or rotation, in degrees (2.2.3.3.1.1, 2.2.3.7.1.1).
const MAX_DEGREES: u32 = 359;
/// Largest pressure (2.2.3.3.1.1, 2.2.3.7.1.1).
const MAX_PRESSURE: u32 = 1024;
/// Largest pen tilt magnitude, in degrees (2.2.3.7.1.1).
const MAX_TILT: i16 = 90;

/// Fewest bytes one frame (count plus offset) or one contact (five variable-length fields) can take;
/// used to refuse a count the remaining data cannot hold before allocating for it.
const MIN_FRAME_LEN: usize = 2;
const MIN_CONTACT_LEN: usize = 5;

// ---------------------------------------------------------------------------------------------
// Variable-length integers (2.2.2.1 to 2.2.2.5).
//
// The first byte holds `c` (the length code, `cbits` wide), then an optional sign bit, then the most
// significant bits of the value; every later byte holds the next eight bits, most significant first.
// ---------------------------------------------------------------------------------------------

/// Write `magnitude` with `cbits` length-code bits and an optional sign.
fn put_var(
    out: &mut Vec<u8>,
    magnitude: u64,
    cbits: u32,
    negative: Option<bool>,
    what: &'static str,
) -> Result<(), Error> {
    let max_len = 1usize << cbits;
    let first_bits = 8 - cbits - u32::from(negative.is_some());
    for n in 1..=max_len {
        let width = first_bits + 8 * (u32::try_from(n - 1).map_err(|_| Error::TooLong(what))?);
        if width < 64 && magnitude >> width != 0 {
            continue;
        }
        let bytes = magnitude.to_be_bytes();
        let tail = &bytes[8 - n..];
        // `n - 1` is below `1 << cbits`, so the shifted code never leaves the top `cbits` bits.
        let code = u8::try_from(n - 1).map_err(|_| Error::TooLong(what))? << (8 - cbits);
        let sign = if negative == Some(true) {
            1u8 << (7 - cbits)
        } else {
            0
        };
        out.push(tail[0] | code | sign);
        out.extend_from_slice(&tail[1..]);
        return Ok(());
    }
    Err(Error::TooLong(what))
}

/// Read one integer; returns the magnitude, the sign (always false when unsigned) and the length.
fn get_var(data: &[u8], cbits: u32, signed: bool) -> Result<(u64, bool, usize), Error> {
    let first = *data.first().ok_or(Error::Truncated)?;
    let n = usize::from(first >> (8 - cbits)) + 1;
    let tail = data.get(1..n).ok_or(Error::Truncated)?;
    let sign_bits = u32::from(signed);
    let negative = signed && first & (1 << (7 - cbits)) != 0;
    let mask = (1u8 << (8 - cbits - sign_bits)) - 1;
    let mut value = u64::from(first & mask);
    for b in tail {
        value = value << 8 | u64::from(*b);
    }
    Ok((value, negative, n))
}

/// Append a `TWO_BYTE_UNSIGNED_INTEGER` (2.2.2.1), range `0..=0x7FFF`.
///
/// # Errors
/// [`Error::TooLong`] when the value is above `0x7FFF`.
pub fn write_two_byte_unsigned(out: &mut Vec<u8>, value: u16) -> Result<(), Error> {
    put_var(out, u64::from(value), 1, None, "two-byte unsigned integer")
}

/// Read a `TWO_BYTE_UNSIGNED_INTEGER`; returns the value and the bytes it took.
///
/// # Errors
/// [`Error::Truncated`] when the data ends inside the integer.
pub fn read_two_byte_unsigned(data: &[u8]) -> Result<(u16, usize), Error> {
    let (v, _, n) = get_var(data, 1, false)?;
    Ok((
        u16::try_from(v).map_err(|_| Error::Invalid("two-byte unsigned integer"))?,
        n,
    ))
}

/// Append a `TWO_BYTE_SIGNED_INTEGER` (2.2.2.2), range `-0x3FFF..=0x3FFF`.
///
/// # Errors
/// [`Error::TooLong`] when the magnitude is above `0x3FFF`.
pub fn write_two_byte_signed(out: &mut Vec<u8>, value: i16) -> Result<(), Error> {
    put_var(
        out,
        u64::from(value.unsigned_abs()),
        1,
        Some(value < 0),
        "two-byte signed integer",
    )
}

/// Read a `TWO_BYTE_SIGNED_INTEGER`; returns the value and the bytes it took. A negative zero reads
/// as zero.
///
/// # Errors
/// [`Error::Truncated`] when the data ends inside the integer.
pub fn read_two_byte_signed(data: &[u8]) -> Result<(i16, usize), Error> {
    let (v, neg, n) = get_var(data, 1, true)?;
    let v = i16::try_from(v).map_err(|_| Error::Invalid("two-byte signed integer"))?;
    Ok((if neg { -v } else { v }, n))
}

/// Append a `FOUR_BYTE_UNSIGNED_INTEGER` (2.2.2.3), range `0..=0x3FFF_FFFF`.
///
/// # Errors
/// [`Error::TooLong`] when the value is above `0x3FFF_FFFF`.
pub fn write_four_byte_unsigned(out: &mut Vec<u8>, value: u32) -> Result<(), Error> {
    put_var(out, u64::from(value), 2, None, "four-byte unsigned integer")
}

/// Read a `FOUR_BYTE_UNSIGNED_INTEGER`; returns the value and the bytes it took.
///
/// # Errors
/// [`Error::Truncated`] when the data ends inside the integer.
pub fn read_four_byte_unsigned(data: &[u8]) -> Result<(u32, usize), Error> {
    let (v, _, n) = get_var(data, 2, false)?;
    Ok((
        u32::try_from(v).map_err(|_| Error::Invalid("four-byte unsigned integer"))?,
        n,
    ))
}

/// Append a `FOUR_BYTE_SIGNED_INTEGER` (2.2.2.4), range `-0x1FFF_FFFF..=0x1FFF_FFFF`.
///
/// # Errors
/// [`Error::TooLong`] when the magnitude is above `0x1FFF_FFFF`.
pub fn write_four_byte_signed(out: &mut Vec<u8>, value: i32) -> Result<(), Error> {
    put_var(
        out,
        u64::from(value.unsigned_abs()),
        2,
        Some(value < 0),
        "four-byte signed integer",
    )
}

/// Read a `FOUR_BYTE_SIGNED_INTEGER`; returns the value and the bytes it took. A negative zero reads
/// as zero.
///
/// # Errors
/// [`Error::Truncated`] when the data ends inside the integer.
pub fn read_four_byte_signed(data: &[u8]) -> Result<(i32, usize), Error> {
    let (v, neg, n) = get_var(data, 2, true)?;
    let v = i32::try_from(v).map_err(|_| Error::Invalid("four-byte signed integer"))?;
    Ok((if neg { -v } else { v }, n))
}

/// Append an `EIGHT_BYTE_UNSIGNED_INTEGER` (2.2.2.5), range `0..=0x1FFF_FFFF_FFFF_FFFF`.
///
/// # Errors
/// [`Error::TooLong`] when the value is above `0x1FFF_FFFF_FFFF_FFFF`.
pub fn write_eight_byte_unsigned(out: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    put_var(out, value, 3, None, "eight-byte unsigned integer")
}

/// Read an `EIGHT_BYTE_UNSIGNED_INTEGER`; returns the value and the bytes it took.
///
/// # Errors
/// [`Error::Truncated`] when the data ends inside the integer.
pub fn read_eight_byte_unsigned(data: &[u8]) -> Result<(u64, usize), Error> {
    let (v, _, n) = get_var(data, 3, false)?;
    Ok((v, n))
}

// ---------------------------------------------------------------------------------------------
// Structures.
// ---------------------------------------------------------------------------------------------

/// Whether `flags` is one of the eight `contactFlags` combinations the specification allows
/// (2.2.3.3.1.1, repeated in 2.2.3.7.1.1).
#[must_use]
pub fn is_valid_contact_flags(flags: u32) -> bool {
    const ALLOWED: [u32; 8] = [
        CONTACT_FLAG_UP,
        CONTACT_FLAG_UP | CONTACT_FLAG_CANCELED,
        CONTACT_FLAG_UPDATE,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_CANCELED,
        CONTACT_FLAG_DOWN | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
        CONTACT_FLAG_UP | CONTACT_FLAG_INRANGE,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE,
    ];
    ALLOWED.contains(&flags)
}

/// The three states of a contact in the lifetime diagram of MS-RDPEI 3.1.1.1 (Figure 2). A contact that is
/// hovering or engaged is "active"; the protocol remotes only active contacts and those leaving range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactState {
    /// Not in range of the digitizer. The state of every contact id nothing has been seen for.
    OutOfRange,
    /// In range of the digitizer, not touching its surface.
    Hovering,
    /// In range and in contact with the surface.
    Engaged,
}

/// Why [`ContactTracker`] refused a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactError {
    /// `contactFlags` is not one of the eight combinations of 2.2.3.3.1.1 ([`is_valid_contact_flags`]).
    InvalidFlags {
        /// The contact (touch `contactId` or pen `deviceId`).
        contact_id: u8,
        /// The flags as received.
        flags: u32,
    },
    /// The flags are valid but the diagram has no such edge out of the contact's current state.
    IllegalTransition {
        /// The contact (touch `contactId` or pen `deviceId`).
        contact_id: u8,
        /// The state the contact was in.
        from: ContactState,
        /// The flags as received.
        flags: u32,
    },
    /// The position changed on the frame that took an engaged contact to hovering or out of range; 3.1.1.1
    /// allows a change only after the transition.
    PositionChanged {
        /// The contact (touch `contactId` or pen `deviceId`).
        contact_id: u8,
    },
}

impl core::fmt::Display for ContactError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidFlags { contact_id, flags } => {
                write!(f, "contact {contact_id}: invalid contactFlags {flags:#06x}")
            }
            Self::IllegalTransition {
                contact_id,
                from,
                flags,
            } => write!(
                f,
                "contact {contact_id}: flags {flags:#06x} are not a legal transition from {from:?}"
            ),
            Self::PositionChanged { contact_id } => write!(
                f,
                "contact {contact_id}: position changed while leaving the engaged state"
            ),
        }
    }
}

impl core::error::Error for ContactError {}

/// The state a contact reaches when `flags` arrive in `from`, per Figure 2 of MS-RDPEI 3.1.1.1, or `None`
/// when the diagram has no such edge. `flags` is not checked against [`is_valid_contact_flags`] here.
///
/// The edges, as labelled in the figure: out of range to hovering `UPDATE | INRANGE`; out of range to
/// engaged `DOWN | INRANGE | INCONTACT`; hovering to hovering `UPDATE | INRANGE`; hovering to engaged
/// `DOWN | INRANGE | INCONTACT`; hovering to out of range `UPDATE` or `UPDATE | CANCELED`; engaged to
/// engaged `UPDATE | INRANGE | INCONTACT`; engaged to hovering `UP | INRANGE`; engaged to out of range
/// `UP` or `UP | CANCELED`.
#[must_use]
pub fn contact_transition(from: ContactState, flags: u32) -> Option<ContactState> {
    use ContactState::{Engaged, Hovering, OutOfRange};
    const DOWN: u32 = CONTACT_FLAG_DOWN | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT;
    const HOVER: u32 = CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE;
    const DRAG: u32 = CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT;
    const LIFT: u32 = CONTACT_FLAG_UP | CONTACT_FLAG_INRANGE;
    const GONE_UPDATE: [u32; 2] = [
        CONTACT_FLAG_UPDATE,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_CANCELED,
    ];
    const GONE_UP: [u32; 2] = [CONTACT_FLAG_UP, CONTACT_FLAG_UP | CONTACT_FLAG_CANCELED];
    match from {
        OutOfRange => match flags {
            HOVER => Some(Hovering),
            DOWN => Some(Engaged),
            _ => None,
        },
        Hovering => match flags {
            HOVER => Some(Hovering),
            DOWN => Some(Engaged),
            f if GONE_UPDATE.contains(&f) => Some(OutOfRange),
            _ => None,
        },
        Engaged => match flags {
            DRAG => Some(Engaged),
            LIFT => Some(Hovering),
            f if GONE_UP.contains(&f) => Some(OutOfRange),
            _ => None,
        },
    }
}

/// Validates the contacts of a touch or pen transaction against the lifetime diagram of MS-RDPEI 3.1.1.1.
///
/// Feed it every contact in the order the frames are sent. A contact id nothing has been seen for is out of
/// range; it becomes active on its first legal flags and is forgotten again when it leaves range, so the
/// tracker holds only the active contacts (at most 256). Touch `contactId` and pen `deviceId` are separate
/// id spaces: use one tracker for touch and another for pen. A refused contact leaves the tracker
/// unchanged. The codec does not call this: decoding stays stateless, and the receiver decides what to do
/// with an error (3.2.5.x and 3.3.5.x say a contact that breaks the state machine cancels the transaction;
/// that reaction is not modelled).
///
/// Positions are compared only for the rule of 3.1.1.1 that an engaged contact's position cannot change on
/// the transition to hovering or out of range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactTracker {
    active: BTreeMap<u8, (ContactState, i32, i32)>,
}

impl ContactTracker {
    /// A tracker with every contact out of range.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The state of `contact_id`.
    #[must_use]
    pub fn state(&self, contact_id: u8) -> ContactState {
        self.active
            .get(&contact_id)
            .map_or(ContactState::OutOfRange, |&(s, _, _)| s)
    }

    /// How many contacts are hovering or engaged.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Forget every contact (all out of range), for instance after a cancelled transaction.
    pub fn reset(&mut self) {
        self.active.clear();
    }

    /// Apply one contact and return its new state.
    ///
    /// # Errors
    /// [`ContactError`] if the flags are not an allowed combination, have no edge out of the current state,
    /// or move an engaged contact while it leaves the engaged state. The tracker is unchanged on error.
    pub fn apply(
        &mut self,
        contact_id: u8,
        flags: u32,
        x: i32,
        y: i32,
    ) -> Result<ContactState, ContactError> {
        if !is_valid_contact_flags(flags) {
            return Err(ContactError::InvalidFlags { contact_id, flags });
        }
        let (from, px, py) =
            self.active
                .get(&contact_id)
                .copied()
                .unwrap_or((ContactState::OutOfRange, x, y));
        let to = contact_transition(from, flags).ok_or(ContactError::IllegalTransition {
            contact_id,
            from,
            flags,
        })?;
        if from == ContactState::Engaged && to != ContactState::Engaged && (x, y) != (px, py) {
            return Err(ContactError::PositionChanged { contact_id });
        }
        if to == ContactState::OutOfRange {
            self.active.remove(&contact_id);
        } else {
            self.active.insert(contact_id, (to, x, y));
        }
        Ok(to)
    }

    /// Apply every contact of a touch frame in order. All or nothing: on error nothing is applied.
    ///
    /// # Errors
    /// The first [`ContactError`] of [`apply`](Self::apply).
    pub fn apply_touch_frame(&mut self, frame: &TouchFrame) -> Result<(), ContactError> {
        let mut next = self.clone();
        for c in &frame.contacts {
            next.apply(c.contact_id, c.contact_flags, c.x, c.y)?;
        }
        *self = next;
        Ok(())
    }

    /// Apply every contact of a pen frame in order, keyed by `deviceId`. All or nothing.
    ///
    /// # Errors
    /// The first [`ContactError`] of [`apply`](Self::apply).
    pub fn apply_pen_frame(&mut self, frame: &PenFrame) -> Result<(), ContactError> {
        let mut next = self.clone();
        for c in &frame.contacts {
            next.apply(c.device_id, c.contact_flags, c.x, c.y)?;
        }
        *self = next;
        Ok(())
    }
}

/// The optional contact rectangle of a touch contact, relative to the contact point (2.2.3.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactRect {
    /// `contactRectLeft`.
    pub left: i16,
    /// `contactRectTop`.
    pub top: i16,
    /// `contactRectRight`.
    pub right: i16,
    /// `contactRectBottom`.
    pub bottom: i16,
}

/// One `RDPINPUT_TOUCH_CONTACT` (2.2.3.3.1.1). `fieldsPresent` is derived from the `Option`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContact {
    /// `contactId`.
    pub contact_id: u8,
    /// `x`, relative to the virtual-desktop origin.
    pub x: i32,
    /// `y`, relative to the virtual-desktop origin.
    pub y: i32,
    /// `contactFlags`: one of the combinations [`is_valid_contact_flags`] accepts.
    pub contact_flags: u32,
    /// The contact rectangle, if `TOUCH_CONTACT_CONTACTRECT_PRESENT`.
    pub contact_rect: Option<ContactRect>,
    /// `orientation` in degrees, `0..=359`, if present.
    pub orientation: Option<u32>,
    /// `pressure`, `0..=1024`, if present.
    pub pressure: Option<u32>,
}

/// One `RDPINPUT_TOUCH_FRAME` (2.2.3.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchFrame {
    /// `frameOffset`: microseconds since the previous frame.
    pub frame_offset: u64,
    /// `contacts`; `contactCount` is its length.
    pub contacts: Vec<TouchContact>,
}

/// An `RDPINPUT_TOUCH_EVENT_PDU` body (2.2.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchEvent {
    /// `encodeTime`: milliseconds from the oldest frame's creation to encoding.
    pub encode_time: u32,
    /// `frames`, oldest first; `frameCount` is its length.
    pub frames: Vec<TouchFrame>,
}

/// One `RDPINPUT_PEN_CONTACT` (2.2.3.7.1.1). `fieldsPresent` is derived from the `Option`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenContact {
    /// `deviceId`; zero unless multi-pen injection was negotiated.
    pub device_id: u8,
    /// `x`, relative to the virtual-desktop origin.
    pub x: i32,
    /// `y`, relative to the virtual-desktop origin.
    pub y: i32,
    /// `contactFlags`: one of the combinations [`is_valid_contact_flags`] accepts.
    pub contact_flags: u32,
    /// `penFlags` (`PEN_FLAG_*`), if present. Unknown bits are kept.
    pub pen_flags: Option<u32>,
    /// `pressure`, `0..=1024`, if present.
    pub pressure: Option<u32>,
    /// `rotation` in degrees, `0..=359`, if present.
    pub rotation: Option<u16>,
    /// `tiltX` in degrees, `-90..=90`, if present.
    pub tilt_x: Option<i16>,
    /// `tiltY` in degrees, `-90..=90`, if present.
    pub tilt_y: Option<i16>,
}

/// One `RDPINPUT_PEN_FRAME` (2.2.3.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenFrame {
    /// `frameOffset`: microseconds since the previous frame.
    pub frame_offset: u64,
    /// `contacts`; `contactCount` is its length.
    pub contacts: Vec<PenContact>,
}

/// An `RDPINPUT_PEN_EVENT_PDU` body (2.2.3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenEvent {
    /// `encodeTime`: milliseconds from the oldest frame's creation to encoding.
    pub encode_time: u32,
    /// `frames`, oldest first; `frameCount` is its length.
    pub frames: Vec<PenFrame>,
}

/// An input channel PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// `RDPINPUT_SC_READY_PDU` (2.2.3.1), server to client.
    ScReady {
        /// `protocolVersion` (`RDPINPUT_PROTOCOL_*`; other values are kept).
        protocol_version: u32,
        /// `supportedFeatures`, present when the PDU is 14 bytes.
        supported_features: Option<u32>,
    },
    /// `RDPINPUT_CS_READY_PDU` (2.2.3.2), client to server.
    CsReady {
        /// `flags` (`CS_READY_FLAGS_*`; unknown bits are kept).
        flags: u32,
        /// `protocolVersion`.
        protocol_version: u32,
        /// `maxTouchContacts`.
        max_touch_contacts: u16,
    },
    /// `RDPINPUT_TOUCH_EVENT_PDU` (2.2.3.3), client to server.
    Touch(TouchEvent),
    /// `RDPINPUT_SUSPEND_INPUT_PDU` (2.2.3.4), server to client.
    SuspendInput,
    /// `RDPINPUT_RESUME_INPUT_PDU` (2.2.3.5), server to client.
    ResumeInput,
    /// `RDPINPUT_DISMISS_HOVERING_TOUCH_CONTACT_PDU` (2.2.3.6), client to server.
    DismissHoveringTouchContact {
        /// `contactId`.
        contact_id: u8,
    },
    /// `RDPINPUT_PEN_EVENT_PDU` (2.2.3.7), client to server.
    Pen(PenEvent),
}

impl Pdu {
    /// The `eventId` this PDU carries.
    #[must_use]
    pub fn event_id(&self) -> u16 {
        match self {
            Self::ScReady { .. } => EVENTID_SC_READY,
            Self::CsReady { .. } => EVENTID_CS_READY,
            Self::Touch(_) => EVENTID_TOUCH,
            Self::SuspendInput => EVENTID_SUSPEND_INPUT,
            Self::ResumeInput => EVENTID_RESUME_INPUT,
            Self::DismissHoveringTouchContact { .. } => EVENTID_DISMISS_HOVERING_TOUCH_CONTACT,
            Self::Pen(_) => EVENTID_PEN,
        }
    }

    /// Encode the PDU with its header.
    ///
    /// # Errors
    /// [`Error::TooLong`] for a value or count outside its variable-length field;
    /// [`Error::Invalid`] for a `contactFlags` combination, orientation, rotation, tilt or pressure the
    /// specification forbids.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        match self {
            Self::ScReady {
                protocol_version,
                supported_features,
            } => {
                body.extend_from_slice(&protocol_version.to_le_bytes());
                if let Some(f) = supported_features {
                    body.extend_from_slice(&f.to_le_bytes());
                }
            }
            Self::CsReady {
                flags,
                protocol_version,
                max_touch_contacts,
            } => {
                body.extend_from_slice(&flags.to_le_bytes());
                body.extend_from_slice(&protocol_version.to_le_bytes());
                body.extend_from_slice(&max_touch_contacts.to_le_bytes());
            }
            Self::Touch(t) => {
                write_four_byte_unsigned(&mut body, t.encode_time)?;
                write_count(&mut body, t.frames.len())?;
                for f in &t.frames {
                    write_count(&mut body, f.contacts.len())?;
                    write_eight_byte_unsigned(&mut body, f.frame_offset)?;
                    for c in &f.contacts {
                        encode_touch_contact(&mut body, c)?;
                    }
                }
            }
            Self::SuspendInput | Self::ResumeInput => {}
            Self::DismissHoveringTouchContact { contact_id } => body.push(*contact_id),
            Self::Pen(p) => {
                write_four_byte_unsigned(&mut body, p.encode_time)?;
                write_count(&mut body, p.frames.len())?;
                for f in &p.frames {
                    write_count(&mut body, f.contacts.len())?;
                    write_eight_byte_unsigned(&mut body, f.frame_offset)?;
                    for c in &f.contacts {
                        encode_pen_contact(&mut body, c)?;
                    }
                }
            }
        }
        let total = u32::try_from(HEADER_LEN + body.len()).map_err(|_| Error::TooLong("PDU"))?;
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&self.event_id().to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode one whole PDU (header included).
    ///
    /// # Errors
    /// [`Error::Truncated`] when the buffer is shorter than `pduLength` or ends inside a structure;
    /// [`Error::Invalid`] when `pduLength` disagrees with the buffer, bytes are left over, a count
    /// exceeds the data, or a field breaks a rule of the specification; [`Error::Unsupported`] for an
    /// `eventId` this module does not know.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let event_id = u16::from_le_bytes([data[0], data[1]]);
        let pdu_length = u32::from_le_bytes([data[2], data[3], data[4], data[5]]);
        let pdu_length = usize::try_from(pdu_length).map_err(|_| Error::Invalid("pduLength"))?;
        if pdu_length > data.len() {
            return Err(Error::Truncated);
        }
        if pdu_length != data.len() {
            return Err(Error::Invalid("pduLength"));
        }
        let body = &data[HEADER_LEN..];
        match event_id {
            EVENTID_SC_READY => {
                let mut c = Cursor::new(body);
                let protocol_version = c.u32()?;
                let supported_features = if c.remaining() == 0 {
                    None
                } else {
                    Some(c.u32()?)
                };
                c.finish()?;
                Ok(Self::ScReady {
                    protocol_version,
                    supported_features,
                })
            }
            EVENTID_CS_READY => {
                let mut c = Cursor::new(body);
                let flags = c.u32()?;
                let protocol_version = c.u32()?;
                let max_touch_contacts = c.u16()?;
                c.finish()?;
                Ok(Self::CsReady {
                    flags,
                    protocol_version,
                    max_touch_contacts,
                })
            }
            EVENTID_TOUCH => decode_touch_event(body).map(Self::Touch),
            EVENTID_SUSPEND_INPUT | EVENTID_RESUME_INPUT => {
                Cursor::new(body).finish()?;
                Ok(if event_id == EVENTID_SUSPEND_INPUT {
                    Self::SuspendInput
                } else {
                    Self::ResumeInput
                })
            }
            EVENTID_DISMISS_HOVERING_TOUCH_CONTACT => {
                let mut c = Cursor::new(body);
                let contact_id = c.u8()?;
                c.finish()?;
                Ok(Self::DismissHoveringTouchContact { contact_id })
            }
            EVENTID_PEN => decode_pen_event(body).map(Self::Pen),
            _ => Err(Error::Unsupported("input event id")),
        }
    }
}

/// Decode the body of a touch event PDU.
fn decode_touch_event(body: &[u8]) -> Result<TouchEvent, Error> {
    let mut c = Cursor::new(body);
    let encode_time = c.four_unsigned()?;
    let frame_count = c.count(MIN_FRAME_LEN)?;
    let mut frames = Vec::with_capacity(frame_count);
    for _ in 0..frame_count {
        let contact_count = c.count(MIN_CONTACT_LEN)?;
        let frame_offset = c.eight_unsigned()?;
        let mut contacts = Vec::with_capacity(contact_count);
        for _ in 0..contact_count {
            contacts.push(decode_touch_contact(&mut c)?);
        }
        frames.push(TouchFrame {
            frame_offset,
            contacts,
        });
    }
    c.finish()?;
    Ok(TouchEvent {
        encode_time,
        frames,
    })
}

/// Decode the body of a pen event PDU.
fn decode_pen_event(body: &[u8]) -> Result<PenEvent, Error> {
    let mut c = Cursor::new(body);
    let encode_time = c.four_unsigned()?;
    let frame_count = c.count(MIN_FRAME_LEN)?;
    let mut frames = Vec::with_capacity(frame_count);
    for _ in 0..frame_count {
        let contact_count = c.count(MIN_CONTACT_LEN)?;
        let frame_offset = c.eight_unsigned()?;
        let mut contacts = Vec::with_capacity(contact_count);
        for _ in 0..contact_count {
            contacts.push(decode_pen_contact(&mut c)?);
        }
        frames.push(PenFrame {
            frame_offset,
            contacts,
        });
    }
    c.finish()?;
    Ok(PenEvent {
        encode_time,
        frames,
    })
}

/// Write a frame or contact count as a `TWO_BYTE_UNSIGNED_INTEGER`.
fn write_count(out: &mut Vec<u8>, n: usize) -> Result<(), Error> {
    let n = u16::try_from(n).map_err(|_| Error::TooLong("count"))?;
    write_two_byte_unsigned(out, n)
}

fn check_flags(flags: u32) -> Result<(), Error> {
    if is_valid_contact_flags(flags) {
        Ok(())
    } else {
        Err(Error::Invalid("contactFlags combination"))
    }
}

fn check_max(value: u32, max: u32, what: &'static str) -> Result<(), Error> {
    if value > max {
        Err(Error::Invalid(what))
    } else {
        Ok(())
    }
}

fn check_tilt(value: i16, what: &'static str) -> Result<(), Error> {
    if (-MAX_TILT..=MAX_TILT).contains(&value) {
        Ok(())
    } else {
        Err(Error::Invalid(what))
    }
}

fn encode_touch_contact(out: &mut Vec<u8>, c: &TouchContact) -> Result<(), Error> {
    check_flags(c.contact_flags)?;
    if let Some(o) = c.orientation {
        check_max(o, MAX_DEGREES, "orientation")?;
    }
    if let Some(p) = c.pressure {
        check_max(p, MAX_PRESSURE, "pressure")?;
    }
    let mut present = 0u16;
    if c.contact_rect.is_some() {
        present |= TOUCH_CONTACT_CONTACTRECT_PRESENT;
    }
    if c.orientation.is_some() {
        present |= TOUCH_CONTACT_ORIENTATION_PRESENT;
    }
    if c.pressure.is_some() {
        present |= TOUCH_CONTACT_PRESSURE_PRESENT;
    }
    out.push(c.contact_id);
    write_two_byte_unsigned(out, present)?;
    write_four_byte_signed(out, c.x)?;
    write_four_byte_signed(out, c.y)?;
    write_four_byte_unsigned(out, c.contact_flags)?;
    if let Some(r) = c.contact_rect {
        write_two_byte_signed(out, r.left)?;
        write_two_byte_signed(out, r.top)?;
        write_two_byte_signed(out, r.right)?;
        write_two_byte_signed(out, r.bottom)?;
    }
    if let Some(o) = c.orientation {
        write_four_byte_unsigned(out, o)?;
    }
    if let Some(p) = c.pressure {
        write_four_byte_unsigned(out, p)?;
    }
    Ok(())
}

fn decode_touch_contact(c: &mut Cursor<'_>) -> Result<TouchContact, Error> {
    let contact_id = c.u8()?;
    let present = c.two_unsigned()?;
    if present & !TOUCH_CONTACT_KNOWN != 0 {
        return Err(Error::Invalid("touch contact fieldsPresent"));
    }
    let x = c.four_signed()?;
    let y = c.four_signed()?;
    let contact_flags = c.four_unsigned()?;
    check_flags(contact_flags)?;
    let contact_rect = if present & TOUCH_CONTACT_CONTACTRECT_PRESENT != 0 {
        Some(ContactRect {
            left: c.two_signed()?,
            top: c.two_signed()?,
            right: c.two_signed()?,
            bottom: c.two_signed()?,
        })
    } else {
        None
    };
    let orientation = if present & TOUCH_CONTACT_ORIENTATION_PRESENT != 0 {
        let o = c.four_unsigned()?;
        check_max(o, MAX_DEGREES, "orientation")?;
        Some(o)
    } else {
        None
    };
    let pressure = if present & TOUCH_CONTACT_PRESSURE_PRESENT != 0 {
        let p = c.four_unsigned()?;
        check_max(p, MAX_PRESSURE, "pressure")?;
        Some(p)
    } else {
        None
    };
    Ok(TouchContact {
        contact_id,
        x,
        y,
        contact_flags,
        contact_rect,
        orientation,
        pressure,
    })
}

fn encode_pen_contact(out: &mut Vec<u8>, c: &PenContact) -> Result<(), Error> {
    check_flags(c.contact_flags)?;
    if let Some(p) = c.pressure {
        check_max(p, MAX_PRESSURE, "pressure")?;
    }
    if let Some(r) = c.rotation {
        check_max(u32::from(r), MAX_DEGREES, "rotation")?;
    }
    if let Some(t) = c.tilt_x {
        check_tilt(t, "tiltX")?;
    }
    if let Some(t) = c.tilt_y {
        check_tilt(t, "tiltY")?;
    }
    let mut present = 0u16;
    for (set, bit) in [
        (c.pen_flags.is_some(), PEN_CONTACT_PENFLAGS_PRESENT),
        (c.pressure.is_some(), PEN_CONTACT_PRESSURE_PRESENT),
        (c.rotation.is_some(), PEN_CONTACT_ROTATION_PRESENT),
        (c.tilt_x.is_some(), PEN_CONTACT_TILTX_PRESENT),
        (c.tilt_y.is_some(), PEN_CONTACT_TILTY_PRESENT),
    ] {
        if set {
            present |= bit;
        }
    }
    out.push(c.device_id);
    write_two_byte_unsigned(out, present)?;
    write_four_byte_signed(out, c.x)?;
    write_four_byte_signed(out, c.y)?;
    write_four_byte_unsigned(out, c.contact_flags)?;
    if let Some(f) = c.pen_flags {
        write_four_byte_unsigned(out, f)?;
    }
    if let Some(p) = c.pressure {
        write_four_byte_unsigned(out, p)?;
    }
    if let Some(r) = c.rotation {
        write_two_byte_unsigned(out, r)?;
    }
    if let Some(t) = c.tilt_x {
        write_two_byte_signed(out, t)?;
    }
    if let Some(t) = c.tilt_y {
        write_two_byte_signed(out, t)?;
    }
    Ok(())
}

fn decode_pen_contact(c: &mut Cursor<'_>) -> Result<PenContact, Error> {
    let device_id = c.u8()?;
    let present = c.two_unsigned()?;
    if present & !PEN_CONTACT_KNOWN != 0 {
        return Err(Error::Invalid("pen contact fieldsPresent"));
    }
    let x = c.four_signed()?;
    let y = c.four_signed()?;
    let contact_flags = c.four_unsigned()?;
    check_flags(contact_flags)?;
    let pen_flags = if present & PEN_CONTACT_PENFLAGS_PRESENT != 0 {
        Some(c.four_unsigned()?)
    } else {
        None
    };
    let pressure = if present & PEN_CONTACT_PRESSURE_PRESENT != 0 {
        let p = c.four_unsigned()?;
        check_max(p, MAX_PRESSURE, "pressure")?;
        Some(p)
    } else {
        None
    };
    let rotation = if present & PEN_CONTACT_ROTATION_PRESENT != 0 {
        let r = c.two_unsigned()?;
        check_max(u32::from(r), MAX_DEGREES, "rotation")?;
        Some(r)
    } else {
        None
    };
    let tilt_x = if present & PEN_CONTACT_TILTX_PRESENT != 0 {
        let t = c.two_signed()?;
        check_tilt(t, "tiltX")?;
        Some(t)
    } else {
        None
    };
    let tilt_y = if present & PEN_CONTACT_TILTY_PRESENT != 0 {
        let t = c.two_signed()?;
        check_tilt(t, "tiltY")?;
        Some(t)
    } else {
        None
    };
    Ok(PenContact {
        device_id,
        x,
        y,
        contact_flags,
        pen_flags,
        pressure,
        rotation,
        tilt_x,
        tilt_y,
    })
}

/// A read position in a PDU body.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let s = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or(Error::Truncated)?;
        self.pos += n;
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

    fn two_unsigned(&mut self) -> Result<u16, Error> {
        let (v, n) = read_two_byte_unsigned(self.rest())?;
        self.pos += n;
        Ok(v)
    }

    fn two_signed(&mut self) -> Result<i16, Error> {
        let (v, n) = read_two_byte_signed(self.rest())?;
        self.pos += n;
        Ok(v)
    }

    fn four_unsigned(&mut self) -> Result<u32, Error> {
        let (v, n) = read_four_byte_unsigned(self.rest())?;
        self.pos += n;
        Ok(v)
    }

    fn four_signed(&mut self) -> Result<i32, Error> {
        let (v, n) = read_four_byte_signed(self.rest())?;
        self.pos += n;
        Ok(v)
    }

    fn eight_unsigned(&mut self) -> Result<u64, Error> {
        let (v, n) = read_eight_byte_unsigned(self.rest())?;
        self.pos += n;
        Ok(v)
    }

    /// Read a count and refuse it when `count * min_item` bytes cannot remain, so the caller never
    /// allocates for a count the data cannot back.
    fn count(&mut self, min_item: usize) -> Result<usize, Error> {
        let n = usize::from(self.two_unsigned()?);
        if n.saturating_mul(min_item) > self.remaining() {
            return Err(Error::Invalid("count exceeds data"));
        }
        Ok(n)
    }

    /// Fail when bytes remain after the last field.
    fn finish(&self) -> Result<(), Error> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Invalid("trailing bytes"))
        }
    }
}
