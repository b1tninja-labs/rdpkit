//! Client input events: the slow-path event list of the Client Input Event PDU Data and the
//! fast-path input events (MS-RDPBCGR 2.2.8.1.1.3.1 with its subsections, 2.2.8.1.2.2 with its
//! subsections).
//!
//! All multi-byte fields are little-endian (MS-RDPBCGR 2.2). The surrounding share control / share
//! data headers, the security header and the fast-path PDU header (`fpInputHeader`, lengths, FIPS
//! information, signature, `numEvents`) are not handled here: the caller passes the event list and,
//! for fast-path, the event count it took from that header. Relative mouse, unused and `QoE`
//! timestamp events are not decoded. See `docs/notes/input.md`.

use alloc::vec::Vec;

use crate::Error;

/// `KBDFLAGS_EXTENDED` (2.2.8.1.1.3.1.1.1): extended scancode.
pub const KBDFLAGS_EXTENDED: u16 = 0x0100;
/// `KBDFLAGS_EXTENDED1` (2.2.8.1.1.3.1.1.1): the PAUSE key sequence.
pub const KBDFLAGS_EXTENDED1: u16 = 0x0200;
/// `KBDFLAGS_DOWN` (2.2.8.1.1.3.1.1.1): the key was down prior to this event.
pub const KBDFLAGS_DOWN: u16 = 0x4000;
/// `KBDFLAGS_RELEASE` (2.2.8.1.1.3.1.1.1, 2.2.8.1.1.3.1.1.2): key release.
pub const KBDFLAGS_RELEASE: u16 = 0x8000;

/// `PTRFLAGS_HWHEEL` (2.2.8.1.1.3.1.1.3): horizontal wheel rotation.
pub const PTRFLAGS_HWHEEL: u16 = 0x0400;
/// `PTRFLAGS_WHEEL` (2.2.8.1.1.3.1.1.3): vertical wheel rotation.
pub const PTRFLAGS_WHEEL: u16 = 0x0200;
/// `PTRFLAGS_WHEEL_NEGATIVE` (2.2.8.1.1.3.1.1.3): the rotation value is negative.
pub const PTRFLAGS_WHEEL_NEGATIVE: u16 = 0x0100;
/// `WheelRotationMask` (2.2.8.1.1.3.1.1.3): the rotation units bit field.
pub const WHEEL_ROTATION_MASK: u16 = 0x01FF;
/// `PTRFLAGS_MOVE` (2.2.8.1.1.3.1.1.3): position update.
pub const PTRFLAGS_MOVE: u16 = 0x0800;
/// `PTRFLAGS_DOWN` (2.2.8.1.1.3.1.1.3): button press.
pub const PTRFLAGS_DOWN: u16 = 0x8000;
/// `PTRFLAGS_BUTTON1` (2.2.8.1.1.3.1.1.3): left button.
pub const PTRFLAGS_BUTTON1: u16 = 0x1000;
/// `PTRFLAGS_BUTTON2` (2.2.8.1.1.3.1.1.3): right button.
pub const PTRFLAGS_BUTTON2: u16 = 0x2000;
/// `PTRFLAGS_BUTTON3` (2.2.8.1.1.3.1.1.3): middle button or wheel.
pub const PTRFLAGS_BUTTON3: u16 = 0x4000;

/// `PTRXFLAGS_DOWN` (2.2.8.1.1.3.1.1.4): extended button press.
pub const PTRXFLAGS_DOWN: u16 = 0x8000;
/// `PTRXFLAGS_BUTTON1` (2.2.8.1.1.3.1.1.4): extended button 1 (button 4).
pub const PTRXFLAGS_BUTTON1: u16 = 0x0001;
/// `PTRXFLAGS_BUTTON2` (2.2.8.1.1.3.1.1.4): extended button 2 (button 5).
pub const PTRXFLAGS_BUTTON2: u16 = 0x0002;

/// `TS_SYNC_SCROLL_LOCK` (2.2.8.1.1.3.1.1.5).
pub const TS_SYNC_SCROLL_LOCK: u32 = 0x0000_0001;
/// `TS_SYNC_NUM_LOCK` (2.2.8.1.1.3.1.1.5).
pub const TS_SYNC_NUM_LOCK: u32 = 0x0000_0002;
/// `TS_SYNC_CAPS_LOCK` (2.2.8.1.1.3.1.1.5).
pub const TS_SYNC_CAPS_LOCK: u32 = 0x0000_0004;
/// `TS_SYNC_KANA_LOCK` (2.2.8.1.1.3.1.1.5).
pub const TS_SYNC_KANA_LOCK: u32 = 0x0000_0008;

/// `FASTPATH_INPUT_KBDFLAGS_RELEASE` (2.2.8.1.2.2.1, 2.2.8.1.2.2.2), a 5-bit event flag.
pub const FASTPATH_INPUT_KBDFLAGS_RELEASE: u8 = 0x01;
/// `FASTPATH_INPUT_KBDFLAGS_EXTENDED` (2.2.8.1.2.2.1), a 5-bit event flag.
pub const FASTPATH_INPUT_KBDFLAGS_EXTENDED: u8 = 0x02;
/// `FASTPATH_INPUT_KBDFLAGS_EXTENDED1` (2.2.8.1.2.2.1), a 5-bit event flag.
pub const FASTPATH_INPUT_KBDFLAGS_EXTENDED1: u8 = 0x04;
/// `FASTPATH_INPUT_SYNC_SCROLL_LOCK` (2.2.8.1.2.2.5), a 5-bit event flag.
pub const FASTPATH_INPUT_SYNC_SCROLL_LOCK: u8 = 0x01;
/// `FASTPATH_INPUT_SYNC_NUM_LOCK` (2.2.8.1.2.2.5), a 5-bit event flag.
pub const FASTPATH_INPUT_SYNC_NUM_LOCK: u8 = 0x02;
/// `FASTPATH_INPUT_SYNC_CAPS_LOCK` (2.2.8.1.2.2.5), a 5-bit event flag.
pub const FASTPATH_INPUT_SYNC_CAPS_LOCK: u8 = 0x04;
/// `FASTPATH_INPUT_SYNC_KANA_LOCK` (2.2.8.1.2.2.5), a 5-bit event flag.
pub const FASTPATH_INPUT_SYNC_KANA_LOCK: u8 = 0x08;

// Slow-path messageType values (2.2.8.1.1.3.1.1).
const INPUT_EVENT_SYNC: u16 = 0x0000;
const INPUT_EVENT_UNUSED: u16 = 0x0002;
const INPUT_EVENT_SCANCODE: u16 = 0x0004;
const INPUT_EVENT_UNICODE: u16 = 0x0005;
const INPUT_EVENT_MOUSE: u16 = 0x8001;
const INPUT_EVENT_MOUSEX: u16 = 0x8002;
const INPUT_EVENT_MOUSEREL: u16 = 0x8004;

// Fast-path eventCode values (2.2.8.1.2.2).
const FP_SCANCODE: u8 = 0x0;
const FP_MOUSE: u8 = 0x1;
const FP_MOUSEX: u8 = 0x2;
const FP_SYNC: u8 = 0x3;
const FP_UNICODE: u8 = 0x4;
const FP_MOUSEREL: u8 = 0x5;
const FP_QOE_TIMESTAMP: u8 = 0x6;

/// Mask of the 5-bit `eventFlags` field.
const FP_FLAGS_MASK: u8 = 0x1F;

/// Octets of one slow-path event: `eventTime` (4), `messageType` (2), event data (6).
const SLOW_EVENT_LEN: usize = 12;
/// Octets before the events in the Client Input Event PDU Data, after the share data header:
/// `numEvents` and `pad2Octets`.
const SLOW_LIST_HEADER_LEN: usize = 4;

/// A keyboard scancode event (`TS_KEYBOARD_EVENT`, 2.2.8.1.1.3.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyboardEvent {
    /// `keyboardFlags`: `KBDFLAGS_*`.
    pub flags: u16,
    /// `keyCode`: the scancode.
    pub key_code: u16,
}

/// A Unicode keyboard event (`TS_UNICODE_KEYBOARD_EVENT`, 2.2.8.1.1.3.1.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicodeKeyboardEvent {
    /// `keyboardFlags`: only `KBDFLAGS_RELEASE` is defined.
    pub flags: u16,
    /// `unicodeCode`.
    pub unicode_code: u16,
}

/// A mouse event (`TS_POINTER_EVENT`, 2.2.8.1.1.3.1.1.3) or, with `PTRXFLAGS_*` in `flags`, an
/// extended mouse event (`TS_POINTERX_EVENT`, 2.2.8.1.1.3.1.1.4); both share one layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerEvent {
    /// `pointerFlags`.
    pub flags: u16,
    /// `xPos`.
    pub x: u16,
    /// `yPos`.
    pub y: u16,
}

/// The data of one slow-path input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    /// `INPUT_EVENT_SYNC`: `TS_SYNC_EVENT` with its `toggleFlags` (2.2.8.1.1.3.1.1.5).
    Sync(u32),
    /// `INPUT_EVENT_SCANCODE`.
    Scancode(KeyboardEvent),
    /// `INPUT_EVENT_UNICODE`.
    Unicode(UnicodeKeyboardEvent),
    /// `INPUT_EVENT_MOUSE`.
    Mouse(PointerEvent),
    /// `INPUT_EVENT_MOUSEX`.
    MouseX(PointerEvent),
}

/// A slow-path input event with its time stamp (`TS_INPUT_EVENT`, 2.2.8.1.1.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowPathEvent {
    /// `eventTime`; the server ignores it.
    pub event_time: u32,
    /// The event.
    pub event: InputEvent,
}

impl SlowPathEvent {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.event_time.to_le_bytes());
        match self.event {
            InputEvent::Sync(toggle) => {
                out.extend_from_slice(&INPUT_EVENT_SYNC.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&toggle.to_le_bytes());
            }
            InputEvent::Scancode(k) => {
                out.extend_from_slice(&INPUT_EVENT_SCANCODE.to_le_bytes());
                out.extend_from_slice(&k.flags.to_le_bytes());
                out.extend_from_slice(&k.key_code.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            InputEvent::Unicode(k) => {
                out.extend_from_slice(&INPUT_EVENT_UNICODE.to_le_bytes());
                out.extend_from_slice(&k.flags.to_le_bytes());
                out.extend_from_slice(&k.unicode_code.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            InputEvent::Mouse(p) | InputEvent::MouseX(p) => {
                let code = if matches!(self.event, InputEvent::Mouse(_)) {
                    INPUT_EVENT_MOUSE
                } else {
                    INPUT_EVENT_MOUSEX
                };
                out.extend_from_slice(&code.to_le_bytes());
                out.extend_from_slice(&p.flags.to_le_bytes());
                out.extend_from_slice(&p.x.to_le_bytes());
                out.extend_from_slice(&p.y.to_le_bytes());
            }
        }
    }

    fn decode(chunk: &[u8; SLOW_EVENT_LEN]) -> Result<Self, Error> {
        let u16_at = |i: usize| u16::from_le_bytes([chunk[i], chunk[i + 1]]);
        let event_time = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let event = match u16_at(4) {
            INPUT_EVENT_SYNC => InputEvent::Sync(u32::from_le_bytes([
                chunk[8], chunk[9], chunk[10], chunk[11],
            ])),
            INPUT_EVENT_SCANCODE => InputEvent::Scancode(KeyboardEvent {
                flags: u16_at(6),
                key_code: u16_at(8),
            }),
            INPUT_EVENT_UNICODE => InputEvent::Unicode(UnicodeKeyboardEvent {
                flags: u16_at(6),
                unicode_code: u16_at(8),
            }),
            code @ (INPUT_EVENT_MOUSE | INPUT_EVENT_MOUSEX) => {
                let p = PointerEvent {
                    flags: u16_at(6),
                    x: u16_at(8),
                    y: u16_at(10),
                };
                if code == INPUT_EVENT_MOUSE {
                    InputEvent::Mouse(p)
                } else {
                    InputEvent::MouseX(p)
                }
            }
            INPUT_EVENT_UNUSED => return Err(Error::Unsupported("unused input event")),
            INPUT_EVENT_MOUSEREL => return Err(Error::Unsupported("relative mouse event")),
            _ => return Err(Error::Invalid("input event type")),
        };
        Ok(Self { event_time, event })
    }
}

/// The Client Input Event PDU Data after the share data header (`TS_INPUT_PDU_DATA`,
/// 2.2.8.1.1.3.1): `numEvents`, `pad2Octets` and the event array.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InputPduData {
    /// The slow-path input events.
    pub events: Vec<SlowPathEvent>,
}

impl InputPduData {
    /// Encode `numEvents`, the padding and the events.
    ///
    /// # Errors
    /// [`Error::TooLong`] if there are more than 65535 events.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let n = u16::try_from(self.events.len()).map_err(|_| Error::TooLong("input events"))?;
        let mut out = Vec::with_capacity(SLOW_LIST_HEADER_LEN + SLOW_EVENT_LEN * self.events.len());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        for e in &self.events {
            e.encode_into(&mut out);
        }
        Ok(out)
    }

    /// Decode the data that follows the share data header; the buffer must hold exactly
    /// `numEvents` events.
    ///
    /// # Errors
    /// [`Error::Truncated`] if the buffer is shorter than the header and the events it announces;
    /// [`Error::Invalid`] for trailing octets or an unknown event type; [`Error::Unsupported`]
    /// for the unused and relative mouse event types, which are not decoded.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let [n0, n1, _, _, body @ ..] = buf else {
            return Err(Error::Truncated);
        };
        let n = usize::from(u16::from_le_bytes([*n0, *n1]));
        let need = n * SLOW_EVENT_LEN;
        if body.len() < need {
            return Err(Error::Truncated);
        }
        if body.len() > need {
            return Err(Error::Invalid("input event list length"));
        }
        let events = body
            .chunks_exact(SLOW_EVENT_LEN)
            .map(|c| {
                let chunk: &[u8; SLOW_EVENT_LEN] = c.try_into().map_err(|_| Error::Truncated)?;
                SlowPathEvent::decode(chunk)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { events })
    }
}

/// One fast-path input event (`TS_FP_INPUT_EVENT`, 2.2.8.1.2.2). The `eventFlags` of the header
/// byte are 5 bits; values above `0x1F` are rejected on encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathEvent {
    /// `TS_FP_KEYBOARD_EVENT`: `FASTPATH_INPUT_KBDFLAGS_*` flags and the scancode.
    Scancode {
        /// The 5-bit event flags.
        flags: u8,
        /// `keyCode`.
        key_code: u8,
    },
    /// `TS_FP_UNICODE_KEYBOARD_EVENT`.
    Unicode {
        /// The 5-bit event flags (`FASTPATH_INPUT_KBDFLAGS_RELEASE`).
        flags: u8,
        /// `unicodeCode`.
        unicode_code: u16,
    },
    /// `TS_FP_POINTER_EVENT`; the header flags are zero.
    Mouse(PointerEvent),
    /// `TS_FP_POINTERX_EVENT`; the header flags are zero.
    MouseX(PointerEvent),
    /// `TS_FP_SYNC_EVENT`: the toggle keys, as `FASTPATH_INPUT_SYNC_*` in the 5-bit flags.
    Sync {
        /// The 5-bit event flags.
        toggle_flags: u8,
    },
}

impl FastPathEvent {
    fn header(code: u8, flags: u8) -> Result<u8, Error> {
        if flags > FP_FLAGS_MASK {
            return Err(Error::Invalid("fast-path event flags"));
        }
        Ok((code << 5) | flags)
    }

    /// Append the encoded event to `out`.
    ///
    /// # Errors
    /// [`Error::Invalid`] if a flags value does not fit in five bits.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match *self {
            Self::Scancode { flags, key_code } => {
                out.push(Self::header(FP_SCANCODE, flags)?);
                out.push(key_code);
            }
            Self::Unicode {
                flags,
                unicode_code,
            } => {
                out.push(Self::header(FP_UNICODE, flags)?);
                out.extend_from_slice(&unicode_code.to_le_bytes());
            }
            Self::Mouse(p) | Self::MouseX(p) => {
                let code = if matches!(self, Self::Mouse(_)) {
                    FP_MOUSE
                } else {
                    FP_MOUSEX
                };
                out.push(Self::header(code, 0)?);
                out.extend_from_slice(&p.flags.to_le_bytes());
                out.extend_from_slice(&p.x.to_le_bytes());
                out.extend_from_slice(&p.y.to_le_bytes());
            }
            Self::Sync { toggle_flags } => out.push(Self::header(FP_SYNC, toggle_flags)?),
        }
        Ok(())
    }

    /// Decode one event from the start of `buf`, returning it and the octets consumed.
    ///
    /// # Errors
    /// [`Error::Truncated`] if the event is cut short; [`Error::Invalid`] for an unknown event
    /// code or nonzero header flags on a mouse event; [`Error::Unsupported`] for the relative
    /// mouse and `QoE` timestamp codes, which are not decoded.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let (&header, rest) = buf.split_first().ok_or(Error::Truncated)?;
        let flags = header & FP_FLAGS_MASK;
        let pointer = |rest: &[u8]| -> Result<PointerEvent, Error> {
            let [f0, f1, x0, x1, y0, y1, ..] = *rest else {
                return Err(Error::Truncated);
            };
            if flags != 0 {
                return Err(Error::Invalid("fast-path mouse event flags"));
            }
            Ok(PointerEvent {
                flags: u16::from_le_bytes([f0, f1]),
                x: u16::from_le_bytes([x0, x1]),
                y: u16::from_le_bytes([y0, y1]),
            })
        };
        match header >> 5 {
            FP_SCANCODE => {
                let &key_code = rest.first().ok_or(Error::Truncated)?;
                Ok((Self::Scancode { flags, key_code }, 2))
            }
            FP_UNICODE => {
                let [u0, u1, ..] = *rest else {
                    return Err(Error::Truncated);
                };
                let unicode_code = u16::from_le_bytes([u0, u1]);
                Ok((
                    Self::Unicode {
                        flags,
                        unicode_code,
                    },
                    3,
                ))
            }
            FP_MOUSE => Ok((Self::Mouse(pointer(rest)?), 7)),
            FP_MOUSEX => Ok((Self::MouseX(pointer(rest)?), 7)),
            FP_SYNC => Ok((
                Self::Sync {
                    toggle_flags: flags,
                },
                1,
            )),
            FP_MOUSEREL => Err(Error::Unsupported("fast-path relative mouse event")),
            FP_QOE_TIMESTAMP => Err(Error::Unsupported("fast-path QoE timestamp event")),
            _ => Err(Error::Invalid("fast-path event code")),
        }
    }
}

/// Encode a fast-path event array (the `fpInputEvents` field, 2.2.8.1.2).
///
/// # Errors
/// [`Error::Invalid`] if an event's flags do not fit in five bits.
pub fn encode_fast_path_events(events: &[FastPathEvent]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for e in events {
        e.encode_into(&mut out)?;
    }
    Ok(out)
}

/// Decode a fast-path event array of `count` events (taken from the `numEvents` bit field or
/// field of the PDU header). The buffer must hold exactly those events.
///
/// # Errors
/// As [`FastPathEvent::decode`]; also [`Error::Invalid`] if octets remain after `count` events.
pub fn decode_fast_path_events(buf: &[u8], count: usize) -> Result<Vec<FastPathEvent>, Error> {
    let mut events = Vec::with_capacity(count.min(buf.len()));
    let mut rest = buf;
    for _ in 0..count {
        let (e, used) = FastPathEvent::decode(rest)?;
        events.push(e);
        rest = &rest[used..];
    }
    if !rest.is_empty() {
        return Err(Error::Invalid("fast-path event list length"));
    }
    Ok(events)
}
