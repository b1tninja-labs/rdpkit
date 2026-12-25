//! What the page says the person did, and the RDP input events that say the same to the server.
//!
//! The page posts one command per line ([`parse`]):
//!
//! | Line | Meaning |
//! | --- | --- |
//! | `k d\|u CODE` | a key down or up, `CODE` being the browser's `KeyboardEvent.code` |
//! | `m X Y` | the pointer is at `X, Y` of the desktop |
//! | `b d\|u N X Y` | button `N` down or up (`MouseEvent.button`: 0 left, 1 middle, 2 right, 3 back, 4 forward) |
//! | `w v\|h UNITS X Y` | wheel rotation; positive is away from the person, or right; 120 is one notch |
//! | `s FLAGS` | the toggle keys: 1 scroll lock, 2 num lock, 4 caps lock |
//! | `r` | release everything held (the page lost the focus) |
//! | `cad` | Ctrl+Alt+Del |
//!
//! [`State::apply`] turns a command into fast-path events (the driver converts them with [`slow`] when the server does
//! not take fast-path input), and remembers what is held so that it can be released.
//!
//! Flag values and the PAUSE sequence are MS-RDPBCGR 2.2.8.1.1.3.1.1.1, .3, .4, .5 and 2.2.8.1.2.2.1; a synchronize
//! event resets the server's keys to all up (.5). The scancode of each key is **not** in that document: the table is the
//! PC set 1 numbering as the author knows it (`docs/unverified.md`).

use rdpkit::caps::{INPUT_FLAG_MOUSE_HWHEEL, INPUT_FLAG_MOUSEX};
use rdpkit::input::{
    FASTPATH_INPUT_KBDFLAGS_EXTENDED, FASTPATH_INPUT_KBDFLAGS_EXTENDED1,
    FASTPATH_INPUT_KBDFLAGS_RELEASE, FastPathEvent, InputEvent, KBDFLAGS_EXTENDED,
    KBDFLAGS_EXTENDED1, KBDFLAGS_RELEASE, KeyboardEvent, PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2,
    PTRFLAGS_BUTTON3, PTRFLAGS_DOWN, PTRFLAGS_MOVE, PTRXFLAGS_BUTTON1, PTRXFLAGS_BUTTON2,
    PTRXFLAGS_DOWN, PointerEvent, UnicodeKeyboardEvent,
};

/// The most command lines in one request.
pub const MAX_LINES: usize = 512;

/// A key as the wire names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// A scancode, extended or not.
    Scan {
        /// The scancode.
        code: u8,
        /// The extended (`E0`) form.
        extended: bool,
    },
    /// The PAUSE key, which is a sequence of its own.
    Pause,
}

/// One thing the person did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// A key.
    Key {
        /// Which.
        key: Key,
        /// Down or up.
        down: bool,
    },
    /// Pointer motion.
    Move(u16, u16),
    /// A button.
    Button {
        /// `MouseEvent.button`, 0 to 4.
        button: u8,
        /// Down or up.
        down: bool,
        /// Position.
        at: (u16, u16),
    },
    /// Wheel rotation.
    Wheel {
        /// Horizontal.
        horizontal: bool,
        /// Rotation units.
        units: i16,
        /// Position.
        at: (u16, u16),
    },
    /// Toggle keys.
    Sync(u8),
    /// Release what is held.
    ReleaseAll,
    /// Ctrl+Alt+Del.
    CtrlAltDel,
}

/// The scancode of a `KeyboardEvent.code`, or `None` for a key this viewer does not send.
#[must_use]
#[allow(clippy::too_many_lines)] // a table
pub fn key_of(code: &str) -> Option<Key> {
    let plain = |code| {
        Some(Key::Scan {
            code,
            extended: false,
        })
    };
    let extended = |code| {
        Some(Key::Scan {
            code,
            extended: true,
        })
    };
    match code {
        "Escape" => plain(0x01),
        "Digit1" => plain(0x02),
        "Digit2" => plain(0x03),
        "Digit3" => plain(0x04),
        "Digit4" => plain(0x05),
        "Digit5" => plain(0x06),
        "Digit6" => plain(0x07),
        "Digit7" => plain(0x08),
        "Digit8" => plain(0x09),
        "Digit9" => plain(0x0A),
        "Digit0" => plain(0x0B),
        "Minus" => plain(0x0C),
        "Equal" => plain(0x0D),
        "Backspace" => plain(0x0E),
        "Tab" => plain(0x0F),
        "KeyQ" => plain(0x10),
        "KeyW" => plain(0x11),
        "KeyE" => plain(0x12),
        "KeyR" => plain(0x13),
        "KeyT" => plain(0x14),
        "KeyY" => plain(0x15),
        "KeyU" => plain(0x16),
        "KeyI" => plain(0x17),
        "KeyO" => plain(0x18),
        "KeyP" => plain(0x19),
        "BracketLeft" => plain(0x1A),
        "BracketRight" => plain(0x1B),
        "Enter" => plain(0x1C),
        "ControlLeft" => plain(0x1D),
        "KeyA" => plain(0x1E),
        "KeyS" => plain(0x1F),
        "KeyD" => plain(0x20),
        "KeyF" => plain(0x21),
        "KeyG" => plain(0x22),
        "KeyH" => plain(0x23),
        "KeyJ" => plain(0x24),
        "KeyK" => plain(0x25),
        "KeyL" => plain(0x26),
        "Semicolon" => plain(0x27),
        "Quote" => plain(0x28),
        "Backquote" => plain(0x29),
        "ShiftLeft" => plain(0x2A),
        "Backslash" => plain(0x2B),
        "KeyZ" => plain(0x2C),
        "KeyX" => plain(0x2D),
        "KeyC" => plain(0x2E),
        "KeyV" => plain(0x2F),
        "KeyB" => plain(0x30),
        "KeyN" => plain(0x31),
        "KeyM" => plain(0x32),
        "Comma" => plain(0x33),
        "Period" => plain(0x34),
        "Slash" => plain(0x35),
        "ShiftRight" => plain(0x36),
        "NumpadMultiply" => plain(0x37),
        "AltLeft" => plain(0x38),
        "Space" => plain(0x39),
        "CapsLock" => plain(0x3A),
        "F1" => plain(0x3B),
        "F2" => plain(0x3C),
        "F3" => plain(0x3D),
        "F4" => plain(0x3E),
        "F5" => plain(0x3F),
        "F6" => plain(0x40),
        "F7" => plain(0x41),
        "F8" => plain(0x42),
        "F9" => plain(0x43),
        "F10" => plain(0x44),
        "NumLock" => plain(0x45),
        "ScrollLock" => plain(0x46),
        "Numpad7" => plain(0x47),
        "Numpad8" => plain(0x48),
        "Numpad9" => plain(0x49),
        "NumpadSubtract" => plain(0x4A),
        "Numpad4" => plain(0x4B),
        "Numpad5" => plain(0x4C),
        "Numpad6" => plain(0x4D),
        "NumpadAdd" => plain(0x4E),
        "Numpad1" => plain(0x4F),
        "Numpad2" => plain(0x50),
        "Numpad3" => plain(0x51),
        "Numpad0" => plain(0x52),
        "NumpadDecimal" => plain(0x53),
        "IntlBackslash" => plain(0x56),
        "F11" => plain(0x57),
        "F12" => plain(0x58),
        "IntlRo" => plain(0x73),
        "IntlYen" => plain(0x7D),
        "NumpadEnter" => extended(0x1C),
        "ControlRight" => extended(0x1D),
        "NumpadDivide" => extended(0x35),
        "PrintScreen" => extended(0x37),
        "AltRight" => extended(0x38),
        "Home" => extended(0x47),
        "ArrowUp" => extended(0x48),
        "PageUp" => extended(0x49),
        "ArrowLeft" => extended(0x4B),
        "ArrowRight" => extended(0x4D),
        "End" => extended(0x4F),
        "ArrowDown" => extended(0x50),
        "PageDown" => extended(0x51),
        "Insert" => extended(0x52),
        "Delete" => extended(0x53),
        "MetaLeft" | "OSLeft" => extended(0x5B),
        "MetaRight" | "OSRight" => extended(0x5C),
        "ContextMenu" => extended(0x5D),
        "Pause" => Some(Key::Pause),
        _ => None,
    }
}

fn down_up(s: &str) -> Option<bool> {
    match s {
        "d" => Some(true),
        "u" => Some(false),
        _ => None,
    }
}

fn point(x: &str, y: &str) -> Option<(u16, u16)> {
    Some((x.parse().ok()?, y.parse().ok()?))
}

/// One line. `Ok(None)` is a well formed line for a key this viewer does not send.
#[allow(clippy::many_single_char_names)] // the fields of a line
fn line(text: &str) -> Result<Option<Command>, &'static str> {
    const BAD: &str = "bad input line";
    let f: Vec<&str> = text.split(' ').collect();
    Ok(Some(match f.as_slice() {
        ["k", d, code] => {
            let down = down_up(d).ok_or(BAD)?;
            return Ok(key_of(code).map(|key| Command::Key { key, down }));
        }
        ["m", x, y] => {
            let (x, y) = point(x, y).ok_or(BAD)?;
            Command::Move(x, y)
        }
        ["b", d, n, x, y] => Command::Button {
            button: n.parse().ok().filter(|n| *n <= 4).ok_or(BAD)?,
            down: down_up(d).ok_or(BAD)?,
            at: point(x, y).ok_or(BAD)?,
        },
        ["w", axis, units, x, y] => Command::Wheel {
            horizontal: match *axis {
                "v" => false,
                "h" => true,
                _ => return Err(BAD),
            },
            units: units.parse().map_err(|_| BAD)?,
            at: point(x, y).ok_or(BAD)?,
        },
        ["s", flags] => Command::Sync(flags.parse().ok().filter(|f| *f <= 7).ok_or(BAD)?),
        ["r"] => Command::ReleaseAll,
        ["cad"] => Command::CtrlAltDel,
        _ => return Err(BAD),
    }))
}

/// The body of a resize request: `WIDTHxHEIGHT` in decimal digits and nothing else (at most six digits each, so
/// nothing overflows; the hub clamps the range).
///
/// # Errors
/// A fixed message for anything else.
pub fn parse_resize(body: &str) -> Result<(u32, u32), &'static str> {
    const BAD: &str = "resize takes WIDTHxHEIGHT in digits";
    let (w, h) = body.split_once('x').ok_or(BAD)?;
    let edge = |t: &str| {
        if t.is_empty() || t.len() > 6 || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        t.parse::<u32>().map_err(|_| BAD)
    };
    Ok((edge(w)?, edge(h)?))
}

/// Parses a request body.
///
/// # Errors
/// A fixed message (never the line: it may say what was typed) when any line is malformed or there are too many.
pub fn parse(body: &str) -> Result<Vec<Command>, &'static str> {
    let mut out = Vec::new();
    for (n, l) in body.lines().filter(|l| !l.is_empty()).enumerate() {
        if n >= MAX_LINES {
            return Err("too many input lines");
        }
        out.extend(line(l)?);
    }
    Ok(out)
}

fn scan(code: u8, extended: bool, down: bool) -> FastPathEvent {
    let mut flags = 0;
    if !down {
        flags |= FASTPATH_INPUT_KBDFLAGS_RELEASE;
    }
    if extended {
        flags |= FASTPATH_INPUT_KBDFLAGS_EXTENDED;
    }
    FastPathEvent::Scancode {
        flags,
        key_code: code,
    }
}

/// The event of button `n` at `at`, or `None` for an extended button the server does not take.
fn button(n: u8, down: bool, at: (u16, u16), server_flags: u16) -> Option<FastPathEvent> {
    let (x, y) = at;
    let plain = |f: u16| {
        Some(FastPathEvent::Mouse(PointerEvent {
            flags: f | if down { PTRFLAGS_DOWN } else { 0 },
            x,
            y,
        }))
    };
    let extra = |f: u16| {
        (server_flags & INPUT_FLAG_MOUSEX != 0).then_some(FastPathEvent::MouseX(PointerEvent {
            flags: f | if down { PTRXFLAGS_DOWN } else { 0 },
            x,
            y,
        }))
    };
    match n {
        0 => plain(PTRFLAGS_BUTTON1),
        1 => plain(PTRFLAGS_BUTTON3),
        2 => plain(PTRFLAGS_BUTTON2),
        3 => extra(PTRXFLAGS_BUTTON1),
        4 => extra(PTRXFLAGS_BUTTON2),
        _ => None,
    }
}

/// What is held down on the server, as far as this viewer put it there.
#[derive(Clone, Debug, Default)]
pub struct State {
    keys: Vec<(u8, bool)>,
    buttons: Vec<u8>,
    at: (u16, u16),
}

impl State {
    /// Whether anything is held.
    #[must_use]
    pub fn holding(&self) -> bool {
        !self.keys.is_empty() || !self.buttons.is_empty()
    }

    /// Appends the events of `command` to `out`. Positions are clamped to `size` (the desktop), and `server_flags` is
    /// the server's Input capability `inputFlags`, which gates the extended buttons and the horizontal wheel.
    #[allow(clippy::too_many_lines)] // one arm per command
    pub fn apply(
        &mut self,
        command: Command,
        size: (u16, u16),
        server_flags: u16,
        out: &mut Vec<FastPathEvent>,
    ) {
        let clamp = |(x, y): (u16, u16)| {
            (
                x.min(size.0.saturating_sub(1)),
                y.min(size.1.saturating_sub(1)),
            )
        };
        match command {
            Command::Key {
                key: Key::Pause,
                down,
            } => {
                // The whole press and release go out on the key down; the key up has nothing left to say.
                if down {
                    let ctrl = |release: u8| FastPathEvent::Scancode {
                        flags: FASTPATH_INPUT_KBDFLAGS_EXTENDED1 | release,
                        key_code: 0x1D,
                    };
                    out.push(ctrl(0));
                    out.push(scan(0x45, false, true));
                    out.push(ctrl(FASTPATH_INPUT_KBDFLAGS_RELEASE));
                    out.push(scan(0x45, false, false));
                }
            }
            Command::Key {
                key: Key::Scan { code, extended },
                down,
            } => {
                let held = self.keys.iter().position(|k| *k == (code, extended));
                match (down, held) {
                    // A repeated key down is the keyboard's repeat and goes through.
                    (true, _) => {
                        if held.is_none() {
                            self.keys.push((code, extended));
                        }
                    }
                    (false, Some(i)) => {
                        self.keys.remove(i);
                    }
                    // Already released (the focus was lost in between).
                    (false, None) => return,
                }
                out.push(scan(code, extended, down));
            }
            Command::Move(x, y) => {
                self.at = clamp((x, y));
                out.push(FastPathEvent::Mouse(PointerEvent {
                    flags: PTRFLAGS_MOVE,
                    x: self.at.0,
                    y: self.at.1,
                }));
            }
            Command::Button {
                button: n,
                down,
                at,
            } => {
                self.at = clamp(at);
                let held = self.buttons.iter().position(|b| *b == n);
                match (down, held) {
                    (true, None) => self.buttons.push(n),
                    (false, Some(i)) => {
                        self.buttons.remove(i);
                    }
                    _ => return,
                }
                out.extend(button(n, down, self.at, server_flags));
            }
            Command::Wheel {
                horizontal,
                units,
                at,
            } => {
                self.at = clamp(at);
                if units == 0 || (horizontal && server_flags & INPUT_FLAG_MOUSE_HWHEEL == 0) {
                    return;
                }
                out.push(FastPathEvent::Mouse(PointerEvent {
                    flags: crate::script::wheel_flags(units.clamp(-255, 255), horizontal),
                    x: self.at.0,
                    y: self.at.1,
                }));
            }
            Command::Sync(toggles) => {
                // The server takes a synchronize event as "all keys up".
                self.keys.clear();
                self.buttons.clear();
                out.push(FastPathEvent::Sync {
                    toggle_flags: toggles & 0x07,
                });
            }
            Command::ReleaseAll => {
                for (code, extended) in self.keys.drain(..).rev() {
                    out.push(scan(code, extended, false));
                }
                for n in std::mem::take(&mut self.buttons) {
                    out.extend(button(n, false, self.at, server_flags));
                }
            }
            Command::CtrlAltDel => {
                self.apply(Command::ReleaseAll, size, server_flags, out);
                let keys = [(0x1D, false), (0x38, false), (0x53, true)];
                for (code, extended) in keys {
                    out.push(scan(code, extended, true));
                }
                for (code, extended) in keys.into_iter().rev() {
                    out.push(scan(code, extended, false));
                }
            }
        }
    }
}

/// The slow-path form of an event [`State::apply`] made, for a server without fast-path input.
#[must_use]
pub fn slow(e: &FastPathEvent) -> Option<InputEvent> {
    Some(match *e {
        FastPathEvent::Scancode { flags, key_code } => {
            let mut f = 0;
            if flags & FASTPATH_INPUT_KBDFLAGS_RELEASE != 0 {
                f |= KBDFLAGS_RELEASE;
            }
            if flags & FASTPATH_INPUT_KBDFLAGS_EXTENDED != 0 {
                f |= KBDFLAGS_EXTENDED;
            }
            if flags & FASTPATH_INPUT_KBDFLAGS_EXTENDED1 != 0 {
                f |= KBDFLAGS_EXTENDED1;
            }
            InputEvent::Scancode(KeyboardEvent {
                flags: f,
                key_code: u16::from(key_code),
            })
        }
        FastPathEvent::Unicode {
            flags,
            unicode_code,
        } => InputEvent::Unicode(UnicodeKeyboardEvent {
            flags: if flags & FASTPATH_INPUT_KBDFLAGS_RELEASE != 0 {
                KBDFLAGS_RELEASE
            } else {
                0
            },
            unicode_code,
        }),
        FastPathEvent::Mouse(p) => InputEvent::Mouse(p),
        FastPathEvent::MouseX(p) => InputEvent::MouseX(p),
        FastPathEvent::Sync { toggle_flags } => InputEvent::Sync(u32::from(toggle_flags)),
        FastPathEvent::MouseRelative(p) => InputEvent::MouseRelative(p),
        FastPathEvent::QoeTimestamp(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: (u16, u16) = (800, 600);
    const BOTH: u16 = INPUT_FLAG_MOUSEX | INPUT_FLAG_MOUSE_HWHEEL;

    fn events(state: &mut State, body: &str, server_flags: u16) -> Vec<FastPathEvent> {
        let mut out = Vec::new();
        for c in parse(body).unwrap() {
            state.apply(c, SIZE, server_flags, &mut out);
        }
        out
    }

    fn sc(flags: u8, key_code: u8) -> FastPathEvent {
        FastPathEvent::Scancode { flags, key_code }
    }

    fn mouse(flags: u16, x: u16, y: u16) -> FastPathEvent {
        FastPathEvent::Mouse(PointerEvent { flags, x, y })
    }

    #[test]
    fn keys_map_to_scancodes_with_the_extended_flag() {
        let mut s = State::default();
        let got = events(
            &mut s,
            "k d KeyA\nk u KeyA\nk d ControlLeft\nk d ControlRight\nk d ArrowUp\nk d Numpad8\nk d Enter\nk d NumpadEnter",
            0,
        );
        assert_eq!(
            got,
            [
                sc(0, 0x1E),
                sc(1, 0x1E),
                sc(0, 0x1D),
                sc(2, 0x1D),
                sc(2, 0x48),
                sc(0, 0x48),
                sc(0, 0x1C),
                sc(2, 0x1C),
            ]
        );
        assert!(events(&mut State::default(), "k d MediaPlayPause", 0).is_empty());
        // The US-layout letters and digits agree with the table the scripted input used against a real server.
        for c in "abcdefghijklmnopqrstuvwxyz0123456789".chars() {
            let name = if c.is_ascii_digit() {
                format!("Digit{c}")
            } else {
                format!("Key{}", c.to_ascii_uppercase())
            };
            let (code, _) = crate::script::ascii_scancode(c).unwrap();
            assert_eq!(
                key_of(&name),
                Some(Key::Scan {
                    code,
                    extended: false
                }),
                "{name}"
            );
        }
    }

    /// The keys MS-RDPBCGR 2.2.8.1.1.3.1.1.1 lists as extended, looked up by their browser names, and their keypad or
    /// left-hand twins, which share the scancode without the flag.
    #[test]
    fn the_extended_keys_the_specification_names_are_extended_and_their_twins_are_not() {
        for (name, code, twin) in [
            ("AltRight", 0x38, "AltLeft"),
            ("ControlRight", 0x1D, "ControlLeft"),
            ("Insert", 0x52, "Numpad0"),
            ("Delete", 0x53, "NumpadDecimal"),
            ("Home", 0x47, "Numpad7"),
            ("End", 0x4F, "Numpad1"),
            ("PageUp", 0x49, "Numpad9"),
            ("PageDown", 0x51, "Numpad3"),
            ("ArrowUp", 0x48, "Numpad8"),
            ("ArrowDown", 0x50, "Numpad2"),
            ("ArrowLeft", 0x4B, "Numpad4"),
            ("ArrowRight", 0x4D, "Numpad6"),
            ("NumpadDivide", 0x35, "Slash"),
            ("NumpadEnter", 0x1C, "Enter"),
        ] {
            let scan = |extended| Some(Key::Scan { code, extended });
            assert_eq!(key_of(name), scan(true), "{name}");
            assert_eq!(key_of(twin), scan(false), "{twin}");
        }
    }

    #[test]
    fn pause_is_the_sequence_of_2_2_8_1_2_2_1() {
        let mut s = State::default();
        assert_eq!(
            events(&mut s, "k d Pause\nk u Pause", 0),
            [sc(4, 0x1D), sc(0, 0x45), sc(5, 0x1D), sc(1, 0x45)]
        );
        assert!(!s.holding());
    }

    #[test]
    fn buttons_wheel_and_motion_map_to_pointer_flags() {
        let mut s = State::default();
        let got = events(
            &mut s,
            "m 10 20\nb d 0 10 20\nb u 0 10 20\nb d 2 11 21\nb u 2 11 21\nb d 1 1 2\nb u 1 1 2\nw v 120 5 6\nw v -120 5 6\nw h 120 5 6",
            BOTH,
        );
        assert_eq!(
            got,
            [
                mouse(0x0800, 10, 20),
                mouse(0x9000, 10, 20),
                mouse(0x1000, 10, 20),
                mouse(0xA000, 11, 21),
                mouse(0x2000, 11, 21),
                mouse(0xC000, 1, 2),
                mouse(0x4000, 1, 2),
                mouse(0x0278, 5, 6),
                mouse(0x0388, 5, 6),
                mouse(0x0478, 5, 6),
            ]
        );
        // Off the desktop is clamped to its edge.
        assert_eq!(events(&mut s, "m 9999 9999", 0), [mouse(0x0800, 799, 599)]);
    }

    #[test]
    fn the_server_capabilities_gate_extended_buttons_and_the_horizontal_wheel() {
        let body = "b d 3 1 1\nb u 3 1 1\nb d 4 1 1\nb u 4 1 1\nw h 120 1 1";
        assert!(events(&mut State::default(), body, 0).is_empty());
        let x = |flags| FastPathEvent::MouseX(PointerEvent { flags, x: 1, y: 1 });
        assert_eq!(
            events(&mut State::default(), body, BOTH),
            [
                x(0x8001),
                x(0x0001),
                x(0x8002),
                x(0x0002),
                mouse(0x0478, 1, 1)
            ]
        );
    }

    #[test]
    fn release_all_lets_go_of_what_is_held_and_only_that() {
        let mut s = State::default();
        events(
            &mut s,
            "k d ShiftLeft\nk d ControlRight\nk d ShiftLeft\nb d 0 3 4",
            0,
        );
        assert!(s.holding());
        assert_eq!(
            events(&mut s, "r", 0),
            [sc(3, 0x1D), sc(1, 0x2A), mouse(0x1000, 3, 4)]
        );
        assert!(!s.holding());
        assert!(events(&mut s, "r", 0).is_empty());
        // A key up or button up that arrives after the release is not sent twice.
        assert!(events(&mut s, "k u ShiftLeft\nb u 0 3 4", 0).is_empty());
    }

    #[test]
    fn ctrl_alt_del_presses_and_releases_with_delete_extended() {
        let mut s = State::default();
        events(&mut s, "k d ShiftLeft", 0);
        assert_eq!(
            events(&mut s, "cad", 0),
            [
                sc(1, 0x2A),
                sc(0, 0x1D),
                sc(0, 0x38),
                sc(2, 0x53),
                sc(3, 0x53),
                sc(1, 0x38),
                sc(1, 0x1D),
            ]
        );
    }

    #[test]
    fn a_synchronize_forgets_the_held_keys() {
        let mut s = State::default();
        events(&mut s, "k d KeyA", 0);
        assert_eq!(
            events(&mut s, "s 6", 0),
            [FastPathEvent::Sync { toggle_flags: 6 }]
        );
        assert!(!s.holding());
    }

    #[test]
    fn slow_path_forms_carry_the_same_meaning() {
        assert_eq!(
            slow(&sc(3, 0x53)),
            Some(InputEvent::Scancode(KeyboardEvent {
                flags: 0x8100,
                key_code: 0x53
            }))
        );
        assert_eq!(
            slow(&sc(4, 0x1D)),
            Some(InputEvent::Scancode(KeyboardEvent {
                flags: 0x0200,
                key_code: 0x1D
            }))
        );
        assert_eq!(
            slow(&FastPathEvent::Sync { toggle_flags: 4 }),
            Some(InputEvent::Sync(4))
        );
    }

    #[test]
    fn a_malformed_body_is_refused_whole_and_without_quoting_it() {
        for bad in [
            "k x KeyA",
            "m 1",
            "m -1 2",
            "b d 5 1 1",
            "w z 1 1 1",
            "s 9",
            "zz",
        ] {
            assert_eq!(parse(&format!("r\n{bad}")), Err("bad input line"), "{bad}");
        }
        assert!(parse(&"r\n".repeat(MAX_LINES)).is_ok());
        assert_eq!(
            parse(&"r\n".repeat(MAX_LINES + 1)),
            Err("too many input lines")
        );
    }

    #[test]
    fn a_resize_body_is_digits_x_digits() {
        assert_eq!(parse_resize("1280x720"), Ok((1280, 720)));
        for bad in [
            "",
            "1280",
            "x720",
            "1280x",
            "1280x720\n",
            "-1x5",
            "1e3x5",
            " 1x2",
            "0x1x2",
            "1234567x1",
            "ax1",
        ] {
            assert!(parse_resize(bad).is_err(), "{bad:?}");
        }
    }
}
