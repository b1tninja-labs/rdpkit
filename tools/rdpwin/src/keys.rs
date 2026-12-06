//! `WM_KEYDOWN`, `WM_KEYUP` and their `SYS` forms to the Hub's key commands.
//!
//! Windows hands over the keyboard's own scancode in bits 16 to 23 of `lParam` and the extended flag in bit 24, so no
//! layout table is needed: the server applies its layout to the same codes. The exceptions are below.

use rdpconnect::view::input::{Command, Key};

/// `VK_SHIFT`.
const VK_SHIFT: u16 = 0x10;
/// `VK_PAUSE`.
const VK_PAUSE: u16 = 0x13;
/// `VK_SNAPSHOT`, Print Screen.
const VK_SNAPSHOT: u16 = 0x2C;
/// `VK_NUMLOCK`.
const VK_NUMLOCK: u16 = 0x90;
/// `VK_PACKET`: injected text, whose "scancode" is not one.
const VK_PACKET: u16 = 0xE7;

const LEFT_SHIFT: u8 = 0x2A;
const RIGHT_SHIFT: u8 = 0x36;

/// The key of a message's `wParam` and `lParam`, or `None` for a message without a scancode.
#[must_use]
pub fn key_of(vk: u16, lparam: isize) -> Option<Key> {
    if vk == VK_PAUSE {
        // Windows reports Pause with the Num Lock scancode; the wire has its own sequence for it.
        return Some(Key::Pause);
    }
    if vk == VK_PACKET {
        return None;
    }
    let bits = usize::from_ne_bytes(lparam.to_ne_bytes());
    let code = u8::try_from((bits >> 16) & 0xFF).ok().filter(|c| *c != 0)?;
    let mut extended = bits & (1 << 24) != 0;
    // Windows marks Num Lock extended, and some sources mark a shift; both are plain keys on the wire.
    if vk == VK_NUMLOCK || code == LEFT_SHIFT || code == RIGHT_SHIFT {
        extended = false;
    }
    Some(Key::Scan { code, extended })
}

/// The commands of one key message.
#[must_use]
pub fn commands(down: bool, vk: u16, lparam: isize) -> Vec<Command> {
    let Some(key) = key_of(vk, lparam) else {
        return Vec::new();
    };
    let command = |key, down| Command::Key { key, down };
    match vk {
        // Windows delivers only the release of Print Screen.
        VK_SNAPSHOT if down => Vec::new(),
        VK_SNAPSHOT => vec![command(key, true), command(key, false)],
        // With both shifts held Windows reports one release for the two; releasing a key that is not held sends
        // nothing.
        VK_SHIFT if !down => [LEFT_SHIFT, RIGHT_SHIFT]
            .into_iter()
            .map(|code| {
                command(
                    Key::Scan {
                        code,
                        extended: false,
                    },
                    false,
                )
            })
            .collect(),
        _ => vec![command(key, down)],
    }
}

/// The toggle flags of a synchronize command: 1 scroll lock, 2 num lock, 4 caps lock.
#[must_use]
pub fn toggles(scroll: bool, num: bool, caps: bool) -> u8 {
    u8::from(scroll) | (u8::from(num) << 1) | (u8::from(caps) << 2)
}

#[cfg(test)]
#[allow(clippy::unnecessary_wraps, clippy::assert_is_empty)] // test shorthand
mod tests {
    use super::*;

    fn lparam(code: u8, extended: bool, up: bool) -> isize {
        let mut v: u32 = 1 | (u32::from(code) << 16);
        if extended {
            v |= 1 << 24;
        }
        if up {
            v |= 0xC000_0000;
        }
        // As Windows passes it on x64: the 32 bits sign-extended.
        isize::try_from(i32::from_ne_bytes(v.to_ne_bytes())).unwrap()
    }

    fn scan(code: u8, extended: bool) -> Option<Key> {
        Some(Key::Scan { code, extended })
    }

    #[test]
    fn the_scancode_and_extended_bit_come_from_lparam() {
        assert_eq!(key_of(0x41, lparam(0x1E, false, false)), scan(0x1E, false));
        assert_eq!(key_of(0x41, lparam(0x1E, false, true)), scan(0x1E, false));
        // Right Ctrl and the arrow keys are extended; their twins are not.
        assert_eq!(key_of(0x11, lparam(0x1D, true, false)), scan(0x1D, true));
        assert_eq!(key_of(0x11, lparam(0x1D, false, false)), scan(0x1D, false));
        assert_eq!(key_of(0x26, lparam(0x48, true, true)), scan(0x48, true));
        assert_eq!(key_of(0x68, lparam(0x48, false, false)), scan(0x48, false));
        assert_eq!(key_of(0x41, lparam(0, false, false)), None);
        assert_eq!(key_of(VK_PACKET, lparam(0x41, false, false)), None);
    }

    #[test]
    fn the_exceptions() {
        assert_eq!(
            key_of(VK_PAUSE, lparam(0x45, false, false)),
            Some(Key::Pause)
        );
        assert_eq!(
            key_of(VK_NUMLOCK, lparam(0x45, true, false)),
            scan(0x45, false)
        );
        assert_eq!(
            key_of(VK_SHIFT, lparam(0x36, true, false)),
            scan(0x36, false)
        );
    }

    #[test]
    fn print_screen_presses_on_release_and_a_shift_release_lets_both_go() {
        let up = |code, extended| Command::Key {
            key: Key::Scan { code, extended },
            down: false,
        };
        assert!(commands(true, VK_SNAPSHOT, lparam(0x37, true, false)).is_empty());
        assert_eq!(
            commands(false, VK_SNAPSHOT, lparam(0x37, true, true)),
            [
                Command::Key {
                    key: Key::Scan {
                        code: 0x37,
                        extended: true
                    },
                    down: true
                },
                up(0x37, true)
            ]
        );
        assert_eq!(
            commands(false, VK_SHIFT, lparam(0x2A, false, true)),
            [up(0x2A, false), up(0x36, false)]
        );
        assert_eq!(
            commands(true, VK_SHIFT, lparam(0x36, false, false)).len(),
            1
        );
    }

    #[test]
    fn toggle_bits() {
        assert_eq!(toggles(true, false, false), 1);
        assert_eq!(toggles(false, true, false), 2);
        assert_eq!(toggles(false, false, true), 4);
    }
}
