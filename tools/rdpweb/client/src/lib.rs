//! The RDP client that runs in the browser.
//!
//! Everything of the protocol is in the module: the `rdpkit` session, screen and input, TLS by `tlskit` and `CredSSP`
//! with NTLM. The native host beside it (`wasmbridge`) moves TLS records to a TCP connection and never sees what is
//! inside them. The module imports nothing: randomness (`crypto.getRandomValues`) and time are handed in by the page.
//!
//! * [`rdp`]: one connection, sans-I/O;
//! * [`app`]: the connection over a `wasmbridge` channel and what the page asks of it;
//! * `ffi`: the exports, the only place the `unsafe_code` lint is lifted.
//!
//! The key mapping and the certificate check are not copies: they are the source files of `tools/rdpconnect`.

pub mod app;
mod ffi;
pub mod rdp;

#[path = "../../../rdpconnect/src/view/input.rs"]
#[allow(dead_code, rustdoc::broken_intra_doc_links)]
// As `rdpconnect`'s `view` module allows for the tests in this file.
#[cfg_attr(test, allow(clippy::assert_is_empty, clippy::unnecessary_wraps))]
pub mod input;

#[path = "../../../rdpconnect/src/trust.rs"]
#[allow(dead_code, rustdoc::broken_intra_doc_links)]
pub mod trust;

/// What `input.rs` takes from `rdpconnect`'s script runner.
mod script {
    use rdpkit::input::{PTRFLAGS_HWHEEL, PTRFLAGS_WHEEL, PTRFLAGS_WHEEL_NEGATIVE};

    /// For the tests of `input.rs`, which run here too: the US-layout letters and digits by keyboard row.
    #[cfg(test)]
    pub(crate) fn ascii_scancode(c: char) -> Option<(u8, bool)> {
        [
            (0x02u8, "1234567890"),
            (0x10, "qwertyuiop"),
            (0x1E, "asdfghjkl"),
            (0x2C, "zxcvbnm"),
        ]
        .iter()
        .find_map(|(first, row)| Some((first + u8::try_from(row.find(c)?).ok()?, false)))
    }

    /// The `pointerFlags` of a wheel event: nine-bit two's complement rotation (MS-RDPBCGR 2.2.8.1.1.3.1.1.3).
    pub(crate) fn wheel_flags(n: i16, horizontal: bool) -> u16 {
        let base = if horizontal {
            PTRFLAGS_HWHEEL
        } else {
            PTRFLAGS_WHEEL
        };
        if n < 0 {
            base | PTRFLAGS_WHEEL_NEGATIVE | ((0x200 - n.unsigned_abs()) & 0xFF)
        } else {
            base | (n.unsigned_abs() & 0xFF)
        }
    }
}
