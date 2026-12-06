//! The exports of the wasm module: the `wb_*` set `wasmbridge.js` calls and the `rdp_*` set the page calls.
//!
//! No export takes a pointer and nothing here dereferences one, so there is no `unsafe` block. Octets go in through a
//! staging vector the module owns (`wb_stage` returns its address and the page writes there before the next call) and
//! come out through another (`wb_out`). The one thing the `unsafe_code` lint flags is `no_mangle`, and each use says
//! why it is sound.

#![allow(unsafe_code)]

use std::cell::RefCell;

use crate::app::App;
use crate::rdp::Clock;

#[derive(Default)]
struct Module {
    app: App,
    staged: Vec<u8>,
    out: Vec<u8>,
}

impl Module {
    fn put(&mut self, bytes: Option<Vec<u8>>) -> u32 {
        self.out = bytes.unwrap_or_default();
        u32::try_from(self.out.len()).unwrap_or(0)
    }

    /// The first `len` staged octets, which are wiped from the staging vector.
    fn take(&mut self, len: u32) -> Vec<u8> {
        let n = (len as usize).min(self.staged.len());
        let bytes = self.staged[..n].to_vec();
        self.staged.fill(0);
        bytes
    }

    fn text(&mut self, len: u32, f: impl FnOnce(&mut App, &str)) {
        let mut bytes = self.take(len);
        if let Ok(s) = std::str::from_utf8(&bytes) {
            f(&mut self.app, s);
        }
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

thread_local! {
    static MODULE: RefCell<Module> = RefCell::default();
}

fn with<T>(f: impl FnOnce(&mut Module) -> T) -> T {
    // No export calls another, so the cell is never borrowed twice.
    MODULE.with(|m| f(&mut m.borrow_mut()))
}

/// The largest staging request: more than any message or form.
const MAX_STAGE: u32 = 1 << 20;

// SAFETY (for every `no_mangle` below): the attribute only fixes the symbol name. The names carry the `wb_` and `rdp_`
// prefixes, are defined once in this crate and collide with no symbol of `std` or a dependency; the signatures use
// only integer, float and raw pointer values, which the C ABI of wasm32 passes by value.

// SAFETY: unique symbol, see above. The pointer stays valid until the next call into the module.
#[unsafe(no_mangle)]
pub extern "C" fn wb_stage(len: u32) -> *mut u8 {
    with(|m| {
        m.staged.fill(0);
        m.staged.clear();
        m.staged.resize(len.min(MAX_STAGE) as usize, 0);
        m.staged.as_mut_ptr()
    })
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_out() -> *const u8 {
    with(|m| m.out.as_ptr())
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_start() {
    with(|m| m.app.start());
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_closed() {
    with(|m| m.app.closed());
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_receive(len: u32) {
    with(|m| {
        let bytes = m.take(len);
        m.app.receive(&bytes);
    });
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_next() -> u32 {
    with(|m| {
        let next = m.app.next_message();
        m.put(next)
    })
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_random_wanted() -> u32 {
    with(|m| u32::try_from(m.app.pool().wanted()).unwrap_or(0))
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_random(len: u32) {
    with(|m| {
        let mut bytes = m.take(len);
        m.app.pool().add(&bytes);
        bytes.fill(0);
        std::hint::black_box(&bytes);
    });
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn wb_tick(now_ms: f64, unix_ms: f64) {
    // `as` from a float saturates and maps NaN to 0.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let clock = Clock {
        now_ms: now_ms as u64,
        unix_ms: unix_ms as u64,
    };
    with(|m| m.app.tick(clock));
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_probe(len: u32) {
    with(|m| m.text(len, App::probe));
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_connect(len: u32) {
    with(|m| m.text(len, App::connect));
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_input(len: u32) {
    with(|m| m.text(len, App::input));
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_disconnect() {
    with(|m| m.app.disconnect());
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_status() -> u32 {
    with(|m| {
        let s = m.app.status().into_bytes();
        m.put(Some(s))
    })
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_frame() -> u32 {
    with(|m| {
        let f = m.app.frame();
        m.put(f)
    })
}

// SAFETY: unique symbol, see above.
#[unsafe(no_mangle)]
pub extern "C" fn rdp_pointer() -> u32 {
    with(|m| {
        let p = m.app.pointer();
        m.put(p)
    })
}
