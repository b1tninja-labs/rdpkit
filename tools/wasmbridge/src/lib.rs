//! `wasmbridge`: an extension host for WebAssembly applications that run in a browser on this machine.
//!
//! A page cannot open a TCP socket or read a directory. A native process can, and this crate is the small, generic part
//! between the two: the process (the **host**) serves the page on loopback and offers the wasm module named, versioned
//! **capabilities** over one WebSocket, each limited to what the command line of the host granted. The wasm module opens
//! a **channel** per use of a capability and speaks to it with streams (credit-based flow control) or requests with
//! identifiers. The host knows nothing of what the application does.
//!
//! * [`proto`]: the messages (`no_std` with `alloc`);
//! * [`client`]: the wasm side's state machine (`no_std` with `alloc`, no I/O);
//! * `host` (feature `host`, default): the server, the `Capability` trait and the capabilities `tcp.connect` and
//!   `fs.read`;
//! * `js/wasmbridge.js`: the page's glue, served by the host as `wasmbridge.js`.
//!
//! `DESIGN.md` has the protocol, the trust model and how a capability is added.

#![no_std]

extern crate alloc;
#[cfg(any(feature = "host", test))]
extern crate std;

pub mod client;
#[cfg(feature = "host")]
pub mod host;
pub mod proto;
