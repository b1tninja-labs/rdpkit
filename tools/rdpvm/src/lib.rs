//! The Windows host side of a Hyper-V VM console. It is not part of `rdpkit`, which stays `no_std` and forbids
//! `unsafe`; this crate is where the operating system is called.
//!
//! - `sspi`: both ends of the `Negotiate` security package with the **current user's** default credentials. No
//!   function accepts a user name or a password. The module uses nothing else of this crate, so it can move to a crate
//!   of its own.
//! - `context`: `rdpkit`'s `CredSSP` security context over `sspi`.
//! - `console`: the connection to a VM's console, with screen updates out and keyboard and mouse events in.
//!   `tools/rdpvm-ffi` is its C ABI.
//! - `audio`: opt-in playback, a bounded queue of what the server plays.
//!
//! All of them are Windows only; on other systems the crate compiles and is empty. `unsafe` is confined to
//! `src/sspi/secur32.rs`.

#[cfg(windows)]
mod audio;
#[cfg(windows)]
mod cancel;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod context;
#[cfg(windows)]
pub mod sspi;
