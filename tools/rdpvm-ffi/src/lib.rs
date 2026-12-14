//! A C ABI over [`rdpvm::console`]: `rdpvm_ffi.dll`. The interface, its threading rules and its ownership rules are
//! in `include/rdpvm.h`, which is written by hand; `tests/header.rs` checks it against this crate.
//!
//! - [`ffi`]: the exported functions. All of the crate's `unsafe` is there.
//! - `client`: what a handle stands for, in safe code. Each handle has a thread of its own that owns the
//!   [`rdpvm::console::Console`] (which is not `Send`); every call is a job on it, so calls from several threads are
//!   serialised in the order they arrive.
//!
//! Windows only; on other systems the crate is empty.

#[cfg(all(windows, panic = "abort"))]
compile_error!("rdpvm-ffi needs panic = \"unwind\": a panic must not end the host application");

#[cfg(windows)]
#[forbid(unsafe_code)]
mod client;
#[cfg(windows)]
pub mod ffi;
