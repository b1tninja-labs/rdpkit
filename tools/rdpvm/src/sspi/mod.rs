//! A safe interface to the `Negotiate` security package of `secur32.dll`, client and server, with the default
//! credentials of the current user.
//!
//! The calls follow the SSPI functions: [`Credentials::current_user`] is `AcquireCredentialsHandleW`,
//! [`ClientContext::step`] is one `InitializeSecurityContextW`, [`ServerContext::step`] one `AcceptSecurityContext`,
//! and the methods of [`SecurityContext`], which both contexts dereference to, carry their SSPI names. No function
//! takes a user name or a password.
//!
//! This folder depends on the standard library only; `secur32.rs` holds all of its `unsafe`.
//!
//! ```no_run
//! use rdpvm::sspi::{ClientContext, Credentials, requirements};
//!
//! # fn peer(_: &[u8]) -> Vec<u8> { Vec::new() }
//! let mut context =
//!     ClientContext::new(Credentials::current_user()?, "class/host.example", requirements::CREDSSP)?;
//! let mut received: Option<Vec<u8>> = None;
//! loop {
//!     let step = context.step(received.as_deref())?;
//!     let reply = if step.token.is_empty() { None } else { Some(peer(&step.token)) };
//!     if step.complete {
//!         break;
//!     }
//!     received = reply;
//! }
//! # Ok::<(), rdpvm::sspi::Error>(())
//! ```

#[forbid(unsafe_code)]
mod api;
mod secur32;
#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

pub use api::{
    ClientContext, Credentials, Error, NegotiationInfo, Opened, SECQOP_WRAP_NO_ENCRYPT,
    SecurityContext, ServerContext, ServerCredentials, Sizes, Status, Step, accept_requirements,
    requirements,
};
