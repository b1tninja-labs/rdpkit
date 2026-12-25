//! Passkey forwarding seam for [`webauthn`](crate::webauthn): an [`Authenticator`] that hands every
//! request to a caller-supplied host and returns what the host answers.
//!
//! No I/O happens here and nothing is validated beyond what [`respond`](crate::webauthn::respond)
//! already does. The request bytes are passed to the host exactly as they arrived (for `WebAuthn`,
//! the command byte then the CBOR map; for cancel, the 16-byte GUID as it sits in the `request`
//! byte string), and the host's HRESULT and body come back unchanged. How the host reaches a real
//! WebAuthn implementation is the caller's business. See `docs/notes/webauthn.md`.

use alloc::vec::Vec;
use core::fmt;

use crate::webauthn::{Authenticator, Command, Reply};

/// The host side of forwarding: something that can answer one redirected command.
pub trait HostWebAuthn {
    /// Answer one command. `bytes` is the request's `request` byte string, empty if the key was
    /// absent. Returns the HRESULT and the response body, in the form of [`Reply`].
    fn send(&mut self, command: Command, bytes: &[u8]) -> Reply;
}

/// An [`Authenticator`] that forwards every command to a [`HostWebAuthn`].
///
/// `Debug` shows the length of the retained request, never its bytes, and does not print the host.
pub struct ForwardAuthenticator<H> {
    host: H,
    last_request: Option<Vec<u8>>,
}

impl<H> fmt::Debug for ForwardAuthenticator<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardAuthenticator")
            .field(
                "last_request_len",
                &self.last_request.as_ref().map(Vec::len),
            )
            .finish_non_exhaustive()
    }
}

impl<H: HostWebAuthn> ForwardAuthenticator<H> {
    /// Wrap a host.
    #[must_use]
    pub fn new(host: H) -> Self {
        Self {
            host,
            last_request: None,
        }
    }

    /// The opaque `request` bytes of the most recent `WebAuthn` command, if any.
    #[must_use]
    pub fn last_request(&self) -> Option<&[u8]> {
        self.last_request.as_deref()
    }

    /// Borrow the host.
    #[must_use]
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Take the host back.
    #[must_use]
    pub fn into_host(self) -> H {
        self.host
    }
}

impl<H: HostWebAuthn> Authenticator for ForwardAuthenticator<H> {
    fn handle(&mut self, command: Command, payload: &[u8]) -> Reply {
        if command == Command::WebAuthn {
            self.last_request = Some(payload.to_vec());
        }
        self.host.send(command, payload)
    }
}
