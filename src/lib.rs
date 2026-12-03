//! Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs.
//!
//! `rdpkit` is a *sans-I/O* codec for the Remote Desktop Protocol. It encodes and decodes PDUs
//! and owns no socket, timer or thread: the caller moves the octets. Transport (including the
//! Hyper-V socket route, which no official document describes), TLS and the `CredSSP` exchange
//! with the network stay outside the core. The crate is `no_std` with `alloc`, has no
//! dependencies, forbids `unsafe` through the lint table, and is `publish = false` (the name is
//! not cleared; `ROADMAP.md`, D1). Every layout is read from the specification through
//! `primarysource` and recorded in `docs/sources.md`; no specification text is held here.
//!
//! # Layers
//!
//! * **Transport framing:** [`x224`] (TPKT, X.224 Connection Request and Confirm), [`mcs`]
//!   (Connect-Initial and Connect-Response), [`gcc`] (Conference Create and the client and
//!   server data blocks).
//! * **Connection PDUs:** [`share`] (share headers, Demand and Confirm Active, finalization),
//!   [`info`] (security headers, Client Info, licensing envelope), [`caps`] (capability sets),
//!   [`redirect`] (redirection, auto-detect, multitransport, heartbeat).
//! * **Session driver:** [`session`], a client state machine that reassembles TPKT frames from
//!   any split of the stream and drives the basic connection sequence to `Active`.
//! * **Updates and graphics:** [`fastpath`], [`update`], [`orders`] and [`display`] frame and
//!   decode what the server draws; the codecs are [`nscodec`], [`rfx`], [`clearcodec`],
//!   [`bulk`] (bulk decompression) and [`egfx`] (the graphics pipeline PDUs). [`input`] carries
//!   what the client sends.
//! * **Channels:** [`channel`] (static virtual channels), [`dvc`] (dynamic virtual channels),
//!   [`clip`], [`webauthn`] and [`usb`] (the redirections carried on them).
//! * **Authentication:** [`credssp`] (the `TSRequest` and the NTLM messages), [`spnego`].
//! * **Other:** [`provenance`] marks captured screen data as untrusted; [`security`] is a
//!   placeholder at this revision.
//!
//! The module list grows as `ROADMAP.md` rows are built; each module's own documentation names
//! the sections it was checked against and `docs/notes/` says what was read and what was not.
//!
//! # Module map
//!
//! | Layer | Modules |
//! |---|---|
//! | Transport framing | [`x224`], [`mcs`], [`gcc`] |
//! | Connection PDUs | [`share`], [`info`], [`caps`], [`redirect`] |
//! | Session driver | [`session`] |
//! | Updates | [`fastpath`], [`update`], [`orders`], [`display`], [`input`] |
//! | Codecs | [`nscodec`], [`rfx`], [`clearcodec`], [`bulk`], [`egfx`] |
//! | Channels | [`channel`], [`dvc`], [`clip`], [`webauthn`], [`usb`] |
//! | Authentication | [`credssp`], [`spnego`] |
//! | Support | [`provenance`], [`security`] |
//!
//! # Errors
//!
//! Every fallible function returns [`Error`]: [`Error::Truncated`] (the buffer ended before the
//! structure did), [`Error::Invalid`] (a field holds a value the specification does not permit),
//! [`Error::Unsupported`] (valid, but not decoded by this crate) and [`Error::TooLong`] (a value
//! does not fit its field). The payloads are `&'static str` names, never data from the input.
//! Malformed input is an error and never a panic.
//!
//! # Credentials
//!
//! Credentials arrive per connection from the caller. Types that hold a password, key or
//! security cookie redact it in `Debug` and `Display`, and no error carries input data, so a
//! credential reaches neither a log line nor an error message.
//!
//! # Examples
//!
//! Encode an X.224 Connection Request and decode it again:
//!
//! ```
//! use rdpkit::x224::{ConnectionRequest, NegReq};
//!
//! let request = ConnectionRequest {
//!     src_ref: 0,
//!     routing: b"Cookie: mstshash=user\r\n".to_vec(),
//!     neg_req: Some(NegReq { flags: 0, requested_protocols: 0x0000_0003 }),
//!     correlation_id: None,
//! };
//! let bytes = request.encode()?;
//! assert_eq!(ConnectionRequest::decode(&bytes)?, request);
//! # Ok::<(), rdpkit::Error>(())
//! ```
//!
//! Split a byte stream into TPKT packets the way [`session::Session::feed`] does, and see a
//! cut packet reported as incomplete rather than as an error:
//!
//! ```
//! use rdpkit::x224::{decode_tpkt_header, encode_tpkt_header};
//! use rdpkit::Error;
//!
//! let mut stream = Vec::new();
//! for body in [&b"abc"[..], &b"defgh"[..]] {
//!     stream.extend_from_slice(&encode_tpkt_header(body.len())?);
//!     stream.extend_from_slice(body);
//! }
//! // Cut the second packet short.
//! let cut = &stream[..stream.len() - 1];
//!
//! let mut rest = cut;
//! let mut frames = 0;
//! while let Ok(total) = decode_tpkt_header(rest) {
//!     if rest.len() < total {
//!         break; // wait for more octets
//!     }
//!     frames += 1;
//!     rest = &rest[total..];
//! }
//! assert_eq!(frames, 1);
//! assert_eq!(decode_tpkt_header(&rest[..2]), Err(Error::Truncated));
//! # Ok::<(), Error>(())
//! ```
#![no_std]

extern crate alloc;

pub mod bulk;
pub mod caps;
pub mod channel;
pub mod clearcodec;
pub mod clip;
pub mod credssp;
pub mod disp;
pub mod display;
pub mod dvc;
pub mod egfx;
pub mod fastpath;
pub mod gcc;
pub mod info;
pub mod input;
pub mod kerberos;
pub mod mcs;
pub mod nscodec;
pub mod orders;
pub mod provenance;
pub mod redirect;
pub mod rfx;
pub mod security;
pub mod session;
pub mod share;
pub mod spnego;
pub mod touch;
pub mod update;
pub mod usb;
pub mod webauthn;
pub mod x224;

mod error;

pub use error::Error;
