//! `rdpserve`: a LAB RDP server. It listens on TCP and serves a synthetic desktop to a real client, built on
//! [`rdpkit`]'s sans-I/O server drivers and [`tlskit`]'s TLS server roles.
//!
//! The path it drives, in the order a current Windows client expects it:
//!
//! 1. TCP accept and the X.224 exchange ([`rdpkit::server_session::ServerSession`] picks the protocol);
//! 2. the TLS handshake ([`tlsserver`]): TLS 1.3 or 1.2 by what the client offers, with a certificate and key from PEM
//!    files or generated at start ([`cert`], the DER written by hand, no X.509 library);
//! 3. `CredSSP` with NTLM ([`auth`]) for one account that comes from environment variables;
//! 4. licensing (the valid-client message), the capability exchange and finalization, all in the library driver;
//! 5. frames of a moving test pattern ([`pattern`], [`display`]): Bitmap Updates with the library's RLE compressor, or the
//!    graphics pipeline over a dynamic channel when the client asks for it; input counted, clipboard text echoed
//!    ([`clipboard`]), Refresh Rect, Suppress Output and Shutdown answered ([`conn`]).
//!
//! **A lab tool.** tlskit's server roles are documented as test peers, not hardened for a network; the connection
//! handler serves one client at a time, has no rate limit and reads every client PDU with the library's decoders. Modes
//! without authentication exist and are explicit opt-ins (`--allow-unauthenticated`, `--no-tls`). **Nothing here has been
//! tried against a real Windows client or FreeRDP**: the only peer in the tests is this repository's own client.
//!
//! No third-party dependency; `unsafe` is forbidden in this crate (the operating-system entropy source is inside the
//! `tlskit-io` path dependency). Secrets: the password comes from the environment, is never an argument, and reaches no log
//! line or error string; input is counted by kind and never logged.

// Protocol field names (`w`, `h`, `x`, `y`) are short by convention, the connection handler is one script that reads top
// to bottom, and the report and the command line are plain bags of independent flags.
#![allow(
    clippy::many_single_char_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::doc_markdown
)]
#![cfg_attr(
    test,
    allow(
        clippy::assert_is_empty,
        clippy::manual_assert_eq,
        clippy::items_after_statements
    )
)]

pub mod auth;
pub mod cert;
pub mod channels;
pub mod cli;
pub mod clipboard;
pub mod conn;
pub mod disp;
pub mod display;
pub mod log;
pub mod mtlab;
pub mod pattern;
pub mod png;
pub mod tlsserver;

pub use auth::Account;
pub use cert::Identity;
pub use conn::{Report, Security, ServeOptions, serve_connection};
pub use log::Log;
