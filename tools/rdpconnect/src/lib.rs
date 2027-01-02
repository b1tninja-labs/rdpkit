//! `rdpconnect`: connect [`rdpkit`] to a real RDP server over TCP.
//!
//! The path it drives is the one a Windows server expects of a current client:
//!
//! 1. an X.224 Connection Request asking for TLS and `CredSSP` (`PROTOCOL_SSL | PROTOCOL_HYBRID`; `HYBRID_EX` on
//!    request), answered by the server's selection;
//! 2. a TLS handshake done by `tlskit` (a native, sans-I/O TLS 1.2 and 1.3 client) over `std::net::TcpStream`, with
//!    the server's certificate judged by this tool's [`trust::PinAuthenticator`]: refused unless a fingerprint is
//!    pinned or `--insecure-trust-any` is given, and its handshake signature verified either way;
//! 3. `CredSSP` with NTLM over the TLS stream ([`nla`]), credentials from the environment or a prompt;
//! 4. the basic settings exchange up to `State::Active` by [`rdpkit::session::Session`], then a hold so the first
//!    screens arrive;
//! 5. a redacted [`rdpkit::trace::Trace`] and, on request, the [`rdpkit::screen::Screen`] as a PNG or PPM written by
//!    [`png`] (no image crate).
//!
//! Std only apart from the two path dependencies, `rdpkit` and `tlskit`; `unsafe` is forbidden. The library stays
//! sans-I/O and never depends on this crate. One run against a Windows Server 2025 lab guest reached the active state
//! and drew its desktop (`docs/notes/live-nla.md`); that is one server and one account. The loopback tests run the
//! whole path against an in-process server built from tlskit's server test peers and rdpkit's own `CredSSP` server
//! (`docs/unverified.md`, `docs/tlskit-gaps.md`).
//!
//! Secrets: [`nla::Credentials`] is redacted in `Debug`, comes from the environment or a prompt (never the command
//! line), and is passed to nothing but the `CredSSP` client and the Client Info builder. The trace stores no payload
//! octet, the `CredSSP` messages and TLS records are traced only by `--wire-trace` and then as a skeleton (lengths, small
//! integers, never contents: [`wiretrace`]), and every error string is built from static text
//! and `io::ErrorKind`.

pub mod app;
pub mod avcrecord;
pub mod card;
pub mod channels;
pub mod cli;
pub mod devices;
pub mod dispchan;
pub mod driver;
pub mod gateway;
pub mod gfx;
pub mod kdc;
pub mod licclient;
pub mod liveprobe;
pub mod multitransport;
pub mod nla;
pub mod output;
pub mod png;
pub mod rawdump;
pub mod reconnect;
pub mod resize;
pub mod rng;
pub mod script;
pub mod share;
pub mod tlschan;
pub mod trust;
pub mod view;
pub mod wiretrace;

pub use driver::{Options, Outcome, fingerprint_report, monotonic_ms, run};
pub use nla::Credentials;
pub use output::{ScreenFormat, inside_git_repo, summary, write_outputs};
pub use rng::SharedRng;
pub use trust::{Fingerprint, TrustPolicy};
