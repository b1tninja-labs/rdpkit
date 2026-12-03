//! Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs.
//!
//! `rdpkit` is *sans-I/O*: it encodes and decodes PDUs and owns no socket, timer or thread.
//! Transport (including the Hyper-V socket route, which no official document describes) stays
//! outside the core. Every layout is read from the specification through `primarysource` and
//! recorded in `docs/sources.md`; no specification text is held here.
#![no_std]

extern crate alloc;

pub mod bulk;
pub mod caps;
pub mod channel;
pub mod clearcodec;
pub mod clip;
pub mod credssp;
pub mod display;
pub mod dvc;
pub mod egfx;
pub mod fastpath;
pub mod gcc;
pub mod info;
pub mod input;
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
pub mod update;
pub mod usb;
pub mod webauthn;
pub mod x224;

mod error;

pub use error::Error;
