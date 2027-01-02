//! The joint between `rdpconnect` and `rdpkit-pcsc`: the [`CardSource`] that puts this computer's smart card readers
//! behind `--host-smartcard`.
//!
//! It is a package of its own because of what a dependency would cost `rdpconnect`: Cargo reads the manifest of an
//! optional path dependency even when its feature is off, so every tool that depends on `rdpconnect` would need a
//! `pcsckit` checkout, and `rdpconnect` is meant for crates.io while `rdpkit-pcsc` is not published.

use rdpconnect::card::CardSource;
use rdpkit_pcsc::{PcscBackend, finished_requests};

/// A source of [`PcscBackend`]s with the backend's own limits left on: no `SetAttrib`, and only the `Control` codes of
/// PIN entry features. Nothing reaches the PC/SC service until the server makes a call.
#[must_use]
pub fn card_source() -> CardSource {
    CardSource::new(PcscBackend::new, finished_requests)
}
