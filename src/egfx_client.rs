//! A sans-I/O client driver for the graphics pipeline virtual channel (MS-RDPEGFX 3.3).
//!
//! [`EgfxClient`] plugs into [`DvcManager`](crate::dvc_manager::DvcManager) as a
//! [`DvcHandler`] under [`egfx::CHANNEL_NAME`]. It advertises the capability sets the caller chose
//! (3.3.5.18), validates the server's confirmation against them (3.3.5.19), keeps the
//! offscreen surfaces, the bitmap cache, the surface-to-output mapping and the graphics output
//! buffer (3.3.1.4 to 3.3.1.8), applies the drawing commands (3.3.5.1 to 3.3.5.15) and answers
//! every `RDPGFX_END_FRAME_PDU` with a `RDPGFX_FRAME_ACKNOWLEDGE_PDU` (3.3.5.12, 3.3.5.13). Nothing
//! here does I/O: replies are returned from [`DvcHandler::message`], and the one message the
//! driver must send without being asked (the capabilities advertisement, because
//! [`DvcHandler::open`] cannot return octets) waits in [`EgfxClient::take_outgoing`].
//!
//! # Pixels
//!
//! Decoded: `AVC420` when the caller supplies a decoder ([`EgfxClient::with_avc420_decoder`], [`crate::avc420`]);
//! `Uncompressed`, `ClearCodec` ([`crate::clearcodec`]), `RemoteFX` ([`crate::rfx`]),
//! planar ([`crate::planar`], rows top-down here, unlike the Bitmap Update path) and
//! `RemoteFX` Progressive ([`crate::progressive`]) for tiles the existing decoder turns into pixels.
//! Everything else (alpha, `AVC420` without a decoder, `AVC444`, `AVC444v2`, an unlisted codec id) produces an
//! [`Event::Unsupported`], leaves the surface untouched and marks the frame as not fully decoded.
//! Scaled output mappings are applied (nearest neighbour); window mappings are recorded
//! ([`EgfxClient::window_mappings`]). A persistent cache can be offered and imported
//! ([`EgfxConfig::with_persistent_cache`]), the capabilities re-advertised after a 10.3 or later
//! confirmation ([`EgfxClient::readvertise`]) and `QoE` acknowledgements sent
//! ([`EgfxConfig::with_qoe`]).
//!
//! # AVC420
//!
//! Without a decoder, a configuration made by [`EgfxConfig::new`] does not advertise AVC: it forces `AVC_DISABLED` on
//! every capability set that has the bit and refuses a set that cannot disable AVC (version 10.1) or asks for it.
//! [`EgfxConfig::advertise_exactly`] promises what the caller wrote, decoder or not.
//!
//! With a decoder the advertisement is derived from the configured sets ([`EgfxDriver::advertised`]): version 8 is
//! kept as it is; version 8.1 gains `SMALL_CACHE | AVC420_ENABLED` (added when not listed, then with the `THINCLIENT` of a version 8
//! set), the combinations 2.2.3.2
//! lists; every version 10 and later set is left out, because the server confirms the highest set it supports
//! (3.2.5.19) and such a set either carries no AVC (`AVC_DISABLED`) or promises `AVC444`, which is not decoded. So
//! the bitmap cache is 16 MB, no `QoE` acknowledgement is sent and [`EgfxDriver::readvertise`] is not available. A
//! caller that wants other sets uses [`EgfxConfig::advertise_exactly`], which sends them unchanged and reports what
//! is unusual about them as [`Event::CapsWarning`].
//!
//! The picture is converted by [`crate::avc420`] and written only inside the region rectangles of the command
//! (clipped to the surface), RGB only. `destRect` does not place or clip anything. When a command cannot be painted
//! (a metablock that does not parse, a decoder error, planes too small, a rectangle that is empty or reaches past the
//! decoded picture, more than [`EgfxLimits::max_rects`] rectangles, the work budget) nothing of it is written: the
//! surface keeps what it had, the frame counts as not fully decoded and [`Event::Avc420Failed`] says why. With the
//! default [`EgfxConfig::with_ack_undecoded`] the frame is still acknowledged, so the server believes the client has
//! it and later frames change only their own regions: the refused regions stay stale until the server paints them
//! again.
//!
//! # Acknowledgement policy
//!
//! Stated by the specification: an acknowledgement MUST follow an end-frame PDU unless the
//! client opted out (2.2.2.13); `frameId` is that of the end-frame (3.3.5.13); `queueDepth` is the
//! count of unprocessed buffered bytes, 0 when unavailable, `0xFFFFFFFF` to stop acknowledging
//! (2.2.2.13); the output copy happens before the acknowledgement (3.3.5.12).
//!
//! Chosen here (the text is silent): `queueDepth` comes from [`QueueDepthPolicy`]; after a
//! suspend acknowledgement no further ones are sent until the policy changes; `totalFramesDecoded`
//! counts the frames with every command applied, wrapping at 2^32; a frame holding a command that
//! was not applied is acknowledged anyway when [`EgfxConfig::with_ack_undecoded`] is true (the
//! default, because a server that is never acknowledged stalls) and the
//! [`Event::FrameAcknowledged`] says `complete: false`; with it false no acknowledgement is sent
//! and [`Event::FrameNotAcknowledged`] says why; commands outside a frame are applied but reach
//! the output buffer only at the next end-frame.
//!
//! # Errors without a panic
//!
//! [`DvcHandler`] cannot return an error, so every failure is an [`Event`]. A framing or
//! decompression failure, or a capability mismatch, ends the driver ([`EgfxClient::is_failed`]);
//! the caller should then close the channel. Anything inside one PDU skips that PDU only.

#![allow(clippy::many_single_char_names)] // x, y, w, h and r are the specification's own coordinates
#![allow(clippy::single_match_else)] // the error arms record an event and return, which `if let` would bury

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::avc420::{Avc420Decoder, Avc420Stream, Avc420Unit};
use crate::bulk::Rdp8Decompressor;
use crate::clearcodec::ClearCodec;
use crate::dvc_manager::DvcHandler;
use crate::egfx::{
    self, CACHE_ENTRIES_LIMIT, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC_THINCLIENT,
    CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SCALEDMAP_DISABLE, CAPS_FLAG_SMALL_CACHE,
    CAPS_FLAG_THINCLIENT, CacheEntryMetadata, CapSet, CodecId, Header, MAX_GRAPHICS_DIMENSION, Pdu,
    PixelFormat, SUSPEND_FRAME_ACKNOWLEDGEMENT, SegmentedData, WireToSurface1,
};
use crate::{planar, progressive, rfx};

/// Size of the bitmap cache with the default flags (3.3.1.4).
const CACHE_LARGE: usize = 100 << 20;
/// Size of the bitmap cache with `THINCLIENT`, `SMALL_CACHE` or version 10.3 (3.3.1.4).
const CACHE_SMALL: usize = 16 << 20;
/// Slots of the large cache (3.3.1.4).
const SLOTS_LARGE: u16 = 25_600;
/// Slots of the small cache (3.3.1.4).
const SLOTS_SMALL: u16 = 4_096;
/// Collapse the output damage list to its bounding box beyond this many rectangles.
const MAX_DAMAGE_RECTS: usize = 256;

/// What goes into `queueDepth` of a frame acknowledgement (2.2.2.13). The choice is the caller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueDepthPolicy {
    /// `QUEUE_DEPTH_UNAVAILABLE` (0): no information.
    Unavailable,
    /// A fixed byte count; `0xFFFFFFFF` is clamped to `0xFFFFFFFE` (use [`Self::Suspend`]).
    Fixed(u32),
    /// The octets of the channel message left after the end-frame PDU (0 when none).
    PendingBytes,
    /// Send one acknowledgement with `SUSPEND_FRAME_ACKNOWLEDGEMENT`, then none.
    Suspend,
}

/// Bounds of one driver. The specification states none except the cache sizes (3.3.1.4) and the
/// output edge (2.2.2.14); every number here is this crate's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgfxLimits {
    /// Most offscreen surfaces.
    pub max_surfaces: usize,
    /// Total octets of all offscreen surfaces.
    pub max_surface_bytes: usize,
    /// Octets of the bitmap cache; the negotiated size (16 or 100 MiB) is the other bound.
    pub max_cache_bytes: usize,
    /// Octets of the graphics output buffer.
    pub max_output_bytes: usize,
    /// Largest channel message after decompression.
    pub max_message_bytes: usize,
    /// Pixels one channel message may fill, copy or decode.
    pub max_work_pixels: u64,
    /// Rectangles or points one command may carry.
    pub max_rects: usize,
    /// Progressive codec contexts.
    pub max_codec_contexts: usize,
    /// Progressive tile contexts per codec context (a tile is about 61 KiB of state).
    pub max_progressive_tiles: usize,
    /// Events queued before the oldest is dropped.
    pub max_events: usize,
}

impl Default for EgfxLimits {
    fn default() -> Self {
        Self {
            max_surfaces: 1024,
            max_surface_bytes: 256 << 20,
            max_cache_bytes: CACHE_LARGE,
            max_output_bytes: 128 << 20,
            max_message_bytes: 16 << 20,
            max_work_pixels: 32 << 20,
            max_rects: 8192,
            max_codec_contexts: 8,
            max_progressive_tiles: 512,
            max_events: 256,
        }
    }
}

/// The caller's choices for one driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgfxConfig {
    caps: Vec<CapSet>,
    queue_depth: QueueDepthPolicy,
    ack_undecoded: bool,
    limits: EgfxLimits,
    qoe: bool,
    persistent: Vec<PersistentEntry>,
    /// The sets go out as given, whatever the decoder ([`Self::advertise_exactly`]).
    exact: bool,
}

/// One bitmap of the caller's persistent cache (3.3.1.5, offline storage that outlives the connection).
///
/// The specification gives an entry a `cacheKey` and a `bitmapLength` (2.2.2.16.1) and does not say
/// how the bitmap is stored; this driver holds it as `width * height * 4` octets B, G, R, A, rows
/// from the top (unverified against a live peer), and offers `bitmapLength` as that octet count.
#[derive(Clone, PartialEq, Eq)]
pub struct PersistentEntry {
    /// `cacheKey`.
    pub key: u64,
    /// Bitmap width in pixels.
    pub width: u16,
    /// Bitmap height in pixels.
    pub height: u16,
    /// `width * height * 4` octets, B, G, R, A.
    pub bgra: Vec<u8>,
}

impl core::fmt::Debug for PersistentEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistentEntry")
            .field("key", &self.key)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// A surface-to-window mapping (3.3.1.15, 3.3.5.20, 3.3.5.23). The driver records it; the RAIL window
/// itself is not modelled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowMapping {
    /// `surfaceId`.
    pub surface_id: u16,
    /// `windowId` (a RAIL window).
    pub window_id: u64,
    /// `mappedWidth`.
    pub mapped_width: u32,
    /// `mappedHeight`.
    pub mapped_height: u32,
    /// `targetWidth` and `targetHeight` of a scaled mapping, `None` for an unscaled one.
    pub target: Option<(u32, u32)>,
}

impl EgfxConfig {
    /// Advertise `caps` (versions and flags chosen by the caller).
    ///
    /// Without a decoder AVC is not claimed (with one, see the module documentation): a version 10 or later set gets `AVC_DISABLED` added, a version 10.7
    /// set also `SCALEDMAP_DISABLE` (scaled mappings are not applied), and a set that asks for
    /// `AVC420_ENABLED` or `AVC_THINCLIENT` is refused.
    ///
    /// # Errors
    /// [`Error::Invalid`] for no set, a repeated version (3.3.5.18), a set that asks for AVC, a
    /// version 10.1 set (it has no flag to disable AVC), or a version this crate does not list.
    pub fn new(caps: Vec<CapSet>) -> Result<Self, Error> {
        if caps.is_empty() {
            return Err(Error::Invalid("no capability set"));
        }
        let mut out: Vec<CapSet> = Vec::with_capacity(caps.len());
        for c in caps {
            let c = normalise(&c)?;
            if out.iter().any(|o| o.version() == c.version()) {
                return Err(Error::Invalid("capability set listed twice"));
            }
            out.push(c);
        }
        Ok(Self {
            caps: out,
            queue_depth: QueueDepthPolicy::Unavailable,
            ack_undecoded: true,
            limits: EgfxLimits::default(),
            qoe: false,
            persistent: Vec::new(),
            exact: false,
        })
    }

    /// Advertise `caps` exactly as given: nothing added, removed or refused for what it asks of the codecs, with or
    /// without an `AVC420` decoder. The caller then answers for the promise: a version 10 or later set without
    /// `AVC_DISABLED` lets the server send `AVC444`, which this crate does not decode, and `AVC420` advertised without
    /// a decoder is not painted. The driver reports such choices as [`Event::CapsWarning`] and goes on.
    ///
    /// # Errors
    /// [`Error::Invalid`] for no set or a repeated version, which 3.3.5.18 forbids.
    pub fn advertise_exactly(caps: Vec<CapSet>) -> Result<Self, Error> {
        if caps.is_empty() {
            return Err(Error::Invalid("no capability set"));
        }
        for (i, c) in caps.iter().enumerate() {
            if caps[..i].iter().any(|o| o.version() == c.version()) {
                return Err(Error::Invalid("capability set listed twice"));
            }
        }
        Ok(Self {
            caps,
            queue_depth: QueueDepthPolicy::Unavailable,
            ack_undecoded: true,
            limits: EgfxLimits::default(),
            qoe: false,
            persistent: Vec::new(),
            exact: true,
        })
    }

    /// Send a `RDPGFX_QOE_FRAME_ACKNOWLEDGE_PDU` after the acknowledgement of every end-frame
    /// (default false). Only sent once a version 10, 10.2 or later set is confirmed (2.2.2.21 forbids
    /// it otherwise). Timestamps come from [`EgfxDriver::set_time_ms`].
    #[must_use]
    pub fn with_qoe(mut self, on: bool) -> Self {
        self.qoe = on;
        self
    }

    /// The persistent bitmap cache to offer (3.3.5.16) right after each capabilities confirmation.
    ///
    /// # Errors
    /// [`Error::Invalid`] for `CACHE_ENTRIES_LIMIT` or more entries, an entry with a zero side or
    /// whose octets are not `width * height * 4`.
    pub fn with_persistent_cache(mut self, entries: Vec<PersistentEntry>) -> Result<Self, Error> {
        if entries.len() >= usize::from(CACHE_ENTRIES_LIMIT) {
            return Err(Error::Invalid("persistent cache entry count"));
        }
        for e in &entries {
            let n = usize::from(e.width) * usize::from(e.height) * 4;
            if n == 0 || e.bgra.len() != n {
                return Err(Error::Invalid("persistent cache entry size"));
            }
        }
        self.persistent = entries;
        Ok(self)
    }

    /// The `queueDepth` policy (default [`QueueDepthPolicy::Unavailable`]).
    #[must_use]
    pub fn with_queue_depth(mut self, policy: QueueDepthPolicy) -> Self {
        self.queue_depth = policy;
        self
    }

    /// Whether a frame with an unapplied command is still acknowledged (default true).
    #[must_use]
    pub fn with_ack_undecoded(mut self, ack: bool) -> Self {
        self.ack_undecoded = ack;
        self
    }

    /// Replace the bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: EgfxLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The configured capability sets, after normalisation. An `AVC420` decoder changes what is sent
    /// ([`EgfxDriver::advertised`]).
    #[must_use]
    pub fn caps(&self) -> &[CapSet] {
        &self.caps
    }
}

fn normalise(c: &CapSet) -> Result<CapSet, Error> {
    let avc = CAPS_FLAG_AVC420_ENABLED | CAPS_FLAG_AVC_THINCLIENT;
    Ok(match *c {
        CapSet::V8(f) => {
            if f & avc != 0 {
                return Err(Error::Invalid("AVC is not decoded"));
            }
            CapSet::V8(f)
        }
        CapSet::V81(f) => {
            if f & avc != 0 {
                return Err(Error::Invalid("AVC is not decoded"));
            }
            CapSet::V81(f)
        }
        CapSet::V101 | CapSet::Unknown { .. } => {
            return Err(Error::Invalid("capability set cannot disable AVC"));
        }
        CapSet::V10(f)
        | CapSet::V102(f)
        | CapSet::V103(f)
        | CapSet::V104(f)
        | CapSet::V105(f)
        | CapSet::V106(f)
        | CapSet::V107(f) => {
            if f & avc != 0 {
                return Err(Error::Invalid("AVC is not decoded"));
            }
            let mut f = f | CAPS_FLAG_AVC_DISABLED;
            if matches!(*c, CapSet::V107(_)) {
                f |= CAPS_FLAG_SCALEDMAP_DISABLE;
            }
            with_flags(c, f)
        }
    })
}

/// The advertisement of a driver that has an `AVC420` decoder: 8 and 8.1 only, 8.1 offering `AVC420`.
fn avc420_caps(caps: &[CapSet]) -> Vec<CapSet> {
    let offer = CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED;
    let mut out: Vec<CapSet> = caps
        .iter()
        .filter_map(|c| match c {
            CapSet::V8(f) => Some(CapSet::V8(*f)),
            CapSet::V81(f) => Some(CapSet::V81(f | offer)),
            _ => None,
        })
        .collect();
    if !out.iter().any(|c| matches!(c, CapSet::V81(_))) {
        // The server takes the highest set, so a thin-client choice made on version 8 goes with it (2.2.3.1).
        let thin = caps
            .iter()
            .any(|c| matches!(c, CapSet::V8(f) if f & CAPS_FLAG_THINCLIENT != 0));
        out.push(CapSet::V81(
            offer | if thin { CAPS_FLAG_THINCLIENT } else { 0 },
        ));
    }
    out
}

/// What is unusual about sets the caller chose to send as they are.
fn caps_warnings(caps: &[CapSet], decoder: bool) -> Vec<&'static str> {
    let mut v10_avc = false;
    let mut v10_off = false;
    let mut avc420 = false;
    let mut alone = false;
    for c in caps {
        match c {
            CapSet::V8(_) | CapSet::Unknown { .. } => {}
            CapSet::V81(f) => {
                if f & CAPS_FLAG_AVC420_ENABLED != 0 {
                    avc420 = true;
                    alone |= f & CAPS_FLAG_SMALL_CACHE == 0;
                }
            }
            _ => {
                if flags_of(c).is_some_and(|f| f & CAPS_FLAG_AVC_DISABLED != 0) {
                    v10_off = true;
                } else {
                    v10_avc = true;
                }
            }
        }
    }
    let mut out = Vec::new();
    if v10_avc {
        out.push(
            "a version 10 or later set without AVC_DISABLED promises AVC444, which is not decoded",
        );
    }
    if !decoder && (avc420 || v10_avc) {
        out.push("AVC420 is advertised and there is no decoder");
    }
    if decoder && v10_off {
        out.push("a version 10 or later set with AVC_DISABLED outranks 8.1 and carries no AVC");
    }
    if decoder && !avc420 && !v10_avc {
        out.push("there is a decoder and no set offers AVC420");
    }
    if alone {
        out.push("AVC420_ENABLED without SMALL_CACHE is not a combination 2.2.3.2 lists");
    }
    out
}

fn with_flags(c: &CapSet, f: u32) -> CapSet {
    match c {
        CapSet::V10(_) => CapSet::V10(f),
        CapSet::V102(_) => CapSet::V102(f),
        CapSet::V103(_) => CapSet::V103(f),
        CapSet::V104(_) => CapSet::V104(f),
        CapSet::V105(_) => CapSet::V105(f),
        CapSet::V106(_) => CapSet::V106(f),
        CapSet::V107(_) => CapSet::V107(f),
        other => other.clone(),
    }
}

fn flags_of(c: &CapSet) -> Option<u32> {
    match c {
        CapSet::V8(f)
        | CapSet::V81(f)
        | CapSet::V10(f)
        | CapSet::V102(f)
        | CapSet::V103(f)
        | CapSet::V104(f)
        | CapSet::V105(f)
        | CapSet::V106(f)
        | CapSet::V107(f) => Some(*f),
        CapSet::V101 | CapSet::Unknown { .. } => None,
    }
}

/// Something the driver did or refused. Read with [`EgfxClient::take_events`]; the queue is
/// bounded by [`EgfxLimits::max_events`] and the oldest events go first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server's confirmation was accepted.
    CapsConfirmed(CapSet),
    /// The sets given to [`EgfxConfig::advertise_exactly`] promise something this driver cannot do, or are
    /// outside what the specification lists. Reported at each advertisement; nothing is refused.
    CapsWarning(&'static str),
    /// An `AVC420` command was not painted and the surface keeps what it had (see the module documentation).
    Avc420Failed {
        /// The target surface.
        surface_id: u16,
        /// Why; a decoder's own text when it failed.
        reason: &'static str,
    },
    /// The confirmation did not match what was advertised; the driver has ended.
    CapsMismatch(&'static str),
    /// The output buffer was resized by `RDPGFX_RESET_GRAPHICS_PDU`.
    GraphicsReset {
        /// New width.
        width: u32,
        /// New height.
        height: u32,
    },
    /// A frame acknowledgement was emitted.
    FrameAcknowledged {
        /// `frameId`.
        frame_id: u32,
        /// `queueDepth` sent.
        queue_depth: u32,
        /// `totalFramesDecoded` sent.
        total_frames_decoded: u32,
        /// False when a command of the frame was not applied.
        complete: bool,
    },
    /// No acknowledgement was sent for an end-frame.
    FrameNotAcknowledged {
        /// `frameId` of the end-frame.
        frame_id: u32,
        /// Why.
        reason: &'static str,
    },
    /// The persistent cache reply was applied: this many entries now sit in their slots.
    CacheImported {
        /// Entries copied from the persistent cache into the bitmap cache.
        entries: usize,
    },
    /// The capabilities were advertised again and the channel state reset (3.3.5.19).
    Readvertised,
    /// A command or payload this driver does not decode. The pixels were not drawn.
    Unsupported {
        /// The target surface, where the command names one.
        surface_id: Option<u16>,
        /// The codec, where the command has one.
        codec: Option<CodecId>,
        /// What was not handled.
        what: &'static str,
    },
    /// A command was refused (unknown surface or slot, a bound, a decode failure).
    Dropped(&'static str),
    /// A PDU that did not decode was skipped.
    Malformed(&'static str),
    /// A sequencing irregularity that was tolerated.
    Protocol(&'static str),
    /// The driver ended; close the channel.
    Failed(&'static str),
}

/// A rectangle of the output buffer, right and bottom exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRect {
    /// Left edge.
    pub left: u32,
    /// Top edge.
    pub top: u32,
    /// Right edge, exclusive.
    pub right: u32,
    /// Bottom edge, exclusive.
    pub bottom: u32,
}

/// A read-only view of one offscreen surface for [`EgfxClient::with_surface`].
#[derive(Debug, Clone, Copy)]
pub struct SurfaceView<'a> {
    /// Width in pixels.
    pub width: u16,
    /// Height in pixels.
    pub height: u16,
    /// The pixel format given at creation.
    pub pixel_format: PixelFormat,
    /// `width * height * 4` octets, B, G, R, A per pixel, rows from the top.
    pub bgra: &'a [u8],
}

/// A read-only view of the graphics output buffer for [`EgfxClient::with_output`].
#[derive(Debug, Clone, Copy)]
pub struct OutputView<'a> {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `width * height * 4` octets, B, G, R, A (0xFF) per pixel, rows from the top.
    pub bgra: &'a [u8],
}

// ---------------------------------------------------------------------------------------------
// Pixel storage

#[derive(Debug, Clone, Copy)]
struct Area {
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
}

impl Area {
    fn union(self, o: Self) -> Self {
        Self {
            left: self.left.min(o.left),
            top: self.top.min(o.top),
            right: self.right.max(o.right),
            bottom: self.bottom.max(o.bottom),
        }
    }

    fn pixels(self) -> u64 {
        to_u64(self.right - self.left) * to_u64(self.bottom - self.top)
    }
}

fn to_u64(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

fn to_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn merge(a: Option<Area>, b: Option<Area>) -> Option<Area> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.union(b)),
        (a, b) => a.or(b),
    }
}

/// A 32 bpp B, G, R, A bitmap.
#[derive(Clone)]
struct Bitmap {
    w: usize,
    h: usize,
    xrgb: bool,
    data: Vec<u8>,
}

impl Bitmap {
    fn new(w: usize, h: usize, xrgb: bool) -> Self {
        let mut data = vec![0u8; w * h * 4];
        if xrgb {
            for px in data.chunks_exact_mut(4) {
                px[3] = 0xFF;
            }
        }
        Self { w, h, xrgb, data }
    }

    fn bytes(&self) -> usize {
        self.data.len()
    }

    /// The part of the `w` by `h` rectangle at `(x, y)` inside the bitmap.
    fn clip(&self, x: i64, y: i64, w: usize, h: usize) -> Option<Area> {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = x.saturating_add(to_i64(w)).min(to_i64(self.w));
        let y1 = y.saturating_add(to_i64(h)).min(to_i64(self.h));
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Area {
            left: usize::try_from(x0).ok()?,
            top: usize::try_from(y0).ok()?,
            right: usize::try_from(x1).ok()?,
            bottom: usize::try_from(y1).ok()?,
        })
    }

    /// Copy `src` (`w` by `h`, B, G, R, A) to `(x, y)`; `rgb_only` keeps the destination alpha.
    fn blit(
        &mut self,
        x: i64,
        y: i64,
        w: usize,
        h: usize,
        src: &[u8],
        rgb_only: bool,
    ) -> Option<Area> {
        if src.len() != w.checked_mul(h)?.checked_mul(4)? {
            return None;
        }
        let a = self.clip(x, y, w, h)?;
        let n = if rgb_only { 3 } else { 4 };
        for row in a.top..a.bottom {
            let sy = usize::try_from(to_i64(row) - y).ok()?;
            for col in a.left..a.right {
                let sx = usize::try_from(to_i64(col) - x).ok()?;
                let s = (sy * w + sx) * 4;
                let d = (row * self.w + col) * 4;
                self.data[d..d + n].copy_from_slice(&src[s..s + n]);
                if self.xrgb {
                    self.data[d + 3] = 0xFF;
                }
            }
        }
        Some(a)
    }

    fn fill(&mut self, x: i64, y: i64, w: usize, h: usize, bgra: [u8; 4]) -> Option<Area> {
        let a = self.clip(x, y, w, h)?;
        let px = if self.xrgb {
            [bgra[0], bgra[1], bgra[2], 0xFF]
        } else {
            bgra
        };
        for row in a.top..a.bottom {
            for col in a.left..a.right {
                let d = (row * self.w + col) * 4;
                self.data[d..d + 4].copy_from_slice(&px);
            }
        }
        Some(a)
    }

    /// The pixels of the clipped rectangle with its origin.
    fn extract(&self, l: u16, t: u16, r: u16, b: u16) -> Option<(Area, Vec<u8>)> {
        let w = usize::from(r.checked_sub(l)?);
        let h = usize::from(b.checked_sub(t)?);
        let a = self.clip(i64::from(l), i64::from(t), w, h)?;
        let mut out = Vec::with_capacity((a.right - a.left) * (a.bottom - a.top) * 4);
        for row in a.top..a.bottom {
            let s = (row * self.w + a.left) * 4;
            out.extend_from_slice(&self.data[s..s + (a.right - a.left) * 4]);
        }
        Some((a, out))
    }
}

struct CacheEntry {
    bitmap: Bitmap,
}

struct Frame {
    id: u32,
    incomplete: u32,
    start_ms: u32,
}

// ---------------------------------------------------------------------------------------------
// The driver

/// The name a command is counted under ([`EgfxDriver::command_counts`]).
fn command_name(pdu: &Pdu) -> &'static str {
    match pdu {
        Pdu::WireToSurface1(w) => match w.codec {
            CodecId::Uncompressed => "WireToSurface1/Uncompressed",
            CodecId::CaVideo => "WireToSurface1/CaVideo",
            CodecId::ClearCodec => "WireToSurface1/ClearCodec",
            CodecId::CaProgressive => "WireToSurface1/CaProgressive",
            CodecId::Planar => "WireToSurface1/Planar",
            CodecId::Avc420 => "WireToSurface1/Avc420",
            CodecId::Alpha => "WireToSurface1/Alpha",
            CodecId::Avc444 => "WireToSurface1/Avc444",
            CodecId::Avc444V2 => "WireToSurface1/Avc444V2",
        },
        Pdu::WireToSurface2 { .. } => "WireToSurface2/CaProgressive",
        Pdu::DeleteEncodingContext { .. } => "DeleteEncodingContext",
        Pdu::SolidFill { .. } => "SolidFill",
        Pdu::SurfaceToSurface { .. } => "SurfaceToSurface",
        Pdu::SurfaceToCache { .. } => "SurfaceToCache",
        Pdu::CacheToSurface { .. } => "CacheToSurface",
        Pdu::EvictCacheEntry { .. } => "EvictCacheEntry",
        Pdu::CreateSurface { .. } => "CreateSurface",
        Pdu::DeleteSurface { .. } => "DeleteSurface",
        Pdu::StartFrame { .. } => "StartFrame",
        Pdu::EndFrame { .. } => "EndFrame",
        Pdu::FrameAcknowledge { .. } => "FrameAcknowledge",
        Pdu::ResetGraphics { .. } => "ResetGraphics",
        Pdu::MapSurfaceToOutput { .. } => "MapSurfaceToOutput",
        Pdu::CacheImportOffer { .. } => "CacheImportOffer",
        Pdu::CacheImportReply { .. } => "CacheImportReply",
        Pdu::CapsAdvertise { .. } => "CapsAdvertise",
        Pdu::CapsConfirm { .. } => "CapsConfirm",
        Pdu::MapSurfaceToWindow { .. } => "MapSurfaceToWindow",
        Pdu::QoeFrameAcknowledge { .. } => "QoeFrameAcknowledge",
        Pdu::MapSurfaceToScaledOutput { .. } => "MapSurfaceToScaledOutput",
        Pdu::MapSurfaceToScaledWindow { .. } => "MapSurfaceToScaledWindow",
    }
}

/// The driver state. Most callers use [`EgfxClient`], which wraps it for registration with a
/// [`DvcManager`](crate::dvc_manager::DvcManager); this type is public for a caller that routes
/// the channel itself.
pub struct EgfxDriver {
    cfg: EgfxConfig,
    /// The sets that go on the wire: the configured ones, or what an `AVC420` decoder derives from them.
    advertised: Vec<CapSet>,
    avc420: Option<Box<dyn Avc420Decoder>>,
    channel: Option<u32>,
    confirmed: Option<CapSet>,
    outgoing: Vec<Vec<u8>>,
    events: VecDeque<Event>,
    events_dropped: u64,
    failed: bool,
    rdp8: Rdp8Decompressor,
    clear: ClearCodec,
    surfaces: BTreeMap<u16, Bitmap>,
    surface_formats: BTreeMap<u16, PixelFormat>,
    cache: BTreeMap<u16, CacheEntry>,
    cache_limit: usize,
    cache_slots: u16,
    mapped: BTreeMap<u16, (u32, u32)>,
    scaled: BTreeMap<u16, (u32, u32)>,
    windows: BTreeMap<u64, WindowMapping>,
    offered: usize,
    now_ms: u32,
    touched: BTreeMap<u16, Area>,
    output: Option<Bitmap>,
    damage: Vec<OutputRect>,
    contexts: BTreeMap<(u16, u32), progressive::Decoder>,
    /// The tile state of the codec context a surface deleted last: a context made afterwards starts from it
    /// (see `wire_to_surface_2`).
    prior: BTreeMap<u16, progressive::Decoder>,
    frame: Option<Frame>,
    total_frames: u32,
    suspended: bool,
    work: u64,
    commands: BTreeMap<&'static str, u32>,
}

impl core::fmt::Debug for EgfxDriver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EgfxDriver")
            .field("channel", &self.channel)
            .field("confirmed", &self.confirmed)
            .field("surfaces", &self.surfaces.len())
            .field("cache_slots", &self.cache.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl EgfxDriver {
    /// A driver that has not seen its channel open yet.
    #[must_use]
    pub fn new(cfg: EgfxConfig) -> Self {
        Self {
            advertised: cfg.caps.clone(),
            avc420: None,
            cfg,
            channel: None,
            confirmed: None,
            outgoing: Vec::new(),
            events: VecDeque::new(),
            events_dropped: 0,
            failed: false,
            rdp8: Rdp8Decompressor::new(),
            clear: ClearCodec::new(),
            surfaces: BTreeMap::new(),
            surface_formats: BTreeMap::new(),
            cache: BTreeMap::new(),
            cache_limit: 0,
            cache_slots: 0,
            mapped: BTreeMap::new(),
            scaled: BTreeMap::new(),
            windows: BTreeMap::new(),
            offered: 0,
            now_ms: 0,
            touched: BTreeMap::new(),
            output: None,
            damage: Vec::new(),
            contexts: BTreeMap::new(),
            prior: BTreeMap::new(),
            frame: None,
            total_frames: 0,
            suspended: false,
            work: 0,
            commands: BTreeMap::new(),
        }
    }

    /// As [`Self::new`], with a decoder for `AVC420`: the advertisement offers it (see the module documentation).
    #[must_use]
    pub fn with_avc420_decoder(cfg: EgfxConfig, decoder: Box<dyn Avc420Decoder>) -> Self {
        let mut d = Self::new(cfg);
        if !d.cfg.exact {
            d.advertised = avc420_caps(&d.cfg.caps);
        }
        d.avc420 = Some(decoder);
        d
    }

    /// The capability sets the driver puts in its advertisement.
    #[must_use]
    pub fn advertised(&self) -> &[CapSet] {
        &self.advertised
    }

    fn warn_caps(&mut self) {
        if self.cfg.exact {
            for w in caps_warnings(&self.advertised, self.avc420.is_some()) {
                self.push_event(Event::CapsWarning(w));
            }
        }
    }

    /// Change the `queueDepth` policy; a suspended driver acknowledges again from the next
    /// end-frame unless the new policy is [`QueueDepthPolicy::Suspend`].
    pub fn set_queue_depth_policy(&mut self, policy: QueueDepthPolicy) {
        self.cfg.queue_depth = policy;
    }

    /// The channel opened. Returns false (refuse) when a channel is already bound. Queues the
    /// capabilities advertisement (3.3.5.18).
    pub fn open(&mut self, channel_id: u32) -> bool {
        if self.channel.is_some() {
            return false;
        }
        self.reset_state();
        self.channel = Some(channel_id);
        let pdu = Pdu::CapsAdvertise {
            caps_sets: self.advertised.clone(),
        };
        match pdu.encode() {
            Ok(b) => {
                self.outgoing.push(b);
                self.warn_caps();
                true
            }
            Err(_) => {
                self.channel = None;
                false
            }
        }
    }

    /// The channel closed: all state is dropped.
    pub fn closed(&mut self, channel_id: u32) {
        if self.channel == Some(channel_id) {
            self.channel = None;
            self.reset_state();
        }
    }

    /// Advertise the capabilities again and reset the channel state (3.3.5.19). Allowed only while
    /// the channel is open and a version 10.3 or later set is confirmed. The advertisement waits in
    /// [`Self::take_outgoing`]; every server message is ignored (with an event) until the next
    /// confirmation. Surfaces, cache, mappings, output and codec state are dropped; the persistent
    /// cache of the configuration is kept and offered again after the new confirmation.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the channel is not open, the driver ended, or the confirmed set is
    /// older than 10.3.
    pub fn readvertise(&mut self) -> Result<(), Error> {
        let allowed = self.channel.is_some()
            && !self.failed
            && matches!(
                self.confirmed,
                Some(
                    CapSet::V103(_)
                        | CapSet::V104(_)
                        | CapSet::V105(_)
                        | CapSet::V106(_)
                        | CapSet::V107(_)
                )
            );
        if !allowed {
            return Err(Error::Invalid(
                "re-advertise needs an open channel and a 10.3 or later confirmation",
            ));
        }
        let bytes = Pdu::CapsAdvertise {
            caps_sets: self.advertised.clone(),
        }
        .encode()?;
        self.reset_state();
        self.outgoing.push(bytes);
        self.push_event(Event::Readvertised);
        self.warn_caps();
        Ok(())
    }

    /// The caller's clock in milliseconds, read at each start-frame and end-frame for the `QoE`
    /// acknowledgement. Only differences matter; the first value sent defines the origin (2.2.2.21).
    pub fn set_time_ms(&mut self, now: u32) {
        self.now_ms = now;
    }

    /// The surface-to-window mappings, by window id.
    #[must_use]
    pub fn window_mappings(&self) -> Vec<WindowMapping> {
        self.windows.values().copied().collect()
    }

    fn reset_state(&mut self) {
        self.confirmed = None;
        self.outgoing.clear();
        self.failed = false;
        self.rdp8.reset();
        self.clear = ClearCodec::new();
        if let Some(d) = self.avc420.as_mut() {
            d.reset();
        }
        self.surfaces.clear();
        self.surface_formats.clear();
        self.cache.clear();
        self.cache_limit = 0;
        self.cache_slots = 0;
        self.mapped.clear();
        self.scaled.clear();
        self.windows.clear();
        self.offered = 0;
        self.touched.clear();
        self.output = None;
        self.damage.clear();
        self.contexts.clear();
        self.prior.clear();
        self.frame = None;
        self.total_frames = 0;
        self.suspended = false;
    }

    /// Messages to send on the channel that no incoming message prompted: take them after
    /// [`DvcHandler::open`] ran and send each with
    /// [`DvcManager::send`](crate::dvc_manager::DvcManager::send).
    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.outgoing)
    }

    /// Drain the event queue.
    pub fn take_events(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }

    /// Events dropped because the queue was full.
    #[must_use]
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    /// Whether the driver ended; close the channel.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// The confirmed capability set, once accepted.
    #[must_use]
    pub fn confirmed(&self) -> Option<&CapSet> {
        self.confirmed.as_ref()
    }

    /// Frames fully applied since the channel opened (`totalFramesDecoded`).
    #[must_use]
    pub fn frames_decoded(&self) -> u32 {
        self.total_frames
    }

    /// How many commands of each kind the server sent since the driver was made, whether or not they were applied.
    /// A `WireToSurface` command is counted under the codec it names (`WireToSurface1/ClearCodec`). Diagnostics: it
    /// shows which codecs a peer actually uses.
    #[must_use]
    pub fn command_counts(&self) -> &BTreeMap<&'static str, u32> {
        &self.commands
    }

    /// The ids of the surfaces held.
    #[must_use]
    pub fn surface_ids(&self) -> Vec<u16> {
        self.surfaces.keys().copied().collect()
    }

    /// A view of one surface.
    #[must_use]
    pub fn surface(&self, id: u16) -> Option<SurfaceView<'_>> {
        let s = self.surfaces.get(&id)?;
        Some(SurfaceView {
            width: u16::try_from(s.w).ok()?,
            height: u16::try_from(s.h).ok()?,
            pixel_format: *self.surface_formats.get(&id)?,
            bgra: &s.data,
        })
    }

    /// The output origin a surface is mapped to.
    #[must_use]
    pub fn mapping(&self, id: u16) -> Option<(u32, u32)> {
        self.mapped.get(&id).copied()
    }

    /// A view of the graphics output buffer, once `ResetGraphics` sized it.
    #[must_use]
    pub fn output(&self) -> Option<OutputView<'_>> {
        let o = self.output.as_ref()?;
        Some(OutputView {
            width: u32::try_from(o.w).ok()?,
            height: u32::try_from(o.h).ok()?,
            bgra: &o.data,
        })
    }

    /// The output rectangles changed since the last call.
    pub fn take_damage(&mut self) -> Vec<OutputRect> {
        core::mem::take(&mut self.damage)
    }

    fn push_event(&mut self, e: Event) {
        if self.events.len() >= self.cfg.limits.max_events.max(1) {
            self.events.pop_front();
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
        self.events.push_back(e);
    }

    fn fail(&mut self, why: &'static str) {
        self.failed = true;
        self.push_event(Event::Failed(why));
    }

    /// Record that a command of the current frame was not applied.
    fn incomplete(&mut self, e: Event) {
        if let Some(f) = self.frame.as_mut() {
            f.incomplete = f.incomplete.saturating_add(1);
        }
        self.push_event(e);
    }

    fn charge(&mut self, px: u64) -> bool {
        if px > self.work {
            return false;
        }
        self.work -= px;
        true
    }

    fn touch(&mut self, id: u16, a: Option<Area>) {
        if let Some(a) = a {
            let merged = merge(self.touched.get(&id).copied(), Some(a));
            if let Some(m) = merged {
                self.touched.insert(id, m);
            }
        }
    }

    fn surfaces_bytes(&self) -> usize {
        self.surfaces.values().map(Bitmap::bytes).sum()
    }

    fn cache_bytes(&self) -> usize {
        self.cache.values().map(|e| e.bitmap.bytes()).sum()
    }

    /// One reassembled channel message. Returns the messages to send back (frame
    /// acknowledgements). Never panics; failures become [`Event`]s.
    pub fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.channel != Some(channel_id) || self.failed {
            return out;
        }
        self.work = self.cfg.limits.max_work_pixels;
        let Ok(sd) = SegmentedData::decode(data) else {
            self.fail("segmented data framing");
            return out;
        };
        if let SegmentedData::Multipart {
            uncompressed_size, ..
        } = &sd
        {
            let too_big = usize::try_from(*uncompressed_size)
                .map_or(true, |n| n > self.cfg.limits.max_message_bytes);
            if too_big {
                self.fail("message above the size bound");
                return out;
            }
        }
        let Ok(bytes) = sd.into_bytes_with(&mut self.rdp8) else {
            self.fail("bulk decompression");
            return out;
        };
        if bytes.len() > self.cfg.limits.max_message_bytes {
            self.fail("message above the size bound");
            return out;
        }
        let mut at = 0;
        while at < bytes.len() && !self.failed {
            let rest = &bytes[at..];
            let Ok(h) = Header::decode(rest) else {
                self.fail("graphics PDU framing");
                break;
            };
            let n = usize::try_from(h.pdu_length).unwrap_or(rest.len());
            match Pdu::decode(rest) {
                Ok((pdu, used)) => {
                    at += used;
                    self.apply(pdu, bytes.len() - at, &mut out);
                }
                Err(Error::Unsupported(_)) => {
                    at += n;
                    self.incomplete(Event::Unsupported {
                        surface_id: None,
                        codec: None,
                        what: "graphics command id",
                    });
                }
                Err(Error::Invalid("codec id")) => {
                    at += n;
                    self.incomplete(Event::Unsupported {
                        surface_id: None,
                        codec: None,
                        what: "codec id",
                    });
                }
                Err(_) => {
                    at += n;
                    self.incomplete(Event::Malformed("graphics PDU"));
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_lines)] // one flat arm per command, as in the specification
    fn apply(&mut self, pdu: Pdu, remaining: usize, out: &mut Vec<Vec<u8>>) {
        *self.commands.entry(command_name(&pdu)).or_insert(0) += 1;
        if let Pdu::CapsConfirm { caps_set } = pdu {
            self.confirm(caps_set, out);
            return;
        }
        if self.confirmed.is_none() {
            self.push_event(Event::Protocol(
                "command before the capabilities confirmation",
            ));
            return;
        }
        match pdu {
            Pdu::ResetGraphics { width, height, .. } => self.reset_graphics(width, height),
            Pdu::CreateSurface {
                surface_id,
                width,
                height,
                pixel_format,
            } => {
                self.create_surface(surface_id, width, height, pixel_format);
            }
            Pdu::DeleteSurface { surface_id } => {
                if self.surfaces.remove(&surface_id).is_none() {
                    self.push_event(Event::Protocol("delete of an unknown surface"));
                }
                self.surface_formats.remove(&surface_id);
                self.mapped.remove(&surface_id);
                self.scaled.remove(&surface_id);
                self.windows.retain(|_, m| m.surface_id != surface_id);
                self.touched.remove(&surface_id);
                self.contexts.retain(|&(s, _), _| s != surface_id);
                self.prior.remove(&surface_id);
                if let Some(d) = self.avc420.as_mut() {
                    d.forget(surface_id);
                }
            }
            Pdu::MapSurfaceToOutput {
                surface_id,
                output_origin_x,
                output_origin_y,
            } => {
                if let Some(s) = self.surfaces.get(&surface_id) {
                    let full = Area {
                        left: 0,
                        top: 0,
                        right: s.w,
                        bottom: s.h,
                    };
                    self.mapped
                        .insert(surface_id, (output_origin_x, output_origin_y));
                    self.scaled.remove(&surface_id);
                    self.touch(surface_id, Some(full));
                } else {
                    self.incomplete(Event::Dropped("map of an unknown surface"));
                }
            }
            Pdu::MapSurfaceToScaledOutput {
                surface_id,
                output_origin_x,
                output_origin_y,
                target_width,
                target_height,
            } => self.map_scaled_output(
                surface_id,
                (output_origin_x, output_origin_y),
                (target_width, target_height),
            ),
            Pdu::MapSurfaceToWindow {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
            } => self.map_window(WindowMapping {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
                target: None,
            }),
            Pdu::MapSurfaceToScaledWindow {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
                target_width,
                target_height,
            } => self.map_window(WindowMapping {
                surface_id,
                window_id,
                mapped_width,
                mapped_height,
                target: Some((target_width, target_height)),
            }),
            Pdu::SolidFill {
                surface_id,
                fill_pixel,
                rects,
            } => {
                self.solid_fill(surface_id, fill_pixel, &rects);
            }
            Pdu::SurfaceToSurface {
                surface_id_src,
                surface_id_dest,
                rect_src,
                dest_pts,
            } => {
                self.surface_to_surface(surface_id_src, surface_id_dest, rect_src, &dest_pts);
            }
            Pdu::SurfaceToCache {
                surface_id,
                cache_slot,
                rect_src,
                ..
            } => {
                self.surface_to_cache(surface_id, cache_slot, rect_src);
            }
            Pdu::CacheToSurface {
                cache_slot,
                surface_id,
                dest_pts,
            } => {
                self.cache_to_surface(cache_slot, surface_id, &dest_pts);
            }
            Pdu::EvictCacheEntry { cache_slot } => {
                if self.cache.remove(&cache_slot).is_none() {
                    self.push_event(Event::Protocol("evict of an empty cache slot"));
                }
            }
            Pdu::WireToSurface1(w) => self.wire_to_surface_1(&w),
            Pdu::WireToSurface2 {
                surface_id,
                codec_context_id,
                bitmap_data,
                ..
            } => {
                self.wire_to_surface_2(surface_id, codec_context_id, &bitmap_data);
            }
            Pdu::DeleteEncodingContext {
                surface_id,
                codec_context_id,
            } => {
                if let Some(d) = self.contexts.remove(&(surface_id, codec_context_id)) {
                    // The state a deleted context leaves is kept for the next one its surface makes, and
                    // for at most `max_codec_contexts` surfaces at a time (the oldest surface id goes
                    // first): a tile set is up to `max_progressive_tiles` times 61 KiB, so one for every
                    // surface would multiply the memory the live contexts are limited to
                    // (`tests/robustness_7.rs`).
                    while !self.prior.contains_key(&surface_id)
                        && self.prior.len() >= self.cfg.limits.max_codec_contexts.max(1)
                    {
                        self.prior.pop_first();
                    }
                    self.prior.insert(surface_id, d);
                }
            }
            Pdu::StartFrame { frame_id, .. } => {
                if self.frame.is_some() {
                    self.push_event(Event::Protocol("start of a frame inside a frame"));
                }
                self.frame = Some(Frame {
                    id: frame_id,
                    incomplete: 0,
                    start_ms: self.now_ms,
                });
            }
            Pdu::EndFrame { frame_id } => self.end_frame(frame_id, remaining, out),
            Pdu::CacheImportReply { cache_slots } => self.import_reply(&cache_slots),
            // Client-to-server PDUs: nothing to apply.
            Pdu::FrameAcknowledge { .. }
            | Pdu::CacheImportOffer { .. }
            | Pdu::CapsAdvertise { .. }
            | Pdu::QoeFrameAcknowledge { .. } => {
                self.push_event(Event::Protocol("client-to-server PDU from the server"));
            }
            Pdu::CapsConfirm { .. } => {}
        }
    }

    fn confirm(&mut self, caps_set: CapSet, out: &mut Vec<Vec<u8>>) {
        if self.confirmed.is_some() {
            self.push_event(Event::Protocol("repeated capabilities confirmation"));
            return;
        }
        let why = self.check_confirm(&caps_set);
        if let Some(why) = why {
            self.push_event(Event::CapsMismatch(why));
            self.failed = true;
            return;
        }
        let flags = flags_of(&caps_set).unwrap_or(0);
        let small = matches!(caps_set, CapSet::V103(_))
            || flags & (CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE) != 0;
        let (bytes, slots) = if small {
            (CACHE_SMALL, SLOTS_SMALL)
        } else {
            (CACHE_LARGE, SLOTS_LARGE)
        };
        self.cache_limit = bytes.min(self.cfg.limits.max_cache_bytes);
        self.cache_slots = slots;
        self.push_event(Event::CapsConfirmed(caps_set.clone()));
        self.confirmed = Some(caps_set);
        self.offer_persistent_cache(out);
    }

    /// 3.3.5.16: enumerate the persistent cache in an offer. When it is sent is a choice (the text
    /// is silent): right after the confirmation, so the cache size it refers to is settled.
    fn offer_persistent_cache(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.cfg.persistent.is_empty() {
            return;
        }
        let entries: Vec<CacheEntryMetadata> = self
            .cfg
            .persistent
            .iter()
            .map(|e| CacheEntryMetadata {
                cache_key: e.key,
                bitmap_length: u32::try_from(e.bgra.len()).unwrap_or(u32::MAX),
            })
            .collect();
        let n = entries.len();
        match (Pdu::CacheImportOffer { entries }).encode() {
            Ok(b) => {
                out.push(b);
                self.offered = n;
            }
            Err(_) => self.push_event(Event::Dropped("cache import offer")),
        }
    }

    /// 3.3.5.17: the first `importedEntriesCount` offered entries go to the slots the reply names.
    fn import_reply(&mut self, slots: &[u16]) {
        if self.offered == 0 {
            self.push_event(Event::Protocol("cache import reply without an offer"));
            return;
        }
        if slots.len() > self.offered {
            self.push_event(Event::Protocol("cache import reply names too many entries"));
            return;
        }
        self.offered = 0;
        let mut imported = 0usize;
        for (i, &slot) in slots.iter().enumerate() {
            let Some(e) = self.cfg.persistent.get(i) else {
                break;
            };
            if slot == 0 || slot > self.cache_slots {
                self.push_event(Event::Dropped("cache slot out of range"));
                continue;
            }
            let old = self.cache.get(&slot).map_or(0, |c| c.bitmap.bytes());
            if self.cache_bytes() - old + e.bgra.len() > self.cache_limit {
                self.push_event(Event::Dropped("bitmap cache above its size"));
                continue;
            }
            let bitmap = Bitmap {
                w: usize::from(e.width),
                h: usize::from(e.height),
                xrgb: false,
                data: e.bgra.clone(),
            };
            self.cache.insert(slot, CacheEntry { bitmap });
            imported += 1;
        }
        self.push_event(Event::CacheImported { entries: imported });
    }

    /// 3.3.5.22: map a surface to the output buffer scaled to `target`. The scaling is nearest
    /// neighbour (the text names no filter).
    fn map_scaled_output(&mut self, id: u16, origin: (u32, u32), target: (u32, u32)) {
        let Some(s) = self.surfaces.get(&id) else {
            self.incomplete(Event::Dropped("map of an unknown surface"));
            return;
        };
        if target.0 == 0 || target.1 == 0 {
            self.incomplete(Event::Dropped("scaled mapping target size"));
            return;
        }
        let full = Area {
            left: 0,
            top: 0,
            right: s.w,
            bottom: s.h,
        };
        self.mapped.insert(id, origin);
        self.scaled.insert(id, target);
        self.touch(id, Some(full));
    }

    /// 3.3.5.20 and 3.3.5.23: record the mapping of a surface region to a RAIL window.
    fn map_window(&mut self, m: WindowMapping) {
        if !self.surfaces.contains_key(&m.surface_id) {
            self.incomplete(Event::Dropped("window map of an unknown surface"));
            return;
        }
        if m.target.is_some_and(|(w, h)| w == 0 || h == 0) {
            self.incomplete(Event::Dropped("scaled mapping target size"));
            return;
        }
        if !self.windows.contains_key(&m.window_id)
            && self.windows.len() >= self.cfg.limits.max_surfaces
        {
            self.incomplete(Event::Dropped("too many window mappings"));
            return;
        }
        self.windows.insert(m.window_id, m);
    }

    /// Why a confirmation is refused, or `None`. Beyond "the version was advertised" (3.2.5.19)
    /// this is a choice: the confirmation may not carry a flag that was not advertised, and may
    /// not enable AVC or scaled mapping that the advertisement turned off.
    fn check_confirm(&self, c: &CapSet) -> Option<&'static str> {
        if matches!(c, CapSet::Unknown { .. }) {
            return Some("confirmed capability set is not listed");
        }
        let Some(adv) = self.advertised.iter().find(|a| a.version() == c.version()) else {
            return Some("confirmed version was not advertised");
        };
        let (Some(got), Some(asked)) = (flags_of(c), flags_of(adv)) else {
            // Version 10.1 has no flags; it is advertised only when the caller chose to (`advertise_exactly`).
            return (*c != CapSet::V101).then_some("confirmed capability set has no flags");
        };
        if got & !asked != 0 {
            return Some("confirmed flags were not advertised");
        }
        if matches!(c, CapSet::V8(_) | CapSet::V81(_)) {
            // `AVC420_ENABLED` can only be confirmed when it was advertised (above).
            return None;
        }
        // What the advertisement turned off stays off.
        if asked & CAPS_FLAG_AVC_DISABLED & !got != 0 {
            return Some("confirmation enables AVC");
        }
        if matches!(c, CapSet::V107(_)) && asked & CAPS_FLAG_SCALEDMAP_DISABLE & !got != 0 {
            return Some("confirmation enables scaled mapping");
        }
        None
    }

    fn reset_graphics(&mut self, width: u32, height: u32) {
        let (Ok(w), Ok(h)) = (usize::try_from(width), usize::try_from(height)) else {
            self.incomplete(Event::Dropped("graphics reset size"));
            return;
        };
        let max = usize::try_from(MAX_GRAPHICS_DIMENSION).unwrap_or(usize::MAX);
        let bytes = w.checked_mul(h).and_then(|p| p.checked_mul(4));
        let ok = w > 0
            && h > 0
            && w <= max
            && h <= max
            && bytes.is_some_and(|b| b <= self.cfg.limits.max_output_bytes);
        if !ok {
            self.incomplete(Event::Dropped("graphics reset size"));
            return;
        }
        self.output = Some(Bitmap::new(w, h, true));
        self.damage.clear();
        self.damage.push(OutputRect {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        });
        // The mappings stay (3.3.5.14 only resizes the buffer): copy the surfaces again.
        let ids: Vec<u16> = self.mapped.keys().copied().collect();
        for id in ids {
            if let Some(s) = self.surfaces.get(&id) {
                let full = Area {
                    left: 0,
                    top: 0,
                    right: s.w,
                    bottom: s.h,
                };
                self.touch(id, Some(full));
            }
        }
        self.push_event(Event::GraphicsReset { width, height });
    }

    fn create_surface(&mut self, id: u16, width: u16, height: u16, format: PixelFormat) {
        let (w, h) = (usize::from(width), usize::from(height));
        let max = usize::try_from(MAX_GRAPHICS_DIMENSION).unwrap_or(usize::MAX);
        let old = self.surfaces.get(&id).map_or(0, Bitmap::bytes);
        let new = w.checked_mul(h).and_then(|p| p.checked_mul(4));
        let fits = w > 0
            && h > 0
            && w <= max
            && h <= max
            && new.is_some_and(|n| {
                self.surfaces_bytes() - old + n <= self.cfg.limits.max_surface_bytes
            });
        let count_ok =
            self.surfaces.contains_key(&id) || self.surfaces.len() < self.cfg.limits.max_surfaces;
        if !fits || !count_ok {
            self.incomplete(Event::Dropped("surface above a bound"));
            return;
        }
        self.surfaces
            .insert(id, Bitmap::new(w, h, format == PixelFormat::Xrgb8888));
        self.surface_formats.insert(id, format);
        self.contexts.retain(|&(s, _), _| s != id);
        self.prior.remove(&id);
        if let Some(d) = self.avc420.as_mut() {
            d.forget(id);
        }
        let full = Area {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        if self.mapped.contains_key(&id) {
            self.touch(id, Some(full));
        }
    }

    fn solid_fill(&mut self, id: u16, c: egfx::Color32, rects: &[egfx::Rect16]) {
        if rects.len() > self.cfg.limits.max_rects {
            self.incomplete(Event::Dropped("too many fill rectangles"));
            return;
        }
        let Some(s) = self.surfaces.get(&id) else {
            self.incomplete(Event::Dropped("fill of an unknown surface"));
            return;
        };
        let mut cost = 0u64;
        for r in rects {
            let w = usize::from(r.right.saturating_sub(r.left));
            let h = usize::from(r.bottom.saturating_sub(r.top));
            if let Some(a) = s.clip(i64::from(r.left), i64::from(r.top), w, h) {
                cost = cost.saturating_add(a.pixels());
            }
        }
        if !self.charge(cost) {
            self.incomplete(Event::Dropped("work budget"));
            return;
        }
        let Some(s) = self.surfaces.get_mut(&id) else {
            return;
        };
        let mut dirty = None;
        for r in rects {
            let w = usize::from(r.right.saturating_sub(r.left));
            let h = usize::from(r.bottom.saturating_sub(r.top));
            dirty = merge(
                dirty,
                s.fill(
                    i64::from(r.left),
                    i64::from(r.top),
                    w,
                    h,
                    [c.b, c.g, c.r, c.xa],
                ),
            );
        }
        self.touch(id, dirty);
    }

    fn surface_to_surface(&mut self, src: u16, dst: u16, r: egfx::Rect16, pts: &[egfx::Point16]) {
        if pts.len() > self.cfg.limits.max_rects {
            self.incomplete(Event::Dropped("too many copy points"));
            return;
        }
        if !self.surfaces.contains_key(&dst) {
            self.incomplete(Event::Dropped("copy to an unknown surface"));
            return;
        }
        let Some(s) = self.surfaces.get(&src) else {
            self.incomplete(Event::Dropped("copy from an unknown surface"));
            return;
        };
        let Some((a, px)) = s.extract(r.left, r.top, r.right, r.bottom) else {
            self.incomplete(Event::Dropped("copy source rectangle"));
            return;
        };
        let (w, h) = (a.right - a.left, a.bottom - a.top);
        if !self.charge(to_u64(w * h).saturating_mul(to_u64(pts.len()) + 1)) {
            self.incomplete(Event::Dropped("work budget"));
            return;
        }
        let Some(d) = self.surfaces.get_mut(&dst) else {
            return;
        };
        let mut dirty = None;
        for p in pts {
            let x = i64::from(p.x) + (to_i64(a.left) - i64::from(r.left));
            let y = i64::from(p.y) + (to_i64(a.top) - i64::from(r.top));
            dirty = merge(dirty, d.blit(x, y, w, h, &px, false));
        }
        self.touch(dst, dirty);
    }

    fn surface_to_cache(&mut self, id: u16, slot: u16, r: egfx::Rect16) {
        if slot == 0 || slot > self.cache_slots {
            self.incomplete(Event::Dropped("cache slot out of range"));
            return;
        }
        let Some(s) = self.surfaces.get(&id) else {
            self.incomplete(Event::Dropped("cache from an unknown surface"));
            return;
        };
        let Some((a, px)) = s.extract(r.left, r.top, r.right, r.bottom) else {
            self.incomplete(Event::Dropped("cache source rectangle"));
            return;
        };
        let xrgb = s.xrgb;
        let (w, h) = (a.right - a.left, a.bottom - a.top);
        if !self.charge(to_u64(w * h)) {
            self.incomplete(Event::Dropped("work budget"));
            return;
        }
        let old = self.cache.get(&slot).map_or(0, |e| e.bitmap.bytes());
        if self.cache_bytes() - old + px.len() > self.cache_limit {
            self.incomplete(Event::Dropped("bitmap cache above its size"));
            return;
        }
        self.cache.insert(
            slot,
            CacheEntry {
                bitmap: Bitmap {
                    w,
                    h,
                    xrgb,
                    data: px,
                },
            },
        );
    }

    fn cache_to_surface(&mut self, slot: u16, id: u16, pts: &[egfx::Point16]) {
        if pts.len() > self.cfg.limits.max_rects {
            self.incomplete(Event::Dropped("too many copy points"));
            return;
        }
        let Some(e) = self.cache.get(&slot) else {
            self.incomplete(Event::Dropped("cache slot is empty"));
            return;
        };
        let (w, h) = (e.bitmap.w, e.bitmap.h);
        let Some(d) = self.surfaces.get(&id) else {
            self.incomplete(Event::Dropped("cache to an unknown surface"));
            return;
        };
        let mut cost = 0u64;
        for p in pts {
            if let Some(a) = d.clip(i64::from(p.x), i64::from(p.y), w, h) {
                cost = cost.saturating_add(a.pixels());
            }
        }
        if !self.charge(cost) {
            self.incomplete(Event::Dropped("work budget"));
            return;
        }
        let (Some(d), Some(e)) = (self.surfaces.get_mut(&id), self.cache.get(&slot)) else {
            return;
        };
        let mut dirty = None;
        for p in pts {
            dirty = merge(
                dirty,
                d.blit(i64::from(p.x), i64::from(p.y), w, h, &e.bitmap.data, false),
            );
        }
        self.touch(id, dirty);
    }

    fn unsupported(&mut self, id: u16, codec: Option<CodecId>, what: &'static str) {
        self.incomplete(Event::Unsupported {
            surface_id: Some(id),
            codec,
            what,
        });
    }

    fn wire_to_surface_1(&mut self, w: &WireToSurface1) {
        let id = w.surface_id;
        if !self.surfaces.contains_key(&id) {
            self.incomplete(Event::Dropped("bitmap for an unknown surface"));
            return;
        }
        if w.codec == CodecId::Avc420 && self.avc420.is_some() {
            self.wire_to_surface_avc420(w);
            return;
        }
        let r = w.dest_rect;
        let (Some(rw), Some(rh)) = (r.right.checked_sub(r.left), r.bottom.checked_sub(r.top))
        else {
            self.incomplete(Event::Malformed("destRect"));
            return;
        };
        if rw == 0 || rh == 0 {
            self.incomplete(Event::Malformed("destRect"));
            return;
        }
        let (x, y) = (i64::from(r.left), i64::from(r.top));
        let (pw, ph) = (usize::from(rw), usize::from(rh));
        if !self.charge(to_u64(pw * ph)) {
            self.incomplete(Event::Dropped("work budget"));
            return;
        }
        let dirty = match w.codec {
            CodecId::Uncompressed => match w.uncompressed_pixels() {
                Ok(px) => self
                    .surfaces
                    .get_mut(&id)
                    .and_then(|s| s.blit(x, y, pw, ph, px, true)),
                Err(_) => {
                    self.incomplete(Event::Malformed("uncompressed bitmap"));
                    return;
                }
            },
            CodecId::ClearCodec => match self.clear.decode(&w.bitmap_data, rw, rh) {
                Ok(px) => self
                    .surfaces
                    .get_mut(&id)
                    .and_then(|s| s.blit(x, y, pw, ph, &px, true)),
                Err(_) => {
                    self.incomplete(Event::Dropped("ClearCodec stream"));
                    return;
                }
            },
            CodecId::CaVideo => match self.paint_rfx(id, x, y, &w.bitmap_data) {
                Ok(a) => a,
                Err(_) => {
                    self.incomplete(Event::Dropped("RemoteFX stream"));
                    return;
                }
            },
            CodecId::Planar => match planar::decode(&w.bitmap_data, pw, ph) {
                Ok(px) => {
                    // The stream's first row is the TOP row on this path. Captured from Windows
                    // Server 2025, 2026-12-05: a graphics pipeline rectangle came out upside down
                    // when flipped, and exact (716,800 pixels) when not, while the Bitmap Update path
                    // (display.rs) is bottom-up and was pixel-exact against the same server
                    // (docs/notes/live-pixels.md).
                    self.surfaces
                        .get_mut(&id)
                        .and_then(|s| s.blit(x, y, pw, ph, &px, true))
                }
                Err(_) => {
                    self.incomplete(Event::Dropped("planar stream"));
                    return;
                }
            },
            CodecId::Alpha => {
                self.unsupported(id, Some(w.codec), "alpha codec");
                return;
            }
            CodecId::Avc420 | CodecId::Avc444 | CodecId::Avc444V2 => {
                self.unsupported(id, Some(w.codec), "AVC codec");
                return;
            }
            CodecId::CaProgressive => {
                self.unsupported(
                    id,
                    Some(w.codec),
                    "progressive codec in WIRE_TO_SURFACE_PDU_1",
                );
                return;
            }
        };
        self.touch(id, dirty);
    }

    /// An `AVC420` command for a surface that exists, with a decoder present.
    fn wire_to_surface_avc420(&mut self, w: &WireToSurface1) {
        // Taken out so that the picture may borrow from the decoder while the surfaces change.
        let Some(mut dec) = self.avc420.take() else {
            return;
        };
        if let Err(reason) = self.paint_avc420(dec.as_mut(), w) {
            self.incomplete(Event::Avc420Failed {
                surface_id: w.surface_id,
                reason,
            });
        }
        self.avc420 = Some(dec);
    }

    /// Decode, validate everything, then write the region rectangles; an error writes nothing.
    fn paint_avc420(
        &mut self,
        dec: &mut dyn Avc420Decoder,
        w: &WireToSurface1,
    ) -> Result<(), &'static str> {
        let id = w.surface_id;
        let Ok(stream) = Avc420Stream::decode(&w.bitmap_data) else {
            dec.rejected(id, &w.bitmap_data);
            return Err("metablock");
        };
        // The decoder sees every frame whose metablock parses: its later pictures refer to this one.
        let frame = dec
            .decode(&Avc420Unit {
                surface_id: id,
                dest_rect: w.dest_rect,
                bitmap_data: &w.bitmap_data,
                regions: &stream.regions,
                bitstream: stream.bitstream,
            })
            .map_err(|e| e.0)?;
        frame.check().map_err(|_| "decoder planes")?;
        if stream.regions.len() > self.cfg.limits.max_rects {
            return Err("too many region rectangles");
        }
        let Some(s) = self.surfaces.get(&id) else {
            return Err("unknown surface");
        };
        let mut areas = Vec::with_capacity(stream.regions.len());
        let mut cost = 0u64;
        for region in &stream.regions {
            let r = region.rect;
            if r.left >= r.right || r.top >= r.bottom {
                return Err("empty or inverted region rectangle");
            }
            let (rw, rh) = (usize::from(r.right - r.left), usize::from(r.bottom - r.top));
            let Some(a) = s.clip(i64::from(r.left), i64::from(r.top), rw, rh) else {
                continue;
            };
            if a.right > frame.width || a.bottom > frame.height {
                return Err("region rectangle outside the picture");
            }
            cost = cost.saturating_add(a.pixels());
            areas.push(a);
        }
        if !self.charge(cost) {
            return Err("work budget");
        }
        let Some(s) = self.surfaces.get_mut(&id) else {
            return Err("unknown surface");
        };
        let mut dirty = None;
        for a in areas {
            for row in a.top..a.bottom {
                for col in a.left..a.right {
                    // Picture pixel (x, y) is surface pixel (x, y); inside the picture by the check above.
                    let Some([r, g, b]) = frame.rgb(col, row) else {
                        continue;
                    };
                    let d = (row * s.w + col) * 4;
                    s.data[d..d + 3].copy_from_slice(&[b, g, r]);
                    if s.xrgb {
                        s.data[d + 3] = 0xFF;
                    }
                }
            }
            dirty = merge(dirty, Some(a));
        }
        self.touch(id, dirty);
        Ok(())
    }

    /// Decode a `RemoteFX` message sequence into surface `id` with the tile grid at `(ox, oy)`,
    /// clipping each tile to the preceding region's rectangles (MS-RDPRFX 3.1.8.2.6). All tiles
    /// decode before anything is written; the work is charged per tile.
    fn paint_rfx(&mut self, id: u16, ox: i64, oy: i64, data: &[u8]) -> Result<Option<Area>, Error> {
        let messages = rfx::parse_messages(data)?;
        let mut rects: Vec<rfx::Rect> = Vec::new();
        let mut work: Vec<(Vec<rfx::Rect>, Vec<rfx::DecodedTile>)> = Vec::new();
        for m in &messages {
            match m {
                rfx::Message::Region(r) => rects.clone_from(&r.rects),
                rfx::Message::TileSet(ts) => {
                    let n = to_u64(ts.tiles.len()).saturating_mul(to_u64(rfx::TILE_COEFFS));
                    if !self.charge(n) {
                        return Err(Error::TooLong("work budget"));
                    }
                    work.push((rects.clone(), rfx::decode_tileset(ts)?));
                }
                _ => {}
            }
        }
        let Some(s) = self.surfaces.get_mut(&id) else {
            return Ok(None);
        };
        let mut dirty = None;
        for (clip, tiles) in &work {
            for t in tiles {
                let mut px = Vec::with_capacity(t.pixels.len() * 4);
                let mut keep = Vec::with_capacity(t.pixels.len());
                for (i, v) in t.pixels.iter().enumerate() {
                    let x = i64::from(t.x) + to_i64(i % rfx::TILE_SIZE);
                    let y = i64::from(t.y) + to_i64(i / rfx::TILE_SIZE);
                    let inside = clip.is_empty()
                        || clip.iter().any(|r| {
                            x >= i64::from(r.x)
                                && x < i64::from(r.x) + i64::from(r.width)
                                && y >= i64::from(r.y)
                                && y < i64::from(r.y) + i64::from(r.height)
                        });
                    let [_, r, g, b] = v.to_be_bytes();
                    px.extend_from_slice(&[b, g, r, 0xFF]);
                    keep.push(inside);
                }
                dirty = merge(
                    dirty,
                    blit_masked(
                        s,
                        ox + i64::from(t.x),
                        oy + i64::from(t.y),
                        rfx::TILE_SIZE,
                        &px,
                        &keep,
                    ),
                );
            }
        }
        Ok(dirty)
    }

    fn wire_to_surface_2(&mut self, id: u16, ctx: u32, data: &[u8]) {
        if !self.surfaces.contains_key(&id) {
            self.incomplete(Event::Dropped("bitmap for an unknown surface"));
            return;
        }
        let key = (id, ctx);
        if !self.contexts.contains_key(&key) {
            if self.contexts.len() >= self.cfg.limits.max_codec_contexts {
                self.incomplete(Event::Dropped("too many codec contexts"));
                return;
            }
            // Windows Server 2025 makes a new codec context for almost every update and deletes it
            // after, and sends first-pass tiles flagged `RFX_TILE_DIFFERENCE` in the new one: they are
            // differences from the tile as the surface last had it. A context that started empty drew
            // those tiles as the difference alone (grey blocks, a dark band; 2 of 6 live runs had a
            // block wrong by up to 244 per channel, none of 4 after this seeding). The new context
            // therefore starts from the state of the last one the surface deleted (moved, not copied). Captured 2026-12-05
            // (`docs/notes/live-pixels.md`); the text read does not say it.
            // The state moves to the new context (a copy would cost the whole tile set again for each
            // create and delete the server sends, a few octets of input each).
            let dec = self.prior.remove(&id).unwrap_or_else(|| {
                progressive::Decoder::with_limits(
                    progressive::DEFAULT_MAX_TILES_PER_CALL,
                    self.cfg.limits.max_progressive_tiles,
                )
            });
            self.contexts.insert(key, dec);
        }
        let Some(dec) = self.contexts.get_mut(&key) else {
            return;
        };
        let applied = match dec.process(data) {
            Ok(o) => o.applied,
            Err(_) => {
                self.incomplete(Event::Dropped("progressive stream"));
                return;
            }
        };
        let clip = progressive_clip(data);
        let tile_px = to_u64(rfx::TILE_COEFFS);
        let mut dirty = None;
        let mut refused = false;
        let mut skipped = false;
        for t in &applied {
            let x = i64::from(t.x_idx) * to_i64(rfx::TILE_SIZE);
            let y = i64::from(t.y_idx) * to_i64(rfx::TILE_SIZE);
            let keep = tile_mask(x, y, &clip);
            // One unit per pixel, and one per row of every rectangle that touches the tile.
            let cost = tile_px.saturating_add(to_u64(keep.rows));
            if !self.charge(cost) {
                refused = true;
                break;
            }
            if !keep.any {
                continue;
            }
            let Some(state) = self
                .contexts
                .get(&key)
                .and_then(|d| d.tile(t.x_idx, t.y_idx))
            else {
                continue;
            };
            let Ok(pixels) = state.pixels() else {
                skipped = true;
                continue;
            };
            let px = tile_bgra(&pixels);
            if let Some(s) = self.surfaces.get_mut(&id) {
                let drawn = blit_masked(s, x, y, rfx::TILE_SIZE, &px, &keep.mask);
                dirty = merge(dirty, drawn.and_then(|a| keep.within(a, x, y)));
            }
        }
        self.touch(id, dirty);
        if skipped {
            self.unsupported(
                id,
                Some(CodecId::CaProgressive),
                "progressive tile with a zero quantization factor",
            );
        }
        if refused {
            self.incomplete(Event::Dropped("work budget"));
        }
    }

    fn end_frame(&mut self, frame_id: u32, remaining: usize, out: &mut Vec<Vec<u8>>) {
        let (incomplete, start_ms) = match self.frame.take() {
            Some(f) => {
                if f.id != frame_id {
                    self.push_event(Event::Protocol("end-frame id differs from the start-frame"));
                }
                (f.incomplete, f.start_ms)
            }
            None => {
                self.push_event(Event::Protocol("end-frame without a start-frame"));
                (0, self.now_ms)
            }
        };
        // 3.3.5.12: the output copy comes first, then the acknowledgement.
        self.flush_to_output();
        let complete = incomplete == 0;
        if complete {
            self.total_frames = self.total_frames.wrapping_add(1);
        }
        self.acknowledge(frame_id, complete, remaining, out);
        self.qoe_acknowledge(frame_id, start_ms, out);
    }

    /// 3.3.5.21: the `QoE` acknowledgement follows the frame acknowledgement. Chosen: the render time
    /// (`timeDiffEDR`) is 0 because a sans-I/O driver cannot observe it; `timeDiffSE` is 0 when
    /// above 65 seconds (the SHOULD of 2.2.2.21).
    fn qoe_acknowledge(&mut self, frame_id: u32, start_ms: u32, out: &mut Vec<Vec<u8>>) {
        let allowed = self.cfg.qoe
            && matches!(
                self.confirmed,
                Some(
                    CapSet::V10(_)
                        | CapSet::V102(_)
                        | CapSet::V103(_)
                        | CapSet::V104(_)
                        | CapSet::V105(_)
                        | CapSet::V106(_)
                        | CapSet::V107(_)
                )
            );
        if !allowed {
            return;
        }
        let se = u16::try_from(self.now_ms.wrapping_sub(start_ms)).unwrap_or(0);
        let pdu = Pdu::QoeFrameAcknowledge {
            frame_id,
            timestamp: start_ms,
            time_diff_se: se,
            time_diff_edr: 0,
        };
        match pdu.encode() {
            Ok(b) => out.push(b),
            Err(_) => self.fail("QoE acknowledgement encode"),
        }
    }

    fn acknowledge(
        &mut self,
        frame_id: u32,
        complete: bool,
        remaining: usize,
        out: &mut Vec<Vec<u8>>,
    ) {
        if !complete && !self.cfg.ack_undecoded {
            self.push_event(Event::FrameNotAcknowledged {
                frame_id,
                reason: "frame holds an undecoded command",
            });
            return;
        }
        let queue_depth = match self.cfg.queue_depth {
            QueueDepthPolicy::Unavailable => 0,
            QueueDepthPolicy::Fixed(n) => n.min(SUSPEND_FRAME_ACKNOWLEDGEMENT - 1),
            QueueDepthPolicy::PendingBytes => u32::try_from(remaining)
                .unwrap_or(u32::MAX)
                .min(SUSPEND_FRAME_ACKNOWLEDGEMENT - 1),
            QueueDepthPolicy::Suspend => {
                if self.suspended {
                    self.push_event(Event::FrameNotAcknowledged {
                        frame_id,
                        reason: "acknowledgements suspended",
                    });
                    return;
                }
                SUSPEND_FRAME_ACKNOWLEDGEMENT
            }
        };
        self.suspended = queue_depth == SUSPEND_FRAME_ACKNOWLEDGEMENT;
        let ack = Pdu::FrameAcknowledge {
            queue_depth,
            frame_id,
            total_frames_decoded: self.total_frames,
        };
        match ack.encode() {
            Ok(b) => {
                out.push(b);
                self.push_event(Event::FrameAcknowledged {
                    frame_id,
                    queue_depth,
                    total_frames_decoded: self.total_frames,
                    complete,
                });
            }
            Err(_) => self.fail("acknowledgement encode"),
        }
    }

    /// Copy the updated part of every mapped surface into the output buffer (3.3.5.12). Surfaces
    /// go in ascending id order (the text does not order overlapping mappings).
    fn flush_to_output(&mut self) {
        let touched = core::mem::take(&mut self.touched);
        let Some(out) = self.output.as_mut() else {
            return;
        };
        for (id, a) in touched {
            let (Some(&(ox, oy)), Some(s)) = (self.mapped.get(&id), self.surfaces.get(&id)) else {
                continue;
            };
            let (ox, oy) = (i64::from(ox), i64::from(oy));
            if let Some(&(tw, th)) = self.scaled.get(&id) {
                let (Ok(tw), Ok(th)) = (usize::try_from(tw), usize::try_from(th)) else {
                    continue;
                };
                // Any change redraws the whole scaled surface; the cost is the clipped target.
                let cost = out.clip(ox, oy, tw, th).map_or(0, Area::pixels);
                if cost > self.work {
                    self.events.push_back(Event::Dropped("work budget"));
                    continue;
                }
                self.work -= cost;
                if let Some(d) = blit_scaled(out, s, ox, oy, tw, th) {
                    self.damage.push(OutputRect {
                        left: u32::try_from(d.left).unwrap_or(u32::MAX),
                        top: u32::try_from(d.top).unwrap_or(u32::MAX),
                        right: u32::try_from(d.right).unwrap_or(u32::MAX),
                        bottom: u32::try_from(d.bottom).unwrap_or(u32::MAX),
                    });
                }
                continue;
            }
            let w = a.right.min(s.w).saturating_sub(a.left);
            let h = a.bottom.min(s.h).saturating_sub(a.top);
            if w == 0 || h == 0 {
                continue;
            }
            let Some((_, px)) = s.extract(
                u16::try_from(a.left).unwrap_or(u16::MAX),
                u16::try_from(a.top).unwrap_or(u16::MAX),
                u16::try_from(a.left + w).unwrap_or(u16::MAX),
                u16::try_from(a.top + h).unwrap_or(u16::MAX),
            ) else {
                continue;
            };
            let dx = ox + to_i64(a.left);
            let dy = oy + to_i64(a.top);
            if let Some(d) = out.blit(dx, dy, w, h, &px, true) {
                let rect = OutputRect {
                    left: u32::try_from(d.left).unwrap_or(u32::MAX),
                    top: u32::try_from(d.top).unwrap_or(u32::MAX),
                    right: u32::try_from(d.right).unwrap_or(u32::MAX),
                    bottom: u32::try_from(d.bottom).unwrap_or(u32::MAX),
                };
                self.damage.push(rect);
            }
        }
        if self.damage.len() > MAX_DAMAGE_RECTS {
            let mut b = self.damage[0];
            for r in &self.damage {
                b.left = b.left.min(r.left);
                b.top = b.top.min(r.top);
                b.right = b.right.max(r.right);
                b.bottom = b.bottom.max(r.bottom);
            }
            self.damage.clear();
            self.damage.push(b);
        }
    }
}

/// Copy all of `src` into `dst` scaled to `tw` by `th` at `(x, y)`, nearest neighbour, RGB only.
fn blit_scaled(
    dst: &mut Bitmap,
    src: &Bitmap,
    x: i64,
    y: i64,
    tw: usize,
    th: usize,
) -> Option<Area> {
    let a = dst.clip(x, y, tw, th)?;
    let (wide, high) = (to_u64(tw), to_u64(th));
    for row in a.top..a.bottom {
        let dy = u64::try_from(to_i64(row) - y).ok()?;
        let sy = usize::try_from(dy * to_u64(src.h) / high)
            .ok()?
            .min(src.h - 1);
        for col in a.left..a.right {
            let dx = u64::try_from(to_i64(col) - x).ok()?;
            let sx = usize::try_from(dx * to_u64(src.w) / wide)
                .ok()?
                .min(src.w - 1);
            let s = (sy * src.w + sx) * 4;
            let d = (row * dst.w + col) * 4;
            dst.data[d..d + 3].copy_from_slice(&src.data[s..s + 3]);
            if dst.xrgb {
                dst.data[d + 3] = 0xFF;
            }
        }
    }
    Some(a)
}

/// The rectangles of every region that lies between a frame begin and a frame end of a progressive
/// stream (2.2.4.2.1.5: a region outside them is ignored). Regions of one frame share tiles, so the
/// clip of a tile is the union over the whole stream, not its own region's rectangles. A stream that
/// does not parse has none (the decoder refused it before this runs).
pub(crate) fn progressive_clip(data: &[u8]) -> Vec<rfx::Rect> {
    let Ok(blocks) = progressive::parse_blocks(data) else {
        return Vec::new();
    };
    let mut in_frame = false;
    let mut rects = Vec::new();
    for b in &blocks {
        match b {
            progressive::Block::FrameBegin { .. } => in_frame = true,
            progressive::Block::FrameEnd => in_frame = false,
            progressive::Block::Region(r) if in_frame => rects.extend_from_slice(&r.rects),
            _ => {}
        }
    }
    rects
}

/// A decoded progressive tile as B, G, R, 0xFF octets (the order of the surfaces).
pub(crate) fn tile_bgra(pixels: &[u32]) -> Vec<u8> {
    let mut px = Vec::with_capacity(pixels.len() * 4);
    for v in pixels {
        let [_, r, g, b] = v.to_be_bytes();
        px.extend_from_slice(&[b, g, r, 0xFF]);
    }
    px
}

/// Which pixels of the tile at `(x, y)` lie inside `clip`, row-major, and what finding out cost.
///
/// Shared with the screen's own graphics pipeline route ([`crate::screen`]), so both routes clip
/// a progressive tile identically.
pub(crate) struct TileMask {
    pub(crate) mask: Vec<bool>,
    /// Whether any pixel is kept.
    pub(crate) any: bool,
    /// Rows written, for the work budget: a rectangle costs one unit per row it covers in the tile.
    pub(crate) rows: usize,
    /// The bounding box of the kept pixels, tile-relative, right and bottom exclusive.
    pub(crate) bounds: Option<(usize, usize, usize, usize)>,
}

impl TileMask {
    /// `drawn` (the clipped tile area at `(x, y)`) cut down to the kept pixels' bounding box.
    fn within(&self, drawn: Area, x: i64, y: i64) -> Option<Area> {
        let (l, t, r, b) = self.bounds?;
        let (x, y) = (usize::try_from(x).ok()?, usize::try_from(y).ok()?);
        let a = Area {
            left: drawn.left.max(x + l),
            top: drawn.top.max(y + t),
            right: drawn.right.min(x + r),
            bottom: drawn.bottom.min(y + b),
        };
        (a.left < a.right && a.top < a.bottom).then_some(a)
    }
}

pub(crate) fn tile_mask(x: i64, y: i64, clip: &[rfx::Rect]) -> TileMask {
    let side = rfx::TILE_SIZE;
    let mut m = TileMask {
        mask: vec![false; side * side],
        any: false,
        rows: 0,
        bounds: None,
    };
    for r in clip {
        let left = i64::from(r.x).max(x) - x;
        let right = (i64::from(r.x) + i64::from(r.width)).min(x + to_i64(side)) - x;
        let top = i64::from(r.y).max(y) - y;
        let bottom = (i64::from(r.y) + i64::from(r.height)).min(y + to_i64(side)) - y;
        if left >= right || top >= bottom {
            continue;
        }
        let (Ok(l), Ok(rr), Ok(t), Ok(b)) = (
            usize::try_from(left),
            usize::try_from(right),
            usize::try_from(top),
            usize::try_from(bottom),
        ) else {
            continue;
        };
        for row in t..b {
            m.mask[row * side + l..row * side + rr].fill(true);
        }
        m.rows += b - t;
        m.any = true;
        m.bounds = Some(m.bounds.map_or((l, t, rr, b), |(l0, t0, r0, b0)| {
            (l0.min(l), t0.min(t), r0.max(rr), b0.max(b))
        }));
    }
    m
}

/// As [`Bitmap::blit`] with RGB only, writing the pixels whose `keep` flag is set.
fn blit_masked(
    dst: &mut Bitmap,
    x: i64,
    y: i64,
    side: usize,
    src: &[u8],
    keep: &[bool],
) -> Option<Area> {
    let a = dst.clip(x, y, side, side)?;
    for row in a.top..a.bottom {
        let sy = usize::try_from(to_i64(row) - y).ok()?;
        for col in a.left..a.right {
            let sx = usize::try_from(to_i64(col) - x).ok()?;
            let i = sy * side + sx;
            if !keep.get(i).copied().unwrap_or(false) {
                continue;
            }
            let d = (row * dst.w + col) * 4;
            dst.data[d..d + 3].copy_from_slice(&src[i * 4..i * 4 + 3]);
            if dst.xrgb {
                dst.data[d + 3] = 0xFF;
            }
        }
    }
    Some(a)
}

// ---------------------------------------------------------------------------------------------
// The handle the caller keeps, and the handler the manager owns

/// The caller's handle on a driver that a [`DvcManager`](crate::dvc_manager::DvcManager) feeds.
///
/// Clones share one driver. It is single-threaded (`Rc`); a method that would need the driver
/// while it is borrowed (called from inside a [`Self::with_output`] closure, say) returns its
/// default instead of panicking.
#[derive(Clone)]
pub struct EgfxClient {
    inner: Rc<RefCell<EgfxDriver>>,
}

impl core::fmt::Debug for EgfxClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => d.fmt(f),
            Err(_) => f.write_str("EgfxClient { busy }"),
        }
    }
}

struct Handler {
    inner: Rc<RefCell<EgfxDriver>>,
    auto: bool,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        self.inner
            .try_borrow_mut()
            .is_ok_and(|mut d| d.open(channel_id))
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.message(channel_id, data))
            .unwrap_or_default()
    }

    fn closed(&mut self, channel_id: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.closed(channel_id);
        }
    }

    fn initial_messages(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        if !self.auto {
            return Vec::new();
        }
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.take_outgoing())
            .unwrap_or_default()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.auto && self.inner.try_borrow().is_ok_and(|d| d.is_failed())
    }
}

impl EgfxClient {
    /// A client with a fresh driver.
    #[must_use]
    pub fn new(cfg: EgfxConfig) -> Self {
        Self {
            inner: Rc::new(RefCell::new(EgfxDriver::new(cfg))),
        }
    }

    /// A client whose driver has a decoder for `AVC420` and offers it; see the module documentation and
    /// [`crate::avc420`].
    #[must_use]
    pub fn with_avc420_decoder(cfg: EgfxConfig, decoder: Box<dyn Avc420Decoder>) -> Self {
        Self {
            inner: Rc::new(RefCell::new(EgfxDriver::with_avc420_decoder(cfg, decoder))),
        }
    }

    /// The capability sets the driver advertises; empty while the driver is borrowed.
    #[must_use]
    pub fn advertised(&self) -> Vec<CapSet> {
        self.inner
            .try_borrow()
            .map(|d| d.advertised().to_vec())
            .unwrap_or_default()
    }

    /// The handler to register with
    /// [`DvcManager::register`](crate::dvc_manager::DvcManager::register) under
    /// [`egfx::CHANNEL_NAME`].
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            auto: false,
        })
    }

    /// As [`Self::handler`], and the handler also sends the capabilities advertisement itself
    /// right after the create response ([`DvcHandler::initial_messages`]) and asks the manager to
    /// close the channel once the driver has ended ([`DvcHandler::close_requested`]). With this
    /// handler [`Self::take_outgoing`] has nothing to send after the open.
    #[must_use]
    pub fn handler_with_initial_messages(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            auto: true,
        })
    }

    /// Advertise again and reset the channel state; see [`EgfxDriver::readvertise`]. Send the
    /// result of [`Self::take_outgoing`] afterwards.
    ///
    /// # Errors
    /// As [`EgfxDriver::readvertise`]; also [`Error::Invalid`] when the driver is busy.
    pub fn readvertise(&self) -> Result<(), Error> {
        self.inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?
            .readvertise()
    }

    /// The caller's clock in milliseconds; see [`EgfxDriver::set_time_ms`].
    pub fn set_time_ms(&self, now: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.set_time_ms(now);
        }
    }

    /// The surface-to-window mappings, by window id.
    #[must_use]
    pub fn window_mappings(&self) -> Vec<WindowMapping> {
        self.inner
            .try_borrow()
            .map(|d| d.window_mappings())
            .unwrap_or_default()
    }

    /// The messages to send on the channel unprompted (the capabilities advertisement); see
    /// [`EgfxDriver::take_outgoing`].
    #[must_use]
    pub fn take_outgoing(&self) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.take_outgoing())
            .unwrap_or_default()
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.take_events())
            .unwrap_or_default()
    }

    /// Whether the driver ended and the channel should be closed.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.is_failed())
    }

    /// The accepted capability set.
    #[must_use]
    pub fn confirmed(&self) -> Option<CapSet> {
        self.inner.try_borrow().ok()?.confirmed().cloned()
    }

    /// Frames fully applied (`totalFramesDecoded`).
    #[must_use]
    pub fn frames_decoded(&self) -> u32 {
        self.inner.try_borrow().map_or(0, |d| d.frames_decoded())
    }

    /// The commands the server sent, by kind and codec ([`EgfxDriver::command_counts`]); empty while the driver is
    /// borrowed.
    #[must_use]
    pub fn command_counts(&self) -> BTreeMap<&'static str, u32> {
        self.inner
            .try_borrow()
            .map(|d| d.command_counts().clone())
            .unwrap_or_default()
    }

    /// Change the `queueDepth` policy.
    pub fn set_queue_depth_policy(&self, policy: QueueDepthPolicy) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.set_queue_depth_policy(policy);
        }
    }

    /// The ids of the surfaces held.
    #[must_use]
    pub fn surface_ids(&self) -> Vec<u16> {
        self.inner
            .try_borrow()
            .map(|d| d.surface_ids())
            .unwrap_or_default()
    }

    /// Run `f` on a view of surface `id`; `None` when there is no such surface.
    pub fn with_surface<R>(&self, id: u16, f: impl FnOnce(SurfaceView<'_>) -> R) -> Option<R> {
        let d = self.inner.try_borrow().ok()?;
        d.surface(id).map(f)
    }

    /// Run `f` on a view of the output buffer; `None` before `ResetGraphics`.
    pub fn with_output<R>(&self, f: impl FnOnce(OutputView<'_>) -> R) -> Option<R> {
        let d = self.inner.try_borrow().ok()?;
        d.output().map(f)
    }

    /// The output rectangles changed since the last call.
    #[must_use]
    pub fn take_damage(&self) -> Vec<OutputRect> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.take_damage())
            .unwrap_or_default()
    }
}
