//! A sans-I/O server driver for the graphics pipeline virtual channel (MS-RDPEGFX 3.2), the mirror of
//! [`crate::egfx_client::EgfxClient`].
//!
//! [`EgfxServer`] is the channel end that *sends* the drawing commands. The caller tells it what to draw
//! ([`EgfxServer::create_surface`], [`EgfxServer::wire_to_surface_1`], ...), it checks every command
//! against the rules of 3.2.5 and against its own model of the client (surfaces, bitmap cache, mappings,
//! codec contexts, unacknowledged frames), encodes the PDU, and wraps the PDUs in `RDP_SEGMENTED_DATA`
//! (2.1). The messages wait in [`EgfxServer::take_outgoing`], one dynamic channel message each. What the
//! client sends is handed to [`EgfxServer::receive`] (or arrives through [`DvcHandler::message`]): the
//! capabilities advertisement is answered with the confirmation of the highest mutually supported set
//! (3.2.5.18, 3.2.5.19), frame acknowledgements are accounted (3.2.5.13), the cache import offer is
//! answered (3.2.5.16, 3.2.5.17) and the QoE acknowledgement is recorded (3.2.5.21).
//!
//! Nothing here encodes pixels. The caller hands over a finished payload and its codec id
//! ([`EgfxServer::wire_to_surface_1`], [`EgfxServer::wire_to_surface_2`]); only the uncompressed codec is
//! looked into, for its length. Nothing reads a clock: the frame timestamp is a value the caller passes.
//!
//! # Hosting
//!
//! [`EgfxServer`] implements [`DvcHandler`] (`open`, `message`, `closed`, `close_requested`,
//! `as_any_mut`), so a [`DvcManager`](crate::dvc_manager::DvcManager) that accepts the channel can host it
//! and the caller reaches it again with `handler_as_mut::<EgfxServer>`. The crate has no DVC *server*
//! manager (the one in [`crate::dvc_manager`] is the client end of MS-RDPEDYC), so a server session wires
//! the channel itself: it fragments what [`EgfxServer::take_outgoing`] returns with [`crate::dvc::fragment`]
//! and feeds reassembled client messages to [`EgfxServer::receive`].
//!
//! # Ordering
//!
//! Every message goes through one queue, in the order it was made. That matters when compression is on
//! ([`ServerConfig::with_compression`]): the client's decompressor history is the prior data of the
//! channel, so the messages must be delivered in order and none may be skipped.
//!
//! # Bounds
//!
//! The surfaces, their bytes, the bitmap cache, the codec contexts, the rectangles of a command, the size
//! of one wrapper, the queue of unsent octets, the size of a client message and the event queue are all
//! capped ([`ServerLimits`]); a caller who exceeds one gets an [`Error`] and nothing changes. No input
//! panics. See `docs/notes/egfx-server.md` for which rules the text states and which are chosen.

#![allow(clippy::missing_errors_doc)] // every command returns `Error::Invalid(what)` for a rule it enforces
#![allow(clippy::doc_markdown)] // QoE, RemoteFX and AVC444v2 are the specification's own names
#![allow(clippy::single_match_else)] // the error arms record an event, which `if let` would bury

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::any::Any;

use crate::Error;
use crate::bulk::{
    LITE_MAX_SEGMENT_OUTPUT, MAX_SEGMENT_OUTPUT, PACKET_COMPRESSED, Rdp8LiteCompressor,
};
use crate::dvc_manager::DvcHandler;
use crate::egfx::{
    CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC_THINCLIENT, CAPS_FLAG_AVC420_ENABLED,
    CAPS_FLAG_SCALEDMAP_DISABLE, CAPS_FLAG_SMALL_CACHE, CAPS_FLAG_THINCLIENT, CacheEntryMetadata,
    CapSet, CodecId, Color32, FrameTime, Header, MAX_GRAPHICS_DIMENSION, MAX_MONITORS, MonitorDef,
    Pdu, PixelFormat, Point16, Rect16, SUSPEND_FRAME_ACKNOWLEDGEMENT, Segment, SegmentedData,
    WireToSurface1,
};

/// Size of the bitmap cache with the default flags (3.3.1.4).
const CACHE_LARGE: usize = 100 << 20;
/// Size of the bitmap cache with `THINCLIENT`, `SMALL_CACHE` or version 10.3 (3.3.1.4).
const CACHE_SMALL: usize = 16 << 20;
/// Slots of the large cache (3.3.1.4).
const SLOTS_LARGE: u16 = 25_600;
/// Slots of the small cache (3.3.1.4).
const SLOTS_SMALL: u16 = 4_096;

/// Every capability set version this crate lists (2.2.3), lowest first.
pub const ALL_VERSIONS: [u32; 10] = [
    0x0008_0004,
    0x0008_0105,
    0x000A_0002,
    0x000A_0100,
    0x000A_0200,
    0x000A_0301,
    0x000A_0400,
    0x000A_0502,
    0x000A_0600,
    0x000A_0701,
];

/// What happens when a frame is to start and the unacknowledged frames are at their cap. The choice is the
/// caller's: the text says the server SHOULD throttle (3.2.5.13) and states no number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnackedPolicy {
    /// [`EgfxServer::begin_frame`] fails until an acknowledgement frees a place.
    Refuse,
    /// The oldest unacknowledged frame is forgotten (an event says which) and the new one starts.
    ForgetOldest,
}

/// What the server does with a cache import offer (3.2.5.16). The server cannot know a client's persistent
/// bitmaps by itself; the caller says how many offered entries to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheImportPolicy {
    /// Import nothing: the reply names no slot.
    Reject,
    /// Import the first N offered entries, as far as slots and the cache size allow, and name their slots.
    AcceptUpTo(u16),
}

/// Bounds of one server driver. The specification states none except the cache sizes (3.3.1.4) and the
/// output edge (2.2.2.14); every number here is this crate's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// Most surfaces the server keeps on the client.
    pub max_surfaces: usize,
    /// Total octets of all surfaces (4 per pixel).
    pub max_surface_bytes: usize,
    /// Largest `RDP_SEGMENTED_DATA` content (the PDUs of one wrapper), in octets.
    pub max_message_bytes: usize,
    /// Octets of PDUs and wrapped messages waiting for [`EgfxServer::take_outgoing`].
    pub max_outbox_bytes: usize,
    /// Largest message accepted from the client, in octets.
    pub max_incoming_bytes: usize,
    /// Rectangles or points one command may carry.
    pub max_rects: usize,
    /// Progressive codec contexts.
    pub max_codec_contexts: usize,
    /// Window mappings.
    pub max_windows: usize,
    /// Events queued before the oldest is dropped.
    pub max_events: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_surfaces: 1024,
            max_surface_bytes: 256 << 20,
            max_message_bytes: 16 << 20,
            max_outbox_bytes: 64 << 20,
            max_incoming_bytes: 1 << 20,
            max_rects: 8192,
            max_codec_contexts: 64,
            max_windows: 256,
            max_events: 256,
        }
    }
}

/// The caller's choices for one server driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    versions: Vec<u32>,
    enable_avc: bool,
    scaled_mapping: bool,
    compress: bool,
    max_unacked: usize,
    unacked_policy: UnackedPolicy,
    cache_import: CacheImportPolicy,
    limits: ServerLimits,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerConfig {
    /// Every listed version, AVC off, scaled mappings allowed, no compression, at most 8 unacknowledged
    /// frames with [`UnackedPolicy::Refuse`], cache imports rejected.
    #[must_use]
    pub fn new() -> Self {
        Self {
            versions: ALL_VERSIONS.to_vec(),
            enable_avc: false,
            scaled_mapping: true,
            compress: false,
            max_unacked: 8,
            unacked_policy: UnackedPolicy::Refuse,
            cache_import: CacheImportPolicy::Reject,
            limits: ServerLimits::default(),
        }
    }

    /// The capability set versions this server confirms (a client set of another version is skipped).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty list or a value that is not one of [`ALL_VERSIONS`].
    pub fn with_versions(mut self, versions: &[u32]) -> Result<Self, Error> {
        if versions.is_empty() || versions.iter().any(|v| !ALL_VERSIONS.contains(v)) {
            return Err(Error::Invalid("capability set version"));
        }
        self.versions = versions.to_vec();
        Ok(self)
    }

    /// Allow AVC420 and AVC444 payloads when the client's set permits them (default false: a confirmed
    /// set then always says AVC is disabled and [`EgfxServer::wire_to_surface_1`] refuses the AVC codecs).
    #[must_use]
    pub fn with_avc(mut self, on: bool) -> Self {
        self.enable_avc = on;
        self
    }

    /// Whether the scaled mappings of version 10.7 may be used (default true). With false the confirmed
    /// 10.7 set carries `SCALEDMAP_DISABLE`.
    #[must_use]
    pub fn with_scaled_mapping(mut self, on: bool) -> Self {
        self.scaled_mapping = on;
        self
    }

    /// Compress what is sent with the RDP 8.0 bulk compression of 3.1.9.1 (default false): every block of
    /// at most 8,192 octets goes through [`Rdp8LiteCompressor`], whose output is valid RDP 8.0 data once
    /// the segment header carries compression type 4 (the token table is the same; the match distances
    /// stay inside the shorter history). See `docs/notes/egfx-server.md`.
    #[must_use]
    pub fn with_compression(mut self, on: bool) -> Self {
        self.compress = on;
        self
    }

    /// The unacknowledged-frame cap and what happens at it. A cap of zero is raised to one.
    #[must_use]
    pub fn with_frame_window(mut self, max_unacked: usize, policy: UnackedPolicy) -> Self {
        self.max_unacked = max_unacked.max(1);
        self.unacked_policy = policy;
        self
    }

    /// What to do with a cache import offer (default [`CacheImportPolicy::Reject`]).
    #[must_use]
    pub fn with_cache_import(mut self, policy: CacheImportPolicy) -> Self {
        self.cache_import = policy;
        self
    }

    /// Replace the bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: ServerLimits) -> Self {
        self.limits = limits;
        self
    }
}

/// Something the driver did, saw or refused. Read with [`EgfxServer::take_events`]; the queue is bounded
/// by [`ServerLimits::max_events`] and the oldest events go first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The client's advertisement was answered with this confirmation.
    CapsConfirmed(CapSet),
    /// No advertised set is supported: the channel is to be closed (3.2.5.19).
    NoCommonCaps,
    /// A second advertisement after a version 10.3 or later confirmation: the protocol was reset
    /// (3.2.5.18) and the confirmation sent again.
    Readvertised,
    /// A frame acknowledgement was accounted.
    Acknowledged {
        /// `frameId`.
        frame_id: u32,
        /// `queueDepth` as sent.
        queue_depth: u32,
        /// `totalFramesDecoded` as sent.
        total_frames_decoded: u32,
    },
    /// The client sent `SUSPEND_FRAME_ACKNOWLEDGEMENT`: the unacknowledged frames were cleared.
    AckSuspended,
    /// The client opted back into acknowledging.
    AckResumed,
    /// The oldest unacknowledged frame was dropped from the list to start a new one
    /// ([`UnackedPolicy::ForgetOldest`]).
    FrameForgotten(u32),
    /// A cache import offer was answered.
    CacheImport {
        /// Entries the client offered.
        offered: usize,
        /// Entries imported, which the reply named.
        imported: usize,
    },
    /// A QoE frame acknowledgement arrived (informational, 3.2.5.21).
    Qoe {
        /// `frameId`.
        frame_id: u32,
        /// `timestamp`, milliseconds.
        timestamp: u32,
        /// `timeDiffSE`.
        time_diff_se: u16,
        /// `timeDiffEDR`.
        time_diff_edr: u16,
    },
    /// A reply could not be queued or a PDU was skipped for a reason named here.
    Dropped(&'static str),
    /// A client PDU that did not decode was skipped.
    Malformed(&'static str),
    /// A sequencing irregularity that was tolerated.
    Protocol(&'static str),
    /// The driver ended; close the channel.
    Failed(&'static str),
}

/// A surface the server created on the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceInfo {
    /// `width`.
    pub width: u16,
    /// `height`.
    pub height: u16,
    /// `pixelFormat`.
    pub pixel_format: PixelFormat,
}

/// One bitmap cache slot as the server believes the client holds it (3.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheSlotInfo {
    /// `cacheKey`.
    pub key: u64,
    /// Octets the entry counts against the cache size (4 per pixel, or `bitmapLength` for an import).
    pub bytes: usize,
}

/// How a surface is mapped to the output, as the server told the client (3.2.5.15, 3.2.5.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputMapping {
    /// `outputOriginX`.
    pub origin_x: u32,
    /// `outputOriginY`.
    pub origin_y: u32,
    /// `targetWidth` and `targetHeight` of a scaled mapping, `None` for an unscaled one.
    pub target: Option<(u32, u32)>,
}

/// The last QoE report of the client (2.2.2.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QoeReport {
    /// `frameId`.
    pub frame_id: u32,
    /// `timestamp`.
    pub timestamp: u32,
    /// `timeDiffSE`.
    pub time_diff_se: u16,
    /// `timeDiffEDR`.
    pub time_diff_edr: u16,
}

/// A window mapping: surface, mapped width and height, and the target size of a scaled one.
type WindowEntry = (u16, u32, u32, Option<(u32, u32)>);

/// The graphics pipeline server driver. See the module documentation.
pub struct EgfxServer {
    cfg: ServerConfig,
    channel: Option<u32>,
    failed: bool,
    close: bool,
    confirmed: Option<CapSet>,
    cache_slots: u16,
    cache_limit: usize,
    surfaces: BTreeMap<u16, SurfaceInfo>,
    surface_bytes: usize,
    outputs: BTreeMap<u16, OutputMapping>,
    windows: BTreeMap<u64, WindowEntry>,
    contexts: BTreeSet<(u16, u32)>,
    cache: BTreeMap<u16, CacheSlotInfo>,
    frame: Option<u32>,
    next_frame_id: u32,
    unacked: VecDeque<u32>,
    suspended: bool,
    queue_depth: u32,
    total_decoded: u32,
    output_size: Option<(u32, u32)>,
    qoe: Option<QoeReport>,
    pending: Vec<u8>,
    outbox: VecDeque<Vec<u8>>,
    outbox_bytes: usize,
    compressor: Rdp8LiteCompressor,
    events: VecDeque<ServerEvent>,
}

impl core::fmt::Debug for EgfxServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EgfxServer")
            .field("channel", &self.channel)
            .field("confirmed", &self.confirmed)
            .field("surfaces", &self.surfaces.len())
            .field("unacked", &self.unacked.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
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

fn rect_in(r: Rect16, w: u16, h: u16) -> bool {
    r.left < r.right && r.top < r.bottom && r.right <= w && r.bottom <= h
}

impl EgfxServer {
    /// A server driver in its initial state: no channel, nothing confirmed.
    #[must_use]
    pub fn new(cfg: ServerConfig) -> Self {
        Self {
            cfg,
            channel: None,
            failed: false,
            close: false,
            confirmed: None,
            cache_slots: 0,
            cache_limit: 0,
            surfaces: BTreeMap::new(),
            surface_bytes: 0,
            outputs: BTreeMap::new(),
            windows: BTreeMap::new(),
            contexts: BTreeSet::new(),
            cache: BTreeMap::new(),
            frame: None,
            next_frame_id: 0,
            unacked: VecDeque::new(),
            suspended: false,
            queue_depth: 0,
            total_decoded: 0,
            output_size: None,
            qoe: None,
            pending: Vec::new(),
            outbox: VecDeque::new(),
            outbox_bytes: 0,
            compressor: Rdp8LiteCompressor::new(),
            events: VecDeque::new(),
        }
    }

    // ----- lifecycle ------------------------------------------------------------------------------

    /// The channel opened. Returns false (the channel is refused) when one is already open.
    pub fn open_channel(&mut self, channel_id: u32) -> bool {
        if self.channel.is_some() {
            return false;
        }
        self.reset_state();
        self.channel = Some(channel_id);
        true
    }

    /// The channel closed: every piece of state is dropped, the driver is usable again.
    pub fn close_channel(&mut self, channel_id: u32) {
        if self.channel == Some(channel_id) {
            self.channel = None;
            self.reset_state();
        }
    }

    fn reset_state(&mut self) {
        self.failed = false;
        self.close = false;
        self.reset_protocol();
        self.suspended = false;
        self.queue_depth = 0;
        self.total_decoded = 0;
        self.qoe = None;
        self.next_frame_id = 0;
        self.outbox.clear();
        self.outbox_bytes = 0;
        self.compressor.reset();
        self.events.clear();
    }

    /// The state a re-advertisement resets (3.2.5.18): everything the client was told, but not the
    /// compression history, which belongs to the channel, nor the messages already wrapped.
    fn reset_protocol(&mut self) {
        self.confirmed = None;
        self.cache_slots = 0;
        self.cache_limit = 0;
        self.surfaces.clear();
        self.surface_bytes = 0;
        self.outputs.clear();
        self.windows.clear();
        self.contexts.clear();
        self.cache.clear();
        self.frame = None;
        self.unacked.clear();
        self.output_size = None;
        self.pending.clear();
    }

    fn fail(&mut self, why: &'static str) {
        self.failed = true;
        self.push_event(ServerEvent::Failed(why));
    }

    fn push_event(&mut self, e: ServerEvent) {
        if self.events.len() >= self.cfg.limits.max_events.max(1) {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    // ----- reading the state ----------------------------------------------------------------------

    /// The capability set the server confirmed, once it has.
    #[must_use]
    pub fn confirmed(&self) -> Option<&CapSet> {
        self.confirmed.as_ref()
    }

    /// True after a framing error: close the channel.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// True when the channel should be closed: the driver ended, or no advertised set is supported
    /// (3.2.5.19).
    #[must_use]
    pub fn should_close(&self) -> bool {
        self.failed || self.close
    }

    /// True while a frame is open (between [`Self::begin_frame`] and [`Self::end_frame`]).
    #[must_use]
    pub fn in_frame(&self) -> bool {
        self.frame.is_some()
    }

    /// The unacknowledged frame ids, oldest first (3.2.1.2).
    #[must_use]
    pub fn unacked_frames(&self) -> Vec<u32> {
        self.unacked.iter().copied().collect()
    }

    /// True after the client sent `SUSPEND_FRAME_ACKNOWLEDGEMENT` and until it opts back in.
    #[must_use]
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// The `queueDepth` of the last acknowledgement: `None` when the client reported none
    /// ([`crate::egfx::QUEUE_DEPTH_UNAVAILABLE`]), is suspended, or has not acknowledged yet. A caller can use
    /// the value to slow its frame rate (3.2.5.13).
    #[must_use]
    pub fn client_queue_depth(&self) -> Option<u32> {
        if self.suspended || self.queue_depth == 0 {
            None
        } else {
            Some(self.queue_depth)
        }
    }

    /// `totalFramesDecoded` of the last acknowledgement.
    #[must_use]
    pub fn total_frames_decoded(&self) -> u32 {
        self.total_decoded
    }

    /// The last QoE report.
    #[must_use]
    pub fn last_qoe(&self) -> Option<QoeReport> {
        self.qoe
    }

    /// A surface the server created.
    #[must_use]
    pub fn surface(&self, id: u16) -> Option<SurfaceInfo> {
        self.surfaces.get(&id).copied()
    }

    /// How many surfaces exist.
    #[must_use]
    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    /// The output mapping of a surface.
    #[must_use]
    pub fn output_mapping(&self, id: u16) -> Option<OutputMapping> {
        self.outputs.get(&id).copied()
    }

    /// The surface a RAIL window is mapped to (3.2.5.20).
    #[must_use]
    pub fn window_surface(&self, window_id: u64) -> Option<u16> {
        self.windows.get(&window_id).map(|m| m.0)
    }

    /// How many progressive codec contexts the server has started and not deleted.
    #[must_use]
    pub fn codec_context_count(&self) -> usize {
        self.contexts.len()
    }

    /// The Graphics Output Buffer size of the last reset graphics PDU.
    #[must_use]
    pub fn output_size(&self) -> Option<(u32, u32)> {
        self.output_size
    }

    /// What the Bitmap Cache Map holds for a one-based slot (3.2.1.1).
    #[must_use]
    pub fn cache_slot(&self, slot: u16) -> Option<CacheSlotInfo> {
        self.cache.get(&slot).copied()
    }

    /// The slot that holds `key`, if any.
    #[must_use]
    pub fn slot_of_key(&self, key: u64) -> Option<u16> {
        self.cache
            .iter()
            .find(|(_, e)| e.key == key)
            .map(|(&s, _)| s)
    }

    /// The lowest unused slot within the negotiated slot count.
    #[must_use]
    pub fn free_cache_slot(&self) -> Option<u16> {
        (1..=self.cache_slots).find(|s| !self.cache.contains_key(s))
    }

    /// The slot count of the negotiated cache (0 before the confirmation): 4,096 for the 16 MB cache,
    /// 25,600 for the 100 MB one (3.3.1.4).
    #[must_use]
    pub fn cache_slot_count(&self) -> u16 {
        self.cache_slots
    }

    /// True when the confirmed set lets the server send AVC420 (3.2.5.1, 2.2.3.2, 2.2.3.3).
    #[must_use]
    pub fn avc420_allowed(&self) -> bool {
        match &self.confirmed {
            Some(CapSet::V81(f)) => self.cfg.enable_avc && f & CAPS_FLAG_AVC420_ENABLED != 0,
            Some(c) => self.avc10_allowed(c),
            None => false,
        }
    }

    /// True when the confirmed set lets the server send AVC444 and AVC444v2 (version 10 and later without
    /// `AVC_DISABLED`).
    #[must_use]
    pub fn avc444_allowed(&self) -> bool {
        self.confirmed
            .as_ref()
            .is_some_and(|c| self.avc10_allowed(c))
    }

    fn avc10_allowed(&self, c: &CapSet) -> bool {
        self.cfg.enable_avc
            && matches!(
                c,
                CapSet::V10(_)
                    | CapSet::V102(_)
                    | CapSet::V103(_)
                    | CapSet::V104(_)
                    | CapSet::V105(_)
                    | CapSet::V106(_)
                    | CapSet::V107(_)
            )
            && flags_of(c).is_some_and(|f| f & CAPS_FLAG_AVC_DISABLED == 0)
    }

    /// True when the confirmed set is 10.7 without `SCALEDMAP_DISABLE`, so the scaled mappings may be sent
    /// (2.2.3.10).
    #[must_use]
    pub fn scaled_mapping_allowed(&self) -> bool {
        matches!(&self.confirmed, Some(CapSet::V107(f)) if f & CAPS_FLAG_SCALEDMAP_DISABLE == 0)
    }

    fn progressive_allowed(&self) -> bool {
        !matches!(
            &self.confirmed,
            Some(CapSet::V8(f) | CapSet::V81(f)) if f & CAPS_FLAG_THINCLIENT != 0
        )
    }

    fn qoe_allowed(&self) -> bool {
        matches!(
            &self.confirmed,
            Some(
                CapSet::V10(_)
                    | CapSet::V102(_)
                    | CapSet::V103(_)
                    | CapSet::V104(_)
                    | CapSet::V105(_)
                    | CapSet::V106(_)
                    | CapSet::V107(_)
            )
        )
    }

    fn readvertise_allowed(&self) -> bool {
        matches!(
            &self.confirmed,
            Some(
                CapSet::V103(_)
                    | CapSet::V104(_)
                    | CapSet::V105(_)
                    | CapSet::V106(_)
                    | CapSet::V107(_)
            )
        )
    }

    /// The events since the last call, oldest first.
    pub fn take_events(&mut self) -> Vec<ServerEvent> {
        self.events.drain(..).collect()
    }

    /// The channel messages to send, oldest first, each one `RDP_SEGMENTED_DATA`. The PDUs queued so far
    /// are first wrapped (and compressed, if enabled). Send them all, in order.
    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        self.flush();
        self.outbox_bytes = 0;
        self.outbox.drain(..).collect()
    }

    /// Wrap the PDUs queued since the last flush into one message (more than one if they exceed the wrapper
    /// size). [`Self::take_outgoing`] does this itself.
    pub fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let pending = core::mem::take(&mut self.pending);
        match self.wrap(&pending) {
            Ok(m) => {
                self.outbox_bytes += m.len();
                self.outbox.push_back(m);
            }
            Err(_) => self.fail("wrapping a message"),
        }
    }

    fn wrap(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let total = u32::try_from(bytes.len()).map_err(|_| Error::TooLong("message"))?;
        let mut segments: Vec<Segment> = Vec::new();
        if self.cfg.compress {
            for block in bytes.chunks(LITE_MAX_SEGMENT_OUTPUT) {
                let out = self.compressor.compress(block)?;
                // `[descriptor, header, data..]`: the Lite header says type 6, the wrapper says type 4.
                let (Some(&h), Some(data)) = (out.get(1), out.get(2..)) else {
                    return Err(Error::Invalid("compressor output"));
                };
                segments.push(Segment {
                    compressed: h & PACKET_COMPRESSED != 0,
                    data: data.to_vec(),
                });
            }
        } else {
            for block in bytes.chunks(MAX_SEGMENT_OUTPUT) {
                segments.push(Segment {
                    compressed: false,
                    data: block.to_vec(),
                });
            }
        }
        let sd = if segments.len() == 1 {
            SegmentedData::Single(segments.remove(0))
        } else {
            SegmentedData::Multipart {
                uncompressed_size: total,
                segments,
            }
        };
        sd.encode()
    }

    // ----- sending commands -----------------------------------------------------------------------

    fn need_confirmed(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Invalid("driver ended"));
        }
        if self.confirmed.is_none() {
            return Err(Error::Invalid("capabilities not confirmed"));
        }
        Ok(())
    }

    fn need_frame(&self) -> Result<(), Error> {
        self.need_confirmed()?;
        if self.frame.is_none() {
            return Err(Error::Invalid("command outside a frame"));
        }
        Ok(())
    }

    fn need_surface(&self, id: u16) -> Result<SurfaceInfo, Error> {
        self.surfaces
            .get(&id)
            .copied()
            .ok_or(Error::Invalid("unknown surface"))
    }

    fn check_count(&self, n: usize) -> Result<(), Error> {
        if n > self.cfg.limits.max_rects {
            return Err(Error::TooLong("rectangle or point count"));
        }
        Ok(())
    }

    /// Encode `pdu` and queue it. Nothing changes on failure.
    fn push(&mut self, pdu: &Pdu) -> Result<(), Error> {
        let b = pdu.encode()?;
        let max = self.cfg.limits.max_message_bytes;
        if b.len() > max {
            return Err(Error::TooLong("graphics PDU"));
        }
        if self.pending.len() + b.len() > max {
            self.flush();
            if self.failed {
                return Err(Error::Invalid("driver ended"));
            }
        }
        if self.outbox_bytes + self.pending.len() + b.len() > self.cfg.limits.max_outbox_bytes {
            return Err(Error::TooLong("outgoing queue"));
        }
        self.pending.extend_from_slice(&b);
        Ok(())
    }

    /// `RDPGFX_RESET_GRAPHICS_PDU` (3.2.5.14): the new output size and monitor layout.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a size of zero or above 32766, more than 16 monitors, or before the
    /// confirmation.
    pub fn reset_graphics(
        &mut self,
        width: u32,
        height: u32,
        monitors: Vec<MonitorDef>,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        if width == 0
            || height == 0
            || width > MAX_GRAPHICS_DIMENSION
            || height > MAX_GRAPHICS_DIMENSION
            || monitors.len() > MAX_MONITORS
        {
            return Err(Error::Invalid("graphics reset size"));
        }
        self.push(&Pdu::ResetGraphics {
            width,
            height,
            monitors,
        })?;
        self.output_size = Some((width, height));
        Ok(())
    }

    /// `RDPGFX_CREATE_SURFACE_PDU` (3.2.5.9): the id must not collide with an existing surface.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a used id, a zero side or before the confirmation; [`Error::TooLong`] above
    /// [`ServerLimits::max_surfaces`] or [`ServerLimits::max_surface_bytes`].
    pub fn create_surface(
        &mut self,
        surface_id: u16,
        width: u16,
        height: u16,
        pixel_format: PixelFormat,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        if self.surfaces.contains_key(&surface_id) {
            return Err(Error::Invalid("surface id collides"));
        }
        if width == 0 || height == 0 {
            return Err(Error::Invalid("surface size"));
        }
        let bytes = usize::from(width) * usize::from(height) * 4;
        if self.surfaces.len() >= self.cfg.limits.max_surfaces
            || self.surface_bytes + bytes > self.cfg.limits.max_surface_bytes
        {
            return Err(Error::TooLong("surfaces"));
        }
        self.push(&Pdu::CreateSurface {
            surface_id,
            width,
            height,
            pixel_format,
        })?;
        self.surfaces.insert(
            surface_id,
            SurfaceInfo {
                width,
                height,
                pixel_format,
            },
        );
        self.surface_bytes += bytes;
        Ok(())
    }

    /// `RDPGFX_DELETE_SURFACE_PDU` (3.2.5.10): the surface must exist. Its mappings and codec contexts go
    /// with it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown surface.
    pub fn delete_surface(&mut self, surface_id: u16) -> Result<(), Error> {
        self.need_confirmed()?;
        let s = self.need_surface(surface_id)?;
        self.push(&Pdu::DeleteSurface { surface_id })?;
        self.surfaces.remove(&surface_id);
        self.surface_bytes = self
            .surface_bytes
            .saturating_sub(usize::from(s.width) * usize::from(s.height) * 4);
        self.outputs.remove(&surface_id);
        self.windows.retain(|_, m| m.0 != surface_id);
        self.contexts.retain(|&(s, _)| s != surface_id);
        Ok(())
    }

    /// `RDPGFX_MAP_SURFACE_TO_OUTPUT_PDU` (3.2.5.15): the surface must exist.
    pub fn map_surface_to_output(
        &mut self,
        surface_id: u16,
        origin_x: u32,
        origin_y: u32,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        self.need_surface(surface_id)?;
        self.push(&Pdu::MapSurfaceToOutput {
            surface_id,
            output_origin_x: origin_x,
            output_origin_y: origin_y,
        })?;
        self.outputs.insert(
            surface_id,
            OutputMapping {
                origin_x,
                origin_y,
                target: None,
            },
        );
        Ok(())
    }

    /// `RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT_PDU` (3.2.5.22): the surface must exist, the target size is not
    /// zero and the confirmed set must be 10.7 without `SCALEDMAP_DISABLE` (2.2.3.10).
    pub fn map_surface_to_scaled_output(
        &mut self,
        surface_id: u16,
        origin_x: u32,
        origin_y: u32,
        target_width: u32,
        target_height: u32,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        if !self.scaled_mapping_allowed() {
            return Err(Error::Invalid("scaled mapping not negotiated"));
        }
        self.need_surface(surface_id)?;
        if target_width == 0 || target_height == 0 {
            return Err(Error::Invalid("scaled mapping target size"));
        }
        self.push(&Pdu::MapSurfaceToScaledOutput {
            surface_id,
            output_origin_x: origin_x,
            output_origin_y: origin_y,
            target_width,
            target_height,
        })?;
        self.outputs.insert(
            surface_id,
            OutputMapping {
                origin_x,
                origin_y,
                target: Some((target_width, target_height)),
            },
        );
        Ok(())
    }

    fn check_window_room(&self, window_id: u64) -> Result<(), Error> {
        if !self.windows.contains_key(&window_id)
            && self.windows.len() >= self.cfg.limits.max_windows
        {
            return Err(Error::TooLong("window mappings"));
        }
        Ok(())
    }

    /// `RDPGFX_MAP_SURFACE_TO_WINDOW_PDU` (3.2.5.20): the surface must exist.
    pub fn map_surface_to_window(
        &mut self,
        surface_id: u16,
        window_id: u64,
        mapped_width: u32,
        mapped_height: u32,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        self.need_surface(surface_id)?;
        self.check_window_room(window_id)?;
        self.push(&Pdu::MapSurfaceToWindow {
            surface_id,
            window_id,
            mapped_width,
            mapped_height,
        })?;
        self.windows
            .insert(window_id, (surface_id, mapped_width, mapped_height, None));
        Ok(())
    }

    /// `RDPGFX_MAP_SURFACE_TO_SCALED_WINDOW_PDU` (3.2.5.23): as [`Self::map_surface_to_window`], and the
    /// scaled mappings must be negotiated.
    pub fn map_surface_to_scaled_window(
        &mut self,
        surface_id: u16,
        window_id: u64,
        mapped_width: u32,
        mapped_height: u32,
        target_width: u32,
        target_height: u32,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        if !self.scaled_mapping_allowed() {
            return Err(Error::Invalid("scaled mapping not negotiated"));
        }
        self.need_surface(surface_id)?;
        if target_width == 0 || target_height == 0 {
            return Err(Error::Invalid("scaled mapping target size"));
        }
        self.check_window_room(window_id)?;
        self.push(&Pdu::MapSurfaceToScaledWindow {
            surface_id,
            window_id,
            mapped_width,
            mapped_height,
            target_width,
            target_height,
        })?;
        self.windows.insert(
            window_id,
            (
                surface_id,
                mapped_width,
                mapped_height,
                Some((target_width, target_height)),
            ),
        );
        Ok(())
    }

    /// `RDPGFX_START_FRAME_PDU` (3.2.5.11): opens a logical frame and returns its id. Frames are not nested.
    /// `time` is the caller's UTC time of day; `None` writes the zero timestamp of 2.2.2.11. When the
    /// unacknowledged frames are at their cap the configured [`UnackedPolicy`] applies; while the client
    /// has suspended acknowledgements there is no cap.
    ///
    /// # Errors
    /// [`Error::Invalid`] inside a frame, for a time field out of its range, at the cap under
    /// [`UnackedPolicy::Refuse`], or before the confirmation.
    pub fn begin_frame(&mut self, time: Option<FrameTime>) -> Result<u32, Error> {
        self.need_confirmed()?;
        if self.frame.is_some() {
            return Err(Error::Invalid("frame inside a frame"));
        }
        let timestamp = match time {
            None => 0,
            Some(t) => {
                if t.milliseconds > 999 || t.seconds > 59 || t.minutes > 59 || t.hours > 23 {
                    return Err(Error::Invalid("frame timestamp"));
                }
                t.to_raw()
            }
        };
        let at_cap = !self.suspended && self.unacked.len() >= self.cfg.max_unacked;
        if at_cap && self.cfg.unacked_policy == UnackedPolicy::Refuse {
            return Err(Error::Invalid("unacknowledged frame cap"));
        }
        let id = self.next_frame_id;
        self.push(&Pdu::StartFrame {
            timestamp,
            frame_id: id,
        })?;
        if at_cap {
            if let Some(old) = self.unacked.pop_front() {
                self.push_event(ServerEvent::FrameForgotten(old));
            }
        }
        self.next_frame_id = id.wrapping_add(1);
        self.frame = Some(id);
        Ok(id)
    }

    /// `RDPGFX_END_FRAME_PDU` (3.2.5.12): closes the open frame, with its id, and adds the id to the
    /// unacknowledged frames (not while the client has suspended acknowledgements: it will not answer).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside a frame.
    pub fn end_frame(&mut self) -> Result<u32, Error> {
        self.need_confirmed()?;
        let id = self.frame.ok_or(Error::Invalid("no frame to end"))?;
        self.push(&Pdu::EndFrame { frame_id: id })?;
        self.frame = None;
        if !self.suspended {
            self.unacked.push_back(id);
        }
        Ok(id)
    }

    /// `RDPGFX_SOLIDFILL_PDU` (3.2.5.4), in a frame, on an existing surface. The fill pixel must match the
    /// surface's pixel format (the caller's duty: a [`Color32`] carries no format).
    pub fn solid_fill(
        &mut self,
        surface_id: u16,
        fill_pixel: Color32,
        rects: Vec<Rect16>,
    ) -> Result<(), Error> {
        self.need_frame()?;
        let s = self.need_surface(surface_id)?;
        self.check_count(rects.len())?;
        if rects.iter().any(|&r| !rect_in(r, s.width, s.height)) {
            return Err(Error::Invalid("fill rectangle"));
        }
        self.push(&Pdu::SolidFill {
            surface_id,
            fill_pixel,
            rects,
        })
    }

    /// `RDPGFX_SURFACE_TO_SURFACE_PDU` (3.2.5.5), in a frame; both surfaces must exist and the source
    /// rectangle lie inside the source surface.
    pub fn surface_to_surface(
        &mut self,
        surface_id_src: u16,
        surface_id_dest: u16,
        rect_src: Rect16,
        dest_pts: Vec<Point16>,
    ) -> Result<(), Error> {
        self.need_frame()?;
        let src = self.need_surface(surface_id_src)?;
        self.need_surface(surface_id_dest)?;
        self.check_count(dest_pts.len())?;
        if !rect_in(rect_src, src.width, src.height) {
            return Err(Error::Invalid("source rectangle"));
        }
        self.push(&Pdu::SurfaceToSurface {
            surface_id_src,
            surface_id_dest,
            rect_src,
            dest_pts,
        })
    }

    /// `RDPGFX_SURFACE_TO_CACHE_PDU` (3.2.5.6), in a frame: copy a rectangle of a surface into a one-based
    /// cache slot under `cache_key`, and record the pair in the Bitmap Cache Map (3.2.1.1). The slot is
    /// within the negotiated slot count, the key is not held by another slot, and the bytes of all
    /// entries stay within the negotiated cache size (3.3.1.4); a slot already in use is replaced.
    pub fn surface_to_cache(
        &mut self,
        surface_id: u16,
        cache_key: u64,
        cache_slot: u16,
        rect_src: Rect16,
    ) -> Result<(), Error> {
        self.need_frame()?;
        let s = self.need_surface(surface_id)?;
        if !rect_in(rect_src, s.width, s.height) {
            return Err(Error::Invalid("source rectangle"));
        }
        if cache_slot == 0 || cache_slot > self.cache_slots {
            return Err(Error::Invalid("cache slot"));
        }
        if self.slot_of_key(cache_key).is_some_and(|k| k != cache_slot) {
            return Err(Error::Invalid("cache key already in another slot"));
        }
        let bytes = usize::from(rect_src.right - rect_src.left)
            * usize::from(rect_src.bottom - rect_src.top)
            * 4;
        let held: usize = self.cache.values().map(|e| e.bytes).sum();
        let old = self.cache.get(&cache_slot).map_or(0, |e| e.bytes);
        if held - old + bytes > self.cache_limit {
            return Err(Error::TooLong("bitmap cache size"));
        }
        self.push(&Pdu::SurfaceToCache {
            surface_id,
            cache_key,
            cache_slot,
            rect_src,
        })?;
        self.cache.insert(
            cache_slot,
            CacheSlotInfo {
                key: cache_key,
                bytes,
            },
        );
        Ok(())
    }

    /// `RDPGFX_CACHE_TO_SURFACE_PDU` (3.2.5.7), in a frame: the slot must hold a bitmap and the surface
    /// exist.
    pub fn cache_to_surface(
        &mut self,
        cache_slot: u16,
        surface_id: u16,
        dest_pts: Vec<Point16>,
    ) -> Result<(), Error> {
        self.need_frame()?;
        self.need_surface(surface_id)?;
        if !self.cache.contains_key(&cache_slot) {
            return Err(Error::Invalid("empty cache slot"));
        }
        self.check_count(dest_pts.len())?;
        self.push(&Pdu::CacheToSurface {
            cache_slot,
            surface_id,
            dest_pts,
        })
    }

    /// `RDPGFX_EVICT_CACHE_ENTRY_PDU` (3.2.5.8): the slot must hold a bitmap; the pair leaves the Bitmap
    /// Cache Map.
    pub fn evict_cache_entry(&mut self, cache_slot: u16) -> Result<(), Error> {
        self.need_confirmed()?;
        if !self.cache.contains_key(&cache_slot) {
            return Err(Error::Invalid("empty cache slot"));
        }
        self.push(&Pdu::EvictCacheEntry { cache_slot })?;
        self.cache.remove(&cache_slot);
        Ok(())
    }

    /// `RDPGFX_DELETE_ENCODING_CONTEXT_PDU` (3.2.5.3): the surface and the context must exist.
    pub fn delete_encoding_context(
        &mut self,
        surface_id: u16,
        codec_context_id: u32,
    ) -> Result<(), Error> {
        self.need_confirmed()?;
        self.need_surface(surface_id)?;
        if !self.contexts.contains(&(surface_id, codec_context_id)) {
            return Err(Error::Invalid("unknown codec context"));
        }
        self.push(&Pdu::DeleteEncodingContext {
            surface_id,
            codec_context_id,
        })?;
        self.contexts.remove(&(surface_id, codec_context_id));
        Ok(())
    }

    /// `RDPGFX_WIRE_TO_SURFACE_PDU_1` (3.2.5.1), in a frame, with a payload the caller encoded. The
    /// destination rectangle must lie inside the surface; the payload of [`CodecId::Uncompressed`] must be
    /// `4 * width * height` octets; AVC codecs are refused unless the confirmed set allows them
    /// ([`Self::avc420_allowed`], [`Self::avc444_allowed`]); [`CodecId::CaProgressive`] belongs to
    /// [`Self::wire_to_surface_2`].
    pub fn wire_to_surface_1(
        &mut self,
        surface_id: u16,
        codec: CodecId,
        pixel_format: PixelFormat,
        dest_rect: Rect16,
        bitmap_data: Vec<u8>,
    ) -> Result<(), Error> {
        self.need_frame()?;
        let s = self.need_surface(surface_id)?;
        if !rect_in(dest_rect, s.width, s.height) {
            return Err(Error::Invalid("destination rectangle"));
        }
        match codec {
            CodecId::CaProgressive => return Err(Error::Invalid("codec id")),
            CodecId::Avc420 if !self.avc420_allowed() => {
                return Err(Error::Invalid("AVC420 not negotiated"));
            }
            CodecId::Avc444 | CodecId::Avc444V2 if !self.avc444_allowed() => {
                return Err(Error::Invalid("AVC444 not negotiated"));
            }
            _ => {}
        }
        let w = WireToSurface1 {
            surface_id,
            codec,
            pixel_format,
            dest_rect,
            bitmap_data,
        };
        if codec == CodecId::Uncompressed {
            w.uncompressed_pixels()?;
        }
        self.push(&Pdu::WireToSurface1(w))
    }

    /// [`Self::wire_to_surface_1`] with [`CodecId::Uncompressed`] and the pixels of `dest_rect` (B, G, R,
    /// X or A per pixel, rows from the top, 2.2.2.1).
    pub fn wire_to_surface_uncompressed(
        &mut self,
        surface_id: u16,
        pixel_format: PixelFormat,
        dest_rect: Rect16,
        pixels: Vec<u8>,
    ) -> Result<(), Error> {
        self.wire_to_surface_1(
            surface_id,
            CodecId::Uncompressed,
            pixel_format,
            dest_rect,
            pixels,
        )
    }

    /// `RDPGFX_WIRE_TO_SURFACE_PDU_2` (3.2.5.2), in a frame: a RemoteFX Progressive stream the caller
    /// encoded, in the codec context `codec_context_id` of the surface (a new id starts a context; at most
    /// [`ServerLimits::max_codec_contexts`]). Refused when the confirmed set is 8.0 or 8.1 with
    /// `THINCLIENT`, which requires the RemoteFX codec in its place (2.2.3.1).
    pub fn wire_to_surface_2(
        &mut self,
        surface_id: u16,
        codec_context_id: u32,
        pixel_format: PixelFormat,
        bitmap_data: Vec<u8>,
    ) -> Result<(), Error> {
        self.need_frame()?;
        self.need_surface(surface_id)?;
        if !self.progressive_allowed() {
            return Err(Error::Invalid("progressive codec not negotiated"));
        }
        let new = !self.contexts.contains(&(surface_id, codec_context_id));
        if new && self.contexts.len() >= self.cfg.limits.max_codec_contexts {
            return Err(Error::TooLong("codec contexts"));
        }
        self.push(&Pdu::WireToSurface2 {
            surface_id,
            codec_context_id,
            pixel_format,
            bitmap_data,
        })?;
        self.contexts.insert((surface_id, codec_context_id));
        Ok(())
    }

    // ----- receiving ------------------------------------------------------------------------------

    /// One reassembled client message (client-to-server messages are not wrapped, 2.1). Replies are queued
    /// for [`Self::take_outgoing`]. Never panics; a framing error ends the driver
    /// ([`Self::is_failed`]), anything inside one PDU skips that PDU only.
    pub fn receive(&mut self, data: &[u8]) {
        if self.failed {
            return;
        }
        if data.len() > self.cfg.limits.max_incoming_bytes {
            self.fail("message above the size bound");
            return;
        }
        let mut at = 0;
        while at < data.len() && !self.failed {
            let rest = &data[at..];
            let Ok(h) = Header::decode(rest) else {
                self.fail("graphics PDU framing");
                break;
            };
            let n = usize::try_from(h.pdu_length).unwrap_or(rest.len());
            match Pdu::decode(rest) {
                Ok((pdu, used)) => {
                    at += used;
                    self.apply(pdu);
                }
                Err(Error::Unsupported(_)) => {
                    at += n;
                    self.push_event(ServerEvent::Protocol("unknown graphics command"));
                }
                Err(_) => {
                    at += n;
                    self.push_event(ServerEvent::Malformed("graphics PDU"));
                }
            }
        }
    }

    fn apply(&mut self, pdu: Pdu) {
        match pdu {
            Pdu::CapsAdvertise { caps_sets } => self.on_advertise(&caps_sets),
            Pdu::FrameAcknowledge {
                queue_depth,
                frame_id,
                total_frames_decoded,
            } => self.on_ack(queue_depth, frame_id, total_frames_decoded),
            Pdu::CacheImportOffer { entries } => self.on_offer(&entries),
            Pdu::QoeFrameAcknowledge {
                frame_id,
                timestamp,
                time_diff_se,
                time_diff_edr,
            } => self.on_qoe(QoeReport {
                frame_id,
                timestamp,
                time_diff_se,
                time_diff_edr,
            }),
            _ => self.push_event(ServerEvent::Protocol(
                "server-to-client PDU from the client",
            )),
        }
    }

    /// 3.2.5.18, 3.2.5.19: confirm the highest supported set of the advertisement.
    fn on_advertise(&mut self, caps: &[CapSet]) {
        let again = self.confirmed.is_some();
        if again {
            if !self.readvertise_allowed() {
                self.push_event(ServerEvent::Protocol("repeated capabilities advertisement"));
                return;
            }
            self.reset_protocol();
        }
        let mut best: Option<&CapSet> = None;
        for c in caps {
            if matches!(c, CapSet::Unknown { .. }) || !self.cfg.versions.contains(&c.version()) {
                continue;
            }
            if best.is_none_or(|b| c.version() > b.version()) {
                best = Some(c);
            }
        }
        let Some(best) = best else {
            self.close = true;
            self.push_event(ServerEvent::NoCommonCaps);
            return;
        };
        let set = self.confirm_set(best);
        let flags = flags_of(&set).unwrap_or(0);
        let small = matches!(set, CapSet::V103(_))
            || flags & (CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE) != 0;
        let (bytes, slots) = if small {
            (CACHE_SMALL, SLOTS_SMALL)
        } else {
            (CACHE_LARGE, SLOTS_LARGE)
        };
        self.cache_limit = bytes;
        self.cache_slots = slots;
        self.confirmed = Some(set.clone());
        // The confirmation is not frame bound and goes out ahead of anything the caller queues next.
        match self.push(&Pdu::CapsConfirm {
            caps_set: set.clone(),
        }) {
            Ok(()) => {
                if again {
                    self.push_event(ServerEvent::Readvertised);
                }
                self.push_event(ServerEvent::CapsConfirmed(set));
            }
            Err(_) => {
                self.confirmed = None;
                self.push_event(ServerEvent::Dropped("capabilities confirmation"));
            }
        }
    }

    /// The set the confirmation carries: the client's set with the flags this server stands behind. The
    /// text says only "the highest supported capability set" (3.2.5.19); masking the flags is a choice.
    fn confirm_set(&self, c: &CapSet) -> CapSet {
        let avc = self.cfg.enable_avc;
        let v10 = |f: u32, keep: u32| -> u32 {
            let mut o = f & (keep | CAPS_FLAG_AVC_DISABLED);
            if !avc || o & CAPS_FLAG_AVC_DISABLED != 0 {
                o |= CAPS_FLAG_AVC_DISABLED;
                o &= !CAPS_FLAG_AVC_THINCLIENT;
            }
            o
        };
        let cache = CAPS_FLAG_SMALL_CACHE;
        let thin = CAPS_FLAG_AVC_THINCLIENT;
        match *c {
            CapSet::V8(f) => CapSet::V8(f & (CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE)),
            CapSet::V81(f) => {
                let mut o =
                    f & (CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED);
                if !avc {
                    o &= !CAPS_FLAG_AVC420_ENABLED;
                }
                CapSet::V81(o)
            }
            CapSet::V10(f) => CapSet::V10(v10(f, cache)),
            CapSet::V102(f) => CapSet::V102(v10(f, cache)),
            CapSet::V103(f) => CapSet::V103(v10(f, thin)),
            CapSet::V104(f) => CapSet::V104(v10(f, cache | thin)),
            CapSet::V105(f) => CapSet::V105(v10(f, cache | thin)),
            CapSet::V106(f) => CapSet::V106(v10(f, cache | thin)),
            CapSet::V107(f) => {
                let mut o = v10(f, cache | thin | CAPS_FLAG_SCALEDMAP_DISABLE);
                if !self.cfg.scaled_mapping {
                    o |= CAPS_FLAG_SCALEDMAP_DISABLE;
                }
                CapSet::V107(o)
            }
            CapSet::V101 => CapSet::V101,
            CapSet::Unknown { .. } => c.clone(),
        }
    }

    /// 3.2.5.13: take the frame off the unacknowledged list, or clear the list on a suspend.
    fn on_ack(&mut self, queue_depth: u32, frame_id: u32, total: u32) {
        if self.confirmed.is_none() {
            self.push_event(ServerEvent::Protocol(
                "frame acknowledgement before the confirmation",
            ));
            return;
        }
        self.queue_depth = queue_depth;
        self.total_decoded = total;
        let pos = self.unacked.iter().position(|&f| f == frame_id);
        if queue_depth == SUSPEND_FRAME_ACKNOWLEDGEMENT {
            self.unacked.clear();
            if !self.suspended {
                self.suspended = true;
                self.push_event(ServerEvent::AckSuspended);
            }
        } else {
            if self.suspended {
                self.suspended = false;
                self.push_event(ServerEvent::AckResumed);
            }
            match pos {
                Some(i) => {
                    self.unacked.remove(i);
                }
                None => {
                    self.push_event(ServerEvent::Protocol("acknowledgement of an unknown frame"));
                }
            }
        }
        self.push_event(ServerEvent::Acknowledged {
            frame_id,
            queue_depth,
            total_frames_decoded: total,
        });
    }

    /// 3.2.5.16, 3.2.5.17: record what is imported and answer with the slots.
    fn on_offer(&mut self, entries: &[CacheEntryMetadata]) {
        if self.confirmed.is_none() {
            self.push_event(ServerEvent::Protocol(
                "cache import offer before the confirmation",
            ));
            return;
        }
        let max = match self.cfg.cache_import {
            CacheImportPolicy::Reject => 0,
            CacheImportPolicy::AcceptUpTo(n) => usize::from(n),
        };
        let mut slots: Vec<u16> = Vec::new();
        let mut held: usize = self.cache.values().map(|e| e.bytes).sum();
        let mut next = 1u16;
        for e in entries.iter().take(max) {
            // The first N entries are the ones imported, so the first that cannot be ends the import.
            let Ok(bytes) = usize::try_from(e.bitmap_length) else {
                break;
            };
            while next <= self.cache_slots && self.cache.contains_key(&next) {
                next += 1;
            }
            if next > self.cache_slots
                || held + bytes > self.cache_limit
                || self.slot_of_key(e.cache_key).is_some()
            {
                break;
            }
            self.cache.insert(
                next,
                CacheSlotInfo {
                    key: e.cache_key,
                    bytes,
                },
            );
            held += bytes;
            slots.push(next);
        }
        let imported = slots.len();
        match self.push(&Pdu::CacheImportReply { cache_slots: slots }) {
            Ok(()) => self.push_event(ServerEvent::CacheImport {
                offered: entries.len(),
                imported,
            }),
            Err(_) => self.push_event(ServerEvent::Dropped("cache import reply")),
        }
    }

    /// 3.2.5.21: informational only.
    fn on_qoe(&mut self, q: QoeReport) {
        if !self.qoe_allowed() {
            self.push_event(ServerEvent::Protocol(
                "QoE acknowledgement on a set that forbids it",
            ));
            return;
        }
        self.qoe = Some(q);
        self.push_event(ServerEvent::Qoe {
            frame_id: q.frame_id,
            timestamp: q.timestamp,
            time_diff_se: q.time_diff_se,
            time_diff_edr: q.time_diff_edr,
        });
    }
}

impl DvcHandler for EgfxServer {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        self.open_channel(channel_id)
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if self.channel != Some(channel_id) {
            return Vec::new();
        }
        self.receive(data);
        self.take_outgoing()
    }

    fn closed(&mut self, channel_id: u32) {
        self.close_channel(channel_id);
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.should_close()
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl EgfxServer {
    /// The driver boxed for [`DvcManager::register`](crate::dvc_manager::DvcManager::register) under
    /// [`crate::egfx::CHANNEL_NAME`]; read it back with `handler_as_mut::<EgfxServer>`.
    #[must_use]
    pub fn boxed(self) -> Box<dyn DvcHandler> {
        Box::new(self)
    }
}
