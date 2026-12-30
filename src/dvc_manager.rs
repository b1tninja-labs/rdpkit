//! A sans-I/O DVC client manager over the `drdynvc` static channel (MS-RDPEDYC 3.2).
//!
//! The caller hands every complete `drdynvc` message (after static channel reassembly) to
//! [`DvcManager::handle`] and sends the returned messages back on the same channel. The manager
//! answers the capabilities request (3.2.3.1, 3.2.3.1.4), routes a create request by channel name to
//! a handler the caller registered (3.2.3.2.1), reassembles data per channel under a byte cap
//! (3.1.5.2.3), closes (3.2.5.2) and answers soft-sync (3.2.5.3.1, 3.2.5.3.2).
//!
//! # Tunnels, compression and priorities
//!
//! The manager owns no socket and never learns of one by itself. The caller creates a multitransport
//! tunnel (MS-RDPEMT, [`crate::tunnel`]), sends the Initiate Multitransport Response with `S_OK`, and then
//! tells the manager with [`DvcManager::tunnel_ready`]. When the server's Soft-Sync Request lists channels
//! on a ready tunnel, the answer names that tunnel and those channels' data is routed to it
//! ([`Route::Tunnel`], [`DvcManager::send_routed`], [`DvcManager::handle_routed`]); with no ready tunnel the
//! answer lists none and everything stays on the static channel, as before. A tunnel datagram that
//! arrives before the request is a non-fatal error: the caller keeps it and offers it again (3.2.5.3.1).
//!
//! Compressed data PDUs (2.2.3.3, 2.2.3.4) are accepted once version 3 is negotiated, on the static channel
//! and on a reliable tunnel, with one RDP 8.0 Lite decompression context per channel
//! ([`crate::bulk::Rdp8Decompressor::new_lite`]). Sending them is opt-in ([`DvcLimits::compress`]): with it
//! set and version 3 negotiated, every message the manager sends on a channel is compressed with that
//! channel's own [`crate::bulk::Rdp8LiteCompressor`] (3.1.5.1.3, 3.1.5.1.4), on the static channel and on
//! the reliable tunnel and never on the lossy one, where the message goes uncompressed.
//! Compression state advances when a message is encoded, so the PDUs returned for a message must all be
//! sent, in order; a compressed PDU still queued when its channel moves to the lossy tunnel is dropped.
//!
//! # Static virtual channels over dynamic channels
//!
//! MS-RDPEDYC 3.1.5.4: when both sides set `TRANSPORTTYPE_UDP_PREFERRED` ([`TRANSPORTTYPE_UDP_PREFERRED`],
//! [`static_channel_tunnelling_supported`]) the server creates a dynamic channel named after each static
//! channel, except `drdynvc`, and all that channel's data travels on it. The caller says so with
//! [`DvcManager::enable_static_channel_tunnelling`] and registers the application end with
//! [`DvcManager::register_static_channel`]; a create request for such a name is refused unless the
//! tunnelling is enabled. The manager does not reassemble the data: [`DvcHandler::chunk`] gets each block as
//! it arrives with the `CHANNEL_FLAG_FIRST` and `CHANNEL_FLAG_LAST` the specification says can be recovered
//! (3.1.5.4.4) and the announced total length, so that the application performs the reassembly of MS-RDPBCGR
//! 3.1.5.2.2.1 itself. What the handler sends goes out as ordinary dynamic channel data, with no Channel PDU
//! Header. [`DvcManager::discard_static_channel`] is the application closing its static channel: the dynamic
//! channel stays open and what arrives is dropped silently (3.1.5.4.5).
//!
//! Priority classes (2.2.1.1.2, 2.2.2.1): [`DvcManager::queue_message`] files a message under its channel's
//! `Pri` and [`DvcManager::next_outbound`] hands out PDUs so that each class gets the share the
//! capabilities request's `PriorityCharge` values give it; see [`PriorityScheduler`].
//!
//! Policy and honest limits:
//! * A malformed, unrecognized, out-of-sequence or repeated PDU is [`Error`], and the manager is then
//!   dead: every later call fails too. The specification requires the static channel connection to be
//!   terminated (3.1.5.2.4), which the caller does.
//! * A message longer than the per-channel cap is not a protocol error. The channel is closed (a
//!   `DYNVC_CLOSE` is returned and the handler told); the specification says nothing about size limits.
//! * Data for a channel that is not open is ignored, since it can cross our own close on the wire.
//! * A failed create answers `E_FAIL` (MS-ERREF 2.1.1); the specification asks only for a negative
//!   value and the text read names no `NO_LISTENER` code.
//! * A tunnel datagram never ends the manager: its errors are returned and the caller drops the datagram
//!   (a lossy tunnel loses some anyway). A compressed PDU on the lossy tunnel, or a data PDU on a tunnel
//!   the channel was not switched to, is such an error.
//! * A Soft-Sync Request that puts a tunnelled static channel on the lossy tunnel breaks a MUST of
//!   3.1.5.4.3 (a reliable transport) and ends the manager like any other protocol error.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::any::Any;

use crate::Error;
use crate::bulk::{LITE_MAX_SEGMENT_OUTPUT, Rdp8Decompressor, Rdp8LiteCompressor};
use crate::channel::{CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST};
use crate::dvc::{
    CapsRequest, DVC_MAX_PDU_LEN, DvcPdu, DvcReassembler, Sender, SoftSyncChannelList,
    TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR, fragment, fragment_compressed,
};

/// The `RDP_SEGMENTED_DATA` descriptor of a single segment (MS-RDPEGFX 2.2.5.1, `DEBLOCK_SINGLE`), the
/// only form MS-RDPEDYC 2.2.3.3 and 2.2.3.4 allow.
const SEGMENTED_SINGLE: u8 = 0xE0;

/// `TRANSPORTTYPE_UDP_PREFERRED` (0x100): in the Server and Client Multitransport Channel Data, the
/// sender supports tunnelling static virtual channel traffic over dynamic channels (MS-RDPEDYC 3.1.5.4.1).
pub const TRANSPORTTYPE_UDP_PREFERRED: u32 = 0x100;

/// `SOFTSYNC_TCP_TO_UDP` (0x200): the flag that `TRANSPORTTYPE_UDP_PREFERRED` SHOULD be set only together
/// with (MS-RDPEDYC 3.1.5.4.1). Its own meaning is MS-RDPBCGR's and was not read here.
pub const SOFTSYNC_TCP_TO_UDP: u32 = 0x200;

/// Whether tunnelling static virtual channel traffic is supported by both sides: each of the Client and
/// Server Multitransport Channel Data `flags` has [`TRANSPORTTYPE_UDP_PREFERRED`] (MS-RDPEDYC 3.1.5.4.1).
/// A side that sets it without [`SOFTSYNC_TCP_TO_UDP`] breaks a SHOULD and is still taken at its word.
#[must_use]
pub fn static_channel_tunnelling_supported(client_flags: u32, server_flags: u32) -> bool {
    client_flags & server_flags & TRANSPORTTYPE_UDP_PREFERRED != 0
}

/// Where a DVC PDU travels: the `drdynvc` static channel of the main connection, or a multitransport
/// tunnel named by its soft-sync `TunnelType` ([`TUNNELTYPE_UDPFECR`] or [`TUNNELTYPE_UDPFECL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The `drdynvc` static virtual channel.
    Static,
    /// The tunnel of this `TunnelType`: wrap the PDU as the payload of an `RDP_TUNNEL_DATA`
    /// ([`crate::tunnel`]).
    Tunnel(u32),
}

/// One DVC PDU the caller must send, with where to send it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    /// The transport.
    pub route: Route,
    /// The encoded DVC PDU.
    pub pdu: Vec<u8>,
}

/// `E_FAIL`, the `CreationStatus` sent when no handler is registered or a bound is reached.
pub const CREATE_STATUS_FAILED: i32 = i32::MIN + 0x4005;

/// One block of a tunnelled static virtual channel (MS-RDPEDYC 3.1.5.4.2, 3.1.5.4.4), as it arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticChunk<'a> {
    /// `CHANNEL_FLAG_FIRST` and `CHANNEL_FLAG_LAST` ([`crate::channel`]) as recovered from the PDU kind: FIRST
    /// for a Data First (compressed or not) and for a Data that is the whole message, LAST for a Data
    /// that completes the message. The other flags cannot be recovered and are never set.
    pub flags: u32,
    /// The total length of the message this block belongs to, in octets: the `Length` of the Data First
    /// that began it, or the length of a whole message sent in one Data.
    pub total_length: u32,
    /// The block, after decompression if the PDU was compressed.
    pub data: &'a [u8],
}

impl StaticChunk<'_> {
    /// Whether this block begins a message.
    #[must_use]
    pub fn first(&self) -> bool {
        self.flags & CHANNEL_FLAG_FIRST != 0
    }

    /// Whether this block ends a message.
    #[must_use]
    pub fn last(&self) -> bool {
        self.flags & CHANNEL_FLAG_LAST != 0
    }
}

/// The application end of one named dynamic channel. No I/O: replies are returned, not sent.
pub trait DvcHandler {
    /// The server asked to open the channel; return `false` to refuse (the create response then
    /// carries a failure status and the channel is not kept). `priority` is the `Pri` field.
    fn open(&mut self, channel_id: u32, priority: u8) -> bool;
    /// One complete message arrived. Each returned payload is sent back on the same channel.
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>>;
    /// The channel closed, by the peer or because the manager closed it.
    fn closed(&mut self, channel_id: u32);
    /// Messages to send on the channel as soon as it is open, after the create response (the
    /// advertisement of a client-first protocol, say). Default: none.
    fn initial_messages(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let _ = channel_id;
        Vec::new()
    }
    /// Asked after every call to [`Self::initial_messages`] and [`Self::message`]: return true to have
    /// the manager close the channel (a `DYNVC_CLOSE` follows the replies and [`Self::closed`] is
    /// called). Default: never.
    fn close_requested(&mut self, channel_id: u32) -> bool {
        let _ = channel_id;
        false
    }
    /// One block of a static virtual channel tunnelled over this dynamic channel, for a handler
    /// registered with [`DvcManager::register_static_channel`] (which never calls [`Self::message`]). The
    /// block is not reassembled: the application does that from the flags. Each returned payload is sent
    /// back on the channel as one message. Default: ignore the block.
    fn chunk(&mut self, channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        let _ = (channel_id, chunk);
        Vec::new()
    }
    /// For [`DvcManager::handler_as`]: a handler that wants to be read back through the manager returns
    /// `Some(self)`. Default: `None`, the handler cannot be downcast (a handler that shares its state
    /// with the caller, like the camera and graphics drivers, is read through the caller's own handle).
    fn as_any(&self) -> Option<&dyn Any> {
        None
    }
    /// For [`DvcManager::handler_as_mut`]; see [`Self::as_any`].
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        None
    }
}

/// Bounds and version for a [`DvcManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvcLimits {
    /// Highest capabilities version to answer with (1..=3). The answer is the lower of this and the
    /// server's request.
    pub max_version: u16,
    /// Largest reassembled message per channel, in octets.
    pub max_message: usize,
    /// Most channels open at once.
    pub max_channels: usize,
    /// Largest encoded DVC PDU the manager sends.
    pub max_pdu: usize,
    /// Most octets [`DvcManager::queue_message`] holds, across all priority classes.
    pub max_queued: usize,
    /// Compress what the manager sends, when version 3 is negotiated (MS-RDPEDYC 3.1.5.1.3, 3.1.5.1.4):
    /// off by default. The peer has to support version 3 too, which its capabilities request shows; the
    /// manager answers with the lower version, so this takes effect only when both do.
    pub compress: bool,
}

impl Default for DvcLimits {
    fn default() -> Self {
        Self {
            // Version 3 adds compressed data, which the manager decompresses (RDP 8.0 Lite).
            max_version: 3,
            max_message: 4 * 1024 * 1024,
            max_channels: 64,
            max_pdu: DVC_MAX_PDU_LEN,
            max_queued: 4 * 1024 * 1024,
            compress: false,
        }
    }
}

/// Weighted sharing of the outbound PDUs of the four priority classes (MS-RDPEDYC 2.2.1.1.2).
///
/// `PriorityChargeN` is the price of one octet of class `N`: a class's share of the bandwidth is
/// proportional to the inverse of its charge, which is the specification's formula (`Base /
/// PriorityChargeN`). A charge of zero means "sent immediately", ahead of every priced class; the priced
/// classes share what remains. The specification gives the shares, not the mechanism: this is a virtual
/// time scheduler. Each priced class keeps a clock that advances by `octets * charge` for every PDU sent
/// from it, the next PDU comes from the non-empty class with the earliest clock, and a class that was
/// empty rejoins at the earliest clock of the others so that idleness is not saved up as credit.
///
/// Within a class the order is first in, first out, so one channel's PDUs keep their order.
#[derive(Debug, Clone)]
pub struct PriorityScheduler {
    charges: [u16; 4],
    clocks: [u64; 4],
    queues: [VecDeque<Queued>; 4],
    octets: usize,
}

#[derive(Debug, Clone)]
struct Queued {
    channel_id: u32,
    pdu: Vec<u8>,
    /// A compressed PDU: it may not go out on the lossy tunnel.
    compressed: bool,
}

impl PriorityScheduler {
    /// A scheduler with the four `PriorityCharge` values of a version 2 or 3 capabilities request.
    #[must_use]
    pub fn new(charges: [u16; 4]) -> Self {
        Self {
            charges,
            clocks: [0; 4],
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            octets: 0,
        }
    }

    /// File an encoded PDU of `channel_id` under `class` (0..=3; a larger value is treated as 3).
    pub fn push(&mut self, class: u8, channel_id: u32, pdu: Vec<u8>) {
        self.push_flagged(class, channel_id, pdu, false);
    }

    fn push_flagged(&mut self, class: u8, channel_id: u32, pdu: Vec<u8>, compressed: bool) {
        let c = usize::from(class.min(3));
        if self.queues[c].is_empty() && self.charges[c] != 0 {
            let floor = (0..4)
                .filter(|&o| o != c && self.charges[o] != 0 && !self.queues[o].is_empty())
                .map(|o| self.clocks[o])
                .min();
            if let Some(f) = floor {
                self.clocks[c] = self.clocks[c].max(f);
            }
        }
        self.octets = self.octets.saturating_add(pdu.len());
        self.queues[c].push_back(Queued {
            channel_id,
            pdu,
            compressed,
        });
    }

    /// The next PDU to send and its channel, or `None` when nothing is queued.
    pub fn pop(&mut self) -> Option<(u32, Vec<u8>)> {
        self.pop_flagged().map(|(c, p, _)| (c, p))
    }

    fn pop_flagged(&mut self) -> Option<(u32, Vec<u8>, bool)> {
        let immediate = (0..4).find(|&c| self.charges[c] == 0 && !self.queues[c].is_empty());
        let class = immediate.or_else(|| {
            (0..4)
                .filter(|&c| !self.queues[c].is_empty())
                .min_by_key(|&c| (self.clocks[c], c))
        })?;
        let q = self.queues[class].pop_front()?;
        self.octets = self.octets.saturating_sub(q.pdu.len());
        if self.charges[class] != 0 {
            let cost = (q.pdu.len() as u64).saturating_mul(u64::from(self.charges[class]));
            self.clocks[class] = self.clocks[class].saturating_add(cost);
        }
        Some((q.channel_id, q.pdu, q.compressed))
    }

    /// Drop everything queued for `channel_id`.
    pub fn remove_channel(&mut self, channel_id: u32) {
        for q in &mut self.queues {
            q.retain(|x| x.channel_id != channel_id);
        }
        self.octets = self.queues.iter().flatten().map(|x| x.pdu.len()).sum();
    }

    /// PDUs queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queues.iter().all(VecDeque::is_empty)
    }

    /// Octets queued.
    #[must_use]
    pub fn queued_octets(&self) -> usize {
        self.octets
    }
}

struct Open {
    id: u32,
    handler: usize,
    reassembler: DvcReassembler,
    /// `Pri` of the create request.
    priority: u8,
    /// Where this side sends the channel's data.
    route: Route,
    /// The tunnel the server's soft-sync request put the channel on, if any: the server's data for
    /// the channel arrives there and no longer on the static channel.
    server_tunnel: Option<u32>,
    /// The receive context of the RDP 8.0 Lite compression (3.1.5.2.5, 3.1.5.2.6): one per channel.
    decompressor: Rdp8Decompressor,
    /// The send context (3.1.5.1.3, 3.1.5.1.4), made when the first compressed message goes out.
    compressor: Option<Rdp8LiteCompressor>,
    /// A static virtual channel tunnelled over this channel (3.1.5.4): data is handed on in blocks.
    tunnelled: bool,
    /// The application closed its static channel: received data is dropped, nothing is sent (3.1.5.4.5).
    discarding: bool,
    /// For a tunnelled channel: the announced total and the octets received of the message in progress.
    partial: Option<(u32, usize)>,
}

/// The DVC client manager state. See the module documentation.
pub struct DvcManager {
    limits: DvcLimits,
    /// Name, handler and whether it is the end of a tunnelled static virtual channel.
    handlers: Vec<(Vec<u8>, Box<dyn DvcHandler>, bool)>,
    static_tunnelling: bool,
    open: Vec<Open>,
    negotiated: Option<u16>,
    soft_synced: bool,
    dead: bool,
    /// `PriorityCharge0..3` of a version 2 or 3 capabilities request.
    charges: Option<[u16; 4]>,
    scheduler: PriorityScheduler,
    ready_tunnels: Vec<u32>,
    lost_tunnels: Vec<u32>,
    /// Tunnel types the server's soft-sync request wrote data on.
    server_tunnels: Vec<u32>,
}

impl core::fmt::Debug for DvcManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DvcManager")
            .field("negotiated", &self.negotiated)
            .field("open", &self.open.len())
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl DvcManager {
    /// A manager with no handlers.
    #[must_use]
    pub fn new(limits: DvcLimits) -> Self {
        Self {
            limits,
            handlers: Vec::new(),
            static_tunnelling: false,
            open: Vec::new(),
            negotiated: None,
            soft_synced: false,
            dead: false,
            charges: None,
            scheduler: PriorityScheduler::new([1; 4]),
            ready_tunnels: Vec::new(),
            lost_tunnels: Vec::new(),
            server_tunnels: Vec::new(),
        }
    }

    /// Register a handler for the channel `name` (matched byte for byte).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty name, one holding NUL, or one already registered.
    pub fn register(&mut self, name: &[u8], handler: Box<dyn DvcHandler>) -> Result<(), Error> {
        if name.is_empty() || name.contains(&0) || self.handlers.iter().any(|(n, _, _)| n == name) {
            return Err(Error::Invalid("DVC listener name"));
        }
        self.handlers.push((name.to_vec(), handler, false));
        Ok(())
    }

    /// The names of the registered handlers (dynamic and tunnelled static), in registration order.
    #[must_use]
    pub fn handler_names(&self) -> Vec<&[u8]> {
        self.handlers.iter().map(|(n, _, _)| n.as_slice()).collect()
    }

    /// The handler registered under `name`, borrowed.
    #[must_use]
    pub fn handler(&self, name: &[u8]) -> Option<&dyn DvcHandler> {
        self.handlers
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, h, _)| h.as_ref())
    }

    /// The handler registered under `name`, borrowed mutably. A handler that holds the application's
    /// state (an audio client, say) can be driven between messages this way.
    #[must_use]
    pub fn handler_mut(&mut self, name: &[u8]) -> Option<&mut dyn DvcHandler> {
        for (n, h, _) in &mut self.handlers {
            if n == name {
                return Some(&mut **h);
            }
        }
        None
    }

    /// The handler under `name` as a `T`, when it opted in with [`DvcHandler::as_any`] and is one.
    #[must_use]
    pub fn handler_as<T: Any>(&self, name: &[u8]) -> Option<&T> {
        self.handler(name)?.as_any()?.downcast_ref::<T>()
    }

    /// As [`Self::handler_as`], mutably.
    #[must_use]
    pub fn handler_as_mut<T: Any>(&mut self, name: &[u8]) -> Option<&mut T> {
        self.handler_mut(name)?.as_any_mut()?.downcast_mut::<T>()
    }

    /// Register the application end of a static virtual channel that the server tunnels over a dynamic
    /// channel of the same name (MS-RDPEDYC 3.1.5.4.2); `name` is the ANSI name from the
    /// `channelDefArray` of the Client Network Data. The handler gets [`DvcHandler::chunk`] calls, not
    /// messages. A create request for it fails until [`Self::enable_static_channel_tunnelling`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty name, one holding NUL, one already registered, or `drdynvc`
    /// (compared without regard to case), which "MUST continue to be used as a static virtual channel".
    pub fn register_static_channel(
        &mut self,
        name: &[u8],
        handler: Box<dyn DvcHandler>,
    ) -> Result<(), Error> {
        if name.eq_ignore_ascii_case(b"drdynvc") {
            return Err(Error::Invalid("DRDYNVC is not tunnelled"));
        }
        if name.is_empty()
            || name.contains(&0)
            || self
                .handlers
                .iter()
                .any(|(n, _, _)| n.eq_ignore_ascii_case(name))
        {
            return Err(Error::Invalid("DVC listener name"));
        }
        self.handlers.push((name.to_vec(), handler, true));
        Ok(())
    }

    /// Both sides support tunnelling static virtual channels ([`static_channel_tunnelling_supported`]):
    /// create requests for the names of [`Self::register_static_channel`] are now answered. Without it
    /// they get a failure status. Not enabling it is also what "MUST NOT be used unless supported by
    /// both" asks of a side whose peer did not set the flag.
    pub fn enable_static_channel_tunnelling(&mut self) {
        self.static_tunnelling = true;
    }

    /// The application closed a tunnelled static virtual channel. The dynamic channel stays open for
    /// the length of the connection and what arrives on it is silently dropped (MS-RDPEDYC 3.1.5.4.5,
    /// "SHOULD remain open", "SHOULD silently discard"); sending on it fails.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or is not a tunnelled static channel.
    pub fn discard_static_channel(&mut self, channel_id: u32) -> Result<(), Error> {
        match self
            .open
            .iter_mut()
            .find(|o| o.id == channel_id && o.tunnelled)
        {
            Some(o) => {
                o.discarding = true;
                o.partial = None;
                Ok(())
            }
            None => Err(Error::Invalid("not a tunnelled static channel")),
        }
    }

    /// The version answered in the capabilities response, once negotiated.
    #[must_use]
    pub fn version(&self) -> Option<u16> {
        self.negotiated
    }

    /// Whether the channel is open.
    #[must_use]
    pub fn is_open(&self, channel_id: u32) -> bool {
        self.open.iter().any(|o| o.id == channel_id)
    }

    /// Whether the channel is the dynamic end of a tunnelled static virtual channel.
    #[must_use]
    pub fn is_static_channel(&self, channel_id: u32) -> bool {
        self.open.iter().any(|o| o.id == channel_id && o.tunnelled)
    }

    /// Whether the server sent a soft-sync request.
    #[must_use]
    pub fn soft_synced(&self) -> bool {
        self.soft_synced
    }

    /// Whether a protocol error ended the manager.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Where this side sends an open channel's data, or `None` if the channel is not open.
    #[must_use]
    pub fn route_of(&self, channel_id: u32) -> Option<Route> {
        self.open
            .iter()
            .find(|o| o.id == channel_id)
            .map(|o| o.route)
    }

    /// Tell the manager that a multitransport tunnel of `tunnel_type` ([`TUNNELTYPE_UDPFECR`] or
    /// [`TUNNELTYPE_UDPFECL`]) exists and that the Initiate Multitransport Response with `S_OK` was sent
    /// for it. Soft-sync may then switch channels to it (3.2.5.3.2: the response MUST NOT precede that
    /// Initiate Multitransport Response). Call it before the Soft-Sync Request is handled; a tunnel made
    /// ready afterwards is not used, since the answer has been sent.
    ///
    /// # Errors
    /// [`Error::Invalid`] for any other tunnel type.
    pub fn tunnel_ready(&mut self, tunnel_type: u32) -> Result<(), Error> {
        if tunnel_type != TUNNELTYPE_UDPFECR && tunnel_type != TUNNELTYPE_UDPFECL {
            return Err(Error::Invalid("DVC tunnel type"));
        }
        self.lost_tunnels.retain(|&t| t != tunnel_type);
        if !self.ready_tunnels.contains(&tunnel_type) {
            self.ready_tunnels.push(tunnel_type);
        }
        Ok(())
    }

    /// The tunnel of `tunnel_type` is gone. Returns the channels whose data was routed to it; their
    /// queued PDUs are dropped and sending on them fails until the caller closes them. The
    /// specification does not say what a client does with channels whose tunnel is lost (unverified),
    /// so no fallback to the static channel is attempted.
    pub fn tunnel_closed(&mut self, tunnel_type: u32) -> Vec<u32> {
        self.ready_tunnels.retain(|&t| t != tunnel_type);
        if !self.lost_tunnels.contains(&tunnel_type) {
            self.lost_tunnels.push(tunnel_type);
        }
        let ids: Vec<u32> = self
            .open
            .iter()
            .filter(|o| o.route == Route::Tunnel(tunnel_type))
            .map(|o| o.id)
            .collect();
        for &id in &ids {
            self.scheduler.remove_channel(id);
        }
        ids
    }

    /// Process one complete `drdynvc` message from the server; returns the messages to send back on
    /// the static channel.
    ///
    /// Every reply to a message from the static channel is itself for the static channel: once the
    /// server has moved a channel to a tunnel it sends no more data for it here, and a Data PDU for
    /// such a channel is a protocol error. A caller with tunnels still needs [`Self::handle_routed`]
    /// for the datagrams that arrive on them.
    ///
    /// # Errors
    /// Any decode error, or [`Error::Invalid`] for a PDU out of sequence. The manager is dead after
    /// one and the caller must terminate the static channel (MS-RDPEDYC 3.1.5.2.4).
    pub fn handle(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let out = self.handle_routed(Route::Static, message)?;
        Ok(out.into_iter().map(|o| o.pdu).collect())
    }

    /// Process one complete DVC PDU from the server that arrived on `from`: the `drdynvc` message, or
    /// the payload of an `RDP_TUNNEL_DATA` ([`crate::tunnel`]) of the tunnel with that `TunnelType`.
    /// Returns what to send, each with its route.
    ///
    /// # Errors
    /// For [`Route::Static`]: as [`Self::handle`], and the manager ends. For [`Route::Tunnel`]: the
    /// error is returned and the manager lives; [`Error::Invalid`] covers a datagram before the
    /// soft-sync request (keep it and offer it again afterwards), on a tunnel the request did not name,
    /// a PDU that is not data, a compressed PDU on the lossy tunnel and data for a channel that is on
    /// another transport.
    pub fn handle_routed(&mut self, from: Route, message: &[u8]) -> Result<Vec<Outbound>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        match from {
            Route::Static => {
                let r = self.handle_static(message);
                if r.is_err() {
                    self.dead = true;
                }
                r
            }
            Route::Tunnel(t) => self.handle_tunnel(t, message),
        }
    }

    fn handle_tunnel(&mut self, tunnel: u32, message: &[u8]) -> Result<Vec<Outbound>, Error> {
        // 3.2.5.3.1: no DVC data is read from a tunnel until the Soft-Sync Request has been received.
        if !self.soft_synced {
            return Err(Error::Invalid("DVC tunnel data before soft-sync"));
        }
        if !self.server_tunnels.contains(&tunnel) {
            return Err(Error::Invalid(
                "DVC data on a tunnel the server did not name",
            ));
        }
        let pdu = DvcPdu::decode(message, Sender::Server)?;
        // A Windows Server 2025 creates (and closes) dynamic channels on the tunnel once soft-sync has named it: a Create
        // Request for `Microsoft::Windows::RDS::Input` arrived as the payload of an `RDP_TUNNEL_DATA`
        // (`docs/notes/live-udp.md`). The answer goes back on the tunnel the request came on.
        match &pdu {
            DvcPdu::CreateRequest {
                channel_id,
                priority,
                name,
            } => return self.create_on_tunnel(tunnel, *channel_id, *priority, name),
            DvcPdu::Close { channel_id } => return self.close_on_tunnel(tunnel, *channel_id),
            _ => {}
        }
        let channel_id = match &pdu {
            DvcPdu::Data { channel_id, .. } | DvcPdu::DataFirst { channel_id, .. } => *channel_id,
            DvcPdu::DataCompressed { channel_id, .. }
            | DvcPdu::DataFirstCompressed { channel_id, .. } => {
                // 2.2.3.3, 2.2.3.4: reliable transports only.
                if tunnel == TUNNELTYPE_UDPFECL {
                    return Err(Error::Invalid("compressed DVC data on the lossy tunnel"));
                }
                *channel_id
            }
            _ => return Err(Error::Invalid("DVC PDU other than data on a tunnel")),
        };
        if let Some(o) = self.open.iter().find(|o| o.id == channel_id) {
            if o.server_tunnel != Some(tunnel) {
                return Err(Error::Invalid(
                    "DVC data on a tunnel the channel does not use",
                ));
            }
        }
        let mut out = Vec::new();
        self.data(channel_id, &pdu, &mut out)?;
        Ok(out)
    }

    /// A Create Request that arrived on `tunnel`: answered there, and the channel is on that tunnel from now on (the
    /// server writes it there; this side writes it there when the tunnel is ready).
    fn create_on_tunnel(
        &mut self,
        tunnel: u32,
        channel_id: u32,
        priority: u8,
        name: &[u8],
    ) -> Result<Vec<Outbound>, Error> {
        if self.is_open(channel_id) {
            return Err(Error::Invalid("DVC channel id already open"));
        }
        let status = self.create(channel_id, priority, name);
        let mut out = Vec::new();
        out.push(Outbound {
            route: Route::Tunnel(tunnel),
            pdu: DvcPdu::CreateResponse { channel_id, status }.encode()?,
        });
        if status == 0 {
            let usable = self.ready_tunnels.contains(&tunnel);
            if let Some(o) = self.open.iter_mut().find(|o| o.id == channel_id) {
                o.server_tunnel = Some(tunnel);
                if usable {
                    o.route = Route::Tunnel(tunnel);
                }
            }
            self.after_handler(channel_id, true, &[], &mut out)?;
        }
        Ok(out)
    }

    /// A Close that arrived on `tunnel`: answered there for an open channel, ignored for any other
    /// (MS-RDPEDYC 3.2.5.2).
    fn close_on_tunnel(&mut self, tunnel: u32, channel_id: u32) -> Result<Vec<Outbound>, Error> {
        let mut out = Vec::new();
        if let Some(pos) = self.open.iter().position(|o| o.id == channel_id) {
            if self.open[pos].server_tunnel != Some(tunnel) {
                return Err(Error::Invalid(
                    "DVC close on a tunnel the channel does not use",
                ));
            }
            let o = self.open.remove(pos);
            self.scheduler.remove_channel(channel_id);
            self.handlers[o.handler].1.closed(channel_id);
            out.push(Outbound {
                route: Route::Tunnel(tunnel),
                pdu: DvcPdu::Close { channel_id }.encode()?,
            });
        }
        Ok(out)
    }

    fn handle_static(&mut self, message: &[u8]) -> Result<Vec<Outbound>, Error> {
        let pdu = DvcPdu::decode(message, Sender::Server)?;
        let mut out = Vec::new();
        if self.negotiated.is_none() && !matches!(pdu, DvcPdu::CapsRequest(_)) {
            return Err(Error::Invalid("DVC PDU before capabilities"));
        }
        match pdu {
            DvcPdu::CapsRequest(req) => {
                if self.negotiated.is_some() {
                    return Err(Error::Invalid("repeated DVC capabilities"));
                }
                let asked = match req {
                    CapsRequest::V1 => 1,
                    CapsRequest::V2(_) => 2,
                    CapsRequest::V3(_) => 3,
                };
                let version = asked.min(self.limits.max_version.clamp(1, 3));
                self.negotiated = Some(version);
                if version >= 2 {
                    // 3.2.3.1.2, 3.2.3.1.3: the client SHOULD allocate bandwidth by the charges.
                    if let CapsRequest::V2(c) | CapsRequest::V3(c) = req {
                        self.charges = Some(c);
                        self.scheduler = PriorityScheduler::new(c);
                    }
                }
                push_static(&mut out, DvcPdu::CapsResponse { version }.encode()?);
            }
            DvcPdu::CreateRequest {
                channel_id,
                priority,
                name,
            } => {
                if self.is_open(channel_id) {
                    return Err(Error::Invalid("DVC channel id already open"));
                }
                let status = self.create(channel_id, priority, &name);
                push_static(
                    &mut out,
                    DvcPdu::CreateResponse { channel_id, status }.encode()?,
                );
                if status == 0 {
                    self.after_handler(channel_id, true, &[], &mut out)?;
                }
            }
            DvcPdu::Data { channel_id, .. }
            | DvcPdu::DataFirst { channel_id, .. }
            | DvcPdu::DataCompressed { channel_id, .. }
            | DvcPdu::DataFirstCompressed { channel_id, .. } => {
                // 3.2.5.3.1: SOFT_SYNC_TCP_FLUSHED, no more data on the static channel for a
                // channel the server moved to a tunnel.
                if self
                    .open
                    .iter()
                    .any(|o| o.id == channel_id && o.server_tunnel.is_some())
                {
                    return Err(Error::Invalid(
                        "DVC data on the static channel after soft-sync",
                    ));
                }
                self.data(channel_id, &pdu, &mut out)?;
            }
            DvcPdu::Close { channel_id } => {
                // MS-RDPEDYC 3.2.5.2: answer a close for an open channel, ignore any other.
                if let Some(pos) = self.open.iter().position(|o| o.id == channel_id) {
                    let o = self.open.remove(pos);
                    self.scheduler.remove_channel(channel_id);
                    self.handlers[o.handler].1.closed(channel_id);
                    push_static(&mut out, DvcPdu::Close { channel_id }.encode()?);
                }
            }
            DvcPdu::SoftSyncRequest { channel_lists, .. } => {
                if self.soft_synced {
                    return Err(Error::Invalid("repeated DVC soft-sync"));
                }
                let tunnels = self.soft_sync(&channel_lists)?;
                push_static(&mut out, DvcPdu::SoftSyncResponse { tunnels }.encode()?);
            }
            DvcPdu::CapsResponse { .. }
            | DvcPdu::CreateResponse { .. }
            | DvcPdu::SoftSyncResponse { .. } => {
                return Err(Error::Invalid("client-bound DVC PDU from the client side"));
            }
        }
        Ok(out)
    }

    /// Process a Soft-Sync Request (3.2.5.3.1, 3.2.5.3.2): note which channels the server writes on
    /// which tunnel, switch this side's writes to the tunnels that are ready, and return the
    /// `TunnelsToSwitch` of the response.
    fn soft_sync(&mut self, lists: &[SoftSyncChannelList]) -> Result<Vec<u32>, Error> {
        // 2.2.5.1.1: a TunnelType and a ChannelId MUST NOT appear in more than one list.
        let mut types: Vec<u32> = lists.iter().map(|l| l.tunnel_type).collect();
        types.sort_unstable();
        let mut ids: Vec<u32> = lists
            .iter()
            .flat_map(|l| l.dvc_ids.iter().copied())
            .collect();
        ids.sort_unstable();
        if types.windows(2).any(|w| w[0] == w[1]) || ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Invalid("soft-sync channel lists repeat a value"));
        }
        // 3.1.5.4.3: the server MUST name a reliable transport for a tunnelled static channel.
        for l in lists {
            if l.tunnel_type == TUNNELTYPE_UDPFECL
                && self
                    .open
                    .iter()
                    .any(|o| o.tunnelled && l.dvc_ids.contains(&o.id))
            {
                return Err(Error::Invalid(
                    "tunnelled static channel on the lossy tunnel",
                ));
            }
        }
        self.soft_synced = true;
        let mut switched = Vec::new();
        for l in lists {
            let t = l.tunnel_type;
            if t != TUNNELTYPE_UDPFECR && t != TUNNELTYPE_UDPFECL {
                // A tunnel type this crate does not know: nothing is read or written on it.
                continue;
            }
            self.server_tunnels.push(t);
            let usable = self.ready_tunnels.contains(&t);
            let mut any = false;
            for o in &mut self.open {
                if l.dvc_ids.contains(&o.id) {
                    o.server_tunnel = Some(t);
                    if usable {
                        o.route = Route::Tunnel(t);
                        any = true;
                    }
                }
            }
            if any {
                switched.push(t);
            }
        }
        Ok(switched)
    }

    fn create(&mut self, channel_id: u32, priority: u8, name: &[u8]) -> i32 {
        // A tunnelled static channel carries a static name, which is compared without regard to ASCII case.
        let Some(handler) = self.handlers.iter().position(|(n, _, tunnelled)| {
            n == name || (*tunnelled && n.eq_ignore_ascii_case(name))
        }) else {
            return CREATE_STATUS_FAILED;
        };
        let tunnelled = self.handlers[handler].2;
        // 3.1.5.4.1: tunnelling MUST NOT be used unless both sides support it.
        if tunnelled && !self.static_tunnelling {
            return CREATE_STATUS_FAILED;
        }
        if self.open.len() >= self.limits.max_channels {
            return CREATE_STATUS_FAILED;
        }
        if !self.handlers[handler].1.open(channel_id, priority) {
            return CREATE_STATUS_FAILED;
        }
        self.open.push(Open {
            id: channel_id,
            handler,
            reassembler: DvcReassembler::new(channel_id, self.limits.max_message),
            priority,
            route: Route::Static,
            server_tunnel: None,
            decompressor: Rdp8Decompressor::new_lite(),
            compressor: None,
            tunnelled,
            discarding: false,
            partial: None,
        });
        0
    }

    fn data(
        &mut self,
        channel_id: u32,
        pdu: &DvcPdu,
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Ok(());
        };
        // 3.1.5.4.5: after the application closed its static channel, what arrives is dropped.
        if self.open[pos].discarding {
            return Ok(());
        }
        // A compressed PDU is decompressed into the plain PDU the reassembler takes (3.1.5.2.5,
        // 3.1.5.2.6): the message may mix compressed and plain blocks.
        let plain;
        let feed = match pdu {
            DvcPdu::DataFirstCompressed {
                total_length, data, ..
            } => {
                let block = self.decompress(pos, data)?;
                plain = DvcPdu::DataFirst {
                    channel_id,
                    total_length: *total_length,
                    data: block,
                };
                &plain
            }
            DvcPdu::DataCompressed { data, .. } => {
                let block = self.decompress(pos, data)?;
                plain = DvcPdu::Data {
                    channel_id,
                    data: block,
                };
                &plain
            }
            other => other,
        };
        if self.open[pos].tunnelled {
            // 3.1.5.4.2: each block is delivered as it is; the application reassembles.
            let chunk = static_chunk(&mut self.open[pos], feed)?;
            let handler = self.open[pos].handler;
            let replies = self.handlers[handler].1.chunk(channel_id, &chunk);
            return self.after_handler(channel_id, false, &replies, out);
        }
        let msg = match self.open[pos].reassembler.push(feed) {
            Ok(m) => m,
            Err(Error::TooLong(_)) => {
                let o = self.open.remove(pos);
                self.scheduler.remove_channel(channel_id);
                self.handlers[o.handler].1.closed(channel_id);
                push_static(out, DvcPdu::Close { channel_id }.encode()?);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if let Some(msg) = msg {
            let handler = self.open[pos].handler;
            let replies = self.handlers[handler].1.message(channel_id, &msg);
            self.after_handler(channel_id, false, &replies, out)?;
        }
        Ok(())
    }

    /// Decompress the `RDP_SEGMENTED_DATA` of a compressed PDU with the channel's own context.
    fn decompress(&mut self, pos: usize, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.negotiated != Some(3) {
            return Err(Error::Invalid("compressed DVC data without version 3"));
        }
        // 2.2.3.3, 2.2.3.4: one RDP8_BULK_ENCODED_DATA segment, so the single descriptor.
        if data.first() != Some(&SEGMENTED_SINGLE) {
            return Err(Error::Invalid("compressed DVC data descriptor"));
        }
        self.open[pos]
            .decompressor
            .decompress(data, LITE_MAX_SEGMENT_OUTPUT)
    }

    /// Send what a handler produced (`initial` messages, or the replies to a message), then close
    /// the channel if the handler asks.
    fn after_handler(
        &mut self,
        channel_id: u32,
        initial: bool,
        replies: &[Vec<u8>],
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Ok(());
        };
        let handler = self.open[pos].handler;
        let first = if initial {
            self.handlers[handler].1.initial_messages(channel_id)
        } else {
            Vec::new()
        };
        for reply in first.iter().chain(replies) {
            self.send_into(channel_id, reply, out)?;
        }
        if self.handlers[handler].1.close_requested(channel_id) {
            let o = self.open.remove(pos);
            self.scheduler.remove_channel(channel_id);
            self.handlers[o.handler].1.closed(channel_id);
            push_static(out, DvcPdu::Close { channel_id }.encode()?);
        }
        Ok(())
    }

    fn route_for_send(&self, channel_id: u32) -> Result<Route, Error> {
        let route = self.route_of(channel_id).unwrap_or(Route::Static);
        if let Route::Tunnel(t) = route {
            if self.lost_tunnels.contains(&t) {
                return Err(Error::Invalid("DVC tunnel closed"));
            }
        }
        Ok(route)
    }

    /// Whether a message to `channel_id` over `route` is compressed: asked for, version 3, not empty
    /// and not for the lossy tunnel (2.2.3.3, 2.2.3.4: reliable transports only).
    fn will_compress(&self, channel_id: u32, route: Route, payload: &[u8]) -> bool {
        self.limits.compress
            && self.negotiated == Some(3)
            && route != Route::Tunnel(TUNNELTYPE_UDPFECL)
            && !payload.is_empty()
            && self.is_open(channel_id)
    }

    fn check_sendable(&self, channel_id: u32) -> Result<(), Error> {
        if self.open.iter().any(|o| o.id == channel_id && o.discarding) {
            return Err(Error::Invalid("static channel closed by the application"));
        }
        Ok(())
    }

    /// The encoded PDUs of one message, compressed with the channel's context when it applies, and
    /// whether they are.
    fn encode_message(
        &mut self,
        channel_id: u32,
        route: Route,
        payload: &[u8],
    ) -> Result<(Vec<Vec<u8>>, bool), Error> {
        self.check_sendable(channel_id)?;
        let max_pdu = self.limits.max_pdu;
        if self.will_compress(channel_id, route, payload) {
            if let Some(o) = self.open.iter_mut().find(|o| o.id == channel_id) {
                let comp = o.compressor.get_or_insert_with(Rdp8LiteCompressor::new);
                let pdus = fragment_compressed(channel_id, payload, max_pdu, |b| comp.compress(b))?;
                let mut encoded = Vec::with_capacity(pdus.len());
                for p in &pdus {
                    encoded.push(p.encode()?);
                }
                return Ok((encoded, true));
            }
        }
        let mut encoded = Vec::new();
        for p in fragment(channel_id, payload, max_pdu)? {
            encoded.push(p.encode()?);
        }
        Ok((encoded, false))
    }

    fn send_into(
        &mut self,
        channel_id: u32,
        payload: &[u8],
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let route = self.route_for_send(channel_id)?;
        let (encoded, _) = self.encode_message(channel_id, route, payload)?;
        out.extend(encoded.into_iter().map(|pdu| Outbound { route, pdu }));
        Ok(())
    }

    /// Send an application message on an open channel; returns the `drdynvc` messages (one Data PDU,
    /// or a Data First and Data PDUs). Use [`Self::send_routed`] once channels may be on a tunnel.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open, the manager ended, or the channel is routed to a
    /// tunnel.
    pub fn send(&mut self, channel_id: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if self.route_of(channel_id) != Some(Route::Static) || self.dead {
            return Err(Error::Invalid("DVC channel not open on the static channel"));
        }
        let mut out = Vec::new();
        self.send_into(channel_id, payload, &mut out)?;
        Ok(out.into_iter().map(|o| o.pdu).collect())
    }

    /// Send an application message on an open channel, at once and ahead of anything queued: the PDUs
    /// with the route the channel's data takes (the static channel until soft-sync moves it).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open, the manager ended, or its tunnel is closed.
    pub fn send_routed(&mut self, channel_id: u32, payload: &[u8]) -> Result<Vec<Outbound>, Error> {
        if self.dead || !self.is_open(channel_id) {
            return Err(Error::Invalid("DVC channel not open"));
        }
        let mut out = Vec::new();
        self.send_into(channel_id, payload, &mut out)?;
        Ok(out)
    }

    /// File an application message under its channel's priority class for [`Self::next_outbound`].
    /// With version 1, or no capabilities yet, every channel is one class and order is first in, first
    /// out; with version 2 or 3 the class is the `Pri` of the create request (2.2.2.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended or its tunnel is closed;
    /// [`Error::TooLong`] if the queue would pass [`DvcLimits::max_queued`].
    pub fn queue_message(&mut self, channel_id: u32, payload: &[u8]) -> Result<(), Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let Some(o) = self.open.iter().find(|o| o.id == channel_id) else {
            return Err(Error::Invalid("DVC channel not open"));
        };
        let class = if self.charges.is_some() {
            o.priority
        } else {
            0
        };
        let route = self.route_for_send(channel_id)?;
        self.check_sendable(channel_id)?;
        // The bound is checked on the worst case, a message that does not shrink, before compressing
        // changes the channel's context: a refused message must leave it alone.
        let pdus = if self.will_compress(channel_id, route, payload) {
            fragment_compressed(channel_id, payload, self.limits.max_pdu, |b| {
                let mut stored = alloc::vec![SEGMENTED_SINGLE, LITE_STORED];
                stored.extend_from_slice(b);
                Ok(stored)
            })?
        } else {
            fragment(channel_id, payload, self.limits.max_pdu)?
        };
        let mut total = self.scheduler.queued_octets();
        for p in &pdus {
            total = total.saturating_add(p.encode()?.len());
        }
        if total > self.limits.max_queued {
            return Err(Error::TooLong("DVC send queue"));
        }
        let (encoded, compressed) = self.encode_message(channel_id, route, payload)?;
        for e in encoded {
            self.scheduler
                .push_flagged(class, channel_id, e, compressed);
        }
        Ok(())
    }

    /// The next queued PDU, chosen by priority class (see [`PriorityScheduler`]), with the route its
    /// channel has at this moment.
    ///
    /// A compressed PDU whose channel was moved to the lossy tunnel since it was queued is dropped here:
    /// 2.2.3.3 and 2.2.3.4 allow compressed data on reliable transports only.
    pub fn next_outbound(&mut self) -> Option<Outbound> {
        loop {
            let (channel_id, pdu, compressed) = self.scheduler.pop_flagged()?;
            let route = self.route_of(channel_id).unwrap_or(Route::Static);
            if compressed && route == Route::Tunnel(TUNNELTYPE_UDPFECL) {
                continue;
            }
            return Some(Outbound { route, pdu });
        }
    }

    /// PDUs waiting in the priority queues.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.scheduler.len()
    }

    /// Close a channel from this side; returns the unsolicited `DYNVC_CLOSE` (3.2.5.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended.
    pub fn close(&mut self, channel_id: u32) -> Result<Vec<u8>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Err(Error::Invalid("DVC channel not open"));
        };
        let o = self.open.remove(pos);
        self.scheduler.remove_channel(channel_id);
        self.handlers[o.handler].1.closed(channel_id);
        DvcPdu::Close { channel_id }.encode()
    }
}

/// The `RDP8_BULK_ENCODED_DATA` header of a block sent as it is: type 6, `PACKET_COMPRESSED` clear.
const LITE_STORED: u8 = 0x06;

/// The block of a tunnelled static channel that `pdu` (a plain Data First or Data, decompressed already)
/// carries, with the flags of 3.1.5.4.4, and the message state advanced.
fn static_chunk<'a>(o: &mut Open, pdu: &'a DvcPdu) -> Result<StaticChunk<'a>, Error> {
    // An error leaves no message in progress, as the reassembler does.
    let partial = o.partial.take();
    match pdu {
        DvcPdu::DataFirst {
            total_length, data, ..
        } => {
            if partial.is_some() {
                return Err(Error::Invalid("data first inside a message"));
            }
            let total =
                usize::try_from(*total_length).map_err(|_| Error::TooLong("DVC message"))?;
            if data.len() > total {
                return Err(Error::Invalid("data longer than total length"));
            }
            let mut flags = CHANNEL_FLAG_FIRST;
            if data.len() == total {
                // Nothing follows, so the block also ends the message (unverified: the text
                // names Data PDUs for LAST, and a Data First this long is not expected).
                flags |= CHANNEL_FLAG_LAST;
            } else {
                o.partial = Some((*total_length, data.len()));
            }
            Ok(StaticChunk {
                flags,
                total_length: *total_length,
                data,
            })
        }
        DvcPdu::Data { data, .. } => match partial {
            None => Ok(StaticChunk {
                flags: CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST,
                total_length: u32::try_from(data.len())
                    .map_err(|_| Error::TooLong("DVC message"))?,
                data,
            }),
            Some((announced, got)) => {
                let total =
                    usize::try_from(announced).map_err(|_| Error::TooLong("DVC message"))?;
                let now = got.saturating_add(data.len());
                if now > total {
                    return Err(Error::Invalid("data longer than total length"));
                }
                let mut flags = 0;
                if now == total {
                    flags = CHANNEL_FLAG_LAST;
                } else {
                    o.partial = Some((announced, now));
                }
                Ok(StaticChunk {
                    flags,
                    total_length: announced,
                    data,
                })
            }
        },
        _ => Err(Error::Invalid("PDU for a tunnelled static channel")),
    }
}

fn push_static(out: &mut Vec<Outbound>, pdu: Vec<u8>) {
    out.push(Outbound {
        route: Route::Static,
        pdu,
    });
}
