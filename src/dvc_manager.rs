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
//! ([`crate::bulk::Rdp8Decompressor::new_lite`]). Nothing here compresses what it sends.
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

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::Error;
use crate::bulk::{LITE_MAX_SEGMENT_OUTPUT, Rdp8Decompressor};
use crate::dvc::{
    CapsRequest, DVC_MAX_PDU_LEN, DvcPdu, DvcReassembler, Sender, SoftSyncChannelList,
    TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR, fragment,
};

/// The `RDP_SEGMENTED_DATA` descriptor of a single segment (MS-RDPEGFX 2.2.5.1, `DEBLOCK_SINGLE`), the
/// only form MS-RDPEDYC 2.2.3.3 and 2.2.3.4 allow.
const SEGMENTED_SINGLE: u8 = 0xE0;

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
        self.queues[c].push_back(Queued { channel_id, pdu });
    }

    /// The next PDU to send and its channel, or `None` when nothing is queued.
    pub fn pop(&mut self) -> Option<(u32, Vec<u8>)> {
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
        Some((q.channel_id, q.pdu))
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
}

/// The DVC client manager state. See the module documentation.
pub struct DvcManager {
    limits: DvcLimits,
    handlers: Vec<(Vec<u8>, Box<dyn DvcHandler>)>,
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
        if name.is_empty() || name.contains(&0) || self.handlers.iter().any(|(n, _)| n == name) {
            return Err(Error::Invalid("DVC listener name"));
        }
        self.handlers.push((name.to_vec(), handler));
        Ok(())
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
        let Some(handler) = self.handlers.iter().position(|(n, _)| n == name) else {
            return CREATE_STATUS_FAILED;
        };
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

    fn send_into(
        &self,
        channel_id: u32,
        payload: &[u8],
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let route = self.route_for_send(channel_id)?;
        for pdu in fragment(channel_id, payload, self.limits.max_pdu)? {
            out.push(Outbound {
                route,
                pdu: pdu.encode()?,
            });
        }
        Ok(())
    }

    /// Send an application message on an open channel; returns the `drdynvc` messages (one Data PDU,
    /// or a Data First and Data PDUs). Use [`Self::send_routed`] once channels may be on a tunnel.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open, the manager ended, or the channel is routed to a
    /// tunnel.
    pub fn send(&self, channel_id: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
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
    pub fn send_routed(&self, channel_id: u32, payload: &[u8]) -> Result<Vec<Outbound>, Error> {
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
        self.route_for_send(channel_id)?;
        let pdus = fragment(channel_id, payload, self.limits.max_pdu)?;
        let mut encoded = Vec::with_capacity(pdus.len());
        let mut total = self.scheduler.queued_octets();
        for p in &pdus {
            let e = p.encode()?;
            total = total.saturating_add(e.len());
            encoded.push(e);
        }
        if total > self.limits.max_queued {
            return Err(Error::TooLong("DVC send queue"));
        }
        for e in encoded {
            self.scheduler.push(class, channel_id, e);
        }
        Ok(())
    }

    /// The next queued PDU, chosen by priority class (see [`PriorityScheduler`]), with the route its
    /// channel has at this moment.
    pub fn next_outbound(&mut self) -> Option<Outbound> {
        let (channel_id, pdu) = self.scheduler.pop()?;
        let route = self.route_of(channel_id).unwrap_or(Route::Static);
        Some(Outbound { route, pdu })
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

fn push_static(out: &mut Vec<Outbound>, pdu: Vec<u8>) {
    out.push(Outbound {
        route: Route::Static,
        pdu,
    });
}
