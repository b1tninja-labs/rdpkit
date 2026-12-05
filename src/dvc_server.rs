//! A sans-I/O DVC server manager over the `drdynvc` static channel (MS-RDPEDYC 3.3): the server end of
//! what [`crate::dvc_manager::DvcManager`] is the client end of, for lab servers and test peers.
//!
//! The caller sends the messages the manager returns on the `drdynvc` channel and hands every complete
//! message from the client (after static channel reassembly) to [`DvcServerManager::handle`].
//!
//! * [`DvcServerManager::start`] sends the capabilities request (3.3.3.1) and the manager adjusts to the
//!   client's answer, never above what it asked. The ten-second timer is the caller's: when it fires the
//!   caller calls [`DvcServerManager::capabilities_timeout`] and the channels that waited fail (3.3.2).
//! * [`DvcServerManager::create_channel`] is the application's request for a channel to a listener on the
//!   client (3.3.3.2): it allocates the `ChannelId` (the lowest free one, so a failed or closed channel's id is
//!   reused, 3.3.3.2) and holds the Create Request until the capabilities response arrived. The channel is
//!   open when the Create Response carries a zero or positive status; a negative one fails it.
//! * Data goes both ways with the rules of 3.1.5: [`DvcServerManager::send`] fragments (Data First, Data) or,
//!   with [`DvcServerLimits::compress`] and version 3, compresses per channel; incoming data is reassembled
//!   per channel under a byte cap and decompressed with the channel's own RDP 8.0 Lite context.
//! * [`DvcServerManager::close`] sends a Close and waits for the client's reply; a client's unsolicited Close
//!   is not answered (3.3.5.2).
//! * Soft-sync (3.3.5.3): [`DvcServerManager::soft_sync_request`] names the channels the server will write on a
//!   ready tunnel ([`DvcServerManager::tunnel_ready`]) and switches this side's writes at once; tunnel data is
//!   read only after the client's response and only for the tunnels and channels it switched.
//!
//! The application end of a channel is a [`DvcServerHandler`], which mirrors [`crate::dvc_manager::DvcHandler`]
//! and also has [`DvcServerHandler::outgoing`], the messages the application wants sent, collected by
//! [`DvcServerManager::poll`].
//!
//! # Static virtual channels over dynamic channels
//!
//! MS-RDPEDYC 3.1.5.4: when both sides set `TRANSPORTTYPE_UDP_PREFERRED`
//! ([`crate::dvc_manager::static_channel_tunnelling_supported`]) the server manager sends a Create Request
//! named after each static channel of the client's `channelDefArray`, except `drdynvc` (3.1.5.4.2). The caller
//! says so with [`DvcServerManager::enable_static_channel_tunnelling`] and then calls
//! [`DvcServerManager::create_static_channel`] once per such channel; the application end is a
//! [`DvcServerHandler`] whose [`DvcServerHandler::chunk`] gets each block as it arrived, with the
//! `CHANNEL_FLAG_FIRST` and `CHANNEL_FLAG_LAST` of 3.1.5.4.4 and the announced total, so that the application
//! reassembles (MS-RDPBCGR 3.1.5.2.2.1) itself; nothing is reassembled here, so the message cap does not apply.
//! What the server sends goes out as ordinary dynamic channel data. A soft-sync request that names such a
//! channel under the lossy tunnel is refused (3.1.5.4.3: a reliable transport "MUST" be named); naming the
//! channel at all is the caller's choice (a "SHOULD"). [`DvcServerManager::discard_static_channel`] is the
//! application closing its static channel: the dynamic channel stays open and what arrives is dropped
//! silently (3.1.5.4.5).
//!
//! Policy and honest limits:
//!
//! * A malformed, unrecognized, out-of-sequence or repeated PDU is [`Error`] and the manager is then dead
//!   (3.1.5.2.4: the caller terminates the static channel). Tunnel datagrams never end it.
//! * A message longer than the per-channel cap closes the channel (the specification has no size rule).
//! * No priority scheduling: "There is no processing specified ... for a priority class" (3.3.3.2); `Pri` is
//!   sent as the application gave it, and only with version 2 or 3.
//! * Static virtual channel tunnelling (3.1.5.4) is [`DvcServerManager::create_static_channel`]: see below.
//! * Nothing was run against a live client; see `docs/notes/dvc-server.md`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;

use crate::Error;
use crate::bulk::{LITE_MAX_SEGMENT_OUTPUT, Rdp8Decompressor, Rdp8LiteCompressor};
use crate::channel::{CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST};
use crate::dvc::{
    CapsRequest, DVC_MAX_PDU_LEN, DvcPdu, DvcReassembler, SOFT_SYNC_CHANNEL_LIST_PRESENT,
    SOFT_SYNC_TCP_FLUSHED, Sender, SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
    fragment, fragment_compressed,
};
use crate::dvc_manager::{Outbound, Route, StaticChunk};

/// The `RDP_SEGMENTED_DATA` descriptor of a single segment, the only form MS-RDPEDYC 2.2.3.3 and 2.2.3.4
/// allow.
const SEGMENTED_SINGLE: u8 = 0xE0;

/// The `PriorityCharge0..3` of the specification's own example (2.2.1.1.2, 4.1.1).
pub const EXAMPLE_PRIORITY_CHARGES: [u16; 4] = [0x3333, 0x1111, 0x0a3d, 0x04a7];

/// The application end, on the server, of one dynamic channel. No I/O: messages are returned, not sent.
pub trait DvcServerHandler {
    /// The client accepted the channel (a Create Response with a zero or positive status). The returned
    /// messages are sent on it at once. Default: none.
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let _ = channel_id;
        Vec::new()
    }
    /// The channel was not created: the client answered with the negative `status`, or `None` when no
    /// Create Request was sent because the capabilities exchange failed or timed out. Default: ignore.
    fn rejected(&mut self, channel_id: u32, status: Option<i32>) {
        let _ = (channel_id, status);
    }
    /// One complete message arrived. Each returned payload is sent back on the same channel.
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>>;
    /// The channel closed: by the client, by [`DvcServerManager::close`], or because the manager closed it.
    fn close(&mut self, channel_id: u32);
    /// One block of a static virtual channel tunnelled over this dynamic channel, for a handler given to
    /// [`DvcServerManager::create_static_channel`] (which never calls [`Self::message`]). The block is not
    /// reassembled: the application does that from the flags. Each returned payload is sent back on the
    /// channel as one message. Default: ignore the block.
    fn chunk(&mut self, channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        let _ = (channel_id, chunk);
        Vec::new()
    }
    /// Messages the application wants to send on the open channel, asked for by [`DvcServerManager::poll`].
    /// Default: none.
    fn outgoing(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let _ = channel_id;
        Vec::new()
    }
    /// Asked after every call to [`Self::open`], [`Self::message`] and [`Self::outgoing`]: true has the manager
    /// close the channel (a Close follows the replies and [`Self::close`] is called). Default: never.
    fn close_requested(&mut self, channel_id: u32) -> bool {
        let _ = channel_id;
        false
    }
    /// For [`DvcServerManager::handler_as`]: `Some(self)` lets the caller read the handler back. Default:
    /// `None`.
    fn as_any(&self) -> Option<&dyn Any> {
        None
    }
    /// For [`DvcServerManager::handler_as_mut`]; see [`Self::as_any`].
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        None
    }
}

/// Bounds and version for a [`DvcServerManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvcServerLimits {
    /// Highest version to offer (1..=3): the capabilities request is of this version.
    pub max_version: u16,
    /// `PriorityCharge0..3` sent with a version 2 or 3 request.
    pub priority_charges: [u16; 4],
    /// Largest reassembled message per channel, in octets.
    pub max_message: usize,
    /// Most channels (pending, open or closing) at once.
    pub max_channels: usize,
    /// Largest encoded DVC PDU the manager sends.
    pub max_pdu: usize,
    /// Compress what the manager sends when version 3 is negotiated (3.1.5.1.3, 3.1.5.1.4); off by default.
    pub compress: bool,
}

impl Default for DvcServerLimits {
    fn default() -> Self {
        Self {
            max_version: 3,
            priority_charges: EXAMPLE_PRIORITY_CHARGES,
            max_message: 4 * 1024 * 1024,
            max_channels: 64,
            max_pdu: DVC_MAX_PDU_LEN,
            compress: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caps {
    NotStarted,
    Sent,
    Negotiated(u16),
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChState {
    /// Create Request not sent yet (waiting for the capabilities response).
    Queued,
    /// Create Request sent, waiting for the Create Response.
    Requested,
    Open,
    /// Close sent, waiting for the client's Close.
    Closing,
}

struct Chan {
    id: u32,
    name: Vec<u8>,
    priority: u8,
    handler: Box<dyn DvcServerHandler>,
    state: ChState,
    reassembler: DvcReassembler,
    decompressor: Rdp8Decompressor,
    compressor: Option<Rdp8LiteCompressor>,
    /// Where this side writes the channel's data.
    route: Route,
    /// The tunnel the client's soft-sync response put the channel's data on.
    client_tunnel: Option<u32>,
    /// A static virtual channel tunnelled over this channel (3.1.5.4): data is handed on in blocks.
    tunnelled: bool,
    /// The application closed the static channel: data is dropped and nothing is sent (3.1.5.4.5).
    discarding: bool,
    /// For a tunnelled channel: the announced total and the octets received of the message in progress.
    partial: Option<(u32, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Soft {
    None,
    /// The request as sent; the response is awaited.
    Requested(Vec<SoftSyncChannelList>),
    /// The response arrived; these tunnel types carry client data.
    Done(Vec<u32>),
}

/// The DVC server manager state. See the module documentation.
pub struct DvcServerManager {
    limits: DvcServerLimits,
    caps: Caps,
    chans: Vec<Chan>,
    soft: Soft,
    ready_tunnels: Vec<u32>,
    static_tunnelling: bool,
    dead: bool,
}

impl core::fmt::Debug for DvcServerManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DvcServerManager")
            .field("caps", &self.caps)
            .field("channels", &self.chans.len())
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl DvcServerManager {
    /// A manager with no channels, before the capabilities request.
    #[must_use]
    pub fn new(limits: DvcServerLimits) -> Self {
        Self {
            limits,
            caps: Caps::NotStarted,
            chans: Vec::new(),
            soft: Soft::None,
            ready_tunnels: Vec::new(),
            static_tunnelling: false,
            dead: false,
        }
    }

    /// The negotiated version, once the client answered.
    #[must_use]
    pub fn version(&self) -> Option<u16> {
        match self.caps {
            Caps::Negotiated(v) => Some(v),
            _ => None,
        }
    }

    /// Whether the manager ended on a protocol error.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Whether the channel is open (the Create Response succeeded and no close started).
    #[must_use]
    pub fn is_open(&self, channel_id: u32) -> bool {
        self.chans
            .iter()
            .any(|c| c.id == channel_id && c.state == ChState::Open)
    }

    /// The `ChannelId`s the manager holds, in creation order: queued, requested, open and closing alike.
    #[must_use]
    pub fn channel_ids(&self) -> Vec<u32> {
        self.chans.iter().map(|c| c.id).collect()
    }

    /// The channel's name, while the manager holds the channel.
    #[must_use]
    pub fn channel_name(&self, channel_id: u32) -> Option<&[u8]> {
        self.chans
            .iter()
            .find(|c| c.id == channel_id)
            .map(|c| c.name.as_slice())
    }

    /// Whether the client's Soft-Sync Response arrived.
    #[must_use]
    pub fn soft_synced(&self) -> bool {
        matches!(self.soft, Soft::Done(_))
    }

    /// Where this side writes the channel's data.
    #[must_use]
    pub fn route_of(&self, channel_id: u32) -> Option<Route> {
        self.chans
            .iter()
            .find(|c| c.id == channel_id)
            .map(|c| c.route)
    }

    /// The handler of a channel the manager holds.
    #[must_use]
    pub fn handler(&self, channel_id: u32) -> Option<&dyn DvcServerHandler> {
        self.chans
            .iter()
            .find(|c| c.id == channel_id)
            .map(|c| c.handler.as_ref())
    }

    /// The handler of a channel, mutably.
    pub fn handler_mut(&mut self, channel_id: u32) -> Option<&mut dyn DvcServerHandler> {
        for c in &mut self.chans {
            if c.id == channel_id {
                return Some(&mut *c.handler);
            }
        }
        None
    }

    /// A handler read back as its concrete type, when it offers [`DvcServerHandler::as_any`].
    #[must_use]
    pub fn handler_as<T: Any>(&self, channel_id: u32) -> Option<&T> {
        self.handler(channel_id)?.as_any()?.downcast_ref::<T>()
    }

    /// A handler read back mutably; see [`Self::handler_as`].
    pub fn handler_as_mut<T: Any>(&mut self, channel_id: u32) -> Option<&mut T> {
        self.handler_mut(channel_id)?
            .as_any_mut()?
            .downcast_mut::<T>()
    }

    /// Sends the Capabilities Request (3.3.3.1): the version is the limit's, with `PriorityCharge0..3` from
    /// version 2 on. The caller starts its ten-second timer (3.3.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] if already started, or the limit is outside 1..=3.
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        if self.caps != Caps::NotStarted {
            return Err(Error::Invalid("DVC capabilities already requested"));
        }
        let c = self.limits.priority_charges;
        let req = match self.limits.max_version {
            1 => CapsRequest::V1,
            2 => CapsRequest::V2(c),
            3 => CapsRequest::V3(c),
            _ => return Err(Error::Invalid("DVC version limit")),
        };
        let pdu = DvcPdu::CapsRequest(req).encode()?;
        self.caps = Caps::Sent;
        Ok(pdu)
    }

    /// The client did not answer the Capabilities Request within ten seconds (3.3.2, 3.3.3.1.4): the server
    /// fails the creation of the channels that waited and sends no Create Request from now on. Returns the
    /// failed ids; each handler's [`DvcServerHandler::rejected`] was called with `None`. Does nothing once the
    /// client answered.
    pub fn capabilities_timeout(&mut self) -> Vec<u32> {
        if !matches!(self.caps, Caps::Sent | Caps::NotStarted) {
            return Vec::new();
        }
        self.caps = Caps::TimedOut;
        let mut failed = Vec::new();
        let mut i = 0;
        while i < self.chans.len() {
            if self.chans[i].state == ChState::Queued {
                let mut c = self.chans.remove(i);
                c.handler.rejected(c.id, None);
                failed.push(c.id);
            } else {
                i += 1;
            }
        }
        failed
    }

    /// Asks for a channel named `name` (the listener's name) with priority `priority` (0..=3, sent from
    /// version 2 on) and the application end `handler`. Returns the `ChannelId` and the Create Request, or no
    /// message while the capabilities response is still awaited (the request then comes out of
    /// [`Self::handle`] when it arrives).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty name, one holding NUL, a priority above 3, the manager ended or the
    /// capabilities exchange timed out, or the channel cap.
    pub fn create_channel(
        &mut self,
        name: &[u8],
        priority: u8,
        handler: Box<dyn DvcServerHandler>,
    ) -> Result<(u32, Vec<Vec<u8>>), Error> {
        self.create(name, priority, handler, false)
    }

    /// Both sides support tunnelling static virtual channels
    /// ([`crate::dvc_manager::static_channel_tunnelling_supported`]): [`Self::create_static_channel`] is now
    /// allowed. Without it that call fails, which is what "MUST NOT be used unless it is supported by both"
    /// (3.1.5.4.1) asks of a server whose client did not set the flag.
    pub fn enable_static_channel_tunnelling(&mut self) {
        self.static_tunnelling = true;
    }

    /// The server's Create Request for the static virtual channel `name` (3.1.5.4.2), the ANSI name from the
    /// client's `channelDefArray`. As [`Self::create_channel`], except that the handler gets
    /// [`DvcServerHandler::chunk`] calls, not messages, and priority is zero.
    ///
    /// # Errors
    /// [`Error::Invalid`] for `drdynvc` (compared without regard to case), which "MUST continue to be used as a
    /// static virtual channel", tunnelling not enabled, and the errors of [`Self::create_channel`].
    pub fn create_static_channel(
        &mut self,
        name: &[u8],
        handler: Box<dyn DvcServerHandler>,
    ) -> Result<(u32, Vec<Vec<u8>>), Error> {
        if name.eq_ignore_ascii_case(b"drdynvc") {
            return Err(Error::Invalid("DRDYNVC is not tunnelled"));
        }
        if !self.static_tunnelling {
            return Err(Error::Invalid("static channel tunnelling not enabled"));
        }
        self.create(name, 0, handler, true)
    }

    /// The application closed a tunnelled static virtual channel. The dynamic channel stays open for the
    /// length of the connection and what arrives on it is silently dropped (3.1.5.4.5, "SHOULD remain open",
    /// "SHOULD silently discard"); sending on it fails and [`Self::poll`] skips it.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or is not a tunnelled static channel.
    pub fn discard_static_channel(&mut self, channel_id: u32) -> Result<(), Error> {
        match self
            .chans
            .iter_mut()
            .find(|c| c.id == channel_id && c.tunnelled && c.state == ChState::Open)
        {
            Some(c) => {
                c.discarding = true;
                c.partial = None;
                Ok(())
            }
            None => Err(Error::Invalid("not a tunnelled static channel")),
        }
    }

    /// Whether the channel is the dynamic end of a tunnelled static virtual channel.
    #[must_use]
    pub fn is_static_channel(&self, channel_id: u32) -> bool {
        self.chans.iter().any(|c| c.id == channel_id && c.tunnelled)
    }

    fn create(
        &mut self,
        name: &[u8],
        priority: u8,
        handler: Box<dyn DvcServerHandler>,
        tunnelled: bool,
    ) -> Result<(u32, Vec<Vec<u8>>), Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        if self.caps == Caps::TimedOut {
            return Err(Error::Invalid("DVC capabilities timed out"));
        }
        if name.is_empty() || name.contains(&0) || priority > 3 {
            return Err(Error::Invalid("DVC channel name or priority"));
        }
        if self.chans.len() >= self.limits.max_channels {
            return Err(Error::Invalid("DVC channel cap"));
        }
        // 3.3.3.2: the id is unique in the session and is reused once a channel failed or closed.
        let mut id = 1u32;
        while self.chans.iter().any(|c| c.id == id) {
            id = id
                .checked_add(1)
                .ok_or(Error::Invalid("DVC channel ids exhausted"))?;
        }
        self.chans.push(Chan {
            id,
            name: name.to_vec(),
            priority,
            handler,
            state: ChState::Queued,
            reassembler: DvcReassembler::new(id, self.limits.max_message),
            decompressor: Rdp8Decompressor::new_lite(),
            compressor: None,
            route: Route::Static,
            client_tunnel: None,
            tunnelled,
            discarding: false,
            partial: None,
        });
        let mut out = Vec::new();
        if let Caps::Negotiated(v) = self.caps {
            let pos = self.chans.len() - 1;
            out.push(self.create_request(pos, v)?);
        }
        Ok((id, out))
    }

    fn create_request(&mut self, pos: usize, version: u16) -> Result<Vec<u8>, Error> {
        let c = &mut self.chans[pos];
        c.state = ChState::Requested;
        DvcPdu::CreateRequest {
            channel_id: c.id,
            // 2.2.2.1: the priority is honoured from version 2; a version 1 request carries zero.
            priority: if version >= 2 { c.priority } else { 0 },
            name: c.name.clone(),
        }
        .encode()
    }

    /// Process one complete `drdynvc` message from the client; returns what to send back on it.
    ///
    /// # Errors
    /// A malformed, unrecognized, out-of-sequence or repeated PDU is [`Error::Invalid`] (or the decoder's
    /// error) and the manager ends (3.1.5.2.4).
    pub fn handle(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let out = self.handle_routed(Route::Static, message)?;
        Ok(out.into_iter().map(|o| o.pdu).collect())
    }

    /// Process one DVC PDU from the client that arrived on `from`: the `drdynvc` message, or the payload of
    /// an `RDP_TUNNEL_DATA` of the tunnel with that `TunnelType`. Returns what to send, each with its route.
    ///
    /// # Errors
    /// For [`Route::Static`]: as [`Self::handle`], and the manager ends. For [`Route::Tunnel`]: the error is
    /// returned and the manager lives; [`Error::Invalid`] covers a datagram before the client's Soft-Sync
    /// Response (3.3.5.3.2), on a tunnel it did not switch, for a channel it did not move there, a PDU that
    /// is not data, and a compressed PDU on the lossy tunnel.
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
        // 3.3.5.3.2: no DVC data is read from a tunnel until the Soft-Sync Response has been received.
        let Soft::Done(types) = &self.soft else {
            return Err(Error::Invalid(
                "DVC tunnel data before the soft-sync response",
            ));
        };
        if !types.contains(&tunnel) {
            return Err(Error::Invalid(
                "DVC data on a tunnel the client did not switch",
            ));
        }
        let pdu = DvcPdu::decode(message, Sender::Client)?;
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
        if let Some(c) = self.chans.iter().find(|c| c.id == channel_id) {
            if c.client_tunnel != Some(tunnel) {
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
        let pdu = DvcPdu::decode(message, Sender::Client)?;
        let mut out = Vec::new();
        if self.caps == Caps::NotStarted {
            return Err(Error::Invalid("DVC PDU before the capabilities request"));
        }
        match pdu {
            DvcPdu::CapsResponse { version } => self.on_caps_response(version, &mut out)?,
            DvcPdu::CreateResponse { channel_id, status } => {
                self.on_create_response(channel_id, status, &mut out)?;
            }
            DvcPdu::Data { channel_id, .. }
            | DvcPdu::DataFirst { channel_id, .. }
            | DvcPdu::DataCompressed { channel_id, .. }
            | DvcPdu::DataFirstCompressed { channel_id, .. } => {
                if self
                    .chans
                    .iter()
                    .any(|c| c.id == channel_id && c.client_tunnel.is_some())
                {
                    // SOFT_SYNC_TCP_FLUSHED reading: the client moved the channel's data to a tunnel.
                    return Err(Error::Invalid(
                        "DVC data on the static channel after soft-sync",
                    ));
                }
                self.data(channel_id, &pdu, &mut out)?;
            }
            DvcPdu::Close { channel_id } => self.on_close(channel_id)?,
            DvcPdu::SoftSyncResponse { tunnels } => self.on_soft_sync_response(&tunnels)?,
            DvcPdu::CapsRequest(_)
            | DvcPdu::CreateRequest { .. }
            | DvcPdu::SoftSyncRequest { .. } => {
                return Err(Error::Invalid("server-bound DVC PDU from the client side"));
            }
        }
        Ok(out)
    }

    fn on_caps_response(&mut self, version: u16, out: &mut Vec<Outbound>) -> Result<(), Error> {
        match self.caps {
            Caps::Sent => {}
            // A late answer after the timeout: the server already stopped (3.3.3.1.4); nothing changes.
            Caps::TimedOut => return Ok(()),
            _ => return Err(Error::Invalid("repeated DVC capabilities response")),
        }
        // 3.3.3.1: the server adjusts to the client's level, which cannot be above what was offered.
        if version == 0 || version > self.limits.max_version {
            return Err(Error::Invalid("DVC version above the request"));
        }
        self.caps = Caps::Negotiated(version);
        for pos in 0..self.chans.len() {
            if self.chans[pos].state == ChState::Queued {
                let pdu = self.create_request(pos, version)?;
                push_static(out, pdu);
            }
        }
        Ok(())
    }

    fn on_create_response(
        &mut self,
        channel_id: u32,
        status: i32,
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let Some(pos) = self
            .chans
            .iter()
            .position(|c| c.id == channel_id && c.state == ChState::Requested)
        else {
            return Err(Error::Invalid("DVC create response for no request"));
        };
        if status < 0 {
            // 3.3.3.2: the id may be reused; the optional Close for the failed channel is not sent.
            let mut c = self.chans.remove(pos);
            c.handler.rejected(channel_id, Some(status));
            return Ok(());
        }
        self.chans[pos].state = ChState::Open;
        let initial = self.chans[pos].handler.open(channel_id);
        self.after_handler(channel_id, &initial, out)
    }

    fn on_close(&mut self, channel_id: u32) -> Result<(), Error> {
        let Some(pos) = self.chans.iter().position(|c| c.id == channel_id) else {
            // A close for a channel the manager no longer holds crossed ours.
            return Ok(());
        };
        match self.chans[pos].state {
            // 3.3.5.2: the server does not respond to the client's close.
            ChState::Open => {
                let mut c = self.chans.remove(pos);
                c.handler.close(channel_id);
            }
            // The client's reply to our close: the id may be reused.
            ChState::Closing => {
                self.chans.remove(pos);
            }
            ChState::Queued | ChState::Requested => {
                return Err(Error::Invalid("DVC close before the channel was created"));
            }
        }
        Ok(())
    }

    fn on_soft_sync_response(&mut self, tunnels: &[u32]) -> Result<(), Error> {
        let Soft::Requested(lists) = &self.soft else {
            return Err(Error::Invalid("DVC soft-sync response without a request"));
        };
        let mut seen: Vec<u32> = Vec::new();
        for t in tunnels {
            if seen.contains(t) || !lists.iter().any(|l| l.tunnel_type == *t) {
                return Err(Error::Invalid(
                    "DVC soft-sync response names a tunnel not requested",
                ));
            }
            seen.push(*t);
        }
        for l in lists {
            if seen.contains(&l.tunnel_type) {
                for c in &mut self.chans {
                    if l.dvc_ids.contains(&c.id) {
                        c.client_tunnel = Some(l.tunnel_type);
                    }
                }
            }
        }
        self.soft = Soft::Done(seen);
        Ok(())
    }

    /// Marks the tunnel with this `TunnelType` ready: it exists and the successful Initiate Multitransport
    /// Response arrived (3.3.5.3.1). A soft-sync request may list only ready tunnels.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a type other than [`TUNNELTYPE_UDPFECR`] and [`TUNNELTYPE_UDPFECL`].
    pub fn tunnel_ready(&mut self, tunnel_type: u32) -> Result<(), Error> {
        if tunnel_type != TUNNELTYPE_UDPFECR && tunnel_type != TUNNELTYPE_UDPFECL {
            return Err(Error::Invalid("DVC tunnel type"));
        }
        if !self.ready_tunnels.contains(&tunnel_type) {
            self.ready_tunnels.push(tunnel_type);
        }
        Ok(())
    }

    /// Builds the Soft-Sync Request (3.3.5.3.1) and, from this moment, writes each listed open channel on its
    /// tunnel ("immediately after sending this PDU ... consistently use either a multitransport tunnel or
    /// the static channel"). Send the PDU on the static channel first. The flags are `SOFT_SYNC_TCP_FLUSHED`
    /// and, with a list, `SOFT_SYNC_CHANNEL_LIST_PRESENT`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a second request, a tunnel that is not ready, a type or channel in more than
    /// one list (2.2.5.1.1), a channel that is not open, or capabilities not negotiated.
    pub fn soft_sync_request(&mut self, lists: Vec<SoftSyncChannelList>) -> Result<Vec<u8>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        if self.soft != Soft::None {
            return Err(Error::Invalid("DVC soft-sync already requested"));
        }
        if self.version().is_none() {
            return Err(Error::Invalid("DVC soft-sync before capabilities"));
        }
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
        if lists
            .iter()
            .any(|l| !self.ready_tunnels.contains(&l.tunnel_type))
        {
            return Err(Error::Invalid("soft-sync names a tunnel that is not ready"));
        }
        if ids.iter().any(|id| !self.is_open(*id)) {
            return Err(Error::Invalid("soft-sync names a channel that is not open"));
        }
        // 3.1.5.4.3: a request naming a tunnelled static channel MUST name a reliable transport.
        if lists.iter().any(|l| {
            l.tunnel_type == TUNNELTYPE_UDPFECL
                && self
                    .chans
                    .iter()
                    .any(|c| c.tunnelled && l.dvc_ids.contains(&c.id))
        }) {
            return Err(Error::Invalid(
                "tunnelled static channel on the lossy tunnel",
            ));
        }
        let mut flags = SOFT_SYNC_TCP_FLUSHED;
        if !lists.is_empty() {
            flags |= SOFT_SYNC_CHANNEL_LIST_PRESENT;
        }
        let pdu = DvcPdu::SoftSyncRequest {
            flags,
            channel_lists: lists.clone(),
        }
        .encode()?;
        for l in &lists {
            for c in &mut self.chans {
                if l.dvc_ids.contains(&c.id) {
                    c.route = Route::Tunnel(l.tunnel_type);
                }
            }
        }
        self.soft = Soft::Requested(lists);
        Ok(pdu)
    }

    /// Reassemble and deliver a data PDU of an open channel; data for a closing or unknown channel is ignored
    /// (it can cross a close), data for one that is not yet created is out of sequence.
    fn data(
        &mut self,
        channel_id: u32,
        pdu: &DvcPdu,
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let Some(pos) = self.chans.iter().position(|c| c.id == channel_id) else {
            return Ok(());
        };
        match self.chans[pos].state {
            ChState::Open => {}
            ChState::Closing => return Ok(()),
            ChState::Queued | ChState::Requested => {
                return Err(Error::Invalid("DVC data before the channel was created"));
            }
        }
        // 3.1.5.4.5: after the application closed its static channel, what arrives is dropped.
        if self.chans[pos].discarding {
            return Ok(());
        }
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
        if self.chans[pos].tunnelled {
            // 3.1.5.4.2: each block is delivered as it is; the application reassembles.
            let c = &mut self.chans[pos];
            let chunk = static_chunk(&mut c.partial, feed)?;
            let replies = c.handler.chunk(channel_id, &chunk);
            return self.after_handler(channel_id, &replies, out);
        }
        let msg = match self.chans[pos].reassembler.push(feed) {
            Ok(m) => m,
            Err(Error::TooLong(_)) => {
                // Over the cap: not a protocol error, the channel is closed.
                self.begin_close(pos, out)?;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if let Some(msg) = msg {
            let replies = self.chans[pos].handler.message(channel_id, &msg);
            self.after_handler(channel_id, &replies, out)?;
        }
        Ok(())
    }

    fn decompress(&mut self, pos: usize, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.version() != Some(3) {
            return Err(Error::Invalid("compressed DVC data without version 3"));
        }
        if data.first() != Some(&SEGMENTED_SINGLE) {
            return Err(Error::Invalid("compressed DVC data descriptor"));
        }
        self.chans[pos]
            .decompressor
            .decompress(data, LITE_MAX_SEGMENT_OUTPUT)
    }

    /// Send what a handler produced, then close the channel if it asks.
    fn after_handler(
        &mut self,
        channel_id: u32,
        replies: &[Vec<u8>],
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let Some(pos) = self.chans.iter().position(|c| c.id == channel_id) else {
            return Ok(());
        };
        for reply in replies {
            self.send_into(channel_id, reply, out)?;
        }
        if self.chans[pos].handler.close_requested(channel_id) {
            self.begin_close(pos, out)?;
        }
        Ok(())
    }

    /// The server closes the channel: Close sent, handler told, the id held until the client's reply.
    fn begin_close(&mut self, pos: usize, out: &mut Vec<Outbound>) -> Result<(), Error> {
        let c = &mut self.chans[pos];
        c.state = ChState::Closing;
        let id = c.id;
        c.handler.close(id);
        push_static(out, DvcPdu::Close { channel_id: id }.encode()?);
        Ok(())
    }

    /// The application closes an open channel (3.3.5.2): returns the Close PDU; the handler's
    /// [`DvcServerHandler::close`] is called now and the id stays held until the client's Close arrives.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended.
    pub fn close(&mut self, channel_id: u32) -> Result<Vec<u8>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let Some(pos) = self
            .chans
            .iter()
            .position(|c| c.id == channel_id && c.state == ChState::Open)
        else {
            return Err(Error::Invalid("DVC channel not open"));
        };
        let mut out = Vec::new();
        self.begin_close(pos, &mut out)?;
        Ok(out.remove(0).pdu)
    }

    /// Collects each open channel's [`DvcServerHandler::outgoing`] messages and returns the PDUs to send.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the manager ended; the errors of sending.
    pub fn poll(&mut self) -> Result<Vec<Outbound>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let mut out = Vec::new();
        let ids: Vec<u32> = self
            .chans
            .iter()
            .filter(|c| c.state == ChState::Open && !c.discarding)
            .map(|c| c.id)
            .collect();
        for id in ids {
            let Some(pos) = self.chans.iter().position(|c| c.id == id) else {
                continue;
            };
            let msgs = self.chans[pos].handler.outgoing(id);
            self.after_handler(id, &msgs, &mut out)?;
        }
        Ok(out)
    }

    /// Sends an application message on an open channel on the static channel; returns the `drdynvc` messages
    /// (a Data PDU, or a Data First and Data PDUs; compressed ones with [`DvcServerLimits::compress`] and
    /// version 3). Use [`Self::send_routed`] once channels may be on a tunnel.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open, the manager ended, or the channel is on a tunnel.
    pub fn send(&mut self, channel_id: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let out = self.send_routed(channel_id, payload)?;
        if out.iter().any(|o| o.route != Route::Static) {
            return Err(Error::Invalid("DVC channel is on a tunnel"));
        }
        Ok(out.into_iter().map(|o| o.pdu).collect())
    }

    /// As [`Self::send`], each PDU with its route. The PDUs of one message must all be sent, in order: the
    /// compression context advances when a message is encoded.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended.
    pub fn send_routed(&mut self, channel_id: u32, payload: &[u8]) -> Result<Vec<Outbound>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        if !self.is_open(channel_id) {
            return Err(Error::Invalid("DVC channel not open"));
        }
        let mut out = Vec::new();
        self.send_into(channel_id, payload, &mut out)?;
        Ok(out)
    }

    fn send_into(
        &mut self,
        channel_id: u32,
        payload: &[u8],
        out: &mut Vec<Outbound>,
    ) -> Result<(), Error> {
        let version = self.version();
        let max_pdu = self.limits.max_pdu;
        let compress = self.limits.compress;
        let Some(c) = self.chans.iter_mut().find(|c| c.id == channel_id) else {
            return Err(Error::Invalid("DVC channel not open"));
        };
        if c.discarding {
            return Err(Error::Invalid("static channel closed by the application"));
        }
        let route = c.route;
        let mut encoded = Vec::new();
        // 2.2.3.3, 2.2.3.4: compressed data only with version 3 and only on a reliable transport.
        if compress
            && version == Some(3)
            && route != Route::Tunnel(TUNNELTYPE_UDPFECL)
            && !payload.is_empty()
        {
            let comp = c.compressor.get_or_insert_with(Rdp8LiteCompressor::new);
            for p in fragment_compressed(channel_id, payload, max_pdu, |b| comp.compress(b))? {
                encoded.push(p.encode()?);
            }
        } else {
            for p in fragment(channel_id, payload, max_pdu)? {
                encoded.push(p.encode()?);
            }
        }
        out.extend(encoded.into_iter().map(|pdu| Outbound { route, pdu }));
        Ok(())
    }
}

/// The block of a tunnelled static channel that `pdu` (a plain Data First or Data, decompressed already)
/// carries, with the flags of 3.1.5.4.4, and the message state advanced.
fn static_chunk<'a>(
    state: &mut Option<(u32, usize)>,
    pdu: &'a DvcPdu,
) -> Result<StaticChunk<'a>, Error> {
    // An error leaves no message in progress, as the reassembler does.
    let partial = state.take();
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
                // Nothing follows, so the block also ends the message (unverified: the text names Data
                // PDUs for LAST, and a Data First this long is not expected).
                flags |= CHANNEL_FLAG_LAST;
            } else {
                *state = Some((*total_length, data.len()));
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
                    *state = Some((announced, now));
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
