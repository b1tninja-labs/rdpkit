//! The server-side counterpart of [`crate::channel_host::ChannelHost`]: it attaches server drivers
//! to the static channels a [`ServerSession`] granted, hands each whole message the session
//! reassembles for a channel to its driver, and sends what the driver produces through
//! [`ServerSession::send_channel`].
//!
//! The server drivers ([`crate::clip_session::ClipSession`] in [`crate::clip_session::Role::Server`],
//! [`crate::rdpsnd::SndServer`], [`crate::rdpdr_server::Server`], [`crate::rail_server::RailServer`],
//! [`crate::dvc_server::DvcServerManager`]) are state machines over whole channel messages and know
//! nothing of the connection. Each has its own error type, event type and calling convention, so this
//! module wraps each in a small adapter that implements [`ServerChannelEndpoint`]:
//!
//! | Adapter | Channel | Driver |
//! | --- | --- | --- |
//! | [`SndServerChannel`] | `RDPSND` | [`crate::rdpsnd::SndServer`] |
//! | [`DriveServerChannel`] | `RDPDR` | [`crate::rdpdr_server::Server`] |
//! | [`RailServerChannel`] | `RAIL` | [`crate::rail_server::RailServer`] |
//! | [`ClipServerChannel`] | `CLIPRDR` | [`crate::clip_session::ClipSession`] (server role) |
//! | [`DvcServerChannel`] | `drdynvc` | [`crate::dvc_server::DvcServerManager`] |
//!
//! [`EgfxServerHandler`] adapts [`crate::egfx_server::EgfxServer`] to a
//! [`crate::dvc_server::DvcServerHandler`], so it is created on a [`DvcServerChannel`] like any
//! other dynamic channel.
//!
//! # Use
//!
//! 1. Build the drivers and [`ServerChannelHost::attach`] each to a channel name. The names are the
//!    ones the client requests (the constants of the adapters). A channel the client did not request
//!    is never started and nothing is sent on it ([`ServerChannelHost::ungranted`] lists them).
//!    For `RAIL` the caller also puts [`crate::rail_server::RailServer::demand_active_caps`] into
//!    [`crate::server_session::ServerConfig::capabilities`].
//! 2. Feed the transport to the session as usual and pass every [`ServerEvent`] to
//!    [`ServerChannelHost::handle_event`]. It returns `true` for the events it consumed (the
//!    [`ServerEvent::ChannelData`] of an attached channel) and sends what the drivers answer. The
//!    endpoints are started when the channels are connected **and** the session is active
//!    ([`ServerEvent::ChannelsConnected`] and [`ServerEvent::Active`] both seen): the session sends
//!    nothing on a static channel before it is active.
//! 3. Reach a driver with [`ServerChannelHost::endpoint_mut`] (a downcast to the adapter) to act
//!    locally, for example to send an audio sample; queue the resulting PDU with the adapter's
//!    method and call [`ServerChannelHost::pump`]. [`ServerChannelHost::poll`] runs the drivers'
//!    timers.
//!
//! Output that cannot be sent yet is kept and sent by the next call that finds the session active.
//! Nothing here reads a clock: `now_ms` is the caller's.
//!
//! # Static channels tunnelled over dynamic channels
//!
//! When both Multitransport Channel Data blocks carry `TRANSPORTTYPE_UDP_PREFERRED` (MS-RDPBCGR
//! 2.2.1.3.8, 2.2.1.4.6; MS-RDPEDYC 3.1.5.4.1) the host, once the channels are joined and the session
//! is active, enables tunnelling on the attached [`DvcServerChannel`] and sends a Create Request
//! ([`DvcServerManager::create_static_channel`]) named after every attached, granted static channel
//! except `drdynvc`. From then on that driver's messages travel on its dynamic channel and the
//! static channel carries nothing ("Data MUST NOT be sent or received over these static virtual
//! channels"): data that still arrives on it is consumed and dropped, and nothing is sent on it.
//! The driver is unchanged: the host reassembles the blocks the manager hands over unreassembled
//! (3.1.5.4.2) into whole messages, bounded by [`MAX_TUNNELLED_MESSAGE`], and the driver's output
//! is queued for the dynamic channel. The client's flags are read from
//! [`ServerEvent::BasicSettingsExchanged`]; the server's own flags are the caller's
//! ([`ServerChannelHost::set_server_multitransport`]), since the session does not expose them.
//! Without a `drdynvc` endpoint, or when either side lacks the flag, nothing changes.
//!
//! # What it does not do
//!
//! * A driver error is returned and nothing else is done: whether to drop the channel or the
//!   connection is the caller's (the DVC server manager is dead after one, MS-RDPEDYC 3.1.5.2.4).
//! * Multitransport tunnel traffic of the DVC manager is not routed:
//!   [`DvcServerChannel::take_tunnel_outbound`] returns it for the caller's tunnel.
//! * `VCChunkSize`, compression and the Channel PDU Header are the session's business
//!   ([`ServerSession::send_channel`] chunks at 1600 octets, or at the server's own `VCChunkSize`
//!   when both Virtual Channel sets carry one, `docs/notes/server-session.md`); the host needs no hook.
//! * When the session ends (a [`ServerEvent::Disconnected`], or [`ServerSession::state`] found
//!   [`ServerState::Disconnected`] or [`ServerState::Failed`] by `handle_event`, `poll` or `pump`) the
//!   started drivers are told once ([`ServerChannelEndpoint::ended`]) and nothing more is started,
//!   delivered, polled or sent ([`ServerChannelHost::is_ended`]).
//! * The `RDPDR` and `RAIL` channels need the user to be logged on and the client's capability sets;
//!   the adapters take them from the session events (see each adapter). Other events are ignored.
//!
//! `docs/notes/server-channel-host.md` records what was read and which readings are this crate's.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;
use core::fmt;

use crate::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
use crate::channel_host::{CLIPRDR_NAME, DRDYNVC_NAME, EndpointError, HostError};
use crate::clip::ClipPdu;
use crate::clip_session::{self, ClipSession};
use crate::dvc_manager::{Outbound, Route, StaticChunk, static_channel_tunnelling_supported};
use crate::dvc_server::{DvcServerHandler, DvcServerManager};
use crate::egfx_server::EgfxServer;
use crate::gcc::ClientBlock;
use crate::info::INFO_HIDEF_RAIL_SUPPORTED;
use crate::rail::{self, RemoteProgramsCaps, ServerPdu as RailPdu, WindowListCaps, WindowOrder};
use crate::rail_server::{self, RailServer};
use crate::rdpdr::{self};
use crate::rdpdr_server::{self, Server as DriveServer};
use crate::rdpsnd::{self, SndPdu, SndServer};
use crate::server_session::{ServerEvent, ServerSession, ServerState};

/// A server driver attached to one static channel: it takes whole messages and returns whole
/// messages. Implemented by the adapters of this module; implement it for another driver to attach
/// it.
pub trait ServerChannelEndpoint: Any {
    /// A session event that is not channel data, offered to every endpoint before it is started
    /// (the Client Info, the client's capability sets, ...). The default ignores it.
    ///
    /// # Errors
    /// The driver's refusal.
    fn observe(&mut self, _event: &ServerEvent) -> Result<(), EndpointError> {
        Ok(())
    }

    /// The channel is granted and the session is active: start the driver. Returns the messages to
    /// send, if any.
    ///
    /// # Errors
    /// The driver's refusal.
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }

    /// Process one whole message from the client. Returns the messages to send back, in order.
    ///
    /// # Errors
    /// The driver's refusal.
    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError>;

    /// The driver's timers, run by [`ServerChannelHost::poll`]. Returns the messages to send.
    ///
    /// # Errors
    /// The driver's refusal.
    fn poll(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }

    /// Messages queued by calls made on the driver directly (an adapter's `send`), taken.
    ///
    /// # Errors
    /// The driver's refusal (the DVC manager collects its handlers' output here).
    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }

    /// The session ended (the client's Disconnect Provider Ultimatum, a local disconnect, or a
    /// failure of the session) after this driver was started: end the driver locally. Nothing can
    /// be sent any more, so a driver with a closing message of its own does not produce it. The
    /// default does nothing. Called once, by [`ServerChannelHost`], and only on started drivers.
    fn ended(&mut self) {}

    /// For [`ServerChannelHost::endpoint`].
    fn as_any(&self) -> &dyn Any;

    /// For [`ServerChannelHost::endpoint_mut`].
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// The most octets of one message the host reassembles from the blocks of a tunnelled static channel
/// (MS-RDPEDYC 3.1.5.4.2 hands them over unreassembled and bounds nothing); a larger message is
/// dropped whole.
pub const MAX_TUNNELLED_MESSAGE: usize = 16 * 1024 * 1024;

struct Slot {
    name: String,
    endpoint: Box<dyn ServerChannelEndpoint>,
    started: bool,
    /// Set when the channel is tunnelled over a dynamic channel.
    tunnel: Option<Rc<RefCell<TunnelShared>>>,
}

/// What the host and the dynamic channel's handler share for one tunnelled static channel.
#[derive(Default)]
struct TunnelShared {
    /// Whole messages reassembled from the client's blocks, for the driver.
    inbox: VecDeque<Vec<u8>>,
    /// The driver's messages, for the dynamic channel.
    outbox: Vec<Vec<u8>>,
    partial: Vec<u8>,
    in_progress: bool,
    skipping: bool,
    /// The dynamic channel closed or was refused: nothing more is kept.
    closed: bool,
    /// Why the dynamic channel was not created, when it was not.
    refused: Option<TunnelRefusal>,
}

/// Why the dynamic channel of a tunnelled static channel was not created
/// ([`ServerChannelHost::tunnel_refused`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRefusal {
    /// The client answered the Create Request with this negative status (it has no handler for the
    /// name, or refused it).
    Status(i32),
    /// No Create Request was sent (the capabilities exchange failed or timed out).
    NotSent,
}

/// Whether the tunnelled channels were set up yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TunnelSetup {
    #[default]
    Pending,
    Done,
}

/// The application end of the dynamic channel of one tunnelled static channel.
struct TunnelHandler(Rc<RefCell<TunnelShared>>);

impl DvcServerHandler for TunnelHandler {
    fn rejected(&mut self, _channel_id: u32, status: Option<i32>) {
        let mut t = self.0.borrow_mut();
        t.refused = Some(status.map_or(TunnelRefusal::NotSent, TunnelRefusal::Status));
        t.closed = true;
        t.outbox.clear();
    }

    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        // The manager hands a tunnelled channel's data to `chunk`.
        Vec::new()
    }

    fn chunk(&mut self, _channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        let mut t = self.0.borrow_mut();
        if t.closed {
            return Vec::new();
        }
        if chunk.first() {
            t.partial.clear();
            t.in_progress = true;
            t.skipping =
                usize::try_from(chunk.total_length).map_or(true, |n| n > MAX_TUNNELLED_MESSAGE);
        } else if !t.in_progress {
            return Vec::new();
        }
        if !t.skipping {
            if t.partial.len() + chunk.data.len() > MAX_TUNNELLED_MESSAGE {
                t.skipping = true;
                t.partial.clear();
            } else {
                t.partial.extend_from_slice(chunk.data);
            }
        }
        if chunk.last() {
            t.in_progress = false;
            if !t.skipping {
                let m = core::mem::take(&mut t.partial);
                t.inbox.push_back(m);
            }
            t.skipping = false;
        }
        Vec::new()
    }

    fn close(&mut self, _channel_id: u32) {
        let mut t = self.0.borrow_mut();
        t.closed = true;
        t.outbox.clear();
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.0.borrow_mut().outbox)
    }
}

/// Queue `out` of `slot`: for the session's channel, or for its dynamic channel when tunnelled
/// (dropped when that channel is gone).
fn emit(outbox: &mut VecDeque<(String, Vec<u8>)>, slot: &Slot, out: Vec<Vec<u8>>) {
    if let Some(t) = &slot.tunnel {
        let mut t = t.borrow_mut();
        if !t.closed {
            t.outbox.extend(out);
        }
    } else {
        for m in out {
            outbox.push_back((slot.name.clone(), m));
        }
    }
}

/// Routes the messages of attached static channels to their server drivers. See the module
/// documentation.
#[derive(Default)]
pub struct ServerChannelHost {
    slots: Vec<Slot>,
    /// Messages waiting for the session to be able to send them: channel name and message.
    outbox: VecDeque<(String, Vec<u8>)>,
    connected: bool,
    active: bool,
    /// The session disconnected or failed and the started drivers were told.
    ended: bool,
    /// The client's Multitransport Channel Data `flags`, when it sent the block.
    client_multitransport: Option<u32>,
    /// The `flags` of the Server Multitransport Channel Data the caller sent.
    server_multitransport: Option<u32>,
    /// The tunnelled channels were set up (once).
    tunnelling: TunnelSetup,
    /// The clock of the last call, for what [`Self::pump`] hands to the drivers.
    now_ms: u64,
}

impl fmt::Debug for ServerChannelHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerChannelHost")
            .field(
                "channels",
                &self
                    .slots
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("queued", &self.outbox.len())
            .field("connected", &self.connected)
            .field("active", &self.active)
            .field("ended", &self.ended)
            .field("client_multitransport", &self.client_multitransport)
            .field("server_multitransport", &self.server_multitransport)
            .field("tunnelling", &self.tunnelling)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

impl ServerChannelHost {
    /// A host with nothing attached.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach `endpoint` to the static channel `name` (one to seven printable ASCII characters
    /// without a space, matched exactly as the session matches them).
    ///
    /// # Errors
    /// [`HostError::Attach`] for a name that cannot be a channel name or is attached already, and
    /// when more than 31 channels would be attached.
    pub fn attach(
        &mut self,
        name: &str,
        endpoint: Box<dyn ServerChannelEndpoint>,
    ) -> Result<(), HostError> {
        let b = name.as_bytes();
        if b.is_empty() || b.len() > 7 || !b.iter().all(|c| (0x21..=0x7E).contains(c)) {
            return Err(HostError::Attach("channel name"));
        }
        if self.slots.iter().any(|s| s.name.eq_ignore_ascii_case(name)) {
            return Err(HostError::Attach("channel attached twice"));
        }
        if self.slots.len() >= crate::gcc::MAX_STATIC_CHANNELS {
            return Err(HostError::Attach("more than 31 channels"));
        }
        self.slots.push(Slot {
            name: name.to_string(),
            endpoint,
            started: false,
            tunnel: None,
        });
        Ok(())
    }

    /// The attached channel names, in attach order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.slots.iter().map(|s| s.name.clone()).collect()
    }

    /// The attached channels `session` did not grant (the client did not request them). Such a
    /// channel is never started and nothing is sent on it.
    #[must_use]
    pub fn ungranted(&self, session: &ServerSession) -> Vec<String> {
        self.slots
            .iter()
            .filter(|s| session.static_channel_id(&s.name).is_none())
            .map(|s| s.name.clone())
            .collect()
    }

    /// The driver adapter attached to `name`, when it is a `T`.
    #[must_use]
    pub fn endpoint<T: ServerChannelEndpoint>(&self, name: &str) -> Option<&T> {
        self.slots
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .and_then(|s| s.endpoint.as_any().downcast_ref::<T>())
    }

    /// The driver adapter attached to `name`, mutably, when it is a `T`.
    pub fn endpoint_mut<T: ServerChannelEndpoint>(&mut self, name: &str) -> Option<&mut T> {
        self.slots
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .and_then(|s| s.endpoint.as_any_mut().downcast_mut::<T>())
    }

    /// Whether the endpoint of `name` was started.
    #[must_use]
    pub fn is_started(&self, name: &str) -> bool {
        self.slots
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name) && s.started)
    }

    /// Whether the session ended (disconnected or failed) and the started drivers were told
    /// ([`ServerChannelEndpoint::ended`]).
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Declare the `flags` of the Server Multitransport Channel Data the server sent
    /// ([`crate::server_session::ServerConfig::multitransport`]); the session does not expose them.
    /// Call before the session is active. Tunnelling needs `TRANSPORTTYPE_UDP_PREFERRED` here and in
    /// the client's block.
    pub fn set_server_multitransport(&mut self, flags: Option<u32>) {
        self.server_multitransport = flags;
    }

    /// Whether the static channel `name` is tunnelled over a dynamic channel.
    #[must_use]
    pub fn is_tunnelled(&self, name: &str) -> bool {
        self.slots
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name) && s.tunnel.is_some())
    }

    /// Why the dynamic channel of the tunnelled channel `name` was not created, when it was not
    /// (the client has no handler for it, say). Such a channel carries nothing.
    #[must_use]
    pub fn tunnel_refused(&self, name: &str) -> Option<TunnelRefusal> {
        self.slots
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .and_then(|s| s.tunnel.as_ref())
            .and_then(|t| t.borrow().refused)
    }

    /// Messages held back until the session can send them.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.outbox.len()
    }

    /// Look at one session event. The Client Info and the client's capability sets are offered to
    /// every endpoint ([`ServerChannelEndpoint::observe`]); [`ServerEvent::ChannelsConnected`] and
    /// [`ServerEvent::Active`] are remembered, and once both were seen the granted endpoints are
    /// started; [`ServerEvent::ChannelData`] of an attached channel is handed to its driver and
    /// consumed (`true`). Every other event is left alone (`false`). Whatever the drivers produced
    /// is then sent ([`Self::pump`]).
    ///
    /// # Errors
    /// [`HostError::Endpoint`] when a driver refuses, [`HostError::Session`] when the session
    /// refuses a send. The message that failed is dropped; the others stay queued.
    pub fn handle_event(
        &mut self,
        session: &mut ServerSession,
        now_ms: u64,
        event: &ServerEvent,
    ) -> Result<bool, HostError> {
        let mut consumed = false;
        self.now_ms = now_ms;
        match event {
            ServerEvent::BasicSettingsExchanged { client_blocks, .. } => {
                self.client_multitransport = client_blocks.iter().find_map(|b| match b {
                    ClientBlock::Multitransport(f) => Some(*f),
                    _ => None,
                });
            }
            ServerEvent::ChannelsConnected => {
                self.connected = true;
                self.start_all(session, now_ms)?;
            }
            ServerEvent::Active => {
                self.active = true;
                self.start_all(session, now_ms)?;
            }
            ServerEvent::ClientInfo(_) | ServerEvent::ClientCapabilities { .. } => {
                for slot in &mut self.slots {
                    slot.endpoint
                        .observe(event)
                        .map_err(|error| HostError::Endpoint {
                            channel: slot.name.clone(),
                            error,
                        })?;
                }
            }
            ServerEvent::ChannelData { name, data, .. } => {
                consumed = self.deliver(name, now_ms, data)?;
            }
            ServerEvent::Disconnected { .. } => self.end(),
            _ => {}
        }
        self.pump(session)?;
        Ok(consumed)
    }

    /// The session is over: tell every started driver once, drop what was waiting to be sent.
    fn end(&mut self) {
        if self.ended {
            return;
        }
        self.ended = true;
        for slot in &mut self.slots {
            if slot.started {
                slot.endpoint.ended();
            }
        }
        self.outbox.clear();
    }

    fn start_all(&mut self, session: &ServerSession, now_ms: u64) -> Result<(), HostError> {
        if self.ended || !(self.connected && self.active) {
            return Ok(());
        }
        self.setup_tunnelling(session)?;
        for slot in &mut self.slots {
            if slot.started || session.static_channel_id(&slot.name).is_none() {
                continue;
            }
            slot.started = true;
            let out = slot
                .endpoint
                .start(now_ms)
                .map_err(|error| HostError::Endpoint {
                    channel: slot.name.clone(),
                    error,
                })?;
            emit(&mut self.outbox, slot, out);
        }
        Ok(())
    }

    /// Once, before the endpoints start: when both sides set `TRANSPORTTYPE_UDP_PREFERRED` and a
    /// granted `drdynvc` endpoint is attached, enable tunnelling and create a dynamic channel for
    /// every other attached, granted channel (MS-RDPEDYC 3.1.5.4.1, 3.1.5.4.2).
    fn setup_tunnelling(&mut self, session: &ServerSession) -> Result<(), HostError> {
        if self.tunnelling == TunnelSetup::Done {
            return Ok(());
        }
        self.tunnelling = TunnelSetup::Done;
        let supported = static_channel_tunnelling_supported(
            self.client_multitransport.unwrap_or(0),
            self.server_multitransport.unwrap_or(0),
        );
        if !supported {
            return Ok(());
        }
        let Some(di) = self.slots.iter().position(|s| {
            s.name.eq_ignore_ascii_case(DRDYNVC_NAME)
                && session.static_channel_id(&s.name).is_some()
                && s.endpoint.as_any().is::<DvcServerChannel>()
        }) else {
            return Ok(());
        };
        let names: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.name.eq_ignore_ascii_case(DRDYNVC_NAME)
                    && session.static_channel_id(&s.name).is_some()
            })
            .map(|(i, _)| i)
            .collect();
        for i in names {
            let name = self.slots[i].name.clone();
            // MS-RDPEDYC 3.1.5.4.2: the Create Request carries the name the client put in its Network Data.
            let requested = session
                .static_channel_id(&name)
                .and_then(|id| {
                    session
                        .static_channels()
                        .into_iter()
                        .find(|(_, i)| *i == id)
                })
                .map_or_else(|| name.clone(), |(n, _)| n);
            let shared = Rc::new(RefCell::new(TunnelShared::default()));
            let dvc = self.slots[di]
                .endpoint
                .as_any_mut()
                .downcast_mut::<DvcServerChannel>()
                .ok_or(HostError::Attach("drdynvc endpoint"))?;
            dvc.manager.enable_static_channel_tunnelling();
            let (_, msgs) = dvc
                .manager
                .create_static_channel(
                    requested.as_bytes(),
                    Box::new(TunnelHandler(shared.clone())),
                )
                .map_err(|e| HostError::Endpoint {
                    channel: name.clone(),
                    error: endpoint_error("tunnel", &e),
                })?;
            dvc.outbox.extend(msgs);
            self.slots[i].tunnel = Some(shared);
        }
        Ok(())
    }

    /// Hand one whole message to the driver of `name`; `false` when none is attached.
    fn deliver(&mut self, name: &str, now_ms: u64, message: &[u8]) -> Result<bool, HostError> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
        else {
            return Ok(false);
        };
        if self.ended || slot.tunnel.is_some() {
            // Attached, so consumed; the driver was ended and gets nothing more, or the channel is
            // tunnelled and carries no data (MS-RDPEDYC 3.1.5.4.1).
            return Ok(true);
        }
        let out = slot
            .endpoint
            .receive(now_ms, message)
            .map_err(|error| HostError::Endpoint {
                channel: slot.name.clone(),
                error,
            })?;
        for m in out {
            self.outbox.push_back((slot.name.clone(), m));
        }
        Ok(true)
    }

    /// Run the timers of the started drivers ([`ServerChannelEndpoint::poll`]) and send what they
    /// and the direct calls produced ([`Self::pump`]).
    ///
    /// # Errors
    /// As [`Self::handle_event`].
    pub fn poll(&mut self, session: &mut ServerSession, now_ms: u64) -> Result<(), HostError> {
        self.now_ms = now_ms;
        self.check_end(session);
        for slot in &mut self.slots {
            if self.ended || !slot.started {
                continue;
            }
            let out = slot
                .endpoint
                .poll(now_ms)
                .map_err(|error| HostError::Endpoint {
                    channel: slot.name.clone(),
                    error,
                })?;
            emit(&mut self.outbox, slot, out);
        }
        self.pump(session)
    }

    /// A session that is [`ServerState::Disconnected`] or [`ServerState::Failed`] has ended, whether
    /// or not an event said so (a local disconnect and a failure raise none).
    fn check_end(&mut self, session: &ServerSession) {
        if matches!(
            session.state(),
            ServerState::Disconnected | ServerState::Failed
        ) {
            self.end();
        }
    }

    /// Collect what the drivers queued by direct calls and send everything that is waiting, in
    /// order, through [`ServerSession::send_channel`]. While the session is not
    /// [`ServerState::Active`] the messages stay queued.
    ///
    /// # Errors
    /// [`HostError::Session`] when the session refuses a message; that message is dropped and the
    /// rest stays queued. [`HostError::Endpoint`] when a driver cannot hand over its queue.
    pub fn pump(&mut self, session: &mut ServerSession) -> Result<(), HostError> {
        self.check_end(session);
        if self.ended {
            return Ok(());
        }
        // The tunnelled drivers first: what they answer and queue is what the `drdynvc` endpoint
        // collects from its handlers below.
        for slot in &mut self.slots {
            let Some(t) = slot.tunnel.clone() else {
                continue;
            };
            let messages: Vec<Vec<u8>> = t.borrow_mut().inbox.drain(..).collect();
            for m in messages {
                let out = slot.endpoint.receive(self.now_ms, &m).map_err(|error| {
                    HostError::Endpoint {
                        channel: slot.name.clone(),
                        error,
                    }
                })?;
                emit(&mut self.outbox, slot, out);
            }
            let out = slot.endpoint.drain().map_err(|error| HostError::Endpoint {
                channel: slot.name.clone(),
                error,
            })?;
            emit(&mut self.outbox, slot, out);
        }
        for slot in &mut self.slots {
            if slot.tunnel.is_some() {
                continue;
            }
            let out = slot.endpoint.drain().map_err(|error| HostError::Endpoint {
                channel: slot.name.clone(),
                error,
            })?;
            emit(&mut self.outbox, slot, out);
        }
        if session.state() != ServerState::Active {
            return Ok(());
        }
        while let Some((name, message)) = self.outbox.pop_front() {
            session.send_channel(&name, &message)?;
        }
        Ok(())
    }
}

fn endpoint_error(what: &str, e: &dyn fmt::Display) -> EndpointError {
    EndpointError(format!("{what}: {e}"))
}

/// The millisecond clock as the 32-bit value `rdpsnd` takes (only differences, modulo 2^32).
fn clock32(now_ms: u64) -> u32 {
    u32::try_from(now_ms & 0xFFFF_FFFF).unwrap_or(0)
}

// ---- RDPSND ---------------------------------------------------------------------------------

/// [`SndServer`] on the `RDPSND` channel. The driver's events are kept for [`Self::take_events`].
///
/// The datagrams of the UDP path ([`rdpsnd::ServerOutput::udp`]) are not sent: they are kept for
/// [`Self::take_udp`] (the caller owns that transport).
#[derive(Debug)]
pub struct SndServerChannel {
    server: SndServer,
    events: Vec<rdpsnd::ServerEvent>,
    udp: Vec<SndPdu>,
    outbox: Vec<Vec<u8>>,
}

impl SndServerChannel {
    /// The channel name, [`rdpsnd::CHANNEL_NAME`].
    pub const NAME: &'static str = rdpsnd::CHANNEL_NAME;

    /// Wrap a server (not yet started: the host starts it when the channel is granted and the
    /// session is active).
    #[must_use]
    pub fn new(server: SndServer) -> Self {
        Self {
            server,
            events: Vec::new(),
            udp: Vec::new(),
            outbox: Vec::new(),
        }
    }

    /// The driver.
    #[must_use]
    pub fn server(&self) -> &SndServer {
        &self.server
    }

    /// The driver, mutably. Anything it returns is given to [`Self::queue_pdu`] or
    /// [`Self::queue_raw`].
    pub fn server_mut(&mut self) -> &mut SndServer {
        &mut self.server
    }

    /// Encode `pdu` and queue it for the next [`ServerChannelHost::pump`].
    ///
    /// # Errors
    /// The encode error of the PDU.
    pub fn queue_pdu(&mut self, pdu: &SndPdu) -> Result<(), EndpointError> {
        let bytes = pdu.encode().map_err(|e| endpoint_error("rdpsnd", &e))?;
        self.outbox.push(bytes);
        Ok(())
    }

    /// Queue a message the driver already encoded (the pair of [`SndServer::send_sample`]).
    pub fn queue_raw(&mut self, message: Vec<u8>) {
        self.outbox.push(message);
    }

    /// Send one sample ([`SndServer::send_sample`]): the `WaveInfo` and Wave messages are queued in
    /// order.
    ///
    /// # Errors
    /// What [`SndServer::send_sample`] refuses with.
    pub fn send_sample(
        &mut self,
        now_ms: u64,
        format_no: u16,
        sample: &[u8],
    ) -> Result<(), EndpointError> {
        let (info, wave) = self
            .server
            .send_sample(clock32(now_ms), format_no, sample)
            .map_err(|e| endpoint_error("rdpsnd", &e))?;
        self.outbox.push(info);
        self.outbox.push(wave);
        Ok(())
    }

    /// End audio with a Close PDU ([`SndServer::close`]).
    ///
    /// # Errors
    /// What [`SndServer::close`] refuses with.
    pub fn close(&mut self) -> Result<(), EndpointError> {
        let pdu = self
            .server
            .close()
            .map_err(|e| endpoint_error("rdpsnd", &e))?;
        self.queue_pdu(&pdu)
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rdpsnd::ServerEvent> {
        core::mem::take(&mut self.events)
    }

    /// The PDUs the driver wants sent as datagrams, taken.
    pub fn take_udp(&mut self) -> Vec<SndPdu> {
        core::mem::take(&mut self.udp)
    }

    fn absorb(&mut self, out: rdpsnd::ServerOutput) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.events.extend(out.events);
        self.udp.extend(out.udp);
        out.send
            .iter()
            .map(|p| p.encode().map_err(|e| endpoint_error("rdpsnd", &e)))
            .collect()
    }
}

impl ServerChannelEndpoint for SndServerChannel {
    fn ended(&mut self) {
        // The Close PDU cannot be sent: the driver is ended and the PDU dropped. An idle or already
        // ended driver has nothing to close.
        let _ = self.server.close();
        self.outbox.clear();
    }

    fn start(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let pdu = self
            .server
            .start(clock32(now_ms))
            .map_err(|e| endpoint_error("rdpsnd", &e))?;
        Ok(alloc::vec![
            pdu.encode().map_err(|e| endpoint_error("rdpsnd", &e))?
        ])
    }

    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .server
            .receive(message, clock32(now_ms))
            .map_err(|e| endpoint_error("rdpsnd", &e))?;
        self.absorb(out)
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self.server.poll(clock32(now_ms));
        self.absorb(out)
    }

    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(core::mem::take(&mut self.outbox))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- RDPDR ----------------------------------------------------------------------------------

/// [`rdpdr_server::Server`] on the `RDPDR` channel. The driver's events are kept for
/// [`Self::take_events`].
///
/// When the channel starts the adapter sends the Server Announce Request and, unless
/// [`Self::with_logged_on`] says otherwise, tells the driver the user is logged on
/// ([`DriveServer::user_logged_on`], MS-RDPEFS 3.3.5.1.5): a session that is active has had its
/// Client Info and its licensing, which this crate reads as the user having logged on. That reading
/// is unverified.
#[derive(Debug)]
pub struct DriveServerChannel {
    server: DriveServer,
    events: Vec<rdpdr_server::ServerEvent>,
    outbox: Vec<Vec<u8>>,
    logged_on: bool,
}

impl DriveServerChannel {
    /// The channel name, [`rdpdr::CHANNEL_NAME`].
    pub const NAME: &'static str = rdpdr::CHANNEL_NAME;

    /// Wrap a server (not yet started).
    #[must_use]
    pub fn new(server: DriveServer) -> Self {
        Self {
            server,
            events: Vec::new(),
            outbox: Vec::new(),
            logged_on: true,
        }
    }

    /// Whether the adapter reports the user as logged on at start (the default `true`).
    #[must_use]
    pub fn with_logged_on(mut self, logged_on: bool) -> Self {
        self.logged_on = logged_on;
        self
    }

    /// The driver.
    #[must_use]
    pub fn server(&self) -> &DriveServer {
        &self.server
    }

    /// The driver, mutably. What a call returns as a [`rdpdr_server::ServerOutput`] is given to
    /// [`Self::queue`].
    pub fn server_mut(&mut self) -> &mut DriveServer {
        &mut self.server
    }

    /// Queue the PDUs and events of a [`rdpdr_server::ServerOutput`] returned by a direct call.
    pub fn queue(&mut self, output: rdpdr_server::ServerOutput) {
        self.outbox.extend(output.send);
        self.events.extend(output.events);
    }

    /// Send a Device I/O Request ([`DriveServer::send_request`]); returns the `CompletionId`.
    ///
    /// # Errors
    /// What [`DriveServer::send_request`] refuses with.
    pub fn send_request(
        &mut self,
        now_ms: u64,
        device_id: u32,
        file_id: u32,
        body: rdpdr::RequestBody,
    ) -> Result<u32, EndpointError> {
        let (id, out) = self
            .server
            .send_request(now_ms, device_id, file_id, body)
            .map_err(|e| endpoint_error("rdpdr", &e))?;
        self.queue(out);
        Ok(id)
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rdpdr_server::ServerEvent> {
        core::mem::take(&mut self.events)
    }
}

impl ServerChannelEndpoint for DriveServerChannel {
    fn ended(&mut self) {
        // MS-RDPEFS 3.1.5.1: the outstanding requests end, reported as `Aborted`.
        let out = self.server.terminate();
        self.events.extend(out.events);
        self.outbox.clear();
    }

    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let mut out = self
            .server
            .start()
            .map_err(|e| endpoint_error("rdpdr", &e))?;
        if self.logged_on {
            let more = self
                .server
                .user_logged_on()
                .map_err(|e| endpoint_error("rdpdr", &e))?;
            out.send.extend(more.send);
            out.events.extend(more.events);
        }
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .server
            .receive(message)
            .map_err(|e| endpoint_error("rdpdr", &e))?;
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self.server.poll_timeouts(now_ms);
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(core::mem::take(&mut self.outbox))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- RAIL -----------------------------------------------------------------------------------

/// [`RailServer`] on the `RAIL` channel. The driver's events are kept for [`Self::take_events`].
///
/// The adapter reads `INFO_HIDEF_RAIL_SUPPORTED` from the Client Info event and the Remote Programs
/// and Window List sets from the Confirm Active event, and runs [`RailServer::confirm_active`] on
/// them. The server's own sets go into [`crate::server_session::ServerConfig::capabilities`]
/// ([`RailServer::demand_active_caps`], encoded as [`CapabilitySet::Unknown`]) by the caller. A
/// client that did not send both sets makes [`ServerChannelEndpoint::start`] fail with an
/// [`EndpointError`].
#[derive(Debug)]
pub struct RailServerChannel {
    server: RailServer,
    events: Vec<rail_server::ServerEvent>,
    outbox: Vec<Vec<u8>>,
    hidef: bool,
    confirmed: bool,
    ended: bool,
}

impl RailServerChannel {
    /// The channel name, [`rail::CHANNEL_NAME`].
    pub const NAME: &'static str = rail::CHANNEL_NAME;

    /// Wrap a server (not yet started).
    #[must_use]
    pub fn new(server: RailServer) -> Self {
        Self {
            server,
            events: Vec::new(),
            outbox: Vec::new(),
            hidef: false,
            confirmed: false,
            ended: false,
        }
    }

    /// Whether the session ended after the driver was started: the adapter refuses every send and
    /// receive from then on (`RailServer` has no end of its own).
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.ended
    }

    /// The driver.
    #[must_use]
    pub fn server(&self) -> &RailServer {
        &self.server
    }

    /// The driver, mutably.
    pub fn server_mut(&mut self) -> &mut RailServer {
        &mut self.server
    }

    /// Check and encode `pdu` with [`RailServer::send`] and queue it for the next
    /// [`ServerChannelHost::pump`].
    ///
    /// # Errors
    /// What [`RailServer::send`] refuses with.
    pub fn send(&mut self, pdu: &RailPdu) -> Result<(), EndpointError> {
        self.check_live()?;
        let bytes = self
            .server
            .send(pdu)
            .map_err(|e| endpoint_error("rail", &e))?;
        self.outbox.push(bytes);
        Ok(())
    }

    /// Check and encode a window order with [`RailServer::window_order`] and queue it.
    ///
    /// # Errors
    /// What [`RailServer::window_order`] refuses with.
    pub fn window_order(&mut self, order: &WindowOrder) -> Result<(), EndpointError> {
        self.check_live()?;
        let bytes = self
            .server
            .window_order(order)
            .map_err(|e| endpoint_error("rail", &e))?;
        self.outbox.push(bytes);
        Ok(())
    }

    fn check_live(&self) -> Result<(), EndpointError> {
        if self.ended {
            return Err(EndpointError("rail: the session ended".into()));
        }
        Ok(())
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rail_server::ServerEvent> {
        core::mem::take(&mut self.events)
    }
}

/// The body of a capability set carried as [`CapabilitySet::Unknown`], with its type and length
/// header put back.
fn unknown_set(cap_type: u16, data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(data.len().checked_add(4)?).ok()?;
    let mut v = Vec::with_capacity(usize::from(len));
    v.extend_from_slice(&cap_type.to_le_bytes());
    v.extend_from_slice(&len.to_le_bytes());
    v.extend_from_slice(data);
    Some(v)
}

impl ServerChannelEndpoint for RailServerChannel {
    fn ended(&mut self) {
        self.ended = true;
        self.outbox.clear();
    }

    fn observe(&mut self, event: &ServerEvent) -> Result<(), EndpointError> {
        match event {
            ServerEvent::ClientInfo(info) => {
                self.hidef = info.flags & INFO_HIDEF_RAIL_SUPPORTED != 0;
            }
            ServerEvent::ClientCapabilities { capabilities, .. } => {
                let mut rp = None;
                let mut wl = None;
                for c in capabilities {
                    if let CapabilitySet::Unknown { cap_type, data } = c {
                        let Some(bytes) = unknown_set(*cap_type, data) else {
                            continue;
                        };
                        if *cap_type == CAPSTYPE_RAIL {
                            rp = RemoteProgramsCaps::decode(&bytes).ok();
                        } else if *cap_type == CAPSTYPE_WINDOW {
                            wl = WindowListCaps::decode(&bytes).ok();
                        }
                    }
                }
                if let (Some(rp), Some(wl)) = (rp, wl) {
                    self.server
                        .confirm_active(&rp, &wl, self.hidef)
                        .map_err(|e| endpoint_error("rail", &e))?;
                    self.confirmed = true;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn start(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        if !self.confirmed {
            return Err(EndpointError(
                "rail: the client sent no Remote Programs and Window List capability sets".into(),
            ));
        }
        let hs = self
            .server
            .start(now_ms)
            .map_err(|e| endpoint_error("rail", &e))?;
        Ok(alloc::vec![hs])
    }

    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.check_live()?;
        let out = self
            .server
            .receive_octets(now_ms, message)
            .map_err(|e| endpoint_error("rail", &e))?;
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.check_live()?;
        let out = self
            .server
            .poll(now_ms)
            .into_octets()
            .map_err(|e| endpoint_error("rail", &e))?;
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(core::mem::take(&mut self.outbox))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- CLIPRDR --------------------------------------------------------------------------------

/// [`ClipSession`] (server role) on the `CLIPRDR` channel. The driver's events are kept for
/// [`Self::take_events`]. Starting the channel sends the server's Capabilities and Monitor Ready
/// (MS-RDPECLIP 3.3.5.1.1, 3.3.5.1.2, as [`ClipSession::start`] does).
#[derive(Debug)]
pub struct ClipServerChannel {
    session: ClipSession,
    events: Vec<clip_session::Event>,
    outbox: Vec<Vec<u8>>,
}

impl ClipServerChannel {
    /// The channel name, [`CLIPRDR_NAME`].
    pub const NAME: &'static str = CLIPRDR_NAME;

    /// Wrap a session (it must be built with [`clip_session::Role::Server`]; the host starts it).
    #[must_use]
    pub fn new(session: ClipSession) -> Self {
        Self {
            session,
            events: Vec::new(),
            outbox: Vec::new(),
        }
    }

    /// The driver.
    #[must_use]
    pub fn session(&self) -> &ClipSession {
        &self.session
    }

    /// The driver, mutably. A PDU a call returns ([`ClipSession::local_copy`] and the like) is
    /// given to [`Self::send`].
    pub fn session_mut(&mut self) -> &mut ClipSession {
        &mut self.session
    }

    /// Encode `pdu` and queue it for the next [`ServerChannelHost::pump`].
    ///
    /// # Errors
    /// The encode error of the PDU.
    pub fn send(&mut self, pdu: &ClipPdu) -> Result<(), EndpointError> {
        let bytes = pdu.encode().map_err(|e| endpoint_error("clip", &e))?;
        self.outbox.push(bytes);
        Ok(())
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<clip_session::Event> {
        core::mem::take(&mut self.events)
    }
}

impl ServerChannelEndpoint for ClipServerChannel {
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let pdus = self
            .session
            .start()
            .map_err(|e| endpoint_error("clip", &e))?;
        pdus.iter()
            .map(|p| p.encode().map_err(|e| endpoint_error("clip", &e)))
            .collect()
    }

    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .session
            .receive_bytes(message)
            .map_err(|e| endpoint_error("clip", &e))?;
        self.events.extend(out.events);
        out.send
            .iter()
            .map(|p| p.encode().map_err(|e| endpoint_error("clip", &e)))
            .collect()
    }

    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(core::mem::take(&mut self.outbox))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- drdynvc --------------------------------------------------------------------------------

/// [`DvcServerManager`] on the `drdynvc` channel.
///
/// Starting the channel sends the Capabilities Request. [`Self::create_channel`] asks for a channel
/// on the client (the Create Request goes out once the capabilities response arrived); what the
/// manager answers, what [`Self::send`] and [`Self::close`] file, and what the handlers return from
/// [`DvcServerHandler::outgoing`] (collected by [`DvcServerManager::poll`] at every
/// [`ServerChannelHost::pump`]) goes out through the channel. PDUs the manager routes to a
/// multitransport tunnel are kept for [`Self::take_tunnel_outbound`].
#[derive(Debug)]
pub struct DvcServerChannel {
    manager: DvcServerManager,
    outbox: Vec<Vec<u8>>,
    tunnel_out: Vec<Outbound>,
}

impl DvcServerChannel {
    /// The channel name, [`DRDYNVC_NAME`].
    pub const NAME: &'static str = DRDYNVC_NAME;

    /// Wrap a manager.
    #[must_use]
    pub fn new(manager: DvcServerManager) -> Self {
        Self {
            manager,
            outbox: Vec::new(),
            tunnel_out: Vec::new(),
        }
    }

    /// The manager.
    #[must_use]
    pub fn manager(&self) -> &DvcServerManager {
        &self.manager
    }

    /// The manager, mutably. Messages a call returns are given to [`Self::queue_routed`].
    pub fn manager_mut(&mut self) -> &mut DvcServerManager {
        &mut self.manager
    }

    fn route(&mut self, out: Vec<Outbound>) {
        for o in out {
            match o.route {
                Route::Static => self.outbox.push(o.pdu),
                Route::Tunnel(_) => self.tunnel_out.push(o),
            }
        }
    }

    /// Queue PDUs the manager returned with their routes ([`DvcServerManager::send_routed`]).
    pub fn queue_routed(&mut self, out: Vec<Outbound>) {
        self.route(out);
    }

    /// Ask for the dynamic channel `name` with the application end `handler`
    /// ([`DvcServerManager::create_channel`]); returns its `ChannelId`.
    ///
    /// # Errors
    /// What [`DvcServerManager::create_channel`] refuses with.
    pub fn create_channel(
        &mut self,
        name: &[u8],
        priority: u8,
        handler: Box<dyn DvcServerHandler>,
    ) -> Result<u32, EndpointError> {
        let (id, msgs) = self
            .manager
            .create_channel(name, priority, handler)
            .map_err(|e| endpoint_error("drdynvc", &e))?;
        self.outbox.extend(msgs);
        Ok(id)
    }

    /// File an application message on an open dynamic channel
    /// ([`DvcServerManager::send_routed`]); it is sent by the next [`ServerChannelHost::pump`].
    ///
    /// # Errors
    /// What [`DvcServerManager::send_routed`] refuses with.
    pub fn send(&mut self, channel_id: u32, payload: &[u8]) -> Result<(), EndpointError> {
        let out = self
            .manager
            .send_routed(channel_id, payload)
            .map_err(|e| endpoint_error("drdynvc", &e))?;
        self.route(out);
        Ok(())
    }

    /// Close a dynamic channel ([`DvcServerManager::close`]).
    ///
    /// # Errors
    /// What [`DvcServerManager::close`] refuses with.
    pub fn close(&mut self, channel_id: u32) -> Result<(), EndpointError> {
        let pdu = self
            .manager
            .close(channel_id)
            .map_err(|e| endpoint_error("drdynvc", &e))?;
        self.outbox.push(pdu);
        Ok(())
    }

    /// The PDUs the manager routed to a tunnel, taken: wrap each as the payload of an
    /// `RDP_TUNNEL_DATA` ([`crate::tunnel`]) of the tunnel named by its [`Route`].
    pub fn take_tunnel_outbound(&mut self) -> Vec<Outbound> {
        core::mem::take(&mut self.tunnel_out)
    }
}

impl ServerChannelEndpoint for DvcServerChannel {
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        let caps = self
            .manager
            .start()
            .map_err(|e| endpoint_error("drdynvc", &e))?;
        Ok(alloc::vec![caps])
    }

    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .manager
            .handle_routed(Route::Static, message)
            .map_err(|e| endpoint_error("drdynvc", &e))?;
        self.route(out);
        Ok(Vec::new())
    }

    fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
        if !self.manager.is_dead() {
            let out = self
                .manager
                .poll()
                .map_err(|e| endpoint_error("drdynvc", &e))?;
            self.route(out);
        }
        Ok(core::mem::take(&mut self.outbox))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- EGFX -----------------------------------------------------------------------------------

/// [`EgfxServer`] as the application end of a dynamic channel the server created
/// ([`DvcServerChannel::create_channel`] under [`crate::egfx::CHANNEL_NAME`]).
///
/// What the driver queues ([`EgfxServer::take_outgoing`]) is sent at every
/// [`ServerChannelHost::pump`], so a caller that draws reaches the driver again with
/// `manager_mut().handler_as_mut::<EgfxServerHandler>(id)`, calls its drawing methods through
/// [`Self::server_mut`] and pumps.
#[derive(Debug)]
pub struct EgfxServerHandler {
    server: EgfxServer,
}

impl EgfxServerHandler {
    /// Wrap a driver.
    #[must_use]
    pub fn new(server: EgfxServer) -> Self {
        Self { server }
    }

    /// The driver.
    #[must_use]
    pub fn server(&self) -> &EgfxServer {
        &self.server
    }

    /// The driver, mutably.
    pub fn server_mut(&mut self) -> &mut EgfxServer {
        &mut self.server
    }
}

impl DvcServerHandler for EgfxServerHandler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        if self.server.open_channel(channel_id) {
            self.server.take_outgoing()
        } else {
            Vec::new()
        }
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.server.receive(data);
        self.server.take_outgoing()
    }

    fn close(&mut self, channel_id: u32) {
        self.server.close_channel(channel_id);
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.server.take_outgoing()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.server.should_close()
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}
