//! A routing helper between [`Session`] and the channel drivers: it attaches a driver to a static
//! virtual channel by name, hands it each whole message the session reassembles for that channel,
//! and sends what the driver produces back through [`Session::send_channel`].
//!
//! The drivers (`rdpsnd`, `rdpdr`, `rail`, `clip_session`, `dvc_manager`) are state machines over
//! whole channel messages and know nothing of the connection. Each has its own error type, event
//! type and calling convention, so this module wraps each in a small adapter that implements
//! [`ChannelEndpoint`]:
//!
//! | Adapter | Channel | Driver |
//! | --- | --- | --- |
//! | [`SndChannel`] | `RDPSND` | [`crate::rdpsnd::SndClient`] |
//! | [`DriveChannel`] | `RDPDR` | [`crate::rdpdr::Session`] |
//! | [`RailChannel`] | `RAIL` | [`crate::rail::RailClient`] |
//! | [`ClipChannel`] | `CLIPRDR` | [`crate::clip_session::ClipSession`] |
//! | [`DvcChannel`] | `drdynvc` | [`crate::dvc_manager::DvcManager`] |
//!
//! # Use
//!
//! 1. Build the drivers and [`ChannelHost::attach`] each to a name. [`ChannelHost::configure`] then
//!    requests the channels in the Client Network Data ([`Session::set_static_channels`]) and, when
//!    `drdynvc` is attached, makes the session hand that channel out raw ([`Session::set_raw_dvc`]),
//!    because the manager does its own decoding. For `RAIL` the caller also calls
//!    [`Session::set_remote_programs`], which adds the capability sets and `INFO_RAIL`.
//! 2. Feed the transport to the session as usual and pass every [`Event`] to
//!    [`ChannelHost::handle_event`]. It returns `true` for the events it consumed (the
//!    [`Event::ChannelData`] of an attached channel) and sends what the drivers answer. On
//!    [`Event::ChannelsConnected`] it starts the endpoints (RAIL waits for the server's handshake
//!    from then on).
//! 3. Reach a driver with [`ChannelHost::endpoint_mut`] (a downcast to the adapter) to act locally,
//!    for example to copy to the clipboard or run a RAIL program; queue the resulting PDU with the
//!    adapter's `send` method and call [`ChannelHost::pump`].
//!
//! Output that cannot be sent yet (the session is still waiting for the client random) is kept and
//! sent by the next call that finds the session ready. Nothing here reads a clock: `now_ms` is the
//! caller's.
//!
//! # What it does not do
//!
//! * A driver error is returned and nothing else is done: whether to drop the channel or the
//!   connection is the caller's (the DVC manager is dead after one, MS-RDPEDYC 3.1.5.2.4).
//! * Multitransport tunnel traffic of the DVC manager is not routed: [`DvcChannel::take_tunnel_outbound`]
//!   returns it for the caller's tunnel.
//! * The handlers registered inside a [`crate::dvc_manager::DvcManager`] (`egfx_client`, `camera`)
//!   cannot be reached again once registered, because the manager has no accessor for them; a
//!   handler that must report events shares state with the caller itself. Recorded in
//!   `docs/notes/channel-host.md`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use crate::Error;
use crate::clip::ClipPdu;
use crate::clip_session::{self, ClipSession};
use crate::dvc_manager::{DvcManager, Outbound, Route};
use crate::rail::{self, ClientPdu as RailPdu, RailClient};
use crate::rdpdr::{self, DriveBackend};
use crate::rdpsnd::{self, SndClient};
use crate::session::{Event, Session, State};

/// `CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP` (MS-RDPBCGR 2.2.1.3.4.1): the options
/// every adapter requests its channel with. The server ignores both bits; no compression and no
/// priority bit is set, so the session sends at `high` priority. The value is this crate's choice.
pub const DEFAULT_CHANNEL_OPTIONS: u32 = 0xC000_0000;

/// [`DEFAULT_CHANNEL_OPTIONS`] with `CHANNEL_OPTION_SHOW_PROTOCOL` (`0x0020_0000`): what the clipboard channel is
/// requested with. The value is this crate's choice, made from a live run (`docs/notes/live-channels.md`).
pub const CLIPRDR_CHANNEL_OPTIONS: u32 = DEFAULT_CHANNEL_OPTIONS | 0x0020_0000;

/// The channel name of the clipboard channel (MS-RDPECLIP 2.1, which writes it `CLIPRDR`), in the lower case of the
/// Connect Initial dump of MS-RDPBCGR 4.1.3. Names are compared without regard to ASCII case in this crate.
pub const CLIPRDR_NAME: &str = "cliprdr";
/// The channel name of the dynamic virtual channel transport (MS-RDPEDYC).
pub const DRDYNVC_NAME: &str = "drdynvc";

/// `RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT` (MS-RDPBCGR 2.2.1.3.2, `earlyCapabilityFlags`).
pub const RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT: u16 = 0x0080;
/// `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (MS-RDPBCGR 2.2.1.3.2): the client supports the graphics pipeline. The
/// specification says setting it requires the client to support network characteristics detection. A Windows Server
/// 2025 never creates the `Microsoft::Windows::RDS::Graphics` channel for a client that leaves it out (captured from
/// Windows Server 2025, 2026-12-05; `docs/notes/live-dvc.md`).
pub const RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL: u16 = 0x0100;

/// Why a driver refused a message: its own error, rendered as text (the drivers' errors carry
/// static text and no PDU content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointError(pub String);

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for EndpointError {}

/// What [`ChannelHost`] can fail with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// The session refused a send or a setter.
    Session(Error),
    /// The driver attached to `channel` refused a message.
    Endpoint {
        /// The channel name.
        channel: String,
        /// The driver's error.
        error: EndpointError,
    },
    /// A channel name that cannot be a `CHANNEL_DEF` name, or one attached twice.
    Attach(&'static str),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(e) => write!(f, "session: {e}"),
            Self::Endpoint { channel, error } => write!(f, "channel {channel}: {error}"),
            Self::Attach(w) => write!(f, "attach: {w}"),
        }
    }
}

impl core::error::Error for HostError {}

impl From<Error> for HostError {
    fn from(e: Error) -> Self {
        Self::Session(e)
    }
}

/// A driver attached to one static channel: it takes whole messages and returns whole messages.
/// Implemented by the adapters of this module; implement it for another driver to attach it.
pub trait ChannelEndpoint: Any {
    /// The `CHANNEL_DEF` option flags to request the channel with.
    fn options(&self) -> u32 {
        DEFAULT_CHANNEL_OPTIONS
    }

    /// The channel is joined: start the driver. Returns the messages to send, if any.
    ///
    /// # Errors
    /// The driver's refusal.
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }

    /// Process one whole message from the server. Returns the messages to send back, in order.
    ///
    /// # Errors
    /// The driver's refusal.
    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError>;

    /// Messages queued by calls made on the driver directly (an adapter's `send`), taken.
    fn drain(&mut self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// For [`ChannelHost::endpoint`].
    fn as_any(&self) -> &dyn Any;

    /// For [`ChannelHost::endpoint_mut`].
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

struct Slot {
    name: String,
    endpoint: Box<dyn ChannelEndpoint>,
    started: bool,
}

/// Routes the messages of attached static channels to their drivers. See the module
/// documentation.
#[derive(Default)]
pub struct ChannelHost {
    slots: Vec<Slot>,
    /// Messages waiting for the session to be able to send them: channel name and message.
    outbox: VecDeque<(String, Vec<u8>)>,
    /// Called with the channel name and message just before each send (a diagnostic tap; see [`Self::set_send_tap`]).
    send_tap: Option<SendTap>,
}

/// The type of the send tap.
type SendTap = Box<dyn FnMut(&str, &[u8])>;

impl fmt::Debug for ChannelHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelHost")
            .field(
                "channels",
                &self
                    .slots
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("queued", &self.outbox.len())
            .field("tap", &self.send_tap.is_some())
            .finish()
    }
}

impl ChannelHost {
    /// A host with nothing attached.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Call `tap` with the channel name and the whole message just before each message is handed to
    /// [`Session::send_channel`]. For diagnostics (a tool that logs headers); the tap must not keep contents it was
    /// not asked to.
    pub fn set_send_tap(&mut self, tap: impl FnMut(&str, &[u8]) + 'static) {
        self.send_tap = Some(Box::new(tap));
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
        endpoint: Box<dyn ChannelEndpoint>,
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
        });
        Ok(())
    }

    /// The channels to request, name and options, in attach order.
    #[must_use]
    pub fn requests(&self) -> Vec<(String, u32)> {
        self.slots
            .iter()
            .map(|s| (s.name.clone(), s.endpoint.options()))
            .collect()
    }

    /// Request the attached channels in the session's Connect Initial
    /// ([`Session::set_static_channels`], which replaces the caller's `CS_NET` block) and, when
    /// `drdynvc` is attached, have the session hand its messages out raw
    /// ([`Session::set_raw_dvc`]).
    ///
    /// # Errors
    /// What [`Session::set_static_channels`] returns.
    pub fn configure(&self, session: &mut Session) -> Result<(), Error> {
        let requests = self.requests();
        let refs: Vec<(&str, u32)> = requests.iter().map(|(n, o)| (n.as_str(), *o)).collect();
        session.set_static_channels(&refs)?;
        if self
            .slots
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(DRDYNVC_NAME))
        {
            session.set_raw_dvc(true);
        }
        if self.early_capability_flags() & RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT != 0 {
            session.set_autodetect_answers(true);
        }
        Ok(())
    }

    /// The `earlyCapabilityFlags` (MS-RDPBCGR 2.2.1.3.2) the attached drivers need the Client Core Data to carry, to
    /// be OR-ed into the flags of the caller's Connect Initial: `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` and the
    /// network characteristics detection it requires when the dynamic channel manager holds the graphics pipeline
    /// handler, zero otherwise. [`Self::configure`] answers the detection ([`Session::set_autodetect_answers`]) when
    /// this is not zero.
    #[must_use]
    pub fn early_capability_flags(&self) -> u16 {
        let gfx = self
            .endpoint::<DvcChannel>(DRDYNVC_NAME)
            .is_some_and(|d| d.manager().handler(crate::egfx::CHANNEL_NAME).is_some());
        if gfx {
            RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL | RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT
        } else {
            0
        }
    }

    /// The driver adapter attached to `name`, when it is a `T`.
    #[must_use]
    pub fn endpoint<T: ChannelEndpoint>(&self, name: &str) -> Option<&T> {
        self.slots
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .and_then(|s| s.endpoint.as_any().downcast_ref::<T>())
    }

    /// The driver adapter attached to `name`, mutably, when it is a `T`.
    pub fn endpoint_mut<T: ChannelEndpoint>(&mut self, name: &str) -> Option<&mut T> {
        self.slots
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .and_then(|s| s.endpoint.as_any_mut().downcast_mut::<T>())
    }

    /// Messages held back until the session can send them.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.outbox.len()
    }

    /// Look at one session event. [`Event::ChannelsConnected`] starts the endpoints;
    /// [`Event::ChannelData`] of an attached channel is handed to its driver and consumed (`true`).
    /// Every other event is left alone (`false`). Whatever the drivers produced is then sent
    /// ([`Self::pump`]).
    ///
    /// # Errors
    /// [`HostError::Endpoint`] when a driver refuses the message, [`HostError::Session`] when the
    /// session refuses a send. The message that failed is dropped; the others stay queued.
    pub fn handle_event(
        &mut self,
        session: &mut Session,
        now_ms: u64,
        event: &Event,
    ) -> Result<bool, HostError> {
        let mut consumed = false;
        match event {
            Event::ChannelsConnected => self.start_all(now_ms)?,
            Event::ChannelData { channel_id, data } => {
                if let Some(name) = session.static_channel_name(*channel_id) {
                    consumed = self.deliver(&name, now_ms, data)?;
                }
            }
            _ => {}
        }
        self.pump(session)?;
        Ok(consumed)
    }

    fn start_all(&mut self, now_ms: u64) -> Result<(), HostError> {
        for slot in &mut self.slots {
            if slot.started {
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
            for m in out {
                self.outbox.push_back((slot.name.clone(), m));
            }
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

    /// Collect what the drivers queued by direct calls ([`RailChannel::send`] and the like) and
    /// send everything that is waiting, in order, through [`Session::send_channel`]. When the
    /// session cannot send yet (it has not joined the channels, or waits for the client random)
    /// the messages stay queued.
    ///
    /// # Errors
    /// [`HostError::Session`] when the session refuses a message; that message is dropped and the
    /// rest stays queued.
    pub fn pump(&mut self, session: &mut Session) -> Result<(), HostError> {
        for slot in &mut self.slots {
            for m in slot.endpoint.drain() {
                self.outbox.push_back((slot.name.clone(), m));
            }
        }
        if !matches!(
            session.state(),
            State::AwaitDemandActive | State::Finalizing | State::Active
        ) {
            return Ok(());
        }
        while let Some((name, message)) = self.outbox.pop_front() {
            if let Some(tap) = self.send_tap.as_mut() {
                tap(&name, &message);
            }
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

/// [`SndClient`] on the `RDPSND` channel. The driver's events are kept for [`Self::take_events`].
#[derive(Debug)]
pub struct SndChannel {
    client: SndClient,
    events: Vec<rdpsnd::Event>,
}

impl SndChannel {
    /// The channel name, [`rdpsnd::CHANNEL_NAME`].
    pub const NAME: &'static str = rdpsnd::CHANNEL_NAME;

    /// Wrap a client.
    #[must_use]
    pub fn new(client: SndClient) -> Self {
        Self {
            client,
            events: Vec::new(),
        }
    }

    /// The driver.
    #[must_use]
    pub fn client(&self) -> &SndClient {
        &self.client
    }

    /// The driver, mutably.
    pub fn client_mut(&mut self) -> &mut SndClient {
        &mut self.client
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rdpsnd::Event> {
        core::mem::take(&mut self.events)
    }
}

impl ChannelEndpoint for SndChannel {
    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .client
            .receive(message, clock32(now_ms))
            .map_err(|e| endpoint_error("rdpsnd", &e))?;
        self.events.extend(out.events);
        out.send
            .iter()
            .map(|p| p.encode().map_err(|e| endpoint_error("rdpsnd", &e)))
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- RDPDR ----------------------------------------------------------------------------------

/// [`rdpdr::Session`] on the `RDPDR` channel. The driver's events are kept for
/// [`Self::take_events`].
pub struct DriveChannel<B: DriveBackend + 'static> {
    session: rdpdr::Session<B>,
    events: Vec<rdpdr::Event>,
    outbox: Vec<Vec<u8>>,
}

impl<B: DriveBackend + 'static> fmt::Debug for DriveChannel<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveChannel")
            .field("events", &self.events.len())
            .finish_non_exhaustive()
    }
}

impl<B: DriveBackend + 'static> DriveChannel<B> {
    /// The channel name, [`rdpdr::CHANNEL_NAME`].
    pub const NAME: &'static str = rdpdr::CHANNEL_NAME;

    /// Wrap a session.
    #[must_use]
    pub fn new(session: rdpdr::Session<B>) -> Self {
        Self {
            session,
            events: Vec::new(),
            outbox: Vec::new(),
        }
    }

    /// The driver.
    #[must_use]
    pub fn session(&self) -> &rdpdr::Session<B> {
        &self.session
    }

    /// The driver, mutably. What a call returns as an [`rdpdr::Output`] is given to
    /// [`Self::queue`].
    pub fn session_mut(&mut self) -> &mut rdpdr::Session<B> {
        &mut self.session
    }

    /// Queue the PDUs and events of an [`rdpdr::Output`] returned by a direct call
    /// ([`rdpdr::Session::add_drive`], `complete_notify`, ...); the PDUs go out on the next
    /// [`ChannelHost::pump`].
    pub fn queue(&mut self, output: rdpdr::Output) {
        self.outbox.extend(output.send);
        self.events.extend(output.events);
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rdpdr::Event> {
        core::mem::take(&mut self.events)
    }
}

impl<B: DriveBackend + 'static> ChannelEndpoint for DriveChannel<B> {
    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .session
            .receive(message)
            .map_err(|e| endpoint_error("rdpdr", &e))?;
        self.events.extend(out.events);
        Ok(out.send)
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.outbox)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- RAIL -----------------------------------------------------------------------------------

/// [`RailClient`] on the `RAIL` channel. The driver's events are kept for [`Self::take_events`].
#[derive(Debug)]
pub struct RailChannel {
    client: RailClient,
    events: Vec<rail::Event>,
    outbox: Vec<Vec<u8>>,
}

impl RailChannel {
    /// The channel name, [`rail::CHANNEL_NAME`].
    pub const NAME: &'static str = rail::CHANNEL_NAME;

    /// Wrap a client (not yet started: the host starts it when the channels are joined).
    #[must_use]
    pub fn new(client: RailClient) -> Self {
        Self {
            client,
            events: Vec::new(),
            outbox: Vec::new(),
        }
    }

    /// The driver.
    #[must_use]
    pub fn client(&self) -> &RailClient {
        &self.client
    }

    /// The driver, mutably.
    pub fn client_mut(&mut self) -> &mut RailClient {
        &mut self.client
    }

    /// Check and encode `pdu` with [`RailClient::send`] and queue it for the next
    /// [`ChannelHost::pump`].
    ///
    /// # Errors
    /// What [`RailClient::send`] refuses with.
    pub fn send(&mut self, now_ms: u64, pdu: &RailPdu) -> Result<(), EndpointError> {
        let bytes = self
            .client
            .send(now_ms, pdu)
            .map_err(|e| endpoint_error("rail", &e))?;
        self.outbox.push(bytes);
        Ok(())
    }

    /// Run the driver's timers ([`RailClient::poll`]) and keep their events.
    pub fn poll(&mut self, now_ms: u64) {
        let events = self.client.poll(now_ms);
        self.events.extend(events);
    }

    /// The events the driver raised since the last call, in order.
    pub fn take_events(&mut self) -> Vec<rail::Event> {
        core::mem::take(&mut self.events)
    }
}

impl ChannelEndpoint for RailChannel {
    fn start(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.client
            .start(now_ms)
            .map_err(|e| endpoint_error("rail", &e))?;
        Ok(Vec::new())
    }

    fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        let out = self
            .client
            .receive(now_ms, message)
            .map_err(|e| endpoint_error("rail", &e))?;
        self.events.extend(out.events);
        out.send
            .iter()
            .map(|p| p.encode().map_err(|e| endpoint_error("rail", &e)))
            .collect()
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.outbox)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- CLIPRDR --------------------------------------------------------------------------------

/// [`ClipSession`] on the `CLIPRDR` channel. The driver's events are kept for
/// [`Self::take_events`].
#[derive(Debug)]
pub struct ClipChannel {
    session: ClipSession,
    events: Vec<clip_session::Event>,
    outbox: Vec<Vec<u8>>,
}

impl ClipChannel {
    /// The channel name, [`CLIPRDR_NAME`].
    pub const NAME: &'static str = CLIPRDR_NAME;

    /// Wrap a session.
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

    /// Encode `pdu` and queue it for the next [`ChannelHost::pump`].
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

impl ChannelEndpoint for ClipChannel {
    /// `CHANNEL_OPTION_SHOW_PROTOCOL` as well: the session then puts `CHANNEL_FLAG_SHOW_PROTOCOL` on every chunk it
    /// sends, which the clipboard application of a Windows Server 2025 needed before it answered anything
    /// ([`CLIPRDR_CHANNEL_OPTIONS`]).
    fn options(&self) -> u32 {
        CLIPRDR_CHANNEL_OPTIONS
    }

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

    fn drain(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.outbox)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- drdynvc --------------------------------------------------------------------------------

/// [`DvcManager`] on the `drdynvc` channel. Register the handlers on the manager first.
///
/// What the manager sends on its own (the capabilities and create responses) and what
/// [`Self::queue_message`] files goes out through the channel; PDUs the manager routes to a
/// multitransport tunnel are kept for [`Self::take_tunnel_outbound`].
#[derive(Debug)]
pub struct DvcChannel {
    manager: DvcManager,
    tunnel_out: Vec<Outbound>,
}

impl DvcChannel {
    /// The channel name, [`DRDYNVC_NAME`].
    pub const NAME: &'static str = DRDYNVC_NAME;

    /// Wrap a manager.
    #[must_use]
    pub fn new(manager: DvcManager) -> Self {
        Self {
            manager,
            tunnel_out: Vec::new(),
        }
    }

    /// The manager.
    #[must_use]
    pub fn manager(&self) -> &DvcManager {
        &self.manager
    }

    /// The manager, mutably.
    pub fn manager_mut(&mut self) -> &mut DvcManager {
        &mut self.manager
    }

    /// File an application message on an open dynamic channel ([`DvcManager::queue_message`]); it
    /// is sent by the next [`ChannelHost::pump`].
    ///
    /// # Errors
    /// What [`DvcManager::queue_message`] refuses with.
    pub fn queue_message(&mut self, channel_id: u32, payload: &[u8]) -> Result<(), EndpointError> {
        self.manager
            .queue_message(channel_id, payload)
            .map_err(|e| endpoint_error("drdynvc", &e))
    }

    /// The PDUs the manager routed to a tunnel, taken: wrap each as the payload of an
    /// `RDP_TUNNEL_DATA` ([`crate::tunnel`]) of the tunnel named by its [`Route`].
    pub fn take_tunnel_outbound(&mut self) -> Vec<Outbound> {
        core::mem::take(&mut self.tunnel_out)
    }
}

impl ChannelEndpoint for DvcChannel {
    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.manager
            .handle(message)
            .map_err(|e| endpoint_error("drdynvc", &e))
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(o) = self.manager.next_outbound() {
            match o.route {
                Route::Static => out.push(o.pdu),
                Route::Tunnel(_) => self.tunnel_out.push(o),
            }
        }
        out
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
