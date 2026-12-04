//! Video redirection, server side (MS-RDPEV 3.2): a sans-I/O driver that issues the presentation, stream and
//! sample messages to a client and handles its notifications, as [`DvcServerHandler`]s over
//! [`crate::dvc_server::DvcServerManager`]. It is the counterpart of [`crate::rdpev::VideoClient`], for lab
//! servers and test peers. Media is opaque: formats and samples are octets the caller supplies.
//!
//! The PDUs are those of [`crate::rdpev`]. The protocol uses several dynamic channels under one name
//! ([`crate::rdpev::CHANNEL_NAME`]): one control channel and one channel per stream (1.3.3.1). For each of them
//! the driver follows 3.2.5.2.1 and 3.2.5.3: the Interface Manipulation Exchange Capabilities Request goes out
//! when the channel opens (3.2.5.3.1), and once the client answered it the Set Channel Parameters message
//! (3.2.5.2.1.1) and the Exchange Capabilities Request (3.2.5.2.1.2) follow.
//!
//! # Use
//!
//! 1. Create the control channel with [`VideoServer::control_handler`].
//! 2. [`VideoServer::new_presentation`], [`VideoServer::add_stream`] for each stream, then, once the stream
//!    channels the driver asks for ([`VideoServer::take_channel_requests`], each to be created on the manager
//!    with the handler it carries) are open, [`VideoServer::set_topology`]. When the client answers that it is
//!    ready ([`Event::TopologyReady`]) the playback and data messages are allowed.
//! 3. Presentation, playback, geometry and volume messages travel on the control channel; the data streaming
//!    messages (allocator, preroll, sample, flush, end of stream) on the channel of their stream. Requests queue
//!    messages that [`crate::dvc_server::DvcServerManager::poll`] collects; the client's answers and
//!    notifications return through the handlers as [`Event`]s.
//!
//! The MUST rules of 3.2.5 are enforced on the request methods and a violation is an [`Error`] that sends
//! nothing: Set Channel Parameters before anything else on a channel, Set Topology Request after all streams
//! were added and only then playback state and data messages, Set Video Window before On Playback Started for a
//! presentation that has video and Update Geometry Information only after it, no sample after On End Of
//! Stream, and Shut Down Presentation Request as the last message of a presentation. The playback state
//! machine, the unacknowledged-sample cap and which channel carries which message are chosen readings, listed in
//! `docs/notes/rdpev-server.md`. Nothing was run against a live Windows client. Sample octets are never shown by
//! `Debug` or an event.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpev::{
    Capability, ClientMessage, ClientPdu, DataSample, GeometryInfo, Guid, MediaType,
    RIM_CAPABILITY_VERSION_01, Rect, ResponseTo, ServerMessage, ServerPdu, capability,
};

/// Bounds for a [`VideoServer`]; the specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoServerLimits {
    /// Most presentations at once.
    pub max_presentations: usize,
    /// Most streams in one presentation.
    pub max_streams: usize,
    /// Largest sample accepted from the caller, in octets.
    pub max_sample: usize,
    /// Most samples sent on a stream and not yet acknowledged (2.2.4.1, 3.2.5.1.1: the acknowledgment is the
    /// trigger for sending more data); a sample beyond it is refused.
    pub max_unacked_samples: usize,
    /// Most messages queued for one channel, and most requests awaiting an answer on one.
    pub max_outgoing: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
}

impl Default for VideoServerLimits {
    fn default() -> Self {
        Self {
            max_presentations: 8,
            max_streams: 32,
            max_sample: 8 * 1024 * 1024,
            max_unacked_samples: 1024,
            max_outgoing: 256,
            max_events: 256,
        }
    }
}

/// What the server advertises in its Exchange Capabilities Request (2.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoServerConfig {
    /// The version capability, which MUST be included (3.2.5.2.1.2); 2.2.6 and the 4.1.1 dump say 2.
    pub version: u32,
    /// The platform capability: a union of the `capability::PLATFORM_*` values (the 4.1.1 dump has Media
    /// Foundation).
    pub platforms: u32,
    /// Further capabilities, sent as given.
    pub extra: Vec<Capability>,
    /// Whether the Exchange Capabilities Request is also sent on the stream channels (the server MAY send it for
    /// the control channel only, 3.2.5.2.1.2).
    pub capabilities_on_stream_channels: bool,
}

impl Default for VideoServerConfig {
    fn default() -> Self {
        Self {
            version: 2,
            platforms: capability::PLATFORM_MF,
            extra: Vec::new(),
            capabilities_on_stream_channels: true,
        }
    }
}

/// Which channel an event is about: the presentation and stream the channel was announced with. The control
/// channel is stream 0 and carries the presentation the caller gave [`VideoServer::control_handler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelRef {
    /// `PresentationId` of the channel's Set Channel Parameters message.
    pub presentation_id: Guid,
    /// `StreamId`, zero for the control channel.
    pub stream_id: u32,
}

/// Something the driver saw. No variant carries a sample.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The client answered the Interface Manipulation Exchange Capabilities Request (3.2.5.3.2); Set Channel
    /// Parameters and the Exchange Capabilities Request follow.
    ChannelReady(ChannelRef),
    /// The client's capabilities (3.2.5.2.1.3), ignoring the ones that are not recognised is the caller's.
    ClientCapabilities(ChannelRef, Vec<Capability>),
    /// A Check Format Support Response (3.2.5.2.2.3).
    FormatSupport {
        /// `FormatSupported`.
        supported: bool,
        /// `PlatformCookie`: the platform the client will use.
        platform_cookie: u32,
        /// `Result`.
        result: u32,
    },
    /// The client set the topology up and is ready to play (3.2.5.2.2.6).
    TopologyReady(Guid),
    /// The client could not set the presentation up; the server MAY shut it down (3.2.5.2.2.6).
    TopologyFailed(Guid, u32),
    /// The client answered the Shut Down Presentation Request; the presentation is gone whatever the result
    /// (3.2.5.2.2.9).
    PresentationShutDown(Guid, u32),
    /// A Playback Acknowledgment (3.2.5.1.1): the stream, the sample's `ThrottleDuration` and size.
    PlaybackAck {
        /// The channel it arrived on (the stream's own, when the client acknowledges where the sample came).
        channel: ChannelRef,
        /// `StreamId`.
        stream_id: u32,
        /// `DataDuration`.
        data_duration: u64,
        /// `cbData`.
        cb_data: u64,
    },
    /// A Client Event Notification (3.2.5.1.2), see `client_event`.
    ClientEvent {
        /// The channel it arrived on: the message names a stream but no presentation, so on the control channel
        /// the presentation is not told.
        channel: ChannelRef,
        /// `StreamId`.
        stream_id: u32,
        /// `EventId`.
        event_id: u32,
        /// `pBlob`.
        data: Vec<u8>,
    },
    /// A channel closed.
    ChannelClosed(ChannelRef),
    /// A message was discarded: undecodable, or an answer that matches no request.
    Discarded(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Control(Guid),
    Stream { presentation: Guid, stream: u32 },
}

#[allow(clippy::struct_excessive_bools)]
struct Chan {
    role: Role,
    channel: Option<u32>,
    handler_made: bool,
    /// The Interface Manipulation Exchange Capabilities Request went out.
    rim_sent: bool,
    ready: bool,
    /// Requests awaiting an answer: interface value, message id, and what the answer is.
    pending: Vec<(u32, u32, ResponseTo)>,
    client_caps: Option<Vec<Capability>>,
    out: VecDeque<Vec<u8>>,
    closing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Topo {
    Building,
    Requested,
    Ready,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Play {
    Stopped,
    Started,
    Paused,
}

struct StreamEntry {
    id: u32,
    chan: usize,
    ended: bool,
    unacked: usize,
}

struct Pres {
    id: Guid,
    has_video: bool,
    streams: Vec<StreamEntry>,
    topo: Topo,
    play: Play,
    window_set: bool,
    shutting_down: bool,
}

struct Core {
    config: VideoServerConfig,
    limits: VideoServerLimits,
    chans: Vec<Chan>,
    pres: Vec<Pres>,
    requests: Vec<usize>,
    events: VecDeque<Event>,
}

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl Core {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn chan_ref(&self, c: usize) -> ChannelRef {
        match self.chans[c].role {
            Role::Control(p) => ChannelRef {
                presentation_id: p,
                stream_id: 0,
            },
            Role::Stream {
                presentation,
                stream,
            } => ChannelRef {
                presentation_id: presentation,
                stream_id: stream,
            },
        }
    }

    fn control(&self) -> Option<usize> {
        self.chans
            .iter()
            .position(|c| matches!(c.role, Role::Control(_)))
    }

    fn lowest_free_id(&self, c: usize) -> u32 {
        let mut id = 0;
        while self.chans[c].pending.iter().any(|p| p.1 == id) {
            id += 1;
        }
        id
    }

    /// Queue a message on a channel. `answer` is what the client answers with, if anything.
    fn queue(&mut self, c: usize, pdu: ServerPdu, answer: Option<ResponseTo>) -> Result<(), Error> {
        let max = self.limits.max_outgoing;
        let ch = &self.chans[c];
        if ch.out.len() >= max || ch.pending.len() >= max {
            return Err(Error::TooLong("queued messages"));
        }
        let id = if answer.is_some() {
            self.lowest_free_id(c)
        } else {
            0
        };
        let msg = ServerMessage::new(id, pdu);
        let bytes = msg.encode()?;
        let iv = msg.interface_value;
        let ch = &mut self.chans[c];
        if let Some(a) = answer {
            ch.pending.push((iv, id, a));
        }
        ch.out.push_back(bytes);
        Ok(())
    }

    fn setup_messages(&mut self, c: usize) {
        // 3.2.5.2.1.1, 3.2.5.2.1.2: Set Channel Parameters after the Interface Manipulation messages, then the
        // Exchange Capabilities Request.
        let r = self.chan_ref(c);
        let mut caps = alloc::vec![
            Capability::new(capability::VERSION, self.config.version),
            Capability::new(capability::PLATFORM, self.config.platforms),
        ];
        caps.extend(self.config.extra.iter().cloned());
        let is_control = matches!(self.chans[c].role, Role::Control(_));
        let _ = self.queue(
            c,
            ServerPdu::SetChannelParams {
                presentation_id: r.presentation_id,
                stream_id: r.stream_id,
            },
            None,
        );
        if is_control || self.config.capabilities_on_stream_channels {
            let _ = self.queue(
                c,
                ServerPdu::ExchangeCapabilitiesReq { capabilities: caps },
                Some(ResponseTo::ExchangeCapabilities),
            );
        }
        self.chans[c].ready = true;
        self.event(Event::ChannelReady(r));
    }

    fn message(&mut self, c: usize, data: &[u8]) {
        let (Some(raw), Some(mid)) = (rd_u32(data, 0), rd_u32(data, 4)) else {
            self.event(Event::Discarded("truncated message"));
            return;
        };
        match raw >> 30 {
            1 => match ClientMessage::decode_request(data) {
                Ok(m) => self.notification(c, m),
                Err(_) => self.event(Event::Discarded("undecodable notification")),
            },
            0 | 2 => {
                let iv = raw & 0x3FFF_FFFF;
                let Some(at) = self.chans[c]
                    .pending
                    .iter()
                    .position(|p| p.0 == iv && p.1 == mid)
                else {
                    self.event(Event::Discarded("an answer that matches no request"));
                    return;
                };
                let to = self.chans[c].pending[at].2;
                match ClientMessage::decode_response(data, to) {
                    Ok(m) => {
                        self.chans[c].pending.remove(at);
                        self.answer(c, m);
                    }
                    Err(_) => self.event(Event::Discarded("undecodable answer")),
                }
            }
            _ => self.event(Event::Discarded("a message with an invalid mask")),
        }
    }

    fn notification(&mut self, c: usize, m: ClientMessage) {
        let r = self.chan_ref(c);
        match m.pdu {
            ClientPdu::PlaybackAck {
                stream_id,
                data_duration,
                cb_data,
            } => {
                // The acknowledgment of a stream channel's own stream frees one place in its window.
                if let Role::Stream {
                    presentation,
                    stream,
                } = self.chans[c].role
                {
                    if stream == stream_id {
                        if let Some(p) = self.pres.iter_mut().find(|p| p.id == presentation) {
                            if let Some(s) = p.streams.iter_mut().find(|s| s.id == stream_id) {
                                s.unacked = s.unacked.saturating_sub(1);
                            }
                        }
                    }
                }
                self.event(Event::PlaybackAck {
                    channel: r,
                    stream_id,
                    data_duration,
                    cb_data,
                });
            }
            ClientPdu::ClientEventNotification {
                stream_id,
                event_id,
                data,
            } => self.event(Event::ClientEvent {
                channel: r,
                stream_id,
                event_id,
                data,
            }),
            _ => self.event(Event::Discarded("a notification of another kind")),
        }
    }

    fn answer(&mut self, c: usize, m: ClientMessage) {
        let r = self.chan_ref(c);
        match m.pdu {
            ClientPdu::RimExchangeCapabilityResponse {
                capability_value,
                result,
            } => {
                // 3.2.5.3.2: the server confirms the client meets the minimum for interface manipulation.
                if capability_value >= RIM_CAPABILITY_VERSION_01 && result & 0x8000_0000 == 0 {
                    self.setup_messages(c);
                } else {
                    self.chans[c].closing = true;
                    self.event(Event::Discarded(
                        "the client lacks the interface manipulation capability",
                    ));
                }
            }
            ClientPdu::ExchangeCapabilitiesResponse {
                capabilities,
                result: _,
            } => {
                self.chans[c].client_caps = Some(capabilities.clone());
                self.event(Event::ClientCapabilities(r, capabilities));
            }
            ClientPdu::CheckFormatSupportResponse {
                format_supported,
                platform_cookie,
                result,
            } => self.event(Event::FormatSupport {
                supported: format_supported == 1,
                platform_cookie,
                result,
            }),
            ClientPdu::SetTopologyResponse {
                topology_ready,
                result,
            } => {
                // The request carried the presentation id; the answer does not, so the oldest presentation
                // waiting for one is the one answered (the control channel is ordered).
                let waiting = self
                    .pres
                    .iter()
                    .position(|p| p.topo == Topo::Requested && !p.shutting_down);
                if let Some(i) = waiting {
                    let id = self.pres[i].id;
                    if topology_ready == 1 && result & 0x8000_0000 == 0 {
                        self.pres[i].topo = Topo::Ready;
                        self.event(Event::TopologyReady(id));
                    } else {
                        self.pres[i].topo = Topo::Failed;
                        self.event(Event::TopologyFailed(id, result));
                    }
                } else {
                    self.event(Event::Discarded("a topology answer with no request"));
                }
            }
            ClientPdu::ShutdownPresentationResponse { result } => {
                // As above: the oldest presentation being shut down.
                if let Some(i) = self.pres.iter().position(|p| p.shutting_down) {
                    let p = self.pres.remove(i);
                    for s in &p.streams {
                        self.chans[s.chan].closing = true;
                    }
                    self.event(Event::PresentationShutDown(p.id, result));
                } else {
                    self.event(Event::Discarded("a shutdown answer with no request"));
                }
            }
            _ => self.event(Event::Discarded("an answer of another kind")),
        }
    }
}

struct Handler {
    inner: Rc<RefCell<Core>>,
    chan: usize,
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        let ch = self.chan;
        c.chans[ch].channel = Some(channel_id);
        c.chans[ch].closing = false;
        // 3.2.5.3.1: sent when the channel is connected, before the channel setup messages.
        if !c.chans[ch].rim_sent {
            c.chans[ch].rim_sent = true;
            let _ = c.queue(
                ch,
                ServerPdu::RimExchangeCapabilityRequest {
                    capability_value: RIM_CAPABILITY_VERSION_01,
                },
                Some(ResponseTo::RimExchangeCapability),
            );
        }
        c.chans[ch].out.drain(..).collect()
    }

    fn rejected(&mut self, _channel_id: u32, _status: Option<i32>) {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            let r = c.chan_ref(self.chan);
            c.chans[self.chan].closing = true;
            c.chans[self.chan].handler_made = false;
            c.event(Event::ChannelClosed(r));
        }
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        c.message(self.chan, data);
        c.chans[self.chan].out.drain(..).collect()
    }

    fn close(&mut self, _channel_id: u32) {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return;
        };
        let ch = self.chan;
        let r = c.chan_ref(ch);
        c.chans[ch].channel = None;
        c.chans[ch].handler_made = false;
        c.chans[ch].rim_sent = false;
        c.chans[ch].ready = false;
        c.chans[ch].pending.clear();
        c.chans[ch].out.clear();
        c.chans[ch].client_caps = None;
        c.chans[ch].closing = false;
        if matches!(c.chans[ch].role, Role::Control(_)) {
            // Nothing is said about a control channel closing; the presentations cannot continue without it.
            let gone: Vec<usize> = c
                .pres
                .iter()
                .flat_map(|p| p.streams.iter().map(|s| s.chan))
                .collect();
            c.pres.clear();
            for s in gone {
                c.chans[s].closing = true;
            }
        }
        c.event(Event::ChannelClosed(r));
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.chans[self.chan].out.drain(..).collect())
            .unwrap_or_default()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|c| c.chans[self.chan].closing)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

/// A stream channel the caller is to create: create it on the manager under [`crate::rdpev::CHANNEL_NAME`] with
/// the handler.
pub struct StreamChannelRequest {
    /// The presentation the stream belongs to.
    pub presentation_id: Guid,
    /// The stream.
    pub stream_id: u32,
    /// The handler for [`crate::dvc_server::DvcServerManager::create_channel`].
    pub handler: Box<dyn DvcServerHandler>,
}

impl core::fmt::Debug for StreamChannelRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamChannelRequest")
            .field("presentation_id", &self.presentation_id)
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

/// The video redirection server: the handlers for the `TSMF` channels and the requests.
///
/// Clones share one driver.
#[derive(Clone)]
pub struct VideoServer {
    inner: Rc<RefCell<Core>>,
}

impl core::fmt::Debug for VideoServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(c) => f
                .debug_struct("VideoServer")
                .field("channels", &c.chans.len())
                .field("presentations", &c.pres.len())
                .finish(),
            Err(_) => f.write_str("VideoServer { busy }"),
        }
    }
}

fn busy() -> Error {
    Error::Invalid("driver busy")
}

impl VideoServer {
    /// A server with the default configuration and limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(VideoServerConfig::default(), VideoServerLimits::default())
    }

    /// A server with an explicit configuration and limits.
    #[must_use]
    pub fn with_config(config: VideoServerConfig, limits: VideoServerLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Core {
                config,
                limits,
                chans: Vec::new(),
                pres: Vec::new(),
                requests: Vec::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler for the control channel. `presentation_id` is the `PresentationId` its Set Channel Parameters
    /// message carries with `StreamId` zero (the 4.1.1 example puts a presentation GUID there; which one a real
    /// server uses was not read).
    ///
    /// # Errors
    /// [`Error::Invalid`] when a control channel was already made, or the driver is busy.
    pub fn control_handler(
        &self,
        presentation_id: Guid,
    ) -> Result<Box<dyn DvcServerHandler>, Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        if c.control().is_some() {
            return Err(Error::Invalid("the control channel already exists"));
        }
        c.chans.push(new_chan(Role::Control(presentation_id)));
        let chan = c.chans.len() - 1;
        c.chans[chan].handler_made = true;
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            chan,
        }))
    }

    /// The stream channels the driver wants since the last call, each with its handler.
    #[must_use]
    pub fn take_channel_requests(&self) -> Vec<StreamChannelRequest> {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        let wanted = core::mem::take(&mut c.requests);
        let mut out = Vec::new();
        for chan in wanted {
            if let Role::Stream {
                presentation,
                stream,
            } = c.chans[chan].role
            {
                c.chans[chan].handler_made = true;
                out.push(StreamChannelRequest {
                    presentation_id: presentation,
                    stream_id: stream,
                    handler: Box::new(Handler {
                        inner: Rc::clone(&self.inner),
                        chan,
                    }),
                });
            }
        }
        out
    }

    /// Queue a New Presentation message (3.2.5.2.2.1) with a unique id and the server's platform preference
    /// (`platform_cookie`, `platform_cookie::*`). `has_video` says the presentation contains a video stream, which
    /// makes Set Video Window MUST precede On Playback Started (3.2.5.2.5.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an id in use, no open control channel that finished its setup, or a busy driver;
    /// [`Error::TooLong`] beyond the presentation or queue bounds.
    pub fn new_presentation(
        &self,
        presentation_id: Guid,
        platform_cookie: u32,
        has_video: bool,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        if c.pres.iter().any(|p| p.id == presentation_id) {
            return Err(Error::Invalid("presentation id in use"));
        }
        if c.pres.len() >= c.limits.max_presentations {
            return Err(Error::TooLong("presentations"));
        }
        c.queue(
            ctl,
            ServerPdu::NewPresentation {
                presentation_id,
                platform_cookie,
            },
            None,
        )?;
        c.pres.push(Pres {
            id: presentation_id,
            has_video,
            streams: Vec::new(),
            topo: Topo::Building,
            play: Play::Stopped,
            window_set: false,
            shutting_down: false,
        });
        Ok(())
    }

    /// Queue a Check Format Support Request (3.2.5.2.2.2); the answer is an [`Event::FormatSupport`].
    ///
    /// # Errors
    /// As [`Self::new_presentation`], less the id rules.
    pub fn check_format(
        &self,
        platform_cookie: u32,
        no_rollover_flags: u32,
        media_type: MediaType,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        c.queue(
            ctl,
            ServerPdu::CheckFormatSupportReq {
                platform_cookie,
                no_rollover_flags,
                media_type,
            },
            Some(ResponseTo::CheckFormatSupport),
        )
    }

    /// Queue an Add Stream message (3.2.5.2.2.4) and ask for the stream's channel
    /// ([`Self::take_channel_requests`]). `stream_id` is not zero (the control channel's) and is unique in the
    /// presentation.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, one whose topology was requested, a stream id that is zero
    /// or in use, or a busy driver; [`Error::TooLong`] beyond the stream or queue bounds.
    pub fn add_stream(
        &self,
        presentation_id: Guid,
        stream_id: u32,
        media_type: MediaType,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let max = c.limits.max_streams;
        let p = c.pres_index(&presentation_id)?;
        if c.pres[p].topo != Topo::Building || c.pres[p].shutting_down {
            return Err(Error::Invalid(
                "streams can only be added before the topology",
            ));
        }
        if stream_id == 0 || c.pres[p].streams.iter().any(|s| s.id == stream_id) {
            return Err(Error::Invalid("stream id"));
        }
        if c.pres[p].streams.len() >= max {
            return Err(Error::TooLong("streams"));
        }
        c.queue(
            ctl,
            ServerPdu::AddStream {
                presentation_id,
                stream_id,
                media_type,
            },
            None,
        )?;
        let mut chan = new_chan(Role::Stream {
            presentation: presentation_id,
            stream: stream_id,
        });
        chan.handler_made = false;
        c.chans.push(chan);
        let chan = c.chans.len() - 1;
        c.requests.push(chan);
        c.pres[p].streams.push(StreamEntry {
            id: stream_id,
            chan,
            ended: false,
            unacked: 0,
        });
        Ok(())
    }

    /// Queue a Set Topology Request (3.2.5.2.2.5): all streams were added and each stream's channel is ready.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, one with no stream, one whose stream channels are not all
    /// ready, one that already asked, or a busy driver.
    pub fn set_topology(&self, presentation_id: Guid) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.pres_index(&presentation_id)?;
        if c.pres[p].topo != Topo::Building || c.pres[p].shutting_down {
            return Err(Error::Invalid("the topology was already requested"));
        }
        if c.pres[p].streams.is_empty() {
            return Err(Error::Invalid("a presentation with no stream"));
        }
        if c.pres[p].streams.iter().any(|s| !c.chans[s.chan].ready) {
            return Err(Error::Invalid("a stream channel is not ready"));
        }
        c.queue(
            ctl,
            ServerPdu::SetTopologyReq { presentation_id },
            Some(ResponseTo::SetTopology),
        )?;
        c.pres[p].topo = Topo::Requested;
        Ok(())
    }

    /// Queue a Remove Stream message (3.2.5.2.2.7) and forget the stream.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation or stream, or a busy driver.
    pub fn remove_stream(&self, presentation_id: Guid, stream_id: u32) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.pres_index(&presentation_id)?;
        if c.pres[p].shutting_down {
            return Err(Error::Invalid("the presentation is shutting down"));
        }
        let s = c.pres[p]
            .streams
            .iter()
            .position(|s| s.id == stream_id)
            .ok_or(Error::Invalid("unknown stream"))?;
        c.queue(
            ctl,
            ServerPdu::RemoveStream {
                presentation_id,
                stream_id,
            },
            None,
        )?;
        let gone = c.pres[p].streams.remove(s);
        c.chans[gone.chan].closing = true;
        Ok(())
    }

    /// Queue a Shut Down Presentation Request (3.2.5.2.2.8), the last message of the presentation: nothing
    /// more is sent for it. The client's answer ends it and has the stream channels closed.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation or one already shutting down, or a busy driver.
    pub fn shutdown_presentation(&self, presentation_id: Guid) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.pres_index(&presentation_id)?;
        if c.pres[p].shutting_down {
            return Err(Error::Invalid("the presentation is shutting down"));
        }
        c.queue(
            ctl,
            ServerPdu::ShutdownPresentationReq { presentation_id },
            Some(ResponseTo::ShutdownPresentation),
        )?;
        c.pres[p].shutting_down = true;
        Ok(())
    }

    /// Queue a Set Source Video Rectangle message (3.2.5.2.2.10) in normalized coordinates (0 to 1, left below
    /// right and top below bottom). It SHOULD be sent only when the client advertised a version above 2, which
    /// is what this method requires.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a rectangle outside the unit square or empty, a client whose version capability
    /// is not above 2, or the errors of [`Self::playback_started`].
    pub fn set_source_video_rect(
        &self,
        presentation_id: Guid,
        left: f32,
        top: f32,
        right: f32,
        bottom: f32,
    ) -> Result<(), Error> {
        let unit = |v: f32| v.is_finite() && (0.0..=1.0).contains(&v);
        if !(unit(left) && unit(top) && unit(right) && unit(bottom) && left < right && top < bottom)
        {
            return Err(Error::Invalid("source rectangle"));
        }
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        c.live_presentation(&presentation_id, false)?;
        let version = c.chans[ctl]
            .client_caps
            .as_ref()
            .and_then(|caps| {
                caps.iter()
                    .find(|k| k.capability_type == capability::VERSION)
                    .and_then(Capability::value)
            })
            .unwrap_or(0);
        if version <= 2 {
            return Err(Error::Invalid("the client's version is not above 2"));
        }
        c.queue(
            ctl,
            ServerPdu::SetSourceVideoRect {
                presentation_id,
                left,
                top,
                right,
                bottom,
            },
            None,
        )
    }

    /// Queue an On Playback Started message (3.2.5.2.3.1). Needs a ready topology; a presentation with video
    /// needs Set Video Window first (3.2.5.2.5.1); allowed from the stopped state, and after a seek from any.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, a topology that is not ready, a missing video window, a
    /// presentation already playing without a seek, or a busy driver.
    pub fn playback_started(
        &self,
        presentation_id: Guid,
        playback_start_offset: u64,
        is_seek: bool,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.live_presentation(&presentation_id, true)?;
        if c.pres[p].has_video && !c.pres[p].window_set {
            return Err(Error::Invalid("Set Video Window must come first"));
        }
        if c.pres[p].play != Play::Stopped && !is_seek {
            return Err(Error::Invalid("the presentation is already playing"));
        }
        c.queue(
            ctl,
            ServerPdu::OnPlaybackStarted {
                presentation_id,
                playback_start_offset,
                is_seek: u32::from(is_seek),
            },
            None,
        )?;
        c.pres[p].play = Play::Started;
        for s in &mut c.pres[p].streams {
            s.ended = false;
        }
        Ok(())
    }

    /// Queue an On Playback Paused message (3.2.5.2.3.2); the presentation must be playing.
    ///
    /// # Errors
    /// As [`Self::playback_started`], and [`Error::Invalid`] unless playing.
    pub fn playback_paused(&self, presentation_id: Guid) -> Result<(), Error> {
        self.playback(presentation_id, Play::Started, Play::Paused, |id| {
            ServerPdu::OnPlaybackPaused {
                presentation_id: id,
            }
        })
    }

    /// Queue an On Playback Restarted message (3.2.5.2.3.3); the presentation must be paused.
    ///
    /// # Errors
    /// As [`Self::playback_started`], and [`Error::Invalid`] unless paused.
    pub fn playback_restarted(&self, presentation_id: Guid) -> Result<(), Error> {
        self.playback(presentation_id, Play::Paused, Play::Started, |id| {
            ServerPdu::OnPlaybackRestarted {
                presentation_id: id,
            }
        })
    }

    /// Queue an On Playback Stopped message (3.2.5.2.3.4); the presentation must be playing or paused.
    ///
    /// # Errors
    /// As [`Self::playback_started`], and [`Error::Invalid`] when stopped.
    pub fn playback_stopped(&self, presentation_id: Guid) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.live_presentation(&presentation_id, true)?;
        if c.pres[p].play == Play::Stopped {
            return Err(Error::Invalid("the presentation is not playing"));
        }
        c.queue(ctl, ServerPdu::OnPlaybackStopped { presentation_id }, None)?;
        c.pres[p].play = Play::Stopped;
        Ok(())
    }

    /// Queue an On Playback Rate Changed message (3.2.5.2.3.5) in the form of the field table (the 4.1.3 dump
    /// has one more field, which is not sent).
    ///
    /// # Errors
    /// As [`Self::playback_started`], and [`Error::Invalid`] for a rate that is not finite.
    pub fn playback_rate_changed(&self, presentation_id: Guid, new_rate: f32) -> Result<(), Error> {
        if !new_rate.is_finite() {
            return Err(Error::Invalid("rate"));
        }
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        c.live_presentation(&presentation_id, true)?;
        c.queue(
            ctl,
            ServerPdu::OnPlaybackRateChanged {
                presentation_id,
                stream_id: None,
                new_rate,
            },
            None,
        )
    }

    fn playback(
        &self,
        presentation_id: Guid,
        from: Play,
        to: Play,
        make: impl FnOnce(Guid) -> ServerPdu,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.live_presentation(&presentation_id, true)?;
        if c.pres[p].play != from {
            return Err(Error::Invalid("playback state"));
        }
        c.queue(ctl, make(presentation_id), None)?;
        c.pres[p].play = to;
        Ok(())
    }

    /// Queue a Set Video Window message (3.2.5.2.5.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, or a busy driver.
    pub fn set_video_window(
        &self,
        presentation_id: Guid,
        video_window_id: u64,
        hwnd_parent: u64,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.live_presentation(&presentation_id, false)?;
        c.queue(
            ctl,
            ServerPdu::SetVideoWindow {
                presentation_id,
                video_window_id,
                hwnd_parent,
            },
            None,
        )?;
        c.pres[p].window_set = true;
        Ok(())
    }

    /// Queue an Update Geometry Information message (3.2.5.2.5.2): only after Set Video Window.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, no Set Video Window yet, or a busy driver.
    pub fn update_geometry(
        &self,
        presentation_id: Guid,
        geometry: GeometryInfo,
        visible: Vec<Rect>,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        let p = c.live_presentation(&presentation_id, false)?;
        if !c.pres[p].window_set {
            return Err(Error::Invalid("Set Video Window must come first"));
        }
        c.queue(
            ctl,
            ServerPdu::UpdateGeometryInfo {
                presentation_id,
                geometry,
                visible,
            },
            None,
        )
    }

    /// Queue an On Stream Volume message (3.2.5.2.6.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation, or a busy driver.
    pub fn stream_volume(
        &self,
        presentation_id: Guid,
        new_volume: u32,
        muted: bool,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        c.live_presentation(&presentation_id, false)?;
        c.queue(
            ctl,
            ServerPdu::OnStreamVolume {
                presentation_id,
                new_volume,
                muted: u32::from(muted),
            },
            None,
        )
    }

    /// Queue an On Channel Volume message (3.2.5.2.6.2).
    ///
    /// # Errors
    /// As [`Self::stream_volume`].
    pub fn channel_volume(
        &self,
        presentation_id: Guid,
        channel_volume: u32,
        changed_channel: u32,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let ctl = c.ready_control()?;
        c.live_presentation(&presentation_id, false)?;
        c.queue(
            ctl,
            ServerPdu::OnChannelVolume {
                presentation_id,
                channel_volume,
                changed_channel,
            },
            None,
        )
    }

    /// Queue a Set Allocator Properties message (3.2.5.2.4.1) on the stream's channel.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation or stream, a topology that is not ready, a stream channel
    /// that is not open, or a busy driver.
    pub fn set_allocator(
        &self,
        presentation_id: Guid,
        stream_id: u32,
        buffers: u32,
        buffer_size: u32,
        align: u32,
        prefix: u32,
    ) -> Result<(), Error> {
        self.stream_message(presentation_id, stream_id, |id, s| {
            ServerPdu::SetAllocator {
                presentation_id: id,
                stream_id: s,
                c_buffers: buffers,
                cb_buffer: buffer_size,
                cb_align: align,
                cb_prefix: prefix,
            }
        })
    }

    /// Queue a Notify Preroll message (3.2.5.2.4.2): the server is going to supply data before playback starts.
    ///
    /// # Errors
    /// As [`Self::set_allocator`].
    pub fn notify_preroll(&self, presentation_id: Guid, stream_id: u32) -> Result<(), Error> {
        self.stream_message(presentation_id, stream_id, |id, s| {
            ServerPdu::NotifyPreroll {
                presentation_id: id,
                stream_id: s,
            }
        })
    }

    /// Queue an On Flush message (3.2.5.2.4.4): the queued data of the stream is to be discarded. The samples
    /// the client had not played are not acknowledged, so the count of unacknowledged samples is reset.
    ///
    /// # Errors
    /// As [`Self::set_allocator`].
    pub fn flush(&self, presentation_id: Guid, stream_id: u32) -> Result<(), Error> {
        self.stream_message(presentation_id, stream_id, |id, s| ServerPdu::OnFlush {
            presentation_id: id,
            stream_id: s,
        })?;
        self.with_stream(presentation_id, stream_id, |s| s.unacked = 0)
    }

    /// Queue an On End Of Stream message (3.2.5.2.4.5): no more samples until playback starts again.
    ///
    /// # Errors
    /// As [`Self::set_allocator`].
    pub fn end_of_stream(&self, presentation_id: Guid, stream_id: u32) -> Result<(), Error> {
        self.stream_message(presentation_id, stream_id, |id, s| {
            ServerPdu::OnEndOfStream {
                presentation_id: id,
                stream_id: s,
            }
        })?;
        self.with_stream(presentation_id, stream_id, |s| s.ended = true)
    }

    /// Queue an On Sample message (3.2.5.2.4.3) on the stream's channel.
    ///
    /// # Errors
    /// As [`Self::set_allocator`], and [`Error::Invalid`] after On End Of Stream; [`Error::TooLong`] for a
    /// sample above [`VideoServerLimits::max_sample`] or beyond [`VideoServerLimits::max_unacked_samples`]
    /// samples the client has not acknowledged.
    pub fn on_sample(
        &self,
        presentation_id: Guid,
        stream_id: u32,
        sample: DataSample,
    ) -> Result<(), Error> {
        {
            let c = self.inner.try_borrow().map_err(|_| busy())?;
            if sample.data.len() > c.limits.max_sample {
                return Err(Error::TooLong("sample"));
            }
            let p = c.pres_index(&presentation_id)?;
            let s = c.pres[p]
                .streams
                .iter()
                .find(|s| s.id == stream_id)
                .ok_or(Error::Invalid("unknown stream"))?;
            if s.ended {
                return Err(Error::Invalid("the stream ended"));
            }
            if s.unacked >= c.limits.max_unacked_samples {
                return Err(Error::TooLong("unacknowledged samples"));
            }
        }
        self.stream_message(presentation_id, stream_id, |id, s| ServerPdu::OnSample {
            presentation_id: id,
            stream_id: s,
            sample,
        })?;
        self.with_stream(presentation_id, stream_id, |s| s.unacked += 1)
    }

    fn with_stream(
        &self,
        presentation_id: Guid,
        stream_id: u32,
        f: impl FnOnce(&mut StreamEntry),
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let p = c.pres_index(&presentation_id)?;
        if let Some(s) = c.pres[p].streams.iter_mut().find(|s| s.id == stream_id) {
            f(s);
        }
        Ok(())
    }

    fn stream_message(
        &self,
        presentation_id: Guid,
        stream_id: u32,
        make: impl FnOnce(Guid, u32) -> ServerPdu,
    ) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let p = c.live_presentation(&presentation_id, true)?;
        let chan = c.pres[p]
            .streams
            .iter()
            .find(|s| s.id == stream_id)
            .ok_or(Error::Invalid("unknown stream"))?
            .chan;
        if c.chans[chan].channel.is_none() || !c.chans[chan].ready {
            return Err(Error::Invalid("the stream channel is not ready"));
        }
        c.queue(chan, make(presentation_id, stream_id), None)
    }

    /// The version the client advertised on the control channel.
    #[must_use]
    pub fn client_version(&self) -> Option<u32> {
        let c = self.inner.try_borrow().ok()?;
        let ctl = c.control()?;
        c.chans[ctl]
            .client_caps
            .as_ref()?
            .iter()
            .find(|k| k.capability_type == capability::VERSION)
            .and_then(Capability::value)
    }

    /// The platform capability the client advertised on the control channel.
    #[must_use]
    pub fn client_platforms(&self) -> Option<u32> {
        let c = self.inner.try_borrow().ok()?;
        let ctl = c.control()?;
        c.chans[ctl]
            .client_caps
            .as_ref()?
            .iter()
            .find(|k| k.capability_type == capability::PLATFORM)
            .and_then(Capability::value)
    }

    /// Whether the presentation's topology is ready on the client.
    #[must_use]
    pub fn is_ready(&self, presentation_id: &Guid) -> bool {
        self.inner.try_borrow().is_ok_and(|c| {
            c.pres
                .iter()
                .any(|p| &p.id == presentation_id && p.topo == Topo::Ready)
        })
    }

    /// The ids of the presentations tracked.
    #[must_use]
    pub fn presentations(&self) -> Vec<Guid> {
        self.inner
            .try_borrow()
            .map(|c| c.pres.iter().map(|p| p.id).collect())
            .unwrap_or_default()
    }

    /// How many samples of a stream the client has not acknowledged.
    #[must_use]
    pub fn unacknowledged(&self, presentation_id: &Guid, stream_id: u32) -> Option<usize> {
        let c = self.inner.try_borrow().ok()?;
        Some(
            c.pres
                .iter()
                .find(|p| &p.id == presentation_id)?
                .streams
                .iter()
                .find(|s| s.id == stream_id)?
                .unacked,
        )
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.events.drain(..).collect())
            .unwrap_or_default()
    }
}

impl Default for VideoServer {
    fn default() -> Self {
        Self::new()
    }
}

fn new_chan(role: Role) -> Chan {
    Chan {
        role,
        channel: None,
        handler_made: false,
        rim_sent: false,
        ready: false,
        pending: Vec::new(),
        client_caps: None,
        out: VecDeque::new(),
        closing: false,
    }
}

impl Core {
    /// The control channel, open and with its setup messages sent.
    fn ready_control(&self) -> Result<usize, Error> {
        let ctl = self.control().ok_or(Error::Invalid("no control channel"))?;
        let c = &self.chans[ctl];
        if c.channel.is_none() || !c.ready {
            return Err(Error::Invalid("the control channel is not ready"));
        }
        Ok(ctl)
    }

    fn pres_index(&self, id: &Guid) -> Result<usize, Error> {
        self.pres
            .iter()
            .position(|p| &p.id == id)
            .ok_or(Error::Invalid("unknown presentation"))
    }

    /// A presentation that is not shutting down (3.2.5.2.2.8: the shutdown request is the last message), and,
    /// when `ready`, whose topology the client confirmed (3.2.5.2.2.5).
    fn live_presentation(&self, id: &Guid, ready: bool) -> Result<usize, Error> {
        let p = self.pres_index(id)?;
        if self.pres[p].shutting_down {
            return Err(Error::Invalid("the presentation is shutting down"));
        }
        if ready && self.pres[p].topo != Topo::Ready {
            return Err(Error::Invalid("the topology is not ready"));
        }
        Ok(p)
    }
}
