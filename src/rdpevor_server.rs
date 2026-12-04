//! Video optimized remoting, server side (MS-RDPEVOR 3.3): a sans-I/O driver that starts and stops a video
//! presentation, sends H.264 samples as packets and handles the client's notifications, as
//! [`DvcServerHandler`]s over [`crate::dvc_server::DvcServerManager`]. It is the counterpart of
//! [`crate::rdpevor::VideoClient`], for lab servers and test peers.
//!
//! The PDUs are those of [`crate::rdpevor`]. Two channels carry the protocol (2.1): the control channel
//! ([`crate::rdpevor::CONTROL_CHANNEL_NAME`]) for everything but video data, the data channel
//! ([`crate::rdpevor::DATA_CHANNEL_NAME`]) for the `TSMM_VIDEO_DATA` packets. Create both on the manager, with
//! [`VideoServer::control_handler`] and [`VideoServer::data_handler`].
//!
//! The crate encodes no video: the sample is the opaque octets of the format ([`crate::rdpevor::MF_VIDEO_FORMAT_H264`]
//! in RDP 8) and the caller supplies it.
//!
//! * [`VideoServer::start_presentation`] sends the `TSMM_PRESENTATION_REQUEST` with the start command and a
//!   presentation id unique in the session (3.3.3); no video data is sent until the client's
//!   `TSMM_PRESENTATION_RESPONSE` arrives ([`Event::Started`]); a client that finds an error in the request sends
//!   no response, and the server MUST NOT send data (3.3.3).
//! * [`VideoServer::send_sample`] splits a sample into packets ([`VideoServerLimits::max_packet`] octets of
//!   sample each) and queues them on the data channel; no acknowledgment comes back (3.3.5.1).
//! * [`VideoServer::stop_presentation`] sends the stop command with the id of the start (3.3.5.2); the request
//!   is the full 68 octets with the other fields zero, as in the 4.4 dump.
//! * Client notifications (2.2.1.4, 2.2.1.5): a Network Error asks for a keyframe ([`VideoServer::needs_keyframe`]
//!   until a keyframe sample goes out); a frame rate override caps the rate by the timestamps of the samples
//!   (a sample closer than the minimum interval to the previous one is skipped, 2.2.1.5), and the first sample
//!   after it carries `NEW_FRAMERATE` (2.2.1.6).
//!
//! A malformed message from the client ends the communication (3.1.5.1: the driver asks the manager to close the
//! channel); a valid one that does not fit the state is ignored. One presentation at a time, as on the client;
//! ids are never reused in the lifetime of the driver. Choices the text does not make are in
//! `docs/notes/rdpevor-server.md`; nothing was run against a live Windows client. Sample octets are never shown
//! by `Debug` or an event. The driver is single-threaded (`Rc`).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpevor::{
    COMMAND_START, COMMAND_STOP, DATA_FLAG_HAS_TIMESTAMPS, DATA_FLAG_KEYFRAME,
    DATA_FLAG_NEW_FRAMERATE, MF_VIDEO_FORMAT_H264, Message, Notification, PresentationRequest,
    VideoData,
};

/// `hnsTimestamp` and `hnsDuration` count 100-ns intervals (2.2.1.6): ten million to the second.
const HNS_PER_SECOND: u64 = 10_000_000;

/// Bounds for a [`VideoServer`]; the specification states none except the scaled size of 1920 by 1080.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoServerLimits {
    /// Most octets of sample in one packet.
    pub max_packet: usize,
    /// Largest sample accepted from the caller, in octets.
    pub max_sample: usize,
    /// Most messages queued on a channel.
    pub max_outgoing: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
}

impl Default for VideoServerLimits {
    fn default() -> Self {
        Self {
            max_packet: 8 * 1024,
            max_sample: 16 * 1024 * 1024,
            max_outgoing: 4096,
            max_events: 256,
        }
    }
}

/// The parameters of a presentation start (2.2.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartParams {
    /// `SourceWidth`: the width after scaling back to the original resolution.
    pub source_width: u32,
    /// `SourceHeight`.
    pub source_height: u32,
    /// `ScaledWidth`: the width of the video stream, at most 1920.
    pub scaled_width: u32,
    /// `ScaledHeight`: at most 1080.
    pub scaled_height: u32,
    /// `hnsTimestampOffset`: the server time at the start.
    pub hns_timestamp_offset: u64,
    /// `GeometryMappingId`: correlates the video with its geometry (MS-RDPEGT).
    pub geometry_mapping_id: u64,
    /// `VideoSubtypeId` in wire order; [`MF_VIDEO_FORMAT_H264`] in RDP 8.
    pub video_subtype_id: [u8; 16],
    /// `pExtraData`: for H.264 the sequence header, or SPS and PPS concatenated.
    pub extra_data: Vec<u8>,
    /// `FrameRate`: reserved, ignored by the client (the 4.1 dump carries a value).
    pub frame_rate: u8,
    /// `AverageBitrateKbps`: reserved, ignored by the client.
    pub average_bitrate_kbps: u16,
}

impl StartParams {
    /// Parameters for an H.264 presentation of `width` by `height`, scaled to the same size, with no extra
    /// data.
    #[must_use]
    pub fn h264(width: u32, height: u32) -> Self {
        Self {
            source_width: width,
            source_height: height,
            scaled_width: width,
            scaled_height: height,
            hns_timestamp_offset: 0,
            geometry_mapping_id: 0,
            video_subtype_id: MF_VIDEO_FORMAT_H264,
            extra_data: Vec::new(),
            frame_rate: 0,
            average_bitrate_kbps: 0,
        }
    }
}

/// What [`VideoServer::send_sample`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// The sample went out as packets, with this `SampleNumber`.
    Sent(u32),
    /// The sample was skipped because the client's frame rate override would be exceeded; it consumed no
    /// `SampleNumber`.
    Skipped,
}

/// Something the driver saw. No variant carries a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The client's response arrived: the presentation streams.
    Started(u8),
    /// A presentation stopped (the server's stop, or the control channel closed).
    Stopped(u8),
    /// A Network Error notification: the server is to send a keyframe (2.2.1.4).
    NetworkError(u8),
    /// A frame rate override: `Some(n)` caps the rate at `n` frames a second, `None` lifts the cap (2.2.1.5).
    FrameRate(Option<u32>),
    /// A valid message that does not fit the state was ignored (3.1.5.1).
    Ignored(&'static str),
    /// A malformed message arrived; the channel is to be closed (3.1.5.1).
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    /// The start request went out; the response is awaited.
    Starting(u8),
    Streaming(u8),
}

#[allow(clippy::struct_excessive_bools)]
struct Core {
    limits: VideoServerLimits,
    state: State,
    used: [bool; 256],
    control: Option<u32>,
    data: Option<u32>,
    control_made: bool,
    data_made: bool,
    failed: bool,
    sample_number: u32,
    /// The frame rate cap in frames a second, and the timestamp of the last sample sent under it.
    cap: Option<u32>,
    last_timestamp: Option<u64>,
    new_framerate: bool,
    keyframe_wanted: bool,
    control_out: VecDeque<Vec<u8>>,
    data_out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
}

impl Core {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn id(&self) -> Option<u8> {
        match self.state {
            State::Idle => None,
            State::Starting(i) | State::Streaming(i) => Some(i),
        }
    }

    fn end(&mut self) {
        if let Some(id) = self.id() {
            self.event(Event::Stopped(id));
        }
        self.state = State::Idle;
        self.cap = None;
        self.last_timestamp = None;
        self.new_framerate = false;
        self.keyframe_wanted = false;
    }

    fn control_message(&mut self, data: &[u8]) {
        if self.failed {
            return;
        }
        let msg = match Message::decode(data) {
            Ok(m) => m,
            Err(Error::Unsupported(_)) => {
                self.event(Event::Ignored("packet type"));
                return;
            }
            Err(_) => {
                self.failed = true;
                self.event(Event::Malformed);
                return;
            }
        };
        match msg {
            Message::PresentationResponse(r) => match self.state {
                State::Starting(id) if id == r.presentation_id => {
                    self.state = State::Streaming(id);
                    self.event(Event::Started(id));
                }
                _ => self.event(Event::Ignored("a response with no matching start")),
            },
            Message::ClientNotification(n) => {
                if self.id() != Some(n.presentation_id) {
                    self.event(Event::Ignored("a notification for no active presentation"));
                    return;
                }
                match n.notification {
                    Notification::NetworkError => {
                        self.keyframe_wanted = true;
                        self.event(Event::NetworkError(n.presentation_id));
                    }
                    Notification::FrameRateOverride(f) => {
                        let cap = (f.flags == crate::rdpevor::FRAMERATE_OVERRIDE)
                            .then_some(f.desired_frame_rate);
                        self.cap = cap;
                        self.new_framerate = true;
                        self.event(Event::FrameRate(cap));
                    }
                    Notification::Other { .. } => {
                        self.event(Event::Ignored("a notification type that is not listed"));
                    }
                }
            }
            _ => self.event(Event::Ignored(
                "a message the client does not send on the control channel",
            )),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Control,
    Data,
}

struct Handler {
    inner: Rc<RefCell<Core>>,
    role: Role,
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            match self.role {
                Role::Control => {
                    c.control = Some(channel_id);
                    c.failed = false;
                }
                Role::Data => c.data = Some(channel_id),
            }
        }
        Vec::new()
    }

    fn rejected(&mut self, _channel_id: u32, _status: Option<i32>) {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            match self.role {
                Role::Control => c.control_made = false,
                Role::Data => c.data_made = false,
            }
        }
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            match self.role {
                Role::Control => c.control_message(data),
                Role::Data => c.event(Event::Ignored(
                    "the client sends nothing on the data channel",
                )),
            }
        }
        Vec::new()
    }

    fn close(&mut self, _channel_id: u32) {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            match self.role {
                Role::Control => {
                    c.control = None;
                    c.control_made = false;
                    c.control_out.clear();
                    c.failed = false;
                    c.end();
                }
                Role::Data => {
                    c.data = None;
                    c.data_made = false;
                    c.data_out.clear();
                }
            }
        }
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| match self.role {
                Role::Control => c.control_out.drain(..).collect(),
                Role::Data => c.data_out.drain(..).collect(),
            })
            .unwrap_or_default()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.role == Role::Control && self.inner.try_borrow().is_ok_and(|c| c.failed)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

/// The video optimized remoting server: the two handlers and the requests.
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
                .field("state", &c.state)
                .field("sample_number", &c.sample_number)
                .finish_non_exhaustive(),
            Err(_) => f.write_str("VideoServer { busy }"),
        }
    }
}

impl Default for VideoServer {
    fn default() -> Self {
        Self::new()
    }
}

fn busy() -> Error {
    Error::Invalid("driver busy")
}

impl VideoServer {
    /// A server with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(VideoServerLimits::default())
    }

    /// A server with explicit limits.
    #[must_use]
    pub fn with_limits(limits: VideoServerLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Core {
                limits,
                state: State::Idle,
                used: [false; 256],
                control: None,
                data: None,
                control_made: false,
                data_made: false,
                failed: false,
                sample_number: 0,
                cap: None,
                last_timestamp: None,
                new_framerate: false,
                keyframe_wanted: false,
                control_out: VecDeque::new(),
                data_out: VecDeque::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler for the control channel, [`crate::rdpevor::CONTROL_CHANNEL_NAME`].
    ///
    /// # Errors
    /// [`Error::Invalid`] while a handler for it exists, or when the driver is busy.
    pub fn control_handler(&self) -> Result<Box<dyn DvcServerHandler>, Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        if c.control_made || c.control.is_some() {
            return Err(Error::Invalid("the control channel already exists"));
        }
        c.control_made = true;
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Control,
        }))
    }

    /// The handler for the data channel, [`crate::rdpevor::DATA_CHANNEL_NAME`].
    ///
    /// # Errors
    /// [`Error::Invalid`] while a handler for it exists, or when the driver is busy.
    pub fn data_handler(&self) -> Result<Box<dyn DvcServerHandler>, Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        if c.data_made || c.data.is_some() {
            return Err(Error::Invalid("the data channel already exists"));
        }
        c.data_made = true;
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Data,
        }))
    }

    /// Start a presentation (3.3.3) with the lowest id never used: the id is unique in the session (2.2.1.2).
    /// Returns it; the control channel is open and no presentation is active.
    ///
    /// # Errors
    /// See [`Self::start_presentation_with_id`], and [`Error::Invalid`] when all 256 ids were used.
    pub fn start_presentation(&self, params: StartParams) -> Result<u8, Error> {
        let id = {
            let c = self.inner.try_borrow().map_err(|_| busy())?;
            (0..=255u8)
                .find(|i| !c.used[usize::from(*i)])
                .ok_or(Error::Invalid("presentation ids exhausted"))?
        };
        self.start_presentation_with_id(id, params)?;
        Ok(id)
    }

    /// Start a presentation with a chosen id, which must not have been used before.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the control channel is not open, a presentation is active, the id was used, the
    /// scaled size is zero or above 1920 by 1080 (2.2.1.2), a source size is zero, or the driver is busy;
    /// [`Error::TooLong`] for extra data beyond [`crate::rdpevor::MAX_EXTRA`] or a full queue.
    pub fn start_presentation_with_id(&self, id: u8, params: StartParams) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        if c.control.is_none() || c.failed {
            return Err(Error::Invalid("control channel not open"));
        }
        if c.state != State::Idle {
            return Err(Error::Invalid("a presentation is active"));
        }
        if c.used[usize::from(id)] {
            return Err(Error::Invalid("presentation id already used"));
        }
        if params.scaled_width == 0
            || params.scaled_height == 0
            || params.scaled_width > 1920
            || params.scaled_height > 1080
            || params.source_width == 0
            || params.source_height == 0
        {
            return Err(Error::Invalid("video size"));
        }
        if c.control_out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let bytes = Message::PresentationRequest(PresentationRequest {
            presentation_id: id,
            version: 1,
            command: COMMAND_START,
            frame_rate: params.frame_rate,
            average_bitrate_kbps: params.average_bitrate_kbps,
            reserved: 0,
            source_width: params.source_width,
            source_height: params.source_height,
            scaled_width: params.scaled_width,
            scaled_height: params.scaled_height,
            hns_timestamp_offset: params.hns_timestamp_offset,
            geometry_mapping_id: params.geometry_mapping_id,
            video_subtype_id: params.video_subtype_id,
            extra_data: params.extra_data,
        })
        .encode()?;
        c.used[usize::from(id)] = true;
        c.state = State::Starting(id);
        c.sample_number = 0;
        c.cap = None;
        c.last_timestamp = None;
        c.new_framerate = false;
        c.keyframe_wanted = false;
        c.control_out.push_back(bytes);
        Ok(())
    }

    /// Stop the presentation (3.3.5.2): the request carries the id of the start. Allowed while the response is
    /// still awaited.
    ///
    /// # Errors
    /// [`Error::Invalid`] when no presentation is active, the control channel is not open, or the driver is
    /// busy; [`Error::TooLong`] when the queue is full.
    pub fn stop_presentation(&self) -> Result<(), Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let id = c.id().ok_or(Error::Invalid("no active presentation"))?;
        if c.control.is_none() {
            return Err(Error::Invalid("control channel not open"));
        }
        if c.control_out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        // 4.4: only the header, PresentationId, Version and Command are valid; the rest is zero.
        let bytes = Message::PresentationRequest(PresentationRequest {
            presentation_id: id,
            version: 1,
            command: COMMAND_STOP,
            frame_rate: 0,
            average_bitrate_kbps: 0,
            reserved: 0,
            source_width: 0,
            source_height: 0,
            scaled_width: 0,
            scaled_height: 0,
            hns_timestamp_offset: 0,
            geometry_mapping_id: 0,
            video_subtype_id: [0; 16],
            extra_data: Vec::new(),
        })
        .encode()?;
        c.control_out.push_back(bytes);
        c.end();
        Ok(())
    }

    /// Send one sample on the data channel as packets (2.2.1.6). `timestamp` is `hnsTimestamp`, in 100-ns
    /// intervals since the presentation started, and sets `HAS_TIMESTAMPS`; `duration` is `hnsDuration`. With a
    /// frame rate cap from the client, a sample with a timestamp less than the minimum frame interval after the
    /// previous one is skipped ([`Sent::Skipped`], 2.2.1.5), and the first sample sent after a new override
    /// carries `NEW_FRAMERATE`. A keyframe sample answers a Network Error notification.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the presentation is streaming (its response arrived) and the data channel is
    /// open, for an empty sample, or a busy driver; [`Error::TooLong`] for a sample above
    /// [`VideoServerLimits::max_sample`], one needing more than 65,535 packets, or a full queue (nothing is
    /// queued then).
    pub fn send_sample(
        &self,
        sample: &[u8],
        timestamp: Option<u64>,
        duration: u64,
        keyframe: bool,
    ) -> Result<Sent, Error> {
        let mut c = self.inner.try_borrow_mut().map_err(|_| busy())?;
        let State::Streaming(id) = c.state else {
            return Err(Error::Invalid("the presentation is not streaming"));
        };
        if c.data.is_none() {
            return Err(Error::Invalid("data channel not open"));
        }
        if sample.is_empty() {
            return Err(Error::Invalid("empty sample"));
        }
        if sample.len() > c.limits.max_sample {
            return Err(Error::TooLong("sample"));
        }
        let per = c.limits.max_packet.max(1);
        let count = sample.len().div_ceil(per);
        let packets = u16::try_from(count).map_err(|_| Error::TooLong("packets"))?;
        if c.data_out.len() + count > c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        if let (Some(fps), Some(ts), Some(last)) = (c.cap, timestamp, c.last_timestamp) {
            // The interval between any two frames is not below the minimum interval (2.2.1.5).
            let min = HNS_PER_SECOND / u64::from(fps.max(1));
            if ts < last.saturating_add(min) {
                return Ok(Sent::Skipped);
            }
        }
        let number = c.sample_number.wrapping_add(1);
        let mut flags = 0;
        if timestamp.is_some() {
            flags |= DATA_FLAG_HAS_TIMESTAMPS;
        }
        if keyframe {
            flags |= DATA_FLAG_KEYFRAME;
        }
        if core::mem::take(&mut c.new_framerate) {
            flags |= DATA_FLAG_NEW_FRAMERATE;
        }
        let mut built = Vec::with_capacity(count);
        for (i, chunk) in sample.chunks(per).enumerate() {
            let index = u16::try_from(i + 1).map_err(|_| Error::TooLong("packets"))?;
            built.push(
                Message::VideoData(VideoData {
                    presentation_id: id,
                    version: 1,
                    flags,
                    reserved: 0,
                    hns_timestamp: timestamp.unwrap_or(0),
                    hns_duration: duration,
                    current_packet_index: index,
                    packets_in_sample: packets,
                    sample_number: number,
                    sample: chunk.to_vec(),
                })
                .encode()?,
            );
        }
        c.sample_number = number;
        if timestamp.is_some() {
            c.last_timestamp = timestamp;
        }
        if keyframe {
            c.keyframe_wanted = false;
        }
        c.data_out.extend(built);
        Ok(Sent::Sent(number))
    }

    /// The id of the active presentation, started or awaiting its response.
    #[must_use]
    pub fn active_presentation(&self) -> Option<u8> {
        self.inner.try_borrow().ok()?.id()
    }

    /// Whether the client's response arrived and video may be sent.
    #[must_use]
    pub fn is_streaming(&self) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|c| matches!(c.state, State::Streaming(_)))
    }

    /// Whether a Network Error notification asked for a keyframe that was not sent yet.
    #[must_use]
    pub fn needs_keyframe(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|c| c.keyframe_wanted)
    }

    /// The frame rate cap the client asked for, in frames a second.
    #[must_use]
    pub fn frame_rate_cap(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.cap
    }

    /// The `SampleNumber` of the last sample sent in this presentation (zero before the first).
    #[must_use]
    pub fn last_sample_number(&self) -> u32 {
        self.inner.try_borrow().map_or(0, |c| c.sample_number)
    }

    /// Whether a malformed message ended the communication.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|c| c.failed)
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
