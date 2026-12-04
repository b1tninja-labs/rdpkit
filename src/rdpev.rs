//! Video redirection (MS-RDPEV, the `TSMF` dynamic channel): the PDUs of the control and stream
//! channels, and a sans-I/O client driver over [`crate::dvc_manager`].
//!
//! Layouts: 2.2.1 (`SHARED_MSG_HEADER`), 2.2.3 (interface manipulation exchange capabilities),
//! 2.2.4 (client notifications), 2.2.5 (the server data interface: channel setup, presentation,
//! playback state, data streaming, geometry and volume messages), 2.2.6 (`TSMM_CAPABILITIES`),
//! 2.2.7 (`TS_AM_MEDIA_TYPE`), 2.2.8 (`TS_MM_DATA_SAMPLE`), 2.2.11 (`GEOMETRY_INFO`) and 2.2.13
//! (`TS_RECT`), with the interface query and release of MS-RDPEXPS 2.2.2. The dumps of section 4
//! are the test vectors.
//!
//! All integers are little-endian; a GUID is kept as its 16 wire octets ([`Guid`]). A response
//! carries no `FunctionId` (2.2.1), so a response can only be decoded when the request it answers
//! is known ([`ResponseTo`]). A decoder reads the message exactly: octets after the last field are
//! an error, because every variable field is last or length-counted.
//!
//! Media is opaque: a format block ([`MediaType::format`]) and a sample ([`DataSample::data`]) are
//! octets handed to a caller-supplied [`VideoBackend`]; the crate decodes no codec.
//!
//! # The driver
//!
//! [`VideoClient`] serves the channel the server opens under [`CHANNEL_NAME`]. The server opens
//! one control channel and one channel per stream, all under that name; one handler serves them
//! all, keyed by the channel id, and each channel is told its presentation and stream by Set
//! Channel Parameters (1.3.3.1). Replies the specification requires immediately are returned from
//! the handler; messages the driver must send later (a playback acknowledgment for a sample the
//! backend played afterwards, a client event) wait in [`VideoClient::take_outgoing`] with the
//! channel id to send them on. A [`DvcHandler`] cannot return an error, so failures are an
//! [`Event`]. Every size is bounded by [`VideoLimits`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// Name of the dynamic channel (2.1), without its NUL.
pub const CHANNEL_NAME: &[u8] = b"TSMF";

/// A GUID as its 16 wire octets.
pub type Guid = [u8; 16];

/// Largest `pbFormat` this module encodes or decodes (chosen; the specification states none).
pub const MAX_FORMAT: usize = 64 * 1024;
/// Largest sample payload this module encodes or decodes (chosen).
pub const MAX_SAMPLE_DATA: usize = 16 * 1024 * 1024;
/// Most capabilities in one exchange (chosen).
pub const MAX_CAPABILITIES: usize = 64;
/// Largest `cbCapabilityLength` (chosen).
pub const MAX_CAPABILITY_DATA: usize = 4096;
/// Most visible rectangles in one geometry update (chosen).
pub const MAX_RECTS: usize = 4096;
/// Largest `pBlob` of a client event (chosen).
pub const MAX_BLOB: usize = 64 * 1024;

/// `InterfaceValue` of the exchange capabilities interface (2.2.3).
pub const INTERFACE_EXCHANGE_CAPABILITIES: u32 = 2;
/// `InterfaceValue` of the client notifications interface (2.2.4.1, 2.2.4.2).
pub const INTERFACE_CLIENT_NOTIFICATIONS: u32 = 1;
/// `RIM_CAPABILITY_VERSION_01` (2.2.3.1).
pub const RIM_CAPABILITY_VERSION_01: u32 = 1;
/// The `S_OK` result.
pub const S_OK: u32 = 0;
/// The `E_FAIL` result (MS-ERREF 2.1.1).
pub const E_FAIL: u32 = 0x8000_4005;

/// `FunctionId` values (2.2.1).
pub mod function {
    /// `RIMCALL_RELEASE`.
    pub const RIMCALL_RELEASE: u32 = 0x01;
    /// `RIMCALL_QUERYINTERFACE`.
    pub const RIMCALL_QUERYINTERFACE: u32 = 0x02;
    /// `RIM_EXCHANGE_CAPABILITY_REQUEST` (interface 2).
    pub const RIM_EXCHANGE_CAPABILITY_REQUEST: u32 = 0x100;
    /// `PLAYBACK_ACK` (client notifications interface).
    pub const PLAYBACK_ACK: u32 = 0x100;
    /// `CLIENT_EVENT_NOTIFICATION` (client notifications interface).
    pub const CLIENT_EVENT_NOTIFICATION: u32 = 0x101;
    /// `EXCHANGE_CAPABILITIES_REQ`.
    pub const EXCHANGE_CAPABILITIES_REQ: u32 = 0x100;
    /// `SET_CHANNEL_PARAMS`.
    pub const SET_CHANNEL_PARAMS: u32 = 0x101;
    /// `ADD_STREAM`.
    pub const ADD_STREAM: u32 = 0x102;
    /// `ON_SAMPLE`.
    pub const ON_SAMPLE: u32 = 0x103;
    /// `SET_VIDEO_WINDOW`.
    pub const SET_VIDEO_WINDOW: u32 = 0x104;
    /// `ON_NEW_PRESENTATION`.
    pub const ON_NEW_PRESENTATION: u32 = 0x105;
    /// `SHUTDOWN_PRESENTATION_REQ`.
    pub const SHUTDOWN_PRESENTATION_REQ: u32 = 0x106;
    /// `SET_TOPOLOGY_REQ`.
    pub const SET_TOPOLOGY_REQ: u32 = 0x107;
    /// `CHECK_FORMAT_SUPPORT_REQ`.
    pub const CHECK_FORMAT_SUPPORT_REQ: u32 = 0x108;
    /// `ON_PLAYBACK_STARTED`.
    pub const ON_PLAYBACK_STARTED: u32 = 0x109;
    /// `ON_PLAYBACK_PAUSED`.
    pub const ON_PLAYBACK_PAUSED: u32 = 0x10A;
    /// `ON_PLAYBACK_STOPPED`.
    pub const ON_PLAYBACK_STOPPED: u32 = 0x10B;
    /// `ON_PLAYBACK_RESTARTED`.
    pub const ON_PLAYBACK_RESTARTED: u32 = 0x10C;
    /// `ON_PLAYBACK_RATE_CHANGED`.
    pub const ON_PLAYBACK_RATE_CHANGED: u32 = 0x10D;
    /// `ON_FLUSH`.
    pub const ON_FLUSH: u32 = 0x10E;
    /// `ON_STREAM_VOLUME`.
    pub const ON_STREAM_VOLUME: u32 = 0x10F;
    /// `ON_CHANNEL_VOLUME`.
    pub const ON_CHANNEL_VOLUME: u32 = 0x110;
    /// `ON_END_OF_STREAM`.
    pub const ON_END_OF_STREAM: u32 = 0x111;
    /// `SET_ALLOCATOR`.
    pub const SET_ALLOCATOR: u32 = 0x112;
    /// `NOTIFY_PREROLL`.
    pub const NOTIFY_PREROLL: u32 = 0x113;
    /// `UPDATE_GEOMETRY_INFO`.
    pub const UPDATE_GEOMETRY_INFO: u32 = 0x114;
    /// `REMOVE_STREAM`.
    pub const REMOVE_STREAM: u32 = 0x115;
    /// `SET_SOURCE_VIDEO_RECT`.
    pub const SET_SOURCE_VIDEO_RECT: u32 = 0x116;
}

/// `CapabilityType` of a `TSMM_CAPABILITIES` (2.2.6).
pub mod capability {
    /// Protocol version (data: 2 for the current version).
    pub const VERSION: u32 = 1;
    /// Supported platforms (data: a union of the `PLATFORM_*` values).
    pub const PLATFORM: u32 = 2;
    /// Audio support (data: `AUDIO_SUPPORTED` or `AUDIO_NO_DEVICE`).
    pub const AUDIO: u32 = 3;
    /// One-way network latency in milliseconds.
    pub const LATENCY: u32 = 4;
    /// `MMREDIR_CAPABILITY_PLATFORM_MF` (2.2.10).
    pub const PLATFORM_MF: u32 = 1;
    /// `MMREDIR_CAPABILITY_PLATFORM_DSHOW` (2.2.10).
    pub const PLATFORM_DSHOW: u32 = 2;
    /// `MMREDIR_CAPABILITY_PLATFORM_OTHER` (2.2.10).
    pub const PLATFORM_OTHER: u32 = 4;
    /// `MMREDIR_CAPABILITY_AUDIO_SUPPORTED` (2.2.15).
    pub const AUDIO_SUPPORTED: u32 = 1;
    /// `MMREDIR_CAPABILITY_AUDIO_NO_DEVICE` (2.2.15).
    pub const AUDIO_NO_DEVICE: u32 = 2;
}

/// `TSMM_PLATFORM_COOKIE_*` (2.2.9).
pub mod platform_cookie {
    /// Undefined.
    pub const UNDEFINED: u32 = 0;
    /// The Media Foundation platform.
    pub const MF: u32 = 1;
    /// The `DirectShow` platform.
    pub const DSHOW: u32 = 2;
}

/// `TSMM_CLIENT_EVENT_*` (2.2.14).
pub mod client_event {
    /// An end-of-stream marker was reached in the sample queue.
    pub const END_OF_STREAM: u32 = 0x64;
    /// A stop was processed.
    pub const STOP_COMPLETED: u32 = 0xC8;
    /// A start was processed.
    pub const START_COMPLETED: u32 = 0xC9;
    /// The display settings changed or the video window moved to another monitor.
    pub const MONITOR_CHANGED: u32 = 0x12C;
}

/// `TS_WNDFLAG_*` (2.2.12).
pub mod window_flag {
    /// Show the video window.
    pub const NEW: u32 = 0x1;
    /// Hide the video window.
    pub const DELETED: u32 = 0x2;
    /// The visible region changed.
    pub const VISRGN: u32 = 0x1000;
}

/// `TSMM_SAMPLE_EXT_*` bits of `SampleExtensions` (2.2.8).
pub mod sample_ext {
    /// The sample is a key frame.
    pub const CLEANPOINT: u32 = 1 << 0;
    /// The first sample after a gap.
    pub const DISCONTINUITY: u32 = 1 << 1;
    /// An interlaced frame.
    pub const INTERLACED: u32 = 1 << 2;
    /// The bottom field first.
    pub const BOTTOM_FIELD_FIRST: u32 = 1 << 3;
    /// Repeat the first field.
    pub const REPEAT_FIELD_FIRST: u32 = 1 << 4;
    /// A single field.
    pub const SINGLE_FIELD: u32 = 1 << 5;
    /// Derived from the top field.
    pub const DERIVED_FROM_TOP_FIELD: u32 = 1 << 6;
    /// No time stamp.
    pub const HAS_NO_TIMESTAMPS: u32 = 1 << 7;
    /// A time stamp relative to the presentation start.
    pub const RELATIVE_TIMESTAMPS: u32 = 1 << 8;
    /// An absolute time stamp.
    pub const ABSOLUTE_TIMESTAMPS: u32 = 1 << 9;
}

/// The `Mask` bits of the `InterfaceId` (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    /// `STREAM_ID_NONE` (0): the exchange capabilities interface only.
    None,
    /// `STREAM_ID_PROXY` (0x40000000): a request.
    Proxy,
    /// `STREAM_ID_STUB` (0x80000000): a response.
    Stub,
}

impl Mask {
    fn bits(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Proxy => 0x4000_0000,
            Self::Stub => 0x8000_0000,
        }
    }
}

/// A `TSMM_CAPABILITIES` (2.2.6): a type and its data, uninterpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// `CapabilityType`.
    pub capability_type: u32,
    /// `pCapabilityData`: four octets in the Windows 7 form, eight in later ones (6 footnote 4).
    pub data: Vec<u8>,
}

impl Capability {
    /// A capability with a four-octet value.
    #[must_use]
    pub fn new(capability_type: u32, value: u32) -> Self {
        Self {
            capability_type,
            data: value.to_le_bytes().to_vec(),
        }
    }

    /// The value as a number, when the data is four or eight octets (the low four are returned
    /// for eight).
    #[must_use]
    pub fn value(&self) -> Option<u32> {
        match self.data.len() {
            4 | 8 => Some(u32::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ])),
            _ => None,
        }
    }
}

/// A `TS_AM_MEDIA_TYPE` (2.2.7); the values are the server's platform's and are not generated
/// or interpreted here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    /// `MajorType`.
    pub major_type: Guid,
    /// `SubType`.
    pub sub_type: Guid,
    /// `bFixedSizeSamples`.
    pub fixed_size_samples: u32,
    /// `bTemporalCompression`.
    pub temporal_compression: u32,
    /// `SampleSize`.
    pub sample_size: u32,
    /// `FormatType`.
    pub format_type: Guid,
    /// `pbFormat`.
    pub format: Vec<u8>,
}

/// A `TS_MM_DATA_SAMPLE` (2.2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSample {
    /// `SampleStartTime`, 100 ns units.
    pub start_time: i64,
    /// `SampleEndTime`, 100 ns units.
    pub end_time: i64,
    /// `ThrottleDuration`.
    pub throttle_duration: u64,
    /// `SampleFlags` (reserved).
    pub sample_flags: u32,
    /// `SampleExtensions`: the [`sample_ext`] bits.
    pub sample_extensions: u32,
    /// `pData`, in the stream's format.
    pub data: Vec<u8>,
}

/// A `GEOMETRY_INFO` (2.2.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeometryInfo {
    /// `VideoWindowId`.
    pub video_window_id: u64,
    /// `VideoWindowState`: [`window_flag`] bits.
    pub video_window_state: u32,
    /// `Width`.
    pub width: u32,
    /// `Height`.
    pub height: u32,
    /// `Left`, screen coordinates.
    pub left: u32,
    /// `Top`, screen coordinates.
    pub top: u32,
    /// `Reserved`.
    pub reserved: u64,
    /// `ClientLeft`.
    pub client_left: u32,
    /// `ClientTop`.
    pub client_top: u32,
    /// The optional `Padding`; its presence is told by `numGeometryInfo` (44 or 48).
    pub padding: Option<u32>,
}

/// A `TS_RECT` (2.2.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// `Top`.
    pub top: u32,
    /// `Left`.
    pub left: u32,
    /// `Bottom`.
    pub bottom: u32,
    /// `Right`.
    pub right: u32,
}

/// The server-to-client messages.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerPdu {
    /// RIM Exchange Capabilities Request (2.2.3.1), interface 2, mask none.
    RimExchangeCapabilityRequest {
        /// `CapabilityValue`.
        capability_value: u32,
    },
    /// Interface Query Request (MS-RDPEXPS 2.2.2.1.1), on any interface.
    QueryInterface {
        /// `NewInterfaceGUID`.
        interface_guid: Guid,
    },
    /// Interface Release (MS-RDPEXPS 2.2.2.2): the header's interface is released.
    ReleaseInterface,
    /// Exchange Capabilities Request (2.2.5.1.2).
    ExchangeCapabilitiesReq {
        /// The server's capabilities.
        capabilities: Vec<Capability>,
    },
    /// Set Channel Parameters (2.2.5.1.1).
    SetChannelParams {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`; zero is the control channel.
        stream_id: u32,
    },
    /// New Presentation (2.2.5.2.1).
    NewPresentation {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `PlatformCookie`.
        platform_cookie: u32,
    },
    /// Check Format Support Request (2.2.5.2.2).
    CheckFormatSupportReq {
        /// `PlatformCookie`.
        platform_cookie: u32,
        /// `NoRolloverFlags`.
        no_rollover_flags: u32,
        /// The format to check.
        media_type: MediaType,
    },
    /// Add Stream (2.2.5.2.4).
    AddStream {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
        /// The stream's format.
        media_type: MediaType,
    },
    /// Set Topology Request (2.2.5.2.5).
    SetTopologyReq {
        /// `PresentationId`.
        presentation_id: Guid,
    },
    /// Remove Stream (2.2.5.2.7).
    RemoveStream {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
    },
    /// Shut Down Presentation Request (2.2.5.2.8).
    ShutdownPresentationReq {
        /// `PresentationId`.
        presentation_id: Guid,
    },
    /// Set Source Video Rectangle (2.2.5.2.10), in normalized coordinates.
    SetSourceVideoRect {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `Left`.
        left: f32,
        /// `Top`.
        top: f32,
        /// `Right`.
        right: f32,
        /// `Bottom`.
        bottom: f32,
    },
    /// On Playback Started (2.2.5.3.1).
    OnPlaybackStarted {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `PlaybackStartOffset`.
        playback_start_offset: u64,
        /// `IsSeek`.
        is_seek: u32,
    },
    /// On Playback Paused (2.2.5.3.2).
    OnPlaybackPaused {
        /// `PresentationId`.
        presentation_id: Guid,
    },
    /// On Playback Restarted (2.2.5.3.3).
    OnPlaybackRestarted {
        /// `PresentationId`.
        presentation_id: Guid,
    },
    /// On Playback Stopped (2.2.5.3.4).
    OnPlaybackStopped {
        /// `PresentationId`.
        presentation_id: Guid,
    },
    /// On Playback Rate Changed (2.2.5.3.5). The table has only `NewRate` after the presentation
    /// id; the 4.1.3 dump carries a four-octet field before it (a stream id), so the decoder
    /// takes either by length.
    OnPlaybackRateChanged {
        /// `PresentationId`.
        presentation_id: Guid,
        /// The extra field of the 4.1.3 dump, when present.
        stream_id: Option<u32>,
        /// `NewRate`.
        new_rate: f32,
    },
    /// Set Allocator Properties (2.2.5.4.1).
    SetAllocator {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
        /// `cBuffers`.
        c_buffers: u32,
        /// `cbBuffer`.
        cb_buffer: u32,
        /// `cbAlign`.
        cb_align: u32,
        /// `cbPrefix`.
        cb_prefix: u32,
    },
    /// Notify Preroll (2.2.5.4.2).
    NotifyPreroll {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
    },
    /// On Sample (2.2.5.4.3).
    OnSample {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
        /// The sample.
        sample: DataSample,
    },
    /// On Flush (2.2.5.4.4).
    OnFlush {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
    },
    /// On End of Stream (2.2.5.4.5).
    OnEndOfStream {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
    },
    /// Set Video Window (2.2.5.5.1).
    SetVideoWindow {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `VideoWindowId`.
        video_window_id: u64,
        /// `HwndParent`.
        hwnd_parent: u64,
    },
    /// Update Geometry Information (2.2.5.5.2).
    UpdateGeometryInfo {
        /// `PresentationId`.
        presentation_id: Guid,
        /// The window geometry.
        geometry: GeometryInfo,
        /// The visible region as rectangles, client coordinates.
        visible: Vec<Rect>,
    },
    /// On Stream Volume (2.2.5.6.1).
    OnStreamVolume {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `NewVolume`.
        new_volume: u32,
        /// `bMuted`.
        muted: u32,
    },
    /// On Channel Volume (2.2.5.6.2).
    OnChannelVolume {
        /// `PresentationId`.
        presentation_id: Guid,
        /// `ChannelVolume`.
        channel_volume: u32,
        /// `ChangedChannel`.
        changed_channel: u32,
    },
}

/// A server-to-client message with its header.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerMessage {
    /// `InterfaceValue`: 0 for the server data interface, 2 for the exchange capabilities
    /// interface; any value for a query or release.
    pub interface_value: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// The message.
    pub pdu: ServerPdu,
}

/// The client-to-server messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientPdu {
    /// RIM Exchange Capabilities Response (2.2.3.2): mask none, no function id.
    RimExchangeCapabilityResponse {
        /// `CapabilityValue`.
        capability_value: u32,
        /// `Result`.
        result: u32,
    },
    /// Query Interface Response (MS-RDPEXPS 2.2.2.1.2); `None` is the failure form (the
    /// interface is not supported).
    QueryInterfaceResponse {
        /// `NewInterfaceId`.
        new_interface_id: Option<u32>,
    },
    /// Exchange Capabilities Response (2.2.5.1.3).
    ExchangeCapabilitiesResponse {
        /// The client's capabilities.
        capabilities: Vec<Capability>,
        /// `Result`.
        result: u32,
    },
    /// Check Format Support Response (2.2.5.2.3).
    CheckFormatSupportResponse {
        /// `FormatSupported`: 1 or 0.
        format_supported: u32,
        /// `PlatformCookie`: only meaningful when supported.
        platform_cookie: u32,
        /// `Result`.
        result: u32,
    },
    /// Set Topology Response (2.2.5.2.6).
    SetTopologyResponse {
        /// `TopologyReady`: 1 or 0.
        topology_ready: u32,
        /// `Result`.
        result: u32,
    },
    /// Shut Down Presentation Response (2.2.5.2.9).
    ShutdownPresentationResponse {
        /// `Results`.
        result: u32,
    },
    /// Playback Acknowledgment (2.2.4.1), interface 1.
    PlaybackAck {
        /// `StreamId`.
        stream_id: u32,
        /// `DataDuration`: the sample's `ThrottleDuration`.
        data_duration: u64,
        /// `cbData`: the sample's `cbData`.
        cb_data: u64,
    },
    /// Client Event Notification (2.2.4.2), interface 1.
    ClientEventNotification {
        /// `StreamId`.
        stream_id: u32,
        /// `EventId`: a [`client_event`] value.
        event_id: u32,
        /// `pBlob`.
        data: Vec<u8>,
    },
}

/// A client-to-server message with its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMessage {
    /// `InterfaceValue` of the header.
    pub interface_value: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// The message.
    pub pdu: ClientPdu,
}

/// The request a response answers, needed to decode a response (it has no `FunctionId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseTo {
    /// A RIM Exchange Capabilities Request.
    RimExchangeCapability,
    /// An Interface Query Request.
    QueryInterface,
    /// An Exchange Capabilities Request.
    ExchangeCapabilities,
    /// A Check Format Support Request.
    CheckFormatSupport,
    /// A Set Topology Request.
    SetTopology,
    /// A Shut Down Presentation Request.
    ShutdownPresentation,
}

struct Rd<'a> {
    b: &'a [u8],
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i64(&mut self) -> Result<i64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(i64::from_le_bytes(a))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn f32(&mut self) -> Result<f32, Error> {
        Ok(f32::from_bits(self.u32()?))
    }
    fn guid(&mut self) -> Result<Guid, Error> {
        let mut g = [0u8; 16];
        g.copy_from_slice(self.take(16)?);
        Ok(g)
    }
    /// A length-counted block that must be the rest of the message.
    fn rest_counted(&mut self, what: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        if n != self.b.len() {
            return Err(Error::Invalid(what));
        }
        self.take(n)
    }
    fn end(&self) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("octets after the last field"))
        }
    }
}

fn p32(o: &mut Vec<u8>, v: u32) {
    o.extend_from_slice(&v.to_le_bytes());
}

fn p64(o: &mut Vec<u8>, v: u64) {
    o.extend_from_slice(&v.to_le_bytes());
}

fn plen(o: &mut Vec<u8>, n: usize, what: &'static str) -> Result<(), Error> {
    p32(o, u32::try_from(n).map_err(|_| Error::TooLong(what))?);
    Ok(())
}

fn header(o: &mut Vec<u8>, value: u32, mask: Mask, message_id: u32) -> Result<(), Error> {
    if value >= 1 << 30 {
        return Err(Error::Invalid("interface value"));
    }
    p32(o, value | mask.bits());
    p32(o, message_id);
    Ok(())
}

impl MediaType {
    fn encode_into(&self, o: &mut Vec<u8>) -> Result<(), Error> {
        if self.format.len() > MAX_FORMAT {
            return Err(Error::TooLong("format"));
        }
        plen(o, 64 + self.format.len(), "media type")?;
        o.extend_from_slice(&self.major_type);
        o.extend_from_slice(&self.sub_type);
        p32(o, self.fixed_size_samples);
        p32(o, self.temporal_compression);
        p32(o, self.sample_size);
        o.extend_from_slice(&self.format_type);
        plen(o, self.format.len(), "format")?;
        o.extend_from_slice(&self.format);
        Ok(())
    }

    /// Reads `numMediaType` and the structure, which must fill the rest of the message.
    fn decode_rest(r: &mut Rd<'_>) -> Result<Self, Error> {
        let mut b = Rd {
            b: r.rest_counted("numMediaType")?,
        };
        let major_type = b.guid()?;
        let sub_type = b.guid()?;
        let fixed_size_samples = b.u32()?;
        let temporal_compression = b.u32()?;
        let sample_size = b.u32()?;
        let format_type = b.guid()?;
        let cb = b.u32()? as usize;
        if cb != b.b.len() || cb > MAX_FORMAT {
            return Err(Error::Invalid("cbFormat"));
        }
        Ok(Self {
            major_type,
            sub_type,
            fixed_size_samples,
            temporal_compression,
            sample_size,
            format_type,
            format: b.b.to_vec(),
        })
    }
}

impl DataSample {
    fn encode_into(&self, o: &mut Vec<u8>) -> Result<(), Error> {
        if self.data.len() > MAX_SAMPLE_DATA {
            return Err(Error::TooLong("sample"));
        }
        plen(o, 36 + self.data.len(), "sample")?;
        o.extend_from_slice(&self.start_time.to_le_bytes());
        o.extend_from_slice(&self.end_time.to_le_bytes());
        p64(o, self.throttle_duration);
        p32(o, self.sample_flags);
        p32(o, self.sample_extensions);
        plen(o, self.data.len(), "sample")?;
        o.extend_from_slice(&self.data);
        Ok(())
    }

    fn decode_rest(r: &mut Rd<'_>) -> Result<Self, Error> {
        let mut b = Rd {
            b: r.rest_counted("numSample")?,
        };
        let start_time = b.i64()?;
        let end_time = b.i64()?;
        let throttle_duration = b.u64()?;
        let sample_flags = b.u32()?;
        let sample_extensions = b.u32()?;
        let cb = b.u32()? as usize;
        if cb != b.b.len() || cb > MAX_SAMPLE_DATA {
            return Err(Error::Invalid("cbData"));
        }
        Ok(Self {
            start_time,
            end_time,
            throttle_duration,
            sample_flags,
            sample_extensions,
            data: b.b.to_vec(),
        })
    }
}

impl GeometryInfo {
    fn encode_into(&self, o: &mut Vec<u8>) {
        p64(o, self.video_window_id);
        p32(o, self.video_window_state);
        for v in [self.width, self.height, self.left, self.top] {
            p32(o, v);
        }
        p64(o, self.reserved);
        p32(o, self.client_left);
        p32(o, self.client_top);
        if let Some(p) = self.padding {
            p32(o, p);
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != 44 && b.len() != 48 {
            return Err(Error::Invalid("numGeometryInfo"));
        }
        let mut r = Rd { b };
        let video_window_id = r.u64()?;
        let video_window_state = r.u32()?;
        let width = r.u32()?;
        let height = r.u32()?;
        let left = r.u32()?;
        let top = r.u32()?;
        let reserved = r.u64()?;
        let client_left = r.u32()?;
        let client_top = r.u32()?;
        let padding = if r.b.is_empty() { None } else { Some(r.u32()?) };
        Ok(Self {
            video_window_id,
            video_window_state,
            width,
            height,
            left,
            top,
            reserved,
            client_left,
            client_top,
            padding,
        })
    }
}

fn put_caps(o: &mut Vec<u8>, caps: &[Capability]) -> Result<(), Error> {
    if caps.len() > MAX_CAPABILITIES {
        return Err(Error::TooLong("capabilities"));
    }
    plen(o, caps.len(), "capabilities")?;
    for c in caps {
        if c.data.len() > MAX_CAPABILITY_DATA {
            return Err(Error::TooLong("capability data"));
        }
        p32(o, c.capability_type);
        plen(o, c.data.len(), "capability data")?;
        o.extend_from_slice(&c.data);
    }
    Ok(())
}

fn get_caps(r: &mut Rd<'_>) -> Result<Vec<Capability>, Error> {
    let n = r.u32()? as usize;
    if n > MAX_CAPABILITIES {
        return Err(Error::Invalid("capability count"));
    }
    let mut v = Vec::new();
    for _ in 0..n {
        let capability_type = r.u32()?;
        let cb = r.u32()? as usize;
        if cb > MAX_CAPABILITY_DATA {
            return Err(Error::Invalid("cbCapabilityLength"));
        }
        v.push(Capability {
            capability_type,
            data: r.take(cb)?.to_vec(),
        });
    }
    Ok(v)
}

impl ServerPdu {
    fn function(&self) -> u32 {
        use function as f;
        match self {
            Self::RimExchangeCapabilityRequest { .. } => f::RIM_EXCHANGE_CAPABILITY_REQUEST,
            Self::QueryInterface { .. } => f::RIMCALL_QUERYINTERFACE,
            Self::ReleaseInterface => f::RIMCALL_RELEASE,
            Self::ExchangeCapabilitiesReq { .. } => f::EXCHANGE_CAPABILITIES_REQ,
            Self::SetChannelParams { .. } => f::SET_CHANNEL_PARAMS,
            Self::NewPresentation { .. } => f::ON_NEW_PRESENTATION,
            Self::CheckFormatSupportReq { .. } => f::CHECK_FORMAT_SUPPORT_REQ,
            Self::AddStream { .. } => f::ADD_STREAM,
            Self::SetTopologyReq { .. } => f::SET_TOPOLOGY_REQ,
            Self::RemoveStream { .. } => f::REMOVE_STREAM,
            Self::ShutdownPresentationReq { .. } => f::SHUTDOWN_PRESENTATION_REQ,
            Self::SetSourceVideoRect { .. } => f::SET_SOURCE_VIDEO_RECT,
            Self::OnPlaybackStarted { .. } => f::ON_PLAYBACK_STARTED,
            Self::OnPlaybackPaused { .. } => f::ON_PLAYBACK_PAUSED,
            Self::OnPlaybackRestarted { .. } => f::ON_PLAYBACK_RESTARTED,
            Self::OnPlaybackStopped { .. } => f::ON_PLAYBACK_STOPPED,
            Self::OnPlaybackRateChanged { .. } => f::ON_PLAYBACK_RATE_CHANGED,
            Self::SetAllocator { .. } => f::SET_ALLOCATOR,
            Self::NotifyPreroll { .. } => f::NOTIFY_PREROLL,
            Self::OnSample { .. } => f::ON_SAMPLE,
            Self::OnFlush { .. } => f::ON_FLUSH,
            Self::OnEndOfStream { .. } => f::ON_END_OF_STREAM,
            Self::SetVideoWindow { .. } => f::SET_VIDEO_WINDOW,
            Self::UpdateGeometryInfo { .. } => f::UPDATE_GEOMETRY_INFO,
            Self::OnStreamVolume { .. } => f::ON_STREAM_VOLUME,
            Self::OnChannelVolume { .. } => f::ON_CHANNEL_VOLUME,
        }
    }
}

impl ServerMessage {
    /// A message on the server data interface (interface value 0), or the exchange capabilities
    /// interface (2) for the RIM request.
    #[must_use]
    pub fn new(message_id: u32, pdu: ServerPdu) -> Self {
        let interface_value = if matches!(pdu, ServerPdu::RimExchangeCapabilityRequest { .. }) {
            INTERFACE_EXCHANGE_CAPABILITIES
        } else {
            0
        };
        Self {
            interface_value,
            message_id,
            pdu,
        }
    }

    /// Encode the message.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an interface value of 2^30 or more, or one other than 2 for the
    /// RIM request; [`Error::TooLong`] for a list, format or sample beyond the module's bounds.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        let rim = matches!(self.pdu, ServerPdu::RimExchangeCapabilityRequest { .. });
        if rim && self.interface_value != INTERFACE_EXCHANGE_CAPABILITIES {
            return Err(Error::Invalid("interface value"));
        }
        header(
            &mut o,
            self.interface_value,
            if rim { Mask::None } else { Mask::Proxy },
            self.message_id,
        )?;
        p32(&mut o, self.pdu.function());
        match &self.pdu {
            ServerPdu::RimExchangeCapabilityRequest { capability_value } => {
                p32(&mut o, *capability_value);
            }
            ServerPdu::QueryInterface { interface_guid } => o.extend_from_slice(interface_guid),
            ServerPdu::ReleaseInterface => {}
            ServerPdu::ExchangeCapabilitiesReq { capabilities } => put_caps(&mut o, capabilities)?,
            ServerPdu::SetChannelParams {
                presentation_id,
                stream_id,
            }
            | ServerPdu::RemoveStream {
                presentation_id,
                stream_id,
            }
            | ServerPdu::NotifyPreroll {
                presentation_id,
                stream_id,
            }
            | ServerPdu::OnFlush {
                presentation_id,
                stream_id,
            }
            | ServerPdu::OnEndOfStream {
                presentation_id,
                stream_id,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *stream_id);
            }
            ServerPdu::NewPresentation {
                presentation_id,
                platform_cookie,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *platform_cookie);
            }
            ServerPdu::CheckFormatSupportReq {
                platform_cookie,
                no_rollover_flags,
                media_type,
            } => {
                p32(&mut o, *platform_cookie);
                p32(&mut o, *no_rollover_flags);
                media_type.encode_into(&mut o)?;
            }
            ServerPdu::AddStream {
                presentation_id,
                stream_id,
                media_type,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *stream_id);
                media_type.encode_into(&mut o)?;
            }
            ServerPdu::SetTopologyReq { presentation_id }
            | ServerPdu::ShutdownPresentationReq { presentation_id }
            | ServerPdu::OnPlaybackPaused { presentation_id }
            | ServerPdu::OnPlaybackRestarted { presentation_id }
            | ServerPdu::OnPlaybackStopped { presentation_id } => {
                o.extend_from_slice(presentation_id);
            }
            ServerPdu::SetSourceVideoRect {
                presentation_id,
                left,
                top,
                right,
                bottom,
            } => {
                o.extend_from_slice(presentation_id);
                for v in [left, top, right, bottom] {
                    p32(&mut o, v.to_bits());
                }
            }
            ServerPdu::OnPlaybackStarted {
                presentation_id,
                playback_start_offset,
                is_seek,
            } => {
                o.extend_from_slice(presentation_id);
                p64(&mut o, *playback_start_offset);
                p32(&mut o, *is_seek);
            }
            ServerPdu::OnPlaybackRateChanged {
                presentation_id,
                stream_id,
                new_rate,
            } => {
                o.extend_from_slice(presentation_id);
                if let Some(s) = stream_id {
                    p32(&mut o, *s);
                }
                p32(&mut o, new_rate.to_bits());
            }
            ServerPdu::SetAllocator {
                presentation_id,
                stream_id,
                c_buffers,
                cb_buffer,
                cb_align,
                cb_prefix,
            } => {
                o.extend_from_slice(presentation_id);
                for v in [stream_id, c_buffers, cb_buffer, cb_align, cb_prefix] {
                    p32(&mut o, *v);
                }
            }
            ServerPdu::OnSample {
                presentation_id,
                stream_id,
                sample,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *stream_id);
                sample.encode_into(&mut o)?;
            }
            ServerPdu::SetVideoWindow {
                presentation_id,
                video_window_id,
                hwnd_parent,
            } => {
                o.extend_from_slice(presentation_id);
                p64(&mut o, *video_window_id);
                p64(&mut o, *hwnd_parent);
            }
            ServerPdu::UpdateGeometryInfo {
                presentation_id,
                geometry,
                visible,
            } => {
                if visible.len() > MAX_RECTS {
                    return Err(Error::TooLong("visible rectangles"));
                }
                o.extend_from_slice(presentation_id);
                p32(&mut o, if geometry.padding.is_some() { 48 } else { 44 });
                geometry.encode_into(&mut o);
                plen(&mut o, visible.len() * 16, "visible rectangles")?;
                for q in visible {
                    for v in [q.top, q.left, q.bottom, q.right] {
                        p32(&mut o, v);
                    }
                }
            }
            ServerPdu::OnStreamVolume {
                presentation_id,
                new_volume,
                muted,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *new_volume);
                p32(&mut o, *muted);
            }
            ServerPdu::OnChannelVolume {
                presentation_id,
                channel_volume,
                changed_channel,
            } => {
                o.extend_from_slice(presentation_id);
                p32(&mut o, *channel_volume);
                p32(&mut o, *changed_channel);
            }
        }
        Ok(o)
    }

    /// Decode one server-to-client message.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the message ends inside a field; [`Error::Invalid`] for a mask
    /// of a response (or the reserved value 3), a mask other than none on the exchange
    /// capabilities interface or none elsewhere, a count that disagrees with the octets present,
    /// or octets after the last field; [`Error::Unsupported`] for a `FunctionId` the
    /// specification does not list for the interface, or an interface value other than 0 for a
    /// data message.
    #[allow(clippy::too_many_lines)]
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        use function as f;
        let mut r = Rd { b: data };
        let raw = r.u32()?;
        let message_id = r.u32()?;
        let func = r.u32()?;
        let interface_value = raw & 0x3FFF_FFFF;
        let mask = match raw >> 30 {
            0 => Mask::None,
            1 => Mask::Proxy,
            _ => return Err(Error::Invalid("mask")),
        };
        let pdu = match (func, mask) {
            (f::RIMCALL_RELEASE, Mask::Proxy) => ServerPdu::ReleaseInterface,
            (f::RIMCALL_QUERYINTERFACE, Mask::Proxy) => ServerPdu::QueryInterface {
                interface_guid: r.guid()?,
            },
            (f::RIM_EXCHANGE_CAPABILITY_REQUEST, Mask::None) => {
                if interface_value != INTERFACE_EXCHANGE_CAPABILITIES {
                    return Err(Error::Invalid("interface value"));
                }
                ServerPdu::RimExchangeCapabilityRequest {
                    capability_value: r.u32()?,
                }
            }
            (_, Mask::Proxy) => {
                if interface_value != 0 {
                    return Err(Error::Unsupported("interface"));
                }
                Self::decode_data_interface(&mut r, func)?
            }
            (_, Mask::None | Mask::Stub) => return Err(Error::Invalid("mask")),
        };
        r.end()?;
        Ok(Self {
            interface_value,
            message_id,
            pdu,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn decode_data_interface(r: &mut Rd<'_>, func: u32) -> Result<ServerPdu, Error> {
        use function as f;
        Ok(match func {
            f::EXCHANGE_CAPABILITIES_REQ => ServerPdu::ExchangeCapabilitiesReq {
                capabilities: get_caps(r)?,
            },
            f::SET_CHANNEL_PARAMS => ServerPdu::SetChannelParams {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
            },
            f::ADD_STREAM => ServerPdu::AddStream {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
                media_type: MediaType::decode_rest(r)?,
            },
            f::ON_SAMPLE => ServerPdu::OnSample {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
                sample: DataSample::decode_rest(r)?,
            },
            f::SET_VIDEO_WINDOW => ServerPdu::SetVideoWindow {
                presentation_id: r.guid()?,
                video_window_id: r.u64()?,
                hwnd_parent: r.u64()?,
            },
            f::ON_NEW_PRESENTATION => ServerPdu::NewPresentation {
                presentation_id: r.guid()?,
                platform_cookie: r.u32()?,
            },
            f::SHUTDOWN_PRESENTATION_REQ => ServerPdu::ShutdownPresentationReq {
                presentation_id: r.guid()?,
            },
            f::SET_TOPOLOGY_REQ => ServerPdu::SetTopologyReq {
                presentation_id: r.guid()?,
            },
            f::CHECK_FORMAT_SUPPORT_REQ => ServerPdu::CheckFormatSupportReq {
                platform_cookie: r.u32()?,
                no_rollover_flags: r.u32()?,
                media_type: MediaType::decode_rest(r)?,
            },
            f::ON_PLAYBACK_STARTED => ServerPdu::OnPlaybackStarted {
                presentation_id: r.guid()?,
                playback_start_offset: r.u64()?,
                is_seek: r.u32()?,
            },
            f::ON_PLAYBACK_PAUSED => ServerPdu::OnPlaybackPaused {
                presentation_id: r.guid()?,
            },
            f::ON_PLAYBACK_STOPPED => ServerPdu::OnPlaybackStopped {
                presentation_id: r.guid()?,
            },
            f::ON_PLAYBACK_RESTARTED => ServerPdu::OnPlaybackRestarted {
                presentation_id: r.guid()?,
            },
            f::ON_PLAYBACK_RATE_CHANGED => {
                let presentation_id = r.guid()?;
                let stream_id = match r.b.len() {
                    4 => None,
                    8 => Some(r.u32()?),
                    _ => return Err(Error::Invalid("playback rate changed length")),
                };
                ServerPdu::OnPlaybackRateChanged {
                    presentation_id,
                    stream_id,
                    new_rate: r.f32()?,
                }
            }
            f::ON_FLUSH => ServerPdu::OnFlush {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
            },
            f::ON_STREAM_VOLUME => ServerPdu::OnStreamVolume {
                presentation_id: r.guid()?,
                new_volume: r.u32()?,
                muted: r.u32()?,
            },
            f::ON_CHANNEL_VOLUME => ServerPdu::OnChannelVolume {
                presentation_id: r.guid()?,
                channel_volume: r.u32()?,
                changed_channel: r.u32()?,
            },
            f::ON_END_OF_STREAM => ServerPdu::OnEndOfStream {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
            },
            f::SET_ALLOCATOR => ServerPdu::SetAllocator {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
                c_buffers: r.u32()?,
                cb_buffer: r.u32()?,
                cb_align: r.u32()?,
                cb_prefix: r.u32()?,
            },
            f::NOTIFY_PREROLL => ServerPdu::NotifyPreroll {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
            },
            f::UPDATE_GEOMETRY_INFO => {
                let presentation_id = r.guid()?;
                let n = r.u32()? as usize;
                let geometry = GeometryInfo::decode(r.take(n)?)?;
                let cb = r.u32()? as usize;
                if cb % 16 != 0 || cb / 16 > MAX_RECTS {
                    return Err(Error::Invalid("cbVisibleRect"));
                }
                let mut visible = Vec::new();
                let mut b = Rd { b: r.take(cb)? };
                while !b.b.is_empty() {
                    visible.push(Rect {
                        top: b.u32()?,
                        left: b.u32()?,
                        bottom: b.u32()?,
                        right: b.u32()?,
                    });
                }
                ServerPdu::UpdateGeometryInfo {
                    presentation_id,
                    geometry,
                    visible,
                }
            }
            f::REMOVE_STREAM => ServerPdu::RemoveStream {
                presentation_id: r.guid()?,
                stream_id: r.u32()?,
            },
            f::SET_SOURCE_VIDEO_RECT => ServerPdu::SetSourceVideoRect {
                presentation_id: r.guid()?,
                left: r.f32()?,
                top: r.f32()?,
                right: r.f32()?,
                bottom: r.f32()?,
            },
            _ => return Err(Error::Unsupported("function id")),
        })
    }
}

impl ClientMessage {
    /// Encode the message.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an interface value of 2^30 or more; [`Error::TooLong`] for a list
    /// or blob beyond the module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        let mask = match &self.pdu {
            ClientPdu::RimExchangeCapabilityResponse { .. } => Mask::None,
            ClientPdu::PlaybackAck { .. } | ClientPdu::ClientEventNotification { .. } => {
                Mask::Proxy
            }
            _ => Mask::Stub,
        };
        header(&mut o, self.interface_value, mask, self.message_id)?;
        match &self.pdu {
            ClientPdu::RimExchangeCapabilityResponse {
                capability_value,
                result,
            } => {
                p32(&mut o, *capability_value);
                p32(&mut o, *result);
            }
            ClientPdu::QueryInterfaceResponse { new_interface_id } => {
                if let Some(id) = new_interface_id {
                    p32(&mut o, *id);
                }
            }
            ClientPdu::ExchangeCapabilitiesResponse {
                capabilities,
                result,
            } => {
                put_caps(&mut o, capabilities)?;
                p32(&mut o, *result);
            }
            ClientPdu::CheckFormatSupportResponse {
                format_supported,
                platform_cookie,
                result,
            } => {
                p32(&mut o, *format_supported);
                p32(&mut o, *platform_cookie);
                p32(&mut o, *result);
            }
            ClientPdu::SetTopologyResponse {
                topology_ready,
                result,
            } => {
                p32(&mut o, *topology_ready);
                p32(&mut o, *result);
            }
            ClientPdu::ShutdownPresentationResponse { result } => p32(&mut o, *result),
            ClientPdu::PlaybackAck {
                stream_id,
                data_duration,
                cb_data,
            } => {
                p32(&mut o, function::PLAYBACK_ACK);
                p32(&mut o, *stream_id);
                p64(&mut o, *data_duration);
                p64(&mut o, *cb_data);
            }
            ClientPdu::ClientEventNotification {
                stream_id,
                event_id,
                data,
            } => {
                if data.len() > MAX_BLOB {
                    return Err(Error::TooLong("blob"));
                }
                p32(&mut o, function::CLIENT_EVENT_NOTIFICATION);
                p32(&mut o, *stream_id);
                p32(&mut o, *event_id);
                plen(&mut o, data.len(), "blob")?;
                o.extend_from_slice(data);
            }
        }
        Ok(o)
    }

    /// Decode a client request (a message with mask proxy and a `FunctionId`): the playback
    /// acknowledgment or the client event notification.
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`] for another mask, a blob count that disagrees
    /// with the octets, or trailing octets; [`Error::Unsupported`] for another function.
    pub fn decode_request(data: &[u8]) -> Result<Self, Error> {
        let mut r = Rd { b: data };
        let raw = r.u32()?;
        let message_id = r.u32()?;
        let func = r.u32()?;
        if raw >> 30 != 1 {
            return Err(Error::Invalid("mask"));
        }
        let pdu = match func {
            function::PLAYBACK_ACK => ClientPdu::PlaybackAck {
                stream_id: r.u32()?,
                data_duration: r.u64()?,
                cb_data: r.u64()?,
            },
            function::CLIENT_EVENT_NOTIFICATION => {
                let stream_id = r.u32()?;
                let event_id = r.u32()?;
                let cb = r.u32()? as usize;
                if cb != r.b.len() || cb > MAX_BLOB {
                    return Err(Error::Invalid("cbData"));
                }
                ClientPdu::ClientEventNotification {
                    stream_id,
                    event_id,
                    data: r.take(cb)?.to_vec(),
                }
            }
            _ => return Err(Error::Unsupported("function id")),
        };
        r.end()?;
        Ok(Self {
            interface_value: raw & 0x3FFF_FFFF,
            message_id,
            pdu,
        })
    }

    /// Decode a client response to the request named by `to`.
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`] for a mask other than stub (none for the RIM
    /// response), a count that disagrees with the octets, or trailing octets.
    pub fn decode_response(data: &[u8], to: ResponseTo) -> Result<Self, Error> {
        let mut r = Rd { b: data };
        let raw = r.u32()?;
        let message_id = r.u32()?;
        let want = if to == ResponseTo::RimExchangeCapability {
            0
        } else {
            2
        };
        if raw >> 30 != want {
            return Err(Error::Invalid("mask"));
        }
        let pdu = match to {
            ResponseTo::RimExchangeCapability => ClientPdu::RimExchangeCapabilityResponse {
                capability_value: r.u32()?,
                result: r.u32()?,
            },
            ResponseTo::QueryInterface => ClientPdu::QueryInterfaceResponse {
                new_interface_id: match r.b.len() {
                    0 => None,
                    _ => Some(r.u32()?),
                },
            },
            ResponseTo::ExchangeCapabilities => ClientPdu::ExchangeCapabilitiesResponse {
                capabilities: get_caps(&mut r)?,
                result: r.u32()?,
            },
            ResponseTo::CheckFormatSupport => ClientPdu::CheckFormatSupportResponse {
                format_supported: r.u32()?,
                platform_cookie: r.u32()?,
                result: r.u32()?,
            },
            ResponseTo::SetTopology => ClientPdu::SetTopologyResponse {
                topology_ready: r.u32()?,
                result: r.u32()?,
            },
            ResponseTo::ShutdownPresentation => {
                ClientPdu::ShutdownPresentationResponse { result: r.u32()? }
            }
        };
        r.end()?;
        Ok(Self {
            interface_value: raw & 0x3FFF_FFFF,
            message_id,
            pdu,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------------

/// Bounds for a [`VideoClient`]. All are chosen; the specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoLimits {
    /// Most channels open at once.
    pub max_channels: usize,
    /// Most presentations at once.
    pub max_presentations: usize,
    /// Most streams in one presentation.
    pub max_streams: usize,
    /// Largest sample accepted, in octets.
    pub max_sample: usize,
    /// Most unacknowledged queued samples remembered per stream.
    pub max_pending_acks: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Most messages held in the outgoing queue.
    pub max_outgoing: usize,
}

impl Default for VideoLimits {
    fn default() -> Self {
        Self {
            max_channels: 16,
            max_presentations: 8,
            max_streams: 32,
            max_sample: 8 * 1024 * 1024,
            max_pending_acks: 1024,
            max_events: 256,
            max_outgoing: 256,
        }
    }
}

/// What the client advertises in the Exchange Capabilities Response (2.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoConfig {
    /// The version capability (2.2.6 says 2). Messages the specification ignores "at 2 or lower"
    /// (Set Source Video Rectangle, 3.3.5.3.2.10) reach the backend only above 2.
    pub version: u32,
    /// The one-way latency capability in milliseconds, or `None` to omit the capability.
    pub latency_ms: Option<u32>,
}

impl Default for VideoConfig {
    fn default() -> Self {
        Self {
            version: 2,
            latency_ms: None,
        }
    }
}

/// The platform a supported format will be played on (2.2.5.2.3: Media Foundation or `DirectShow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// `TSMM_PLATFORM_COOKIE_MF`.
    MediaFoundation,
    /// `TSMM_PLATFORM_COOKIE_DSHOW`.
    DirectShow,
}

impl Platform {
    fn cookie(self) -> u32 {
        match self {
            Self::MediaFoundation => platform_cookie::MF,
            Self::DirectShow => platform_cookie::DSHOW,
        }
    }
}

/// A backend's answer to a format check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatSupport {
    /// The format cannot be played.
    Unsupported,
    /// The format can be played on this platform.
    Supported(Platform),
}

/// A playback state change (2.2.5.3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PlaybackCommand {
    /// Start; `offset` is the reference time and `seek` whether it follows a seek.
    Start {
        /// `PlaybackStartOffset`.
        offset: u64,
        /// `IsSeek` was nonzero.
        seek: bool,
    },
    /// Pause.
    Pause,
    /// Restart after a pause.
    Restart,
    /// Stop.
    Stop,
    /// Change the rate.
    Rate(f32),
}

/// The buffer properties of a Set Allocator Properties message (2.2.5.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allocator {
    /// `cBuffers`.
    pub buffers: u32,
    /// `cbBuffer`.
    pub buffer_size: u32,
    /// `cbAlign`.
    pub align: u32,
    /// `cbPrefix`.
    pub prefix: u32,
}

/// A backend's answer to a sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleOutcome {
    /// The sample was played already: the acknowledgment goes out with the reply.
    Played,
    /// The sample is queued; the caller reports its playing with
    /// [`VideoClient::sample_played`], which sends the acknowledgment.
    Queued,
    /// The sample was dropped and is not acknowledged.
    Dropped,
}

/// The playback side, supplied by the caller. The crate plays nothing. A method returning an
/// HRESULT reports a failure with it; the driver stores it for the Set Topology Response
/// (3.3.5.3.1.1, 3.3.5.3.2.1, 3.3.5.3.2.4).
pub trait VideoBackend {
    /// The platforms the client can play on: a union of [`capability::PLATFORM_MF`],
    /// [`capability::PLATFORM_DSHOW`] and [`capability::PLATFORM_OTHER`].
    fn platforms(&self) -> u32;
    /// Whether audio playback is supported (the audio capability).
    fn audio_supported(&self) -> bool {
        false
    }
    /// Whether the format can be played. `preferred` is the platform cookie the server asked for
    /// and `no_rollover` says not to try another platform (2.2.5.2.2).
    fn check_format(
        &mut self,
        media_type: &MediaType,
        preferred: u32,
        no_rollover: bool,
    ) -> FormatSupport;
    /// A presentation was announced; set up a player.
    ///
    /// # Errors
    /// An HRESULT for the Set Topology Response.
    fn new_presentation(&mut self, id: &Guid, platform_cookie: u32) -> Result<(), u32> {
        let _ = (id, platform_cookie);
        Ok(())
    }
    /// A stream was added to the presentation's player.
    ///
    /// # Errors
    /// An HRESULT for the Set Topology Response.
    fn add_stream(&mut self, id: &Guid, stream_id: u32, media_type: &MediaType) -> Result<(), u32> {
        let _ = (id, stream_id, media_type);
        Ok(())
    }
    /// The topology is complete: report whether the player is ready.
    ///
    /// # Errors
    /// An HRESULT; the response then says not ready.
    fn set_topology(&mut self, id: &Guid) -> Result<(), u32> {
        let _ = id;
        Ok(())
    }
    /// A stream was removed.
    fn remove_stream(&mut self, id: &Guid, stream_id: u32) {
        let _ = (id, stream_id);
    }
    /// The presentation was shut down (3.3.5.3.2.8: remove its streams and stop the player).
    fn shutdown_presentation(&mut self, id: &Guid) {
        let _ = id;
    }
    /// A playback state change.
    fn playback(&mut self, id: &Guid, command: PlaybackCommand) {
        let _ = (id, command);
    }
    /// The server's buffer allocation preference for a stream.
    fn set_allocator(&mut self, id: &Guid, stream_id: u32, allocator: Allocator) {
        let _ = (id, stream_id, allocator);
    }
    /// A stream is preloading before playback.
    fn notify_preroll(&mut self, id: &Guid, stream_id: u32) {
        let _ = (id, stream_id);
    }
    /// A sample arrived (3.3.5.3.4.3: queue it for the player).
    fn sample(&mut self, id: &Guid, stream_id: u32, sample: &DataSample) -> SampleOutcome;
    /// Drop the samples queued for the stream (3.3.5.3.4.4).
    fn flush(&mut self, id: &Guid, stream_id: u32) {
        let _ = (id, stream_id);
    }
    /// No more samples are expected for the stream (3.3.5.3.4.5).
    fn end_of_stream(&mut self, id: &Guid, stream_id: u32) {
        let _ = (id, stream_id);
    }
    /// The server's video window handles (2.2.5.5.1).
    fn set_video_window(&mut self, id: &Guid, video_window_id: u64, hwnd_parent: u64) {
        let _ = (id, video_window_id, hwnd_parent);
    }
    /// The video window geometry and visible region (3.3.5.3.5.2).
    fn update_geometry(&mut self, id: &Guid, geometry: &GeometryInfo, visible: &[Rect]) {
        let _ = (id, geometry, visible);
    }
    /// The part of the source to render, normalized (3.3.5.3.2.10); only called when the
    /// advertised version is above 2.
    fn set_source_rect(&mut self, id: &Guid, left: f32, top: f32, right: f32, bottom: f32) {
        let _ = (id, left, top, right, bottom);
    }
    /// The master volume.
    fn stream_volume(&mut self, id: &Guid, volume: u32, muted: bool) {
        let _ = (id, volume, muted);
    }
    /// A channel volume.
    fn channel_volume(&mut self, id: &Guid, volume: u32, channel: u32) {
        let _ = (id, volume, channel);
    }
}

/// Something the driver saw that the caller may want to know.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A channel was told its presentation and stream.
    ChannelParams {
        /// The channel id.
        channel_id: u32,
        /// `PresentationId`.
        presentation_id: Guid,
        /// `StreamId`.
        stream_id: u32,
    },
    /// The server's capabilities of an Exchange Capabilities Request.
    ServerCapabilities(Vec<Capability>),
    /// A presentation was created.
    PresentationCreated(Guid),
    /// A presentation was shut down, by the server or because its channel closed.
    PresentationShutDown(Guid),
    /// A message that decoded but does not fit the state, an unknown presentation or stream, or
    /// a limit, was ignored.
    Ignored(&'static str),
    /// A message could not be decoded and was dropped.
    Malformed(&'static str),
}

struct Stream {
    id: u32,
    channel: Option<u32>,
    acks: VecDeque<(u64, u64)>,
}

struct Presentation {
    id: Guid,
    owner: u32,
    streams: Vec<Stream>,
    error: Option<u32>,
}

struct Chan {
    id: u32,
}

struct Driver {
    limits: VideoLimits,
    config: VideoConfig,
    backend: Box<dyn VideoBackend>,
    channels: Vec<Chan>,
    presentations: Vec<Presentation>,
    next_id: u32,
    out: VecDeque<(u32, Vec<u8>)>,
    events: VecDeque<Event>,
}

fn rsp(interface_value: u32, message_id: u32, pdu: ClientPdu) -> Vec<u8> {
    // Every message built here is within the bounds `encode` checks.
    ClientMessage {
        interface_value,
        message_id,
        pdu,
    }
    .encode()
    .unwrap_or_default()
}

impl Driver {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn queue(&mut self, channel: u32, bytes: Vec<u8>) {
        if self.out.len() >= self.limits.max_outgoing {
            self.out.pop_front();
        }
        self.out.push_back((channel, bytes));
    }

    fn next_message_id(&mut self) -> u32 {
        let n = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        n
    }

    fn event_message(&mut self, stream_id: u32, event_id: u32, data: Vec<u8>) -> Vec<u8> {
        let id = self.next_message_id();
        rsp(
            INTERFACE_CLIENT_NOTIFICATIONS,
            id,
            ClientPdu::ClientEventNotification {
                stream_id,
                event_id,
                data,
            },
        )
    }

    fn presentation(&mut self, id: &Guid) -> Option<&mut Presentation> {
        self.presentations.iter_mut().find(|p| &p.id == id)
    }

    fn capabilities(&self) -> Vec<Capability> {
        let mut caps = alloc::vec![
            Capability::new(capability::VERSION, self.config.version),
            Capability::new(capability::PLATFORM, self.backend.platforms()),
            Capability::new(
                capability::AUDIO,
                if self.backend.audio_supported() {
                    capability::AUDIO_SUPPORTED
                } else {
                    capability::AUDIO_NO_DEVICE
                },
            ),
        ];
        if let Some(ms) = self.config.latency_ms {
            caps.push(Capability::new(capability::LATENCY, ms));
        }
        caps
    }

    fn open(&mut self, channel_id: u32) -> bool {
        if self.channels.len() >= self.limits.max_channels {
            return false;
        }
        self.channels.push(Chan { id: channel_id });
        true
    }

    fn closed(&mut self, channel_id: u32) {
        self.channels.retain(|c| c.id != channel_id);
        let mut gone = Vec::new();
        self.presentations.retain(|p| {
            if p.owner == channel_id {
                gone.push(p.id);
                false
            } else {
                true
            }
        });
        for id in gone {
            self.backend.shutdown_presentation(&id);
            self.event(Event::PresentationShutDown(id));
        }
        for p in &mut self.presentations {
            for s in &mut p.streams {
                if s.channel == Some(channel_id) {
                    s.channel = None;
                }
            }
        }
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let msg = match ServerMessage::decode(data) {
            Ok(m) => m,
            Err(Error::Unsupported(w)) => {
                self.event(Event::Ignored(w));
                return Vec::new();
            }
            Err(Error::Truncated) => {
                self.event(Event::Malformed("truncated"));
                return Vec::new();
            }
            Err(Error::Invalid(w) | Error::TooLong(w)) => {
                self.event(Event::Malformed(w));
                return Vec::new();
            }
        };
        self.handle(channel_id, msg)
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, channel_id: u32, msg: ServerMessage) -> Vec<Vec<u8>> {
        let iv = msg.interface_value;
        let mid = msg.message_id;
        match msg.pdu {
            ServerPdu::RimExchangeCapabilityRequest { .. } => alloc::vec![rsp(
                iv,
                mid,
                ClientPdu::RimExchangeCapabilityResponse {
                    capability_value: RIM_CAPABILITY_VERSION_01,
                    result: S_OK,
                },
            )],
            ServerPdu::QueryInterface { .. } => alloc::vec![rsp(
                iv,
                mid,
                ClientPdu::QueryInterfaceResponse {
                    new_interface_id: None,
                },
            )],
            ServerPdu::ReleaseInterface => Vec::new(),
            ServerPdu::ExchangeCapabilitiesReq { capabilities } => {
                self.event(Event::ServerCapabilities(capabilities));
                alloc::vec![rsp(
                    iv,
                    mid,
                    ClientPdu::ExchangeCapabilitiesResponse {
                        capabilities: self.capabilities(),
                        result: S_OK,
                    },
                )]
            }
            ServerPdu::SetChannelParams {
                presentation_id,
                stream_id,
            } => {
                self.event(Event::ChannelParams {
                    channel_id,
                    presentation_id,
                    stream_id,
                });
                if stream_id != 0 {
                    if let Some(s) = self.stream_mut(&presentation_id, stream_id) {
                        s.channel = Some(channel_id);
                    }
                }
                Vec::new()
            }
            ServerPdu::NewPresentation {
                presentation_id,
                platform_cookie,
            } => {
                self.new_presentation(channel_id, presentation_id, platform_cookie);
                Vec::new()
            }
            ServerPdu::CheckFormatSupportReq {
                platform_cookie,
                no_rollover_flags,
                media_type,
            } => {
                let (supported, cookie) = match self.backend.check_format(
                    &media_type,
                    platform_cookie,
                    no_rollover_flags & 1 != 0,
                ) {
                    FormatSupport::Supported(p) => (1, p.cookie()),
                    FormatSupport::Unsupported => (0, platform_cookie::UNDEFINED),
                };
                alloc::vec![rsp(
                    iv,
                    mid,
                    ClientPdu::CheckFormatSupportResponse {
                        format_supported: supported,
                        platform_cookie: cookie,
                        result: S_OK,
                    },
                )]
            }
            ServerPdu::AddStream {
                presentation_id,
                stream_id,
                media_type,
            } => {
                self.add_stream(channel_id, &presentation_id, stream_id, &media_type);
                Vec::new()
            }
            ServerPdu::SetTopologyReq { presentation_id } => {
                let (ready, result) = self.topology(&presentation_id);
                alloc::vec![rsp(
                    iv,
                    mid,
                    ClientPdu::SetTopologyResponse {
                        topology_ready: u32::from(ready),
                        result,
                    },
                )]
            }
            ServerPdu::RemoveStream {
                presentation_id,
                stream_id,
            } => {
                if let Some(p) = self.presentation(&presentation_id) {
                    p.streams.retain(|s| s.id != stream_id);
                    self.backend.remove_stream(&presentation_id, stream_id);
                } else {
                    self.event(Event::Ignored("unknown presentation"));
                }
                Vec::new()
            }
            ServerPdu::ShutdownPresentationReq { presentation_id } => {
                if let Some(pos) = self
                    .presentations
                    .iter()
                    .position(|p| p.id == presentation_id)
                {
                    self.presentations.remove(pos);
                    self.backend.shutdown_presentation(&presentation_id);
                    self.event(Event::PresentationShutDown(presentation_id));
                }
                alloc::vec![rsp(
                    iv,
                    mid,
                    ClientPdu::ShutdownPresentationResponse { result: S_OK },
                )]
            }
            ServerPdu::OnSample {
                presentation_id,
                stream_id,
                sample,
            } => self.sample(channel_id, &presentation_id, stream_id, &sample),
            other => self.stateless(other),
        }
    }

    fn new_presentation(&mut self, channel_id: u32, id: Guid, cookie: u32) {
        if self.presentations.iter().any(|p| p.id == id)
            || self.presentations.len() >= self.limits.max_presentations
        {
            self.event(Event::Ignored("presentation"));
            return;
        }
        let error = self.backend.new_presentation(&id, cookie).err();
        self.presentations.push(Presentation {
            id,
            owner: channel_id,
            streams: Vec::new(),
            error,
        });
        self.event(Event::PresentationCreated(id));
    }

    fn add_stream(&mut self, channel_id: u32, id: &Guid, stream_id: u32, mt: &MediaType) {
        let max = self.limits.max_streams;
        let Some(p) = self.presentations.iter_mut().find(|p| &p.id == id) else {
            self.event(Event::Ignored("unknown presentation"));
            return;
        };
        if p.streams.len() >= max || p.streams.iter().any(|s| s.id == stream_id) {
            p.error.get_or_insert(E_FAIL);
            return;
        }
        p.streams.push(Stream {
            id: stream_id,
            channel: Some(channel_id),
            acks: VecDeque::new(),
        });
        if let Err(e) = self.backend.add_stream(id, stream_id, mt) {
            if let Some(p) = self.presentations.iter_mut().find(|p| &p.id == id) {
                p.error.get_or_insert(e);
            }
        }
    }

    fn topology(&mut self, id: &Guid) -> (bool, u32) {
        let Some(p) = self.presentation(id) else {
            return (false, E_FAIL);
        };
        if let Some(e) = p.error {
            return (false, e);
        }
        match self.backend.set_topology(id) {
            Ok(()) => (true, S_OK),
            Err(e) => (false, e),
        }
    }

    fn sample(
        &mut self,
        channel_id: u32,
        id: &Guid,
        stream_id: u32,
        sample: &DataSample,
    ) -> Vec<Vec<u8>> {
        let max = self.limits.max_sample;
        let max_acks = self.limits.max_pending_acks;
        let Some(p) = self.presentations.iter_mut().find(|p| &p.id == id) else {
            self.event(Event::Ignored("sample for an unknown presentation"));
            return Vec::new();
        };
        let Some(s) = p.streams.iter_mut().find(|s| s.id == stream_id) else {
            self.event(Event::Ignored("sample for an unknown stream"));
            return Vec::new();
        };
        if sample.data.len() > max {
            self.event(Event::Ignored("sample too large"));
            return Vec::new();
        }
        s.channel = Some(channel_id);
        let ack = (
            sample.throttle_duration,
            u64::try_from(sample.data.len()).unwrap_or(u64::MAX),
        );
        match self.backend.sample(id, stream_id, sample) {
            SampleOutcome::Played => {
                let m = self.next_message_id();
                alloc::vec![rsp(
                    INTERFACE_CLIENT_NOTIFICATIONS,
                    m,
                    ClientPdu::PlaybackAck {
                        stream_id,
                        data_duration: ack.0,
                        cb_data: ack.1,
                    },
                )]
            }
            SampleOutcome::Queued => {
                if let Some(s) = self.stream_mut(id, stream_id) {
                    if s.acks.len() >= max_acks {
                        s.acks.pop_front();
                    }
                    s.acks.push_back(ack);
                }
                Vec::new()
            }
            SampleOutcome::Dropped => Vec::new(),
        }
    }

    fn stream_mut(&mut self, id: &Guid, stream_id: u32) -> Option<&mut Stream> {
        self.presentation(id)?
            .streams
            .iter_mut()
            .find(|s| s.id == stream_id)
    }

    /// The messages that only reach the backend (playback state, flush, geometry, volume).
    #[allow(clippy::too_many_lines)]
    fn stateless(&mut self, pdu: ServerPdu) -> Vec<Vec<u8>> {
        let id = match &pdu {
            ServerPdu::SetSourceVideoRect {
                presentation_id, ..
            }
            | ServerPdu::OnPlaybackStarted {
                presentation_id, ..
            }
            | ServerPdu::OnPlaybackPaused { presentation_id }
            | ServerPdu::OnPlaybackRestarted { presentation_id }
            | ServerPdu::OnPlaybackStopped { presentation_id }
            | ServerPdu::OnPlaybackRateChanged {
                presentation_id, ..
            }
            | ServerPdu::SetAllocator {
                presentation_id, ..
            }
            | ServerPdu::NotifyPreroll {
                presentation_id, ..
            }
            | ServerPdu::OnFlush {
                presentation_id, ..
            }
            | ServerPdu::OnEndOfStream {
                presentation_id, ..
            }
            | ServerPdu::SetVideoWindow {
                presentation_id, ..
            }
            | ServerPdu::UpdateGeometryInfo {
                presentation_id, ..
            }
            | ServerPdu::OnStreamVolume {
                presentation_id, ..
            }
            | ServerPdu::OnChannelVolume {
                presentation_id, ..
            } => *presentation_id,
            _ => return Vec::new(),
        };
        if self.presentation(&id).is_none() {
            self.event(Event::Ignored("unknown presentation"));
            return Vec::new();
        }
        let mut reply = Vec::new();
        match pdu {
            ServerPdu::SetSourceVideoRect {
                left,
                top,
                right,
                bottom,
                ..
            } => {
                if self.config.version > 2 {
                    self.backend.set_source_rect(&id, left, top, right, bottom);
                }
            }
            ServerPdu::OnPlaybackStarted {
                playback_start_offset,
                is_seek,
                ..
            } => {
                self.backend.playback(
                    &id,
                    PlaybackCommand::Start {
                        offset: playback_start_offset,
                        seek: is_seek != 0,
                    },
                );
                reply.push(self.event_message(0, client_event::START_COMPLETED, Vec::new()));
            }
            ServerPdu::OnPlaybackPaused { .. } => {
                self.backend.playback(&id, PlaybackCommand::Pause);
            }
            ServerPdu::OnPlaybackRestarted { .. } => {
                self.backend.playback(&id, PlaybackCommand::Restart);
            }
            ServerPdu::OnPlaybackStopped { .. } => {
                self.backend.playback(&id, PlaybackCommand::Stop);
                reply.push(self.event_message(0, client_event::STOP_COMPLETED, Vec::new()));
            }
            ServerPdu::OnPlaybackRateChanged { new_rate, .. } => {
                self.backend.playback(&id, PlaybackCommand::Rate(new_rate));
            }
            ServerPdu::SetAllocator {
                stream_id,
                c_buffers,
                cb_buffer,
                cb_align,
                cb_prefix,
                ..
            } => self.backend.set_allocator(
                &id,
                stream_id,
                Allocator {
                    buffers: c_buffers,
                    buffer_size: cb_buffer,
                    align: cb_align,
                    prefix: cb_prefix,
                },
            ),
            ServerPdu::NotifyPreroll { stream_id, .. } => {
                self.backend.notify_preroll(&id, stream_id);
            }
            ServerPdu::OnFlush { stream_id, .. } => {
                if let Some(s) = self.stream_mut(&id, stream_id) {
                    s.acks.clear();
                }
                self.backend.flush(&id, stream_id);
            }
            ServerPdu::OnEndOfStream { stream_id, .. } => {
                self.backend.end_of_stream(&id, stream_id);
            }
            ServerPdu::SetVideoWindow {
                video_window_id,
                hwnd_parent,
                ..
            } => self
                .backend
                .set_video_window(&id, video_window_id, hwnd_parent),
            ServerPdu::UpdateGeometryInfo {
                geometry, visible, ..
            } => self.backend.update_geometry(&id, &geometry, &visible),
            ServerPdu::OnStreamVolume {
                new_volume, muted, ..
            } => self.backend.stream_volume(&id, new_volume, muted != 0),
            ServerPdu::OnChannelVolume {
                channel_volume,
                changed_channel,
                ..
            } => self
                .backend
                .channel_volume(&id, channel_volume, changed_channel),
            _ => {}
        }
        reply
    }
}

/// The video redirection client: one handler for the `TSMF` channels and the unprompted
/// messages.
///
/// Clones share one driver. It is single-threaded (`Rc`); a method that would need the driver
/// while a [`VideoBackend`] call has it borrowed returns its default instead of panicking.
#[derive(Clone)]
pub struct VideoClient {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for VideoClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("VideoClient")
                .field("channels", &d.channels.len())
                .field("presentations", &d.presentations.len())
                .finish(),
            Err(_) => f.write_str("VideoClient { busy }"),
        }
    }
}

struct Handler {
    inner: Rc<RefCell<Driver>>,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        self.inner
            .try_borrow_mut()
            .is_ok_and(|mut d| d.open(channel_id))
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        match self.inner.try_borrow_mut() {
            Ok(mut d) => d.message(channel_id, data),
            Err(_) => Vec::new(),
        }
    }

    fn closed(&mut self, channel_id: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.closed(channel_id);
        }
    }
}

impl VideoClient {
    /// A client serving `backend` with the default configuration and limits.
    #[must_use]
    pub fn new(backend: Box<dyn VideoBackend>) -> Self {
        Self::with_config(backend, VideoConfig::default(), VideoLimits::default())
    }

    /// As [`Self::new`] with an explicit configuration and limits.
    #[must_use]
    pub fn with_config(
        backend: Box<dyn VideoBackend>,
        config: VideoConfig,
        limits: VideoLimits,
    ) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                config,
                backend,
                channels: Vec::new(),
                presentations: Vec::new(),
                next_id: 0,
                out: VecDeque::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler to register under [`CHANNEL_NAME`]; it serves every channel of that name.
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// Report that the player finished the oldest queued sample of a stream
    /// ([`SampleOutcome::Queued`]): its Playback Acknowledgment (2.2.4.1) waits in
    /// [`Self::take_outgoing`], for the channel the sample arrived on.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation or stream, a stream with no queued sample,
    /// or a busy driver.
    pub fn sample_played(&self, presentation_id: &Guid, stream_id: u32) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let (channel, ack) = {
            let s = d
                .stream_mut(presentation_id, stream_id)
                .ok_or(Error::Invalid("stream"))?;
            let ack = s
                .acks
                .pop_front()
                .ok_or(Error::Invalid("no queued sample"))?;
            (s.channel.ok_or(Error::Invalid("channel closed"))?, ack)
        };
        let m = d.next_message_id();
        let bytes = rsp(
            INTERFACE_CLIENT_NOTIFICATIONS,
            m,
            ClientPdu::PlaybackAck {
                stream_id,
                data_duration: ack.0,
                cb_data: ack.1,
            },
        );
        d.queue(channel, bytes);
        Ok(())
    }

    /// Queue a Client Event Notification (2.2.4.2) for a presentation, on its control channel:
    /// an end-of-stream marker reached ([`client_event::END_OF_STREAM`]), a monitor change
    /// ([`client_event::MONITOR_CHANGED`]) or any other event the player raises.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown presentation or a busy driver; [`Error::TooLong`] for a
    /// blob beyond [`MAX_BLOB`].
    pub fn notify_event(
        &self,
        presentation_id: &Guid,
        stream_id: u32,
        event_id: u32,
        data: &[u8],
    ) -> Result<(), Error> {
        if data.len() > MAX_BLOB {
            return Err(Error::TooLong("blob"));
        }
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let owner = d
            .presentation(presentation_id)
            .ok_or(Error::Invalid("presentation"))?
            .owner;
        let bytes = d.event_message(stream_id, event_id, data.to_vec());
        d.queue(owner, bytes);
        Ok(())
    }

    /// Messages the driver produced unprompted, oldest first, each with the channel id to send
    /// it on.
    #[must_use]
    pub fn take_outgoing(&self) -> Vec<(u32, Vec<u8>)> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.out.drain(..).collect())
            .unwrap_or_default()
    }

    /// What the driver saw since the last call.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }

    /// The presentations that exist now.
    #[must_use]
    pub fn presentations(&self) -> Vec<Guid> {
        self.inner
            .try_borrow()
            .map(|d| d.presentations.iter().map(|p| p.id).collect())
            .unwrap_or_default()
    }
}
