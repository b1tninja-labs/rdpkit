//! Video optimized remoting (MS-RDPEVOR): the PDUs of the control and data channels, and a sans-I/O
//! client driver over [`crate::dvc_manager`].
//!
//! Layouts: 2.2.1.1 (`TSMM_VIDEO_PACKET_HEADER`), 2.2.1.2 (`TSMM_PRESENTATION_REQUEST`), 2.2.1.3
//! (`TSMM_PRESENTATION_RESPONSE`), 2.2.1.4 (`TSMM_CLIENT_NOTIFICATION`), 2.2.1.5
//! (`TSMM_CLIENT_NOTIFICATION_FRAMERATE_OVERRIDE`) and 2.2.1.6 (`TSMM_VIDEO_DATA`). The dumps of
//! section 4 are the test vectors.
//!
//! All integers are little-endian. `cbSize` counts the whole message including the eight-octet
//! header. The dumps of 4.1, 4.3 and 4.4 each end in one octet beyond `cbSize` (annotated
//! "Reserved - 00"); [`Message::decode`] therefore reads the message `cbSize` states and ignores
//! what follows it, while [`Message::encode`] writes exactly `cbSize` octets. This is a chosen
//! reading (`docs/notes/rdpevor.md`).
//!
//! # The driver
//!
//! [`VideoClient`] serves the two channels of 2.1. The crate decodes no video: the H.264
//! sample is opaque octets handed to a caller-supplied [`VideoSink`], after the packets of one
//! sample were reassembled in order. The driver implements the client states of 3.2.5.1
//! (Uninitialized and Streaming, one presentation at a time), answers a start with the
//! `TSMM_PRESENTATION_RESPONSE` once the sink is ready, and queues a Network Error notification
//! when the data channel shows a missing or out-of-order packet (2.2.1.4). Messages the driver
//! sends unprompted wait in [`VideoClient::take_outgoing`]; send them on
//! [`VideoClient::control_channel_id`].
//!
//! A [`DvcHandler`] cannot return an error, so failures are an [`Event`]. Every size is bounded
//! by [`VideoLimits`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// Name of the control channel (2.1), without its NUL.
pub const CONTROL_CHANNEL_NAME: &[u8] = b"Microsoft::Windows::RDS::Video::Control::v08.01";
/// Name of the data channel (2.1), without its NUL.
pub const DATA_CHANNEL_NAME: &[u8] = b"Microsoft::Windows::RDS::Video::Data::v08.01";

/// `MFVideoFormat_H264`, `{34363248-0000-0010-8000-00AA00389B71}`, in wire order (2.2.1.2,
/// confirmed by the 4.1 dump).
pub const MF_VIDEO_FORMAT_H264: [u8; 16] = [
    0x48, 0x32, 0x36, 0x34, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Size of the `TSMM_VIDEO_PACKET_HEADER` (2.2.1.1).
pub const HEADER_LEN: usize = 8;
/// Size of a `TSMM_PRESENTATION_REQUEST` without its extra data (2.2.1.2; the 4.4 dump is 68).
pub const PRESENTATION_REQUEST_LEN: usize = 68;
/// Size of a `TSMM_PRESENTATION_RESPONSE` (2.2.1.3; the 4.2 dump is 12).
pub const PRESENTATION_RESPONSE_LEN: usize = 12;
/// Size of a `TSMM_CLIENT_NOTIFICATION` without its data (2.2.1.4).
pub const CLIENT_NOTIFICATION_LEN: usize = 16;
/// Size of a `TSMM_CLIENT_NOTIFICATION_FRAMERATE_OVERRIDE` (2.2.1.5).
pub const FRAMERATE_OVERRIDE_LEN: usize = 16;
/// Size of a `TSMM_VIDEO_DATA` without its sample (2.2.1.6; the 4.3 dump is 40 plus 779).
pub const VIDEO_DATA_LEN: usize = 40;
/// Largest `cbExtra` this module encodes or decodes (chosen; the specification states none).
pub const MAX_EXTRA: usize = 64 * 1024;
/// Largest `cbSample` this module encodes or decodes (chosen; a packet fits one DVC message).
pub const MAX_PACKET_SAMPLE: usize = 16 * 1024 * 1024;

/// `PacketType` values (2.2.1.1).
pub mod packet_type {
    /// `TSMM_PACKET_TYPE_PRESENTATION_REQUEST`.
    pub const PRESENTATION_REQUEST: u32 = 1;
    /// `TSMM_PACKET_TYPE_PRESENTATION_RESPONSE`.
    pub const PRESENTATION_RESPONSE: u32 = 2;
    /// `TSMM_PACKET_TYPE_CLIENT_NOTIFICATION`.
    pub const CLIENT_NOTIFICATION: u32 = 3;
    /// `TSMM_PACKET_TYPE_VIDEO_DATA`.
    pub const VIDEO_DATA: u32 = 4;
}

/// `Command` of a presentation request (2.2.1.2).
pub const COMMAND_START: u8 = 1;
/// `Command` of a presentation request (2.2.1.2).
pub const COMMAND_STOP: u8 = 2;

/// `NotificationType` of a client notification (2.2.1.4).
pub const NOTIFICATION_NETWORK_ERROR: u8 = 1;
/// `NotificationType` of a client notification (2.2.1.4).
pub const NOTIFICATION_FRAME_RATE_OVERRIDE: u8 = 2;

/// Frame rate override flag: the client can take more frames (2.2.1.5).
pub const FRAMERATE_UNRESTRICTED: u32 = 0x1;
/// Frame rate override flag: the server is to cap the rate (2.2.1.5).
pub const FRAMERATE_OVERRIDE: u32 = 0x2;

/// `TSMM_VIDEO_DATA_FLAG_HAS_TIMESTAMPS` (2.2.1.6).
pub const DATA_FLAG_HAS_TIMESTAMPS: u8 = 0x01;
/// `TSMM_VIDEO_DATA_FLAG_KEYFRAME` (2.2.1.6).
pub const DATA_FLAG_KEYFRAME: u8 = 0x02;
/// `TSMM_VIDEO_DATA_FLAG_NEW_FRAMERATE` (2.2.1.6).
pub const DATA_FLAG_NEW_FRAMERATE: u8 = 0x04;

/// A `TSMM_PRESENTATION_REQUEST` (2.2.1.2). Every field is kept so a message re-encodes to the
/// same octets; for a stop only `presentation_id`, `version` and `command` are meaningful.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationRequest {
    /// `PresentationId`.
    pub presentation_id: u8,
    /// `Version` (1 in RDP8; diagnostic only).
    pub version: u8,
    /// `Command`: [`COMMAND_START`] or [`COMMAND_STOP`]; any value is carried.
    pub command: u8,
    /// `FrameRate` (reserved).
    pub frame_rate: u8,
    /// `AverageBitrateKbps` (reserved).
    pub average_bitrate_kbps: u16,
    /// `Reserved`.
    pub reserved: u16,
    /// `SourceWidth`.
    pub source_width: u32,
    /// `SourceHeight`.
    pub source_height: u32,
    /// `ScaledWidth` (at most 1920).
    pub scaled_width: u32,
    /// `ScaledHeight` (at most 1080).
    pub scaled_height: u32,
    /// `hnsTimestampOffset`.
    pub hns_timestamp_offset: u64,
    /// `GeometryMappingId` (correlates with MS-RDPEGT).
    pub geometry_mapping_id: u64,
    /// `VideoSubtypeId` in wire order; [`MF_VIDEO_FORMAT_H264`] in RDP8.
    pub video_subtype_id: [u8; 16],
    /// `pExtraData`: for H.264 the sequence header, or SPS and PPS concatenated.
    pub extra_data: Vec<u8>,
}

/// A `TSMM_PRESENTATION_RESPONSE` (2.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationResponse {
    /// `PresentationId` of the request answered.
    pub presentation_id: u8,
    /// `ResponseFlags` (reserved, zero).
    pub response_flags: u8,
    /// `ResultFlags` (reserved, zero).
    pub result_flags: u16,
}

/// A `TSMM_CLIENT_NOTIFICATION_FRAMERATE_OVERRIDE` (2.2.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramerateOverride {
    /// `Flags`: [`FRAMERATE_UNRESTRICTED`] or [`FRAMERATE_OVERRIDE`], mutually exclusive.
    pub flags: u32,
    /// `DesiredFrameRate`: 1 to 30 with the override flag, otherwise ignored (zero).
    pub desired_frame_rate: u32,
    /// `Reserved1`.
    pub reserved1: u32,
    /// `Reserved2`.
    pub reserved2: u32,
}

/// What a client notification says (2.2.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notification {
    /// Type 1: a missing or out-of-order packet; `cbData` is zero.
    NetworkError,
    /// Type 2: the client asks for a different frame rate.
    FrameRateOverride(FramerateOverride),
    /// A type the specification does not list, with its data.
    Other {
        /// `NotificationType`.
        notification_type: u8,
        /// `pData`.
        data: Vec<u8>,
    },
}

/// A `TSMM_CLIENT_NOTIFICATION` (2.2.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNotification {
    /// `PresentationId`.
    pub presentation_id: u8,
    /// The notification.
    pub notification: Notification,
    /// `Reserved`.
    pub reserved: u16,
}

/// A `TSMM_VIDEO_DATA` (2.2.1.6): one packet of a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoData {
    /// `PresentationId`.
    pub presentation_id: u8,
    /// `Version`.
    pub version: u8,
    /// `Flags`: [`DATA_FLAG_HAS_TIMESTAMPS`], [`DATA_FLAG_KEYFRAME`], [`DATA_FLAG_NEW_FRAMERATE`].
    pub flags: u8,
    /// `Reserved`.
    pub reserved: u8,
    /// `hnsTimestamp`.
    pub hns_timestamp: u64,
    /// `hnsDuration`.
    pub hns_duration: u64,
    /// `CurrentPacketIndex`, from 1.
    pub current_packet_index: u16,
    /// `PacketsInSample`.
    pub packets_in_sample: u16,
    /// `SampleNumber`, from 1.
    pub sample_number: u32,
    /// `pSample`: this packet's share of the encoded sample.
    pub sample: Vec<u8>,
}

/// One message of either channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Server to client, control channel.
    PresentationRequest(PresentationRequest),
    /// Client to server, control channel.
    PresentationResponse(PresentationResponse),
    /// Client to server, control channel.
    ClientNotification(ClientNotification),
    /// Server to client, data channel.
    VideoData(VideoData),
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
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

fn header(o: &mut Vec<u8>, total: usize, packet_type: u32) -> Result<(), Error> {
    let total = u32::try_from(total).map_err(|_| Error::TooLong("message"))?;
    o.extend_from_slice(&total.to_le_bytes());
    o.extend_from_slice(&packet_type.to_le_bytes());
    Ok(())
}

impl FramerateOverride {
    /// The "unrestricted" request (flag 0x1, rate zero).
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self {
            flags: FRAMERATE_UNRESTRICTED,
            desired_frame_rate: 0,
            reserved1: 0,
            reserved2: 0,
        }
    }

    /// An override to `frames_per_second`.
    ///
    /// # Errors
    /// [`Error::Invalid`] outside 1 to 30 (2.2.1.5).
    pub fn limit_to(frames_per_second: u32) -> Result<Self, Error> {
        if !(1..=30).contains(&frames_per_second) {
            return Err(Error::Invalid("desired frame rate"));
        }
        Ok(Self {
            flags: FRAMERATE_OVERRIDE,
            desired_frame_rate: frames_per_second,
            reserved1: 0,
            reserved2: 0,
        })
    }

    fn check(&self) -> Result<(), Error> {
        match self.flags {
            FRAMERATE_UNRESTRICTED => Ok(()),
            FRAMERATE_OVERRIDE if (1..=30).contains(&self.desired_frame_rate) => Ok(()),
            _ => Err(Error::Invalid("frame rate override")),
        }
    }

    fn put(&self, o: &mut Vec<u8>) {
        for v in [
            self.flags,
            self.desired_frame_rate,
            self.reserved1,
            self.reserved2,
        ] {
            o.extend_from_slice(&v.to_le_bytes());
        }
    }
}

impl Message {
    /// Encode one message with its `TSMM_VIDEO_PACKET_HEADER`.
    ///
    /// # Errors
    /// [`Error::TooLong`] for extra data or a sample beyond [`MAX_EXTRA`] or
    /// [`MAX_PACKET_SAMPLE`]; [`Error::Invalid`] for a frame rate override whose flags are not
    /// exactly one of the two (or 1 to 30 frames for the override), a network error notification
    /// is always encoded with `cbData` zero.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        match self {
            Self::PresentationRequest(p) => {
                if p.extra_data.len() > MAX_EXTRA {
                    return Err(Error::TooLong("extra data"));
                }
                header(
                    &mut o,
                    PRESENTATION_REQUEST_LEN + p.extra_data.len(),
                    packet_type::PRESENTATION_REQUEST,
                )?;
                o.extend_from_slice(&[p.presentation_id, p.version, p.command, p.frame_rate]);
                o.extend_from_slice(&p.average_bitrate_kbps.to_le_bytes());
                o.extend_from_slice(&p.reserved.to_le_bytes());
                for v in [
                    p.source_width,
                    p.source_height,
                    p.scaled_width,
                    p.scaled_height,
                ] {
                    o.extend_from_slice(&v.to_le_bytes());
                }
                o.extend_from_slice(&p.hns_timestamp_offset.to_le_bytes());
                o.extend_from_slice(&p.geometry_mapping_id.to_le_bytes());
                o.extend_from_slice(&p.video_subtype_id);
                let n = u32::try_from(p.extra_data.len()).map_err(|_| Error::TooLong("extra"))?;
                o.extend_from_slice(&n.to_le_bytes());
                o.extend_from_slice(&p.extra_data);
            }
            Self::PresentationResponse(p) => {
                header(
                    &mut o,
                    PRESENTATION_RESPONSE_LEN,
                    packet_type::PRESENTATION_RESPONSE,
                )?;
                o.extend_from_slice(&[p.presentation_id, p.response_flags]);
                o.extend_from_slice(&p.result_flags.to_le_bytes());
            }
            Self::ClientNotification(n) => {
                let (ty, data) = match &n.notification {
                    Notification::NetworkError => (NOTIFICATION_NETWORK_ERROR, Vec::new()),
                    Notification::FrameRateOverride(f) => {
                        f.check()?;
                        let mut d = Vec::new();
                        f.put(&mut d);
                        (NOTIFICATION_FRAME_RATE_OVERRIDE, d)
                    }
                    Notification::Other {
                        notification_type,
                        data,
                    } => (*notification_type, data.clone()),
                };
                if data.len() > MAX_EXTRA {
                    return Err(Error::TooLong("notification data"));
                }
                header(
                    &mut o,
                    CLIENT_NOTIFICATION_LEN + data.len(),
                    packet_type::CLIENT_NOTIFICATION,
                )?;
                o.extend_from_slice(&[n.presentation_id, ty]);
                o.extend_from_slice(&n.reserved.to_le_bytes());
                let len = u32::try_from(data.len()).map_err(|_| Error::TooLong("data"))?;
                o.extend_from_slice(&len.to_le_bytes());
                o.extend_from_slice(&data);
            }
            Self::VideoData(d) => {
                if d.sample.len() > MAX_PACKET_SAMPLE {
                    return Err(Error::TooLong("sample"));
                }
                header(
                    &mut o,
                    VIDEO_DATA_LEN + d.sample.len(),
                    packet_type::VIDEO_DATA,
                )?;
                o.extend_from_slice(&[d.presentation_id, d.version, d.flags, d.reserved]);
                o.extend_from_slice(&d.hns_timestamp.to_le_bytes());
                o.extend_from_slice(&d.hns_duration.to_le_bytes());
                o.extend_from_slice(&d.current_packet_index.to_le_bytes());
                o.extend_from_slice(&d.packets_in_sample.to_le_bytes());
                o.extend_from_slice(&d.sample_number.to_le_bytes());
                let n = u32::try_from(d.sample.len()).map_err(|_| Error::TooLong("sample"))?;
                o.extend_from_slice(&n.to_le_bytes());
                o.extend_from_slice(&d.sample);
            }
        }
        Ok(o)
    }

    /// Decode one message. The message is the `cbSize` octets the header states; octets after
    /// them are ignored (the dumps of 4.1, 4.3 and 4.4 carry one).
    ///
    /// # Errors
    /// [`Error::Truncated`] when the buffer is shorter than `cbSize` or the header;
    /// [`Error::Invalid`] when `cbSize` does not match the length the packet type and its own
    /// length fields give, or is below the type's fixed size, or a notification of type 1 holds
    /// data or one of type 2 does not hold exactly a frame rate override;
    /// [`Error::Unsupported`] for a `PacketType` the specification does not list.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Rd { b: data };
        let cb = r.u32()? as usize;
        let ty = r.u32()?;
        if cb < HEADER_LEN {
            return Err(Error::Invalid("cbSize"));
        }
        if data.len() < cb {
            return Err(Error::Truncated);
        }
        let mut r = Rd {
            b: &data[HEADER_LEN..cb],
        };
        match ty {
            packet_type::PRESENTATION_REQUEST => Self::decode_request(&mut r, cb),
            packet_type::PRESENTATION_RESPONSE => {
                if cb != PRESENTATION_RESPONSE_LEN {
                    return Err(Error::Invalid("response length"));
                }
                Ok(Self::PresentationResponse(PresentationResponse {
                    presentation_id: r.u8()?,
                    response_flags: r.u8()?,
                    result_flags: r.u16()?,
                }))
            }
            packet_type::CLIENT_NOTIFICATION => Self::decode_notification(&mut r, cb),
            packet_type::VIDEO_DATA => Self::decode_data(&mut r, cb),
            _ => Err(Error::Unsupported("packet type")),
        }
    }

    fn decode_request(r: &mut Rd<'_>, cb: usize) -> Result<Self, Error> {
        if cb < PRESENTATION_REQUEST_LEN {
            return Err(Error::Invalid("request length"));
        }
        let presentation_id = r.u8()?;
        let version = r.u8()?;
        let command = r.u8()?;
        let frame_rate = r.u8()?;
        let average_bitrate_kbps = r.u16()?;
        let reserved = r.u16()?;
        let source_width = r.u32()?;
        let source_height = r.u32()?;
        let scaled_width = r.u32()?;
        let scaled_height = r.u32()?;
        let hns_timestamp_offset = r.u64()?;
        let geometry_mapping_id = r.u64()?;
        let mut video_subtype_id = [0u8; 16];
        video_subtype_id.copy_from_slice(r.take(16)?);
        let extra = r.u32()? as usize;
        if extra != r.b.len() || extra > MAX_EXTRA {
            return Err(Error::Invalid("cbExtra"));
        }
        Ok(Self::PresentationRequest(PresentationRequest {
            presentation_id,
            version,
            command,
            frame_rate,
            average_bitrate_kbps,
            reserved,
            source_width,
            source_height,
            scaled_width,
            scaled_height,
            hns_timestamp_offset,
            geometry_mapping_id,
            video_subtype_id,
            extra_data: r.b.to_vec(),
        }))
    }

    fn decode_notification(r: &mut Rd<'_>, cb: usize) -> Result<Self, Error> {
        if cb < CLIENT_NOTIFICATION_LEN {
            return Err(Error::Invalid("notification length"));
        }
        let presentation_id = r.u8()?;
        let ty = r.u8()?;
        let reserved = r.u16()?;
        let n = r.u32()? as usize;
        if n != r.b.len() || n > MAX_EXTRA {
            return Err(Error::Invalid("cbData"));
        }
        let notification = match ty {
            NOTIFICATION_NETWORK_ERROR => {
                if n != 0 {
                    return Err(Error::Invalid("network error data"));
                }
                Notification::NetworkError
            }
            NOTIFICATION_FRAME_RATE_OVERRIDE => {
                if n != FRAMERATE_OVERRIDE_LEN {
                    return Err(Error::Invalid("frame rate override length"));
                }
                Notification::FrameRateOverride(FramerateOverride {
                    flags: r.u32()?,
                    desired_frame_rate: r.u32()?,
                    reserved1: r.u32()?,
                    reserved2: r.u32()?,
                })
            }
            other => Notification::Other {
                notification_type: other,
                data: r.b.to_vec(),
            },
        };
        Ok(Self::ClientNotification(ClientNotification {
            presentation_id,
            notification,
            reserved,
        }))
    }

    fn decode_data(r: &mut Rd<'_>, cb: usize) -> Result<Self, Error> {
        if cb < VIDEO_DATA_LEN {
            return Err(Error::Invalid("video data length"));
        }
        let presentation_id = r.u8()?;
        let version = r.u8()?;
        let flags = r.u8()?;
        let reserved = r.u8()?;
        let hns_timestamp = r.u64()?;
        let hns_duration = r.u64()?;
        let current_packet_index = r.u16()?;
        let packets_in_sample = r.u16()?;
        let sample_number = r.u32()?;
        let n = r.u32()? as usize;
        if n != r.b.len() || n > MAX_PACKET_SAMPLE {
            return Err(Error::Invalid("cbSample"));
        }
        Ok(Self::VideoData(VideoData {
            presentation_id,
            version,
            flags,
            reserved,
            hns_timestamp,
            hns_duration,
            current_packet_index,
            packets_in_sample,
            sample_number,
            sample: r.b.to_vec(),
        }))
    }
}

// ---------------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------------

/// Bounds for a [`VideoClient`]. All are chosen; the specification states only the scaled size
/// maxima (1920 by 1080).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoLimits {
    /// Largest reassembled sample, in octets.
    pub max_sample: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Most messages held in the outgoing queue.
    pub max_outgoing: usize,
    /// Largest `ScaledWidth` accepted (the specification's 1920).
    pub max_scaled_width: u32,
    /// Largest `ScaledHeight` accepted (the specification's 1080).
    pub max_scaled_height: u32,
}

impl Default for VideoLimits {
    fn default() -> Self {
        Self {
            max_sample: 16 * 1024 * 1024,
            max_events: 256,
            max_outgoing: 64,
            max_scaled_width: 1920,
            max_scaled_height: 1080,
        }
    }
}

/// A reassembled sample, handed to the [`VideoSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoSample {
    /// `PresentationId`.
    pub presentation_id: u8,
    /// `SampleNumber`.
    pub sample_number: u32,
    /// `hnsTimestamp` of the first packet, when `HAS_TIMESTAMPS` is set there.
    pub hns_timestamp: Option<u64>,
    /// `hnsDuration` of the first packet.
    pub hns_duration: u64,
    /// `KEYFRAME` of the first packet.
    pub keyframe: bool,
    /// `NEW_FRAMERATE` of the first packet.
    pub new_frame_rate: bool,
    /// The sample octets, opaque (H.264 for [`MF_VIDEO_FORMAT_H264`]).
    pub data: Vec<u8>,
}

/// The decoding and rendering side, supplied by the caller. The crate decodes nothing.
pub trait VideoSink {
    /// A presentation starts (3.2.5.1: initialize the decoder and renderer). Return `false` to
    /// refuse; no response is then sent and the server does not stream.
    fn start(&mut self, request: &PresentationRequest) -> bool;
    /// One whole sample, in order.
    fn sample(&mut self, sample: &VideoSample);
    /// The presentation ended (3.2.5.1: terminate its objects), by the server's stop or because
    /// the control channel closed.
    fn stop(&mut self, presentation_id: u8);
}

/// Something the driver saw that the caller may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A presentation started and the response was sent.
    Started(u8),
    /// The sink refused a start; no response was sent.
    StartRefused(u8),
    /// A presentation stopped.
    Stopped(u8),
    /// A valid message that does not fit the state or the limits was ignored (3.1.5.1, 3.2.5.1).
    Ignored(&'static str),
    /// A malformed message arrived; the channel is to be closed (3.1.5.1).
    Malformed,
    /// A packet was missing or out of order; a Network Error notification was queued and the
    /// partial sample dropped.
    PacketLoss(u32),
}

struct Pending {
    sample_number: u32,
    total: u16,
    next: u16,
    first: VideoData,
    buf: Vec<u8>,
}

struct Driver {
    limits: VideoLimits,
    sink: Box<dyn VideoSink>,
    active: Option<u8>,
    control: Option<u32>,
    pending: Option<Pending>,
    last_sample: Option<u32>,
    failed: bool,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
}

impl Driver {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn queue(&mut self, m: &Message) {
        if let Ok(b) = m.encode() {
            if self.out.len() >= self.limits.max_outgoing {
                self.out.pop_front();
            }
            self.out.push_back(b);
        }
    }

    fn loss(&mut self, id: u8, sample_number: u32) {
        self.pending = None;
        self.event(Event::PacketLoss(sample_number));
        self.queue(&Message::ClientNotification(ClientNotification {
            presentation_id: id,
            notification: Notification::NetworkError,
            reserved: 0,
        }));
    }

    fn control_message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let msg = match Message::decode(data) {
            Ok(m) => m,
            Err(Error::Unsupported(_)) => {
                self.event(Event::Ignored("packet type"));
                return Vec::new();
            }
            Err(_) => {
                self.failed = true;
                self.event(Event::Malformed);
                return Vec::new();
            }
        };
        let Message::PresentationRequest(req) = msg else {
            self.event(Event::Ignored(
                "message not sent by a server on the control channel",
            ));
            return Vec::new();
        };
        match req.command {
            COMMAND_START => self.start(&req),
            COMMAND_STOP => {
                if self.active == Some(req.presentation_id) {
                    self.active = None;
                    self.pending = None;
                    self.last_sample = None;
                    self.sink.stop(req.presentation_id);
                    self.event(Event::Stopped(req.presentation_id));
                } else {
                    self.event(Event::Ignored("stop for no active presentation"));
                }
                Vec::new()
            }
            _ => {
                self.event(Event::Ignored("command"));
                Vec::new()
            }
        }
    }

    fn start(&mut self, req: &PresentationRequest) -> Vec<Vec<u8>> {
        if self.active.is_some() {
            self.event(Event::Ignored("start while a presentation is active"));
            return Vec::new();
        }
        if req.scaled_width == 0
            || req.scaled_height == 0
            || req.scaled_width > self.limits.max_scaled_width
            || req.scaled_height > self.limits.max_scaled_height
        {
            self.event(Event::Ignored("scaled size"));
            return Vec::new();
        }
        if !self.sink.start(req) {
            self.event(Event::StartRefused(req.presentation_id));
            return Vec::new();
        }
        self.active = Some(req.presentation_id);
        self.pending = None;
        self.last_sample = None;
        self.event(Event::Started(req.presentation_id));
        Message::PresentationResponse(PresentationResponse {
            presentation_id: req.presentation_id,
            response_flags: 0,
            result_flags: 0,
        })
        .encode()
        .map(|b| alloc::vec![b])
        .unwrap_or_default()
    }

    fn data_message(&mut self, data: &[u8]) {
        let d = match Message::decode(data) {
            Ok(Message::VideoData(d)) => d,
            Ok(_) => {
                self.event(Event::Ignored("message not sent on the data channel"));
                return;
            }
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
        let Some(id) = self.active else {
            self.event(Event::Ignored("video data with no active presentation"));
            return;
        };
        if d.presentation_id != id {
            self.event(Event::Ignored("video data for another presentation"));
            return;
        }
        if d.packets_in_sample == 0
            || d.current_packet_index == 0
            || d.current_packet_index > d.packets_in_sample
        {
            self.event(Event::Ignored("packet index"));
            return;
        }
        if d.current_packet_index == 1 {
            let mut reported = false;
            if let Some(p) = self.pending.take() {
                // The previous sample never completed.
                self.loss(id, p.sample_number);
                reported = true;
            }
            self.begin(id, d, reported);
        } else {
            self.continue_sample(id, &d);
        }
    }

    fn begin(&mut self, id: u8, d: VideoData, reported: bool) {
        let gap = self
            .last_sample
            .is_some_and(|last| d.sample_number != last.wrapping_add(1));
        if gap && !reported {
            self.loss(id, d.sample_number);
        }
        self.last_sample = Some(d.sample_number);
        if d.packets_in_sample == 1 {
            self.deliver(&d, d.sample.clone());
            return;
        }
        if d.sample.len() > self.limits.max_sample {
            self.event(Event::Ignored("sample too large"));
            return;
        }
        self.pending = Some(Pending {
            sample_number: d.sample_number,
            total: d.packets_in_sample,
            next: 2,
            buf: d.sample.clone(),
            first: d,
        });
    }

    fn continue_sample(&mut self, id: u8, d: &VideoData) {
        let ok = self.pending.as_ref().is_some_and(|p| {
            p.sample_number == d.sample_number
                && p.total == d.packets_in_sample
                && p.next == d.current_packet_index
        });
        if !ok {
            self.loss(id, d.sample_number);
            return;
        }
        let Some(mut p) = self.pending.take() else {
            return;
        };
        if p.buf.len() + d.sample.len() > self.limits.max_sample {
            self.event(Event::Ignored("sample too large"));
            return;
        }
        p.buf.extend_from_slice(&d.sample);
        if p.next == p.total {
            self.deliver(&p.first, p.buf);
        } else {
            p.next += 1;
            self.pending = Some(p);
        }
    }

    fn deliver(&mut self, first: &VideoData, data: Vec<u8>) {
        let sample = VideoSample {
            presentation_id: first.presentation_id,
            sample_number: first.sample_number,
            hns_timestamp: (first.flags & DATA_FLAG_HAS_TIMESTAMPS != 0)
                .then_some(first.hns_timestamp),
            hns_duration: first.hns_duration,
            keyframe: first.flags & DATA_FLAG_KEYFRAME != 0,
            new_frame_rate: first.flags & DATA_FLAG_NEW_FRAMERATE != 0,
            data,
        };
        self.sink.sample(&sample);
    }

    fn control_closed(&mut self) {
        self.control = None;
        if let Some(id) = self.active.take() {
            self.pending = None;
            self.last_sample = None;
            self.sink.stop(id);
            self.event(Event::Stopped(id));
        }
    }
}

/// The video optimized remoting client: one handler per channel and the unprompted messages.
///
/// Clones share one driver. It is single-threaded (`Rc`); a method that would need the driver
/// while a [`VideoSink`] call has it borrowed returns its default instead of panicking.
#[derive(Clone)]
pub struct VideoClient {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for VideoClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("VideoClient")
                .field("active", &d.active)
                .finish(),
            Err(_) => f.write_str("VideoClient { busy }"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Control,
    Data,
}

struct Handler {
    inner: Rc<RefCell<Driver>>,
    role: Role,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return false;
        };
        if self.role == Role::Control {
            d.control = Some(channel_id);
        }
        true
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Control => d.control_message(data),
            Role::Data => {
                d.data_message(data);
                Vec::new()
            }
        }
    }

    fn closed(&mut self, _channel_id: u32) {
        if self.role != Role::Control {
            return;
        }
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.control_closed();
        }
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.failed)
    }
}

impl VideoClient {
    /// A client serving `sink` with the default limits.
    #[must_use]
    pub fn new(sink: Box<dyn VideoSink>) -> Self {
        Self::with_limits(sink, VideoLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(sink: Box<dyn VideoSink>, limits: VideoLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                sink,
                active: None,
                control: None,
                pending: None,
                last_sample: None,
                failed: false,
                out: VecDeque::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler to register under [`CONTROL_CHANNEL_NAME`].
    #[must_use]
    pub fn control_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Control,
        })
    }

    /// The handler to register under [`DATA_CHANNEL_NAME`].
    #[must_use]
    pub fn data_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Data,
        })
    }

    /// The channel id of the open control channel, on which [`Self::take_outgoing`] messages go.
    #[must_use]
    pub fn control_channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok().and_then(|d| d.control)
    }

    /// The presentation that is streaming, if any.
    #[must_use]
    pub fn active_presentation(&self) -> Option<u8> {
        self.inner.try_borrow().ok().and_then(|d| d.active)
    }

    /// Ask the server for a different frame rate (2.2.1.4, 2.2.1.5): `Some(n)` for an override
    /// to `n` frames per second (1 to 30), `None` for unrestricted. The notification waits in
    /// [`Self::take_outgoing`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when no presentation is streaming, `n` is outside 1 to 30, or the
    /// driver is busy.
    pub fn request_frame_rate(&self, frames_per_second: Option<u32>) -> Result<(), Error> {
        let f = match frames_per_second {
            Some(n) => FramerateOverride::limit_to(n)?,
            None => FramerateOverride::unrestricted(),
        };
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let id = d.active.ok_or(Error::Invalid("no active presentation"))?;
        d.queue(&Message::ClientNotification(ClientNotification {
            presentation_id: id,
            notification: Notification::FrameRateOverride(f),
            reserved: 0,
        }));
        Ok(())
    }

    /// Messages for the control channel that the driver produced unprompted (Network Error and
    /// frame rate notifications), oldest first.
    #[must_use]
    pub fn take_outgoing(&self) -> Vec<Vec<u8>> {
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

    /// True once a malformed message was seen: communication is to end (3.1.5.1).
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.failed)
    }
}
