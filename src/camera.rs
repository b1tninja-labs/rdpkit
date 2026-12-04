//! Video capture device redirection (MS-RDPECAM): the PDUs of the device enumeration channel and
//! the device channels, and a sans-I/O client driver over [`crate::dvc_manager`].
//!
//! Layouts: 2.2.1 (`SHARED_MSG_HEADER`), 2.2.2.1 to 2.2.2.4 (enumeration channel), 2.2.3.1 to
//! 2.2.3.20 (device channels) with `STREAM_DESCRIPTION` (2.2.3.6.1), `MEDIA_TYPE_DESCRIPTION`
//! (2.2.3.8.1), `START_STREAM_INFO` (2.2.3.11.1), `PROPERTY_DESCRIPTION` (2.2.3.17.1) and
//! `PROPERTY_VALUE` (2.2.3.19.1). The annotated dumps of section 4 are the test vectors.
//!
//! All integers are little-endian. `DeviceName` is UTF-16LE and `VirtualChannelName` ANSI, both
//! NUL-terminated (the 4.2.1 dump); this module accepts only ASCII channel names. A decoder reads
//! the message exactly: octets after the last field are an error, because the client derives the
//! element count from the message size (3.2.5.12).
//!
//! # The driver
//!
//! [`CameraClient`] serves cameras the caller describes ([`CameraDevice`]) through a
//! [`CameraBackend`] each. The crate captures nothing and decodes no codec: a sample is opaque
//! octets of the negotiated [`MediaType`]. The driver implements the client side of the version
//! negotiation (1.3.1), New Device and Device Removal (1.3.2, 1.3.3) and the per-device state
//! machine of 3.1.1 (Deactivated, Activated, Streaming, with the activation count).
//!
//! Registration: register [`CameraClient::enumerator_handler`] under
//! [`ENUMERATOR_CHANNEL_NAME`]; for each device register the handler [`CameraClient::add_device`]
//! returns under the device's channel name, before sending the notification. The enumerator
//! handler sends the Select Version Request itself right after the create response and the Device
//! Added Notifications after the response. Messages the driver must send unprompted (a device
//! added or removed later, a sample that became ready) wait in
//! [`CameraClient::take_enumerator_outgoing`] and [`CameraClient::take_outgoing`]; send them on
//! [`CameraClient::enumerator_channel_id`] and [`CameraClient::device_channel_id`].
//!
//! A [`DvcHandler`] cannot return an error, so failures are an [`Event`]; a bad request on a
//! device channel is answered with an Error Response (or a Sample Error Response) and never
//! panics. Every size is bounded by [`CameraLimits`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// Name of the device enumeration channel (2.1), without its NUL.
pub const ENUMERATOR_CHANNEL_NAME: &[u8] = b"RDCamera_Device_Enumerator";
/// Highest protocol version (2.2.1: the Version field is 1 or 2).
pub const MAX_VERSION: u8 = 2;
/// Longest device channel name this module accepts, in characters without the NUL (2.1 says "a
/// maximum of 256 characters"; whether the NUL counts is unverified).
pub const MAX_CHANNEL_NAME: usize = 256;
/// Longest `DeviceName` this module encodes or decodes, in UTF-16 code units without the NUL
/// (chosen; the specification states no bound).
pub const MAX_DEVICE_NAME_UNITS: usize = 512;

/// `MessageId` values (2.2.1).
pub mod message_id {
    /// Success Response.
    pub const SUCCESS_RESPONSE: u8 = 0x01;
    /// Error Response.
    pub const ERROR_RESPONSE: u8 = 0x02;
    /// Select Version Request.
    pub const SELECT_VERSION_REQUEST: u8 = 0x03;
    /// Select Version Response.
    pub const SELECT_VERSION_RESPONSE: u8 = 0x04;
    /// Device Added Notification.
    pub const DEVICE_ADDED: u8 = 0x05;
    /// Device Removed Notification.
    pub const DEVICE_REMOVED: u8 = 0x06;
    /// Activate Device Request.
    pub const ACTIVATE_DEVICE: u8 = 0x07;
    /// Deactivate Device Request.
    pub const DEACTIVATE_DEVICE: u8 = 0x08;
    /// Stream List Request.
    pub const STREAM_LIST_REQUEST: u8 = 0x09;
    /// Stream List Response.
    pub const STREAM_LIST_RESPONSE: u8 = 0x0A;
    /// Media Type List Request.
    pub const MEDIA_TYPE_LIST_REQUEST: u8 = 0x0B;
    /// Media Type List Response.
    pub const MEDIA_TYPE_LIST_RESPONSE: u8 = 0x0C;
    /// Current Media Type Request.
    pub const CURRENT_MEDIA_TYPE_REQUEST: u8 = 0x0D;
    /// Current Media Type Response.
    pub const CURRENT_MEDIA_TYPE_RESPONSE: u8 = 0x0E;
    /// Start Streams Request.
    pub const START_STREAMS: u8 = 0x0F;
    /// Stop Streams Request.
    pub const STOP_STREAMS: u8 = 0x10;
    /// Sample Request.
    pub const SAMPLE_REQUEST: u8 = 0x11;
    /// Sample Response.
    pub const SAMPLE_RESPONSE: u8 = 0x12;
    /// Sample Error Response.
    pub const SAMPLE_ERROR_RESPONSE: u8 = 0x13;
    /// Property List Request (version 2 only).
    pub const PROPERTY_LIST_REQUEST: u8 = 0x14;
    /// Property List Response (version 2 only).
    pub const PROPERTY_LIST_RESPONSE: u8 = 0x15;
    /// Property Value Request (version 2 only).
    pub const PROPERTY_VALUE_REQUEST: u8 = 0x16;
    /// Property Value Response (version 2 only).
    pub const PROPERTY_VALUE_RESPONSE: u8 = 0x17;
    /// Set Property Value Request (version 2 only).
    pub const SET_PROPERTY_VALUE: u8 = 0x18;
}

/// An `ErrorCode` of the Error Response and the Sample Error Response (2.2.3.2). Any value is
/// carried; the associated constants are the ones the specification lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    /// `UnexpectedError`.
    pub const UNEXPECTED_ERROR: Self = Self(1);
    /// `InvalidMessage`: malformed, or an unexpected version or message type.
    pub const INVALID_MESSAGE: Self = Self(2);
    /// `NotInitialized`: for example a request to a deactivated device.
    pub const NOT_INITIALIZED: Self = Self(3);
    /// `InvalidRequest`: invalid in the current state.
    pub const INVALID_REQUEST: Self = Self(4);
    /// `InvalidStreamNumber`.
    pub const INVALID_STREAM_NUMBER: Self = Self(5);
    /// `InvalidMediaType`.
    pub const INVALID_MEDIA_TYPE: Self = Self(6);
    /// `OutOfMemory`.
    pub const OUT_OF_MEMORY: Self = Self(7);
    /// `ItemNotFound` (version 2): the property is not supported.
    pub const ITEM_NOT_FOUND: Self = Self(8);
    /// `SetNotFound` (version 2): the property set is not supported.
    pub const SET_NOT_FOUND: Self = Self(9);
    /// `OperationNotSupported` (version 2).
    pub const OPERATION_NOT_SUPPORTED: Self = Self(10);
}

/// `FrameSourceTypes` flag: color data (2.2.3.6.1).
pub const FRAME_SOURCE_COLOR: u16 = 0x0001;
/// `FrameSourceTypes` flag: infrared data.
pub const FRAME_SOURCE_INFRARED: u16 = 0x0002;
/// `FrameSourceTypes` flag: custom data.
pub const FRAME_SOURCE_CUSTOM: u16 = 0x0008;
/// `StreamCategory` value `Capture`.
pub const STREAM_CATEGORY_CAPTURE: u8 = 0x01;

/// One `STREAM_DESCRIPTION` (2.2.3.6.1), five octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamDescription {
    /// `FrameSourceTypes`, a combination of the `FRAME_SOURCE_*` flags.
    pub frame_source_types: u16,
    /// `StreamCategory`, [`STREAM_CATEGORY_CAPTURE`].
    pub stream_category: u8,
    /// `Selected`: the stream is currently selected to produce data.
    pub selected: bool,
    /// `CanBeShared`.
    pub can_be_shared: bool,
}

/// The `Format` of a `MEDIA_TYPE_DESCRIPTION` (2.2.3.8.1). Any octet is carried; the associated
/// constants are the listed codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format(pub u8);

impl Format {
    /// H.264, start codes and interleaved SPS/PPS, one picture per sample.
    pub const H264: Self = Self(1);
    /// Motion JPEG.
    pub const MJPG: Self = Self(2);
    /// YUY2.
    pub const YUY2: Self = Self(3);
    /// NV12.
    pub const NV12: Self = Self(4);
    /// I420 (YV12 with the U and V planes swapped).
    pub const I420: Self = Self(5);
    /// RGB, 24 bits per pixel.
    pub const RGB24: Self = Self(6);
    /// RGB, 32 bits per pixel.
    pub const RGB32: Self = Self(7);

    /// Whether the specification lists this value.
    #[must_use]
    pub fn is_listed(self) -> bool {
        (1..=7).contains(&self.0)
    }
}

/// `MEDIA_TYPE_DESCRIPTION` flag: the samples should be decoded on the server.
pub const MEDIA_FLAG_DECODING_REQUIRED: u8 = 0x01;
/// `MEDIA_TYPE_DESCRIPTION` flag: the images are bottom-up.
pub const MEDIA_FLAG_BOTTOM_UP_IMAGE: u8 = 0x02;

/// Size of a `MEDIA_TYPE_DESCRIPTION` on the wire (2.2.3.10 says 26 octets).
pub const MEDIA_TYPE_SIZE: usize = 26;

/// One `MEDIA_TYPE_DESCRIPTION` (2.2.3.8.1), 26 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaType {
    /// `Format`.
    pub format: Format,
    /// `Width` in pixels.
    pub width: u32,
    /// `Height` in pixels.
    pub height: u32,
    /// `FrameRateNumerator`.
    pub frame_rate_numerator: u32,
    /// `FrameRateDenominator`.
    pub frame_rate_denominator: u32,
    /// `PixelAspectRatioNumerator`.
    pub pixel_aspect_ratio_numerator: u32,
    /// `PixelAspectRatioDenominator`.
    pub pixel_aspect_ratio_denominator: u32,
    /// `Flags`, a combination of the `MEDIA_FLAG_*` flags.
    pub flags: u8,
}

/// One `START_STREAM_INFO` (2.2.3.11.1), 27 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartStreamInfo {
    /// `StreamIndex`, an index into the Stream List Response.
    pub stream_index: u8,
    /// The format the stream must produce.
    pub media_type: MediaType,
}

/// `PropertySet` value `CameraControl` (2.2.3.17.1).
pub const PROPERTY_SET_CAMERA_CONTROL: u8 = 1;
/// `PropertySet` value `VideoProcAmp`.
pub const PROPERTY_SET_VIDEO_PROC_AMP: u8 = 2;
/// `PROPERTY_DESCRIPTION` capability: manual control.
pub const PROPERTY_CAP_MANUAL: u8 = 0x01;
/// `PROPERTY_DESCRIPTION` capability: automatic control.
pub const PROPERTY_CAP_AUTO: u8 = 0x02;
/// `PROPERTY_VALUE` mode: set manually.
pub const PROPERTY_MODE_MANUAL: u8 = 0x01;
/// `PROPERTY_VALUE` mode: set automatically.
pub const PROPERTY_MODE_AUTO: u8 = 0x02;

/// One `PROPERTY_DESCRIPTION` (2.2.3.17.1), 19 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyDescription {
    /// `PropertySet`.
    pub property_set: u8,
    /// `PropertyId` within the set.
    pub property_id: u8,
    /// `Capabilities`, a combination of `PROPERTY_CAP_*`.
    pub capabilities: u8,
    /// `MinValue`.
    pub min_value: i32,
    /// `MaxValue`.
    pub max_value: i32,
    /// `Step`.
    pub step: i32,
    /// `DefaultValue`.
    pub default_value: i32,
}

/// One `PROPERTY_VALUE` (2.2.3.19.1), five octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyValue {
    /// `Mode`, `PROPERTY_MODE_MANUAL` or `PROPERTY_MODE_AUTO`.
    pub mode: u8,
    /// `Value`.
    pub value: i32,
}

/// One message without its header version, which [`Message`] carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// Select Version Request (2.2.2.1): the header version is the highest the client supports.
    SelectVersionRequest,
    /// Select Version Response (2.2.2.2): the header version is the one selected.
    SelectVersionResponse,
    /// Device Added Notification (2.2.2.3).
    DeviceAdded {
        /// `DeviceName`, the display name.
        device_name: String,
        /// `VirtualChannelName`, the device channel.
        channel_name: String,
    },
    /// Device Removed Notification (2.2.2.4).
    DeviceRemoved {
        /// `VirtualChannelName`.
        channel_name: String,
    },
    /// Success Response (2.2.3.1).
    Success,
    /// Error Response (2.2.3.2).
    ErrorResponse {
        /// `ErrorCode`.
        code: ErrorCode,
    },
    /// Activate Device Request (2.2.3.3).
    ActivateDevice,
    /// Deactivate Device Request (2.2.3.4).
    DeactivateDevice,
    /// Stream List Request (2.2.3.5).
    StreamListRequest,
    /// Stream List Response (2.2.3.6): one to 255 descriptions.
    StreamListResponse(Vec<StreamDescription>),
    /// Media Type List Request (2.2.3.7).
    MediaTypeListRequest {
        /// `StreamIndex`.
        stream_index: u8,
    },
    /// Media Type List Response (2.2.3.8): one or more descriptions.
    MediaTypeListResponse(Vec<MediaType>),
    /// Current Media Type Request (2.2.3.9).
    CurrentMediaTypeRequest {
        /// `StreamIndex`.
        stream_index: u8,
    },
    /// Current Media Type Response (2.2.3.10).
    CurrentMediaTypeResponse(MediaType),
    /// Start Streams Request (2.2.3.11): one to 255 entries.
    StartStreams(Vec<StartStreamInfo>),
    /// Stop Streams Request (2.2.3.12).
    StopStreams,
    /// Sample Request (2.2.3.13).
    SampleRequest {
        /// `StreamIndex`.
        stream_index: u8,
    },
    /// Sample Response (2.2.3.14).
    SampleResponse {
        /// `StreamIndex`.
        stream_index: u8,
        /// `Sample`, opaque octets of the started format.
        sample: Vec<u8>,
    },
    /// Sample Error Response (2.2.3.15).
    SampleError {
        /// `StreamIndex`.
        stream_index: u8,
        /// `ErrorCode`.
        code: ErrorCode,
    },
    /// Property List Request (2.2.3.16, version 2).
    PropertyListRequest,
    /// Property List Response (2.2.3.17, version 2): zero or more descriptions.
    PropertyListResponse(Vec<PropertyDescription>),
    /// Property Value Request (2.2.3.18, version 2).
    PropertyValueRequest {
        /// `PropertySet`.
        property_set: u8,
        /// `PropertyId`.
        property_id: u8,
    },
    /// Property Value Response (2.2.3.19, version 2).
    PropertyValueResponse(PropertyValue),
    /// Set Property Value Request (2.2.3.20, version 2).
    SetPropertyValue {
        /// `PropertySet`.
        property_set: u8,
        /// `PropertyId`.
        property_id: u8,
        /// `PropertyValue`.
        value: PropertyValue,
    },
}

/// A complete message: the `SHARED_MSG_HEADER` version and the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// `Version`, 1 or 2 (2.2.1).
    pub version: u8,
    /// The message.
    pub pdu: Pdu,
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
    fn i32(&mut self) -> Result<i32, Error> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn flag(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Invalid("boolean octet")),
        }
    }
    fn end(&self) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("octets after the last field"))
        }
    }
    fn media_type(&mut self) -> Result<MediaType, Error> {
        Ok(MediaType {
            format: Format(self.u8()?),
            width: self.u32()?,
            height: self.u32()?,
            frame_rate_numerator: self.u32()?,
            frame_rate_denominator: self.u32()?,
            pixel_aspect_ratio_numerator: self.u32()?,
            pixel_aspect_ratio_denominator: self.u32()?,
            flags: self.u8()?,
        })
    }
    fn property_value(&mut self) -> Result<PropertyValue, Error> {
        Ok(PropertyValue {
            mode: self.u8()?,
            value: self.i32()?,
        })
    }
    /// An ANSI channel name: ASCII, non-empty, at most [`MAX_CHANNEL_NAME`], NUL-terminated.
    fn channel_name(&mut self) -> Result<String, Error> {
        let n = self
            .b
            .iter()
            .position(|&c| c == 0)
            .ok_or(Error::Truncated)?;
        let raw = self.take(n + 1)?;
        let name = &raw[..n];
        if name.is_empty() || n > MAX_CHANNEL_NAME || !name.is_ascii() {
            return Err(Error::Invalid("channel name"));
        }
        Ok(name.iter().map(|&c| char::from(c)).collect())
    }
    /// A NUL-terminated UTF-16LE string of at most [`MAX_DEVICE_NAME_UNITS`] units.
    fn device_name(&mut self) -> Result<String, Error> {
        let mut units = Vec::new();
        loop {
            let u = self.u16()?;
            if u == 0 {
                break;
            }
            if units.len() == MAX_DEVICE_NAME_UNITS {
                return Err(Error::Invalid("device name"));
            }
            units.push(u);
        }
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| Error::Invalid("device name"))
    }
}

fn put_media_type(o: &mut Vec<u8>, m: &MediaType) {
    o.push(m.format.0);
    for v in [
        m.width,
        m.height,
        m.frame_rate_numerator,
        m.frame_rate_denominator,
        m.pixel_aspect_ratio_numerator,
        m.pixel_aspect_ratio_denominator,
    ] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.push(m.flags);
}

fn put_property_value(o: &mut Vec<u8>, v: PropertyValue) {
    o.push(v.mode);
    o.extend_from_slice(&v.value.to_le_bytes());
}

fn put_channel_name(o: &mut Vec<u8>, name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > MAX_CHANNEL_NAME || !name.is_ascii() || name.contains('\0') {
        return Err(Error::Invalid("channel name"));
    }
    o.extend_from_slice(name.as_bytes());
    o.push(0);
    Ok(())
}

fn count(n: usize, min: usize, max: usize, what: &'static str) -> Result<(), Error> {
    if n < min || n > max {
        Err(Error::Invalid(what))
    } else {
        Ok(())
    }
}

impl Pdu {
    /// The `MessageId` of this message.
    #[must_use]
    pub fn message_id(&self) -> u8 {
        use message_id as m;
        match self {
            Self::SelectVersionRequest => m::SELECT_VERSION_REQUEST,
            Self::SelectVersionResponse => m::SELECT_VERSION_RESPONSE,
            Self::DeviceAdded { .. } => m::DEVICE_ADDED,
            Self::DeviceRemoved { .. } => m::DEVICE_REMOVED,
            Self::Success => m::SUCCESS_RESPONSE,
            Self::ErrorResponse { .. } => m::ERROR_RESPONSE,
            Self::ActivateDevice => m::ACTIVATE_DEVICE,
            Self::DeactivateDevice => m::DEACTIVATE_DEVICE,
            Self::StreamListRequest => m::STREAM_LIST_REQUEST,
            Self::StreamListResponse(_) => m::STREAM_LIST_RESPONSE,
            Self::MediaTypeListRequest { .. } => m::MEDIA_TYPE_LIST_REQUEST,
            Self::MediaTypeListResponse(_) => m::MEDIA_TYPE_LIST_RESPONSE,
            Self::CurrentMediaTypeRequest { .. } => m::CURRENT_MEDIA_TYPE_REQUEST,
            Self::CurrentMediaTypeResponse(_) => m::CURRENT_MEDIA_TYPE_RESPONSE,
            Self::StartStreams(_) => m::START_STREAMS,
            Self::StopStreams => m::STOP_STREAMS,
            Self::SampleRequest { .. } => m::SAMPLE_REQUEST,
            Self::SampleResponse { .. } => m::SAMPLE_RESPONSE,
            Self::SampleError { .. } => m::SAMPLE_ERROR_RESPONSE,
            Self::PropertyListRequest => m::PROPERTY_LIST_REQUEST,
            Self::PropertyListResponse(_) => m::PROPERTY_LIST_RESPONSE,
            Self::PropertyValueRequest { .. } => m::PROPERTY_VALUE_REQUEST,
            Self::PropertyValueResponse(_) => m::PROPERTY_VALUE_RESPONSE,
            Self::SetPropertyValue { .. } => m::SET_PROPERTY_VALUE,
        }
    }

    /// Whether the specification limits this message to version 2.
    #[must_use]
    pub fn version_2_only(&self) -> bool {
        (message_id::PROPERTY_LIST_REQUEST..=message_id::SET_PROPERTY_VALUE)
            .contains(&self.message_id())
    }
}

impl Message {
    /// Encode the message: the two-octet header and the body.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 1 or 2, a list outside its stated count (1 to
    /// 255 streams or start entries, at least one media type), a channel name that is empty, not
    /// ASCII, holds NUL or is longer than [`MAX_CHANNEL_NAME`], or a device name holding NUL or
    /// longer than [`MAX_DEVICE_NAME_UNITS`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !(1..=MAX_VERSION).contains(&self.version) {
            return Err(Error::Invalid("version"));
        }
        let mut o = vec![self.version, self.pdu.message_id()];
        match &self.pdu {
            Pdu::SelectVersionRequest
            | Pdu::SelectVersionResponse
            | Pdu::Success
            | Pdu::ActivateDevice
            | Pdu::DeactivateDevice
            | Pdu::StreamListRequest
            | Pdu::StopStreams
            | Pdu::PropertyListRequest => {}
            Pdu::DeviceAdded {
                device_name,
                channel_name,
            } => {
                let units: Vec<u16> = device_name.encode_utf16().collect();
                if units.len() > MAX_DEVICE_NAME_UNITS || units.contains(&0) {
                    return Err(Error::Invalid("device name"));
                }
                for u in units.iter().chain(&[0]) {
                    o.extend_from_slice(&u.to_le_bytes());
                }
                put_channel_name(&mut o, channel_name)?;
            }
            Pdu::DeviceRemoved { channel_name } => put_channel_name(&mut o, channel_name)?,
            Pdu::ErrorResponse { code } => o.extend_from_slice(&code.0.to_le_bytes()),
            Pdu::StreamListResponse(list) => {
                count(list.len(), 1, 255, "stream count")?;
                for s in list {
                    o.extend_from_slice(&s.frame_source_types.to_le_bytes());
                    o.push(s.stream_category);
                    o.push(u8::from(s.selected));
                    o.push(u8::from(s.can_be_shared));
                }
            }
            Pdu::MediaTypeListRequest { stream_index }
            | Pdu::CurrentMediaTypeRequest { stream_index }
            | Pdu::SampleRequest { stream_index } => o.push(*stream_index),
            Pdu::MediaTypeListResponse(list) => {
                count(list.len(), 1, usize::MAX, "media type count")?;
                for m in list {
                    put_media_type(&mut o, m);
                }
            }
            Pdu::CurrentMediaTypeResponse(m) => put_media_type(&mut o, m),
            Pdu::StartStreams(list) => {
                count(list.len(), 1, 255, "start stream count")?;
                for s in list {
                    o.push(s.stream_index);
                    put_media_type(&mut o, &s.media_type);
                }
            }
            Pdu::SampleResponse {
                stream_index,
                sample,
            } => {
                o.push(*stream_index);
                o.extend_from_slice(sample);
            }
            Pdu::SampleError { stream_index, code } => {
                o.push(*stream_index);
                o.extend_from_slice(&code.0.to_le_bytes());
            }
            Pdu::PropertyListResponse(list) => {
                for p in list {
                    o.extend_from_slice(&[p.property_set, p.property_id, p.capabilities]);
                    for v in [p.min_value, p.max_value, p.step, p.default_value] {
                        o.extend_from_slice(&v.to_le_bytes());
                    }
                }
            }
            Pdu::PropertyValueRequest {
                property_set,
                property_id,
            } => o.extend_from_slice(&[*property_set, *property_id]),
            Pdu::PropertyValueResponse(v) => put_property_value(&mut o, *v),
            Pdu::SetPropertyValue {
                property_set,
                property_id,
                value,
            } => {
                o.extend_from_slice(&[*property_set, *property_id]);
                put_property_value(&mut o, *value);
            }
        }
        Ok(o)
    }

    /// Decode one whole message, in either direction.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the message ends inside a field; [`Error::Invalid`] for a
    /// version other than 1 or 2, an unknown `MessageId`, a list whose octet count is not a whole
    /// number of elements or outside 1 to 255 entries where the specification says so, a boolean
    /// octet other than 0 or 1, a malformed name, or octets after the last field.
    #[allow(clippy::too_many_lines)]
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        use message_id as m;
        let mut r = Rd { b: data };
        let version = r.u8()?;
        if !(1..=MAX_VERSION).contains(&version) {
            return Err(Error::Invalid("version"));
        }
        let id = r.u8()?;
        let pdu = match id {
            m::SUCCESS_RESPONSE => Pdu::Success,
            m::ERROR_RESPONSE => Pdu::ErrorResponse {
                code: ErrorCode(r.u32()?),
            },
            m::SELECT_VERSION_REQUEST => Pdu::SelectVersionRequest,
            m::SELECT_VERSION_RESPONSE => Pdu::SelectVersionResponse,
            m::DEVICE_ADDED => Pdu::DeviceAdded {
                device_name: r.device_name()?,
                channel_name: r.channel_name()?,
            },
            m::DEVICE_REMOVED => Pdu::DeviceRemoved {
                channel_name: r.channel_name()?,
            },
            m::ACTIVATE_DEVICE => Pdu::ActivateDevice,
            m::DEACTIVATE_DEVICE => Pdu::DeactivateDevice,
            m::STREAM_LIST_REQUEST => Pdu::StreamListRequest,
            m::STREAM_LIST_RESPONSE => {
                let n = whole(r.b.len(), 5, "stream list")?;
                count(n, 1, 255, "stream count")?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(StreamDescription {
                        frame_source_types: r.u16()?,
                        stream_category: r.u8()?,
                        selected: r.flag()?,
                        can_be_shared: r.flag()?,
                    });
                }
                Pdu::StreamListResponse(v)
            }
            m::MEDIA_TYPE_LIST_REQUEST => Pdu::MediaTypeListRequest {
                stream_index: r.u8()?,
            },
            m::MEDIA_TYPE_LIST_RESPONSE => {
                let n = whole(r.b.len(), MEDIA_TYPE_SIZE, "media type list")?;
                count(n, 1, usize::MAX, "media type count")?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(r.media_type()?);
                }
                Pdu::MediaTypeListResponse(v)
            }
            m::CURRENT_MEDIA_TYPE_REQUEST => Pdu::CurrentMediaTypeRequest {
                stream_index: r.u8()?,
            },
            m::CURRENT_MEDIA_TYPE_RESPONSE => Pdu::CurrentMediaTypeResponse(r.media_type()?),
            m::START_STREAMS => {
                let n = whole(r.b.len(), MEDIA_TYPE_SIZE + 1, "start streams")?;
                count(n, 1, 255, "start stream count")?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(StartStreamInfo {
                        stream_index: r.u8()?,
                        media_type: r.media_type()?,
                    });
                }
                Pdu::StartStreams(v)
            }
            m::STOP_STREAMS => Pdu::StopStreams,
            m::SAMPLE_REQUEST => Pdu::SampleRequest {
                stream_index: r.u8()?,
            },
            m::SAMPLE_RESPONSE => {
                let stream_index = r.u8()?;
                let sample = r.b.to_vec();
                r.b = &[];
                Pdu::SampleResponse {
                    stream_index,
                    sample,
                }
            }
            m::SAMPLE_ERROR_RESPONSE => Pdu::SampleError {
                stream_index: r.u8()?,
                code: ErrorCode(r.u32()?),
            },
            m::PROPERTY_LIST_REQUEST => Pdu::PropertyListRequest,
            m::PROPERTY_LIST_RESPONSE => {
                let n = whole(r.b.len(), 19, "property list")?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(PropertyDescription {
                        property_set: r.u8()?,
                        property_id: r.u8()?,
                        capabilities: r.u8()?,
                        min_value: r.i32()?,
                        max_value: r.i32()?,
                        step: r.i32()?,
                        default_value: r.i32()?,
                    });
                }
                Pdu::PropertyListResponse(v)
            }
            m::PROPERTY_VALUE_REQUEST => Pdu::PropertyValueRequest {
                property_set: r.u8()?,
                property_id: r.u8()?,
            },
            m::PROPERTY_VALUE_RESPONSE => Pdu::PropertyValueResponse(r.property_value()?),
            m::SET_PROPERTY_VALUE => Pdu::SetPropertyValue {
                property_set: r.u8()?,
                property_id: r.u8()?,
                value: r.property_value()?,
            },
            _ => return Err(Error::Invalid("message id")),
        };
        r.end()?;
        Ok(Self { version, pdu })
    }
}

fn whole(len: usize, size: usize, what: &'static str) -> Result<usize, Error> {
    if len % size == 0 {
        Ok(len / size)
    } else {
        Err(Error::Invalid(what))
    }
}

// ---------------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------------

/// Bounds for a [`CameraClient`]. All are chosen; the specification states none except the 255
/// streams of the stream list and start streams messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraLimits {
    /// Most devices at once.
    pub max_devices: usize,
    /// Most streams in one device (at most 255).
    pub max_streams: usize,
    /// Most media types in one stream.
    pub max_media_types: usize,
    /// Most properties in one device.
    pub max_properties: usize,
    /// Most Sample Requests held unanswered per device.
    pub max_pending_samples: usize,
    /// Largest sample the driver sends, in octets.
    pub max_sample: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Most messages held in an outgoing queue (enumerator, or one device).
    pub max_outgoing: usize,
}

impl Default for CameraLimits {
    fn default() -> Self {
        Self {
            max_devices: 16,
            max_streams: 16,
            max_media_types: 512,
            max_properties: 64,
            max_pending_samples: 8,
            max_sample: 8 * 1024 * 1024,
            max_events: 256,
            max_outgoing: 64,
        }
    }
}

/// The camera as the caller describes it: what the server learns from the enumeration requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraDevice {
    /// The display name (`DeviceName`).
    pub name: String,
    /// The device channel name (`VirtualChannelName`).
    pub channel_name: String,
    /// The streams, in the order of the Stream List Response.
    pub streams: Vec<StreamInfo>,
    /// The properties (version 2); may be empty.
    pub properties: Vec<PropertyDescription>,
}

/// One stream of a [`CameraDevice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    /// The description sent in the stream list.
    pub description: StreamDescription,
    /// The formats the stream offers; at least one.
    pub media_types: Vec<MediaType>,
    /// Index into `media_types` of the format selected at the start (the Current Media Type).
    pub current: usize,
}

/// What a [`CameraBackend`] says about a Sample Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleOutcome {
    /// A sample is ready now.
    Ready(Vec<u8>),
    /// None yet: the driver holds the request until [`CameraClient::push_sample`] or
    /// [`CameraClient::fail_sample`] (3.2.5.13, 2.2.3.14: a response is sent "when a new sample is
    /// ready").
    Pending,
    /// The sample could not be produced; a Sample Error Response carries the code.
    Failed(ErrorCode),
}

/// The capture side of one device, supplied by the caller. The crate captures nothing. An `Err`
/// becomes an Error Response with that code (a [`SampleOutcome::Failed`] a Sample Error
/// Response).
pub trait CameraBackend {
    /// The device is activated (3.2.5.5: verify it works, pre-fetch information). Called on the
    /// first of possibly several activations.
    ///
    /// # Errors
    /// The code of the Error Response.
    fn activate(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    /// The last activation was undone (3.2.5.21: free the resources).
    fn deactivate(&mut self) {}
    /// Start the streams in the formats listed; every index and format was checked against the
    /// device description.
    ///
    /// # Errors
    /// The code of the Error Response; the device stays Activated.
    fn start(&mut self, streams: &[StartStreamInfo]) -> Result<(), ErrorCode>;
    /// Stop all streams (3.2.5.15).
    ///
    /// # Errors
    /// The code of the Error Response; the device stays Streaming.
    fn stop(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    /// A sample of a started stream was requested.
    fn sample(&mut self, stream_index: u8) -> SampleOutcome;
    /// The current value of a property the description lists.
    ///
    /// # Errors
    /// The code of the Error Response. Default: `ItemNotFound`.
    fn property(&mut self, property_set: u8, property_id: u8) -> Result<PropertyValue, ErrorCode> {
        let _ = (property_set, property_id);
        Err(ErrorCode::ITEM_NOT_FOUND)
    }
    /// Set a property the description lists; the mode and, for manual mode, the range were
    /// checked against the description.
    ///
    /// # Errors
    /// The code of the Error Response. Default: `OperationNotSupported`.
    fn set_property(
        &mut self,
        property_set: u8,
        property_id: u8,
        value: PropertyValue,
    ) -> Result<(), ErrorCode> {
        let _ = (property_set, property_id, value);
        Err(ErrorCode::OPERATION_NOT_SUPPORTED)
    }
}

/// The state of a device (3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// Initial; requests other than Activate fail with `NotInitialized`.
    Deactivated,
    /// Activated and not streaming.
    Activated,
    /// Streaming; Sample Requests are accepted.
    Streaming,
}

/// Something the driver saw that the caller may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The version negotiation ended with this version.
    VersionSelected(u8),
    /// The version negotiation failed (the server selected a version above the client's, or one
    /// below 1) and the enumerator channel is to be closed.
    VersionRefused,
    /// A device channel was opened by the server.
    DeviceChannelOpened(String),
    /// A device channel closed; the device went back to Deactivated.
    DeviceChannelClosed(String),
    /// A device entered the Activated state from Deactivated.
    Activated(String),
    /// A device went back to Deactivated.
    Deactivated(String),
    /// Streams started on a device.
    StreamsStarted(String),
    /// Streams stopped on a device.
    StreamsStopped(String),
    /// A request could not be decoded or did not fit the version or the state; the answer carried
    /// this code.
    Rejected(String, ErrorCode),
}

struct Device {
    id: u32,
    desc: CameraDevice,
    backend: Box<dyn CameraBackend>,
    announced: bool,
    channel: Option<u32>,
    state: DeviceState,
    activations: u32,
    started: Vec<u8>,
    pending: VecDeque<u8>,
    outgoing: VecDeque<Vec<u8>>,
}

struct Driver {
    max_version: u8,
    limits: CameraLimits,
    version: Option<u8>,
    enumerator: Option<u32>,
    failed: bool,
    devices: Vec<Device>,
    next_id: u32,
    enum_out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
}

fn enc(version: u8, pdu: Pdu) -> Vec<u8> {
    // Every message built here is within the bounds `encode` checks.
    Message { version, pdu }.encode().unwrap_or_default()
}

fn valid_property(p: &PropertyDescription) -> bool {
    let top = match p.property_set {
        PROPERTY_SET_CAMERA_CONTROL => 6,
        PROPERTY_SET_VIDEO_PROC_AMP => 5,
        _ => return false,
    };
    (1..=top).contains(&p.property_id)
        && p.capabilities != 0
        && p.capabilities & !(PROPERTY_CAP_MANUAL | PROPERTY_CAP_AUTO) == 0
        && p.min_value <= p.max_value
}

impl Driver {
    fn push_event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn queue_enum(&mut self, msg: Vec<u8>) {
        if self.enum_out.len() >= self.limits.max_outgoing {
            self.enum_out.pop_front();
        }
        self.enum_out.push_back(msg);
    }

    fn announce(d: &Device, version: u8) -> Vec<u8> {
        enc(
            version,
            Pdu::DeviceAdded {
                device_name: d.desc.name.clone(),
                channel_name: d.desc.channel_name.clone(),
            },
        )
    }

    fn add_device(
        &mut self,
        desc: CameraDevice,
        backend: Box<dyn CameraBackend>,
    ) -> Result<u32, Error> {
        let l = self.limits;
        if self.devices.len() >= l.max_devices {
            return Err(Error::TooLong("device count"));
        }
        let mut probe = Vec::new();
        put_channel_name(&mut probe, &desc.channel_name)?;
        if desc.name.encode_utf16().count() > MAX_DEVICE_NAME_UNITS || desc.name.contains('\0') {
            return Err(Error::Invalid("device name"));
        }
        if self
            .devices
            .iter()
            .any(|d| d.desc.channel_name == desc.channel_name)
        {
            return Err(Error::Invalid("duplicate channel name"));
        }
        if desc.streams.is_empty() || desc.streams.len() > l.max_streams.min(255) {
            return Err(Error::Invalid("stream count"));
        }
        for s in &desc.streams {
            if s.media_types.is_empty()
                || s.media_types.len() > l.max_media_types
                || s.current >= s.media_types.len()
            {
                return Err(Error::Invalid("media types"));
            }
        }
        if desc.properties.len() > l.max_properties || !desc.properties.iter().all(valid_property) {
            return Err(Error::Invalid("properties"));
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut dev = Device {
            id,
            desc,
            backend,
            announced: false,
            channel: None,
            state: DeviceState::Deactivated,
            activations: 0,
            started: Vec::new(),
            pending: VecDeque::new(),
            outgoing: VecDeque::new(),
        };
        if let (Some(v), Some(_)) = (self.version, self.enumerator) {
            let msg = Self::announce(&dev, v);
            dev.announced = true;
            self.queue_enum(msg);
        }
        self.devices.push(dev);
        Ok(id)
    }

    fn remove_device(&mut self, channel_name: &str) -> Result<(), Error> {
        let pos = self
            .devices
            .iter()
            .position(|d| d.desc.channel_name == channel_name)
            .ok_or(Error::Invalid("unknown device"))?;
        let mut d = self.devices.remove(pos);
        reset_device(&mut d);
        if let (true, Some(v)) = (d.announced, self.version) {
            let msg = enc(
                v,
                Pdu::DeviceRemoved {
                    channel_name: d.desc.channel_name.clone(),
                },
            );
            self.queue_enum(msg);
        }
        Ok(())
    }

    // -- enumerator channel ------------------------------------------------------------------

    fn enumerator_open(&mut self, channel_id: u32) -> bool {
        if self.enumerator.is_some() || self.failed {
            return false;
        }
        self.enumerator = Some(channel_id);
        self.version = None;
        true
    }

    fn enumerator_initial(&mut self) -> Vec<Vec<u8>> {
        vec![enc(self.max_version, Pdu::SelectVersionRequest)]
    }

    fn enumerator_message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        // 3.1.5: malformed and out-of-sequence messages are discarded.
        let Ok(msg) = Message::decode(data) else {
            return Vec::new();
        };
        if msg.pdu != Pdu::SelectVersionResponse || self.version.is_some() {
            return Vec::new();
        }
        // 3.2.5.2: a version the client does not support ends the protocol.
        if msg.version == 0 || msg.version > self.max_version {
            self.failed = true;
            self.push_event(Event::VersionRefused);
            return Vec::new();
        }
        self.version = Some(msg.version);
        self.push_event(Event::VersionSelected(msg.version));
        let mut out = Vec::new();
        let v = msg.version;
        for i in 0..self.devices.len() {
            if !self.devices[i].announced {
                out.push(Self::announce(&self.devices[i], v));
                self.devices[i].announced = true;
            }
        }
        out
    }

    fn enumerator_closed(&mut self) {
        self.enumerator = None;
        self.version = None;
        self.enum_out.clear();
        for d in &mut self.devices {
            d.announced = false;
        }
    }

    // -- device channels ---------------------------------------------------------------------

    fn device_open(&mut self, id: u32, channel_id: u32) -> bool {
        if self.version.is_none() {
            return false;
        }
        let Some(pos) = self.devices.iter().position(|d| d.id == id) else {
            return false;
        };
        if self.devices[pos].channel.is_some() {
            return false;
        }
        self.devices[pos].channel = Some(channel_id);
        let name = self.devices[pos].desc.channel_name.clone();
        self.push_event(Event::DeviceChannelOpened(name));
        true
    }

    fn device_closed(&mut self, id: u32) {
        let Some(pos) = self.devices.iter().position(|d| d.id == id) else {
            return;
        };
        reset_device(&mut self.devices[pos]);
        let name = self.devices[pos].desc.channel_name.clone();
        self.push_event(Event::DeviceChannelClosed(name));
    }

    fn device_message(&mut self, id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Some(version) = self.version else {
            return Vec::new();
        };
        let Some(pos) = self.devices.iter().position(|d| d.id == id) else {
            return Vec::new();
        };
        let limits = self.limits;
        let (reply, event) = match Message::decode(data) {
            Ok(m) if m.version == version => {
                let before = self.devices[pos].state;
                let r = request(&mut self.devices[pos], &limits, version, m.pdu);
                (r, state_event(&self.devices[pos], before))
            }
            _ => (
                Some(Pdu::ErrorResponse {
                    code: ErrorCode::INVALID_MESSAGE,
                }),
                None,
            ),
        };
        let name = self.devices[pos].desc.channel_name.clone();
        if let Some(Pdu::ErrorResponse { code }) = &reply {
            if *code == ErrorCode::INVALID_MESSAGE {
                self.push_event(Event::Rejected(name.clone(), *code));
            }
        }
        if let Some(e) = event {
            self.push_event(e);
        }
        reply.map(|p| enc(version, p)).into_iter().collect()
    }
}

fn reset_device(d: &mut Device) {
    if d.state == DeviceState::Streaming {
        let _ = d.backend.stop();
    }
    if d.state != DeviceState::Deactivated {
        d.backend.deactivate();
    }
    d.state = DeviceState::Deactivated;
    d.activations = 0;
    d.started.clear();
    d.pending.clear();
    d.channel = None;
}

fn state_event(d: &Device, before: DeviceState) -> Option<Event> {
    let name = d.desc.channel_name.clone();
    match (before, d.state) {
        (DeviceState::Deactivated, DeviceState::Activated) => Some(Event::Activated(name)),
        (DeviceState::Activated, DeviceState::Streaming) => Some(Event::StreamsStarted(name)),
        (DeviceState::Streaming, DeviceState::Activated) => Some(Event::StreamsStopped(name)),
        (_, DeviceState::Deactivated) if before != DeviceState::Deactivated => {
            Some(Event::Deactivated(name))
        }
        _ => None,
    }
}

#[allow(clippy::unnecessary_wraps)]
fn err(code: ErrorCode) -> Option<Pdu> {
    Some(Pdu::ErrorResponse { code })
}

fn ok_or_err(r: Result<(), ErrorCode>) -> Option<Pdu> {
    match r {
        Ok(()) => Some(Pdu::Success),
        Err(code) => err(code),
    }
}

/// The answer to one decoded request of the right version; `None` when the request is held
/// (a Sample Request the backend cannot yet answer) or is not a request.
#[allow(clippy::too_many_lines)]
fn request(d: &mut Device, limits: &CameraLimits, version: u8, pdu: Pdu) -> Option<Pdu> {
    // A message type the server never sends, or one the negotiated version does not have.
    let server_sends = matches!(
        pdu,
        Pdu::ActivateDevice
            | Pdu::DeactivateDevice
            | Pdu::StreamListRequest
            | Pdu::MediaTypeListRequest { .. }
            | Pdu::CurrentMediaTypeRequest { .. }
            | Pdu::StartStreams(_)
            | Pdu::StopStreams
            | Pdu::SampleRequest { .. }
            | Pdu::PropertyListRequest
            | Pdu::PropertyValueRequest { .. }
            | Pdu::SetPropertyValue { .. }
    );
    if !server_sends || (version < 2 && pdu.version_2_only()) {
        return err(ErrorCode::INVALID_MESSAGE);
    }
    // 3.1.1: a deactivated device fails everything but Activate with NotInitialized; a failed
    // Sample Request is a Sample Error Response (3.2.5.24).
    if d.state == DeviceState::Deactivated && pdu != Pdu::ActivateDevice {
        return match pdu {
            Pdu::SampleRequest { stream_index } => Some(Pdu::SampleError {
                stream_index,
                code: ErrorCode::NOT_INITIALIZED,
            }),
            _ => err(ErrorCode::NOT_INITIALIZED),
        };
    }
    match pdu {
        Pdu::ActivateDevice => {
            if d.activations == 0 {
                if let Err(c) = d.backend.activate() {
                    return err(c);
                }
                d.state = DeviceState::Activated;
            }
            d.activations = d.activations.saturating_add(1);
            Some(Pdu::Success)
        }
        Pdu::DeactivateDevice => {
            d.activations = d.activations.saturating_sub(1);
            if d.activations == 0 {
                reset_device_keep_channel(d);
            }
            Some(Pdu::Success)
        }
        Pdu::StreamListRequest => Some(Pdu::StreamListResponse(
            d.desc.streams.iter().map(|s| s.description).collect(),
        )),
        Pdu::MediaTypeListRequest { stream_index } => {
            d.desc.streams.get(usize::from(stream_index)).map_or_else(
                || err(ErrorCode::INVALID_STREAM_NUMBER),
                |s| Some(Pdu::MediaTypeListResponse(s.media_types.clone())),
            )
        }
        Pdu::CurrentMediaTypeRequest { stream_index } => {
            d.desc.streams.get(usize::from(stream_index)).map_or_else(
                || err(ErrorCode::INVALID_STREAM_NUMBER),
                |s| Some(Pdu::CurrentMediaTypeResponse(s.media_types[s.current])),
            )
        }
        Pdu::StartStreams(list) => start(d, &list),
        Pdu::StopStreams => {
            if d.state == DeviceState::Streaming {
                if let Err(c) = d.backend.stop() {
                    return err(c);
                }
                d.state = DeviceState::Activated;
                d.started.clear();
                d.pending.clear();
            }
            Some(Pdu::Success)
        }
        Pdu::SampleRequest { stream_index } => sample(d, limits, stream_index),
        Pdu::PropertyListRequest => Some(Pdu::PropertyListResponse(d.desc.properties.clone())),
        Pdu::PropertyValueRequest {
            property_set,
            property_id,
        } => match find_property(d, property_set, property_id) {
            Err(c) => err(c),
            Ok(_) => match d.backend.property(property_set, property_id) {
                Ok(v) => Some(Pdu::PropertyValueResponse(v)),
                Err(c) => err(c),
            },
        },
        Pdu::SetPropertyValue {
            property_set,
            property_id,
            value,
        } => {
            let p = match find_property(d, property_set, property_id) {
                Ok(p) => p,
                Err(c) => return err(c),
            };
            // Chosen: the mode must be one the description offers, and a manual value lies in
            // [MinValue, MaxValue] (2.2.3.20 says only that Auto ignores Value).
            let allowed = match value.mode {
                PROPERTY_MODE_MANUAL => {
                    if p.capabilities & PROPERTY_CAP_MANUAL == 0 {
                        return err(ErrorCode::OPERATION_NOT_SUPPORTED);
                    }
                    if value.value < p.min_value || value.value > p.max_value {
                        return err(ErrorCode::INVALID_REQUEST);
                    }
                    true
                }
                PROPERTY_MODE_AUTO => p.capabilities & PROPERTY_CAP_AUTO != 0,
                _ => return err(ErrorCode::INVALID_REQUEST),
            };
            if !allowed {
                return err(ErrorCode::OPERATION_NOT_SUPPORTED);
            }
            ok_or_err(d.backend.set_property(property_set, property_id, value))
        }
        _ => err(ErrorCode::INVALID_MESSAGE),
    }
}

fn reset_device_keep_channel(d: &mut Device) {
    let channel = d.channel;
    reset_device(d);
    d.channel = channel;
}

fn find_property(
    d: &Device,
    property_set: u8,
    property_id: u8,
) -> Result<PropertyDescription, ErrorCode> {
    let mut set_known = false;
    for p in &d.desc.properties {
        if p.property_set == property_set {
            set_known = true;
            if p.property_id == property_id {
                return Ok(*p);
            }
        }
    }
    // Chosen: SetNotFound when no property of the set exists, ItemNotFound otherwise.
    Err(if set_known {
        ErrorCode::ITEM_NOT_FOUND
    } else {
        ErrorCode::SET_NOT_FOUND
    })
}

fn start(d: &mut Device, list: &[StartStreamInfo]) -> Option<Pdu> {
    // Chosen: a second Start while Streaming is invalid in that state.
    if d.state == DeviceState::Streaming {
        return err(ErrorCode::INVALID_REQUEST);
    }
    let mut seen = Vec::new();
    for s in list {
        let Some(info) = d.desc.streams.get(usize::from(s.stream_index)) else {
            return err(ErrorCode::INVALID_STREAM_NUMBER);
        };
        // 3.1.1: the server MUST pick a format from the stream's list.
        if !info.media_types.contains(&s.media_type) {
            return err(ErrorCode::INVALID_MEDIA_TYPE);
        }
        if seen.contains(&s.stream_index) {
            return err(ErrorCode::INVALID_REQUEST);
        }
        seen.push(s.stream_index);
    }
    if let Err(c) = d.backend.start(list) {
        return err(c);
    }
    for s in list {
        let info = &mut d.desc.streams[usize::from(s.stream_index)];
        if let Some(i) = info.media_types.iter().position(|m| *m == s.media_type) {
            info.current = i;
        }
        info.description.selected = true;
    }
    d.started = seen;
    d.state = DeviceState::Streaming;
    Some(Pdu::Success)
}

fn sample(d: &mut Device, limits: &CameraLimits, stream_index: u8) -> Option<Pdu> {
    let fail = |code| Some(Pdu::SampleError { stream_index, code });
    if d.state != DeviceState::Streaming {
        // 3.1.1: not accepted in the Activated state.
        return fail(ErrorCode::INVALID_REQUEST);
    }
    if usize::from(stream_index) >= d.desc.streams.len() {
        return fail(ErrorCode::INVALID_STREAM_NUMBER);
    }
    if !d.started.contains(&stream_index) {
        return fail(ErrorCode::INVALID_REQUEST);
    }
    match d.backend.sample(stream_index) {
        SampleOutcome::Ready(sample) => {
            if sample.len() > limits.max_sample {
                return fail(ErrorCode::OUT_OF_MEMORY);
            }
            Some(Pdu::SampleResponse {
                stream_index,
                sample,
            })
        }
        SampleOutcome::Failed(code) => fail(code),
        SampleOutcome::Pending => {
            if d.pending.len() >= limits.max_pending_samples {
                return fail(ErrorCode::INVALID_REQUEST);
            }
            d.pending.push_back(stream_index);
            None
        }
    }
}

/// The video capture client: one enumerator handler, one handler per device and the unprompted
/// messages. See the module documentation for the registration order.
///
/// Clones share one driver. It is single-threaded (`Rc`); a method that would need the driver
/// while a [`CameraBackend`] call has it borrowed returns its default instead of panicking.
#[derive(Clone)]
pub struct CameraClient {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for CameraClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("CameraClient")
                .field("version", &d.version)
                .field("devices", &d.devices.len())
                .finish(),
            Err(_) => f.write_str("CameraClient { busy }"),
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Enumerator,
    Device(u32),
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
        match self.role {
            Role::Enumerator => d.enumerator_open(channel_id),
            Role::Device(id) => d.device_open(id, channel_id),
        }
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Enumerator => d.enumerator_message(data),
            Role::Device(id) => d.device_message(id, data),
        }
    }

    fn closed(&mut self, _channel_id: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            match self.role {
                Role::Enumerator => d.enumerator_closed(),
                Role::Device(id) => d.device_closed(id),
            }
        }
    }

    fn initial_messages(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        match (self.role, self.inner.try_borrow_mut()) {
            (Role::Enumerator, Ok(mut d)) => d.enumerator_initial(),
            _ => Vec::new(),
        }
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        matches!(self.role, Role::Enumerator) && self.inner.try_borrow().is_ok_and(|d| d.failed)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl CameraClient {
    /// A client offering `max_version` (1 or 2) and the default limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 1 or 2.
    pub fn new(max_version: u8) -> Result<Self, Error> {
        Self::with_limits(max_version, CameraLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 1 or 2.
    pub fn with_limits(max_version: u8, limits: CameraLimits) -> Result<Self, Error> {
        if !(1..=MAX_VERSION).contains(&max_version) {
            return Err(Error::Invalid("version"));
        }
        Ok(Self {
            inner: Rc::new(RefCell::new(Driver {
                max_version,
                limits,
                version: None,
                enumerator: None,
                failed: false,
                devices: Vec::new(),
                next_id: 1,
                enum_out: VecDeque::new(),
                events: VecDeque::new(),
            })),
        })
    }

    /// The handler to register under [`ENUMERATOR_CHANNEL_NAME`]. It sends the Select Version
    /// Request right after the create response and asks the manager to close the channel when the
    /// negotiation fails.
    #[must_use]
    pub fn enumerator_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Enumerator,
        })
    }

    /// Add a device and return the handler to register under its channel name. If the enumerator
    /// channel is open and the version negotiated, the Device Added Notification waits in
    /// [`Self::take_enumerator_outgoing`]; otherwise it goes out after the negotiation. Register
    /// the handler before the notification is sent.
    ///
    /// # Errors
    /// [`Error::TooLong`] beyond [`CameraLimits::max_devices`]; [`Error::Invalid`] for a bad or
    /// duplicate channel name, a device name holding NUL or too long, no streams or more than the
    /// limit, a stream without media types, with too many, or whose `current` is out of range, or
    /// a property that is not a listed one (set 1 with ids 1 to 6, set 2 with ids 1 to 5, a
    /// capability of 1 to 3, `MinValue` not above `MaxValue`), or more than the limit; also when
    /// the driver is busy.
    pub fn add_device(
        &self,
        device: CameraDevice,
        backend: Box<dyn CameraBackend>,
    ) -> Result<Box<dyn DvcHandler>, Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let id = d.add_device(device, backend)?;
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Device(id),
        }))
    }

    /// Remove a device (3.2.5.4): its streams stop, it is deactivated and a Device Removed
    /// Notification is queued if the device was announced.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown channel name, or when the driver is busy.
    pub fn remove_device(&self, channel_name: &str) -> Result<(), Error> {
        self.inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?
            .remove_device(channel_name)
    }

    /// Messages to send on the enumeration channel unprompted (devices added or removed after
    /// the negotiation).
    #[must_use]
    pub fn take_enumerator_outgoing(&self) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.enum_out.drain(..).collect())
            .unwrap_or_default()
    }

    /// Messages to send on a device channel unprompted (samples delivered with
    /// [`Self::push_sample`]).
    #[must_use]
    pub fn take_outgoing(&self, channel_name: &str) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .ok()
            .and_then(|mut d| {
                d.devices
                    .iter_mut()
                    .find(|v| v.desc.channel_name == channel_name)
                    .map(|v| v.outgoing.drain(..).collect())
            })
            .unwrap_or_default()
    }

    /// Answer the oldest held Sample Request of `stream_index` with `sample`. Returns whether a
    /// request was waiting; when none was, the sample is dropped.
    ///
    /// # Errors
    /// [`Error::TooLong`] when the sample exceeds [`CameraLimits::max_sample`] (the request stays
    /// held); [`Error::Invalid`] for an unknown device or when the driver is busy.
    pub fn push_sample(
        &self,
        channel_name: &str,
        stream_index: u8,
        sample: Vec<u8>,
    ) -> Result<bool, Error> {
        self.answer_pending(channel_name, stream_index, |idx| Pdu::SampleResponse {
            stream_index: idx,
            sample,
        })
    }

    /// Answer the oldest held Sample Request of `stream_index` with a Sample Error Response.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown device or when the driver is busy.
    pub fn fail_sample(
        &self,
        channel_name: &str,
        stream_index: u8,
        code: ErrorCode,
    ) -> Result<bool, Error> {
        self.answer_pending(channel_name, stream_index, |idx| Pdu::SampleError {
            stream_index: idx,
            code,
        })
    }

    fn answer_pending(
        &self,
        channel_name: &str,
        stream_index: u8,
        make: impl FnOnce(u8) -> Pdu,
    ) -> Result<bool, Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let (version, max_sample, max_out) =
            (d.version, d.limits.max_sample, d.limits.max_outgoing);
        let dev = d
            .devices
            .iter_mut()
            .find(|v| v.desc.channel_name == channel_name)
            .ok_or(Error::Invalid("unknown device"))?;
        let pdu = make(stream_index);
        if let Pdu::SampleResponse { sample, .. } = &pdu {
            if sample.len() > max_sample {
                return Err(Error::TooLong("sample"));
            }
        }
        let (Some(version), Some(at)) =
            (version, dev.pending.iter().position(|&s| s == stream_index))
        else {
            return Ok(false);
        };
        if dev.state != DeviceState::Streaming || dev.outgoing.len() >= max_out {
            return Ok(false);
        }
        dev.pending.remove(at);
        dev.outgoing.push_back(enc(version, pdu));
        Ok(true)
    }

    /// The channel id of the open enumeration channel.
    #[must_use]
    pub fn enumerator_channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.enumerator
    }

    /// The channel id of a device's open channel.
    #[must_use]
    pub fn device_channel_id(&self, channel_name: &str) -> Option<u32> {
        self.inner
            .try_borrow()
            .ok()?
            .devices
            .iter()
            .find(|v| v.desc.channel_name == channel_name)?
            .channel
    }

    /// The negotiated version, once the Select Version Response arrived.
    #[must_use]
    pub fn version(&self) -> Option<u8> {
        self.inner.try_borrow().ok()?.version
    }

    /// The state of a device.
    #[must_use]
    pub fn device_state(&self, channel_name: &str) -> Option<DeviceState> {
        Some(
            self.inner
                .try_borrow()
                .ok()?
                .devices
                .iter()
                .find(|v| v.desc.channel_name == channel_name)?
                .state,
        )
    }

    /// Whether the version negotiation failed and the enumeration channel is to be closed.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.failed)
    }

    /// The client a handler of this module belongs to, read back from a
    /// [`DvcManager`](crate::dvc_manager::DvcManager) with
    /// [`DvcManager::handler`](crate::dvc_manager::DvcManager::handler): a clone that shares the driver, so
    /// a host that kept no handle can still call [`Self::take_events`] and the other methods. `None` when
    /// `handler` is not one this module made.
    #[must_use]
    pub fn from_handler(handler: &dyn DvcHandler) -> Option<Self> {
        let h = handler.as_any()?.downcast_ref::<Handler>()?;
        Some(Self {
            inner: Rc::clone(&h.inner),
        })
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }
}
