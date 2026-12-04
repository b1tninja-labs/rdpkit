//! Video capture device redirection, server side (MS-RDPECAM 3.3): a sans-I/O driver that is the
//! counterpart of [`crate::camera::CameraClient`], as [`DvcServerHandler`]s over
//! [`crate::dvc_server::DvcServerManager`], for lab servers and test peers.
//!
//! The PDUs are those of [`crate::camera`]. The driver follows 3.3.5: it answers the Select Version Request
//! with the smaller of the client's version and its own maximum (3.3.5.1, 3.3.5.2), learns the devices from
//! the Device Added and Device Removed Notifications (3.3.5.3, 3.3.5.4) and, for each device, runs the
//! requests of 3.3.5.5 to 3.3.5.21 on the device channel the caller creates, handing every sample to a
//! caller-supplied [`CameraConsumer`].
//!
//! # Use
//!
//! 1. Create the enumerator channel with [`CameraServer::enumerator_handler`] under
//!    [`crate::camera::ENUMERATOR_CHANNEL_NAME`].
//! 2. After the client announced devices, call [`CameraServer::take_device_channel_requests`] and create each
//!    channel on the manager under the device's channel name with the handler given (the specification says the
//!    server uses the name "to connect to the device channel on the client", 3.3.5.3).
//! 3. Once the channel is open, call the request methods ([`CameraServer::activate`] and so on). Each queues a
//!    message, which [`crate::dvc_server::DvcServerManager::poll`] collects; the client's answers come back
//!    through the handler and are reported as [`Event`]s, and samples to the consumer.
//!
//! The sequencing rules the text states as MUST are enforced on the request methods and a violation is an
//! [`Error`] that sends nothing: the requests after Activate Device only after its Success Response and
//! before the Deactivate Device Request, the Sample Request only after a successful Start Streams Request and
//! before a Stop Streams Request, one Deactivate Device Request for each successful Activate Device Request
//! (3.3.5.5 to 3.3.5.21). Malformed and out-of-sequence messages from the client are discarded (3.1.5,
//! 3.3.5) and reported as [`Event::Discarded`].
//!
//! Policy and honest limits are in `docs/notes/camera-server.md`: nothing was run against a live Windows
//! client. Sample octets are opaque and never shown by `Debug` or an event. The driver is single-threaded
//! (`Rc`); a method that finds the driver borrowed (a [`CameraConsumer`] calling back into it) returns an
//! error instead of panicking.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::camera::{
    ErrorCode, MAX_VERSION, MediaType, Message, Pdu, PropertyDescription, PropertyValue,
    StartStreamInfo, StreamDescription,
};
use crate::dvc_server::DvcServerHandler;

/// The application that receives what the video capture device produces. The crate decodes no codec: a sample
/// is the opaque octets of the format that was started.
pub trait CameraConsumer {
    /// A Sample Response arrived for a Sample Request of `stream_index` (3.3.5.14).
    fn sample(&mut self, channel_name: &str, stream_index: u8, sample: &[u8]);
}

/// Bounds for a [`CameraServer`]; the specification states none except the 255 streams of the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraServerLimits {
    /// Most devices announced at once.
    pub max_devices: usize,
    /// Most Sample Requests outstanding per device.
    pub max_pending_samples: usize,
    /// Largest sample accepted, in octets; a larger one is discarded.
    pub max_sample: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Most messages queued for one device, and most requests awaiting an answer.
    pub max_outgoing: usize,
}

impl Default for CameraServerLimits {
    fn default() -> Self {
        Self {
            max_devices: 16,
            max_pending_samples: 8,
            max_sample: 8 * 1024 * 1024,
            max_events: 256,
            max_outgoing: 64,
        }
    }
}

/// A request the server sent, as an answer refers to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Activate Device Request.
    Activate,
    /// Deactivate Device Request.
    Deactivate,
    /// Stream List Request.
    StreamList,
    /// Media Type List Request for a stream.
    MediaTypeList(u8),
    /// Current Media Type Request for a stream.
    CurrentMediaType(u8),
    /// Start Streams Request.
    StartStreams,
    /// Stop Streams Request.
    StopStreams,
    /// Property List Request.
    PropertyList,
    /// Property Value Request.
    PropertyValue {
        /// `PropertySet`.
        property_set: u8,
        /// `PropertyId`.
        property_id: u8,
    },
    /// Set Property Value Request.
    SetPropertyValue {
        /// `PropertySet`.
        property_set: u8,
        /// `PropertyId`.
        property_id: u8,
    },
}

/// Something the driver saw. No variant carries a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The version negotiation ended with this version (3.3.5.2).
    VersionSelected(u8),
    /// A device was announced (3.3.5.3): its display name and device channel name.
    DeviceAdded {
        /// `DeviceName`.
        device_name: String,
        /// `VirtualChannelName`.
        channel_name: String,
    },
    /// A device was removed (3.3.5.4); the server stops using its channel and asks the manager to close it.
    DeviceRemoved(String),
    /// A device channel opened.
    DeviceChannelOpened(String),
    /// A device channel closed; the device is deactivated.
    DeviceChannelClosed(String),
    /// The client refused to create the device channel (the status, or `None` when no request went out).
    DeviceChannelRejected(String, Option<i32>),
    /// The enumerator channel closed; every device is gone.
    EnumeratorClosed,
    /// A request succeeded (a Success Response).
    Succeeded(String, Request),
    /// A request failed (an Error Response, 3.3.5.23); the code SHOULD be passed on to applications.
    Failed(String, Request, ErrorCode),
    /// The Stream List Response (3.3.5.7).
    StreamList(String, Vec<StreamDescription>),
    /// The Media Type List Response for a stream (3.3.5.9).
    MediaTypes(String, u8, Vec<MediaType>),
    /// The Current Media Type Response for a stream (3.3.5.11).
    CurrentMediaType(String, u8, MediaType),
    /// The Property List Response (3.3.5.17).
    PropertyList(String, Vec<PropertyDescription>),
    /// The Property Value Response (3.3.5.19) for a property.
    PropertyValue(String, u8, u8, PropertyValue),
    /// A Sample Error Response for a stream (3.3.5.24).
    SampleError(String, u8, ErrorCode),
    /// A message was discarded: malformed or out of sequence (3.1.5).
    Discarded {
        /// The device channel, `None` on the enumerator channel.
        channel_name: Option<String>,
        /// Why.
        why: &'static str,
    },
}

struct Device {
    name: String,
    channel_name: String,
    channel: Option<u32>,
    handler_made: bool,
    removed: bool,
    /// Successful Activate Device Requests minus the Deactivate Device Requests sent.
    active: u32,
    streaming: bool,
    /// The streams of the Start Streams Request in flight or answered.
    started: Vec<u8>,
    start_pending: Vec<u8>,
    expect: VecDeque<Request>,
    samples_wanted: Vec<u8>,
    out: VecDeque<Vec<u8>>,
}

struct Core {
    max_version: u8,
    limits: CameraServerLimits,
    consumer: Box<dyn CameraConsumer>,
    version: Option<u8>,
    enumerator: Option<u32>,
    devices: Vec<Device>,
    new_channels: Vec<String>,
    events: VecDeque<Event>,
}

fn enc(version: u8, pdu: Pdu) -> Vec<u8> {
    Message { version, pdu }.encode().unwrap_or_default()
}

impl Core {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn discard(&mut self, channel_name: Option<String>, why: &'static str) {
        self.event(Event::Discarded { channel_name, why });
    }

    fn device_index(&self, channel_name: &str) -> Option<usize> {
        self.devices
            .iter()
            .position(|d| d.channel_name == channel_name)
    }

    fn enumerator_message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(m) = Message::decode(data) else {
            self.discard(None, "undecodable message");
            return Vec::new();
        };
        match (self.version, m.pdu) {
            // 3.3.5.1, 3.3.5.2: the smaller of the client's version and the server's maximum.
            (None, Pdu::SelectVersionRequest) => {
                let v = m.version.min(self.max_version);
                self.version = Some(v);
                self.event(Event::VersionSelected(v));
                alloc::vec![enc(v, Pdu::SelectVersionResponse)]
            }
            (
                Some(v),
                Pdu::DeviceAdded {
                    device_name,
                    channel_name,
                },
            ) if m.version == v => {
                if self.devices.len() >= self.limits.max_devices {
                    self.discard(None, "device limit");
                } else if self.device_index(&channel_name).is_some() {
                    self.discard(None, "duplicate device channel name");
                } else {
                    self.devices.push(Device {
                        name: device_name.clone(),
                        channel_name: channel_name.clone(),
                        channel: None,
                        handler_made: false,
                        removed: false,
                        active: 0,
                        streaming: false,
                        started: Vec::new(),
                        start_pending: Vec::new(),
                        expect: VecDeque::new(),
                        samples_wanted: Vec::new(),
                        out: VecDeque::new(),
                    });
                    self.new_channels.push(channel_name.clone());
                    self.event(Event::DeviceAdded {
                        device_name,
                        channel_name,
                    });
                }
                Vec::new()
            }
            (Some(v), Pdu::DeviceRemoved { channel_name }) if m.version == v => {
                match self.device_index(&channel_name) {
                    Some(i) => self.remove(i),
                    None => self.discard(None, "removal of an unknown device"),
                }
                Vec::new()
            }
            _ => {
                self.discard(None, "out of sequence on the enumerator channel");
                Vec::new()
            }
        }
    }

    /// 3.3.5.4: the device is gone; the server stops using its channel.
    fn remove(&mut self, i: usize) {
        let name = self.devices[i].channel_name.clone();
        self.new_channels.retain(|n| *n != name);
        let d = &mut self.devices[i];
        d.removed = true;
        d.active = 0;
        d.streaming = false;
        d.started.clear();
        d.start_pending.clear();
        d.expect.clear();
        d.samples_wanted.clear();
        d.out.clear();
        if d.channel.is_none() {
            self.devices.remove(i);
        }
        self.event(Event::DeviceRemoved(name));
    }

    fn enumerator_closed(&mut self) {
        self.enumerator = None;
        self.version = None;
        self.new_channels.clear();
        let mut i = 0;
        while i < self.devices.len() {
            if self.devices[i].removed {
                i += 1;
                continue;
            }
            let before = self.devices.len();
            self.remove(i);
            if self.devices.len() == before {
                i += 1;
            }
        }
        self.event(Event::EnumeratorClosed);
    }

    #[allow(clippy::too_many_lines)]
    fn device_message(&mut self, name: &str, data: &[u8]) {
        let Some(i) = self.device_index(name) else {
            return;
        };
        let (Some(version), false) = (self.version, self.devices[i].removed) else {
            self.discard(
                Some(name.into()),
                "no negotiated version, or device removed",
            );
            return;
        };
        let m = match Message::decode(data) {
            Ok(m) if m.version == version => m,
            _ => {
                self.discard(Some(name.into()), "undecodable or wrong version");
                return;
            }
        };
        let owned = String::from(name);
        match m.pdu {
            Pdu::Success => match self.devices[i].expect.pop_front() {
                Some(req) => {
                    let d = &mut self.devices[i];
                    match req {
                        Request::Activate => d.active = d.active.saturating_add(1),
                        Request::StartStreams => {
                            d.started = core::mem::take(&mut d.start_pending);
                            d.streaming = true;
                        }
                        Request::StopStreams => {
                            d.streaming = false;
                            d.started.clear();
                            d.samples_wanted.clear();
                        }
                        _ => {}
                    }
                    self.event(Event::Succeeded(owned, req));
                }
                None => self.discard(Some(owned), "unsolicited Success Response"),
            },
            Pdu::ErrorResponse { code } => match self.devices[i].expect.pop_front() {
                Some(req) => {
                    if req == Request::StartStreams {
                        self.devices[i].start_pending.clear();
                    }
                    self.event(Event::Failed(owned, req, code));
                }
                None => self.discard(Some(owned), "unsolicited Error Response"),
            },
            Pdu::StreamListResponse(list) => {
                if self.take_expect(i, |r| r == Request::StreamList) {
                    self.event(Event::StreamList(owned, list));
                } else {
                    self.discard(Some(owned), "unexpected Stream List Response");
                }
            }
            Pdu::MediaTypeListResponse(list) => {
                match self.take_expect_value(i, |r| match r {
                    Request::MediaTypeList(s) => Some(s),
                    _ => None,
                }) {
                    Some(s) => self.event(Event::MediaTypes(owned, s, list)),
                    None => self.discard(Some(owned), "unexpected Media Type List Response"),
                }
            }
            Pdu::CurrentMediaTypeResponse(mt) => {
                match self.take_expect_value(i, |r| match r {
                    Request::CurrentMediaType(s) => Some(s),
                    _ => None,
                }) {
                    Some(s) => self.event(Event::CurrentMediaType(owned, s, mt)),
                    None => self.discard(Some(owned), "unexpected Current Media Type Response"),
                }
            }
            Pdu::PropertyListResponse(list) => {
                if self.take_expect(i, |r| r == Request::PropertyList) {
                    self.event(Event::PropertyList(owned, list));
                } else {
                    self.discard(Some(owned), "unexpected Property List Response");
                }
            }
            Pdu::PropertyValueResponse(v) => {
                match self.take_expect_value(i, |r| match r {
                    Request::PropertyValue {
                        property_set,
                        property_id,
                    } => Some((property_set, property_id)),
                    _ => None,
                }) {
                    Some((set, id)) => self.event(Event::PropertyValue(owned, set, id, v)),
                    None => self.discard(Some(owned), "unexpected Property Value Response"),
                }
            }
            Pdu::SampleResponse {
                stream_index,
                sample,
            } => {
                let max = self.limits.max_sample;
                let d = &mut self.devices[i];
                match d.samples_wanted.iter().position(|&s| s == stream_index) {
                    Some(at) if sample.len() <= max => {
                        d.samples_wanted.remove(at);
                        self.consumer.sample(&owned, stream_index, &sample);
                    }
                    Some(_) => self.discard(Some(owned), "sample too large"),
                    None => self.discard(Some(owned), "unsolicited Sample Response"),
                }
            }
            Pdu::SampleError { stream_index, code } => {
                let d = &mut self.devices[i];
                match d.samples_wanted.iter().position(|&s| s == stream_index) {
                    Some(at) => {
                        d.samples_wanted.remove(at);
                        self.event(Event::SampleError(owned, stream_index, code));
                    }
                    None => self.discard(Some(owned), "unsolicited Sample Error Response"),
                }
            }
            _ => self.discard(Some(owned), "a message the client does not send"),
        }
    }

    fn take_expect(&mut self, i: usize, want: impl Fn(Request) -> bool) -> bool {
        let d = &mut self.devices[i];
        if d.expect.front().is_some_and(|r| want(*r)) {
            d.expect.pop_front();
            true
        } else {
            false
        }
    }

    fn take_expect_value<T>(&mut self, i: usize, pick: impl Fn(Request) -> Option<T>) -> Option<T> {
        let v = self.devices[i].expect.front().and_then(|r| pick(*r))?;
        self.devices[i].expect.pop_front();
        Some(v)
    }
}

/// How far into its life a device must be for a request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Any time the channel is open.
    Open,
    /// After a successful Activate Device Request.
    Active,
}

/// A device channel the caller is to create: the name to create it under and its handler.
pub struct DeviceChannelRequest {
    /// The `VirtualChannelName` the client announced.
    pub channel_name: String,
    /// The handler for [`crate::dvc_server::DvcServerManager::create_channel`].
    pub handler: Box<dyn DvcServerHandler>,
}

impl core::fmt::Debug for DeviceChannelRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceChannelRequest")
            .field("channel_name", &self.channel_name)
            .finish_non_exhaustive()
    }
}

/// The video capture server: the enumerator handler, one handler per device, and the requests.
///
/// Clones share one driver.
#[derive(Clone)]
pub struct CameraServer {
    inner: Rc<RefCell<Core>>,
}

impl core::fmt::Debug for CameraServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(c) => f
                .debug_struct("CameraServer")
                .field("version", &c.version)
                .field("devices", &c.devices.len())
                .finish(),
            Err(_) => f.write_str("CameraServer { busy }"),
        }
    }
}

#[derive(Clone)]
enum Role {
    Enumerator,
    Device(String),
}

struct Handler {
    inner: Rc<RefCell<Core>>,
    role: Role,
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            match &self.role {
                Role::Enumerator => c.enumerator = Some(channel_id),
                Role::Device(name) => {
                    if let Some(i) = c.device_index(name) {
                        c.devices[i].channel = Some(channel_id);
                        c.event(Event::DeviceChannelOpened(name.clone()));
                    }
                }
            }
        }
        Vec::new()
    }

    fn rejected(&mut self, channel_id: u32, status: Option<i32>) {
        let _ = channel_id;
        if let (Role::Device(name), Ok(mut c)) = (&self.role, self.inner.try_borrow_mut()) {
            if let Some(i) = c.device_index(name) {
                c.devices.remove(i);
                c.event(Event::DeviceChannelRejected(name.clone(), status));
            }
        }
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match &self.role {
            Role::Enumerator => c.enumerator_message(data),
            Role::Device(name) => {
                c.device_message(name, data);
                Vec::new()
            }
        }
    }

    fn close(&mut self, _channel_id: u32) {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return;
        };
        match &self.role {
            Role::Enumerator => c.enumerator_closed(),
            Role::Device(name) => {
                if let Some(i) = c.device_index(name) {
                    if c.devices[i].removed {
                        c.devices.remove(i);
                    } else {
                        let d = &mut c.devices[i];
                        d.channel = None;
                        d.handler_made = false;
                        d.active = 0;
                        d.streaming = false;
                        d.started.clear();
                        d.start_pending.clear();
                        d.expect.clear();
                        d.samples_wanted.clear();
                        d.out.clear();
                    }
                    c.event(Event::DeviceChannelClosed(name.clone()));
                }
            }
        }
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        let (Role::Device(name), Ok(mut c)) = (&self.role, self.inner.try_borrow_mut()) else {
            return Vec::new();
        };
        c.device_index(name)
            .map(|i| c.devices[i].out.drain(..).collect())
            .unwrap_or_default()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        let Role::Device(name) = &self.role else {
            return false;
        };
        self.inner.try_borrow().is_ok_and(|c| {
            c.devices
                .iter()
                .find(|d| d.channel_name == *name)
                .is_some_and(|d| d.removed)
        })
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl CameraServer {
    /// A server whose highest version is `max_version` (1 or 2), handing samples to `consumer`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 1 or 2.
    pub fn new(max_version: u8, consumer: Box<dyn CameraConsumer>) -> Result<Self, Error> {
        Self::with_limits(max_version, consumer, CameraServerLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 1 or 2.
    pub fn with_limits(
        max_version: u8,
        consumer: Box<dyn CameraConsumer>,
        limits: CameraServerLimits,
    ) -> Result<Self, Error> {
        if !(1..=MAX_VERSION).contains(&max_version) {
            return Err(Error::Invalid("version"));
        }
        Ok(Self {
            inner: Rc::new(RefCell::new(Core {
                max_version,
                limits,
                consumer,
                version: None,
                enumerator: None,
                devices: Vec::new(),
                new_channels: Vec::new(),
                events: VecDeque::new(),
            })),
        })
    }

    /// The handler for the enumeration channel (create it under [`crate::camera::ENUMERATOR_CHANNEL_NAME`]).
    #[must_use]
    pub fn enumerator_handler(&self) -> Box<dyn DvcServerHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Enumerator,
        })
    }

    /// The handler for a device's channel, for a device announced whose channel does not exist yet.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown or removed device, one that already has a handler, or a busy
    /// driver.
    pub fn device_handler(&self, channel_name: &str) -> Result<Box<dyn DvcServerHandler>, Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let i = c
            .device_index(channel_name)
            .ok_or(Error::Invalid("unknown device"))?;
        let d = &mut c.devices[i];
        if d.removed || d.handler_made || d.channel.is_some() {
            return Err(Error::Invalid("device channel already made"));
        }
        d.handler_made = true;
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Device(String::from(channel_name)),
        }))
    }

    /// The device channels the client announced since the last call, each with its handler.
    #[must_use]
    pub fn take_device_channel_requests(&self) -> Vec<DeviceChannelRequest> {
        let names: Vec<String> = match self.inner.try_borrow_mut() {
            Ok(mut c) => core::mem::take(&mut c.new_channels),
            Err(_) => return Vec::new(),
        };
        names
            .into_iter()
            .filter_map(|channel_name| {
                let handler = self.device_handler(&channel_name).ok()?;
                Some(DeviceChannelRequest {
                    channel_name,
                    handler,
                })
            })
            .collect()
    }

    fn request(
        &self,
        channel_name: &str,
        gate: Gate,
        pdu: Pdu,
        expect: Request,
    ) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let version = c.version.ok_or(Error::Invalid("version not negotiated"))?;
        if pdu.version_2_only() && version < 2 {
            return Err(Error::Invalid("message needs version 2"));
        }
        let max_out = c.limits.max_outgoing;
        let i = c
            .device_index(channel_name)
            .ok_or(Error::Invalid("unknown device"))?;
        let d = &mut c.devices[i];
        if d.removed || d.channel.is_none() {
            return Err(Error::Invalid("device channel not open"));
        }
        match (gate, &pdu) {
            (Gate::Active, _) if d.active == 0 => {
                return Err(Error::Invalid("device not activated"));
            }
            (Gate::Active, Pdu::StartStreams(_)) if d.streaming || !d.start_pending.is_empty() => {
                return Err(Error::Invalid("streams already started"));
            }
            _ => {}
        }
        if d.out.len() >= max_out || d.expect.len() >= max_out {
            return Err(Error::TooLong("queued requests"));
        }
        let starting: Vec<u8> = match &pdu {
            Pdu::StartStreams(list) => list.iter().map(|s| s.stream_index).collect(),
            _ => Vec::new(),
        };
        let bytes = Message { version, pdu }.encode()?;
        match expect {
            Request::StartStreams => d.start_pending = starting,
            Request::StopStreams => {
                d.streaming = false;
                d.started.clear();
                d.samples_wanted.clear();
            }
            Request::Deactivate => {
                d.active -= 1;
                if d.active == 0 {
                    d.streaming = false;
                    d.started.clear();
                    d.samples_wanted.clear();
                }
            }
            _ => {}
        }
        d.out.push_back(bytes);
        d.expect.push_back(expect);
        Ok(())
    }

    /// Queue an Activate Device Request (3.3.5.5).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown device, a channel that is not open, no negotiated version or a busy
    /// driver; [`Error::TooLong`] beyond the queue bound.
    pub fn activate(&self, channel_name: &str) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Open,
            Pdu::ActivateDevice,
            Request::Activate,
        )
    }

    /// Queue a Deactivate Device Request (3.3.5.21): one for each successful activation.
    ///
    /// # Errors
    /// As [`Self::activate`], and [`Error::Invalid`] when no successful activation is left to undo.
    pub fn deactivate(&self, channel_name: &str) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::DeactivateDevice,
            Request::Deactivate,
        )
    }

    /// Queue a Stream List Request (3.3.5.6).
    ///
    /// # Errors
    /// As [`Self::activate`], and [`Error::Invalid`] before a successful activation.
    pub fn request_stream_list(&self, channel_name: &str) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::StreamListRequest,
            Request::StreamList,
        )
    }

    /// Queue a Media Type List Request (3.3.5.8).
    ///
    /// # Errors
    /// As [`Self::request_stream_list`].
    pub fn request_media_types(&self, channel_name: &str, stream_index: u8) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::MediaTypeListRequest { stream_index },
            Request::MediaTypeList(stream_index),
        )
    }

    /// Queue a Current Media Type Request (3.3.5.10).
    ///
    /// # Errors
    /// As [`Self::request_stream_list`].
    pub fn request_current_media_type(
        &self,
        channel_name: &str,
        stream_index: u8,
    ) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::CurrentMediaTypeRequest { stream_index },
            Request::CurrentMediaType(stream_index),
        )
    }

    /// Queue a Start Streams Request (3.3.5.12): the streams and the format each is to produce, which MUST be
    /// one of the stream's listed formats (3.1.1).
    ///
    /// # Errors
    /// As [`Self::request_stream_list`], and [`Error::Invalid`] while streams are started or a start is
    /// awaiting its answer, or for a list outside 1 to 255 entries.
    pub fn start_streams(
        &self,
        channel_name: &str,
        streams: Vec<StartStreamInfo>,
    ) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::StartStreams(streams),
            Request::StartStreams,
        )
    }

    /// Queue a Stop Streams Request (3.3.5.15). Sample Requests are refused from now on.
    ///
    /// # Errors
    /// As [`Self::request_stream_list`].
    pub fn stop_streams(&self, channel_name: &str) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::StopStreams,
            Request::StopStreams,
        )
    }

    /// Queue a Sample Request (3.3.5.13). The answer reaches [`CameraConsumer::sample`], or is a
    /// [`Event::SampleError`].
    ///
    /// # Errors
    /// As [`Self::request_stream_list`], and [`Error::Invalid`] unless a Start Streams Request for that
    /// stream succeeded and no Stop Streams Request or deactivation followed; [`Error::TooLong`] beyond
    /// [`CameraServerLimits::max_pending_samples`].
    pub fn request_sample(&self, channel_name: &str, stream_index: u8) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        // The sample request has no reply on the request queue: it is tracked by stream.
        let version = c.version.ok_or(Error::Invalid("version not negotiated"))?;
        let max_out = c.limits.max_outgoing;
        let max_samples = c.limits.max_pending_samples;
        let i = c
            .device_index(channel_name)
            .ok_or(Error::Invalid("unknown device"))?;
        let d = &mut c.devices[i];
        if d.removed || d.channel.is_none() {
            return Err(Error::Invalid("device channel not open"));
        }
        if d.active == 0 || !d.streaming || !d.started.contains(&stream_index) {
            return Err(Error::Invalid("stream not started"));
        }
        if d.samples_wanted.len() >= max_samples {
            return Err(Error::TooLong("outstanding sample requests"));
        }
        if d.out.len() >= max_out {
            return Err(Error::TooLong("queued requests"));
        }
        let bytes = Message {
            version,
            pdu: Pdu::SampleRequest { stream_index },
        }
        .encode()?;
        d.samples_wanted.push(stream_index);
        d.out.push_back(bytes);
        Ok(())
    }

    /// Queue a Property List Request (3.3.5.16, version 2).
    ///
    /// # Errors
    /// As [`Self::request_stream_list`], and [`Error::Invalid`] under version 1.
    pub fn request_property_list(&self, channel_name: &str) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::PropertyListRequest,
            Request::PropertyList,
        )
    }

    /// Queue a Property Value Request (3.3.5.18, version 2).
    ///
    /// # Errors
    /// As [`Self::request_property_list`].
    pub fn request_property_value(
        &self,
        channel_name: &str,
        property_set: u8,
        property_id: u8,
    ) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::PropertyValueRequest {
                property_set,
                property_id,
            },
            Request::PropertyValue {
                property_set,
                property_id,
            },
        )
    }

    /// Queue a Set Property Value Request (3.3.5.20, version 2).
    ///
    /// # Errors
    /// As [`Self::request_property_list`].
    pub fn set_property_value(
        &self,
        channel_name: &str,
        property_set: u8,
        property_id: u8,
        value: PropertyValue,
    ) -> Result<(), Error> {
        self.request(
            channel_name,
            Gate::Active,
            Pdu::SetPropertyValue {
                property_set,
                property_id,
                value,
            },
            Request::SetPropertyValue {
                property_set,
                property_id,
            },
        )
    }

    /// The negotiated version.
    #[must_use]
    pub fn version(&self) -> Option<u8> {
        self.inner.try_borrow().ok()?.version
    }

    /// The id of the open enumerator channel.
    #[must_use]
    pub fn enumerator_channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.enumerator
    }

    /// The id of a device's open channel.
    #[must_use]
    pub fn device_channel_id(&self, channel_name: &str) -> Option<u32> {
        let c = self.inner.try_borrow().ok()?;
        c.devices
            .iter()
            .find(|d| d.channel_name == channel_name)?
            .channel
    }

    /// The display name the client gave a device.
    #[must_use]
    pub fn device_display_name(&self, channel_name: &str) -> Option<String> {
        let c = self.inner.try_borrow().ok()?;
        Some(
            c.devices
                .iter()
                .find(|d| d.channel_name == channel_name)?
                .name
                .clone(),
        )
    }

    /// The channel names of the devices known and not removed.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        self.inner
            .try_borrow()
            .map(|c| {
                c.devices
                    .iter()
                    .filter(|d| !d.removed)
                    .map(|d| d.channel_name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether a device holds a successful activation not yet undone.
    #[must_use]
    pub fn is_active(&self, channel_name: &str) -> bool {
        self.inner.try_borrow().is_ok_and(|c| {
            c.devices
                .iter()
                .any(|d| d.channel_name == channel_name && d.active > 0)
        })
    }

    /// Whether a Start Streams Request succeeded and no stop or deactivation followed.
    #[must_use]
    pub fn is_streaming(&self, channel_name: &str) -> bool {
        self.inner.try_borrow().is_ok_and(|c| {
            c.devices
                .iter()
                .any(|d| d.channel_name == channel_name && d.streaming)
        })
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
