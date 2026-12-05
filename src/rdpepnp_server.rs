//! The server side of Plug and Play device redirection (MS-RDPEPNP 3.3): a sans-I/O [`PnpServer`] whose two
//! kinds of [`crate::dvc_server::DvcServerHandler`] run both sub-protocols on a
//! [`crate::dvc_server::DvcServerManager`] (the peer of [`crate::dvc_manager::DvcManager`] and the client
//! driver [`crate::rdpepnp::PnpClient`]). The PDUs are [`crate::rdpepnp`]'s.
//!
//! # The control channel (`PNPDR`, 3.3.5.1)
//!
//! Create it with [`crate::dvc_server::DvcServerManager::create_channel`] and [`PnpServer::info_handler`]
//! (one at a time, 2.1). The handler sends the Server Version as the first message (3.3.5.1.1.1), waits for
//! the Client Version (3.3.5.1.1.2), and sends the Authenticated Client message once
//! [`PnpServer::user_logged_on`] was called (3.3.5.1.1.3: "when a user logs on ... MUST send"). Device
//! additions that arrive before that are a protocol error: the server "SHOULD NOT accept any device
//! redirection commands until a user has logged on". A Client Device Addition makes a remote device per
//! description (3.3.5.1.2.1); a description with `CustomFlag` 1 may be dropped silently
//! ([`PnpServerLimits::accept_optional`]); a repeated `ClientDeviceId` ends the control channel and keeps the
//! devices and the I/O channels. A Client Device Removal drops the device and ends its I/O channels
//! (3.3.5.1.2.2).
//!
//! # The I/O channel (`FileRedirectorChannel`, 3.3.5.2)
//!
//! One per opened file: [`PnpServer::io_handler`] for a device and its `CreateFile` parameters. The handler
//! sends the Server Capabilities Request first (3.3.5.2.1.1), processes nothing before the Client
//! Capabilities Reply (3.3.5.2.1.2), then sends the `CreateFile` request (3.3.5.2.2.1). After a successful
//! reply [`PnpServer::read`], [`PnpServer::write`], [`PnpServer::io_control`] and [`PnpServer::cancel`] queue
//! requests; [`crate::dvc_server::DvcServerManager::poll`] sends them. Each request gets the lowest free
//! 24-bit `RequestId` (3.1.1: unique among the outstanding ones, reusable after the reply), each reply is
//! paired by it, and a reply to a request that was not made, a read or `IOControl` reply longer than asked
//! (3.3.5.2.2.8 for `IOControl`), or a reply of the wrong shape ends the channel. At most one `IoCancel` per
//! request (3.3.5.2.2.9). A custom event is passed on only when both ends run version 6 (3.3.5.2.2.10).
//!
//! `docs/notes/rdpepnp-server.md` records what was read and which readings are this crate's choice.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpepnp::{
    CAPABILITY_DYNAMIC_DEVICES, ClientMessage, CreateFile, DeviceDescription, IO_VERSION_6,
    InfoPdu, MAX_REQUEST_ID, ReplyKind, ServerBody, ServerRequest, Version, custom_flag,
};

/// Bounds and versions of a [`PnpServer`]. The specification states no bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PnpServerLimits {
    /// Devices held at once.
    pub max_devices: usize,
    /// I/O channels open at once.
    pub max_channels: usize,
    /// Requests outstanding per channel.
    pub max_pending: usize,
    /// Largest read asked for, `IOControl` output asked for and write sent, in octets.
    pub max_io: usize,
    /// Events kept; the oldest is dropped beyond it.
    pub max_events: usize,
    /// The version sent in the Server Version message.
    pub version: (u32, u32),
    /// The I/O sub-protocol version offered in the Server Capabilities Request ([`IO_VERSION_6`] enables
    /// custom events).
    pub io_version: u16,
    /// Redirect a device whose `CustomFlag` is 1 ("MAY choose not to redirect", 3.3.5.1.2.1).
    pub accept_optional: bool,
}

impl Default for PnpServerLimits {
    fn default() -> Self {
        Self {
            max_devices: 64,
            max_channels: 64,
            max_pending: 16,
            max_io: 1 << 20,
            max_events: 256,
            version: (1, 6),
            io_version: IO_VERSION_6,
            accept_optional: true,
        }
    }
}

/// The `CreateFile` parameters an I/O channel opens its device with (2.2.2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PnpOpen {
    /// `ClientDeviceID` of the device.
    pub device_id: u32,
    /// `dwDesiredAccess`.
    pub desired_access: u32,
    /// `dwShareMode`.
    pub share_mode: u32,
    /// `dwCreationDisposition`.
    pub creation_disposition: u32,
    /// `dwFlagsAndAttributes`.
    pub flags_and_attributes: u32,
}

impl PnpOpen {
    /// The parameters of the dump of MS-RDPEPNP 4.4: read and write access, share read and write, `OPEN_EXISTING`,
    /// `FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL`.
    #[must_use]
    pub fn dump(device_id: u32) -> Self {
        Self {
            device_id,
            desired_access: 0xC000_0000,
            share_mode: 3,
            creation_disposition: 3,
            flags_and_attributes: 0x4000_0080,
        }
    }
}

/// What the driver reports; take them with [`PnpServer::take_events`]. Data is carried, not printed: `Debug`
/// shows lengths.
#[derive(Clone, PartialEq, Eq)]
pub enum PnpServerEvent {
    /// The Client Version arrived on the control channel (3.3.5.1.1.2).
    ClientVersion {
        /// The client's version.
        client: Version,
    },
    /// The Authenticated Client message was queued (3.3.5.1.1.3).
    AuthenticatedSent,
    /// A device was instantiated (3.3.5.1.2.1); read it with [`PnpServer::device`].
    DeviceAdded {
        /// `ClientDeviceID`.
        device_id: u32,
    },
    /// A device with `CustomFlag` 1 was dropped without telling the client (3.3.5.1.2.1).
    DeviceSkipped {
        /// `ClientDeviceID`.
        device_id: u32,
    },
    /// A device was removed (3.3.5.1.2.2).
    DeviceRemoved {
        /// `ClientDeviceID`.
        device_id: u32,
    },
    /// The Client Capabilities Reply arrived on an I/O channel.
    IoChannelReady {
        /// The dynamic channel id.
        channel_id: u32,
        /// The device the channel is for.
        device_id: u32,
        /// The version both ends use (the lower of the two).
        version: u16,
    },
    /// The `CreateFile` Reply arrived and was a success (an `HRESULT` of zero or positive).
    FileOpened {
        /// The dynamic channel id.
        channel_id: u32,
        /// The device.
        device_id: u32,
    },
    /// The `CreateFile` Reply carried a failure: the operation is aborted (3.3.5.2.2.2) and the channel closes.
    FileFailed {
        /// The dynamic channel id.
        channel_id: u32,
        /// The device.
        device_id: u32,
        /// The `HRESULT`.
        result: u32,
    },
    /// A Read Reply (3.3.5.2.2.4).
    ReadDone {
        /// The dynamic channel id.
        channel_id: u32,
        /// The request.
        request_id: u32,
        /// The `HRESULT`.
        result: u32,
        /// The octets read.
        data: Vec<u8>,
    },
    /// A Write Reply (3.3.5.2.2.6).
    WriteDone {
        /// The dynamic channel id.
        channel_id: u32,
        /// The request.
        request_id: u32,
        /// The `HRESULT`.
        result: u32,
        /// `cbBytesWritten`.
        bytes_written: u32,
    },
    /// An `IOControl` Reply (3.3.5.2.2.8).
    IoControlDone {
        /// The dynamic channel id.
        channel_id: u32,
        /// The request.
        request_id: u32,
        /// The `HRESULT`.
        result: u32,
        /// The output octets.
        data: Vec<u8>,
    },
    /// A Client Device Custom Event (3.3.5.2.2.10), passed on at version 6 or later on both ends.
    CustomEvent {
        /// The dynamic channel id.
        channel_id: u32,
        /// The device the channel is for.
        device_id: u32,
        /// `CustomEventGUID`, in wire octet order.
        guid: [u8; 16],
        /// `Data`.
        data: Vec<u8>,
    },
    /// A channel (`None`: the control channel) broke the protocol and is closed.
    ProtocolError {
        /// The dynamic channel id.
        channel_id: Option<u32>,
        /// What was wrong.
        reason: &'static str,
    },
    /// A channel closed.
    ChannelClosed {
        /// The dynamic channel id (`None`: the control channel).
        channel_id: Option<u32>,
    },
}

impl core::fmt::Debug for PnpServerEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ReadDone {
                channel_id,
                request_id,
                result,
                data,
            } => f
                .debug_struct("ReadDone")
                .field("channel_id", channel_id)
                .field("request_id", request_id)
                .field("result", result)
                .field("len", &data.len())
                .finish(),
            Self::IoControlDone {
                channel_id,
                request_id,
                result,
                data,
            } => f
                .debug_struct("IoControlDone")
                .field("channel_id", channel_id)
                .field("request_id", request_id)
                .field("result", result)
                .field("len", &data.len())
                .finish(),
            Self::CustomEvent {
                channel_id, data, ..
            } => f
                .debug_struct("CustomEvent")
                .field("channel_id", channel_id)
                .field("len", &data.len())
                .finish_non_exhaustive(),
            Self::ClientVersion { client } => f
                .debug_struct("ClientVersion")
                .field("client", client)
                .finish(),
            Self::AuthenticatedSent => f.write_str("AuthenticatedSent"),
            Self::DeviceAdded { device_id } => f
                .debug_struct("DeviceAdded")
                .field("device_id", device_id)
                .finish(),
            Self::DeviceSkipped { device_id } => f
                .debug_struct("DeviceSkipped")
                .field("device_id", device_id)
                .finish(),
            Self::DeviceRemoved { device_id } => f
                .debug_struct("DeviceRemoved")
                .field("device_id", device_id)
                .finish(),
            Self::IoChannelReady {
                channel_id,
                device_id,
                version,
            } => f
                .debug_struct("IoChannelReady")
                .field("channel_id", channel_id)
                .field("device_id", device_id)
                .field("version", version)
                .finish(),
            Self::FileOpened {
                channel_id,
                device_id,
            } => f
                .debug_struct("FileOpened")
                .field("channel_id", channel_id)
                .field("device_id", device_id)
                .finish(),
            Self::FileFailed {
                channel_id,
                device_id,
                result,
            } => f
                .debug_struct("FileFailed")
                .field("channel_id", channel_id)
                .field("device_id", device_id)
                .field("result", result)
                .finish(),
            Self::WriteDone {
                channel_id,
                request_id,
                result,
                bytes_written,
            } => f
                .debug_struct("WriteDone")
                .field("channel_id", channel_id)
                .field("request_id", request_id)
                .field("result", result)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::ProtocolError { channel_id, reason } => f
                .debug_struct("ProtocolError")
                .field("channel_id", channel_id)
                .field("reason", reason)
                .finish(),
            Self::ChannelClosed { channel_id } => f
                .debug_struct("ChannelClosed")
                .field("channel_id", channel_id)
                .finish(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Capabilities,
    Create,
    Read(u32),
    Write(usize),
    IoControl(u32),
}

impl Pending {
    fn kind(self) -> ReplyKind {
        match self {
            Self::Capabilities => ReplyKind::Capabilities,
            Self::Create => ReplyKind::CreateFile,
            Self::Read(_) => ReplyKind::Read,
            Self::Write(_) => ReplyKind::Write,
            Self::IoControl(_) => ReplyKind::IoControl,
        }
    }
}

struct IoChannel {
    device_id: u32,
    open: PnpOpen,
    version: Option<u16>,
    custom_events: bool,
    opened: bool,
    pending: BTreeMap<u32, Pending>,
    cancelled: BTreeSet<u32>,
    outgoing: VecDeque<Vec<u8>>,
    failed: bool,
}

struct Driver {
    limits: PnpServerLimits,
    info_channel: Option<u32>,
    client: Option<Version>,
    logged_on: bool,
    authenticated_sent: bool,
    info_failed: bool,
    info_out: VecDeque<Vec<u8>>,
    devices: BTreeMap<u32, DeviceDescription>,
    channels: BTreeMap<u32, IoChannel>,
    events: VecDeque<PnpServerEvent>,
}

#[derive(Clone, Copy)]
enum Role {
    Info,
    Io(PnpOpen),
}

struct Handler {
    inner: Rc<RefCell<Driver>>,
    role: Role,
}

/// The server side of Plug and Play device redirection. See the module documentation.
pub struct PnpServer {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for PnpServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("PnpServer")
                .field("devices", &d.devices.len())
                .field("channels", &d.channels.len())
                .field("authenticated", &d.authenticated_sent)
                .finish_non_exhaustive(),
            Err(_) => f.write_str("PnpServer(busy)"),
        }
    }
}

impl Driver {
    fn event(&mut self, e: PnpServerEvent) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn info_fail(&mut self, reason: &'static str) -> Vec<Vec<u8>> {
        self.info_failed = true;
        self.event(PnpServerEvent::ProtocolError {
            channel_id: None,
            reason,
        });
        Vec::new()
    }

    fn maybe_authenticate(&mut self) {
        if self.logged_on
            && !self.authenticated_sent
            && self.client.is_some()
            && self.info_channel.is_some()
        {
            if let Ok(m) = InfoPdu::ServerLogon.encode() {
                self.info_out.push_back(m);
                self.authenticated_sent = true;
                self.event(PnpServerEvent::AuthenticatedSent);
            }
        }
    }

    fn info_message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        match InfoPdu::decode(data) {
            Err(_) => self.info_fail("malformed message"),
            Ok(InfoPdu::Version(v)) => {
                if self.client.is_some() {
                    return self.info_fail("repeated Client Version");
                }
                self.client = Some(v);
                self.event(PnpServerEvent::ClientVersion { client: v });
                self.maybe_authenticate();
                // The Authenticated Client message, if due, goes out with the next poll of the channel.
                Vec::new()
            }
            Ok(InfoPdu::RedirectDevices(list)) => {
                if self.client.is_none() {
                    return self.info_fail("device addition before the Client Version");
                }
                if !self.authenticated_sent {
                    return self
                        .info_fail("device addition before the Authenticated Client message");
                }
                for d in list {
                    let id = d.client_device_id;
                    if self.devices.contains_key(&id) {
                        // 3.3.5.1.2.1: SHOULD terminate the control channel; the I/O channels go on.
                        return self.info_fail("duplicate ClientDeviceId");
                    }
                    if d.custom_flag == custom_flag::OPTIONAL && !self.limits.accept_optional {
                        self.event(PnpServerEvent::DeviceSkipped { device_id: id });
                        continue;
                    }
                    if self.devices.len() >= self.limits.max_devices {
                        return self.info_fail("device list full");
                    }
                    self.devices.insert(id, d);
                    self.event(PnpServerEvent::DeviceAdded { device_id: id });
                }
                Vec::new()
            }
            Ok(InfoPdu::UnredirectDevice { client_device_id }) => {
                if self.client.is_none() || !self.authenticated_sent {
                    return self
                        .info_fail("device removal before the Authenticated Client message");
                }
                if self.devices.remove(&client_device_id).is_some() {
                    for c in self.channels.values_mut() {
                        if c.device_id == client_device_id {
                            c.failed = true;
                            c.pending.clear();
                            c.outgoing.clear();
                        }
                    }
                    self.event(PnpServerEvent::DeviceRemoved {
                        device_id: client_device_id,
                    });
                }
                Vec::new()
            }
            // Server-to-client messages cannot arrive from the client.
            Ok(InfoPdu::ServerLogon) => self.info_fail("server message from the client"),
        }
    }

    fn io_fail(&mut self, channel_id: u32, reason: &'static str) -> Vec<Vec<u8>> {
        if let Some(c) = self.channels.get_mut(&channel_id) {
            c.failed = true;
            c.pending.clear();
            c.outgoing.clear();
        }
        self.event(PnpServerEvent::ProtocolError {
            channel_id: Some(channel_id),
            reason,
        });
        Vec::new()
    }

    fn lowest_free_id(c: &IoChannel) -> Option<u32> {
        (0..MAX_REQUEST_ID).find(|i| !c.pending.contains_key(i))
    }

    #[allow(clippy::too_many_lines)] // one arm per reply of 3.3.5.2
    fn io_message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Some(first) = data.get(..4) else {
            return self.io_fail(channel_id, "message shorter than its header");
        };
        let word = u32::from_le_bytes([first[0], first[1], first[2], first[3]]);
        let request_id = word & MAX_REQUEST_ID;
        let custom = word >> 24 == 1;
        let (kind, device_id, opened, custom_events) = match self.channels.get(&channel_id) {
            Some(c) => {
                if c.failed {
                    return Vec::new();
                }
                let kind = if custom {
                    Some(ReplyKind::Capabilities)
                } else {
                    c.pending.get(&request_id).map(|p| p.kind())
                };
                (kind, c.device_id, c.opened, c.custom_events)
            }
            None => return Vec::new(),
        };
        let Some(kind) = kind else {
            return self.io_fail(channel_id, "reply to a request that was not made");
        };
        let Ok(msg) = ClientMessage::decode(data, kind) else {
            return self.io_fail(channel_id, "malformed reply");
        };
        if custom {
            // 3.3.5.2.2.10: processed only when both ends run version 6 or later, else ignored.
            if let ClientMessage::CustomEvent { guid, data } = msg {
                if custom_events && opened {
                    self.event(PnpServerEvent::CustomEvent {
                        channel_id,
                        device_id,
                        guid,
                        data,
                    });
                }
            }
            return Vec::new();
        }
        let pending = match self.channels.get_mut(&channel_id) {
            Some(c) => c.pending.remove(&request_id),
            None => None,
        };
        let Some(pending) = pending else {
            return Vec::new();
        };
        match (pending, msg) {
            (
                Pending::Capabilities,
                ClientMessage::Capabilities {
                    version: theirs, ..
                },
            ) => {
                let ours = self.limits.io_version.min(theirs);
                if let Some(c) = self.channels.get_mut(&channel_id) {
                    c.version = Some(ours);
                    c.custom_events =
                        self.limits.io_version >= IO_VERSION_6 && theirs >= IO_VERSION_6;
                }
                self.event(PnpServerEvent::IoChannelReady {
                    channel_id,
                    device_id,
                    version: ours,
                });
                // 3.3.5.2.1.2: no I/O before the version arrived; now the file is opened.
                let open = match self.channels.get(&channel_id) {
                    Some(c) => c.open,
                    None => return Vec::new(),
                };
                self.queue_request(
                    channel_id,
                    Pending::Create,
                    ServerBody::CreateFile(CreateFile {
                        device_id: open.device_id,
                        desired_access: open.desired_access,
                        share_mode: open.share_mode,
                        creation_disposition: open.creation_disposition,
                        flags_and_attributes: open.flags_and_attributes,
                    }),
                )
                .map_or_else(
                    |_| self.io_fail(channel_id, "request id space exhausted"),
                    |m| alloc::vec![m],
                )
            }
            (Pending::Create, ClientMessage::CreateFile { result, .. }) => {
                if result & 0x8000_0000 == 0 {
                    if let Some(c) = self.channels.get_mut(&channel_id) {
                        c.opened = true;
                    }
                    self.event(PnpServerEvent::FileOpened {
                        channel_id,
                        device_id,
                    });
                } else {
                    if let Some(c) = self.channels.get_mut(&channel_id) {
                        c.failed = true;
                    }
                    self.event(PnpServerEvent::FileFailed {
                        channel_id,
                        device_id,
                        result,
                    });
                }
                Vec::new()
            }
            (Pending::Read(max), ClientMessage::Read { result, data, .. }) => {
                if data.len() > max as usize {
                    return self.io_fail(channel_id, "read reply longer than asked");
                }
                self.cancelled_done(channel_id, request_id);
                self.event(PnpServerEvent::ReadDone {
                    channel_id,
                    request_id,
                    result,
                    data,
                });
                Vec::new()
            }
            (
                Pending::Write(sent),
                ClientMessage::Write {
                    result,
                    bytes_written,
                    ..
                },
            ) => {
                if bytes_written as usize > sent {
                    return self.io_fail(channel_id, "write reply claims more than was sent");
                }
                self.cancelled_done(channel_id, request_id);
                self.event(PnpServerEvent::WriteDone {
                    channel_id,
                    request_id,
                    result,
                    bytes_written,
                });
                Vec::new()
            }
            (Pending::IoControl(cb_out), ClientMessage::IoControl { result, data, .. }) => {
                // 3.3.5.2.2.8: cbBytesReadReturned above cbOut terminates the channel.
                if data.len() > cb_out as usize {
                    return self.io_fail(channel_id, "IOControl reply longer than cbOut");
                }
                self.cancelled_done(channel_id, request_id);
                self.event(PnpServerEvent::IoControlDone {
                    channel_id,
                    request_id,
                    result,
                    data,
                });
                Vec::new()
            }
            _ => self.io_fail(channel_id, "reply of the wrong kind"),
        }
    }

    fn cancelled_done(&mut self, channel_id: u32, request_id: u32) {
        if let Some(c) = self.channels.get_mut(&channel_id) {
            c.cancelled.remove(&request_id);
        }
    }

    /// Allocate an id, record the request as pending and encode it.
    fn queue_request(
        &mut self,
        channel_id: u32,
        pending: Pending,
        body: ServerBody,
    ) -> Result<Vec<u8>, Error> {
        let c = self
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        if c.pending.len() >= self.limits.max_pending {
            return Err(Error::TooLong("pending requests"));
        }
        let id = Self::lowest_free_id(c).ok_or(Error::TooLong("request ids"))?;
        let bytes = ServerRequest {
            request_id: id,
            body,
        }
        .encode()?;
        c.pending.insert(id, pending);
        Ok(bytes)
    }
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Info => {
                d.info_channel = Some(channel_id);
                d.client = None;
                d.authenticated_sent = false;
                d.info_failed = false;
                let v = Version {
                    major: d.limits.version.0,
                    minor: d.limits.version.1,
                    capabilities: CAPABILITY_DYNAMIC_DEVICES,
                };
                // 3.3.5.1.1.1: the first message the server sends.
                InfoPdu::Version(v).encode().into_iter().collect()
            }
            Role::Io(open) => {
                let version = d.limits.io_version;
                d.channels.insert(
                    channel_id,
                    IoChannel {
                        device_id: open.device_id,
                        open,
                        version: None,
                        custom_events: false,
                        opened: false,
                        pending: BTreeMap::new(),
                        cancelled: BTreeSet::new(),
                        outgoing: VecDeque::new(),
                        failed: false,
                    },
                );
                // 3.3.5.2.1.1: the first message the server sends on each I/O channel.
                d.queue_request(
                    channel_id,
                    Pending::Capabilities,
                    ServerBody::Capabilities { version },
                )
                .into_iter()
                .collect()
            }
        }
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Info => d.info_message(data),
            Role::Io(_) => d.io_message(channel_id, data),
        }
    }

    fn close(&mut self, channel_id: u32) {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return;
        };
        match self.role {
            Role::Info => {
                // After a protocol error the devices stay (3.3.5.1.2.1: the I/O channels go on); after any
                // other close the client announces them again on its next control channel.
                if !d.info_failed {
                    d.devices.clear();
                }
                d.info_channel = None;
                d.client = None;
                d.authenticated_sent = false;
                d.info_failed = false;
                d.info_out.clear();
                d.event(PnpServerEvent::ChannelClosed { channel_id: None });
            }
            Role::Io(_) => {
                d.channels.remove(&channel_id);
                d.event(PnpServerEvent::ChannelClosed {
                    channel_id: Some(channel_id),
                });
            }
        }
    }

    fn outgoing(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        match self.role {
            Role::Info => {
                d.maybe_authenticate();
                d.info_out.drain(..).collect()
            }
            Role::Io(_) => d
                .channels
                .get_mut(&channel_id)
                .map(|c| c.outgoing.drain(..).collect())
                .unwrap_or_default(),
        }
    }

    fn close_requested(&mut self, channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|d| match self.role {
            Role::Info => d.info_failed,
            Role::Io(_) => d.channels.get(&channel_id).is_some_and(|c| c.failed),
        })
    }
}

impl Default for PnpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl PnpServer {
    /// A server with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(PnpServerLimits::default())
    }

    /// A server with the given limits.
    #[must_use]
    pub fn with_limits(limits: PnpServerLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                info_channel: None,
                client: None,
                logged_on: false,
                authenticated_sent: false,
                info_failed: false,
                info_out: VecDeque::new(),
                devices: BTreeMap::new(),
                channels: BTreeMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler for the control channel, to give [`crate::dvc_server::DvcServerManager::create_channel`]
    /// under [`crate::rdpepnp::INFO_CHANNEL_NAME`].
    #[must_use]
    pub fn info_handler(&self) -> Box<dyn DvcServerHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Info,
        })
    }

    /// The handler for one I/O channel opening `open`, to give
    /// [`crate::dvc_server::DvcServerManager::create_channel`] under [`crate::rdpepnp::IO_CHANNEL_NAME`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for a device that is not held (a file is opened on a device the client announced),
    /// or when the driver is busy; [`Error::TooLong`] at [`PnpServerLimits::max_channels`].
    pub fn io_handler(&self, open: PnpOpen) -> Result<Box<dyn DvcServerHandler>, Error> {
        let d = self
            .inner
            .try_borrow()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if !d.devices.contains_key(&open.device_id) {
            return Err(Error::Invalid("unknown device"));
        }
        if d.channels.len() >= d.limits.max_channels {
            return Err(Error::TooLong("I/O channels"));
        }
        Ok(Box::new(Handler {
            inner: Rc::clone(&self.inner),
            role: Role::Io(open),
        }))
    }

    /// The user logged on to the session (3.3.5.1.1.3): the Authenticated Client message is queued for the
    /// control channel as soon as the Client Version arrived, and goes out with the next
    /// [`crate::dvc_server::DvcServerManager::poll`].
    pub fn user_logged_on(&self) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.logged_on = true;
            d.maybe_authenticate();
        }
    }

    /// The devices instantiated so far.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceDescription> {
        self.inner
            .try_borrow()
            .map(|d| d.devices.values().cloned().collect())
            .unwrap_or_default()
    }

    /// The device with `client_device_id`.
    #[must_use]
    pub fn device(&self, client_device_id: u32) -> Option<DeviceDescription> {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| d.devices.get(&client_device_id).cloned())
    }

    /// Whether the Authenticated Client message was queued on the current control channel.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.authenticated_sent)
    }

    /// Whether the I/O channel's file was opened.
    #[must_use]
    pub fn is_open(&self, channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|d| {
            d.channels
                .get(&channel_id)
                .is_some_and(|c| c.opened && !c.failed)
        })
    }

    /// The version both ends use on the I/O channel, after the capabilities reply.
    #[must_use]
    pub fn io_version(&self, channel_id: u32) -> Option<u16> {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| d.channels.get(&channel_id).and_then(|c| c.version))
    }

    /// Requests outstanding on the I/O channel.
    #[must_use]
    pub fn pending(&self, channel_id: u32) -> usize {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| d.channels.get(&channel_id).map(|c| c.pending.len()))
            .unwrap_or(0)
    }

    fn request(&self, channel_id: u32, pending: Pending, body: ServerBody) -> Result<u32, Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let c = d
            .channels
            .get(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        if !c.opened || c.failed {
            return Err(Error::Invalid("file not open"));
        }
        let bytes = d.queue_request(channel_id, pending, body)?;
        let c = d
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        let id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
        c.outgoing.push_back(bytes);
        Ok(id)
    }

    /// Queue a Read Request (3.3.5.2.2.3). Returns its `RequestId`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a channel that is not open, [`Error::TooLong`] above
    /// [`PnpServerLimits::max_io`] or [`PnpServerLimits::max_pending`].
    pub fn read(&self, channel_id: u32, bytes_to_read: u32, offset: u64) -> Result<u32, Error> {
        self.check_io(bytes_to_read as usize)?;
        self.request(
            channel_id,
            Pending::Read(bytes_to_read),
            ServerBody::Read {
                bytes_to_read,
                offset,
            },
        )
    }

    /// Queue a Write Request (3.3.5.2.2.5). Returns its `RequestId`.
    ///
    /// # Errors
    /// As [`Self::read`].
    pub fn write(&self, channel_id: u32, offset: u64, data: &[u8]) -> Result<u32, Error> {
        self.check_io(data.len())?;
        self.request(
            channel_id,
            Pending::Write(data.len()),
            ServerBody::Write {
                offset,
                data: data.to_vec(),
            },
        )
    }

    /// Queue an `IOControl` Request (3.3.5.2.2.7): `cb_out` is the output size the reply may hold. Returns its
    /// `RequestId`.
    ///
    /// # Errors
    /// As [`Self::read`].
    pub fn io_control(
        &self,
        channel_id: u32,
        io_code: u32,
        data_in: &[u8],
        cb_out: u32,
    ) -> Result<u32, Error> {
        self.check_io(data_in.len().max(cb_out as usize))?;
        self.request(
            channel_id,
            Pending::IoControl(cb_out),
            ServerBody::IoControl {
                io_code,
                cb_out,
                data_in: data_in.to_vec(),
                data_out: Vec::new(),
            },
        )
    }

    /// Queue a Specific `IoCancel` Request for the outstanding `request_id` (3.3.5.2.2.9). The request stays
    /// outstanding until its reply arrives, and is cancelled at most once.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a request that is not outstanding or was cancelled already.
    pub fn cancel(&self, channel_id: u32, request_id: u32) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let c = d
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        if !c.opened || c.failed {
            return Err(Error::Invalid("file not open"));
        }
        if !matches!(
            c.pending.get(&request_id),
            Some(Pending::Read(_) | Pending::Write(_) | Pending::IoControl(_))
        ) {
            return Err(Error::Invalid("no such outstanding request"));
        }
        if !c.cancelled.insert(request_id) {
            return Err(Error::Invalid("request already cancelled"));
        }
        let bytes = ServerRequest {
            request_id: MAX_REQUEST_ID,
            body: ServerBody::IoCancel {
                id_to_cancel: request_id,
            },
        }
        .encode()?;
        c.outgoing.push_back(bytes);
        Ok(())
    }

    fn check_io(&self, n: usize) -> Result<(), Error> {
        let max = self
            .inner
            .try_borrow()
            .map_err(|_| Error::Invalid("driver busy"))?
            .limits
            .max_io;
        if n > max {
            return Err(Error::TooLong("I/O size"));
        }
        Ok(())
    }

    /// Ask for the I/O channel to be closed: the manager closes it at the next poll.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an unknown channel.
    pub fn close_file(&self, channel_id: u32) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        let c = d
            .channels
            .get_mut(&channel_id)
            .ok_or(Error::Invalid("no such channel"))?;
        c.failed = true;
        Ok(())
    }

    /// What happened since the last call.
    #[must_use]
    pub fn take_events(&self) -> Vec<PnpServerEvent> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }
}
