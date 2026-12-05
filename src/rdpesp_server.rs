//! The server side of serial and parallel port redirection (MS-RDPESP 3.3): a sans-I/O [`PortServer`]
//! over the port devices a [`crate::rdpdr_server::Server`] accepted. A port message is an MS-RDPEFS device I/O
//! message, so the requests the server sends are `RequestBody::Create`, `Read`, `Write`, `DeviceControl` and
//! `Close` through [`crate::rdpdr_server::Server::send_request`], and this module adds what 3.3 asks of the
//! server and what the text of 2.2.2 and 3.2 implies for it:
//!
//! * **A pseudo port per announced device** (3.3.5.1.1): the `DeviceId` and the kind and name of every serial
//!   or parallel device the client announced are kept ([`PortServer::port`]).
//! * **The `FileId` association** (3.3.5.1.7): the id a create response returns is kept as an open file of the
//!   port, and every later request names it; a request on a file that is not open is refused here.
//! * **The requests** (3.3.5.1.2 to 3.3.5.1.6): [`PortServer::open`], [`PortServer::close`],
//!   [`PortServer::write`], [`PortServer::read`] and [`PortServer::control`]. A device control checks the
//!   `IoControlCode` against the table of 2.2.2.6 and the kind of the port unless
//!   [`PortServerPolicy::allow_unlisted_ioctls`] is set, and the reads, writes and buffers against bounds.
//! * **The replies** (3.3.5.1.7 to 3.3.5.1.11): each completion is paired with the request that caused it and
//!   reported as a [`PortEvent`] carrying the result for the application ("forwards the result"). A read may
//!   be shorter than asked (3.2.5.1.4); a control output longer than the request's `OutputBufferLength`, or a
//!   write count above the data, is refused by the channel before it reaches here.
//!
//! The buffers of a device control are "as defined in [MSFT-WDDK] and [MSDN-PORTS]" (2.2.2.6), which the
//! specification store does not hold, so they are opaque octets here; [`typed_control_reply`] decodes the one
//! reply the specification shows in 4.4 (the baud rate). `docs/notes/rdpesp-server.md` records what was read.
//!
//! Feed every [`crate::rdpdr_server::ServerEvent`] to [`PortServer::on_event`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::rdpdr::{CompletionBody, CreateRequest, NtStatus, RequestBody, SessionError, code};
use crate::rdpdr_server::{AbortReason, Server, ServerEvent, ServerOutput};
use crate::rdpesp::{PortKind, decode_port_announce, ioctl, ioctl_info};

/// Bounds and switches of a [`PortServer`]. The specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortServerPolicy {
    /// Files open at once on one port.
    pub max_open: usize,
    /// Requests outstanding at once, over all ports.
    pub max_outstanding: usize,
    /// The most octets one read asks for.
    pub max_read: u32,
    /// The most octets one write carries.
    pub max_write: usize,
    /// The most octets of control input, and of control output asked for.
    pub max_control: usize,
    /// Send a control code that is not in the table of 2.2.2.6, or one of the other kind of port.
    pub allow_unlisted_ioctls: bool,
}

impl Default for PortServerPolicy {
    fn default() -> Self {
        Self {
            max_open: 4,
            max_outstanding: 16,
            max_read: 1 << 20,
            max_write: 1 << 20,
            max_control: 64 * 1024,
            allow_unlisted_ioctls: false,
        }
    }
}

/// Why a [`PortServer`] refused an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortServerError {
    /// A structure that cannot be encoded.
    Codec(Error),
    /// The device channel refused the request; nothing was recorded.
    Session(SessionError),
    /// No port with that `DeviceId` was announced and accepted.
    UnknownPort,
    /// The file is not open on the port.
    NotOpen,
    /// The `IoControlCode` is not one of the port's kind in the table of 2.2.2.6.
    IoctlNotListed,
    /// A [`PortServerPolicy`] bound was reached.
    LimitExceeded(&'static str),
    /// A value outside what is allowed.
    Invalid(&'static str),
}

impl core::fmt::Display for PortServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "port redirection codec: {e}"),
            Self::Session(e) => write!(f, "port request refused by the device channel: {e}"),
            Self::UnknownPort => f.write_str("port not announced"),
            Self::NotOpen => f.write_str("port file is not open"),
            Self::IoctlNotListed => f.write_str("control code is not listed for this port"),
            Self::LimitExceeded(w) => write!(f, "port server limit exceeded: {w}"),
            Self::Invalid(w) => write!(f, "invalid port server value: {w}"),
        }
    }
}

impl core::error::Error for PortServerError {}

impl From<Error> for PortServerError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

impl From<SessionError> for PortServerError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// A port the client announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    /// `DeviceId`.
    pub device_id: u32,
    /// Serial or parallel.
    pub kind: PortKind,
    /// `PreferredDosName` (Windows uses `COM<n>` and `LPT<n>`).
    pub name: String,
}

/// Which request a [`PortEvent::Failed`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortOp {
    /// A create.
    Open,
    /// A close.
    Close,
    /// A read.
    Read,
    /// A write.
    Write,
    /// A device control with this `IoControlCode`.
    Control(u32),
}

/// The typed form of a control reply this module knows (2.2.2.6 gives no layouts; 4.4 shows one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedControl {
    /// `IOCTL_SERIAL_GET_BAUD_RATE`: four octets, little-endian (4.4: `80 25 00 00` is 9600).
    BaudRate(u32),
}

/// Decode the reply of a control code this module knows; [`None`] for any other code, or an output of
/// another size, which stays opaque.
#[must_use]
pub fn typed_control_reply(ioctl_code: u32, output: &[u8]) -> Option<TypedControl> {
    match (ioctl_code, output) {
        (ioctl::IOCTL_SERIAL_GET_BAUD_RATE, [a, b, c, d]) => {
            Some(TypedControl::BaudRate(u32::from_le_bytes([*a, *b, *c, *d])))
        }
        _ => None,
    }
}

/// Something the caller may want to know.
#[derive(Clone, PartialEq, Eq)]
pub enum PortEvent {
    /// A port was announced and accepted (3.3.5.1.1).
    PortAdded(PortInfo),
    /// A device announced as a port whose data does not parse; it is not tracked.
    PortInvalid {
        /// `DeviceId`.
        device_id: u32,
        /// What was wrong.
        error: Error,
    },
    /// The port left (the client removed it); its files are forgotten and its requests aborted.
    PortRemoved {
        /// `DeviceId`.
        device_id: u32,
    },
    /// The create response arrived (3.3.5.1.7).
    Opened {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The `FileId` the client returned.
        file_id: u32,
    },
    /// The close response arrived (3.3.5.1.8); the file is forgotten.
    Closed {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The file.
        file_id: u32,
    },
    /// The write response arrived (3.3.5.1.9): `length` octets were written.
    Written {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The file.
        file_id: u32,
        /// `Length`: at most the octets sent.
        length: u32,
    },
    /// The read response arrived (3.3.5.1.10): possibly fewer octets than asked (3.2.5.1.4).
    Read {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The file.
        file_id: u32,
        /// `ReadData`.
        data: Vec<u8>,
    },
    /// The device control response arrived (3.3.5.1.11).
    Control {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The file.
        file_id: u32,
        /// The `IoControlCode` that was sent.
        ioctl: u32,
        /// `OutputBuffer`.
        output: Vec<u8>,
        /// The output decoded, for the codes [`typed_control_reply`] knows.
        typed: Option<TypedControl>,
    },
    /// The request completed with an `IoStatus` other than success; the result is forwarded as it is.
    Failed {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// The file (0 for a failed create).
        file_id: u32,
        /// Which request.
        op: PortOp,
        /// The `IoStatus`.
        status: NtStatus,
    },
    /// The request ended without a completion.
    Aborted {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
        /// Why.
        reason: AbortReason,
    },
    /// The caller's timeout elapsed ([`Server::poll_timeouts`]); the request is no longer waited for.
    TimedOut {
        /// The request.
        completion_id: u32,
        /// The port.
        device_id: u32,
    },
}

impl core::fmt::Debug for PortEvent {
    /// Lengths, never the octets of a read, a write or a control reply.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read {
                completion_id,
                data,
                ..
            } => f
                .debug_struct("Read")
                .field("completion_id", completion_id)
                .field("len", &data.len())
                .finish_non_exhaustive(),
            Self::Control {
                completion_id,
                ioctl,
                output,
                ..
            } => f
                .debug_struct("Control")
                .field("completion_id", completion_id)
                .field("ioctl", &format_args!("{ioctl:#010x}"))
                .field("len", &output.len())
                .finish_non_exhaustive(),
            Self::PortAdded(p) => f.debug_tuple("PortAdded").field(p).finish(),
            Self::PortInvalid { device_id, error } => f
                .debug_struct("PortInvalid")
                .field("device_id", device_id)
                .field("error", error)
                .finish(),
            Self::PortRemoved { device_id } => f
                .debug_struct("PortRemoved")
                .field("device_id", device_id)
                .finish(),
            Self::Opened {
                completion_id,
                device_id,
                file_id,
            } => f
                .debug_struct("Opened")
                .field("completion_id", completion_id)
                .field("device_id", device_id)
                .field("file_id", file_id)
                .finish(),
            Self::Closed {
                completion_id,
                device_id,
                file_id,
            } => f
                .debug_struct("Closed")
                .field("completion_id", completion_id)
                .field("device_id", device_id)
                .field("file_id", file_id)
                .finish(),
            Self::Written {
                completion_id,
                length,
                ..
            } => f
                .debug_struct("Written")
                .field("completion_id", completion_id)
                .field("length", length)
                .finish_non_exhaustive(),
            Self::Failed {
                completion_id,
                op,
                status,
                ..
            } => f
                .debug_struct("Failed")
                .field("completion_id", completion_id)
                .field("op", op)
                .field("status", status)
                .finish_non_exhaustive(),
            Self::Aborted {
                completion_id,
                reason,
                ..
            } => f
                .debug_struct("Aborted")
                .field("completion_id", completion_id)
                .field("reason", reason)
                .finish_non_exhaustive(),
            Self::TimedOut { completion_id, .. } => f
                .debug_struct("TimedOut")
                .field("completion_id", completion_id)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Open,
    Close,
    Read,
    Write,
    Control(u32),
}

#[derive(Debug, Clone, Copy)]
struct Outstanding {
    file_id: u32,
    call: Call,
}

/// The server side of port redirection. See the module documentation.
pub struct PortServer {
    policy: PortServerPolicy,
    ports: BTreeMap<u32, PortInfo>,
    files: BTreeSet<(u32, u32)>,
    outstanding: BTreeMap<(u32, u32), Outstanding>,
}

impl core::fmt::Debug for PortServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PortServer")
            .field("ports", &self.ports.len())
            .field("files", &self.files.len())
            .field("outstanding", &self.outstanding.len())
            .finish_non_exhaustive()
    }
}

impl PortServer {
    /// A server that knows no port yet.
    ///
    /// # Errors
    /// [`PortServerError::Invalid`] for a bound of zero.
    pub fn new(policy: PortServerPolicy) -> Result<Self, PortServerError> {
        if policy.max_open == 0
            || policy.max_outstanding == 0
            || policy.max_read == 0
            || policy.max_write == 0
            || policy.max_control == 0
        {
            return Err(PortServerError::Invalid("policy"));
        }
        Ok(Self {
            policy,
            ports: BTreeMap::new(),
            files: BTreeSet::new(),
            outstanding: BTreeMap::new(),
        })
    }

    /// The ports announced and accepted, by `DeviceId`.
    pub fn ports(&self) -> impl Iterator<Item = &PortInfo> {
        self.ports.values()
    }

    /// The port with `device_id`.
    #[must_use]
    pub fn port(&self, device_id: u32) -> Option<&PortInfo> {
        self.ports.get(&device_id)
    }

    /// Whether `file_id` is open on the port.
    #[must_use]
    pub fn is_open(&self, device_id: u32, file_id: u32) -> bool {
        self.files.contains(&(device_id, file_id))
    }

    /// Files open, over all ports.
    #[must_use]
    pub fn open_files(&self) -> usize {
        self.files.len()
    }

    /// Requests sent and not yet answered.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    fn check_room(&self) -> Result<(), PortServerError> {
        if self.outstanding.len() >= self.policy.max_outstanding {
            return Err(PortServerError::LimitExceeded("outstanding requests"));
        }
        Ok(())
    }

    fn check_file(&self, device_id: u32, file_id: u32) -> Result<(), PortServerError> {
        if !self.ports.contains_key(&device_id) {
            return Err(PortServerError::UnknownPort);
        }
        if !self.files.contains(&(device_id, file_id)) {
            return Err(PortServerError::NotOpen);
        }
        self.check_room()
    }

    fn send(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        file_id: u32,
        call: Call,
        body: RequestBody,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        let (cid, out) = server.send_request(now, device_id, file_id, body)?;
        self.outstanding
            .insert((device_id, cid), Outstanding { file_id, call });
        Ok((cid, out))
    }

    /// Open the port (3.3.5.1.2): a create request. 2.2.2.2 says the parameters are the application's and
    /// that `PathLength` is 0; the values are those of the dump of 4.2 (`DesiredAccess` 0x00100080,
    /// `SharedAccess` 7, `CreateDisposition` 1, `CreateOptions` 0x60). The `FileId` comes back in
    /// [`PortEvent::Opened`].
    ///
    /// # Errors
    /// [`PortServerError::UnknownPort`], [`PortServerError::LimitExceeded`] at the bounds, or what the channel
    /// refuses.
    pub fn open(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        self.open_with(
            server,
            now,
            device_id,
            CreateRequest {
                desired_access: 0x0010_0080,
                allocation_size: 0,
                file_attributes: 0,
                shared_access: 7,
                create_disposition: code::FILE_OPEN,
                create_options: 0x60,
                path: Vec::new(),
            },
        )
    }

    /// As [`Self::open`] with the create parameters of the application ("the server passes all the create
    /// parameters obtained from the application request over to the client", 3.3.5.1.2). The path is
    /// cleared: 2.2.2.2 says `PathLength` is 0.
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn open_with(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        mut create: CreateRequest,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        if !self.ports.contains_key(&device_id) {
            return Err(PortServerError::UnknownPort);
        }
        self.check_room()?;
        let open_on_port = self.files.iter().filter(|(d, _)| *d == device_id).count();
        let opening_on_port = self
            .outstanding
            .iter()
            .filter(|((d, _), o)| *d == device_id && o.call == Call::Open)
            .count();
        if open_on_port + opening_on_port >= self.policy.max_open {
            return Err(PortServerError::LimitExceeded("open files"));
        }
        create.path.clear();
        self.send(
            server,
            now,
            device_id,
            0,
            Call::Open,
            RequestBody::Create(create),
        )
    }

    /// Close a file (3.3.5.1.3): a close request. The file stays open until the response arrives.
    ///
    /// # Errors
    /// [`PortServerError::UnknownPort`], [`PortServerError::NotOpen`], or what the channel refuses.
    pub fn close(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        file_id: u32,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        self.check_file(device_id, file_id)?;
        self.send(
            server,
            now,
            device_id,
            file_id,
            Call::Close,
            RequestBody::Close,
        )
    }

    /// Write to a file (3.3.5.1.4). The offset is ignored by the client (3.2.5.1.5) and sent as 0.
    ///
    /// # Errors
    /// [`PortServerError::Invalid`] for no data, [`PortServerError::LimitExceeded`] above
    /// [`PortServerPolicy::max_write`]; as [`Self::close`].
    pub fn write(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        file_id: u32,
        data: &[u8],
    ) -> Result<(u32, ServerOutput), PortServerError> {
        if data.is_empty() {
            return Err(PortServerError::Invalid("no data"));
        }
        if data.len() > self.policy.max_write {
            return Err(PortServerError::LimitExceeded("write size"));
        }
        self.check_file(device_id, file_id)?;
        self.send(
            server,
            now,
            device_id,
            file_id,
            Call::Write,
            RequestBody::Write {
                offset: 0,
                data: data.to_vec(),
            },
        )
    }

    /// Read from a file (3.3.5.1.5): up to `length` octets; the client may answer with fewer (3.2.5.1.4).
    ///
    /// # Errors
    /// [`PortServerError::Invalid`] for a length of zero, [`PortServerError::LimitExceeded`] above
    /// [`PortServerPolicy::max_read`]; as [`Self::close`].
    pub fn read(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        file_id: u32,
        length: u32,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        if length == 0 {
            return Err(PortServerError::Invalid("read length"));
        }
        if length > self.policy.max_read {
            return Err(PortServerError::LimitExceeded("read size"));
        }
        self.check_file(device_id, file_id)?;
        self.send(
            server,
            now,
            device_id,
            file_id,
            Call::Read,
            RequestBody::Read { length, offset: 0 },
        )
    }

    /// A device control (3.3.5.1.6): `ioctl_code` with `input`, and room for `output_buffer_length` octets
    /// back (4.4: `IOCTL_SERIAL_GET_BAUD_RATE` is sent with 4 and no input).
    ///
    /// # Errors
    /// [`PortServerError::IoctlNotListed`] for a code outside the table of 2.2.2.6 or of the other kind of
    /// port (unless [`PortServerPolicy::allow_unlisted_ioctls`]), [`PortServerError::LimitExceeded`] above
    /// [`PortServerPolicy::max_control`]; as [`Self::close`].
    #[allow(clippy::too_many_arguments)] // the fields of the request: server, clock, file, code, buffers
    pub fn control(
        &mut self,
        server: &mut Server,
        now: u64,
        device_id: u32,
        file_id: u32,
        ioctl_code: u32,
        input: &[u8],
        output_buffer_length: u32,
    ) -> Result<(u32, ServerOutput), PortServerError> {
        self.check_file(device_id, file_id)?;
        if !self.policy.allow_unlisted_ioctls {
            let kind = self.ports.get(&device_id).map(|p| p.kind);
            match (ioctl_info(ioctl_code), kind) {
                (Some(i), Some(k)) if i.kind == k => {}
                _ => return Err(PortServerError::IoctlNotListed),
            }
        }
        if input.len() > self.policy.max_control
            || output_buffer_length as usize > self.policy.max_control
        {
            return Err(PortServerError::LimitExceeded("control buffer"));
        }
        self.send(
            server,
            now,
            device_id,
            file_id,
            Call::Control(ioctl_code),
            RequestBody::DeviceControl {
                output_buffer_length,
                io_control_code: ioctl_code,
                input: input.to_vec(),
            },
        )
    }

    /// Offer one event of the device channel.
    #[allow(clippy::too_many_lines)] // one arm per event of the channel
    pub fn on_event(&mut self, event: &ServerEvent) -> Vec<PortEvent> {
        let mut out = Vec::new();
        match event {
            ServerEvent::DeviceAnnounced { device, status } => {
                if (device.device_type == code::RDPDR_DTYP_SERIAL
                    || device.device_type == code::RDPDR_DTYP_PARALLEL)
                    && status.is_success()
                {
                    match decode_port_announce(device) {
                        Ok((kind, device_id, name)) => {
                            let info = PortInfo {
                                device_id,
                                kind,
                                name,
                            };
                            self.ports.insert(device_id, info.clone());
                            out.push(PortEvent::PortAdded(info));
                        }
                        Err(error) => out.push(PortEvent::PortInvalid {
                            device_id: device.device_id,
                            error,
                        }),
                    }
                }
            }
            ServerEvent::DeviceRemoved { device_id } => {
                if self.ports.remove(device_id).is_some() {
                    self.files.retain(|(d, _)| d != device_id);
                    self.outstanding.retain(|(d, _), _| d != device_id);
                    out.push(PortEvent::PortRemoved {
                        device_id: *device_id,
                    });
                }
            }
            ServerEvent::Completion {
                file_id,
                completion,
            } => {
                let key = (completion.device_id, completion.completion_id);
                let Some(o) = self.outstanding.remove(&key) else {
                    return out;
                };
                out.push(self.completed(o, *file_id, completion));
            }
            ServerEvent::Aborted {
                device_id,
                completion_id,
                reason,
            } => {
                if self
                    .outstanding
                    .remove(&(*device_id, *completion_id))
                    .is_some()
                {
                    out.push(PortEvent::Aborted {
                        completion_id: *completion_id,
                        device_id: *device_id,
                        reason: *reason,
                    });
                }
                if *reason == AbortReason::ChannelClosed {
                    self.files.retain(|(d, _)| d != device_id);
                }
            }
            ServerEvent::TimedOut {
                device_id,
                completion_id,
            } if self
                .outstanding
                .remove(&(*device_id, *completion_id))
                .is_some() =>
            {
                out.push(PortEvent::TimedOut {
                    completion_id: *completion_id,
                    device_id: *device_id,
                });
            }
            _ => {}
        }
        out
    }

    fn completed(
        &mut self,
        o: Outstanding,
        created: u32,
        c: &crate::rdpdr::IoCompletion,
    ) -> PortEvent {
        let (completion_id, device_id) = (c.completion_id, c.device_id);
        let file_id = if o.call == Call::Open {
            created
        } else {
            o.file_id
        };
        let op = match o.call {
            Call::Open => PortOp::Open,
            Call::Close => PortOp::Close,
            Call::Read => PortOp::Read,
            Call::Write => PortOp::Write,
            Call::Control(i) => PortOp::Control(i),
        };
        if o.call == Call::Close {
            // The close is over whatever it said: the file is gone either way.
            self.files.remove(&(device_id, o.file_id));
        }
        if c.io_status != NtStatus::SUCCESS {
            return PortEvent::Failed {
                completion_id,
                device_id,
                file_id: if o.call == Call::Open { 0 } else { file_id },
                op,
                status: c.io_status,
            };
        }
        match (&c.body, o.call) {
            (CompletionBody::Create { .. }, Call::Open) => {
                self.files.insert((device_id, file_id));
                PortEvent::Opened {
                    completion_id,
                    device_id,
                    file_id,
                }
            }
            (CompletionBody::Close, Call::Close) => PortEvent::Closed {
                completion_id,
                device_id,
                file_id,
            },
            (CompletionBody::Write { length }, Call::Write) => PortEvent::Written {
                completion_id,
                device_id,
                file_id,
                length: *length,
            },
            (CompletionBody::Read(data), Call::Read) => PortEvent::Read {
                completion_id,
                device_id,
                file_id,
                data: data.clone(),
            },
            (CompletionBody::DeviceControl(output), Call::Control(i)) => PortEvent::Control {
                completion_id,
                device_id,
                file_id,
                ioctl: i,
                typed: typed_control_reply(i, output),
                output: output.clone(),
            },
            _ => PortEvent::Failed {
                completion_id,
                device_id,
                file_id,
                op,
                status: NtStatus::UNSUCCESSFUL,
            },
        }
    }

    /// The channel ended ([`Server::terminate`]): the ports, files and outstanding requests are forgotten.
    pub fn terminate(&mut self) {
        self.ports.clear();
        self.files.clear();
        self.outstanding.clear();
    }
}
