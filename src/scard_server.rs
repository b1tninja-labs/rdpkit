//! The server side of smart card redirection (MS-RDPESC 3.2, the "protocol client": the TS server that sends
//! the calls): a sans-I/O [`ScardServer`] that turns a typed [`Call`] into a device control request on the
//! smart card device of a [`crate::rdpdr_server::Server`], pairs each completion with its call by
//! `CompletionId`, and decodes the reply octets into a typed [`Return`].
//!
//! The call and return structures, the NDR layer and the `IoControlCode` table are [`crate::scard`]'s; nothing
//! is encoded twice. This module adds the order of the exchange, the bookkeeping, and the three rules of
//! MS-RDPESC 3.2 that bear on a sender:
//!
//! * **State** (3.2.1, 3.2.3): `dwDeviceId` is the announced device and `rgOutstandingMessages` is the set of
//!   call packets that have no return packet yet; it starts empty.
//! * **Sending** (3.2.5.1): the call is a device I/O control message on the device, the structure is encoded as
//!   MS-RPCE 2.2.6 and the output buffer length SHOULD be 2048 ([`DEFAULT_OUTPUT_BUFFER`]).
//! * **Receiving** (3.2.5.2): `STATUS_BUFFER_TOO_SMALL` is retransmitted with the length doubled (up to
//!   [`ScardServerPolicy::max_output_buffer`], then it is a failure); a zero `IoStatus` is decoded by the
//!   `IoControlCode` of the call; any other status is a failure to propagate ([`ScardEvent::Failed`]).
//!
//! # Wiring to `rdpdr_server`
//!
//! The device file is opened with [`ScardServer::open`] (a create request on the device); each call goes out
//! with [`ScardServer::send`], which uses [`crate::rdpdr_server::Server::send_request`] and so inherits its
//! checks (an announced device, an `ioCode1` the client allowed, the outstanding bound). Every
//! [`crate::rdpdr_server::ServerEvent`] is then offered to [`ScardServer::on_event`]; events of other devices
//! are ignored. [`ScardServer::request_parts`] gives the `(IoControlCode, InputBuffer)` pair alone for a caller
//! that sends the request itself and reports the completion with [`ScardServer::sent`] and
//! [`ScardServer::on_completion`].
//!
//! # Contexts and handles
//!
//! The server keeps the contexts an `EstablishContext` return granted and the handles a `Connect` return
//! granted. A call on a context or handle that is not held is refused locally with
//! [`ScardServerError::UnknownContext`] or [`ScardServerError::UnknownHandle`] unless
//! [`ScardServerPolicy::strict_handles`] is off (a lab tool that sends a bad token on purpose). The text of
//! 3.2 states no such rule; it is this crate's reading, recorded in `docs/notes/scard-server.md`.
//!
//! No card data in a log: [`Call`] and [`Return`] print lengths for every token and buffer.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Error;
use crate::rdpdr::{
    CompletionBody, CreateRequest, IoCompletion, NtStatus, RequestBody, SessionError,
};
use crate::rdpdr_server::{AbortReason, Server, ServerEvent, ServerOutput};
use crate::scard::{Call, Return, ScardContext, ScardHandle};

/// The output buffer length a call is sent with (3.2.5.1: "SHOULD be set to 2,048 bytes").
pub const DEFAULT_OUTPUT_BUFFER: u32 = 2048;

/// Bounds and switches of a [`ScardServer`]. The specification states none of the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScardServerPolicy {
    /// Calls sent and not answered at once.
    pub max_outstanding: usize,
    /// Contexts held at once; a further `EstablishContext` is refused.
    pub max_contexts: usize,
    /// Handles held at once; a further `Connect` is refused.
    pub max_handles: usize,
    /// The largest output buffer length asked for, including by the doubling of 3.2.5.2.
    pub max_output_buffer: u32,
    /// The output buffer length of a call sent without one.
    pub output_buffer: u32,
    /// Refuse a call on a context or handle this server was not given.
    pub strict_handles: bool,
}

impl Default for ScardServerPolicy {
    fn default() -> Self {
        Self {
            max_outstanding: 64,
            max_contexts: 64,
            max_handles: 256,
            max_output_buffer: 8 << 20,
            output_buffer: DEFAULT_OUTPUT_BUFFER,
            strict_handles: true,
        }
    }
}

/// Why a [`ScardServer`] refused an input. Carries no card data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScardServerError {
    /// A structure that cannot be encoded or decoded.
    Codec(Error),
    /// [`crate::rdpdr_server::Server`] refused the request; nothing was recorded.
    Session(SessionError),
    /// The device file is not open: call [`ScardServer::open`] and wait for [`ScardEvent::Opened`].
    NotOpen,
    /// [`ScardServer::open`] while the device file is open or being opened.
    AlreadyOpen,
    /// The call names a context this server was not given.
    UnknownContext,
    /// The call names a handle this server was not given.
    UnknownHandle,
    /// A [`ScardServerPolicy`] bound was reached.
    LimitExceeded(&'static str),
    /// A value outside what is allowed.
    Invalid(&'static str),
}

impl core::fmt::Display for ScardServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "smart card call codec: {e}"),
            Self::Session(e) => write!(f, "smart card call refused by the device channel: {e}"),
            Self::NotOpen => f.write_str("smart card device file is not open"),
            Self::AlreadyOpen => f.write_str("smart card device file is already open"),
            Self::UnknownContext => f.write_str("smart card context not held"),
            Self::UnknownHandle => f.write_str("smart card handle not held"),
            Self::LimitExceeded(w) => write!(f, "smart card server limit exceeded: {w}"),
            Self::Invalid(w) => write!(f, "invalid smart card server value: {w}"),
        }
    }
}

impl core::error::Error for ScardServerError {}

impl From<Error> for ScardServerError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

impl From<SessionError> for ScardServerError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// The parts of a device control request that carry a call (MS-RDPEFS 2.2.1.4.5).
#[derive(Clone, PartialEq, Eq)]
pub struct ScardRequest {
    /// `IoControlCode`.
    pub ioctl: u32,
    /// `InputBuffer`: the encoded call.
    pub input: Vec<u8>,
    /// `OutputBufferLength`.
    pub output_buffer_length: u32,
}

impl core::fmt::Debug for ScardRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScardRequest")
            .field("ioctl", &format_args!("{:#010x}", self.ioctl))
            .field("input_len", &self.input.len())
            .field("output_buffer_length", &self.output_buffer_length)
            .finish()
    }
}

/// What [`ScardServer::on_event`] produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScardOutput {
    /// Whole `RDPDR` PDUs to send (a retransmission after `STATUS_BUFFER_TOO_SMALL`).
    pub send: Vec<Vec<u8>>,
    /// What happened.
    pub events: Vec<ScardEvent>,
}

/// Something the caller may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScardEvent {
    /// The device file is open.
    Opened {
        /// The `FileId` the client returned.
        file_id: u32,
    },
    /// The create was refused or ended without an answer.
    OpenFailed {
        /// The `IoStatus`.
        status: NtStatus,
    },
    /// The device file is closed (the close was answered, the device was removed or the channel ended).
    Closed,
    /// A call was answered: the typed return structure (a non-success `ReturnCode` is the failure form).
    Reply {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
        /// The return.
        result: Return,
    },
    /// The call completed with an `IoStatus` other than success (3.2.5.2: the error is propagated).
    Failed {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
        /// The `IoStatus`.
        status: NtStatus,
    },
    /// The reply octets are not the return structure of the call.
    Malformed {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
        /// What was wrong.
        error: Error,
    },
    /// `STATUS_BUFFER_TOO_SMALL` was answered with a retransmission (3.2.5.2).
    Retried {
        /// The `CompletionId` that was refused.
        old_completion_id: u32,
        /// The `CompletionId` of the retransmission.
        completion_id: u32,
        /// The doubled `OutputBufferLength`.
        output_buffer_length: u32,
    },
    /// The call ended without a completion.
    Aborted {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
        /// Why.
        reason: AbortReason,
    },
    /// The caller's timeout elapsed ([`crate::rdpdr_server::Server::poll_timeouts`]); a late answer is still
    /// read, for the bookkeeping, and reported as [`Self::Late`].
    TimedOut {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
    },
    /// The client answered a call the timeout had given up on. `result` is `None` when the answer was not a
    /// success or did not decode.
    Late {
        /// The `CompletionId` of the call.
        completion_id: u32,
        /// The call.
        call: Call,
        /// The return, when it decoded.
        result: Option<Return>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Closed,
    Opening(u32),
    Open(u32),
    Closing(u32, u32),
}

struct Pending {
    call: Call,
    output_buffer_length: u32,
}

/// The call-sending side of MS-RDPESC for one smart card device. See the module documentation.
pub struct ScardServer {
    device_id: u32,
    policy: ScardServerPolicy,
    phase: Phase,
    outstanding: BTreeMap<u32, Pending>,
    abandoned: BTreeMap<u32, Pending>,
    contexts: Vec<ScardContext>,
    handles: Vec<ScardHandle>,
}

impl core::fmt::Debug for ScardServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScardServer")
            .field("device_id", &self.device_id)
            .field("phase", &self.phase)
            .field("outstanding", &self.outstanding.len())
            .field("contexts", &self.contexts.len())
            .field("handles", &self.handles.len())
            .finish_non_exhaustive()
    }
}

/// The context or handle a call names (every call but the two that name none).
fn refs(call: &Call) -> (Option<&ScardContext>, Option<&ScardHandle>) {
    match call {
        Call::EstablishContext { .. } | Call::AccessStartedEvent => (None, None),
        Call::ReleaseContext { context }
        | Call::IsValidContext { context }
        | Call::Cancel { context }
        | Call::ListReaderGroups { context, .. }
        | Call::ListReaders { context, .. }
        | Call::ContextAndString { context, .. }
        | Call::ContextAndTwoStrings { context, .. }
        | Call::LocateCards { context, .. }
        | Call::LocateCardsByAtr { context, .. }
        | Call::GetStatusChange { context, .. }
        | Call::Connect { context, .. }
        | Call::ReadCache { context, .. }
        | Call::WriteCache { context, .. }
        | Call::GetReaderIcon { context, .. }
        | Call::GetDeviceTypeId { context, .. } => (Some(context), None),
        Call::Reconnect { handle, .. }
        | Call::Disconnect { handle, .. }
        | Call::BeginTransaction { handle, .. }
        | Call::EndTransaction { handle, .. }
        | Call::State { handle, .. }
        | Call::Status { handle, .. }
        | Call::Transmit { handle, .. }
        | Call::Control { handle, .. }
        | Call::GetAttrib { handle, .. }
        | Call::SetAttrib { handle, .. }
        | Call::GetTransmitCount { handle } => (None, Some(handle)),
    }
}

impl ScardServer {
    /// A server for the smart card device `device_id`, with no outstanding call (3.2.3).
    ///
    /// # Errors
    /// [`ScardServerError::Invalid`] for a bound of zero or an output buffer above its maximum.
    pub fn new(device_id: u32, policy: ScardServerPolicy) -> Result<Self, ScardServerError> {
        if policy.max_outstanding == 0
            || policy.max_contexts == 0
            || policy.max_handles == 0
            || policy.output_buffer == 0
            || policy.output_buffer > policy.max_output_buffer
        {
            return Err(ScardServerError::Invalid("policy"));
        }
        Ok(Self {
            device_id,
            policy,
            phase: Phase::Closed,
            outstanding: BTreeMap::new(),
            abandoned: BTreeMap::new(),
            contexts: Vec::new(),
            handles: Vec::new(),
        })
    }

    /// `dwDeviceId`.
    #[must_use]
    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    /// The `FileId` of the open device file.
    #[must_use]
    pub fn file_id(&self) -> Option<u32> {
        match self.phase {
            Phase::Open(f) | Phase::Closing(f, _) => Some(f),
            _ => None,
        }
    }

    /// Whether calls may be sent.
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self.phase, Phase::Open(_))
    }

    /// `rgOutstandingMessages`: calls sent and not answered.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// The contexts the client granted and this server still holds.
    #[must_use]
    pub fn contexts(&self) -> &[ScardContext] {
        &self.contexts
    }

    /// The handles the client granted and this server still holds.
    #[must_use]
    pub fn handles(&self) -> &[ScardHandle] {
        &self.handles
    }

    /// Forget every context and handle (the caller learned the client's resource manager was reset).
    pub fn forget_contexts(&mut self) {
        self.contexts.clear();
        self.handles.clear();
    }

    /// The `(IoControlCode, InputBuffer)` of a call: [`Call::ioctl`] and [`Call::encode`], with no state.
    ///
    /// # Errors
    /// [`ScardServerError::Codec`] for a field outside its IDL range or a string that cannot be encoded.
    pub fn request_parts(call: &Call) -> Result<(u32, Vec<u8>), ScardServerError> {
        Ok((call.ioctl(), call.encode()?))
    }

    /// Whether the call may be sent now: the context or handle it names is held (when
    /// [`ScardServerPolicy::strict_handles`]), and the bounds allow it.
    ///
    /// # Errors
    /// [`ScardServerError::UnknownContext`], [`ScardServerError::UnknownHandle`] or
    /// [`ScardServerError::LimitExceeded`].
    pub fn check(&self, call: &Call) -> Result<(), ScardServerError> {
        if self.outstanding.len() >= self.policy.max_outstanding {
            return Err(ScardServerError::LimitExceeded("outstanding calls"));
        }
        if matches!(call, Call::EstablishContext { .. })
            && self.contexts.len() >= self.policy.max_contexts
        {
            return Err(ScardServerError::LimitExceeded("contexts"));
        }
        if matches!(call, Call::Connect { .. }) && self.handles.len() >= self.policy.max_handles {
            return Err(ScardServerError::LimitExceeded("handles"));
        }
        if self.policy.strict_handles {
            let (context, handle) = refs(call);
            if let Some(c) = context {
                if !self.contexts.contains(c) {
                    return Err(ScardServerError::UnknownContext);
                }
            }
            if let Some(h) = handle {
                if !self.handles.contains(h) {
                    return Err(ScardServerError::UnknownHandle);
                }
            }
        }
        Ok(())
    }

    /// The device control request for a call, without sending it: no state changes.
    ///
    /// # Errors
    /// As [`Self::check`] and [`Self::request_parts`]; [`ScardServerError::Invalid`] for an output buffer
    /// length of zero or above [`ScardServerPolicy::max_output_buffer`].
    pub fn build(
        &self,
        call: &Call,
        output_buffer_length: Option<u32>,
    ) -> Result<ScardRequest, ScardServerError> {
        self.check(call)?;
        let output_buffer_length = output_buffer_length.unwrap_or(self.policy.output_buffer);
        if output_buffer_length == 0 || output_buffer_length > self.policy.max_output_buffer {
            return Err(ScardServerError::Invalid("output buffer length"));
        }
        let (ioctl, input) = Self::request_parts(call)?;
        Ok(ScardRequest {
            ioctl,
            input,
            output_buffer_length,
        })
    }

    /// Ask the client to open the device file (a create request on the device). The `FileId` comes back in
    /// [`ScardEvent::Opened`]. The create request of 2.2.1.4.1 carries nothing a smart card uses (the
    /// specification gives the device no create rule), so every field is zero and the path is empty.
    ///
    /// # Errors
    /// [`ScardServerError::AlreadyOpen`], or what [`Server::send_request`] refuses.
    pub fn open(
        &mut self,
        server: &mut Server,
        now: u64,
    ) -> Result<(u32, ServerOutput), ScardServerError> {
        if self.phase != Phase::Closed {
            return Err(ScardServerError::AlreadyOpen);
        }
        let create = CreateRequest {
            desired_access: 0,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 0,
            create_disposition: 0,
            create_options: 0,
            path: Vec::new(),
        };
        let (id, out) = server.send_request(now, self.device_id, 0, RequestBody::Create(create))?;
        self.phase = Phase::Opening(id);
        Ok((id, out))
    }

    /// Ask the client to close the device file. The calls still outstanding are completed by the client
    /// first (MS-RDPESC and `docs/notes/scard.md`: a close cancels what is pending on the file).
    ///
    /// # Errors
    /// [`ScardServerError::NotOpen`], or what [`Server::send_request`] refuses.
    pub fn close(
        &mut self,
        server: &mut Server,
        now: u64,
    ) -> Result<(u32, ServerOutput), ScardServerError> {
        let Phase::Open(file_id) = self.phase else {
            return Err(ScardServerError::NotOpen);
        };
        let (id, out) = server.send_request(now, self.device_id, file_id, RequestBody::Close)?;
        self.phase = Phase::Closing(file_id, id);
        Ok((id, out))
    }

    /// Send a call (3.2.5.1) with the default output buffer length. Returns the `CompletionId` and the PDU.
    ///
    /// # Errors
    /// [`ScardServerError::NotOpen`], what [`Self::build`] refuses, or what [`Server::send_request`]
    /// refuses. Nothing is recorded on error.
    pub fn send(
        &mut self,
        server: &mut Server,
        now: u64,
        call: Call,
    ) -> Result<(u32, ServerOutput), ScardServerError> {
        self.send_with(server, now, call, None)
    }

    /// As [`Self::send`] with an explicit `OutputBufferLength`.
    ///
    /// # Errors
    /// As [`Self::send`].
    pub fn send_with(
        &mut self,
        server: &mut Server,
        now: u64,
        call: Call,
        output_buffer_length: Option<u32>,
    ) -> Result<(u32, ServerOutput), ScardServerError> {
        let Phase::Open(file_id) = self.phase else {
            return Err(ScardServerError::NotOpen);
        };
        let req = self.build(&call, output_buffer_length)?;
        let (id, out) = server.send_request(
            now,
            self.device_id,
            file_id,
            RequestBody::DeviceControl {
                output_buffer_length: req.output_buffer_length,
                io_control_code: req.ioctl,
                input: req.input,
            },
        )?;
        self.outstanding.insert(
            id,
            Pending {
                call,
                output_buffer_length: req.output_buffer_length,
            },
        );
        Ok((id, out))
    }

    /// Record a call the caller sent itself with [`Self::build`]'s parts, under the `CompletionId` the
    /// channel chose, so [`Self::on_completion`] can pair the reply.
    ///
    /// # Errors
    /// [`ScardServerError::LimitExceeded`] at the outstanding bound, [`ScardServerError::Invalid`] for a
    /// `CompletionId` already recorded.
    pub fn sent(
        &mut self,
        completion_id: u32,
        call: Call,
        output_buffer_length: u32,
    ) -> Result<(), ScardServerError> {
        if self.outstanding.len() >= self.policy.max_outstanding {
            return Err(ScardServerError::LimitExceeded("outstanding calls"));
        }
        if self.outstanding.contains_key(&completion_id) {
            return Err(ScardServerError::Invalid("repeated CompletionId"));
        }
        self.outstanding.insert(
            completion_id,
            Pending {
                call,
                output_buffer_length,
            },
        );
        Ok(())
    }

    fn absorb(&mut self, call: &Call, result: &Return) {
        if !result.code().is_success() {
            return;
        }
        match (call, result) {
            (Call::ReleaseContext { context }, _) => {
                self.contexts.retain(|c| c != context);
                self.handles.retain(|h| h.context() != context);
            }
            (Call::Disconnect { handle, .. }, _) => self.handles.retain(|h| h != handle),
            (_, Return::EstablishContext { context, .. }) if !self.contexts.contains(context) => {
                self.contexts.push(context.clone());
            }
            (_, Return::Connect { handle, .. }) if !self.handles.contains(handle) => {
                self.handles.push(handle.clone());
            }
            _ => {}
        }
    }

    fn decode(&mut self, call: &Call, completion: &IoCompletion) -> Result<Return, Error> {
        let CompletionBody::DeviceControl(octets) = &completion.body else {
            return Err(Error::Invalid("completion body is not a device control"));
        };
        let result = Return::decode(call.ioctl(), octets)?;
        self.absorb(call, &result);
        Ok(result)
    }

    /// Pair one completion of this device with its call (3.2.5.2), without any channel. Returns the events
    /// and, for `STATUS_BUFFER_TOO_SMALL`, the call and the doubled length to retransmit; the call is no
    /// longer outstanding then.
    ///
    /// A completion that matches no outstanding call and no abandoned one is [`None`].
    pub fn on_completion(
        &mut self,
        completion: &IoCompletion,
    ) -> Option<(ScardEvent, Option<(Call, u32)>)> {
        let id = completion.completion_id;
        if let Some(p) = self.outstanding.remove(&id) {
            let Pending {
                call,
                output_buffer_length,
            } = p;
            if completion.io_status == NtStatus::SUCCESS {
                return Some(match self.decode(&call, completion) {
                    Ok(result) => (
                        ScardEvent::Reply {
                            completion_id: id,
                            call,
                            result,
                        },
                        None,
                    ),
                    Err(error) => (
                        ScardEvent::Malformed {
                            completion_id: id,
                            call,
                            error,
                        },
                        None,
                    ),
                });
            }
            if completion.io_status == NtStatus::BUFFER_TOO_SMALL {
                let next = output_buffer_length.max(1).saturating_mul(2);
                if next <= self.policy.max_output_buffer {
                    let event = ScardEvent::Retried {
                        old_completion_id: id,
                        completion_id: 0,
                        output_buffer_length: next,
                    };
                    return Some((event, Some((call, next))));
                }
            }
            return Some((
                ScardEvent::Failed {
                    completion_id: id,
                    call,
                    status: completion.io_status,
                },
                None,
            ));
        }
        if let Some(p) = self.abandoned.remove(&id) {
            let result = if completion.io_status == NtStatus::SUCCESS {
                self.decode(&p.call, completion).ok()
            } else {
                None
            };
            return Some((
                ScardEvent::Late {
                    completion_id: id,
                    call: p.call,
                    result,
                },
                None,
            ));
        }
        None
    }

    /// Give up on a call the caller's timeout ended; a late completion is still read.
    fn abandon(&mut self, completion_id: u32) -> Option<ScardEvent> {
        let p = self.outstanding.remove(&completion_id)?;
        let call = p.call.clone();
        if self.abandoned.len() >= self.policy.max_outstanding {
            self.abandoned.pop_first();
        }
        self.abandoned.insert(completion_id, p);
        Some(ScardEvent::TimedOut {
            completion_id,
            call,
        })
    }

    fn close_all(&mut self, out: &mut ScardOutput, reason: AbortReason) {
        let ids: Vec<u32> = self.outstanding.keys().copied().collect();
        for id in ids {
            if let Some(p) = self.outstanding.remove(&id) {
                out.events.push(ScardEvent::Aborted {
                    completion_id: id,
                    call: p.call,
                    reason,
                });
            }
        }
        if self.phase != Phase::Closed {
            self.phase = Phase::Closed;
            out.events.push(ScardEvent::Closed);
        }
    }

    /// The channel ended ([`crate::rdpdr_server::Server::terminate`]): every outstanding call is
    /// [`ScardEvent::Aborted`] and the device file is [`ScardEvent::Closed`]. Contexts and handles are kept;
    /// the resource manager they belong to is the client's.
    pub fn terminate(&mut self) -> ScardOutput {
        let mut out = ScardOutput::default();
        self.close_all(&mut out, AbortReason::ChannelClosed);
        out
    }

    /// Offer one event of the device channel. Events that are not about this device, or about a request
    /// this server did not send, produce nothing. A completion refused with `STATUS_BUFFER_TOO_SMALL` is
    /// retransmitted here (3.2.5.2), and the PDU is in the output.
    ///
    /// # Errors
    /// None today; reserved so a channel refusal can be reported. A retransmission the channel refuses is
    /// reported as [`ScardEvent::Failed`] with the status that caused it.
    #[allow(clippy::too_many_lines)] // one arm per event of the channel
    pub fn on_event(
        &mut self,
        server: &mut Server,
        now: u64,
        event: &ServerEvent,
    ) -> Result<ScardOutput, ScardServerError> {
        let mut out = ScardOutput::default();
        match event {
            ServerEvent::Completion {
                file_id,
                completion,
            } if completion.device_id == self.device_id => {
                let id = completion.completion_id;
                match self.phase {
                    Phase::Opening(c) if c == id => {
                        if completion.io_status == NtStatus::SUCCESS {
                            self.phase = Phase::Open(*file_id);
                            out.events.push(ScardEvent::Opened { file_id: *file_id });
                        } else {
                            self.phase = Phase::Closed;
                            out.events.push(ScardEvent::OpenFailed {
                                status: completion.io_status,
                            });
                        }
                        return Ok(out);
                    }
                    Phase::Closing(_, c) if c == id => {
                        self.phase = Phase::Closed;
                        out.events.push(ScardEvent::Closed);
                        return Ok(out);
                    }
                    _ => {}
                }
                let Some((mut ev, retry)) = self.on_completion(completion) else {
                    return Ok(out);
                };
                if let Some((call, next)) = retry {
                    match self.send_with(server, now, call.clone(), Some(next)) {
                        Ok((new_id, o)) => {
                            if let ScardEvent::Retried { completion_id, .. } = &mut ev {
                                *completion_id = new_id;
                            }
                            out.send.extend(o.send);
                        }
                        Err(_) => {
                            ev = ScardEvent::Failed {
                                completion_id: id,
                                call,
                                status: completion.io_status,
                            };
                        }
                    }
                }
                out.events.push(ev);
            }
            ServerEvent::LateCompletion { completion, .. }
                if completion.device_id == self.device_id =>
            {
                if let Some((ev, _)) = self.on_completion(completion) {
                    out.events.push(ev);
                }
            }
            ServerEvent::Aborted {
                device_id,
                completion_id,
                reason,
            } if *device_id == self.device_id => {
                if *reason == AbortReason::ChannelClosed {
                    // `Server::terminate` aborts everything and forgets the files: so do we, at once.
                    self.close_all(&mut out, *reason);
                } else if let Some(p) = self.outstanding.remove(completion_id) {
                    out.events.push(ScardEvent::Aborted {
                        completion_id: *completion_id,
                        call: p.call,
                        reason: *reason,
                    });
                } else {
                    match self.phase {
                        Phase::Opening(c) if c == *completion_id => {
                            self.phase = Phase::Closed;
                            out.events.push(ScardEvent::OpenFailed {
                                status: NtStatus::CANCELLED,
                            });
                        }
                        Phase::Closing(_, c) if c == *completion_id => {
                            self.phase = Phase::Closed;
                            out.events.push(ScardEvent::Closed);
                        }
                        _ => {}
                    }
                }
            }
            ServerEvent::TimedOut {
                device_id,
                completion_id,
            } if *device_id == self.device_id => {
                if let Some(ev) = self.abandon(*completion_id) {
                    out.events.push(ev);
                }
            }
            ServerEvent::DeviceRemoved { device_id } if *device_id == self.device_id => {
                self.close_all(&mut out, AbortReason::DeviceRemoved);
            }
            _ => {}
        }
        Ok(out)
    }
}

/// Typed constructors for the calls a server sends most, with the buffer arguments a Windows server uses:
/// the length is `SCARD_AUTOALLOCATE` where the client allocates (2.2.2.3, 2.2.2.4, 2.2.2.17, 2.2.2.18,
/// 2.2.2.21). Every [`Call`] variant can be built directly; these only fill the fixed arguments.
pub mod calls {
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    use crate::scard::{
        Bytes, Call, Charset, IoRequest, ReaderStateCall, SCARD_AUTOALLOCATE, ScardContext,
        ScardHandle,
    };

    /// `EstablishContext` (2.2.2.1).
    #[must_use]
    pub fn establish_context(scope: u32) -> Call {
        Call::EstablishContext { scope }
    }

    /// `ReleaseContext` (2.2.2.2).
    #[must_use]
    pub fn release_context(context: &ScardContext) -> Call {
        Call::ReleaseContext {
            context: context.clone(),
        }
    }

    /// `IsValidContext` (2.2.2.2).
    #[must_use]
    pub fn is_valid_context(context: &ScardContext) -> Call {
        Call::IsValidContext {
            context: context.clone(),
        }
    }

    /// `Cancel` (2.2.2.2).
    #[must_use]
    pub fn cancel(context: &ScardContext) -> Call {
        Call::Cancel {
            context: context.clone(),
        }
    }

    /// `ListReaders` (2.2.2.4), the reader list allocated by the client.
    #[must_use]
    pub fn list_readers(context: &ScardContext, groups: &[&str], charset: Charset) -> Call {
        Call::ListReaders {
            charset,
            context: context.clone(),
            groups: groups.iter().map(ToString::to_string).collect(),
            readers_is_null: false,
            cch_readers: SCARD_AUTOALLOCATE,
        }
    }

    /// `GetStatusChange` (2.2.2.11, 2.2.2.12).
    #[must_use]
    pub fn get_status_change(
        context: &ScardContext,
        timeout: u32,
        readers: Vec<ReaderStateCall>,
        charset: Charset,
    ) -> Call {
        Call::GetStatusChange {
            charset,
            context: context.clone(),
            timeout,
            readers,
        }
    }

    /// `Connect` (2.2.2.13, 2.2.2.14).
    #[must_use]
    pub fn connect(
        context: &ScardContext,
        reader: &str,
        share_mode: u32,
        preferred_protocols: u32,
        charset: Charset,
    ) -> Call {
        Call::Connect {
            charset,
            context: context.clone(),
            reader: String::from(reader),
            share_mode,
            preferred_protocols,
        }
    }

    /// `Disconnect` (2.2.2.16).
    #[must_use]
    pub fn disconnect(handle: &ScardHandle, disposition: u32) -> Call {
        Call::Disconnect {
            handle: handle.clone(),
            disposition,
        }
    }

    /// `BeginTransaction` (2.2.2.16): the disposition is ignored by the receiver, so it is zero.
    #[must_use]
    pub fn begin_transaction(handle: &ScardHandle) -> Call {
        Call::BeginTransaction {
            handle: handle.clone(),
            disposition: 0,
        }
    }

    /// `EndTransaction` (2.2.2.16).
    #[must_use]
    pub fn end_transaction(handle: &ScardHandle, disposition: u32) -> Call {
        Call::EndTransaction {
            handle: handle.clone(),
            disposition,
        }
    }

    /// `Status` (2.2.2.18), the reader names allocated by the client.
    #[must_use]
    pub fn status(handle: &ScardHandle, charset: Charset) -> Call {
        Call::Status {
            charset,
            handle: handle.clone(),
            reader_names_is_null: false,
            cch_reader_len: SCARD_AUTOALLOCATE,
        }
    }

    /// `State` (2.2.2.17), the ATR allocated by the client.
    #[must_use]
    pub fn state(handle: &ScardHandle) -> Call {
        Call::State {
            handle: handle.clone(),
            atr_is_null: false,
            cb_atr_len: SCARD_AUTOALLOCATE,
        }
    }

    /// `Transmit` (2.2.2.19) of `send` under `protocol`, with room for `max_recv` octets back.
    #[must_use]
    pub fn transmit(handle: &ScardHandle, protocol: u32, send: &[u8], max_recv: u32) -> Call {
        Call::Transmit {
            handle: handle.clone(),
            send_pci: IoRequest {
                protocol,
                extra: Bytes::default(),
            },
            send: Bytes::from(send),
            recv_pci: None,
            recv_buffer_is_null: false,
            cb_recv_length: max_recv,
        }
    }

    /// `Control` (2.2.2.20).
    #[must_use]
    pub fn control(handle: &ScardHandle, control_code: u32, input: &[u8], max_out: u32) -> Call {
        Call::Control {
            handle: handle.clone(),
            control_code,
            input: Bytes::from(input),
            out_buffer_is_null: false,
            cb_out_buffer_size: max_out,
        }
    }

    /// `GetAttrib` (2.2.2.21), the attribute allocated by the client.
    #[must_use]
    pub fn get_attrib(handle: &ScardHandle, attr_id: u32) -> Call {
        Call::GetAttrib {
            handle: handle.clone(),
            attr_id,
            attr_is_null: false,
            cb_attr_len: SCARD_AUTOALLOCATE,
        }
    }
}
