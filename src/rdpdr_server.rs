//! The server role of the `RDPDR` static channel (MS-RDPEFS 3.3): a sans-I/O state machine that
//! announces the protocol, requests the client's capabilities, confirms the client id, answers the
//! client's device announcements, sends Device I/O Requests and matches the completions to them.
//!
//! The PDUs are [`crate::rdpdr`]'s; this module adds the order of the exchange and the bookkeeping
//! the data model of 3.1.1 describes (devices, open files, outstanding requests).
//!
//! # What the server enforces
//!
//! * The initialization order of 3.1.3: Server Announce Request first, then (after the Client Announce
//!   Reply and the Client Name Request) the Server Core Capability Request followed by the Server
//!   Client ID Confirm, then the Client Core Capability Response, then devices. A client below minor
//!   version 5, or with a higher major version, gets the confirm only (3.1.5.2). Anything out of
//!   sequence is an [`Err`], and the state is unchanged.
//! * **Matching.** A completion is matched to its request by `DeviceId` and `CompletionId`
//!   (3.1.1, 3.1.5.1). One that matches nothing is an [`Err`] (3.1.5.2: the implementation SHOULD
//!   terminate the channel), except a late answer to a request the caller's timeout gave up on.
//!   The completion body is read as the kind of request it answers.
//! * **Bounds on what the peer may say.** A read answer longer than the read asked for, a control
//!   output longer than `OutputBufferLength`, a write count above the data sent and a set-information
//!   count that differs from the request are protocol errors.
//! * **Bounds on what this end may send.** Requests need an announced and accepted device, a
//!   `FileId` the client returned from a create, an `ioCode1` bit the client allowed, and, unless the
//!   client set `ENABLE_ASYNCIO`, no second read or write outstanding on the same file (3.3.5.2.8 and
//!   3.3.5.2.9). Limits are in [`ServerPolicy`].
//! * **Time comes from the caller.** There is no clock here. The specification says there are no
//!   timeouts (3.1.5.2); a caller that wants one sets [`ServerPolicy::request_timeout`] and calls
//!   [`Server::poll_timeouts`] with its own ticks.
//!
//! `docs/notes/rdpdr.md` records what was read and which readings are this crate's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::rdpdr::{
    Capabilities, CapabilitySet, ClientName, CompletionBody, CompletionKind, DeviceAnnounce,
    DeviceReply, GeneralCaps, IoCompletion, IoRequest, NtStatus, Pdu, PrnCacheData, PrnUsingXps,
    RequestBody, SessionError, VersionInfo, code, dos_name_is_valid,
};

/// The caller's choices and limits for a [`Server`]. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPolicy {
    /// The `VersionMinor` sent in the Server Announce Request and the Server Client ID Confirm:
    /// 2, 5, 10, 12 or 13 (2.2.2.6). Default 12.
    pub minor: u16,
    /// The `ClientId` sent in the Server Announce Request. 3.3.5.1.2 says it MUST be unique among
    /// connections; the crate has no random source, so the caller supplies it.
    pub client_id: u32,
    /// The sets sent in the Server Core Capability Request. The default is the example of
    /// MS-RDPEFS 4.8: a version 2 general set (`ioCode1` 0xFFFF, all three extended PDU flags) and
    /// printer, port, drive (version 2) and smart card sets.
    pub capabilities: Capabilities,
    /// Whether the user is already logged on when the exchange completes (3.3.5.1.5). When set,
    /// the Server User Logged On is sent as soon as the client's capabilities arrive, if the
    /// client allowed it.
    pub user_logged_on: bool,
    /// The `RDPDR_DTYP_*` values the server accepts, OR-ed together (the five types of 2.2.1.3).
    /// A device of another type, or of a type left out, is answered `STATUS_NOT_SUPPORTED`
    /// (3.1.5.2). Default: all five.
    pub accepted_device_types: u32,
    /// The largest PDU accepted or sent, in octets.
    pub max_pdu: usize,
    /// The most devices announced at once.
    pub max_devices: usize,
    /// The most files open at once, over all devices.
    pub max_open_files: usize,
    /// The most requests outstanding at once.
    pub max_outstanding: usize,
    /// How many requests the caller gave up on are remembered so that their late completions are
    /// recognised.
    pub max_abandoned: usize,
    /// Ticks (of the clock the caller passes) after which [`Server::poll_timeouts`] gives up on a
    /// request. `None`: never, as the specification has it.
    pub request_timeout: Option<u64>,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            minor: code::VERSION_MINOR_12,
            client_id: 1,
            capabilities: Capabilities {
                sets: alloc::vec![
                    CapabilitySet::General(GeneralCaps {
                        version: code::GENERAL_CAPABILITY_VERSION_02,
                        os_type: 2,
                        os_version: 0,
                        protocol_major: 1,
                        protocol_minor: code::VERSION_MINOR_12,
                        io_code1: 0xFFFF,
                        io_code2: 0,
                        extended_pdu: code::RDPDR_DEVICE_REMOVE_PDUS
                            | code::RDPDR_CLIENT_DISPLAY_NAME_PDU
                            | code::RDPDR_USER_LOGGEDON_PDU,
                        extra_flags1: 0,
                        extra_flags2: 0,
                        special_type_device_cap: 2,
                    }),
                    CapabilitySet::Printer(code::PRINT_CAPABILITY_VERSION_01),
                    CapabilitySet::Port(code::PORT_CAPABILITY_VERSION_01),
                    CapabilitySet::Drive(code::DRIVE_CAPABILITY_VERSION_02),
                    CapabilitySet::SmartCard(code::SMARTCARD_CAPABILITY_VERSION_01),
                ],
            },
            user_logged_on: false,
            accepted_device_types: code::RDPDR_DTYP_SERIAL
                | code::RDPDR_DTYP_PARALLEL
                | code::RDPDR_DTYP_PRINT
                | code::RDPDR_DTYP_FILESYSTEM
                | code::RDPDR_DTYP_SMARTCARD,
            max_pdu: 4 << 20,
            max_devices: 64,
            max_open_files: 1024,
            max_outstanding: 256,
            max_abandoned: 256,
            request_timeout: None,
        }
    }
}

/// Where a [`Server`] is in the exchange of 3.1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// Nothing sent: call [`Server::start`].
    Created,
    /// The Server Announce Request is out; waiting for the Client Announce Reply.
    AnnounceSent,
    /// The reply arrived; waiting for the Client Name Request.
    AwaitName,
    /// The capability request and the client id confirm are out; waiting for the Client Core
    /// Capability Response.
    AwaitCapabilities,
    /// The exchange is complete: devices and requests are legal.
    Ready,
    /// [`Server::terminate`] was called.
    Terminated,
}

/// Why a request ended without an answer from the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortReason {
    /// The device was removed (3.3.5.2.2).
    DeviceRemoved,
    /// The channel ended ([`Server::terminate`], 3.1.5.1).
    ChannelClosed,
}

/// Something the caller may want to know besides the PDUs to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The Client Announce Reply arrived.
    ClientAnnounced(VersionInfo),
    /// The Client Name Request arrived (display only, 3.1.1).
    ClientNamed(String),
    /// The Client Core Capability Response arrived.
    ClientCapabilities(Capabilities),
    /// The exchange is complete; the client may announce devices.
    Ready,
    /// The Server User Logged On was queued.
    UserLoggedOnSent,
    /// A device was announced and answered with `status` (3.3.5.1.1).
    DeviceAnnounced {
        /// The announce entry.
        device: DeviceAnnounce,
        /// The `ResultCode` sent.
        status: NtStatus,
    },
    /// A device was removed by the client; unknown ids are ignored without an event.
    DeviceRemoved {
        /// The `DeviceId`.
        device_id: u32,
    },
    /// A request was completed by the client.
    Completion {
        /// The `FileId` the request named (the new one for a create).
        file_id: u32,
        /// The completion, typed by the request it answers.
        completion: IoCompletion,
    },
    /// A request ended without a completion.
    Aborted {
        /// `DeviceId`.
        device_id: u32,
        /// `CompletionId`.
        completion_id: u32,
        /// Why.
        reason: AbortReason,
    },
    /// The caller's timeout elapsed: the request is no longer waited for ([`Server::poll_timeouts`]).
    TimedOut {
        /// `DeviceId`.
        device_id: u32,
        /// `CompletionId`.
        completion_id: u32,
    },
    /// The client completed a request the timeout had given up on.
    LateCompletion {
        /// The `FileId` the request named (the new one for a create).
        file_id: u32,
        /// The completion.
        completion: IoCompletion,
    },
    /// A printer cache PDU arrived (MS-RDPEPC 2.2.2.3 to 2.2.2.6).
    PrinterCache(PrnCacheData),
}

/// What a call produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerOutput {
    /// Whole PDUs to send on the channel (chunk each with [`crate::rdpdr::encode_for_channel`]).
    pub send: Vec<Vec<u8>>,
    /// Events for the caller.
    pub events: Vec<ServerEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    None,
    AtMost(u32),
    Exactly(u32),
}

#[derive(Debug, Clone, Copy)]
struct Outstanding {
    file_id: u32,
    kind: CompletionKind,
    sent_at: u64,
    bound: Bound,
}

/// The server role of the channel. See the module documentation.
#[derive(Debug)]
pub struct Server {
    policy: ServerPolicy,
    state: ServerState,
    client: Option<VersionInfo>,
    client_name: Option<String>,
    client_caps: Option<Capabilities>,
    exchange: bool,
    logged_on: bool,
    logged_on_sent: bool,
    devices: BTreeMap<u32, DeviceAnnounce>,
    /// `(device_id, file_id)` of every open file.
    files: BTreeSet<(u32, u32)>,
    /// Keyed by `(device_id, completion_id)`.
    outstanding: BTreeMap<(u32, u32), Outstanding>,
    /// Requests given up on, oldest first.
    abandoned: Vec<((u32, u32), Outstanding)>,
    next_completion: u32,
}

/// The `ioCode1` bit that allows a request, `None` for a function with no bit of its own.
fn io_code_bit(body: &RequestBody) -> Option<u32> {
    Some(match body {
        RequestBody::Create(_) => code::RDPDR_IRP_MJ_CREATE,
        RequestBody::Close => code::RDPDR_IRP_MJ_CLOSE,
        RequestBody::Read { .. } => code::RDPDR_IRP_MJ_READ,
        RequestBody::Write { .. } => code::RDPDR_IRP_MJ_WRITE,
        RequestBody::DeviceControl { .. } => code::RDPDR_IRP_MJ_DEVICE_CONTROL,
        RequestBody::QueryVolumeInformation { .. } => code::RDPDR_IRP_MJ_QUERY_VOLUME_INFORMATION,
        RequestBody::SetVolumeInformation { .. } => code::RDPDR_IRP_MJ_SET_VOLUME_INFORMATION,
        RequestBody::QueryInformation { .. } => code::RDPDR_IRP_MJ_QUERY_INFORMATION,
        RequestBody::SetInformation { .. } => code::RDPDR_IRP_MJ_SET_INFORMATION,
        RequestBody::QueryDirectory { .. } | RequestBody::NotifyChangeDirectory { .. } => {
            code::RDPDR_IRP_MJ_DIRECTORY_CONTROL
        }
        RequestBody::LockControl { .. } => code::RDPDR_IRP_MJ_LOCK_CONTROL,
        RequestBody::Other { .. } => return None,
    })
}

/// Whether the request is one of the file system functions of 2.2.3.3.6 to 2.2.3.3.12.
fn needs_file_system(body: &RequestBody) -> bool {
    matches!(
        body,
        RequestBody::QueryVolumeInformation { .. }
            | RequestBody::SetVolumeInformation { .. }
            | RequestBody::QueryInformation { .. }
            | RequestBody::SetInformation { .. }
            | RequestBody::QueryDirectory { .. }
            | RequestBody::NotifyChangeDirectory { .. }
            | RequestBody::LockControl { .. }
    )
}

fn bound_of(body: &RequestBody) -> Bound {
    match body {
        RequestBody::Read { length, .. } => Bound::AtMost(*length),
        RequestBody::Write { data, .. } => {
            Bound::AtMost(u32::try_from(data.len()).unwrap_or(u32::MAX))
        }
        RequestBody::DeviceControl {
            output_buffer_length,
            ..
        } => Bound::AtMost(*output_buffer_length),
        RequestBody::SetVolumeInformation { buffer, .. }
        | RequestBody::SetInformation { buffer, .. } => {
            Bound::Exactly(u32::try_from(buffer.len()).unwrap_or(u32::MAX))
        }
        _ => Bound::None,
    }
}

/// The octet count a success completion reports, checked against the request's bound.
fn within_bound(bound: Bound, body: &CompletionBody) -> bool {
    let n = match body {
        CompletionBody::Read(b) | CompletionBody::DeviceControl(b) => b.len(),
        CompletionBody::Write { length }
        | CompletionBody::SetVolumeInformation { length }
        | CompletionBody::SetInformation { length } => *length as usize,
        _ => return true,
    };
    match bound {
        Bound::None => true,
        Bound::AtMost(m) => n <= m as usize,
        Bound::Exactly(m) => n == m as usize,
    }
}

impl Server {
    /// A server that has sent nothing.
    ///
    /// # Errors
    /// [`SessionError::Invalid`] for a minor version that is not 2, 5, 10, 12 or 13, or a limit of
    /// zero.
    pub fn new(policy: ServerPolicy) -> Result<Self, SessionError> {
        if !matches!(policy.minor, 2 | 5 | 10 | 12 | 13) {
            return Err(SessionError::Invalid("protocol minor version"));
        }
        if policy.max_pdu == 0
            || policy.max_devices == 0
            || policy.max_open_files == 0
            || policy.max_outstanding == 0
        {
            return Err(SessionError::Invalid("limit of zero"));
        }
        Ok(Self {
            logged_on: policy.user_logged_on,
            policy,
            state: ServerState::Created,
            client: None,
            client_name: None,
            client_caps: None,
            exchange: false,
            logged_on_sent: false,
            devices: BTreeMap::new(),
            files: BTreeSet::new(),
            outstanding: BTreeMap::new(),
            abandoned: Vec::new(),
            next_completion: 1,
        })
    }

    /// Where the exchange is.
    #[must_use]
    pub fn state(&self) -> ServerState {
        self.state
    }

    /// The client's version and id from its Client Announce Reply.
    #[must_use]
    pub fn client_version(&self) -> Option<VersionInfo> {
        self.client
    }

    /// The client's computer name.
    #[must_use]
    pub fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    /// The client's capabilities, once received.
    #[must_use]
    pub fn client_capabilities(&self) -> Option<&Capabilities> {
        self.client_caps.as_ref()
    }

    /// The announced devices the server accepted, by `DeviceId`.
    pub fn devices(&self) -> impl Iterator<Item = &DeviceAnnounce> {
        self.devices.values()
    }

    /// Whether `device_id` is announced and accepted.
    #[must_use]
    pub fn has_device(&self, device_id: u32) -> bool {
        self.devices.contains_key(&device_id)
    }

    /// Requests sent and not yet completed.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// Files the client has opened and not closed.
    #[must_use]
    pub fn open_files(&self) -> usize {
        self.files.len()
    }

    /// Whether `file_id` of `device_id` is open.
    #[must_use]
    pub fn is_open(&self, device_id: u32, file_id: u32) -> bool {
        self.files.contains(&(device_id, file_id))
    }

    fn encode(&self, pdu: &Pdu) -> Result<Vec<u8>, SessionError> {
        let b = pdu.encode()?;
        if b.len() > self.policy.max_pdu {
            return Err(SessionError::LimitExceeded("PDU size"));
        }
        Ok(b)
    }

    /// Send the Server Announce Request (3.1.3 step 1, 3.3.5.1.2): the first packet.
    ///
    /// # Errors
    /// [`SessionError::Unexpected`] unless the server is new.
    pub fn start(&mut self) -> Result<ServerOutput, SessionError> {
        if self.state != ServerState::Created {
            return Err(SessionError::Unexpected("the exchange has started"));
        }
        let announce = self.encode(&Pdu::ServerAnnounce(VersionInfo {
            major: 1,
            minor: self.policy.minor,
            client_id: self.policy.client_id,
        }))?;
        self.state = ServerState::AnnounceSent;
        Ok(ServerOutput {
            send: alloc::vec![announce],
            events: Vec::new(),
        })
    }

    /// The user has logged on (3.3.5.1.5). If the exchange is complete and the client allowed the
    /// PDU (`RDPDR_USER_LOGGEDON_PDU`), the Server User Logged On is queued; otherwise it goes out
    /// when the client's capabilities arrive. Sent at most once.
    ///
    /// # Errors
    /// [`SessionError::Unexpected`] after [`terminate`](Self::terminate).
    pub fn user_logged_on(&mut self) -> Result<ServerOutput, SessionError> {
        if self.state == ServerState::Terminated {
            return Err(SessionError::Unexpected("the channel ended"));
        }
        self.logged_on = true;
        let mut out = ServerOutput::default();
        self.maybe_send_logged_on(&mut out)?;
        Ok(out)
    }

    fn client_allows_logged_on(&self) -> bool {
        self.client_caps
            .as_ref()
            .and_then(Capabilities::general)
            .is_some_and(|g| g.extended_pdu & code::RDPDR_USER_LOGGEDON_PDU != 0)
    }

    fn maybe_send_logged_on(&mut self, out: &mut ServerOutput) -> Result<(), SessionError> {
        if self.logged_on
            && !self.logged_on_sent
            && self.state == ServerState::Ready
            && self.client_allows_logged_on()
        {
            out.send.push(self.encode(&Pdu::UserLoggedOn)?);
            out.events.push(ServerEvent::UserLoggedOnSent);
            self.logged_on_sent = true;
        }
        Ok(())
    }

    /// Process one PDU received on the channel.
    ///
    /// # Errors
    /// See [`SessionError`]. The protocol state is unchanged on error. Per 3.1.5.2 an unrecognised,
    /// malformed or out-of-sequence packet is a reason to end the channel; the caller decides.
    pub fn receive(&mut self, buf: &[u8]) -> Result<ServerOutput, SessionError> {
        if buf.len() > self.policy.max_pdu {
            return Err(SessionError::LimitExceeded("PDU size"));
        }
        let pdu = Pdu::decode(buf)?;
        let mut out = ServerOutput::default();
        match (self.state, pdu) {
            (ServerState::Created, _) => {
                return Err(SessionError::Unexpected(
                    "before the Server Announce Request",
                ));
            }
            (ServerState::Terminated, _) => {
                return Err(SessionError::Unexpected("the channel ended"));
            }
            (ServerState::AnnounceSent, Pdu::ClientIdConfirm(v)) => {
                self.client = Some(v);
                self.state = ServerState::AwaitName;
                out.events.push(ServerEvent::ClientAnnounced(v));
            }
            (ServerState::AwaitName, Pdu::ClientName(n)) => self.on_client_name(&n, &mut out)?,
            (ServerState::AwaitCapabilities, Pdu::ClientCapability(c)) => {
                self.client_caps = Some(c.clone());
                self.state = ServerState::Ready;
                out.events.push(ServerEvent::ClientCapabilities(c));
                out.events.push(ServerEvent::Ready);
                self.maybe_send_logged_on(&mut out)?;
            }
            (ServerState::Ready, Pdu::DeviceListAnnounce(list)) => {
                self.on_device_list(list, &mut out)?;
            }
            (ServerState::Ready, Pdu::DeviceListRemove(ids)) => {
                self.on_device_remove(&ids, &mut out);
            }
            (ServerState::Ready, Pdu::IoCompletion(raw)) => {
                self.on_completion(&raw, &mut out)?;
            }
            (ServerState::Ready, Pdu::PrnCacheData(c)) => {
                out.events.push(ServerEvent::PrinterCache(c));
            }
            _ => {
                return Err(SessionError::Unexpected(
                    "a PDU that is not legal in this state",
                ));
            }
        }
        Ok(out)
    }

    fn on_client_name(
        &mut self,
        n: &ClientName,
        out: &mut ServerOutput,
    ) -> Result<(), SessionError> {
        let client = self
            .client
            .ok_or(SessionError::Unexpected("no client reply"))?;
        // 3.1.5.2: the capability exchange starts only for a client of the same major version
        // with a minor of at least 5 (a client with a lower major gets none either way: the
        // server's major is 1, the only value 2.2.2.3 allows).
        let exchange = client.major == 1 && client.minor >= code::VERSION_MINOR_5;
        let mut send = Vec::new();
        if exchange {
            send.push(self.encode(&Pdu::ServerCapability(self.policy.capabilities.clone()))?);
        }
        send.push(self.encode(&Pdu::ClientIdConfirm(VersionInfo {
            major: 1,
            minor: self.policy.minor,
            client_id: client.client_id,
        }))?);
        out.send.extend(send);
        self.exchange = exchange;
        self.client_name = Some(n.computer_name.clone());
        out.events
            .push(ServerEvent::ClientNamed(n.computer_name.clone()));
        if exchange {
            self.state = ServerState::AwaitCapabilities;
        } else {
            self.state = ServerState::Ready;
            out.events.push(ServerEvent::Ready);
        }
        Ok(())
    }

    fn on_device_list(
        &mut self,
        list: Vec<DeviceAnnounce>,
        out: &mut ServerOutput,
    ) -> Result<(), SessionError> {
        // Validate the whole list before changing anything.
        let mut seen: Vec<u32> = Vec::new();
        for d in &list {
            if self.devices.contains_key(&d.device_id) || seen.contains(&d.device_id) {
                // 3.3.5.2.1: the protocol MUST be terminated.
                return Err(SessionError::Duplicate("device id announced twice"));
            }
            seen.push(d.device_id);
        }
        let accepted_new = list
            .iter()
            .filter(|d| self.status_for(d).is_success())
            .count();
        if self.devices.len() + accepted_new > self.policy.max_devices {
            return Err(SessionError::LimitExceeded("devices"));
        }
        let mut send = Vec::new();
        for d in &list {
            send.push(self.encode(&Pdu::DeviceReply(DeviceReply {
                device_id: d.device_id,
                result_code: self.status_for(d),
            }))?);
        }
        out.send.extend(send);
        for d in list {
            let status = self.status_for(&d);
            if status.is_success() {
                self.devices.insert(d.device_id, d.clone());
            }
            out.events
                .push(ServerEvent::DeviceAnnounced { device: d, status });
        }
        Ok(())
    }

    /// The `ResultCode` for an announced device (3.3.5.1.1): `STATUS_NOT_SUPPORTED` for a type the
    /// policy does not accept (3.1.5.2), `STATUS_INVALID_PARAMETER` for a `PreferredDosName` that
    /// 2.2.1.3 does not allow (this crate's choice).
    fn status_for(&self, d: &DeviceAnnounce) -> NtStatus {
        let known = matches!(
            d.device_type,
            code::RDPDR_DTYP_SERIAL
                | code::RDPDR_DTYP_PARALLEL
                | code::RDPDR_DTYP_PRINT
                | code::RDPDR_DTYP_FILESYSTEM
                | code::RDPDR_DTYP_SMARTCARD
        );
        if !known || self.policy.accepted_device_types & d.device_type == 0 {
            return NtStatus::NOT_SUPPORTED;
        }
        if !dos_name_is_valid(&d.preferred_dos_name) {
            return NtStatus::INVALID_PARAMETER;
        }
        NtStatus::SUCCESS
    }

    fn on_device_remove(&mut self, ids: &[u32], out: &mut ServerOutput) {
        for &id in ids {
            // 3.3.5.2.2: a device that was not announced is ignored.
            if self.devices.remove(&id).is_none() {
                continue;
            }
            self.files.retain(|&(d, _)| d != id);
            let gone: Vec<(u32, u32)> = self
                .outstanding
                .keys()
                .copied()
                .filter(|&(d, _)| d == id)
                .collect();
            for k in gone {
                self.outstanding.remove(&k);
                out.events.push(ServerEvent::Aborted {
                    device_id: k.0,
                    completion_id: k.1,
                    reason: AbortReason::DeviceRemoved,
                });
            }
            self.abandoned.retain(|((d, _), _)| *d != id);
            out.events
                .push(ServerEvent::DeviceRemoved { device_id: id });
        }
    }

    fn on_completion(
        &mut self,
        raw: &crate::rdpdr::RawIoCompletion,
        out: &mut ServerOutput,
    ) -> Result<(), SessionError> {
        let key = (raw.device_id, raw.completion_id);
        let (entry, late) = if let Some(e) = self.outstanding.get(&key) {
            (*e, false)
        } else if let Some((_, e)) = self.abandoned.iter().find(|(k, _)| *k == key) {
            (*e, true)
        } else {
            // 3.1.5.2: a CompletionId that was not sent or is already completed.
            return Err(SessionError::Invalid(
                "completion for a request that is not outstanding",
            ));
        };
        let completion = raw.typed(entry.kind)?;
        let ok = completion.io_status.is_success();
        if ok && !late && !within_bound(entry.bound, &completion.body) {
            return Err(SessionError::Invalid(
                "completion exceeds what the request allowed",
            ));
        }
        let mut file_id = entry.file_id;
        match (&completion.body, ok) {
            (CompletionBody::Create { file_id: new, .. }, true) => {
                if self.files.len() >= self.policy.max_open_files
                    && !self.files.contains(&(raw.device_id, *new))
                {
                    return Err(SessionError::LimitExceeded("open files"));
                }
                file_id = *new;
                self.files.insert((raw.device_id, *new));
            }
            (CompletionBody::Close, _) => {
                self.files.remove(&(raw.device_id, entry.file_id));
            }
            _ => {}
        }
        if late {
            self.abandoned.retain(|(k, _)| *k != key);
            out.events.push(ServerEvent::LateCompletion {
                file_id,
                completion,
            });
        } else {
            self.outstanding.remove(&key);
            out.events.push(ServerEvent::Completion {
                file_id,
                completion,
            });
        }
        Ok(())
    }

    /// Send a Device I/O Request (2.2.1.4) and remember it until the client completes it. Returns
    /// the `CompletionId` the server chose, and the PDU. `file_id` is ignored for a create (it is 0
    /// on the wire); every other request needs a file the client opened on `device_id`.
    ///
    /// `now` is the caller's clock; it is stored for [`poll_timeouts`](Self::poll_timeouts).
    ///
    /// # Errors
    /// [`SessionError::Unexpected`] before the exchange is complete; [`SessionError::NotAvailable`]
    /// for a device that is not accepted or a file that is not open; [`SessionError::NotAllowed`]
    /// for a function the client's `ioCode1` does not allow, a file system function on another
    /// kind of device, a function this protocol does not describe, or a second read or write on a
    /// file without `ENABLE_ASYNCIO`; [`SessionError::LimitExceeded`] at a [`ServerPolicy`] limit.
    /// The state is unchanged on error.
    pub fn send_request(
        &mut self,
        now: u64,
        device_id: u32,
        file_id: u32,
        body: RequestBody,
    ) -> Result<(u32, ServerOutput), SessionError> {
        if self.state != ServerState::Ready {
            return Err(SessionError::Unexpected("the exchange is not complete"));
        }
        let device = self
            .devices
            .get(&device_id)
            .ok_or(SessionError::NotAvailable("device"))?;
        let Some(bit) = io_code_bit(&body) else {
            return Err(SessionError::NotAllowed(
                "a function this protocol does not describe",
            ));
        };
        if let Some(g) = self.client_caps.as_ref().and_then(Capabilities::general) {
            if g.io_code1 & bit == 0 {
                return Err(SessionError::NotAllowed(
                    "the client's ioCode1 does not allow it",
                ));
            }
        }
        if needs_file_system(&body) && device.device_type != code::RDPDR_DTYP_FILESYSTEM {
            return Err(SessionError::NotAllowed(
                "a file system request for another kind of device",
            ));
        }
        let is_create = matches!(body, RequestBody::Create(_));
        let file_id = if is_create { 0 } else { file_id };
        if !is_create && !self.files.contains(&(device_id, file_id)) {
            return Err(SessionError::NotAvailable("file id"));
        }
        if self.outstanding.len() >= self.policy.max_outstanding {
            return Err(SessionError::LimitExceeded("outstanding requests"));
        }
        let kind = kind_of(&body).ok_or(SessionError::NotAllowed(
            "a function this protocol does not describe",
        ))?;
        if matches!(kind, CompletionKind::Read | CompletionKind::Write) && !self.async_io() {
            let busy = self
                .outstanding
                .iter()
                .any(|(&(d, _), o)| d == device_id && o.file_id == file_id && o.kind == kind);
            if busy {
                return Err(SessionError::NotAllowed(
                    "a second read or write on the file without ENABLE_ASYNCIO",
                ));
            }
        }
        let completion_id = self.allocate_completion_id(device_id)?;
        let bound = bound_of(&body);
        let pdu = self.encode(&Pdu::IoRequest(IoRequest {
            device_id,
            file_id,
            completion_id,
            body,
        }))?;
        self.outstanding.insert(
            (device_id, completion_id),
            Outstanding {
                file_id,
                kind,
                sent_at: now,
                bound,
            },
        );
        Ok((
            completion_id,
            ServerOutput {
                send: alloc::vec![pdu],
                events: Vec::new(),
            },
        ))
    }

    fn async_io(&self) -> bool {
        self.client_caps
            .as_ref()
            .and_then(Capabilities::general)
            .is_some_and(|g| g.extra_flags1 & code::ENABLE_ASYNCIO != 0)
    }

    fn allocate_completion_id(&mut self, device_id: u32) -> Result<u32, SessionError> {
        let span = self.outstanding.len() + self.abandoned.len() + 1;
        for _ in 0..span {
            let id = self.next_completion;
            self.next_completion = id.wrapping_add(1).max(1);
            let key = (device_id, id);
            if !self.outstanding.contains_key(&key)
                && !self.abandoned.iter().any(|(k, _)| *k == key)
            {
                return Ok(id);
            }
        }
        Err(SessionError::LimitExceeded("completion ids"))
    }

    /// Send a Server Printer Set XPS Mode PDU (MS-RDPEPC 2.2.2.2).
    ///
    /// # Errors
    /// [`SessionError::Unexpected`] before the exchange is complete.
    pub fn send_xps_mode(&mut self, printer_id: u32) -> Result<ServerOutput, SessionError> {
        if self.state != ServerState::Ready {
            return Err(SessionError::Unexpected("the exchange is not complete"));
        }
        Ok(ServerOutput {
            send: alloc::vec![self.encode(&Pdu::PrnUsingXps(PrnUsingXps {
                printer_id,
                flags: 0,
            }))?],
            events: Vec::new(),
        })
    }

    /// Give up on requests older than [`ServerPolicy::request_timeout`] at `now` (the caller's
    /// clock, in the same ticks as the `now` of [`send_request`](Self::send_request)). Each is
    /// reported as [`ServerEvent::TimedOut`] and remembered, up to
    /// [`ServerPolicy::max_abandoned`], so a late completion is recognised. A clock that goes
    /// backwards expires nothing.
    pub fn poll_timeouts(&mut self, now: u64) -> ServerOutput {
        let mut out = ServerOutput::default();
        let Some(limit) = self.policy.request_timeout else {
            return out;
        };
        let expired: Vec<(u32, u32)> = self
            .outstanding
            .iter()
            .filter(|(_, o)| now.saturating_sub(o.sent_at) >= limit)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            if let Some(o) = self.outstanding.remove(&k) {
                if self.abandoned.len() >= self.policy.max_abandoned && !self.abandoned.is_empty() {
                    self.abandoned.remove(0);
                }
                if self.policy.max_abandoned > 0 {
                    self.abandoned.push((k, o));
                }
                out.events.push(ServerEvent::TimedOut {
                    device_id: k.0,
                    completion_id: k.1,
                });
            }
        }
        out
    }

    /// The channel ended (3.1.5.1: "all outstanding requests are completed on both sides"): every
    /// outstanding request is reported as aborted and the devices and files are forgotten. No
    /// PDU is received or sent afterwards.
    pub fn terminate(&mut self) -> ServerOutput {
        let mut out = ServerOutput::default();
        for (k, _) in core::mem::take(&mut self.outstanding) {
            out.events.push(ServerEvent::Aborted {
                device_id: k.0,
                completion_id: k.1,
                reason: AbortReason::ChannelClosed,
            });
        }
        self.devices.clear();
        self.files.clear();
        self.abandoned.clear();
        self.state = ServerState::Terminated;
        out
    }
}

/// The kind of completion that answers a request; `None` for a function this protocol does not
/// describe.
fn kind_of(body: &RequestBody) -> Option<CompletionKind> {
    Some(match body {
        RequestBody::Create(_) => CompletionKind::Create,
        RequestBody::Close => CompletionKind::Close,
        RequestBody::Read { .. } => CompletionKind::Read,
        RequestBody::Write { .. } => CompletionKind::Write,
        RequestBody::DeviceControl { .. } => CompletionKind::DeviceControl,
        RequestBody::QueryVolumeInformation { .. } => CompletionKind::QueryVolumeInformation,
        RequestBody::SetVolumeInformation { .. } => CompletionKind::SetVolumeInformation,
        RequestBody::QueryInformation { .. } => CompletionKind::QueryInformation,
        RequestBody::SetInformation { .. } => CompletionKind::SetInformation,
        RequestBody::QueryDirectory { .. } => CompletionKind::QueryDirectory,
        RequestBody::NotifyChangeDirectory { .. } => CompletionKind::NotifyChangeDirectory,
        RequestBody::LockControl { .. } => CompletionKind::LockControl,
        RequestBody::Other { .. } => return None,
    })
}
