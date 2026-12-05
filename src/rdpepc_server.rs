//! The server side of printer redirection (MS-RDPEPC 3.3): a sans-I/O [`PrinterServer`] over the printer
//! devices a [`crate::rdpdr_server::Server`] accepted. It learns the printers from their announcements
//! (3.3.5.1.1), runs print jobs as the create, write and close requests the server sends on a printer
//! (3.3.5.1.7 to 3.3.5.1.12), and builds the Server Printer Set XPS Mode and the four printer cache data PDUs
//! (3.3.5.1.2 to 3.3.5.1.6).
//!
//! The device I/O messages of MS-RDPEPC are MS-RDPEFS messages, so nothing is encoded twice: a job is a
//! `RequestBody::Create`, `Write` and `Close` through [`crate::rdpdr_server::Server::send_request`], and a
//! printer is a [`crate::rdpepc::PrinterAnnounce`]. What this module adds is the order the text states for a
//! server and the bookkeeping of a job:
//!
//! * **Create before data** (3.3.5.1.7, 3.3.5.1.9): the create request goes out first, no write is sent until
//!   its response arrived, and a failed create ends the job (3.3.5.1.10). Data given before the response is
//!   queued and goes out when it arrives.
//! * **XPS** (3.3.5.1.2): the Set XPS Mode PDU is sent, for a printer that announced
//!   [`crate::rdpepc::flags::XPSFORMAT`], before the create request of the first XPS job, so before any data.
//! * **One write at a time** (3.3.5.1.9, 3.3.5.1.12): a job can be spread over many write requests; the next is
//!   sent when the response to the last arrived and the amount it reports was inspected. A short write has its
//!   tail sent again; one that took nothing ends the job.
//! * **Close** (3.3.5.1.8): the close request is sent when the application is done; the response is
//!   validated by the channel and ignored (3.3.5.1.11).
//!
//! Feed every [`crate::rdpdr_server::ServerEvent`] to [`PrinterServer::on_event`]. `docs/notes/rdpepc-server.md`
//! records what was read and which readings are this crate's choice.
//!
//! No print data in a log: nothing here prints job data, and the announce prints lengths only.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::Error;
use crate::rdpdr::{
    CompletionBody, CreateRequest, DOS_NAME_LEN, IoCompletion, NtStatus, Pdu, PrnCacheData,
    RequestBody, SessionError, code,
};
use crate::rdpdr_server::{AbortReason, Server, ServerEvent, ServerOutput};
use crate::rdpepc::{PrinterAnnounce, flags};

/// Bounds of a [`PrinterServer`]. The specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrinterServerPolicy {
    /// Printers known at once.
    pub max_printers: usize,
    /// Jobs open or opening at once.
    pub max_jobs: usize,
    /// The most octets in one write request; a larger piece of data is cut.
    pub max_write: usize,
    /// The most octets queued for one job (waiting for the create response or for a write to finish).
    pub max_queued: usize,
}

impl Default for PrinterServerPolicy {
    fn default() -> Self {
        Self {
            max_printers: 64,
            max_jobs: 16,
            max_write: 64 * 1024,
            max_queued: 64 * 1024 * 1024,
        }
    }
}

/// Why a [`PrinterServer`] refused an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinterServerError {
    /// A name or blob that cannot be encoded.
    Codec(Error),
    /// The device channel refused the request; nothing was recorded.
    Session(SessionError),
    /// No printer with that `DeviceId` was announced and accepted.
    UnknownPrinter,
    /// No such job, or it already ended.
    UnknownJob,
    /// XPS was asked for on a printer that did not announce the XPS flag (3.3.5.1.2).
    NotXps,
    /// The job is not open yet (or is closing).
    NotOpen,
    /// A close while data is queued or a write is outstanding.
    JobBusy,
    /// A [`PrinterServerPolicy`] bound was reached.
    LimitExceeded(&'static str),
    /// A value outside what is allowed.
    Invalid(&'static str),
}

impl core::fmt::Display for PrinterServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "printer redirection codec: {e}"),
            Self::Session(e) => write!(f, "printer request refused by the device channel: {e}"),
            Self::UnknownPrinter => f.write_str("printer not announced"),
            Self::UnknownJob => f.write_str("print job not known"),
            Self::NotXps => f.write_str("printer did not announce the XPS format"),
            Self::NotOpen => f.write_str("print job is not open"),
            Self::JobBusy => f.write_str("print job has data in flight"),
            Self::LimitExceeded(w) => write!(f, "printer server limit exceeded: {w}"),
            Self::Invalid(w) => write!(f, "invalid printer server value: {w}"),
        }
    }
}

impl core::error::Error for PrinterServerError {}

impl From<Error> for PrinterServerError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

impl From<SessionError> for PrinterServerError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

/// A print job of a [`PrinterServer`]: the server's handle, not a wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(pub u32);

/// Something the caller may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterEvent {
    /// A printer was announced and accepted (3.3.5.1.1). The announce carries the driver name, the flags and
    /// any cached configuration the server must use for the queue it creates.
    PrinterAdded(PrinterAnnounce),
    /// A device announced as a printer whose device data does not parse; it is not tracked.
    PrinterInvalid {
        /// `DeviceId`.
        device_id: u32,
        /// What was wrong.
        error: Error,
    },
    /// The client removed a printer (or the channel ended); its jobs are ended with [`Self::JobAborted`].
    PrinterRemoved {
        /// `DeviceId`.
        device_id: u32,
    },
    /// The create response arrived with success (3.3.5.1.10); queued data starts to go out.
    JobOpened {
        /// The job.
        job: JobId,
        /// The `FileId` the client returned.
        file_id: u32,
    },
    /// The create failed: "abort/fail the printer operation" (3.3.5.1.10). The job is gone.
    JobOpenFailed {
        /// The job.
        job: JobId,
        /// The `IoStatus`.
        status: NtStatus,
    },
    /// A write response arrived (3.3.5.1.12): `total` octets of the job are written so far.
    JobWritten {
        /// The job.
        job: JobId,
        /// Octets the client reported in this response.
        written: u32,
        /// Octets written over the life of the job.
        total: u64,
    },
    /// Everything queued for the job was written.
    JobFlushed {
        /// The job.
        job: JobId,
    },
    /// A write failed, or took no octet at all; the queue is dropped.
    JobWriteFailed {
        /// The job.
        job: JobId,
        /// The `IoStatus` of the failed write, or success for a write of zero octets.
        status: NtStatus,
    },
    /// The close response arrived; it is ignored after validation (3.3.5.1.11). The job is gone.
    JobClosed {
        /// The job.
        job: JobId,
    },
    /// The job ended without an answer: the printer was removed or the channel ended.
    JobAborted {
        /// The job.
        job: JobId,
        /// Why.
        reason: AbortReason,
    },
    /// The caller's timeout elapsed on a request of the job ([`Server::poll_timeouts`]); the job is gone.
    JobTimedOut {
        /// The job.
        job: JobId,
    },
}

/// What [`PrinterServer::on_event`] produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrinterOutput {
    /// Whole `RDPDR` PDUs to send (the next write of a job).
    pub send: Vec<Vec<u8>>,
    /// What happened.
    pub events: Vec<PrinterEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Create,
    Write(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Creating,
    Open(u32),
    Closing(u32),
}

struct Job {
    printer_id: u32,
    state: State,
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    in_flight: bool,
    total: u64,
}

/// The server side of printer redirection. See the module documentation.
pub struct PrinterServer {
    policy: PrinterServerPolicy,
    printers: BTreeMap<u32, PrinterAnnounce>,
    xps_sent: BTreeSet<u32>,
    jobs: BTreeMap<JobId, Job>,
    pending: BTreeMap<(u32, u32), (JobId, Op)>,
    next_job: u32,
}

impl core::fmt::Debug for PrinterServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrinterServer")
            .field("printers", &self.printers.len())
            .field("jobs", &self.jobs.len())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

fn utf16z(s: &str) -> Result<Vec<u8>, PrinterServerError> {
    if s.is_empty() || s.contains('\0') {
        return Err(PrinterServerError::Invalid("printer name"));
    }
    let mut v = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16().chain(Some(0)) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    Ok(v)
}

impl PrinterServer {
    /// A server that knows no printer yet.
    ///
    /// # Errors
    /// [`PrinterServerError::Invalid`] for a bound of zero.
    pub fn new(policy: PrinterServerPolicy) -> Result<Self, PrinterServerError> {
        if policy.max_printers == 0
            || policy.max_jobs == 0
            || policy.max_write == 0
            || policy.max_queued == 0
        {
            return Err(PrinterServerError::Invalid("policy"));
        }
        Ok(Self {
            policy,
            printers: BTreeMap::new(),
            xps_sent: BTreeSet::new(),
            jobs: BTreeMap::new(),
            pending: BTreeMap::new(),
            next_job: 1,
        })
    }

    /// The printers announced and accepted, by `DeviceId`.
    pub fn printers(&self) -> impl Iterator<Item = &PrinterAnnounce> {
        self.printers.values()
    }

    /// The printer with `device_id`.
    #[must_use]
    pub fn printer(&self, device_id: u32) -> Option<&PrinterAnnounce> {
        self.printers.get(&device_id)
    }

    /// Whether the Set XPS Mode PDU was sent for the printer.
    #[must_use]
    pub fn is_xps(&self, device_id: u32) -> bool {
        self.xps_sent.contains(&device_id)
    }

    /// Jobs not yet closed or ended.
    #[must_use]
    pub fn jobs(&self) -> usize {
        self.jobs.len()
    }

    /// Whether the job's create response arrived and it is not closing.
    #[must_use]
    pub fn is_open(&self, job: JobId) -> bool {
        matches!(self.jobs.get(&job).map(|j| j.state), Some(State::Open(_)))
    }

    /// The `FileId` of an open job.
    #[must_use]
    pub fn file_id(&self, job: JobId) -> Option<u32> {
        match self.jobs.get(&job)?.state {
            State::Open(f) | State::Closing(f) => Some(f),
            State::Creating => None,
        }
    }

    /// Octets written so far for the job.
    #[must_use]
    pub fn written(&self, job: JobId) -> Option<u64> {
        self.jobs.get(&job).map(|j| j.total)
    }

    /// Whether data is queued or a write is outstanding for the job.
    #[must_use]
    pub fn is_busy(&self, job: JobId) -> bool {
        self.jobs
            .get(&job)
            .is_some_and(|j| j.in_flight || !j.queue.is_empty())
    }

    /// Send the Server Printer Set XPS Mode PDU (3.3.5.1.2) for a printer that announced the XPS flag.
    /// [`Self::open_job`] sends it by itself for an XPS job; this is for a caller that wants it earlier.
    ///
    /// # Errors
    /// [`PrinterServerError::UnknownPrinter`], [`PrinterServerError::NotXps`], or what the channel refuses.
    pub fn set_xps_mode(
        &mut self,
        server: &mut Server,
        printer_id: u32,
    ) -> Result<ServerOutput, PrinterServerError> {
        let p = self
            .printers
            .get(&printer_id)
            .ok_or(PrinterServerError::UnknownPrinter)?;
        if p.flags & flags::XPSFORMAT == 0 {
            return Err(PrinterServerError::NotXps);
        }
        let out = server.send_xps_mode(printer_id)?;
        self.xps_sent.insert(printer_id);
        Ok(out)
    }

    /// Start a print job on a printer (3.3.5.1.7): a create request. With `xps` the Set XPS Mode PDU goes
    /// first, if it was not sent for the printer yet, and so precedes any data (3.3.5.1.2).
    ///
    /// The create response arrives as [`PrinterEvent::JobOpened`] or [`PrinterEvent::JobOpenFailed`].
    ///
    /// # Errors
    /// [`PrinterServerError::UnknownPrinter`], [`PrinterServerError::NotXps`],
    /// [`PrinterServerError::LimitExceeded`], or what the channel refuses. Nothing is recorded on error.
    pub fn open_job(
        &mut self,
        server: &mut Server,
        now: u64,
        printer_id: u32,
        xps: bool,
    ) -> Result<(JobId, ServerOutput), PrinterServerError> {
        let p = self
            .printers
            .get(&printer_id)
            .ok_or(PrinterServerError::UnknownPrinter)?;
        if xps && p.flags & flags::XPSFORMAT == 0 {
            return Err(PrinterServerError::NotXps);
        }
        if self.jobs.len() >= self.policy.max_jobs {
            return Err(PrinterServerError::LimitExceeded("jobs"));
        }
        // 2.2.2.7: every field but the header is unused and `PathLength` is 0. The values are the octets of
        // the dump of 4.1.7 (the text does not use them; the client of this crate ignores them).
        let create = CreateRequest {
            desired_access: 0x0012_019F,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 3,
            create_disposition: code::FILE_OPEN,
            create_options: 0x40,
            path: Vec::new(),
        };
        let mut out = ServerOutput::default();
        let mut mode_sent = false;
        if xps && !self.xps_sent.contains(&printer_id) {
            out.send.extend(server.send_xps_mode(printer_id)?.send);
            mode_sent = true;
        }
        let (cid, o) = server.send_request(now, printer_id, 0, RequestBody::Create(create))?;
        out.send.extend(o.send);
        out.events.extend(o.events);
        if mode_sent {
            self.xps_sent.insert(printer_id);
        }
        let job = JobId(self.next_job);
        self.next_job = self.next_job.wrapping_add(1).max(1);
        self.jobs.insert(
            job,
            Job {
                printer_id,
                state: State::Creating,
                queue: VecDeque::new(),
                queued: 0,
                in_flight: false,
                total: 0,
            },
        );
        self.pending.insert((printer_id, cid), (job, Op::Create));
        Ok((job, out))
    }

    /// Give the job print data (3.3.5.1.9). The data is cut at [`PrinterServerPolicy::max_write`] and sent one
    /// write request at a time; before the create response arrived it is only queued.
    ///
    /// # Errors
    /// [`PrinterServerError::UnknownJob`], [`PrinterServerError::NotOpen`] for a job that is closing,
    /// [`PrinterServerError::Invalid`] for no data, [`PrinterServerError::LimitExceeded`] past
    /// [`PrinterServerPolicy::max_queued`], or what the channel refuses (the data is then not queued).
    pub fn write(
        &mut self,
        server: &mut Server,
        now: u64,
        job: JobId,
        data: &[u8],
    ) -> Result<ServerOutput, PrinterServerError> {
        if data.is_empty() {
            return Err(PrinterServerError::Invalid("no data"));
        }
        let j = self.jobs.get(&job).ok_or(PrinterServerError::UnknownJob)?;
        if matches!(j.state, State::Closing(_)) {
            return Err(PrinterServerError::NotOpen);
        }
        if j.queued.saturating_add(data.len()) > self.policy.max_queued {
            return Err(PrinterServerError::LimitExceeded("queued data"));
        }
        let max = self.policy.max_write;
        let was = (j.queue.len(), j.queued);
        {
            let j = self
                .jobs
                .get_mut(&job)
                .ok_or(PrinterServerError::UnknownJob)?;
            for piece in data.chunks(max) {
                j.queue.push_back(piece.to_vec());
            }
            j.queued += data.len();
        }
        match self.pump(server, now, job) {
            Ok(o) => Ok(o),
            Err(e) => {
                if let Some(j) = self.jobs.get_mut(&job) {
                    j.queue.truncate(was.0);
                    j.queued = was.1;
                }
                Err(e)
            }
        }
    }

    /// The application is done with the job (3.3.5.1.8): a close request.
    ///
    /// # Errors
    /// [`PrinterServerError::UnknownJob`], [`PrinterServerError::NotOpen`] before the create response,
    /// [`PrinterServerError::JobBusy`] while data is queued or in flight, or what the channel refuses.
    pub fn close_job(
        &mut self,
        server: &mut Server,
        now: u64,
        job: JobId,
    ) -> Result<ServerOutput, PrinterServerError> {
        let j = self.jobs.get(&job).ok_or(PrinterServerError::UnknownJob)?;
        let State::Open(file_id) = j.state else {
            return Err(PrinterServerError::NotOpen);
        };
        if j.in_flight || !j.queue.is_empty() {
            return Err(PrinterServerError::JobBusy);
        }
        let printer_id = j.printer_id;
        let (cid, o) = server.send_request(now, printer_id, file_id, RequestBody::Close)?;
        if let Some(j) = self.jobs.get_mut(&job) {
            j.state = State::Closing(file_id);
        }
        self.pending.insert((printer_id, cid), (job, Op::Close));
        Ok(o)
    }

    /// Send the next queued piece of a job, if it is open and nothing is outstanding.
    fn pump(
        &mut self,
        server: &mut Server,
        now: u64,
        job: JobId,
    ) -> Result<ServerOutput, PrinterServerError> {
        let mut out = ServerOutput::default();
        let Some(j) = self.jobs.get(&job) else {
            return Ok(out);
        };
        let State::Open(file_id) = j.state else {
            return Ok(out);
        };
        if j.in_flight {
            return Ok(out);
        }
        let Some(next) = j.queue.front() else {
            return Ok(out);
        };
        let printer_id = j.printer_id;
        let (cid, o) = server.send_request(
            now,
            printer_id,
            file_id,
            RequestBody::Write {
                // 2.2.2.9: the offset is ignored.
                offset: 0,
                data: next.clone(),
            },
        )?;
        let Some(j) = self.jobs.get_mut(&job) else {
            return Ok(out);
        };
        let Some(piece) = j.queue.pop_front() else {
            return Ok(out);
        };
        j.queued = j.queued.saturating_sub(piece.len());
        j.in_flight = true;
        self.pending
            .insert((printer_id, cid), (job, Op::Write(piece)));
        out.send = o.send;
        out.events = o.events;
        Ok(out)
    }

    fn drop_job(&mut self, job: JobId) {
        self.jobs.remove(&job);
        self.pending.retain(|_, (j, _)| *j != job);
    }

    /// The client's answer to a request of a job.
    fn on_job_completion(
        &mut self,
        server: &mut Server,
        now: u64,
        (job, op): (JobId, Op),
        file_id: u32,
        completion: &IoCompletion,
        out: &mut PrinterOutput,
    ) {
        match op {
            Op::Create => {
                if completion.io_status == NtStatus::SUCCESS {
                    if let Some(j) = self.jobs.get_mut(&job) {
                        j.state = State::Open(file_id);
                    }
                    out.events.push(PrinterEvent::JobOpened { job, file_id });
                    self.send_next(server, now, job, out);
                } else {
                    self.drop_job(job);
                    out.events.push(PrinterEvent::JobOpenFailed {
                        job,
                        status: completion.io_status,
                    });
                }
            }
            Op::Write(piece) => {
                if let Some(j) = self.jobs.get_mut(&job) {
                    j.in_flight = false;
                }
                let length = match completion.body {
                    CompletionBody::Write { length } => length,
                    _ => 0,
                };
                if completion.io_status != NtStatus::SUCCESS {
                    self.fail_writes(job, completion.io_status, out);
                    return;
                }
                if length == 0 {
                    self.fail_writes(job, NtStatus::SUCCESS, out);
                    return;
                }
                let taken = (length as usize).min(piece.len());
                let mut total = 0;
                if let Some(j) = self.jobs.get_mut(&job) {
                    j.total += taken as u64;
                    total = j.total;
                    if taken < piece.len() {
                        // 3.3.5.1.12: a short write leaves the rest of the packet to send.
                        j.queued += piece.len() - taken;
                        j.queue.push_front(piece[taken..].to_vec());
                    }
                }
                out.events.push(PrinterEvent::JobWritten {
                    job,
                    written: length,
                    total,
                });
                self.send_next(server, now, job, out);
                if !self.is_busy(job) {
                    out.events.push(PrinterEvent::JobFlushed { job });
                }
            }
            Op::Close => {
                self.drop_job(job);
                out.events.push(PrinterEvent::JobClosed { job });
            }
        }
    }

    fn fail_writes(&mut self, job: JobId, status: NtStatus, out: &mut PrinterOutput) {
        if let Some(j) = self.jobs.get_mut(&job) {
            j.queue.clear();
            j.queued = 0;
        }
        out.events
            .push(PrinterEvent::JobWriteFailed { job, status });
    }

    fn send_next(&mut self, server: &mut Server, now: u64, job: JobId, out: &mut PrinterOutput) {
        match self.pump(server, now, job) {
            Ok(o) => {
                out.send.extend(o.send);
            }
            Err(PrinterServerError::Session(_)) => {
                self.fail_writes(job, NtStatus::UNSUCCESSFUL, out);
            }
            Err(_) => {}
        }
    }

    /// Offer one event of the device channel. A printer announcement is recorded, the completions of a job's
    /// requests are paired with the job, and the next piece of data goes out in the output.
    pub fn on_event(
        &mut self,
        server: &mut Server,
        now: u64,
        event: &ServerEvent,
    ) -> PrinterOutput {
        let mut out = PrinterOutput::default();
        match event {
            ServerEvent::DeviceAnnounced { device, status } => {
                if device.device_type == code::RDPDR_DTYP_PRINT && status.is_success() {
                    match PrinterAnnounce::from_device_announce(device) {
                        Ok(p) => {
                            if self.printers.len() < self.policy.max_printers
                                || self.printers.contains_key(&p.device_id)
                            {
                                self.printers.insert(p.device_id, p.clone());
                                out.events.push(PrinterEvent::PrinterAdded(p));
                            } else {
                                out.events.push(PrinterEvent::PrinterInvalid {
                                    device_id: p.device_id,
                                    error: Error::Invalid("printer count"),
                                });
                            }
                        }
                        Err(error) => out.events.push(PrinterEvent::PrinterInvalid {
                            device_id: device.device_id,
                            error,
                        }),
                    }
                }
            }
            ServerEvent::DeviceRemoved { device_id } => {
                if self.printers.remove(device_id).is_some() {
                    self.xps_sent.remove(device_id);
                    let gone: Vec<JobId> = self
                        .jobs
                        .iter()
                        .filter(|(_, j)| j.printer_id == *device_id)
                        .map(|(id, _)| *id)
                        .collect();
                    for job in gone {
                        self.drop_job(job);
                        out.events.push(PrinterEvent::JobAborted {
                            job,
                            reason: AbortReason::DeviceRemoved,
                        });
                    }
                    out.events.push(PrinterEvent::PrinterRemoved {
                        device_id: *device_id,
                    });
                }
            }
            ServerEvent::Completion {
                file_id,
                completion,
            } => {
                if let Some((job, op)) = self
                    .pending
                    .remove(&(completion.device_id, completion.completion_id))
                {
                    self.on_job_completion(server, now, (job, op), *file_id, completion, &mut out);
                }
            }
            ServerEvent::Aborted {
                device_id,
                completion_id,
                reason,
            } => {
                if let Some((job, _)) = self.pending.remove(&(*device_id, *completion_id)) {
                    self.drop_job(job);
                    out.events.push(PrinterEvent::JobAborted {
                        job,
                        reason: *reason,
                    });
                }
            }
            ServerEvent::TimedOut {
                device_id,
                completion_id,
            } => {
                if let Some((job, _)) = self.pending.remove(&(*device_id, *completion_id)) {
                    self.drop_job(job);
                    out.events.push(PrinterEvent::JobTimedOut { job });
                }
            }
            _ => {}
        }
        out
    }

    /// The channel ended ([`Server::terminate`]): the printers and jobs are forgotten, each job reported as
    /// [`PrinterEvent::JobAborted`].
    pub fn terminate(&mut self) -> PrinterOutput {
        let mut out = PrinterOutput::default();
        let jobs: Vec<JobId> = self.jobs.keys().copied().collect();
        for job in jobs {
            out.events.push(PrinterEvent::JobAborted {
                job,
                reason: AbortReason::ChannelClosed,
            });
        }
        self.jobs.clear();
        self.pending.clear();
        self.printers.clear();
        self.xps_sent.clear();
        out
    }

    // -----------------------------------------------------------------------------------------
    // The printer cache data PDUs (3.3.5.1.3 to 3.3.5.1.6): built here, sent by the caller.
    // -----------------------------------------------------------------------------------------

    /// An Add Printer Cachedata PDU (3.3.5.1.3): a printer installed by hand on the server for the client port
    /// `port_dos_name`, with its configuration blob (opaque, 3.1.1.1).
    ///
    /// # Errors
    /// [`PrinterServerError::Invalid`] for an empty name or one holding NUL, [`PrinterServerError::Codec`]
    /// for a length that does not fit.
    pub fn cache_add(
        port_dos_name: &[u8; DOS_NAME_LEN],
        pnp_name: &str,
        driver_name: &str,
        printer_name: &str,
        config: &[u8],
    ) -> Result<Vec<u8>, PrinterServerError> {
        let pnp = if pnp_name.is_empty() {
            Vec::new()
        } else {
            utf16z(pnp_name)?
        };
        Ok(Pdu::PrnCacheData(PrnCacheData::Add {
            port_dos_name: *port_dos_name,
            pnp_name: pnp,
            driver_name: utf16z(driver_name)?,
            printer_name: utf16z(printer_name)?,
            config_data: config.to_vec(),
        })
        .encode()?)
    }

    /// An Update Printer Cachedata PDU (3.3.5.1.4): the configuration of the queue changed.
    ///
    /// # Errors
    /// As [`Self::cache_add`].
    pub fn cache_update(printer_name: &str, config: &[u8]) -> Result<Vec<u8>, PrinterServerError> {
        Ok(Pdu::PrnCacheData(PrnCacheData::Update {
            printer_name: utf16z(printer_name)?,
            config_data: config.to_vec(),
        })
        .encode()?)
    }

    /// A Delete Printer Cachedata PDU (3.3.5.1.5): the user deleted the queue.
    ///
    /// # Errors
    /// As [`Self::cache_add`].
    pub fn cache_delete(printer_name: &str) -> Result<Vec<u8>, PrinterServerError> {
        Ok(Pdu::PrnCacheData(PrnCacheData::Delete {
            printer_name: utf16z(printer_name)?,
        })
        .encode()?)
    }

    /// A Rename Printer Cachedata PDU (3.3.5.1.6): the user renamed the queue.
    ///
    /// # Errors
    /// As [`Self::cache_add`].
    pub fn cache_rename(old_name: &str, new_name: &str) -> Result<Vec<u8>, PrinterServerError> {
        Ok(Pdu::PrnCacheData(PrnCacheData::Rename {
            old_name: utf16z(old_name)?,
            new_name: utf16z(new_name)?,
        })
        .encode()?)
    }
}
