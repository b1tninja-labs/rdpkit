//! The clipboard channel state machine (MS-RDPECLIP 1.3.2, 3.1.5, 3.2.5, 3.3.5) over the PDUs of
//! [`crate::clip`]: sans-I/O, no clock, one instance per `cliprdr` static channel and role.
//!
//! The caller feeds whole PDUs in ([`ClipSession::receive`], or [`ClipSession::receive_bytes`] for
//! one reassembled channel message) and gets back an [`Output`]: PDUs to send and [`Event`]s to act
//! on. Local actions (copy, paste, lock, file requests, answers) are methods that return the PDU to
//! send. [`encode_for_channel`] chunks a PDU for the static channel.
//!
//! # What this enforces
//!
//! - **Initialization order** (1.3.2.1): the server sends Capabilities then Monitor Ready
//!   ([`ClipSession::start`]); the client answers Monitor Ready with its capabilities (only if the
//!   server sent them), the Temporary Directory (if the policy names one) and a Format List.
//! - **Pairing**: Format List Responses pair with Format Lists in order, Format Data Responses with
//!   Format Data Requests in order (the response carries no id), File Contents Responses with
//!   File Contents Requests by `streamId`. A response that pairs with nothing is
//!   [`ClipError::Unsolicited`]; no data is surfaced for it.
//! - **Capability gating** both ways, through [`ClipCaps::allows`].
//! - **The Clipboard Format ID Map** (3.1.1.1, 3.1.5.4.1): [`ClipSession::request_mapped`] and
//!   [`ClipSession::request_file_list`] turn a local format into the peer's id.
//! - **File sizes**: the sizes of a File List the session fetched bound later range requests
//!   ([`ClipSession::request_file_contents`]), and `CB_FILECLIP_NO_FILE_PATHS` is applied to the
//!   names it hands up ([`Event::FileList`]).
//! - **Caps** from [`Policy`]: format count, outstanding requests of each kind, locks, and the
//!   size of a Format Data Response and of a File Contents response.
//!
//! An unexpected PDU is an [`Err`] and leaves the state unchanged. 3.1.5.1 says such a PDU SHOULD
//! be ignored; the caller may log and carry on, or drop the channel.
//!
//! # Untrusted data
//!
//! Format data, file names and file contents are the peer's. They reach the caller inside
//! [`Payload`], whose `Debug` prints only a length, and nothing here interprets them. Errors carry
//! static text and numeric ids only. `ClipPdu`'s `Debug` redacts the data it carries as well.
//!
//! See `docs/notes/clip-session.md` for which transitions the specification states and which are
//! this crate's choice.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::channel;
use crate::clip::{
    CB_CAPS_VERSION_2, CB_FILECLIP_NO_FILE_PATHS, CB_USE_LONG_FORMAT_NAMES, CapabilitySet,
    ClipCaps, ClipPdu, FD_ATTRIBUTES, FD_FILESIZE, FileContentsOp, FileContentsRequest, FileList,
    FormatList, LongFormatName, ResponseStatus, ShortFormatName,
};

/// The Clipboard Format ID of Metafile data, fixed on both ends (3.1.5.4.1).
pub const FORMAT_ID_METAFILE: u32 = 3;
/// The Clipboard Format ID of Palette data, fixed on both ends (3.1.5.4.1).
pub const FORMAT_ID_PALETTE: u32 = 9;
/// The format name whose remote id requests a File List (3.1.5.4.1).
pub const FILE_GROUP_DESCRIPTOR_W: &str = "FileGroupDescriptorW";

/// Which end of the channel this session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The client: waits for Monitor Ready.
    Client,
    /// The server: opens the initialization sequence with [`ClipSession::start`].
    Server,
}

/// The caller's policy and limits. Every limit is enforced; none has a hidden default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The `generalFlags` this end wishes to advertise (`CB_*` of [`crate::clip`]). A client
    /// advertises only the flags the server also set (3.2.5.1.3).
    pub general_flags: u32,
    /// The client's Temporary Directory, sent after its Capabilities (3.2.5.1.4). The caller is
    /// responsible for the location being reachable by the server. Ignored for a server.
    pub temp_dir: Option<String>,
    /// The formats in the Format List a client sends on Monitor Ready (1.3.2.1 step 5). May be
    /// empty.
    pub initial_formats: Vec<LongFormatName>,
    /// Whether a remote Format List is accepted. When `false` every one is answered with failure.
    pub accept_remote_formats: bool,
    /// Whether Format Data Requests and File Contents Requests are passed to the caller. When
    /// `false` they are answered with failure.
    pub serve_local_clipboard: bool,
    /// The most formats in one Format List, received or sent.
    pub max_formats: usize,
    /// The most outstanding items of each kind: Format Lists awaiting a response, Format Data
    /// Requests in each direction, File Contents Requests in each direction.
    pub max_outstanding: usize,
    /// The most Lock ids held at once, in each direction.
    pub max_locks: usize,
    /// The largest accepted or sent Format Data Response body, in octets.
    pub max_format_data: usize,
    /// The largest accepted or sent File Contents Response data, in octets.
    pub max_file_data: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            general_flags: CB_USE_LONG_FORMAT_NAMES,
            temp_dir: None,
            initial_formats: Vec::new(),
            accept_remote_formats: true,
            serve_local_clipboard: true,
            max_formats: 256,
            max_outstanding: 16,
            max_locks: 16,
            max_format_data: 16 << 20,
            max_file_data: 16 << 20,
        }
    }
}

/// Clipboard bytes from the peer or for the peer. `Debug` shows only the length.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload(Vec<u8>);

impl Payload {
    /// The octets. Untrusted.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the octets.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Payload({} octets, redacted)", self.0.len())
    }
}

/// A format the peer announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFormat {
    /// `formatId`.
    pub id: u32,
    /// The name, decoded leniently from short names; empty if unnamed. Untrusted.
    pub name: String,
}

/// One entry of a peer's File List, as handed up. Never interpreted as a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    /// The file name. If `CB_FILECLIP_NO_FILE_PATHS` is in effect, an absolute source path has been
    /// cut down to its last component. Untrusted.
    pub name: String,
    /// The size, only if the descriptor marked it valid (`FD_FILESIZE`). The peer's claim.
    pub size: Option<u64>,
    /// `fileAttributes`, only if the descriptor marked it valid (`FD_ATTRIBUTES`).
    pub attributes: Option<u32>,
}

/// Why the session refused an input. Carries no clipboard content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipError {
    /// The bytes did not decode, or a PDU could not be encoded.
    Codec(Error),
    /// A PDU that is not legal in this role or state; state unchanged.
    Unexpected(&'static str),
    /// A response with no matching request; nothing was accepted.
    Unsolicited(&'static str),
    /// A [`Policy`] cap was reached.
    LimitExceeded(&'static str),
    /// Capabilities of the peer, or of this end, do not allow it.
    NotAllowed(&'static str),
    /// The referenced format, id or request does not exist.
    NotAvailable(&'static str),
    /// An id that is already in use.
    Duplicate(&'static str),
    /// A response that does not fit its request, or a request outside what is known (a range
    /// beyond the file size).
    Invalid(&'static str),
}

impl fmt::Display for ClipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "clipboard codec: {e}"),
            Self::Unexpected(w) => write!(f, "unexpected clipboard PDU: {w}"),
            Self::Unsolicited(w) => write!(f, "unsolicited clipboard response: {w}"),
            Self::LimitExceeded(w) => write!(f, "clipboard limit exceeded: {w}"),
            Self::NotAllowed(w) => write!(f, "clipboard operation not allowed: {w}"),
            Self::NotAvailable(w) => write!(f, "clipboard item not available: {w}"),
            Self::Duplicate(w) => write!(f, "duplicate clipboard id: {w}"),
            Self::Invalid(w) => write!(f, "invalid clipboard response: {w}"),
        }
    }
}

impl core::error::Error for ClipError {}

impl From<Error> for ClipError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

/// What happened, for the caller to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The peer's capabilities were stored; the effective flags are in the payload.
    PeerCapabilities {
        /// The peer's `generalFlags`.
        flags: u32,
    },
    /// The server's Temporary Directory (server role). Untrusted.
    TempDirectory(String),
    /// The client has sent its initialization sequence (client role, on Monitor Ready).
    Initialized,
    /// The peer's clipboard changed and the list was accepted; the answer is already queued.
    RemoteFormats(Vec<RemoteFormat>),
    /// The peer answered our latest Format List.
    FormatListAnswered {
        /// Whether it accepted.
        accepted: bool,
    },
    /// The peer asks for the data of one of our formats; answer with
    /// [`ClipSession::respond_data`].
    DataRequested {
        /// `requestedFormatId`.
        format_id: u32,
    },
    /// The File List the peer sent in answer to [`ClipSession::request_file_list`], decoded.
    /// Replaces [`Event::Data`] for that response. The sizes are kept to bound range requests.
    /// Untrusted.
    FileList(Vec<RemoteFile>),
    /// The data of a requested format. Untrusted.
    Data {
        /// The format it answers.
        format_id: u32,
        /// The data.
        data: Payload,
    },
    /// The peer failed a Format Data Request.
    DataFailed {
        /// The format that was requested.
        format_id: u32,
    },
    /// The peer locked clipboard data.
    Locked {
        /// `clipDataId`.
        clip_data_id: u32,
    },
    /// The peer unlocked data it had locked.
    Unlocked {
        /// `clipDataId`.
        clip_data_id: u32,
    },
    /// The peer asks for file contents; answer with [`ClipSession::respond_file_contents`] or
    /// [`ClipSession::respond_file_size`].
    FileContentsRequested(FileContentsRequest),
    /// The size answer to a File Contents Request.
    FileSize {
        /// `streamId`.
        stream_id: u32,
        /// The size, the peer's claim.
        size: u64,
    },
    /// The data answer to a range request. Untrusted.
    FileData {
        /// `streamId`.
        stream_id: u32,
        /// At most the requested length.
        data: Payload,
    },
    /// The peer failed a File Contents Request.
    FileFailed {
        /// `streamId`.
        stream_id: u32,
    },
    /// The session answered a request with failure itself, for the stated reason.
    Refused(&'static str),
}

/// The result of one received PDU.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// PDUs to send to the peer, in order.
    pub send: Vec<ClipPdu>,
    /// Things for the caller to act on.
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Server before [`ClipSession::start`].
    Idle,
    /// Client before Monitor Ready.
    AwaitMonitorReady,
    Active,
}

/// The clipboard channel state machine for one role. See the module documentation.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent protocol facts, not a state encoded in flags"
)]
#[derive(Debug, Clone)]
pub struct ClipSession {
    role: Role,
    policy: Policy,
    state: State,
    local_flags: u32,
    remote_flags: u32,
    got_caps: bool,
    got_temp_dir: bool,
    saw_format_list: bool,
    local_formats: Option<Vec<u32>>,
    remote_formats: Option<Vec<u32>>,
    local_names: Vec<(u32, String)>,
    remote_names: Vec<(u32, String)>,
    file_sizes: Option<Vec<Option<u64>>>,
    learned_sizes: Vec<(i32, u64)>,
    lists_pending: usize,
    list_failed: bool,
    requests_out: Vec<(u32, bool)>,
    requests_in: Vec<u32>,
    files_out: Vec<FileContentsRequest>,
    files_in: Vec<FileContentsRequest>,
    locks_sent: Vec<u32>,
    locks_held: Vec<u32>,
}

fn caps_of(flags: u32) -> ClipCaps {
    ClipCaps {
        sets: alloc::vec![CapabilitySet::General {
            version: CB_CAPS_VERSION_2,
            general_flags: flags,
        }],
    }
}

fn ascii_or_utf16(raw: &[u8; 32], ascii: bool) -> String {
    if ascii {
        raw.iter()
            .take_while(|b| **b != 0)
            .map(|b| if b.is_ascii() { char::from(*b) } else { '?' })
            .collect()
    } else {
        let units = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0);
        char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }
}

fn short_name(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, u) in name.encode_utf16().take(15).enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    out
}

/// Cut an absolute source path (a drive, a UNC share or a leading separator) down to its last
/// component. A relative name, which is how a directory's children are described, is kept.
fn strip_source_path(name: &str) -> String {
    let b = name.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    let absolute = drive || name.starts_with(['\\', '/']);
    if !absolute {
        return String::from(name);
    }
    // A drive letter is not a component: "C:file" is "file", a bare "C:" is empty.
    let rest = if drive { &name[2..] } else { name };
    let trimmed = rest.trim_end_matches(['\\', '/']);
    String::from(trimmed.rsplit(['\\', '/']).next().unwrap_or(""))
}

fn remote_formats_of(list: &FormatList) -> Vec<RemoteFormat> {
    match list {
        FormatList::Long(v) => v
            .iter()
            .map(|f| RemoteFormat {
                id: f.format_id,
                name: f.name.clone(),
            })
            .collect(),
        FormatList::Short { ascii, formats } => formats
            .iter()
            .map(|f| RemoteFormat {
                id: f.format_id,
                name: ascii_or_utf16(&f.name, *ascii),
            })
            .collect(),
    }
}

impl ClipSession {
    /// Create a session. Fails if the policy's own initial format list is over its cap.
    ///
    /// # Errors
    /// [`ClipError::LimitExceeded`] when `policy.initial_formats` is longer than
    /// `policy.max_formats`.
    pub fn new(role: Role, policy: Policy) -> Result<Self, ClipError> {
        if policy.initial_formats.len() > policy.max_formats {
            return Err(ClipError::LimitExceeded("initial format list"));
        }
        Ok(Self {
            role,
            state: match role {
                Role::Server => State::Idle,
                Role::Client => State::AwaitMonitorReady,
            },
            policy,
            local_flags: 0,
            remote_flags: 0,
            got_caps: false,
            got_temp_dir: false,
            saw_format_list: false,
            local_formats: None,
            remote_formats: None,
            local_names: Vec::new(),
            remote_names: Vec::new(),
            file_sizes: None,
            learned_sizes: Vec::new(),
            lists_pending: 0,
            list_failed: false,
            requests_out: Vec::new(),
            requests_in: Vec::new(),
            files_out: Vec::new(),
            files_in: Vec::new(),
            locks_sent: Vec::new(),
            locks_held: Vec::new(),
        })
    }

    /// The role.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether the sequence has progressed far enough for copy and paste: a server after
    /// [`start`](Self::start), a client after Monitor Ready.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state == State::Active
    }

    /// The `generalFlags` this end advertised (0 until it has).
    #[must_use]
    pub fn local_flags(&self) -> u32 {
        self.local_flags
    }

    /// The peer's `generalFlags` (0 until stored, the specified default, 3.2.1.1).
    #[must_use]
    pub fn peer_flags(&self) -> u32 {
        self.remote_flags
    }

    /// Open the sequence. A server returns its Capabilities and Monitor Ready (3.3.5.1.1,
    /// 3.3.5.1.2); a client has nothing to send and gets an empty list.
    ///
    /// # Errors
    /// [`ClipError::Unexpected`] if called twice.
    pub fn start(&mut self) -> Result<Vec<ClipPdu>, ClipError> {
        match (self.role, self.state) {
            (Role::Server, State::Idle) => {
                self.local_flags = self.policy.general_flags;
                self.state = State::Active;
                Ok(alloc::vec![
                    ClipPdu::Capabilities(caps_of(self.local_flags)),
                    ClipPdu::MonitorReady
                ])
            }
            (Role::Client, State::AwaitMonitorReady) if !self.got_caps => Ok(Vec::new()),
            _ => Err(ClipError::Unexpected("start")),
        }
    }

    fn long_names(&self) -> bool {
        self.local_flags & self.remote_flags & CB_USE_LONG_FORMAT_NAMES != 0
    }

    /// Decode one reassembled channel message (the Format List form follows the negotiated
    /// flags) and process it.
    ///
    /// # Errors
    /// [`ClipError::Codec`] on malformed input, otherwise as [`receive`](Self::receive).
    pub fn receive_bytes(&mut self, buf: &[u8]) -> Result<Output, ClipError> {
        let pdu = ClipPdu::decode(buf, self.long_names())?;
        self.receive(pdu)
    }

    /// Process one received PDU.
    ///
    /// # Errors
    /// See [`ClipError`]; the state is unchanged on error, except that a response that pairs
    /// with a request but is over its cap consumes the request.
    pub fn receive(&mut self, pdu: ClipPdu) -> Result<Output, ClipError> {
        if self.state == State::Idle {
            return Err(ClipError::Unexpected("before start"));
        }
        match pdu {
            ClipPdu::Capabilities(c) => self.on_caps(&c),
            ClipPdu::MonitorReady => self.on_monitor_ready(),
            ClipPdu::TempDirectory(d) => self.on_temp_dir(d),
            _ if self.state == State::AwaitMonitorReady => {
                Err(ClipError::Unexpected("PDU before Monitor Ready"))
            }
            ClipPdu::FormatList(l) => Ok(self.on_format_list(&l)),
            ClipPdu::FormatListResponse(s) => self.on_format_list_response(s),
            ClipPdu::FormatDataRequest { format_id } => self.on_data_request(format_id),
            ClipPdu::FormatDataResponse { status, data } => self.on_data_response(status, data),
            ClipPdu::LockClipData { clip_data_id } => self.on_lock(clip_data_id),
            ClipPdu::UnlockClipData { clip_data_id } => self.on_unlock(clip_data_id),
            ClipPdu::FileContentsRequest(r) => self.on_file_request(r),
            ClipPdu::FileContentsResponse {
                status,
                stream_id,
                data,
            } => self.on_file_response(status, stream_id, data),
            ClipPdu::Opaque { .. } => Err(ClipError::Unexpected("unknown message type")),
        }
    }

    fn on_caps(&mut self, c: &ClipCaps) -> Result<Output, ClipError> {
        let ok = match self.role {
            Role::Client => self.state == State::AwaitMonitorReady && !self.got_caps,
            Role::Server => !self.got_caps && !self.saw_format_list,
        };
        if !ok {
            return Err(ClipError::Unexpected("Capabilities"));
        }
        self.got_caps = true;
        self.remote_flags = c.general_flags();
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![Event::PeerCapabilities {
                flags: self.remote_flags
            }],
        })
    }

    fn on_temp_dir(&mut self, dir: String) -> Result<Output, ClipError> {
        if self.role != Role::Server || self.got_temp_dir || self.saw_format_list {
            return Err(ClipError::Unexpected("Temporary Directory"));
        }
        self.got_temp_dir = true;
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![Event::TempDirectory(dir)],
        })
    }

    fn on_monitor_ready(&mut self) -> Result<Output, ClipError> {
        if self.role != Role::Client || self.state != State::AwaitMonitorReady {
            return Err(ClipError::Unexpected("Monitor Ready"));
        }
        let mut out = Output::default();
        // 3.2.5.1.3: do not claim a feature the server did not. Without server capabilities the
        // client sends none and both ends are at the defaults (0).
        if self.got_caps {
            self.local_flags = self.policy.general_flags & self.remote_flags;
            out.send
                .push(ClipPdu::Capabilities(caps_of(self.local_flags)));
        }
        if let Some(dir) = &self.policy.temp_dir {
            out.send.push(ClipPdu::TempDirectory(dir.clone()));
        }
        self.state = State::Active;
        let formats = self.policy.initial_formats.clone();
        out.send.push(self.send_format_list_inner(&formats));
        out.events.push(Event::Initialized);
        Ok(out)
    }

    fn send_format_list_inner(&mut self, formats: &[LongFormatName]) -> ClipPdu {
        self.local_formats = Some(formats.iter().map(|f| f.format_id).collect());
        self.local_names = formats
            .iter()
            .map(|f| (f.format_id, f.name.clone()))
            .collect();
        self.lists_pending += 1;
        self.list_failed = false;
        if self.long_names() {
            ClipPdu::FormatList(FormatList::Long(formats.to_vec()))
        } else {
            ClipPdu::FormatList(FormatList::Short {
                ascii: false,
                formats: formats
                    .iter()
                    .map(|f| ShortFormatName {
                        format_id: f.format_id,
                        name: short_name(&f.name),
                    })
                    .collect(),
            })
        }
    }

    fn on_format_list(&mut self, list: &FormatList) -> Output {
        let mut out = Output::default();
        let formats = remote_formats_of(list);
        self.saw_format_list = true;
        // 3.1.1.1: the map is cleared whenever a Format List is processed; a new clipboard also
        // drops the file sizes learned from the old one.
        self.remote_names.clear();
        self.file_sizes = None;
        self.learned_sizes.clear();
        let refuse = if formats.len() > self.policy.max_formats {
            Some("too many formats")
        } else if !self.policy.accept_remote_formats {
            Some("remote formats not accepted")
        } else {
            None
        };
        if let Some(why) = refuse {
            self.remote_formats = None;
            out.send
                .push(ClipPdu::FormatListResponse(ResponseStatus::Fail));
            out.events.push(Event::Refused(why));
            return out;
        }
        self.remote_formats = Some(formats.iter().map(|f| f.id).collect());
        self.remote_names = formats.iter().map(|f| (f.id, f.name.clone())).collect();
        out.send
            .push(ClipPdu::FormatListResponse(ResponseStatus::Ok));
        out.events.push(Event::RemoteFormats(formats));
        out
    }

    fn on_format_list_response(&mut self, status: ResponseStatus) -> Result<Output, ClipError> {
        if self.lists_pending == 0 {
            return Err(ClipError::Unsolicited("Format List Response"));
        }
        self.lists_pending -= 1;
        let accepted = status == ResponseStatus::Ok;
        // 3.1.5.2.4: after a failure every later request is answered with failure. Only the
        // answer to the newest list counts (this crate's reading of "the associated" list).
        if self.lists_pending == 0 {
            self.list_failed = !accepted;
        }
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![Event::FormatListAnswered { accepted }],
        })
    }

    fn fail_data() -> ClipPdu {
        ClipPdu::FormatDataResponse {
            status: ResponseStatus::Fail,
            data: Vec::new(),
        }
    }

    fn on_data_request(&mut self, format_id: u32) -> Result<Output, ClipError> {
        let Some(local) = &self.local_formats else {
            return Err(ClipError::Unexpected(
                "Format Data Request before our Format List",
            ));
        };
        if self.requests_in.len() >= self.policy.max_outstanding {
            return Err(ClipError::LimitExceeded("incoming Format Data Requests"));
        }
        let mut out = Output::default();
        let why = if self.list_failed {
            Some("our Format List was refused")
        } else if !self.policy.serve_local_clipboard {
            Some("serving disabled")
        } else if !local.contains(&format_id) {
            Some("format not in our list")
        } else {
            None
        };
        if let Some(why) = why {
            out.send.push(Self::fail_data());
            out.events.push(Event::Refused(why));
        } else {
            self.requests_in.push(format_id);
            out.events.push(Event::DataRequested { format_id });
        }
        Ok(out)
    }

    fn on_data_response(
        &mut self,
        status: ResponseStatus,
        data: Vec<u8>,
    ) -> Result<Output, ClipError> {
        if self.requests_out.is_empty() {
            return Err(ClipError::Unsolicited("Format Data Response"));
        }
        let (format_id, is_file_list) = self.requests_out.remove(0);
        let event = if status == ResponseStatus::Fail {
            Event::DataFailed { format_id }
        } else if data.len() > self.policy.max_format_data {
            return Err(ClipError::LimitExceeded("Format Data Response size"));
        } else if is_file_list {
            let list = FileList::decode(&data)?;
            Event::FileList(self.accept_file_list(&list))
        } else {
            Event::Data {
                format_id,
                data: Payload(data),
            }
        };
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![event],
        })
    }

    /// Whether file descriptions must not carry the source path: either end advertised
    /// `CB_FILECLIP_NO_FILE_PATHS` (2.2.2.1.1.1 says only that descriptions MUST NOT include it).
    fn no_file_paths(&self) -> bool {
        (self.local_flags | self.remote_flags) & CB_FILECLIP_NO_FILE_PATHS != 0
    }

    /// Remember the sizes of a File List and hand its entries up.
    fn accept_file_list(&mut self, list: &FileList) -> Vec<RemoteFile> {
        let strip = self.no_file_paths();
        self.file_sizes = Some(
            list.files
                .iter()
                .map(|f| (f.flags & FD_FILESIZE != 0).then_some(f.size))
                .collect(),
        );
        list.files
            .iter()
            .map(|f| RemoteFile {
                name: if strip {
                    strip_source_path(&f.name)
                } else {
                    f.name.clone()
                },
                size: (f.flags & FD_FILESIZE != 0).then_some(f.size),
                attributes: (f.flags & FD_ATTRIBUTES != 0).then_some(f.attributes),
            })
            .collect()
    }

    /// The size known for file `index` of the peer's clipboard, if any: from the File List when
    /// the descriptor marked it valid, else from an answered size request.
    fn known_size(&self, index: i32) -> Result<Option<u64>, ClipError> {
        if let Some(sizes) = &self.file_sizes {
            let Some(entry) = usize::try_from(index).ok().and_then(|i| sizes.get(i)) else {
                return Err(ClipError::NotAvailable("file index not in the File List"));
            };
            if entry.is_some() {
                return Ok(*entry);
            }
        }
        Ok(self
            .learned_sizes
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, s)| *s))
    }

    fn local_caps(&self) -> ClipCaps {
        caps_of(self.local_flags)
    }

    fn peer_caps(&self) -> ClipCaps {
        caps_of(self.remote_flags)
    }

    fn on_lock(&mut self, id: u32) -> Result<Output, ClipError> {
        if !self.local_caps().can_lock_clipdata() {
            return Err(ClipError::NotAllowed("Lock without CB_CAN_LOCK_CLIPDATA"));
        }
        if self.locks_held.contains(&id) {
            return Err(ClipError::Duplicate("Lock clipDataId"));
        }
        if self.locks_held.len() >= self.policy.max_locks {
            return Err(ClipError::LimitExceeded("held locks"));
        }
        self.locks_held.push(id);
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![Event::Locked { clip_data_id: id }],
        })
    }

    fn on_unlock(&mut self, id: u32) -> Result<Output, ClipError> {
        if !self.local_caps().can_lock_clipdata() {
            return Err(ClipError::NotAllowed("Unlock without CB_CAN_LOCK_CLIPDATA"));
        }
        let mut out = Output::default();
        // 3.1.5.3.4: an id with no stored data is ignored.
        if let Some(at) = self.locks_held.iter().position(|l| *l == id) {
            self.locks_held.remove(at);
            out.events.push(Event::Unlocked { clip_data_id: id });
        }
        Ok(out)
    }

    fn on_file_request(&mut self, req: FileContentsRequest) -> Result<Output, ClipError> {
        if !self.local_caps().allows(&ClipPdu::FileContentsRequest(req)) {
            return Err(ClipError::NotAllowed(
                "File Contents Request not negotiated",
            ));
        }
        if self.files_in.iter().any(|r| r.stream_id == req.stream_id) {
            return Err(ClipError::Duplicate("streamId"));
        }
        if self.files_in.len() >= self.policy.max_outstanding {
            return Err(ClipError::LimitExceeded("incoming File Contents Requests"));
        }
        let mut out = Output::default();
        let why = if self.list_failed {
            Some("our Format List was refused")
        } else if !self.policy.serve_local_clipboard {
            Some("serving disabled")
        } else if req
            .clip_data_id
            .is_some_and(|id| !self.locks_held.contains(&id))
        {
            Some("clipDataId not locked")
        } else {
            None
        };
        if let Some(why) = why {
            out.send.push(ClipPdu::FileContentsResponse {
                status: ResponseStatus::Fail,
                stream_id: req.stream_id,
                data: Vec::new(),
            });
            out.events.push(Event::Refused(why));
        } else {
            self.files_in.push(req);
            out.events.push(Event::FileContentsRequested(req));
        }
        Ok(out)
    }

    fn on_file_response(
        &mut self,
        status: ResponseStatus,
        stream_id: u32,
        data: Vec<u8>,
    ) -> Result<Output, ClipError> {
        let Some(at) = self.files_out.iter().position(|r| r.stream_id == stream_id) else {
            return Err(ClipError::Unsolicited("File Contents Response"));
        };
        let req = self.files_out.remove(at);
        let event = if status == ResponseStatus::Fail {
            Event::FileFailed { stream_id }
        } else {
            match req.op {
                FileContentsOp::Size => {
                    let size = crate::clip::file_size_from_response(&data)
                        .map_err(|_| ClipError::Invalid("file size response is not 8 octets"))?;
                    if req.clip_data_id.is_none() {
                        self.learned_sizes.retain(|(i, _)| *i != req.index);
                        self.learned_sizes.push((req.index, size));
                    }
                    Event::FileSize { stream_id, size }
                }
                FileContentsOp::Range { length, .. } => {
                    if data.len() > self.policy.max_file_data {
                        return Err(ClipError::LimitExceeded("File Contents Response size"));
                    }
                    if u32::try_from(data.len()).map_or(true, |n| n > length) {
                        return Err(ClipError::Invalid("more data than requested"));
                    }
                    Event::FileData {
                        stream_id,
                        data: Payload(data),
                    }
                }
            }
        };
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![event],
        })
    }

    fn require_active(&self) -> Result<(), ClipError> {
        if self.state == State::Active {
            Ok(())
        } else {
            Err(ClipError::Unexpected("sequence not complete"))
        }
    }

    /// The local clipboard changed (3.1.4.1): send a Format List of `formats`. Names go out long
    /// or short as negotiated.
    ///
    /// # Errors
    /// [`ClipError::Unexpected`] before the sequence is complete; [`ClipError::LimitExceeded`]
    /// over `max_formats` or `max_outstanding` unanswered lists.
    pub fn local_copy(&mut self, formats: &[LongFormatName]) -> Result<ClipPdu, ClipError> {
        self.require_active()?;
        if formats.len() > self.policy.max_formats {
            return Err(ClipError::LimitExceeded("format count"));
        }
        if self.lists_pending >= self.policy.max_outstanding {
            return Err(ClipError::LimitExceeded("unanswered Format Lists"));
        }
        Ok(self.send_format_list_inner(formats))
    }

    /// Ask for the data of `format_id` from the peer's last accepted Format List (3.1.5.4.1).
    ///
    /// # Errors
    /// [`ClipError::NotAvailable`] if the peer's list does not hold the id;
    /// [`ClipError::LimitExceeded`] over `max_outstanding`.
    pub fn request_data(&mut self, format_id: u32) -> Result<ClipPdu, ClipError> {
        self.require_active()?;
        if !self
            .remote_formats
            .as_ref()
            .is_some_and(|l| l.contains(&format_id))
        {
            return Err(ClipError::NotAvailable("format not in the peer's list"));
        }
        if self.requests_out.len() >= self.policy.max_outstanding {
            return Err(ClipError::LimitExceeded("outstanding Format Data Requests"));
        }
        let is_file_list = self.file_list_id() == Some(format_id);
        self.requests_out.push((format_id, is_file_list));
        Ok(ClipPdu::FormatDataRequest { format_id })
    }

    fn file_list_id(&self) -> Option<u32> {
        self.remote_names
            .iter()
            .find(|(_, n)| n == FILE_GROUP_DESCRIPTOR_W)
            .map(|(id, _)| *id)
    }

    /// The Clipboard Format ID Map (3.1.1.1, 3.1.5.4.1): the peer's id for the local format
    /// `local_id`. Metafile (3) and Palette (9) are fixed. A format this end named in its last
    /// Format List maps to the peer's format of the same name. An unnamed format maps to the same
    /// id (the predefined formats; the text read does not state this). `None` when the peer has no
    /// such format.
    #[must_use]
    pub fn remote_id_for(&self, local_id: u32) -> Option<u32> {
        if local_id == FORMAT_ID_METAFILE || local_id == FORMAT_ID_PALETTE {
            return Some(local_id);
        }
        let name = self
            .local_names
            .iter()
            .find(|(id, _)| *id == local_id)
            .map(|(_, n)| n.as_str())
            .filter(|n| !n.is_empty());
        match name {
            None => Some(local_id),
            Some(name) => self
                .remote_names
                .iter()
                .find(|(_, n)| n == name)
                .map(|(id, _)| *id),
        }
    }

    /// Ask for the data of this end's format `local_id`, mapped to the peer's id by
    /// [`remote_id_for`](Self::remote_id_for) (3.1.5.4.1).
    ///
    /// # Errors
    /// [`ClipError::NotAvailable`] if the peer has no such format; otherwise as
    /// [`request_data`](Self::request_data).
    pub fn request_mapped(&mut self, local_id: u32) -> Result<ClipPdu, ClipError> {
        let remote = self
            .remote_id_for(local_id)
            .ok_or(ClipError::NotAvailable("no peer format of that name"))?;
        self.request_data(remote)
    }

    /// Ask for the peer's File List: the format it named `FileGroupDescriptorW` (3.1.5.4.1). The
    /// answer arrives as [`Event::FileList`].
    ///
    /// # Errors
    /// [`ClipError::NotAvailable`] if the peer's list has no such format; otherwise as
    /// [`request_data`](Self::request_data).
    pub fn request_file_list(&mut self) -> Result<ClipPdu, ClipError> {
        let id = self
            .file_list_id()
            .ok_or(ClipError::NotAvailable("peer offered no file list"))?;
        self.request_data(id)
    }

    /// Answer the oldest [`Event::DataRequested`]. `None` answers with failure and no data
    /// (3.1.5.4.3). Responses carry no id, so they must go out in request order: `format_id`
    /// must be that of the oldest one.
    ///
    /// # Errors
    /// [`ClipError::Unsolicited`] with nothing pending; [`ClipError::NotAvailable`] if
    /// `format_id` is not the oldest; [`ClipError::LimitExceeded`] if `data` is over
    /// `max_format_data` (the request stays pending, so the caller can answer with `None`).
    pub fn respond_data(
        &mut self,
        format_id: u32,
        data: Option<Vec<u8>>,
    ) -> Result<ClipPdu, ClipError> {
        match self.requests_in.first() {
            None => return Err(ClipError::Unsolicited("no Format Data Request pending")),
            Some(f) if *f != format_id => {
                return Err(ClipError::NotAvailable("not the oldest pending request"));
            }
            Some(_) => {}
        }
        if data
            .as_ref()
            .is_some_and(|d| d.len() > self.policy.max_format_data)
        {
            return Err(ClipError::LimitExceeded("Format Data Response size"));
        }
        self.requests_in.remove(0);
        Ok(match data {
            Some(data) => ClipPdu::FormatDataResponse {
                status: ResponseStatus::Ok,
                data,
            },
            None => Self::fail_data(),
        })
    }

    /// Lock data on the peer's clipboard (3.1.5.3.1). Needs the peer's `CB_CAN_LOCK_CLIPDATA`
    /// and a remote Format List (the sender is the Local Clipboard Owner).
    ///
    /// # Errors
    /// [`ClipError::NotAllowed`], [`ClipError::NotAvailable`], [`ClipError::Duplicate`] for an id
    /// already locked, [`ClipError::LimitExceeded`] over `max_locks`.
    pub fn lock(&mut self, clip_data_id: u32) -> Result<ClipPdu, ClipError> {
        self.require_active()?;
        let pdu = ClipPdu::LockClipData { clip_data_id };
        if !self.peer_caps().allows(&pdu) {
            return Err(ClipError::NotAllowed("peer did not advertise locking"));
        }
        if self.remote_formats.is_none() {
            return Err(ClipError::NotAvailable("no remote Format List"));
        }
        if self.locks_sent.contains(&clip_data_id) {
            return Err(ClipError::Duplicate("clipDataId"));
        }
        if self.locks_sent.len() >= self.policy.max_locks {
            return Err(ClipError::LimitExceeded("locks"));
        }
        self.locks_sent.push(clip_data_id);
        Ok(pdu)
    }

    /// Unlock an id this end locked and has not unlocked (3.1.5.3.3).
    ///
    /// # Errors
    /// [`ClipError::NotAvailable`] for any other id.
    pub fn unlock(&mut self, clip_data_id: u32) -> Result<ClipPdu, ClipError> {
        self.require_active()?;
        let Some(at) = self.locks_sent.iter().position(|l| *l == clip_data_id) else {
            return Err(ClipError::NotAvailable("id was not locked"));
        };
        self.locks_sent.remove(at);
        Ok(ClipPdu::UnlockClipData { clip_data_id })
    }

    /// Ask the peer for a file's size or a range of it (3.1.5.4.5). The caller keeps to the
    /// spec's rule that a range lies within the known size. `req.clip_data_id`, if set, must be
    /// an id this end locked.
    ///
    /// # Errors
    /// [`ClipError::NotAllowed`] if the peer's capabilities do not allow it (stream flag, huge
    /// offsets); [`ClipError::NotAvailable`] without a remote list or for an unlocked id;
    /// [`ClipError::Duplicate`] for a `streamId` in use; [`ClipError::LimitExceeded`].
    pub fn request_file_contents(
        &mut self,
        req: FileContentsRequest,
    ) -> Result<ClipPdu, ClipError> {
        self.require_active()?;
        let pdu = ClipPdu::FileContentsRequest(req);
        if !self.peer_caps().allows(&pdu) {
            return Err(ClipError::NotAllowed(
                "peer did not advertise file streaming",
            ));
        }
        if self.remote_formats.is_none() {
            return Err(ClipError::NotAvailable("no remote Format List"));
        }
        if req
            .clip_data_id
            .is_some_and(|id| !self.locks_sent.contains(&id))
        {
            return Err(ClipError::NotAvailable("clipDataId was not locked"));
        }
        // 3.1.5.4.5: a range MUST be within the file size. A request tied to locked data refers
        // to the list as it was at lock time, which is not kept, so it is not checked; neither is
        // a file whose size is not known.
        if let FileContentsOp::Range { offset, length } = req.op {
            if req.clip_data_id.is_none() {
                if let Some(size) = self.known_size(req.index)? {
                    let end = offset.checked_add(u64::from(length));
                    if end.is_none_or(|e| e > size) {
                        return Err(ClipError::Invalid("range beyond the file size"));
                    }
                }
            }
        }
        if self.files_out.iter().any(|r| r.stream_id == req.stream_id) {
            return Err(ClipError::Duplicate("streamId"));
        }
        if self.files_out.len() >= self.policy.max_outstanding {
            return Err(ClipError::LimitExceeded(
                "outstanding File Contents Requests",
            ));
        }
        self.files_out.push(req);
        Ok(pdu)
    }

    fn take_file_request(&mut self, stream_id: u32) -> Result<FileContentsRequest, ClipError> {
        self.files_in
            .iter()
            .position(|r| r.stream_id == stream_id)
            .map(|at| self.files_in.remove(at))
            .ok_or(ClipError::Unsolicited(
                "no such File Contents Request pending",
            ))
    }

    /// Answer a pending [`Event::FileContentsRequested`] for a range with `data`, or with
    /// failure for `None` (3.1.5.4.7).
    ///
    /// # Errors
    /// [`ClipError::Unsolicited`] for an unknown `streamId`; [`ClipError::Invalid`] if the
    /// request was a size request or `data` is longer than requested;
    /// [`ClipError::LimitExceeded`] over `max_file_data`. The request stays pending on error.
    pub fn respond_file_contents(
        &mut self,
        stream_id: u32,
        data: Option<Vec<u8>>,
    ) -> Result<ClipPdu, ClipError> {
        let req = *self
            .files_in
            .iter()
            .find(|r| r.stream_id == stream_id)
            .ok_or(ClipError::Unsolicited(
                "no such File Contents Request pending",
            ))?;
        if let Some(d) = &data {
            let FileContentsOp::Range { length, .. } = req.op else {
                return Err(ClipError::Invalid("range data for a size request"));
            };
            if d.len() > self.policy.max_file_data {
                return Err(ClipError::LimitExceeded("File Contents Response size"));
            }
            if u32::try_from(d.len()).map_or(true, |n| n > length) {
                return Err(ClipError::Invalid("more data than requested"));
            }
        }
        self.take_file_request(stream_id)?;
        Ok(match data {
            Some(data) => ClipPdu::FileContentsResponse {
                status: ResponseStatus::Ok,
                stream_id,
                data,
            },
            None => ClipPdu::FileContentsResponse {
                status: ResponseStatus::Fail,
                stream_id,
                data: Vec::new(),
            },
        })
    }

    /// Answer a pending size request with `size` (a 64-bit little-endian value, 3.1.5.4.8).
    ///
    /// # Errors
    /// [`ClipError::Unsolicited`] for an unknown `streamId`; [`ClipError::Invalid`] if the
    /// request was a range request.
    pub fn respond_file_size(&mut self, stream_id: u32, size: u64) -> Result<ClipPdu, ClipError> {
        let req = self
            .files_in
            .iter()
            .find(|r| r.stream_id == stream_id)
            .ok_or(ClipError::Unsolicited(
                "no such File Contents Request pending",
            ))?;
        if req.op != FileContentsOp::Size {
            return Err(ClipError::Invalid("size for a range request"));
        }
        self.take_file_request(stream_id)?;
        Ok(ClipPdu::FileContentsResponse {
            status: ResponseStatus::Ok,
            stream_id,
            data: size.to_le_bytes().to_vec(),
        })
    }
}

/// Encode `pdu` and split it into static channel chunks of at most `max_chunk` octets of data
/// each (see [`channel::encode_chunks`]).
///
/// # Errors
/// Whatever [`ClipPdu::encode`] or [`channel::encode_chunks`] returns.
pub fn encode_for_channel(pdu: &ClipPdu, max_chunk: usize) -> Result<Vec<Vec<u8>>, Error> {
    channel::encode_chunks(&pdu.encode()?, max_chunk)
}
