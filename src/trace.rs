//! A sans-I/O evidence recorder for a lab run against a real server.
//!
//! Nothing in this crate has been tested against a real server. The owner will run a capture, and
//! a capture must not turn into a leak. [`Trace`] sits beside a [`Session`](crate::session::Session):
//! the driver tells it every octet that crossed the wire (after TLS decryption), every
//! [`Event`] and [`State`] the session produced, and a tick, and the trace keeps only a *redacted
//! structural summary* of all that. It owns no clock, no file and no socket; the caller moves
//! the numbers and writes the rendering wherever it likes (outside the repository).
//!
//! # What is kept
//!
//! * Per stream chunk, a framed summary: direction, length, the kind of PDU found by structural
//!   decoding (X.224, MCS, the security header flags, the share control and data types, the
//!   fast-path header), and a few numbers from non-secret fields (channel ids, the negotiated
//!   protocol, the encryption method and level, the number of channels).
//! * Per [`Event`] and [`State`], its name and a few numbers; the server capability sets as typed
//!   values; channel names and ids; error values (static strings only); the unsupported counters
//!   of a [`Screen`](crate::screen::Screen).
//! * Counters and a table of facts (`protocol.selected`, `encryption.method`, `cap.Bitmap.desktop_width`,
//!   ...) that survive the record bound, so two runs can be compared with [`compare`].
//!
//! # What is never kept
//!
//! No payload octet is ever stored. The octets a frame is classified from live in one bounded
//! buffer per direction ([`KEEP_MAX`] octets, 64 for most frames) that is overwritten when the
//! frame is complete. Beyond that:
//!
//! | Content | How it is handled |
//! |---|---|
//! | Pre-connection PDU (VM GUID) | [`Trace::record_preconnection`] takes a length only. If the caller feeds the octets anyway, the first octet is neither a TPKT nor a fast-path header, the stream is marked unframed and only lengths are kept |
//! | `CredSSP` and TLS handshake | while the session is in `State::AwaitSecurityUpgrade` every chunk is recorded as a length |
//! | Connection Request | the cookie and routing token are never read; their length is |
//! | Connect Initial, Connect Response | only whitelisted numbers (channel names and ids, encryption method and level, the lengths of the server random and certificate); the random and the certificate are decoded transiently, overwritten and dropped |
//! | Security Exchange, Client Info, licensing | classified from the plaintext security header flags, length only |
//! | Anything with `SEC_ENCRYPT`, and every PDU once Standard RDP Security is in force | length only; share PDU types are not read |
//! | Static and dynamic channel data, redirection, bitmaps | length only (events: counts and lengths) |
//!
//! The optional raw mode ([`TraceConfig::with_raw_headers`], lab only) stores the leading octets of
//! each frame's *framing header* (TPKT, X.224, the MCS Send Data header, or the fast-path length),
//! at most [`MAX_RAW_HEADER`] of them and never an octet past that header. After TLS or Standard
//! RDP Security begins only the TPKT or fast-path header qualifies.
//!
//! # Bounds
//!
//! At most [`TraceConfig::max_records`] entries are retained; older ones are dropped and counted.
//! A hostile stream costs at most two [`KEEP_MAX`] buffers, and the table of facts and counters
//! has fixed limits. No call panics.
//!
//! The limits of the redaction, what a determined caller can still leak, and the lab procedure
//! are in `docs/notes/trace.md`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::Error;
use crate::caps::CapabilitySet;
use crate::fastpath;
use crate::gcc::{
    ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, SC_MCS_MSGCHANNEL, ServerBlock,
};
use crate::info::{
    SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_ENCRYPT, SEC_EXCHANGE_PKT, SEC_HEARTBEAT,
    SEC_INFO_PKT, SEC_LICENSE_PKT, SEC_REDIRECTION_PKT, SEC_TRANSPORT_REQ, SEC_TRANSPORT_RSP,
};
use crate::mcs::{ConnectInitial, ConnectResponse};
use crate::screen::{Capture, Unsupported};
use crate::session::{Event, McsPdu, State};
use crate::share::{
    PDUTYPE_CONFIRMACTIVEPDU, PDUTYPE_DATAPDU, PDUTYPE_DEACTIVATEALLPDU, PDUTYPE_DEMANDACTIVEPDU,
    PDUTYPE_SERVER_REDIR_PKT, PDUTYPE2_CONTROL, PDUTYPE2_FONTLIST, PDUTYPE2_FONTMAP,
    PDUTYPE2_INPUT, PDUTYPE2_SYNCHRONIZE, TS_PROTOCOL_VERSION,
};
use crate::update::{
    PDUTYPE2_ARC_STATUS, PDUTYPE2_FRAME_ACKNOWLEDGE, PDUTYPE2_MONITOR_LAYOUT, PDUTYPE2_PLAY_SOUND,
    PDUTYPE2_POINTER, PDUTYPE2_REFRESH_RECT, PDUTYPE2_SAVE_SESSION_INFO, PDUTYPE2_SET_ERROR_INFO,
    PDUTYPE2_SET_KEYBOARD_IME_STATUS, PDUTYPE2_SET_KEYBOARD_INDICATORS, PDUTYPE2_SUPPRESS_OUTPUT,
    PDUTYPE2_UPDATE,
};
use crate::x224::{ConnectionConfirm, ConnectionRequest, NegData};

/// Entries retained by default.
pub const DEFAULT_MAX_RECORDS: usize = 4096;
/// Smallest `max_records` accepted (smaller values are raised to it).
pub const MIN_MAX_RECORDS: usize = 16;
/// Largest `max_records` accepted (larger values are lowered to it).
pub const MAX_MAX_RECORDS: usize = 65_536;
/// Most leading octets per frame the raw mode stores.
pub const MAX_RAW_HEADER: usize = 16;
/// Octets of one frame the trace keeps while it classifies it, per direction. A frame larger than
/// this is classified from its first `KEEP_MAX` octets; its length is exact.
pub const KEEP_MAX: usize = 8192;
/// Entries of the fact table. Further new facts are counted in [`Checkpoint::table_overflow`].
pub const MAX_FACTS: usize = 2048;
/// Entries of the counter table.
pub const MAX_COUNTS: usize = 1024;
/// Capability sets recorded per Demand Active.
pub const MAX_CAPABILITY_SETS: usize = 64;
/// Channels recorded per Connect Initial or Connect Response.
pub const MAX_CHANNELS: usize = 32;
/// Fields per entry.
const MAX_FIELDS: usize = 64;
/// Characters of a text value.
const MAX_TEXT: usize = 96;
/// Octets kept of a frame that is neither a connection PDU nor a plaintext fast-path update.
const PREFIX_KEEP: usize = 64;
/// Tokens compared per sequence by [`compare`].
const MAX_COMPARE_TOKENS: usize = 1024;
/// Entries of an unsupported list recorded per call.
const MAX_UNSUPPORTED: usize = 64;
/// Octets before the TPKT body: the 4-octet TPKT header.
const TPKT_LEN: usize = 4;
/// TPKT plus the 3-octet X.224 Data TPDU header.
const DATA_HDR: usize = 7;
/// TPKT plus the fixed part of a Connection Request or Confirm.
const CONNECTION_HDR: usize = 11;
/// Connection Request TPDU code (x224.rs; checked against the encoder by a test).
const X224_CR: u8 = 0xE0;
/// Connection Confirm TPDU code.
const X224_CC: u8 = 0xD0;
/// Data TPDU code.
const X224_DT: u8 = 0xF0;
/// Where `MCS` user ids start (T.125 `UserId` offset, see `gcc.rs`).
const USER_ID_BASE: u16 = 1001;

/// Which way a chunk of the byte stream went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    /// From the server to the client.
    Rx,
    /// From the client to the server.
    Tx,
}

/// What an [`Entry`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A frame received from the server.
    Rx,
    /// A frame sent to the server.
    Tx,
    /// A session [`Event`].
    Event,
    /// A session [`State`].
    State,
    /// Anything else: a pre-connection note, an error, a capture summary.
    Note,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::Rx => "rx",
            Self::Tx => "tx",
            Self::Event => "event",
            Self::State => "state",
            Self::Note => "note",
        }
    }
}

/// A value of an entry field. Never raw wire octets: numbers, static names and short sanitised
/// text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    /// A count or a size, rendered in decimal.
    Num(u64),
    /// A flag word or an identifier, rendered in hexadecimal.
    Hex(u64),
    /// A static name.
    Str(&'static str),
    /// Short text built by the trace from a whitelisted field (a channel name, a hex string of a
    /// capability bitmap, an error message). Printable ASCII, at most 96 characters.
    Text(String),
}

impl Val {
    fn num(v: impl Into<u64>) -> Self {
        Self::Num(v.into())
    }

    fn hex(v: impl Into<u64>) -> Self {
        Self::Hex(v.into())
    }

    fn size(v: usize) -> Self {
        Self::Num(big(v))
    }

    fn text(s: &str, strict: bool) -> Self {
        Self::Text(sanitize(s, strict))
    }

    fn plain(&self) -> String {
        match self {
            Self::Num(n) => n.to_string(),
            Self::Hex(n) => format!("0x{n:x}"),
            Self::Str(s) => (*s).to_string(),
            Self::Text(s) => s.clone(),
        }
    }
}

fn big(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Printable ASCII only; `strict` also limits it to `[A-Za-z0-9_.-]` (channel names).
fn sanitize(s: &str, strict: bool) -> String {
    s.chars()
        .take(MAX_TEXT)
        .map(|c| {
            let ok = if strict {
                c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
            } else {
                c == ' ' || c.is_ascii_graphic()
            };
            if ok { c } else { '?' }
        })
        .collect()
}

/// A channel name from its 8 octets, NUL-terminated, sanitised.
fn channel_name(name: [u8; 8]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    name[..end]
        .iter()
        .map(|b| {
            let c = char::from(*b);
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// One recorded item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Position in the whole run, starting at zero; it does not restart when old entries drop.
    pub seq: u64,
    /// The caller's tick when this was recorded, if it ever gave one.
    pub tick: Option<u64>,
    /// Ticks since the previous entry (both must have had a tick).
    pub delta: Option<u64>,
    /// What this entry is about.
    pub class: Class,
    /// The structural kind, for example `mcs.send_data.io`, `sec.client_info`, `event.Active`.
    pub kind: String,
    /// Octets of the frame or payload this entry stands for, if it stands for one.
    pub len: Option<usize>,
    /// Numbers and names extracted from non-secret fields.
    pub fields: Vec<(&'static str, Val)>,
    /// Leading framing-header octets, only in raw mode (lab only), at most [`MAX_RAW_HEADER`].
    pub raw: Vec<u8>,
}

/// How a [`Trace`] is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceConfig {
    max_records: usize,
    raw_header_octets: usize,
}

impl TraceConfig {
    /// The defaults: [`DEFAULT_MAX_RECORDS`] entries, no raw octets.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_records: DEFAULT_MAX_RECORDS,
            raw_header_octets: 0,
        }
    }

    /// Retain at most `n` entries, clamped to [`MIN_MAX_RECORDS`]..=[`MAX_MAX_RECORDS`].
    #[must_use]
    pub const fn with_max_records(mut self, n: usize) -> Self {
        self.max_records = if n < MIN_MAX_RECORDS {
            MIN_MAX_RECORDS
        } else if n > MAX_MAX_RECORDS {
            MAX_MAX_RECORDS
        } else {
            n
        };
        self
    }

    /// Lab only: store up to `n` (at most [`MAX_RAW_HEADER`]) leading framing-header octets per
    /// frame. Never an octet past the header, never from a handshake, an unframed chunk or a
    /// pre-connection PDU, and after TLS or Standard RDP Security only the TPKT or fast-path
    /// header.
    #[must_use]
    pub const fn with_raw_headers(mut self, n: usize) -> Self {
        self.raw_header_octets = if n > MAX_RAW_HEADER {
            MAX_RAW_HEADER
        } else {
            n
        };
        self
    }

    /// The entry bound.
    #[must_use]
    pub const fn max_records(&self) -> usize {
        self.max_records
    }

    /// The raw header octet bound (0 is off).
    #[must_use]
    pub const fn raw_header_octets(&self) -> usize {
        self.raw_header_octets
    }
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-direction stream framing state.
#[derive(Default)]
struct Framer {
    buf: Vec<u8>,
    seen: usize,
    total: usize,
    keep: usize,
    lost: bool,
    seen_tpkt: bool,
}

impl Framer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(KEEP_MAX),
            keep: KEEP_MAX,
            ..Self::default()
        }
    }

    /// Overwrite and forget the frame in progress.
    fn wipe(&mut self) {
        self.buf.fill(0);
        core::hint::black_box(&self.buf);
        self.buf.clear();
        self.seen = 0;
        self.total = 0;
        self.keep = KEEP_MAX;
    }
}

enum Header {
    Need,
    Total(usize),
    Bad,
}

fn header_total(buf: &[u8], seen_tpkt: bool) -> Header {
    let Some(first) = buf.first().copied() else {
        return Header::Need;
    };
    if first == 3 {
        match crate::x224::decode_tpkt_header(buf) {
            Ok(n) => Header::Total(n),
            Err(Error::Truncated) => Header::Need,
            Err(_) => Header::Bad,
        }
    } else if first.trailing_zeros() >= 2 && seen_tpkt {
        match fastpath::pdu_length(buf) {
            Ok(n) => Header::Total(n),
            Err(Error::Truncated) => Header::Need,
            Err(_) => Header::Bad,
        }
    } else {
        Header::Bad
    }
}

/// A classified frame.
struct Parsed {
    kind: String,
    fields: Vec<(&'static str, Val)>,
    /// Octets from the start of the frame that are framing, not payload.
    hdr: usize,
}

impl Parsed {
    fn new(kind: &str, hdr: usize) -> Self {
        Self {
            kind: kind.to_string(),
            fields: Vec::new(),
            hdr,
        }
    }

    fn with(mut self, key: &'static str, v: Val) -> Self {
        self.fields.push((key, v));
        self
    }

    fn failed(mut self, e: Error) -> Self {
        self.fields
            .push(("decode_error", Val::text(&e.to_string(), false)));
        self
    }
}

/// What the stream and the session have told the trace about the security in force.
#[derive(Debug, Clone, Copy, Default)]
struct Mode {
    /// `State::AwaitSecurityUpgrade`: the bytes are the TLS and `CredSSP` handshake.
    handshake: bool,
    /// The server selected TLS or `CredSSP`.
    tls: bool,
    /// Standard RDP Security is in force or negotiated.
    standard: bool,
}

impl Mode {
    fn protected(self) -> bool {
        self.tls || self.standard
    }
}

/// The recorder. See the module documentation.
pub struct Trace {
    cfg: TraceConfig,
    entries: VecDeque<Entry>,
    dropped: u64,
    next_seq: u64,
    tick: Option<u64>,
    prev_tick: Option<u64>,
    tick_regressions: u64,
    framers: [Framer; 2],
    mode: Mode,
    facts: BTreeMap<String, String>,
    counts: BTreeMap<String, u64>,
    table_overflow: u64,
    frames: [u64; 2],
    octets: [u64; 2],
    unframed_octets: u64,
    events: u64,
    states: u64,
    errors: u64,
    final_state: Option<String>,
    io_channel: Option<u16>,
    msg_channel: Option<u16>,
    static_channels: BTreeMap<u16, String>,
}

impl fmt::Debug for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trace")
            .field("entries", &self.entries.len())
            .field("dropped", &self.dropped)
            .field("facts", &self.facts.len())
            .finish_non_exhaustive()
    }
}

impl Default for Trace {
    fn default() -> Self {
        Self::new()
    }
}

/// The identifier a `Debug` value starts with, without formatting the rest (the formatting is
/// aborted at the first character that is not part of the name, so a megabyte payload inside the
/// value is never walked).
fn variant_name<T: fmt::Debug + ?Sized>(v: &T) -> String {
    struct Sink(String);
    impl Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for c in s.chars() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    if self.0.len() < 48 {
                        self.0.push(c);
                    }
                } else {
                    return Err(fmt::Error);
                }
            }
            Ok(())
        }
    }
    let mut sink = Sink(String::new());
    let _ = write!(sink, "{v:?}");
    sink.0
}

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    let s = buf.get(at..at + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn le16(buf: &[u8], at: usize) -> Option<u16> {
    let s = buf.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl Trace {
    /// A trace with the default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(TraceConfig::new())
    }

    /// A trace with `cfg`.
    #[must_use]
    pub fn with_config(cfg: TraceConfig) -> Self {
        Self {
            cfg,
            entries: VecDeque::new(),
            dropped: 0,
            next_seq: 0,
            tick: None,
            prev_tick: None,
            tick_regressions: 0,
            framers: [Framer::new(), Framer::new()],
            mode: Mode::default(),
            facts: BTreeMap::new(),
            counts: BTreeMap::new(),
            table_overflow: 0,
            frames: [0; 2],
            octets: [0; 2],
            unframed_octets: 0,
            events: 0,
            states: 0,
            errors: 0,
            final_state: None,
            io_channel: None,
            msg_channel: None,
            static_channels: BTreeMap::new(),
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> TraceConfig {
        self.cfg
    }

    /// Set the caller's monotonic tick (any unit; milliseconds are usual). Entries recorded from
    /// now on carry it. A tick below the previous one is ignored and counted. The trace never
    /// reads a clock: without this call no entry has a tick and the renderings have no times.
    pub fn set_tick(&mut self, tick: u64) {
        match self.tick {
            Some(prev) if tick < prev => {
                self.tick_regressions = self.tick_regressions.saturating_add(1);
            }
            _ => self.tick = Some(tick),
        }
    }

    /// Entries retained, oldest first.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.entries.iter()
    }

    /// Entries dropped because of the bound.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The fact table: `key` to `value`, in key order.
    #[must_use]
    pub fn facts(&self) -> &BTreeMap<String, String> {
        &self.facts
    }

    /// Octets of frames currently held mid-classification (zero between complete frames).
    #[must_use]
    pub fn pending_octets(&self) -> usize {
        self.framers.iter().map(|f| f.buf.len()).sum()
    }

    /// Every octet of the wire the trace retains: the raw header store, concatenated. Empty
    /// unless raw mode is on. For tests and audits.
    #[must_use]
    pub fn stored_octets(&self) -> Vec<u8> {
        self.entries
            .iter()
            .flat_map(|e| e.raw.iter().copied())
            .collect()
    }

    // ------------------------------------------------------------------------------------
    // Recording
    // ------------------------------------------------------------------------------------

    /// Record octets received from the server (after TLS decryption), in any split.
    pub fn record_rx(&mut self, bytes: &[u8]) {
        self.feed_stream(Direction::Rx, bytes);
    }

    /// Record octets the client sent (before TLS encryption), in any split. Typically one
    /// `poll_transmit` item per call.
    pub fn record_tx(&mut self, bytes: &[u8]) {
        self.feed_stream(Direction::Tx, bytes);
    }

    /// Record that a pre-connection PDU of `len` octets was sent. Give the length only; its
    /// content (the VM GUID) is never needed and must not be passed to the trace.
    pub fn record_preconnection(&mut self, len: usize) {
        self.counted(Class::Tx, "preconnection");
        self.octets[1] = self.octets[1].saturating_add(big(len));
        self.push(
            Class::Tx,
            "preconnection".to_string(),
            Some(len),
            Vec::new(),
            Vec::new(),
        );
    }

    /// Record a session [`State`]. The state also steers the redaction: while the session waits
    /// in `AwaitSecurityUpgrade` the stream is the TLS and `CredSSP` handshake and only lengths
    /// are kept.
    pub fn record_state(&mut self, state: State) {
        let name = variant_name(&state);
        let upgrading = state == State::AwaitSecurityUpgrade;
        if upgrading != self.mode.handshake {
            for f in &mut self.framers {
                f.wipe();
                f.lost = false;
            }
            self.mode.handshake = upgrading;
        }
        self.states = self.states.saturating_add(1);
        self.fact("state.final".to_string(), name.clone());
        self.final_state = Some(name.clone());
        self.counted(Class::State, &name);
        self.push(Class::State, name, None, Vec::new(), Vec::new());
    }

    /// Record an error. [`Error`] holds static strings only, so the message cannot carry
    /// session data.
    pub fn record_error(&mut self, error: &Error) {
        self.errors = self.errors.saturating_add(1);
        let kind = variant_name(error);
        let message = error.to_string();
        self.fact("error.last".to_string(), format!("{kind}: {message}"));
        self.counted(Class::Note, "error");
        self.push(
            Class::Note,
            "error".to_string(),
            None,
            vec![
                ("kind", Val::Text(kind)),
                ("message", Val::text(&message, false)),
            ],
            Vec::new(),
        );
    }

    /// Record the unsupported counters of a [`Screen`](crate::screen::Screen)
    /// (`Screen::unsupported`), one entry and one fact per kind.
    pub fn record_unsupported(&mut self, counters: &[(Unsupported, u64)]) {
        for (kind, n) in counters.iter().take(MAX_UNSUPPORTED) {
            let name = variant_name(kind);
            self.fact(format!("unsupported.{name}"), n.to_string());
            self.counted(Class::Note, "unsupported");
            self.push(
                Class::Note,
                format!("unsupported.{name}"),
                None,
                vec![
                    ("count", Val::Num(*n)),
                    (
                        "unrendered_order",
                        Val::Num(u64::from(kind.is_unrendered_order())),
                    ),
                ],
                Vec::new(),
            );
        }
    }

    /// Record the completeness of a [`Capture`]: its unsupported counters and the unrendered
    /// order count. The pixels are not read.
    pub fn record_capture(&mut self, capture: &Capture) {
        self.record_unsupported(&capture.unsupported);
        self.fact(
            "capture.unrendered_orders".to_string(),
            capture.unrendered_orders.to_string(),
        );
        self.fact(
            "capture.complete".to_string(),
            capture.is_complete().to_string(),
        );
        self.counted(Class::Note, "capture");
        self.push(
            Class::Note,
            "capture".to_string(),
            None,
            vec![
                ("unrendered_orders", Val::Num(capture.unrendered_orders)),
                ("complete", Val::Num(u64::from(capture.is_complete()))),
            ],
            Vec::new(),
        );
    }

    /// Record a session [`Event`]: its name and numbers only. Payloads (channel data, bitmaps,
    /// licensing and redirection bodies) contribute their length.
    pub fn record_event(&mut self, event: &Event) {
        self.events = self.events.saturating_add(1);
        let name = variant_name(event);
        let kind = format!("event.{name}");
        let mut fields: Vec<(&'static str, Val)> = Vec::new();
        match event {
            Event::ConnectionConfirmed { selected_protocol } => {
                self.fact(
                    "protocol.selected".to_string(),
                    Val::Hex(u64::from(*selected_protocol)).plain(),
                );
                self.mode.tls |= *selected_protocol != 0;
                fields.push(("selected_protocol", Val::hex(*selected_protocol)));
            }
            Event::BasicSettingsExchanged {
                io_channel_id,
                static_channel_ids,
            } => {
                self.io_channel = Some(*io_channel_id);
                self.fact("channel.io".to_string(), io_channel_id.to_string());
                self.note_static_channels(static_channel_ids);
                fields.push(("io_channel", Val::num(*io_channel_id)));
                fields.push(("static_channels", Val::size(static_channel_ids.len())));
            }
            Event::UserAttached { user_id } => {
                self.fact("channel.user".to_string(), user_id.to_string());
                fields.push(("user_id", Val::num(*user_id)));
            }
            Event::ChannelJoined { channel_id } => fields.push(("channel", Val::num(*channel_id))),
            Event::EncryptionEstablished { method, level } => {
                self.mode.standard = true;
                self.fact("encryption.method".to_string(), variant_name(method));
                self.fact("encryption.level".to_string(), level.to_string());
                fields.push(("method", Val::Text(variant_name(method))));
                fields.push(("level", Val::num(*level)));
            }
            Event::License(p) => {
                fields.push(("msg_type", Val::num(p.msg_type)));
                fields.push(("body_len", Val::size(p.body.len())));
            }
            Event::GlobalChannelData(d) | Event::Bitmap(d) | Event::Palette(d) => {
                fields.push(("len", Val::size(d.len())));
            }
            Event::ChannelData { channel_id, data } => {
                fields.push(("channel", Val::num(*channel_id)));
                fields.push(("len", Val::size(data.len())));
            }
            Event::Dvc(pdu) => fields.push(("pdu", Val::Text(variant_name(pdu)))),
            Event::DvcMessage { channel_id, data } => {
                fields.push(("dvc_channel", Val::num(*channel_id)));
                fields.push(("len", Val::size(data.len())));
            }
            Event::DemandActive { share_id } => fields.push(("share_id", Val::hex(*share_id))),
            Event::ServerCapabilities {
                capabilities,
                session_id,
            } => {
                fields.push(("sets", Val::size(capabilities.len())));
                fields.push(("session_id", Val::hex(*session_id)));
                self.note_capabilities(capabilities);
            }
            Event::Share(pdu) => fields.push(("pdu", Val::Text(variant_name(pdu)))),
            Event::Orders(v) => fields.push(("count", Val::size(v.len()))),
            Event::SurfaceCommands(v) => fields.push(("count", Val::size(v.len()))),
            Event::Pointer(p) => fields.push(("update", Val::Text(variant_name(p)))),
            Event::ErrorInfo(e) => {
                fields.push(("code", Val::hex(e.0)));
                if let Some(n) = e.name() {
                    fields.push(("name", Val::Str(n)));
                }
                self.fact("error_info.last".to_string(), format!("0x{:x}", e.0));
            }
            _ => {}
        }
        self.counted(Class::Event, &kind);
        self.push(Class::Event, kind, None, fields, Vec::new());
    }

    fn note_static_channels(&mut self, ids: &[u16]) {
        for (i, id) in ids.iter().take(MAX_CHANNELS).enumerate() {
            self.fact(format!("channel.static.{i}"), id.to_string());
            let name = self
                .fact_text(&format!("channel.req.{i}"))
                .map(|s| sanitize(&s, true));
            if let Some(n) = name {
                self.static_channels.insert(*id, n.clone());
                self.fact(format!("channel.name.{id}"), n);
            } else {
                self.static_channels.insert(*id, String::new());
            }
        }
    }

    fn fact_text(&self, key: &str) -> Option<String> {
        self.facts.get(key).cloned()
    }

    fn note_capabilities(&mut self, sets: &[CapabilitySet]) {
        for set in sets.iter().take(MAX_CAPABILITY_SETS) {
            let name = match set {
                CapabilitySet::Unknown { cap_type, .. } => format!("type_{cap_type}"),
                other => variant_name(other),
            };
            let mut encoded = Vec::new();
            let size = match set.encode(&mut encoded) {
                Ok(()) => encoded.len(),
                Err(_) => 0,
            };
            let values = capability_values(set);
            for (k, v) in &values {
                self.fact(format!("cap.{name}.{k}"), v.plain());
            }
            self.fact(format!("cap.{name}.size"), size.to_string());
            let mut fields = vec![("type", Val::hex(set.cap_type()))];
            fields.extend(values);
            let kind = format!("cap.{name}");
            self.counted(Class::Event, &kind);
            self.push(Class::Event, kind, Some(size), fields, Vec::new());
        }
        if sets.len() > MAX_CAPABILITY_SETS {
            self.fact(
                "cap.omitted".to_string(),
                (sets.len() - MAX_CAPABILITY_SETS).to_string(),
            );
        }
    }

    // ------------------------------------------------------------------------------------
    // Tables
    // ------------------------------------------------------------------------------------

    fn fact(&mut self, key: String, value: String) {
        if self.facts.len() >= MAX_FACTS && !self.facts.contains_key(&key) {
            self.table_overflow = self.table_overflow.saturating_add(1);
            return;
        }
        self.facts.insert(key, value);
    }

    fn counted(&mut self, class: Class, kind: &str) {
        let key = format!("{}.{kind}", class.name());
        if self.counts.len() >= MAX_COUNTS && !self.counts.contains_key(&key) {
            self.table_overflow = self.table_overflow.saturating_add(1);
            return;
        }
        let slot = self.counts.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
    }

    fn push(
        &mut self,
        class: Class,
        kind: String,
        len: Option<usize>,
        mut fields: Vec<(&'static str, Val)>,
        raw: Vec<u8>,
    ) {
        fields.truncate(MAX_FIELDS);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let delta = match (self.tick, self.prev_tick) {
            (Some(now), Some(prev)) => Some(now.saturating_sub(prev)),
            _ => None,
        };
        self.prev_tick = self.tick;
        if self.entries.len() >= self.cfg.max_records {
            self.entries.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.entries.push_back(Entry {
            seq,
            tick: self.tick,
            delta,
            class,
            kind,
            len,
            fields,
            raw,
        });
    }

    // ------------------------------------------------------------------------------------
    // Stream framing
    // ------------------------------------------------------------------------------------

    fn feed_stream(&mut self, dir: Direction, bytes: &[u8]) {
        let (idx, class) = match dir {
            Direction::Rx => (0, Class::Rx),
            Direction::Tx => (1, Class::Tx),
        };
        if bytes.is_empty() {
            return;
        }
        self.octets[idx] = self.octets[idx].saturating_add(big(bytes.len()));
        if self.mode.handshake {
            self.counted(class, "handshake");
            self.push(
                class,
                "handshake".to_string(),
                Some(bytes.len()),
                Vec::new(),
                Vec::new(),
            );
            return;
        }
        let mut f = core::mem::take(&mut self.framers[idx]);
        let mut rest = bytes;
        while !rest.is_empty() {
            if f.lost {
                self.unframed(class, rest.len());
                break;
            }
            if f.total == 0 {
                f.buf.push(rest[0]);
                rest = &rest[1..];
                f.seen += 1;
                match header_total(&f.buf, f.seen_tpkt) {
                    Header::Need => continue,
                    Header::Total(t) => {
                        f.total = t;
                        f.keep = KEEP_MAX;
                    }
                    Header::Bad => {
                        let n = f.seen + rest.len();
                        f.wipe();
                        f.lost = true;
                        self.unframed(class, n);
                        break;
                    }
                }
            }
            let want = f.total - f.seen;
            let n = want.min(rest.len());
            let take = n.min(f.keep.saturating_sub(f.buf.len()));
            f.buf.extend_from_slice(&rest[..take]);
            f.seen += n;
            rest = &rest[n..];
            if f.keep > PREFIX_KEEP && f.buf.len() >= 9 && !keeps_whole_frame(&f.buf) {
                f.keep = PREFIX_KEEP;
                if f.buf.len() > PREFIX_KEEP {
                    f.buf[PREFIX_KEEP..].fill(0);
                    f.buf.truncate(PREFIX_KEEP);
                }
            }
            if f.seen == f.total {
                self.frames[idx] = self.frames[idx].saturating_add(1);
                self.complete(dir, &f);
                f.seen_tpkt |= f.buf.first() == Some(&3);
                f.wipe();
            }
        }
        self.framers[idx] = f;
    }

    fn unframed(&mut self, class: Class, n: usize) {
        self.unframed_octets = self.unframed_octets.saturating_add(big(n));
        self.counted(class, "unframed");
        self.push(
            class,
            "unframed".to_string(),
            Some(n),
            Vec::new(),
            Vec::new(),
        );
    }

    fn complete(&mut self, dir: Direction, f: &Framer) {
        let class = match dir {
            Direction::Rx => Class::Rx,
            Direction::Tx => Class::Tx,
        };
        let parsed = if f.buf.first() == Some(&3) {
            self.classify_tpkt(&f.buf, f.total)
        } else {
            self.classify_fastpath(dir, &f.buf)
        };
        let Parsed { kind, fields, hdr } = parsed;
        let hdr = if self.mode.protected() {
            hdr.min(if f.buf.first() == Some(&3) {
                TPKT_LEN
            } else {
                3
            })
        } else {
            hdr
        };
        let take = self.cfg.raw_header_octets.min(hdr).min(f.buf.len());
        let raw = f.buf[..take].to_vec();
        self.counted(class, &kind);
        self.push(class, kind, Some(f.total), fields, raw);
    }

    fn classify_fastpath(&mut self, dir: Direction, buf: &[u8]) -> Parsed {
        let first = buf.first().copied().unwrap_or(0);
        let hdr = if buf.get(1).is_some_and(|b| b & 0x80 != 0) {
            3
        } else {
            2
        };
        let flags = first >> 6;
        let encrypted = flags & fastpath::FASTPATH_ENCRYPTED != 0;
        let mut p = match dir {
            Direction::Tx => {
                Parsed::new("fastpath.input", hdr).with("events", Val::num((first >> 2) & 0xF))
            }
            Direction::Rx => Parsed::new("fastpath.output", hdr),
        };
        p.fields.push(("flags", Val::hex(flags)));
        if encrypted {
            p.fields.push(("encrypted", Val::Num(1)));
            return p;
        }
        if dir == Direction::Rx && !self.mode.standard {
            // Plaintext updates: count the update codes in the kept prefix.
            let mut at = hdr;
            let mut n = 0u64;
            while at < buf.len() {
                if let Ok((u, used)) = fastpath::parse_update(&buf[at..]) {
                    self.bump_update(&variant_name(&u.code));
                    n += 1;
                    at += used;
                } else {
                    // A cut or compressed update: count its header only.
                    if let Ok(code) = fastpath::UpdateCode::from_value(buf[at] & 0xF) {
                        self.bump_update(&variant_name(&code));
                        n += 1;
                    }
                    break;
                }
            }
            p.fields.push(("updates", Val::Num(n)));
        }
        p
    }

    fn bump_update(&mut self, name: &str) {
        let key = format!("update.fastpath.{name}");
        if self.counts.len() >= MAX_COUNTS && !self.counts.contains_key(&key) {
            self.table_overflow = self.table_overflow.saturating_add(1);
            return;
        }
        let slot = self.counts.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
    }

    fn classify_tpkt(&mut self, buf: &[u8], total: usize) -> Parsed {
        let truncated = buf.len() < total;
        match buf.get(5).map(|c| c & 0xF0) {
            Some(X224_CR) => self.classify_cr(buf, truncated),
            Some(X224_CC) => self.classify_cc(buf, truncated),
            Some(X224_DT) if buf.get(4) == Some(&2) && buf.get(6) == Some(&0x80) => {
                self.classify_mcs(buf, total, truncated)
            }
            Some(code) => Parsed::new("x224.other", TPKT_LEN).with("code", Val::hex(code)),
            None => Parsed::new("tpkt.short", TPKT_LEN),
        }
    }

    fn classify_cr(&mut self, buf: &[u8], truncated: bool) -> Parsed {
        let p = Parsed::new("x224.connection_request", CONNECTION_HDR);
        if truncated {
            return p.failed(Error::TooLong("frame beyond the kept prefix"));
        }
        match ConnectionRequest::decode(buf) {
            Ok(cr) => {
                let mut p = p.with("routing_len", Val::size(cr.routing.len()));
                if let Some(n) = cr.neg_req {
                    p = p
                        .with("neg_flags", Val::hex(n.flags))
                        .with("requested_protocols", Val::hex(n.requested_protocols));
                    self.fact(
                        "protocol.requested".to_string(),
                        format!("0x{:x}", n.requested_protocols),
                    );
                }
                p.with(
                    "correlation_id",
                    Val::Num(u64::from(cr.correlation_id.is_some())),
                )
            }
            Err(e) => p.failed(e),
        }
    }

    fn classify_cc(&mut self, buf: &[u8], truncated: bool) -> Parsed {
        let p = Parsed::new("x224.connection_confirm", CONNECTION_HDR);
        if truncated {
            return p.failed(Error::TooLong("frame beyond the kept prefix"));
        }
        let neg = ConnectionConfirm::decode(buf).and_then(|cc| cc.neg_data());
        match neg {
            Ok(Some(NegData::Response {
                flags,
                selected_protocol,
            })) => {
                self.mode.tls |= selected_protocol != 0;
                self.fact(
                    "protocol.selected".to_string(),
                    format!("0x{selected_protocol:x}"),
                );
                self.fact("protocol.neg_flags".to_string(), format!("0x{flags:x}"));
                p.with("neg_flags", Val::hex(flags))
                    .with("selected_protocol", Val::hex(selected_protocol))
            }
            Ok(Some(NegData::Failure { failure_code })) => {
                self.fact(
                    "protocol.failure".to_string(),
                    format!("0x{failure_code:x}"),
                );
                p.with("failure_code", Val::hex(failure_code))
            }
            Ok(None) => {
                self.fact("protocol.selected".to_string(), "0x0".to_string());
                p.with("neg_data", Val::Num(0))
            }
            Err(e) => p.failed(e),
        }
    }

    fn classify_mcs(&mut self, buf: &[u8], total: usize, truncated: bool) -> Parsed {
        let Some(&first) = buf.get(DATA_HDR) else {
            return Parsed::new("mcs.short", DATA_HDR);
        };
        if first == 0x7f {
            return self.classify_connect(buf, truncated);
        }
        let choice = first >> 2;
        // Send Data Request (25) and Indication (26): parse the header by hand, because the
        // payload is deliberately not buffered.
        if choice == 25 || choice == 26 {
            return self.classify_send_data(buf, total, choice == 26);
        }
        let kind = match choice {
            1 => "mcs.erect_domain",
            10 => "mcs.attach_user_request",
            11 => "mcs.attach_user_confirm",
            14 => "mcs.channel_join_request",
            15 => "mcs.channel_join_confirm",
            _ => {
                return Parsed::new("mcs.other", DATA_HDR).with("choice", Val::num(choice));
            }
        };
        let p = Parsed::new(kind, DATA_HDR + 1);
        if truncated {
            return p.failed(Error::TooLong("frame beyond the kept prefix"));
        }
        match McsPdu::decode(&buf[DATA_HDR..]) {
            Ok(McsPdu::AttachUserConfirm { result, initiator }) => {
                let mut p = p.with("result", Val::Text(variant_name(&result)));
                if let Some(i) = initiator {
                    p = p.with("initiator", Val::num(i));
                    self.fact("channel.user".to_string(), i.to_string());
                }
                p
            }
            Ok(McsPdu::ChannelJoinRequest {
                initiator,
                channel_id,
            }) => p
                .with("initiator", Val::num(initiator))
                .with("channel", Val::num(channel_id)),
            Ok(McsPdu::ChannelJoinConfirm {
                result,
                initiator,
                requested,
                channel_id,
            }) => {
                let mut p = p
                    .with("result", Val::Text(variant_name(&result)))
                    .with("initiator", Val::num(initiator))
                    .with("requested", Val::num(requested));
                if let Some(c) = channel_id {
                    p = p.with("channel", Val::num(c));
                }
                p
            }
            Ok(_) => p,
            Err(e) => p.failed(e),
        }
    }

    /// Whether the channel is the I/O channel, the message channel or a static one.
    fn role(&self, channel: u16) -> Role {
        if self.msg_channel == Some(channel) {
            Role::Message
        } else if self.static_channels.contains_key(&channel) {
            Role::Static
        } else {
            Role::Io
        }
    }

    fn classify_send_data(&self, buf: &[u8], total: usize, indication: bool) -> Parsed {
        let base = if indication {
            "mcs.send_data_indication"
        } else {
            "mcs.send_data_request"
        };
        let (Some(initiator), Some(channel)) = (be16(buf, 8), be16(buf, 10)) else {
            return Parsed::new(base, DATA_HDR + 1).failed(Error::Truncated);
        };
        let initiator = initiator.wrapping_add(USER_ID_BASE);
        let Some(&len0) = buf.get(13) else {
            return Parsed::new(base, 13).failed(Error::Truncated);
        };
        // A PER length determinant: one octet below 128, two octets with the `10` prefix.
        let hdr = if len0 & 0x80 == 0 {
            14
        } else if len0 & 0xC0 == 0x80 {
            15
        } else {
            return Parsed::new(base, 14).failed(Error::Invalid("userData length"));
        };
        let ud_len = total.saturating_sub(hdr);
        let ud = buf.get(hdr..).unwrap_or(&[]);
        let role = self.role(channel);
        let (suffix, extra): (&str, Vec<(&'static str, Val)>) = match role {
            Role::Static => {
                let mut v = Vec::new();
                if let Some(n) = self.static_channels.get(&channel) {
                    if !n.is_empty() {
                        v.push(("channel_name", Val::Text(n.clone())));
                    }
                }
                ("channel.static", v)
            }
            Role::Message => Self::classify_security(ud, "mcs.send_data.message"),
            Role::Io => self.classify_io(ud, ud_len),
        };
        let mut p = Parsed::new(suffix, hdr)
            .with("initiator", Val::num(initiator))
            .with("channel", Val::num(channel))
            .with("user_data_len", Val::size(ud_len));
        p.fields.extend(extra);
        p
    }

    /// I/O channel user data: a share PDU, or a security header and its payload.
    fn classify_io(&self, ud: &[u8], ud_len: usize) -> (&'static str, Vec<(&'static str, Val)>) {
        if !self.mode.standard {
            if let Some(share) = classify_share(ud, ud_len) {
                return share;
            }
        }
        Self::classify_security(ud, "mcs.send_data.io")
    }

    fn classify_security(
        ud: &[u8],
        channel_kind: &'static str,
    ) -> (&'static str, Vec<(&'static str, Val)>) {
        let Some(flags) = le16(ud, 0) else {
            return (channel_kind, vec![("security_header", Val::Num(0))]);
        };
        let mut fields = vec![("sec_flags", Val::hex(flags))];
        if flags & SEC_ENCRYPT != 0 {
            fields.push(("encrypted", Val::Num(1)));
        }
        let kind = if flags & SEC_EXCHANGE_PKT != 0 {
            "sec.exchange"
        } else if flags & SEC_INFO_PKT != 0 {
            "sec.client_info"
        } else if flags & SEC_LICENSE_PKT != 0 {
            "sec.licensing"
        } else if flags & SEC_REDIRECTION_PKT != 0 {
            "sec.redirection"
        } else if flags & SEC_HEARTBEAT != 0 {
            "sec.heartbeat"
        } else if flags & SEC_AUTODETECT_REQ != 0 {
            "sec.autodetect_request"
        } else if flags & SEC_AUTODETECT_RSP != 0 {
            "sec.autodetect_response"
        } else if flags & SEC_TRANSPORT_REQ != 0 {
            "sec.multitransport_request"
        } else if flags & SEC_TRANSPORT_RSP != 0 {
            "sec.multitransport_response"
        } else if flags & SEC_ENCRYPT != 0 {
            "sec.encrypted"
        } else {
            "sec.other"
        };
        (kind, fields)
    }

    fn classify_connect(&mut self, buf: &[u8], truncated: bool) -> Parsed {
        let initial = buf.get(8) == Some(&0x65);
        let response = buf.get(8) == Some(&0x66);
        if initial {
            self.classify_connect_initial(buf, truncated)
        } else if response {
            self.classify_connect_response(buf, truncated)
        } else {
            Parsed::new("mcs.connect_other", DATA_HDR)
        }
    }

    fn classify_connect_initial(&mut self, buf: &[u8], truncated: bool) -> Parsed {
        let p = Parsed::new("mcs.connect_initial", DATA_HDR);
        if truncated {
            return p.failed(Error::TooLong("frame beyond the kept prefix"));
        }
        let ci = match ConnectInitial::decode(buf) {
            Ok(c) => c,
            Err(e) => return p.failed(e),
        };
        let req = match ConferenceCreateRequest::decode(&ci.user_data) {
            Ok(r) => r,
            Err(e) => return p.failed(e),
        };
        let mut p = p;
        let mut channels = 0usize;
        for b in &req.blocks {
            match b {
                ClientBlock::Network(n) => {
                    for (i, c) in n.channels.iter().take(MAX_CHANNELS).enumerate() {
                        self.fact(format!("channel.req.{i}"), channel_name(c.name));
                        self.fact(
                            format!("channel.req_options.{i}"),
                            format!("0x{:x}", c.options),
                        );
                    }
                    channels = n.channels.len();
                }
                ClientBlock::Security(s) => {
                    self.fact(
                        "encryption.client_methods".to_string(),
                        format!("0x{:x}", s.encryption_methods),
                    );
                    p = p
                        .with("encryption_methods", Val::hex(s.encryption_methods))
                        .with("ext_encryption_methods", Val::hex(s.ext_encryption_methods));
                }
                _ => {}
            }
        }
        p.with("blocks", Val::size(req.blocks.len()))
            .with("channels", Val::size(channels))
    }

    fn classify_connect_response(&mut self, buf: &[u8], truncated: bool) -> Parsed {
        let p = Parsed::new("mcs.connect_response", DATA_HDR);
        if truncated {
            return p.failed(Error::TooLong("frame beyond the kept prefix"));
        }
        let rsp = match ConnectResponse::decode(buf) {
            Ok(r) => r,
            Err(e) => return p.failed(e),
        };
        let mut p = p.with("result", Val::Text(variant_name(&rsp.result)));
        let mut gcc = match ConferenceCreateResponse::decode(&rsp.user_data) {
            Ok(g) => g,
            Err(e) => return p.failed(e),
        };
        let (mut method, mut level) = (0u32, 0u32);
        let mut static_ids: Vec<u16> = Vec::new();
        for b in &mut gcc.blocks {
            match b {
                ServerBlock::Security(s) => {
                    method = s.encryption_method;
                    level = s.encryption_level;
                    p = p
                        .with("encryption_method", Val::hex(method))
                        .with("encryption_level", Val::hex(level))
                        .with("server_random_len", Val::size(s.server_random.len()))
                        .with(
                            "server_certificate_len",
                            Val::size(s.server_certificate.len()),
                        );
                    // The random and the certificate are not recorded: overwrite the copies.
                    s.server_random.fill(0);
                    s.server_certificate.fill(0);
                    core::hint::black_box(&s.server_random);
                    core::hint::black_box(&s.server_certificate);
                }
                ServerBlock::Network(n) => {
                    self.io_channel = Some(n.mcs_channel_id);
                    self.fact("channel.io".to_string(), n.mcs_channel_id.to_string());
                    static_ids = n.channel_ids.iter().copied().take(MAX_CHANNELS).collect();
                    p = p
                        .with("io_channel", Val::num(n.mcs_channel_id))
                        .with("static_channels", Val::size(n.channel_ids.len()));
                }
                ServerBlock::Core(c) => {
                    if let Some(r) = c.client_requested_protocols {
                        p = p.with("echoed_protocols", Val::hex(r));
                    }
                    if let Some(e) = c.early_capability_flags {
                        p = p.with("early_capability_flags", Val::hex(e));
                        self.fact(
                            "server.early_capability_flags".to_string(),
                            format!("0x{e:x}"),
                        );
                    }
                }
                ServerBlock::Unknown(u) if u.block_type == SC_MCS_MSGCHANNEL => {
                    if let Some(id) = le16(&u.data, 0) {
                        self.msg_channel = Some(id);
                        self.fact("channel.message".to_string(), id.to_string());
                        p = p.with("message_channel", Val::num(id));
                    }
                }
                ServerBlock::Multitransport(f) => {
                    p = p.with("multitransport_flags", Val::hex(*f));
                }
                ServerBlock::Unknown(_) => {}
            }
        }
        self.fact("encryption.method".to_string(), format!("0x{method:x}"));
        self.fact("encryption.level".to_string(), format!("0x{level:x}"));
        if method != 0 && level != 0 {
            self.mode.standard = true;
        }
        self.note_static_channels(&static_ids);
        p
    }

    // ------------------------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------------------------

    /// The summary counts of the run so far.
    #[must_use]
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            entries_recorded: self.next_seq,
            entries_retained: self.entries.len(),
            entries_dropped: self.dropped,
            frames_rx: self.frames[0],
            frames_tx: self.frames[1],
            octets_rx: self.octets[0],
            octets_tx: self.octets[1],
            unframed_octets: self.unframed_octets,
            events: self.events,
            states: self.states,
            errors: self.errors,
            facts: self.facts.len(),
            table_overflow: self.table_overflow,
            tick_regressions: self.tick_regressions,
            final_state: self.final_state.clone(),
        }
    }

    /// A deterministic, line-oriented rendering: a header, one line per entry in order, the fact
    /// table and the counters in key order, and the checkpoint. The same record calls give the
    /// same text; times appear only if the caller gave ticks.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "rdpkit-trace 1");
        let _ = writeln!(
            out,
            "config max_records={} raw_header_octets={}",
            self.cfg.max_records, self.cfg.raw_header_octets
        );
        for e in &self.entries {
            let _ = write!(out, "#{:06}", e.seq);
            if let Some(t) = e.tick {
                let _ = write!(out, " t={t}");
                if let Some(d) = e.delta {
                    let _ = write!(out, " +{d}");
                }
            }
            let _ = write!(out, " {} {}", e.class.name(), e.kind);
            if let Some(n) = e.len {
                let _ = write!(out, " len={n}");
            }
            for (k, v) in &e.fields {
                match v {
                    Val::Num(n) => {
                        let _ = write!(out, " {k}={n}");
                    }
                    Val::Hex(n) => {
                        let _ = write!(out, " {k}=0x{n:x}");
                    }
                    Val::Str(s) => {
                        let _ = write!(out, " {k}=");
                        json_string(&mut out, s);
                    }
                    Val::Text(s) => {
                        let _ = write!(out, " {k}=");
                        json_string(&mut out, s);
                    }
                }
            }
            if !e.raw.is_empty() {
                let _ = write!(out, " raw={}", hex_string(&e.raw));
            }
            out.push('\n');
        }
        for (k, v) in &self.facts {
            let _ = write!(out, "fact {k} = ");
            json_string(&mut out, v);
            out.push('\n');
        }
        for (k, v) in &self.counts {
            let _ = writeln!(out, "count {k} = {v}");
        }
        let _ = writeln!(out, "checkpoint {}", self.checkpoint());
        out
    }

    /// The same content as one JSON document, written by hand (no dependency): `version`,
    /// `config`, `checkpoint`, `entries`, `facts`, `counts`. Keys are in a fixed order and
    /// arrays and objects hold one item per line, so a text diff of two runs is line-based.
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        let c = self.checkpoint();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "\"version\":1,");
        let _ = writeln!(
            out,
            "\"config\":{{\"max_records\":{},\"raw_header_octets\":{}}},",
            self.cfg.max_records, self.cfg.raw_header_octets
        );
        let _ = write!(
            out,
            "\"checkpoint\":{{\"entries_recorded\":{},\"entries_retained\":{},\"entries_dropped\":{},\
             \"frames_rx\":{},\"frames_tx\":{},\"octets_rx\":{},\"octets_tx\":{},\"unframed_octets\":{},\
             \"events\":{},\"states\":{},\"errors\":{},\"facts\":{},\"table_overflow\":{},\
             \"tick_regressions\":{},\"final_state\":",
            c.entries_recorded,
            c.entries_retained,
            c.entries_dropped,
            c.frames_rx,
            c.frames_tx,
            c.octets_rx,
            c.octets_tx,
            c.unframed_octets,
            c.events,
            c.states,
            c.errors,
            c.facts,
            c.table_overflow,
            c.tick_regressions
        );
        match &c.final_state {
            Some(s) => json_string(&mut out, s),
            None => out.push_str("null"),
        }
        let _ = writeln!(out, "}},");
        let _ = writeln!(out, "\"entries\":[");
        let last = self.entries.len().saturating_sub(1);
        for (i, e) in self.entries.iter().enumerate() {
            let _ = write!(out, "{{\"seq\":{}", e.seq);
            if let Some(t) = e.tick {
                let _ = write!(out, ",\"tick\":{t}");
            }
            if let Some(d) = e.delta {
                let _ = write!(out, ",\"delta\":{d}");
            }
            let _ = write!(out, ",\"class\":\"{}\",\"kind\":", e.class.name());
            json_string(&mut out, &e.kind);
            if let Some(n) = e.len {
                let _ = write!(out, ",\"len\":{n}");
            }
            if !e.fields.is_empty() {
                out.push_str(",\"fields\":{");
                for (j, (k, v)) in e.fields.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    json_string(&mut out, k);
                    out.push(':');
                    match v {
                        Val::Num(n) => {
                            let _ = write!(out, "{n}");
                        }
                        Val::Hex(n) => {
                            let _ = write!(out, "\"0x{n:x}\"");
                        }
                        Val::Str(s) => json_string(&mut out, s),
                        Val::Text(s) => json_string(&mut out, s),
                    }
                }
                out.push('}');
            }
            if !e.raw.is_empty() {
                let _ = write!(out, ",\"raw\":\"{}\"", hex_string(&e.raw));
            }
            out.push('}');
            if i != last {
                out.push(',');
            }
            out.push('\n');
        }
        let _ = writeln!(out, "],");
        write_json_map(
            &mut out,
            "facts",
            self.facts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonVal::Str(v))),
        );
        out.push_str(",\n");
        write_json_map(
            &mut out,
            "counts",
            self.counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonVal::Num(*v))),
        );
        out.push_str("\n}\n");
        out
    }
}

/// Header octets and kept prefix: connection PDUs are decoded from whole frames, everything else
/// is classified from a short prefix.
fn keeps_whole_frame(buf: &[u8]) -> bool {
    let code = buf.get(5).map(|c| c & 0xF0);
    matches!(code, Some(X224_CR | X224_CC))
        || (code == Some(X224_DT) && buf.get(7) == Some(&0x7f))
        || buf.first() != Some(&3)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Io,
    Message,
    Static,
}

/// A share PDU on the I/O channel: the share control header must be shaped like one
/// (`totalLength` equal to the user data, version 1, a listed type).
fn classify_share(ud: &[u8], ud_len: usize) -> Option<(&'static str, Vec<(&'static str, Val)>)> {
    let total = usize::from(le16(ud, 0)?);
    let pdu_type = le16(ud, 2)?;
    let source = le16(ud, 4)?;
    if total != ud_len || pdu_type >> 4 != TS_PROTOCOL_VERSION {
        return None;
    }
    let mut fields = vec![("source", Val::num(source))];
    let kind = match u8::try_from(pdu_type & 0xF).ok()? {
        PDUTYPE_DEMANDACTIVEPDU => "share.demand_active",
        PDUTYPE_CONFIRMACTIVEPDU => "share.confirm_active",
        PDUTYPE_DEACTIVATEALLPDU => "share.deactivate_all",
        PDUTYPE_SERVER_REDIR_PKT => "share.redirect",
        PDUTYPE_DATAPDU => {
            let t2 = *ud.get(14)?;
            fields.push(("pdu_type2", Val::hex(t2)));
            if t2 == PDUTYPE2_UPDATE {
                if let Some(u) = le16(ud, 18) {
                    fields.push(("update_type", Val::hex(u)));
                }
            }
            data_name(t2)
        }
        _ => return None,
    };
    Some((kind, fields))
}

fn data_name(t2: u8) -> &'static str {
    match t2 {
        PDUTYPE2_UPDATE => "share.data.update",
        PDUTYPE2_CONTROL => "share.data.control",
        PDUTYPE2_INPUT => "share.data.input",
        PDUTYPE2_SYNCHRONIZE => "share.data.synchronize",
        PDUTYPE2_FONTLIST => "share.data.font_list",
        PDUTYPE2_FONTMAP => "share.data.font_map",
        PDUTYPE2_POINTER => "share.data.pointer",
        PDUTYPE2_REFRESH_RECT => "share.data.refresh_rect",
        PDUTYPE2_PLAY_SOUND => "share.data.play_sound",
        PDUTYPE2_SUPPRESS_OUTPUT => "share.data.suppress_output",
        PDUTYPE2_SAVE_SESSION_INFO => "share.data.save_session_info",
        PDUTYPE2_SET_KEYBOARD_INDICATORS => "share.data.keyboard_indicators",
        PDUTYPE2_SET_KEYBOARD_IME_STATUS => "share.data.keyboard_ime_status",
        PDUTYPE2_SET_ERROR_INFO => "share.data.error_info",
        PDUTYPE2_ARC_STATUS => "share.data.arc_status",
        PDUTYPE2_MONITOR_LAYOUT => "share.data.monitor_layout",
        PDUTYPE2_FRAME_ACKNOWLEDGE => "share.data.frame_acknowledge",
        _ => "share.data",
    }
}

/// The typed, non-secret values of a capability set.
#[allow(clippy::too_many_lines)]
fn capability_values(set: &CapabilitySet) -> Vec<(&'static str, Val)> {
    match set {
        CapabilitySet::General(g) => vec![
            ("os_major_type", Val::num(g.os_major_type)),
            ("os_minor_type", Val::num(g.os_minor_type)),
            ("protocol_version", Val::hex(g.protocol_version)),
            ("extra_flags", Val::hex(g.extra_flags)),
            ("refresh_rect_support", Val::num(g.refresh_rect_support)),
            (
                "suppress_output_support",
                Val::num(g.suppress_output_support),
            ),
        ],
        CapabilitySet::Bitmap(b) => vec![
            (
                "preferred_bits_per_pixel",
                Val::num(b.preferred_bits_per_pixel),
            ),
            (
                "receive_1_bit_per_pixel",
                Val::num(b.receive_1_bit_per_pixel),
            ),
            (
                "receive_4_bits_per_pixel",
                Val::num(b.receive_4_bits_per_pixel),
            ),
            (
                "receive_8_bits_per_pixel",
                Val::num(b.receive_8_bits_per_pixel),
            ),
            ("desktop_width", Val::num(b.desktop_width)),
            ("desktop_height", Val::num(b.desktop_height)),
            ("desktop_resize_flag", Val::num(b.desktop_resize_flag)),
            (
                "bitmap_compression_flag",
                Val::num(b.bitmap_compression_flag),
            ),
            ("high_color_flags", Val::hex(b.high_color_flags)),
            ("drawing_flags", Val::hex(b.drawing_flags)),
            (
                "multiple_rectangle_support",
                Val::num(b.multiple_rectangle_support),
            ),
        ],
        CapabilitySet::Order(o) => vec![
            (
                "desktop_save_x_granularity",
                Val::num(o.desktop_save_x_granularity),
            ),
            (
                "desktop_save_y_granularity",
                Val::num(o.desktop_save_y_granularity),
            ),
            ("maximum_order_level", Val::num(o.maximum_order_level)),
            ("number_fonts", Val::num(o.number_fonts)),
            ("order_flags", Val::hex(o.order_flags)),
            ("order_support", Val::Text(hex_string(&o.order_support))),
            (
                "order_support_count",
                Val::size(o.order_support.iter().filter(|b| **b != 0).count()),
            ),
            ("order_support_ex_flags", Val::hex(o.order_support_ex_flags)),
            ("desktop_save_size", Val::num(o.desktop_save_size)),
            ("text_ansi_code_page", Val::num(o.text_ansi_code_page)),
        ],
        CapabilitySet::Input(i) => vec![
            ("input_flags", Val::hex(i.input_flags)),
            ("keyboard_layout", Val::hex(i.keyboard_layout)),
            ("keyboard_type", Val::num(i.keyboard_type)),
            ("keyboard_sub_type", Val::num(i.keyboard_sub_type)),
            ("keyboard_function_key", Val::num(i.keyboard_function_key)),
        ],
        CapabilitySet::VirtualChannel(v) => {
            let mut out = vec![("flags", Val::hex(v.flags))];
            if let Some(c) = v.vc_chunk_size {
                out.push(("vc_chunk_size", Val::num(c)));
            }
            out
        }
        CapabilitySet::Pointer(p) => {
            let mut out = vec![
                ("color_pointer_flag", Val::num(p.color_pointer_flag)),
                (
                    "color_pointer_cache_size",
                    Val::num(p.color_pointer_cache_size),
                ),
            ];
            if let Some(c) = p.pointer_cache_size {
                out.push(("pointer_cache_size", Val::num(c)));
            }
            out
        }
        CapabilitySet::SurfaceCommands(s) => vec![("cmd_flags", Val::hex(s.cmd_flags))],
        CapabilitySet::MultifragmentUpdate(m) => {
            vec![("max_request_size", Val::num(m.max_request_size))]
        }
        CapabilitySet::LargePointer(l) => vec![("flags", Val::hex(l.flags))],
        CapabilitySet::FrameAcknowledge(f) => vec![(
            "max_unacknowledged_frame_count",
            Val::num(f.max_unacknowledged_frame_count),
        )],
        CapabilitySet::BitmapCodecs(c) => {
            let list: Vec<String> = c
                .codecs
                .iter()
                .take(16)
                .map(|k| format!("{}:{:08x}", k.codec_id, k.guid.data1))
                .collect();
            vec![
                ("codec_count", Val::size(c.codecs.len())),
                ("codecs", Val::text(&list.join(","), false)),
            ]
        }
        _ => Vec::new(),
    }
}

/// Summary counts for comparing two runs; hash-free on purpose, so a difference can be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Entries recorded in the whole run.
    pub entries_recorded: u64,
    /// Entries still retained.
    pub entries_retained: usize,
    /// Entries dropped by the bound.
    pub entries_dropped: u64,
    /// Complete frames received.
    pub frames_rx: u64,
    /// Complete frames sent.
    pub frames_tx: u64,
    /// Octets received (all chunks, framed or not).
    pub octets_rx: u64,
    /// Octets sent.
    pub octets_tx: u64,
    /// Octets that could not be framed.
    pub unframed_octets: u64,
    /// Events recorded.
    pub events: u64,
    /// States recorded.
    pub states: u64,
    /// Errors recorded.
    pub errors: u64,
    /// Entries in the fact table.
    pub facts: usize,
    /// Facts or counters refused because a table was full.
    pub table_overflow: u64,
    /// Ticks ignored because they went backwards.
    pub tick_regressions: u64,
    /// The last state recorded.
    pub final_state: Option<String>,
}

impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "entries={}/{} dropped={} frames_rx={} frames_tx={} octets_rx={} octets_tx={} \
             unframed={} events={} states={} errors={} facts={} overflow={} tick_regressions={} final={}",
            self.entries_retained,
            self.entries_recorded,
            self.entries_dropped,
            self.frames_rx,
            self.frames_tx,
            self.octets_rx,
            self.octets_tx,
            self.unframed_octets,
            self.events,
            self.states,
            self.errors,
            self.facts,
            self.table_overflow,
            self.tick_regressions,
            self.final_state.as_deref().unwrap_or("none")
        )
    }
}

enum JsonVal<'a> {
    Str(&'a str),
    Num(u64),
}

fn write_json_map<'a>(
    out: &mut String,
    name: &str,
    items: impl Iterator<Item = (&'a str, JsonVal<'a>)>,
) {
    let _ = write!(out, "\"{name}\":{{");
    let mut first = true;
    for (k, v) in items {
        out.push_str(if first { "\n" } else { ",\n" });
        first = false;
        json_string(out, k);
        out.push(':');
        match v {
            JsonVal::Str(s) => json_string(out, s),
            JsonVal::Num(n) => {
                let _ = write!(out, "{n}");
            }
        }
    }
    out.push_str(if first { "}" } else { "\n}" });
}

fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ----------------------------------------------------------------------------------------
// Comparing two runs
// ----------------------------------------------------------------------------------------

/// One difference found by [`compare`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// `frames`, `events`, `states`, `facts` or `counts`.
    pub section: &'static str,
    /// What differs: a fact key, a counter key, or the sequence position.
    pub what: String,
    /// The value in the first trace, if it has one.
    pub left: Option<String>,
    /// The value in the second trace, if it has one.
    pub right: Option<String>,
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}:", self.section, self.what)?;
        match &self.left {
            Some(l) => write!(f, " left={l}")?,
            None => f.write_str(" left=-")?,
        }
        match &self.right {
            Some(r) => write!(f, " right={r}"),
            None => f.write_str(" right=-"),
        }
    }
}

/// A sequence of tokens with runs of equal neighbours collapsed (a hundred fast-path updates are
/// one token), plus the index of the first entry of each run for messages.
fn tokens(trace: &Trace, pick: impl Fn(&Entry) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in &trace.entries {
        if let Some(t) = pick(e) {
            if out.last() != Some(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// The edit script between two token lists: `(Some(i), None)` is a token only in `a`,
/// `(None, Some(j))` one only in `b`. Both are cut to [`MAX_COMPARE_TOKENS`].
#[allow(clippy::many_single_char_names)]
fn diff_tokens(a: &[String], b: &[String]) -> Vec<(Option<usize>, Option<usize>)> {
    let n = a.len().min(MAX_COMPARE_TOKENS);
    let m = b.len().min(MAX_COMPARE_TOKENS);
    let w = m + 1;
    let mut table = vec![0u16; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i * w + j] = if a[i] == b[j] {
                table[(i + 1) * w + j + 1] + 1
            } else {
                table[(i + 1) * w + j].max(table[i * w + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < n && j < m {
        if a[i] == b[j] {
            i += 1;
            j += 1;
        } else if table[(i + 1) * w + j] >= table[i * w + j + 1] {
            out.push((Some(i), None));
            i += 1;
        } else {
            out.push((None, Some(j)));
            j += 1;
        }
    }
    out.extend((i..n).map(|x| (Some(x), None)));
    out.extend((j..m).map(|x| (None, Some(x))));
    out
}

fn compare_sequence(section: &'static str, a: &[String], b: &[String], out: &mut Vec<Difference>) {
    for (l, r) in diff_tokens(a, b) {
        out.push(Difference {
            section,
            what: match (l, r) {
                (Some(i), _) => format!("only in left, token {i}"),
                (_, Some(j)) => format!("only in right, token {j}"),
                _ => String::new(),
            },
            left: l.map(|i| a[i].clone()),
            right: r.map(|j| b[j].clone()),
        });
    }
    if a.len() > MAX_COMPARE_TOKENS || b.len() > MAX_COMPARE_TOKENS {
        out.push(Difference {
            section,
            what: "sequence longer than the compared limit".to_string(),
            left: Some(a.len().to_string()),
            right: Some(b.len().to_string()),
        });
    }
}

/// List where two runs differ in structure: the sequence of frame kinds (direction and kind,
/// repeated neighbours collapsed), of event names and of states, every fact (negotiated
/// protocol, encryption, channel names and ids, capability values and flags) and the presence
/// of a counter on one side only. Lengths, ticks and counts are not compared, so a recorded
/// run can be set against the crate's assembled test stream and only the real differences
/// remain. Frames beyond the first 1024 distinct tokens of a sequence are not compared.
#[must_use]
pub fn compare(left: &Trace, right: &Trace) -> Vec<Difference> {
    let mut out = Vec::new();
    let frames = |e: &Entry| match e.class {
        Class::Rx | Class::Tx => Some(format!("{} {}", e.class.name(), e.kind)),
        _ => None,
    };
    let events = |e: &Entry| {
        (e.class == Class::Event && !e.kind.starts_with("cap.")).then(|| e.kind.clone())
    };
    let states = |e: &Entry| (e.class == Class::State).then(|| e.kind.clone());
    compare_sequence(
        "frames",
        &tokens(left, frames),
        &tokens(right, frames),
        &mut out,
    );
    compare_sequence(
        "events",
        &tokens(left, events),
        &tokens(right, events),
        &mut out,
    );
    compare_sequence(
        "states",
        &tokens(left, states),
        &tokens(right, states),
        &mut out,
    );
    let mut keys: Vec<&String> = left.facts.keys().chain(right.facts.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let (l, r) = (left.facts.get(k), right.facts.get(k));
        if l != r {
            out.push(Difference {
                section: "facts",
                what: k.clone(),
                left: l.cloned(),
                right: r.cloned(),
            });
        }
    }
    let mut keys: Vec<&String> = left.counts.keys().chain(right.counts.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let (l, r) = (left.counts.get(k), right.counts.get(k));
        if l.is_none() != r.is_none() {
            out.push(Difference {
                section: "counts",
                what: k.clone(),
                left: l.map(ToString::to_string),
                right: r.map(ToString::to_string),
            });
        }
    }
    out
}
