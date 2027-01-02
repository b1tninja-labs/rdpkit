//! The channel drivers `rdpconnect` can host, each an explicit opt-in, none on by default.
//!
//! [`ChannelOptions`] says which; [`Channels`] builds a [`rdpkit::channel_host::ChannelHost`] with exactly those
//! (nothing at all when every option is off, so a run without flags requests no static channel, as before), asks the
//! session for them ([`Channels::configure`], which is `Session::set_static_channels` through the host), routes each
//! session event ([`Channels::handle_event`]) and, once the events of a read are in, runs what the drivers' events ask
//! for ([`Channels::service`]).
//!
//! | Option | Channel | Driver | What it does |
//! | --- | --- | --- | --- |
//! | `--clipboard-out FILE`, `--clipboard-in FILE` | `CLIPRDR` | `ClipChannel` (client role) | writes the text the server copies to `FILE`; announces the text of the other file and serves it when asked |
//! | `--share-dir DIR` | `RDPDR` | `DriveChannel` over [`crate::share::ReadOnlyDir`] | one read-only drive |
//! | `--audio` | `RDPSND` | `SndChannel` | accepts samples, counts them, confirms them, drops them |
//! | `--egfx` | `drdynvc` | `DvcChannel` with `EgfxClient` | decodes the graphics pipeline and paints it on the screen |
//!
//! **Contents are never logged.** The report holds counts and lengths. Clipboard text goes to the file named by
//! `--clipboard-out` and nowhere else; file contents served to the server are not kept; audio is dropped.
//!
//! Every reading of a channel protocol is the library's. The three static channel drivers (clipboard, audio, drive) ran
//! against one Windows Server 2025 on 2026-12-05 (`docs/notes/live-channels.md`); the graphics pipeline has not.

use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rdpkit::channel_host::{
    CLIPRDR_NAME, ChannelHost, ClipChannel, DriveChannel, DvcChannel, HostError, RailChannel,
    SndChannel,
};
use rdpkit::clip::LongFormatName;
use rdpkit::clip_session::{self, ClipSession, Policy as ClipPolicy, RemoteFormat, Role};
use rdpkit::dvc_manager::DvcHandler;
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
use rdpkit::rail::{self, RailClient, RemoteProgramsCaps, WString, WindowListCaps};
use rdpkit::rdpdr::{self, DriveSpec};
use rdpkit::rdpeai::{self, AudioInputBackend, AudioInputClient, OpenRequest};
use rdpkit::rdpsnd::{self, AudioFormat, SndClient};
use rdpkit::screen::Screen;
use rdpkit::session::{Event, Session};

use crate::liveprobe::{LiveDvc, LiveOptions, LiveReport};
use crate::share::{ReadOnlyDir, ShareStats};

/// `CF_TEXT`, Windows clipboard format 1 (the number is the Windows API's: `docs/unverified.md`).
pub const CF_TEXT: u32 = 1;
/// `CF_UNICODETEXT`, Windows clipboard format 13 (unverified in the same way).
pub const CF_UNICODETEXT: u32 = 13;
/// The most octets of clipboard text read from `--clipboard-in` or kept from the server.
pub const MAX_CLIPBOARD: usize = 1 << 20;
/// The `DeviceId` of the one redirected drive. The value is this tool's choice.
pub const SHARE_DEVICE_ID: u32 = 1;
/// The name the drive is announced with.
pub const SHARE_NAME: &str = "rdpshare";

/// What `--audio-input` asks for: the `AUDIO_INPUT` dynamic channel with a made-up microphone (MS-RDPEAI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioInputOptions {
    /// Answer the server's Open with this error `HRESULT` instead of opening the device (`--audio-input-refuse`).
    pub refuse: Option<u32>,
    /// The highest version to advertise, 1 or 2 (`--audio-input-version`).
    pub version: u32,
    /// Packets of silence to send after the device opened.
    pub packets: u32,
}

/// What the audio input channel did: one line per message (octets in hex) and per driver event, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioInputReport {
    /// `rx <hex>`, `tx <hex>` and `event <debug>` lines.
    pub lines: Vec<String>,
}

/// The microphone: opens when asked (or refuses with the configured `HRESULT`) and notes what it was asked.
struct FakeMic {
    log: Rc<RefCell<Vec<String>>>,
    refuse: Option<u32>,
}

impl AudioInputBackend for FakeMic {
    fn open(&mut self, r: &OpenRequest<'_>) -> Result<(), u32> {
        self.log.borrow_mut().push(format!(
            "backend open frames_per_packet={} initial_format={} encode={:?} capture={:?}",
            r.frames_per_packet, r.initial_format, r.encode_format, r.capture_format
        ));
        self.refuse.map_or(Ok(()), Err)
    }
    fn close(&mut self) {
        self.log.borrow_mut().push("backend close".into());
    }
}

/// Logs the octets of every message either way and hands them to the library's handler.
struct LoggedHandler {
    inner: Box<dyn DvcHandler>,
    log: Rc<RefCell<Vec<String>>>,
}

impl DvcHandler for LoggedHandler {
    fn open(&mut self, channel_id: u32, priority: u8) -> bool {
        let ok = self.inner.open(channel_id, priority);
        self.log.borrow_mut().push(format!(
            "open id={channel_id} priority={priority} accepted={ok}"
        ));
        ok
    }
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.log.borrow_mut().push(format!("rx {}", hex_of(data)));
        let out = self.inner.message(channel_id, data);
        for m in &out {
            self.log.borrow_mut().push(format!("tx {}", hex_of(m)));
        }
        out
    }
    fn closed(&mut self, channel_id: u32) {
        self.log
            .borrow_mut()
            .push(format!("closed id={channel_id}"));
        self.inner.closed(channel_id);
    }
    fn initial_messages(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        self.inner.initial_messages(channel_id)
    }
    fn close_requested(&mut self, channel_id: u32) -> bool {
        self.inner.close_requested(channel_id)
    }
}

/// What `--rail` asks for: a `RemoteApp` session that starts one program (MS-RDPERP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RailOptions {
    /// `ExeOrFile` of the Client Execute PDU.
    pub program: String,
    /// `Arguments` of the Client Execute PDU (empty: none).
    pub args: String,
    /// `WorkingDir` of the Client Execute PDU (empty: none).
    pub dir: String,
    /// Ask for Enhanced `RemoteApp` (`INFO_HIDEF_RAIL_SUPPORTED`).
    pub hidef: bool,
    /// The `RailSupportLevel` of the Confirm Active (and of the machine).
    pub level: u32,
    /// The `Flags` of the Client Information PDU.
    pub status: u32,
    /// The `exec_flag` bits of the Client Execute PDU.
    pub exec_flags: u16,
    /// After the first window arrives, send a Get Application ID request for it and an Activate (`--rail-probe`).
    pub probe: bool,
    /// Send the client's system parameters (drag full windows, keyboard cues and preference, button swap, work area,
    /// display change, taskbar position) before the Client Execute PDU (`--rail-sysparams`).
    pub sysparams: bool,
    /// Milliseconds to wait after the server's handshake before the Client Execute PDU (`--rail-exec-delay-ms`).
    pub exec_delay_ms: u64,
    /// The `buildNumber` of the client's Handshake PDU (`--rail-build`).
    pub build: u32,
    /// `AlternateShell` of the Client Info PDU (`--rail-shell`; the specification says it is not used for RAIL).
    pub shell: String,
    /// `WndSupportLevel` of the Window List capability set (`--rail-window-level`, 0 to 2).
    pub window_level: u32,
}

impl RailOptions {
    /// The defaults of `--rail PROGRAM`.
    #[must_use]
    pub fn new(program: String) -> Self {
        Self {
            program,
            args: String::new(),
            dir: String::new(),
            hidef: false,
            level: rail::level::SUPPORTED
                | rail::level::DOCKED_LANGBAR_SUPPORTED
                | rail::level::LANGUAGE_IME_SYNC_SUPPORTED
                | rail::level::SERVER_TO_CLIENT_IME_SYNC_SUPPORTED
                | rail::level::HANDSHAKE_EX_SUPPORTED,
            status: rail::client_status::ALLOWLOCALMOVESIZE | rail::client_status::ZORDER_SYNC,
            exec_flags: 0,
            probe: false,
            sysparams: false,
            exec_delay_ms: 0,
            build: 0,
            shell: String::new(),
            window_level: rail::window_level::SUPPORTED,
        }
    }
}

/// What the RAIL channel did: one line per PDU (octets in hex) and per driver event, in order. The lines hold the
/// server's window titles and program names; the run is a lab run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RailReport {
    /// `rx|tx RAIL <hex>`, `window-order <hex>` and `event <debug>` lines.
    pub lines: Vec<String>,
}

/// Which channels to host. The default hosts none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent command line switches
pub struct ChannelOptions {
    /// Host the clipboard and write the text the server copies to this file.
    pub clipboard_out: Option<PathBuf>,
    /// Host the clipboard and announce the text of this file (UTF-8) as the clipboard.
    pub clipboard_in: Option<PathBuf>,
    /// Host the clipboard for the interactive viewer (`--view-clipboard`): text both ways through the page.
    pub view_clipboard: bool,
    /// Join the clipboard channel and share nothing through it: no text is fetched or announced. For a server that
    /// wants the channel there.
    pub clipboard_join: bool,
    /// Redirect this directory, read only.
    pub share_dir: Option<PathBuf>,
    /// Host audio output: accept, count, confirm and drop samples.
    pub audio: bool,
    /// Open the graphics pipeline and paint its output surface on the screen.
    pub egfx: bool,
    /// Offer `AVC420` on the graphics pipeline and write each payload here without decoding it
    /// (`--avc420-record`, `src/avcrecord.rs`). The files hold screen content.
    pub avc420_record: Option<PathBuf>,
    /// Record one content-free line per `drdynvc` message the server sends (command, channel, name, lengths).
    pub dvc_trace: bool,
    /// Extra `earlyCapabilityFlags` for the Client Core Data (`--early-flags`, diagnostics: bisecting what a server
    /// objects to).
    pub early_flags: u16,
    /// Register the Display Control endpoint on `drdynvc` (set by a `--script` that resizes).
    pub disp: bool,
    /// Live probes on the geometry, video and echo dynamic channels (`--geometry`, `--video`, `--echo`).
    pub live: LiveOptions,
    /// Keep a header-only log of the static channel messages in both directions (`channel-trace.txt`).
    pub trace: bool,
    /// Offer only this graphics pipeline capability version, 10, 81 or 8 (`--egfx-caps`, diagnostics: Windows sends the
    /// `RemoteFX` Progressive codec only to a version 8.1 or later client). `None` offers all three.
    pub egfx_caps: Option<u8>,
    /// Devices other than drives: printer, smart card, ports, Plug and Play (`src/devices.rs`).
    pub devices: crate::devices::DeviceOptions,
    /// Start a `RemoteApp` program (`--rail`).
    pub rail: Option<RailOptions>,
    /// Host the audio input channel (`--audio-input`).
    pub audio_input: Option<AudioInputOptions>,
    /// Advertise the Desktop Composition capability set and log the composition orders (`--compdesk`).
    pub compdesk: bool,
}

impl ChannelOptions {
    /// Whether the graphics pipeline is asked for: `egfx`, or a recording that needs it.
    #[must_use]
    pub fn graphics(&self) -> bool {
        self.egfx || self.avc420_record.is_some()
    }

    /// Whether any channel is asked for.
    #[must_use]
    pub fn any(&self) -> bool {
        self.clipboard_out.is_some()
            || self.clipboard_in.is_some()
            || self.view_clipboard
            || self.clipboard_join
            || self.share_dir.is_some()
            || self.audio
            || self.graphics()
            || self.disp
            || self.live.any()
            || self.devices.any()
            || self.rail.is_some()
            || self.audio_input.is_some()
            || self.compdesk
    }
}

/// What the clipboard did: counts and lengths, no text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClipReport {
    /// The clipboard sequence reached the active state.
    pub active: bool,
    /// Format Lists the server announced.
    pub format_lists: u32,
    /// Text items received.
    pub received: u32,
    /// The length in octets of the last text received, as UTF-8.
    pub received_len: usize,
    /// Whether the received text was written to the `--clipboard-out` file.
    pub written: bool,
    /// Format Lists this end announced.
    pub announced: u32,
    /// Format Data Requests answered with the `--clipboard-in` text.
    pub served: u32,
    /// The length in octets of the text served, as UTF-8.
    pub served_len: usize,
}

/// What the drive did: counts and octet totals, no names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriveReport {
    /// The drive was announced to the server.
    pub announced: bool,
    /// The server accepted it.
    pub accepted: bool,
    /// What the backend saw.
    pub stats: ShareStats,
}

/// What audio did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioReport {
    /// The formats were negotiated.
    pub negotiated: bool,
    /// The server's Training PDU was answered.
    pub trained: bool,
    /// Samples received and dropped.
    pub samples: u32,
    /// Octets of audio in those samples.
    pub bytes: u64,
    /// The server closed audio.
    pub closed: bool,
}

/// What the graphics pipeline did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgfxReport {
    /// The server confirmed a capability set.
    pub confirmed: bool,
    /// Frames decoded (the driver's own count).
    pub frames_decoded: u32,
    /// The size of the output buffer once the server reset the graphics.
    pub output: Option<(u32, u32)>,
    /// How often each notable driver event happened (capability confirmed, unsupported codec, dropped or malformed
    /// command, frame not acknowledged, ...), keyed by a content-free description.
    pub notes: std::collections::BTreeMap<String, u32>,
    /// Commands the server sent, by kind and codec (`EgfxClient::command_counts`).
    pub commands: std::collections::BTreeMap<String, u32>,
}

/// What the hosted channels did, for the summary. Counts and lengths only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelReport {
    /// The static channels requested, by name.
    pub requested: Vec<String>,
    /// The clipboard.
    pub clipboard: ClipReport,
    /// The drive.
    pub drive: DriveReport,
    /// Audio.
    pub audio: AudioReport,
    /// The graphics pipeline.
    pub egfx: EgfxReport,
    /// One line per server `drdynvc` message, when `--dvc-trace` was given: no payload content.
    pub dvc_trace: Vec<String>,
    /// What the geometry, video and echo probes saw.
    pub live: LiveReport,
    /// What the printer, smart card, port and Plug and Play devices saw.
    pub devices: crate::devices::DeviceReport,
    /// The RAIL channel's traffic and events.
    pub rail: RailReport,
    /// The audio input channel's traffic and events.
    pub audio_input: AudioInputReport,
    /// One line per desktop composition order (`--compdesk`): the octets in hex.
    pub compdesk: Vec<String>,
    /// Drivers' refusals and file errors, in words that hold no content.
    pub errors: Vec<String>,
    /// The header-only log of `--channel-trace`: direction, channel, length and the header fields, never a payload.
    pub trace: Vec<String>,
}

/// The most lines `--channel-trace` keeps for one kind of message (direction, channel and header words).
const TRACE_PER_KIND: u32 = 40;

/// The header fields of one static channel message, as words: lengths and identifiers, no payload.
///
/// `CLIPRDR` (`msgType`, `msgFlags`, `dataLen`), `RDPDR` (`Component`, `PacketId`, and for a device I/O request or
/// completion the identifiers and the function) and `RDPSND` (`msgType`, `BodySize`); other channels give the length.
#[must_use]
#[allow(clippy::too_many_lines)] // one flat arm per channel and message type, as in the specifications
pub fn describe_header(channel: &str, m: &[u8]) -> String {
    let u16_at = |i: usize| m.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |i: usize| {
        m.get(i..i + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let hex = |v: Option<u32>| v.map_or("-".to_string(), |v| format!("{v:#x}"));
    let mut s = format!("{channel} len={}", m.len());
    match channel {
        CLIPRDR_NAME => {
            let _ = write!(
                s,
                " msgType={} msgFlags={} dataLen={}",
                hex(u16_at(0).map(u32::from)),
                hex(u16_at(2).map(u32::from)),
                u32_at(4).map_or("-".to_string(), |v| v.to_string())
            );
            match u16_at(0) {
                // Format List with long format names: the format ids (not the names).
                Some(2) if m.len() > 8 => {
                    let mut ids = Vec::new();
                    let mut at = 8usize;
                    while let Some(id) = u32_at(at) {
                        ids.push(id.to_string());
                        at += 4;
                        while u16_at(at).is_some_and(|u| u != 0) {
                            at += 2;
                        }
                        at += 2;
                    }
                    let _ = write!(s, " formats=[{}]", ids.join(","));
                }
                // Format Data Request: the format id.
                Some(4) => {
                    let _ = write!(
                        s,
                        " formatId={}",
                        u32_at(8).map_or("-".into(), |v| v.to_string())
                    );
                }
                _ => {}
            }
        }
        rdpdr::CHANNEL_NAME => {
            let _ = write!(
                s,
                " Component={} PacketId={}",
                hex(u16_at(0).map(u32::from)),
                hex(u16_at(2).map(u32::from))
            );
            match u16_at(2) {
                Some(0x4952) => {
                    let _ = write!(
                        s,
                        " DeviceId={} FileId={} CompletionId={} Major={} Minor={}",
                        hex(u32_at(4)),
                        hex(u32_at(8)),
                        hex(u32_at(12)),
                        hex(u32_at(16)),
                        hex(u32_at(20))
                    );
                    if matches!(u32_at(16), Some(5 | 6 | 0xA | 0xB | 0xC)) {
                        // Query and set information, query and set volume information, directory control: the
                        // information class.
                        let _ = write!(
                            s,
                            " FsInformationClass={}",
                            u32_at(24).map_or("-".into(), |v| v.to_string())
                        );
                    }
                    if u32_at(16) == Some(3) || u32_at(16) == Some(4) {
                        // Read and write requests: the length and the offset (low half).
                        let _ = write!(s, " Length={} Offset={}", hex(u32_at(24)), hex(u32_at(28)));
                    }
                }
                Some(0x5350 | 0x4350) => {
                    // Core Capability Request or Response: the capability types and versions.
                    let count = u16_at(4).unwrap_or(0);
                    let mut at = 8usize;
                    let mut sets = Vec::new();
                    for _ in 0..count {
                        let (Some(t), Some(len), Some(v)) =
                            (u16_at(at), u16_at(at + 2), u32_at(at + 4))
                        else {
                            break;
                        };
                        sets.push(format!("{t}:v{v}"));
                        at += usize::from(len).max(8);
                    }
                    let _ = write!(s, " caps=[{}]", sets.join(","));
                }
                Some(0x4943) => {
                    let _ = write!(
                        s,
                        " DeviceId={} CompletionId={} IoStatus={}",
                        hex(u32_at(4)),
                        hex(u32_at(8)),
                        hex(u32_at(12))
                    );
                }
                _ => {}
            }
        }
        rdpsnd::CHANNEL_NAME => {
            let _ = write!(
                s,
                " msgType={} BodySize={}",
                hex(m.first().map(|b| u32::from(*b))),
                u16_at(2).map_or("-".to_string(), |v| v.to_string())
            );
            let num = |v: Option<u16>| v.map_or("-".to_string(), |v| v.to_string());
            match m.first() {
                // Audio Formats and Version (either direction): the format count and the version.
                Some(0x07) => {
                    let _ = write!(
                        s,
                        " dwFlags={} NumberOfFormats={} Version={}",
                        hex(u32_at(4)),
                        num(u16_at(18)),
                        num(u16_at(21))
                    );
                }
                // Training and Training Confirm: the pack size.
                Some(0x06) => {
                    let _ = write!(s, " wPackSize={}", num(u16_at(6)));
                }
                // Wave2: the format number and the block number.
                Some(0x0D) => {
                    let _ = write!(
                        s,
                        " wFormatNo={} cBlockNo={}",
                        num(u16_at(6)),
                        m.get(8).map_or("-".to_string(), ToString::to_string)
                    );
                }
                // Wave Confirm: the confirmed block.
                Some(0x05) => {
                    let _ = write!(
                        s,
                        " cConfirmedBlockNo={}",
                        m.get(6).map_or("-".to_string(), ToString::to_string)
                    );
                }
                // Quality Mode.
                Some(0x0C) => {
                    let _ = write!(s, " wQualityMode={}", num(u16_at(4)));
                }
                _ => {}
            }
        }
        _ => {}
    }
    s
}

/// The shared line buffer behind `--channel-trace`.
#[derive(Default)]
struct TraceLog {
    lines: Vec<String>,
    kinds: std::collections::HashMap<String, u32>,
}

impl TraceLog {
    fn add(&mut self, dir: &str, channel: &str, m: &[u8]) {
        // The kind: the words that name the message type (the identifiers differ every time).
        let kind = match channel {
            CLIPRDR_NAME => format!("{dir} {channel} {:?}", m.get(..2)),
            rdpdr::CHANNEL_NAME => format!(
                "{dir} {channel} {:?} {:?} {:?}",
                m.get(2..4),
                m.get(16..24)
                    .filter(|_| m.get(2..4) == Some(&[0x52, 0x49][..])),
                // A completion's status: every distinct status is worth a line.
                m.get(12..16)
                    .filter(|_| m.get(2..4) == Some(&[0x43, 0x49][..]))
            ),
            rdpsnd::CHANNEL_NAME => format!("{dir} {channel} {:?}", m.first()),
            _ => format!("{dir} {channel}"),
        };
        let n = self.kinds.entry(kind).or_insert(0);
        *n += 1;
        if *n <= TRACE_PER_KIND {
            self.lines
                .push(format!("{dir} {}", describe_header(channel, m)));
        }
    }
}

/// The clipboard text as the UTF-16LE with a terminating NUL that `CF_UNICODETEXT` carries.
#[must_use]
pub fn unicode_text(text: &str) -> Vec<u8> {
    let mut v: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// The text of a `CF_UNICODETEXT` payload (up to the first NUL, invalid units replaced), or of a `CF_TEXT` payload
/// (bytes up to the first NUL, read as UTF-8 with replacement: the code page is not known here).
#[must_use]
pub fn text_of(format_id: u32, data: &[u8]) -> String {
    if format_id == CF_UNICODETEXT {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
        String::from_utf8_lossy(&data[..end]).into_owned()
    }
}

/// The audio input driver, its log and its options.
type AudioInputRig = (
    AudioInputClient,
    Rc<RefCell<Vec<String>>>,
    AudioInputOptions,
);

/// The hosted channels of one run.
#[allow(clippy::struct_excessive_bools)] // independent progress flags of the opt-in drivers
pub struct Channels {
    host: ChannelHost,
    egfx: Option<EgfxClient>,
    live: Option<LiveDvc>,
    dvc_trace: bool,
    static_ids: Vec<u16>,
    dvc_names: Vec<(u32, String)>,
    dvc_pending: Vec<(u32, u64)>,
    disp: Option<crate::script::DispShared>,
    share_stats: Option<Rc<Cell<ShareStats>>>,
    clip_in: Option<String>,
    clip_out: Option<PathBuf>,
    clip_out_created: bool,
    view_clipboard: bool,
    view_clip_received: Option<String>,
    trace: Option<Rc<RefCell<TraceLog>>>,
    clip_announced: bool,
    rig: Option<crate::devices::DeviceRig>,
    pnp: Option<crate::devices::PnpRig>,
    audio_dvc: Option<rdpsnd::SndDvc>,
    audio_in: Option<AudioInputRig>,
    audio_in_sent: bool,
    audio_in_channel: Option<u32>,
    compdesk: bool,
    rail_cfg: Option<RailOptions>,
    rail_log: Rc<RefCell<Vec<String>>>,
    rail_exec_sent: bool,
    rail_handshake_ms: Option<u64>,
    rail_probe_sent: bool,
    rail_level_set: bool,
    /// What happened.
    pub report: ChannelReport,
}

impl std::fmt::Debug for Channels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Channels({:?}, contents redacted)",
            self.report.requested
        )
    }
}

fn hex_of(m: &[u8]) -> String {
    let mut s = String::with_capacity(m.len() * 2);
    for b in m {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn pcm_formats() -> Vec<AudioFormat> {
    [
        (2, 44_100, 16),
        (2, 22_050, 16),
        (1, 22_050, 16),
        (1, 11_025, 8),
    ]
    .into_iter()
    .filter_map(|(c, r, b)| AudioFormat::pcm(c, r, b).ok())
    .collect()
}

fn egfx_config(only: Option<u8>) -> Result<EgfxConfig, String> {
    let all = [
        (10, CapSet::V10(0)),
        (81, CapSet::V81(CAPS_FLAG_SMALL_CACHE)),
        (8, CapSet::V8(0)),
    ];
    EgfxConfig::new(
        all.into_iter()
            .filter(|(v, _)| only.is_none_or(|o| o == *v))
            .map(|(_, c)| c)
            .collect(),
    )
    .map_err(|e| format!("graphics pipeline configuration: {e}"))
}

/// Reads `--clipboard-in`: UTF-8 text of at most [`MAX_CLIPBOARD`] octets.
fn read_clip_in(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("--clipboard-in: cannot read the file: {}", e.kind()))?;
    if bytes.len() > MAX_CLIPBOARD {
        return Err("--clipboard-in: the file is larger than 1 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "--clipboard-in: the file is not UTF-8 text".into())
}

fn endpoint_text(e: &HostError) -> String {
    // The library's errors carry static text and numeric ids; the channel name is its own.
    format!("{e}")
}

impl Channels {
    /// Builds the host for `opts`. `Ok(None)` when no channel is asked for.
    ///
    /// # Errors
    /// A message (naming the option, never the path) when the `--clipboard-in` file or the `--share-dir` directory
    /// cannot be used, or a driver refuses its configuration.
    #[allow(clippy::too_many_lines)] // one flat list of the opt-in channels
    pub fn new(opts: &ChannelOptions) -> Result<Option<Self>, String> {
        if !opts.any() {
            return Ok(None);
        }
        let mut host = ChannelHost::new();
        let mut report = ChannelReport::default();
        let mut egfx = None;
        let mut share_stats = None;
        let mut clip_in = None;

        if opts.clipboard_out.is_some()
            || opts.clipboard_in.is_some()
            || opts.view_clipboard
            || opts.clipboard_join
        {
            if let Some(p) = &opts.clipboard_in {
                clip_in = Some(read_clip_in(p)?);
            }
            let policy = ClipPolicy {
                max_format_data: MAX_CLIPBOARD * 2 + 2,
                ..ClipPolicy::default()
            };
            let session = ClipSession::new(Role::Client, policy)
                .map_err(|e| format!("clipboard configuration: {e}"))?;
            host.attach(ClipChannel::NAME, Box::new(ClipChannel::new(session)))
                .map_err(|e| endpoint_text(&e))?;
        }
        let mut rig = None;
        if opts.share_dir.is_some() || opts.devices.any_rdpdr() {
            // Devices without a drive: the session needs a backend type, and none of its calls is made when no drive
            // is announced, so the temporary directory is only a value.
            let dir = opts.share_dir.clone().unwrap_or_else(std::env::temp_dir);
            let backend = ReadOnlyDir::new(&dir)?;
            let drives = if opts.share_dir.is_some() {
                share_stats = Some(backend.stats());
                vec![DriveSpec {
                    device_id: SHARE_DEVICE_ID,
                    name: SHARE_NAME.into(),
                    read_only: true,
                }]
            } else {
                Vec::new()
            };
            let mut session = rdpdr::Session::new(backend, rdpdr::Policy::default(), drives)
                .map_err(|e| format!("drive configuration: {e}"))?;
            if opts.devices.any_rdpdr() {
                rig = Some(crate::devices::DeviceRig::attach(
                    &mut session,
                    &opts.devices,
                )?);
            }
            host.attach(
                DriveChannel::<ReadOnlyDir>::NAME,
                Box::new(DriveChannel::new(session)),
            )
            .map_err(|e| endpoint_text(&e))?;
        }
        if opts.audio {
            let client = SndClient::new(rdpsnd::Policy {
                formats: pcm_formats(),
                ..rdpsnd::Policy::default()
            })
            .map_err(|e| format!("audio configuration: {e}"))?;
            host.attach(SndChannel::NAME, Box::new(SndChannel::new(client)))
                .map_err(|e| endpoint_text(&e))?;
        }
        let rail_log = Rc::new(RefCell::new(Vec::new()));
        if let Some(r) = &opts.rail {
            let client = RailClient::new(rail::Policy {
                build_number: r.build,
                client_status: r.status,
                rail_level: r.level,
                ..rail::Policy::default()
            });
            host.attach(RailChannel::NAME, Box::new(RailChannel::new(client)))
                .map_err(|e| endpoint_text(&e))?;
        }
        let mut live = None;
        let mut pnp = None;
        let mut audio_in = None;
        let mut audio_dvc = None;
        if opts.graphics() || opts.live.any() || opts.devices.pnp || opts.audio_input.is_some() {
            let mut manager = DvcManager::new(DvcLimits::default());
            if opts.devices.pnp {
                pnp = Some(crate::devices::PnpRig::register(&mut manager)?);
            }
            if opts.graphics() {
                let config = egfx_config(opts.egfx_caps)?;
                let client = match &opts.avc420_record {
                    Some(dir) => {
                        let recorder = crate::avcrecord::Recorder::create(dir).map_err(|e| {
                            format!("--avc420-record: cannot use the directory: {}", e.kind())
                        })?;
                        EgfxClient::with_avc420_decoder(config, Box::new(recorder))
                    }
                    None => EgfxClient::new(config),
                };
                manager
                    .register(egfx::CHANNEL_NAME, client.handler_with_initial_messages())
                    .map_err(|e| format!("graphics pipeline registration: {e}"))?;
                egfx = Some(client);
            }
            if opts.audio {
                // The server uses `AUDIO_PLAYBACK_DVC` when `drdynvc` is there, and the static `RDPSND` otherwise.
                let dvc = rdpsnd::SndDvc::new(rdpsnd::Policy {
                    formats: pcm_formats(),
                    ..rdpsnd::Policy::default()
                })
                .map_err(|e| format!("audio configuration: {e}"))?;
                dvc.register(&mut manager)
                    .map_err(|e| format!("audio registration: {e}"))?;
                audio_dvc = Some(dvc);
            }
            if let Some(a) = &opts.audio_input {
                let log = Rc::new(RefCell::new(Vec::new()));
                let mic = FakeMic {
                    log: Rc::clone(&log),
                    refuse: a.refuse,
                };
                let client = AudioInputClient::new(a.version, pcm_formats(), Box::new(mic))
                    .map_err(|e| format!("audio input configuration: {e}"))?;
                let handler = LoggedHandler {
                    inner: client.handler(),
                    log: Rc::clone(&log),
                };
                manager
                    .register(rdpeai::CHANNEL_NAME, Box::new(handler))
                    .map_err(|e| format!("audio input registration: {e}"))?;
                audio_in = Some((client, log, a.clone()));
            }
            if opts.live.any() {
                let probes = LiveDvc::new(&opts.live);
                probes.register(&mut manager)?;
                live = Some(probes);
            }
            host.attach(DvcChannel::NAME, Box::new(DvcChannel::new(manager)))
                .map_err(|e| endpoint_text(&e))?;
        }
        let mut disp = None;
        if opts.disp {
            let state = crate::script::DispShared::default();
            let handler = Box::new(crate::script::DispHandler(Rc::clone(&state)));
            if let Some(dvc) = host.endpoint_mut::<DvcChannel>(DvcChannel::NAME) {
                dvc.manager_mut()
                    .register(rdpkit::disp::CHANNEL_NAME.as_bytes(), handler)
                    .map_err(|e| format!("display control registration: {e}"))?;
            } else {
                let mut manager = DvcManager::new(DvcLimits::default());
                manager
                    .register(rdpkit::disp::CHANNEL_NAME.as_bytes(), handler)
                    .map_err(|e| format!("display control registration: {e}"))?;
                host.attach(DvcChannel::NAME, Box::new(DvcChannel::new(manager)))
                    .map_err(|e| endpoint_text(&e))?;
            }
            disp = Some(state);
        }
        report.requested = host.requests().into_iter().map(|(n, _)| n).collect();
        let trace = opts
            .trace
            .then(|| Rc::new(RefCell::new(TraceLog::default())));
        if trace.is_some() || rig.is_some() || opts.rail.is_some() {
            let log = trace.clone();
            let rig = rig.clone();
            let rail_on = opts.rail.is_some();
            let rail_log = Rc::clone(&rail_log);
            host.set_send_tap(move |name, m| {
                if rail_on && name == rail::CHANNEL_NAME {
                    rail_log.borrow_mut().push(format!("tx RAIL {}", hex_of(m)));
                }
                if let Some(log) = &log {
                    log.borrow_mut().add("tx", name, m);
                }
                if let (Some(r), rdpdr::CHANNEL_NAME) = (&rig, name) {
                    r.tx(m);
                }
            });
        }
        Ok(Some(Self {
            host,
            egfx,
            live,
            dvc_trace: opts.dvc_trace,
            static_ids: Vec::new(),
            dvc_names: Vec::new(),
            dvc_pending: Vec::new(),
            disp,
            share_stats,
            clip_in,
            clip_out: opts.clipboard_out.clone(),
            view_clipboard: opts.view_clipboard,
            view_clip_received: None,
            clip_out_created: false,
            trace,
            clip_announced: false,
            rig,
            pnp,
            audio_dvc,
            audio_in,
            audio_in_sent: false,
            audio_in_channel: None,
            compdesk: opts.compdesk,
            rail_cfg: opts.rail.clone(),
            rail_log,
            rail_exec_sent: false,
            rail_handshake_ms: None,
            rail_probe_sent: false,
            rail_level_set: false,
            report,
        }))
    }

    /// Requests the channels in the session's Connect Initial (`Session::set_static_channels`, and raw dynamic
    /// channel messages when `drdynvc` is attached).
    ///
    /// # Errors
    /// What the session refuses with.
    pub fn configure(&self, session: &mut Session) -> Result<(), rdpkit::Error> {
        self.host.configure(session)?;
        if let Some(r) = &self.rail_cfg {
            session.set_remote_programs(
                RemoteProgramsCaps {
                    rail_support_level: r.level,
                },
                WindowListCaps {
                    wnd_support_level: r.window_level,
                    num_icon_caches: 3,
                    num_icon_cache_entries: 12,
                },
                r.hidef,
            )?;
        }
        Ok(())
    }

    /// Offers one session event to the host. `true` when a hosted channel consumed it (the caller must not pass it on
    /// to the screen).
    pub fn handle_event(&mut self, session: &mut Session, now_ms: u64, event: &Event) -> bool {
        if self.dvc_trace {
            self.trace_dvc(event, now_ms);
        }
        if let Event::ChannelData { channel_id, data } = event {
            if self.trace.is_some() || self.rig.is_some() {
                if let Some(name) = session.static_channel_name(*channel_id) {
                    if let Some(log) = &self.trace {
                        log.borrow_mut().add("rx", &name, data);
                    }
                    if let (Some(r), rdpdr::CHANNEL_NAME) = (&self.rig, name.as_str()) {
                        r.rx(data);
                    }
                }
            }
        }
        if self.rail_cfg.is_some() {
            self.rail_observe(session, event);
        }
        if self.compdesk {
            if let Event::ServerCapabilities { capabilities, .. } = event {
                let types: Vec<String> = capabilities
                    .iter()
                    .map(|c| format!("{:#06x}", c.cap_type()))
                    .collect();
                let comp = capabilities
                    .iter()
                    .find(|c| matches!(c, rdpkit::caps::CapabilitySet::CompDesk(_)))
                    .map_or_else(|| "absent".to_string(), |c| format!("{c:?}"));
                self.report.compdesk.push(format!(
                    "server capability sets [{}], desktop composition: {comp}",
                    types.join(",")
                ));
            }
            if let Event::Orders(list) = event {
                for o in list {
                    if let rdpkit::orders::Order::CompDesk(c) = o {
                        let octets = c.encode().map(|b| hex_of(&b)).unwrap_or_default();
                        if self.report.compdesk.len() < 500 {
                            self.report.compdesk.push(format!("t={now_ms} {octets}"));
                        }
                    }
                }
            }
        }
        match self.host.handle_event(session, now_ms, event) {
            Ok(consumed) => consumed,
            Err(e) => {
                self.refuse(&endpoint_text(&e));
                matches!(e, HostError::Endpoint { .. })
            }
        }
    }

    /// One line per server `drdynvc` message: the command, the channel and its name, the lengths, and for the graphics
    /// pipeline the command identifiers of the RDPGFX PDUs of an uncompressed message. No payload octet is written.
    fn trace_dvc(&mut self, event: &Event, now_ms: u64) {
        use rdpkit::dvc::{DvcPdu, Sender};
        if let Event::BasicSettingsExchanged {
            static_channel_ids, ..
        } = event
        {
            self.static_ids.clone_from(static_channel_ids);
            return;
        }
        let Event::ChannelData { channel_id, data } = event else {
            return;
        };
        let names = self.host.requests();
        let is_dvc = self
            .static_ids
            .iter()
            .position(|i| i == channel_id)
            .and_then(|i| names.get(i))
            .is_some_and(|(n, _)| n == DvcChannel::NAME);
        if !is_dvc || self.report.dvc_trace.len() >= 2000 {
            return;
        }
        let line = match DvcPdu::decode(data, Sender::Server) {
            Ok(DvcPdu::CapsRequest(c)) => format!("caps_request {c:?}"),
            Ok(DvcPdu::CreateRequest {
                channel_id,
                priority,
                name,
            }) => {
                let name = String::from_utf8_lossy(&name).into_owned();
                let l = format!("create_request id={channel_id} pri={priority} name={name}");
                self.dvc_names.push((channel_id, name));
                l
            }
            Ok(DvcPdu::Data { channel_id, data }) => {
                let len = data.len() as u64;
                if let Some(p) = self
                    .dvc_pending
                    .iter_mut()
                    .find(|p| p.0 == channel_id && p.1 > 0)
                {
                    p.1 = p.1.saturating_sub(len);
                    format!("data_cont id={channel_id} len={len} remaining={}", p.1)
                } else {
                    format!(
                        "data id={channel_id}{} len={len}{}",
                        self.gfx_summary(channel_id, &data),
                        self.name_suffix(channel_id)
                    )
                }
            }
            Ok(DvcPdu::DataFirst {
                channel_id,
                total_length,
                data,
            }) => {
                self.dvc_pending.retain(|p| p.0 != channel_id);
                self.dvc_pending.push((
                    channel_id,
                    u64::from(total_length).saturating_sub(data.len() as u64),
                ));
                format!(
                    "data_first id={channel_id}{} total={total_length} len={}",
                    self.gfx_summary(channel_id, &data),
                    data.len()
                )
            }
            Ok(DvcPdu::Close { channel_id }) => {
                format!("close id={channel_id}{}", self.name_suffix(channel_id))
            }
            Ok(other) => {
                let s = format!("{other:?}");
                s.split([' ', '(', '{']).next().unwrap_or("pdu").to_string()
            }
            Err(e) => format!("undecodable len={} ({e})", data.len()),
        };
        self.report.dvc_trace.push(format!("t={now_ms} rx {line}"));
    }

    /// ` name=...` of the most recent create request for `channel_id` (ids are reused), or nothing.
    fn name_suffix(&self, channel_id: u32) -> String {
        self.dvc_names
            .iter()
            .rev()
            .find(|(i, _)| *i == channel_id)
            .map_or_else(String::new, |(_, n)| format!(" name={n}"))
    }

    fn gfx_summary(&self, channel_id: u32, data: &[u8]) -> String {
        let is_gfx = self
            .dvc_names
            .iter()
            .any(|(i, n)| *i == channel_id && n.as_bytes() == egfx::CHANNEL_NAME);
        if !is_gfx {
            return String::new();
        }
        // RDPGFX_HEADER: cmdId u16, flags u16, pduLength u32. Segmented (compressed) data begins with 0xE0 or 0xE1.
        if let Some(d @ (0xE0 | 0xE1)) = data.first() {
            return format!(" gfx=segmented(descriptor {d:#04x})");
        }
        let mut ids = Vec::new();
        let mut at = 0usize;
        while at + 8 <= data.len() && ids.len() < 16 {
            let cmd = u16::from_le_bytes([data[at], data[at + 1]]);
            let len = u32::from_le_bytes([data[at + 4], data[at + 5], data[at + 6], data[at + 7]]);
            ids.push(format!("{cmd:#06x}/{len}"));
            match usize::try_from(len) {
                Ok(n) if n >= 8 => at += n,
                _ => break,
            }
        }
        format!(" gfx={}", ids.join(","))
    }

    /// The `drdynvc` endpoint, when it is hosted: the multitransport driver hands the data of a tunnel to its manager
    /// and takes what the manager routed to a tunnel.
    pub fn dvc_channel_mut(&mut self) -> Option<&mut DvcChannel> {
        self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME)
    }

    /// The Display Control state, when it is hosted.
    #[must_use]
    pub fn disp_state(&self) -> Option<crate::script::DispShared> {
        self.disp.clone()
    }

    /// Sends what the script queued on the Display Control channel.
    fn service_disp(&mut self) {
        let Some(state) = self.disp.clone() else {
            return;
        };
        let (channel, out) = {
            let mut s = state.borrow_mut();
            (s.channel, std::mem::take(&mut s.outgoing))
        };
        let Some(id) = channel else {
            return;
        };
        let mut errors = Vec::new();
        if let Some(dvc) = self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME) {
            for m in out {
                if let Err(e) = dvc.queue_message(id, &m) {
                    errors.push(format!("{e}"));
                }
            }
        }
        for e in errors {
            self.refuse(&e);
        }
    }

    /// Logs the RAIL channel's incoming octets and hands the windowing orders of the update stream to the driver.
    fn rail_observe(&mut self, session: &Session, event: &Event) {
        match event {
            Event::ChannelData { channel_id, data } => {
                if session.static_channel_name(*channel_id).as_deref() == Some(rail::CHANNEL_NAME) {
                    self.rail_log
                        .borrow_mut()
                        .push(format!("rx RAIL {}", hex_of(data)));
                }
            }
            Event::Orders(list) => {
                for o in list {
                    let rdpkit::orders::Order::Window(w) = o else {
                        continue;
                    };
                    let octets = w.encode().map(|b| hex_of(&b)).unwrap_or_default();
                    self.rail_log
                        .borrow_mut()
                        .push(format!("window-order {octets}"));
                    if let Some(rail) = self.host.endpoint_mut::<RailChannel>(RailChannel::NAME) {
                        match rail.client_mut().window_order(w) {
                            Ok(ev) => {
                                for e in ev {
                                    self.rail_log.borrow_mut().push(format!("event {e:?}"));
                                }
                            }
                            Err(e) => self
                                .rail_log
                                .borrow_mut()
                                .push(format!("window-order refused: {e:?}")),
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// The playback channel over `drdynvc`: counts and confirms the samples like the static one.
    fn service_audio_dvc(&mut self, now_ms: u64) {
        let Some(dvc) = &self.audio_dvc else {
            return;
        };
        dvc.set_time_ms(u32::try_from(now_ms & 0xFFFF_FFFF).unwrap_or(0));
        for ev in dvc.take_events() {
            match ev {
                rdpsnd::Event::Negotiated { .. } => self.report.audio.negotiated = true,
                rdpsnd::Event::Trained => self.report.audio.trained = true,
                rdpsnd::Event::Closed => self.report.audio.closed = true,
                rdpsnd::Event::Sample(s) => {
                    self.report.audio.samples += 1;
                    self.report.audio.bytes += s.data.len() as u64;
                    let _ = dvc.confirm(s.block_no);
                }
                _ => {}
            }
        }
        let out = dvc.take_outgoing();
        if let (Some(id), Some(ch)) = (
            dvc.channel_id(),
            self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME),
        ) {
            for m in out {
                let _ = ch.queue_message(id, &m);
            }
        }
    }

    /// Keeps the audio input driver's events in the report and, once the device is open, sends a few packets of silence.
    fn service_audio_input(&mut self) {
        let Some((client, log, cfg)) = &self.audio_in else {
            return;
        };
        for e in client.take_events() {
            log.borrow_mut().push(format!("event {e:?}"));
        }
        if self.audio_in_channel.is_none() {
            self.audio_in_channel = client.channel_id();
        }
        if client.is_open() && !self.audio_in_sent {
            self.audio_in_sent = true;
            if let Some(open) = client.open_request() {
                let len = open.expected_packet_len().unwrap_or(0);
                for _ in 0..cfg.packets {
                    if let Err(e) = client.push_audio(vec![0u8; len]) {
                        log.borrow_mut().push(format!("push_audio refused: {e}"));
                        break;
                    }
                }
            }
        }
        let out = client.take_outgoing();
        let id = self.audio_in_channel;
        if let (Some(id), Some(dvc)) = (id, self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME))
        {
            for m in out {
                log.borrow_mut().push(format!("tx {}", hex_of(&m)));
                if let Err(e) = dvc.queue_message(id, &m) {
                    log.borrow_mut().push(format!("queue refused: {e}"));
                }
            }
        }
        self.report.audio_input.lines.clone_from(&log.borrow());
    }

    /// Starts the program after the handshake and keeps the driver's events in the report.
    fn service_rail(&mut self, session: &Session, now_ms: u64) {
        let Some(cfg) = self.rail_cfg.clone() else {
            return;
        };
        let Some(rail) = self.host.endpoint_mut::<RailChannel>(RailChannel::NAME) else {
            return;
        };
        if !self.rail_level_set {
            if let Some(caps) = session.server_remote_programs() {
                rail.client_mut()
                    .set_server_rail_level(caps.rail_support_level);
                self.rail_level_set = true;
                self.rail_log.borrow_mut().push(format!(
                    "server remote programs level {:#x}, window list {:?}",
                    caps.rail_support_level,
                    session.server_window_list()
                ));
            }
        }
        let mut errors = Vec::new();
        let mut handshook = false;
        for ev in rail.take_events() {
            if matches!(ev, rail::Event::Handshake { .. }) {
                handshook = true;
            }
            self.rail_log.borrow_mut().push(format!("event {ev:?}"));
        }
        if handshook {
            self.rail_handshake_ms = Some(now_ms);
        }
        if self
            .rail_handshake_ms
            .is_some_and(|t| now_ms >= t + cfg.exec_delay_ms)
            && !self.rail_exec_sent
        {
            self.rail_exec_sent = true;
            if cfg.sysparams {
                let screen = rail::Rect16 {
                    left: 0,
                    top: 0,
                    right: 1023,
                    bottom: 767,
                };
                let work = rail::Rect16 {
                    bottom: 727,
                    ..screen
                };
                let bar = rail::Rect16 { top: 728, ..screen };
                for p in [
                    rail::ClientSysParam::DragFullWindows(false),
                    rail::ClientSysParam::KeyboardCues(false),
                    rail::ClientSysParam::KeyboardPref(false),
                    rail::ClientSysParam::MouseButtonSwap(false),
                    rail::ClientSysParam::WorkArea(work),
                    rail::ClientSysParam::DisplayChange(screen),
                    rail::ClientSysParam::TaskbarPos(bar),
                ] {
                    if let Err(e) = rail.send(now_ms, &rail::ClientPdu::SysParam(p)) {
                        errors.push(format!("rail: {e}"));
                    }
                }
            }
            let pdu = rail::ClientPdu::Exec(rail::ClientExec {
                flags: cfg.exec_flags,
                exe_or_file: WString::from_text(&cfg.program),
                working_dir: WString::from_text(&cfg.dir),
                arguments: WString::from_text(&cfg.args),
            });
            if cfg.probe {
                // A request the server must answer (MS-RDPERP 3.3.5.2.6.2): shows whether the channel is read at all.
                let _ = rail.send(now_ms, &rail::ClientPdu::LangBar { status: 0 });
            }
            if let Err(e) = rail.send(now_ms, &pdu) {
                errors.push(format!("rail: {e}"));
            }
        }
        if cfg.probe && !self.rail_probe_sent {
            if let Some(id) = rail.client().windows().window_ids().first().copied() {
                self.rail_probe_sent = true;
                for pdu in [
                    rail::ClientPdu::GetAppId { window_id: id },
                    rail::ClientPdu::Activate {
                        window_id: id,
                        enabled: true,
                    },
                ] {
                    if let Err(e) = rail.send(now_ms, &pdu) {
                        errors.push(format!("rail: {e}"));
                    }
                }
            }
        }
        rail.poll(now_ms);
        self.report.rail.lines.clone_from(&self.rail_log.borrow());
        for e in errors {
            self.refuse(&e);
        }
    }

    fn refuse(&mut self, why: &str) {
        if self.report.errors.len() < 32 {
            self.report.errors.push(why.to_string());
        }
    }

    /// Runs what the drivers' events ask for: the clipboard answers, the audio confirms, the graphics pipeline is
    /// painted on `screen`, the drive counters are read. Call after the events of a read were handled.
    ///
    /// Returns the number of screen errors it caused.
    pub fn service(&mut self, session: &mut Session, now_ms: u64, screen: &mut Screen) -> u64 {
        self.service_clipboard();
        self.service_audio(session, now_ms);
        self.service_drive();
        self.service_pnp();
        self.service_disp();
        self.service_rail(session, now_ms);
        self.service_audio_input();
        self.service_audio_dvc(now_ms);
        let errors = self.service_egfx(screen);
        self.service_live();
        if let Err(e) = self.host.pump(session) {
            self.refuse(&endpoint_text(&e));
        }
        if let Some(log) = &self.trace {
            self.report.trace.clone_from(&log.borrow().lines);
        }
        errors
    }

    fn service_clipboard(&mut self) {
        let Some(clip) = self.host.endpoint_mut::<ClipChannel>(ClipChannel::NAME) else {
            return;
        };
        let mut received: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut format_lists: Vec<Vec<RemoteFormat>> = Vec::new();
        let mut requested: Vec<u32> = Vec::new();
        for ev in clip.take_events() {
            match ev {
                clip_session::Event::RemoteFormats(list) => format_lists.push(list),
                clip_session::Event::Data { format_id, data } => {
                    received.push((format_id, data.into_vec()));
                }
                clip_session::Event::DataRequested { format_id } => requested.push(format_id),
                _ => {}
            }
        }
        self.report.clipboard.active = clip.session().is_active();
        let mut out: Vec<rdpkit::clip::ClipPdu> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for list in &format_lists {
            self.report.clipboard.format_lists += 1;
            // Only worth asking for when the text is going to a file or to the viewer.
            if self.clip_out.is_some() || self.view_clipboard {
                let pick = [CF_UNICODETEXT, CF_TEXT]
                    .into_iter()
                    .find(|want| list.iter().any(|f| f.id == *want));
                if let Some(id) = pick {
                    match clip.session_mut().request_data(id) {
                        Ok(p) => out.push(p),
                        Err(e) => errors.push(format!("clipboard: {e}")),
                    }
                }
            }
        }
        let mut to_write: Option<String> = None;
        for (format_id, data) in &received {
            let text = text_of(*format_id, data);
            self.report.clipboard.received += 1;
            self.report.clipboard.received_len = text.len();
            to_write = Some(text);
        }
        for format_id in requested {
            let reply = match (&self.clip_in, format_id) {
                (Some(text), CF_UNICODETEXT) => Some(unicode_text(text)),
                _ => None,
            };
            if reply.is_some() {
                self.report.clipboard.served += 1;
                self.report.clipboard.served_len = self.clip_in.as_ref().map_or(0, String::len);
            }
            match clip.session_mut().respond_data(format_id, reply) {
                Ok(p) => out.push(p),
                Err(e) => errors.push(format!("clipboard: {e}")),
            }
        }
        // The announcement of `--clipboard-in`, once the sequence is active.
        if self.clip_in.is_some() && !self.clip_announced && clip.session().is_active() {
            let announce = clip.session_mut().local_copy(&[LongFormatName {
                format_id: CF_UNICODETEXT,
                name: String::new(),
            }]);
            match announce {
                Ok(p) => {
                    out.push(p);
                    self.clip_announced = true;
                    self.report.clipboard.announced += 1;
                }
                Err(e) => errors.push(format!("clipboard: {e}")),
            }
        }
        for p in &out {
            if let Err(e) = clip.send(p) {
                errors.push(format!("{e}"));
            }
        }
        for e in errors {
            self.refuse(&e);
        }
        if let Some(text) = to_write {
            self.write_clipboard(&text);
            if self.view_clipboard {
                self.view_clip_received = Some(text);
            }
        }
    }

    /// The text the server copied since the last call, when the clipboard is hosted for the viewer.
    pub fn take_view_clipboard(&mut self) -> Option<String> {
        self.view_clip_received.take()
    }

    /// Makes `text` the clipboard of this side: it is announced at the next [`Self::service`] and served when asked.
    pub fn set_view_clipboard(&mut self, text: String) {
        if self.view_clipboard && text.len() <= MAX_CLIPBOARD {
            self.clip_in = Some(text);
            self.clip_announced = false;
        }
    }

    /// Writes the text the server copied to `--clipboard-out`: created new the first time (an existing file is never
    /// overwritten), rewritten by this run afterwards.
    fn write_clipboard(&mut self, text: &str) {
        let Some(path) = self.clip_out.clone() else {
            return;
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        if self.clip_out_created {
            opts.truncate(true);
        } else {
            opts.create_new(true);
        }
        let result = opts
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        match result {
            Ok(()) => {
                self.clip_out_created = true;
                self.report.clipboard.written = true;
            }
            Err(e) => self.refuse(&format!(
                "--clipboard-out: cannot write the file: {} (an existing file is never overwritten)",
                e.kind()
            )),
        }
    }

    fn service_audio(&mut self, session: &mut Session, now_ms: u64) {
        let Some(snd) = self.host.endpoint_mut::<SndChannel>(SndChannel::NAME) else {
            return;
        };
        let mut confirms: Vec<Vec<u8>> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for ev in snd.take_events() {
            match ev {
                rdpsnd::Event::Negotiated { .. } => self.report.audio.negotiated = true,
                rdpsnd::Event::Trained => self.report.audio.trained = true,
                rdpsnd::Event::Closed => self.report.audio.closed = true,
                rdpsnd::Event::Sample(s) => {
                    self.report.audio.samples += 1;
                    self.report.audio.bytes += s.data.len() as u64;
                    // Played (dropped): confirm so the server keeps sending.
                    let now32 = u32::try_from(now_ms & 0xFFFF_FFFF).unwrap_or(0);
                    match snd.client_mut().confirm(s.block_no, now32) {
                        Ok(pdu) => match pdu.encode() {
                            Ok(b) => confirms.push(b),
                            Err(e) => errors.push(format!("rdpsnd: {e}")),
                        },
                        Err(e) => errors.push(format!("rdpsnd: {e}")),
                    }
                }
                _ => {}
            }
        }
        for c in confirms {
            if let Some(log) = &self.trace {
                log.borrow_mut().add("tx", SndChannel::NAME, &c);
            }
            if let Err(e) = session.send_channel(SndChannel::NAME, &c) {
                errors.push(format!("rdpsnd: {e}"));
            }
        }
        for e in errors {
            self.refuse(&e);
        }
    }

    fn service_drive(&mut self) {
        let Some(drive) = self
            .host
            .endpoint_mut::<DriveChannel<ReadOnlyDir>>(DriveChannel::<ReadOnlyDir>::NAME)
        else {
            return;
        };
        // Smart card calls that finished on a thread of the backend; the answers go out with the next pump.
        let mut errors = Vec::new();
        if let Some(r) = &self.rig {
            for done in r.finished_cards(drive.session_mut()) {
                match done {
                    Ok(output) => drive.queue(output),
                    Err(e) => errors.push(e),
                }
            }
        }
        for ev in drive.take_events() {
            if let Some(r) = &self.rig {
                r.event(&ev);
            }
            match ev {
                rdpdr::Event::DevicesAnnounced { .. } if self.share_stats.is_some() => {
                    self.report.drive.announced = true;
                }
                rdpdr::Event::DeviceReply { device_id, status } if device_id == SHARE_DEVICE_ID => {
                    self.report.drive.accepted = status == rdpdr::NtStatus::SUCCESS;
                }
                _ => {}
            }
        }
        if let Some(s) = &self.share_stats {
            self.report.drive.stats = s.get();
        }
        if let Some(r) = &self.rig {
            self.report.devices = r.report();
        }
        for e in errors {
            self.refuse(&e);
        }
    }

    fn service_pnp(&mut self) {
        let Some(pnp) = &self.pnp else {
            return;
        };
        if let Some(dvc) = self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME) {
            pnp.service(dvc);
        }
        let r = pnp.report();
        let d = &mut self.report.devices;
        d.pnp = r.pnp;
        for (k, n) in r.calls {
            d.calls.insert(k, n);
        }
        d.devices.extend(r.devices);
    }

    fn service_live(&mut self) {
        let Some(live) = &mut self.live else {
            return;
        };
        let Some(dvc) = self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME) else {
            return;
        };
        let errors = live.service(dvc);
        self.report.live = live.report.clone();
        for e in errors {
            self.refuse(&e);
        }
    }

    fn service_egfx(&mut self, screen: &mut Screen) -> u64 {
        let Some(client) = &self.egfx else {
            return 0;
        };
        let mut errors = 0;
        let events = client.take_events();
        for e in &events {
            if let rdpkit::egfx_client::Event::GraphicsReset { width, height } = e {
                self.report.egfx.output = Some((*width, *height));
            }
        }
        for e in &events {
            use rdpkit::egfx_client::Event as E;
            let key = match e {
                E::GraphicsReset { width, height } => format!("graphics_reset {width}x{height}"),
                E::FrameAcknowledged { complete, .. } => {
                    format!("frame_acknowledged complete={complete}")
                }
                other => format!("{other:?}"),
            };
            *self.report.egfx.notes.entry(key).or_insert(0) += 1;
        }
        screen.count_egfx_events(&events);
        if screen.apply_egfx_client(client).is_err() {
            errors += 1;
        }
        for (k, n) in client.command_counts() {
            self.report.egfx.commands.insert(k.to_string(), n);
        }
        self.report.egfx.confirmed = client.confirmed().is_some();
        self.report.egfx.frames_decoded = client.frames_decoded();
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_option_hosts_no_channel() {
        let o = ChannelOptions::default();
        assert!(!o.any());
        assert!(Channels::new(&o).unwrap().is_none());
    }

    #[test]
    fn a_device_requests_its_channel_and_no_drive_is_announced_for_it() {
        use crate::devices::DeviceOptions;
        let want = |d: DeviceOptions| -> Vec<String> {
            Channels::new(&ChannelOptions {
                devices: d,
                ..ChannelOptions::default()
            })
            .unwrap()
            .unwrap()
            .report
            .requested
        };
        let none = DeviceOptions::default;
        assert_eq!(
            want(DeviceOptions {
                smartcard: true,
                ..none()
            }),
            ["rdpdr"]
        );
        assert_eq!(
            want(DeviceOptions {
                printer: Some("q".into()),
                serial: true,
                parallel: true,
                ..none()
            }),
            ["rdpdr"]
        );
        assert_eq!(
            want(DeviceOptions {
                pnp: true,
                ..none()
            }),
            ["drdynvc"]
        );
        // The drive report stays empty: only devices were announced.
        let c = Channels::new(&ChannelOptions {
            devices: DeviceOptions {
                smartcard: true,
                ..none()
            },
            ..ChannelOptions::default()
        })
        .unwrap()
        .unwrap();
        assert!(!c.report.drive.announced);
    }

    #[test]
    fn the_host_readers_without_a_backend_are_refused_not_faked() {
        use crate::devices::DeviceOptions;
        let e = Channels::new(&ChannelOptions {
            devices: DeviceOptions {
                host_smartcard: true,
                ..DeviceOptions::default()
            },
            ..ChannelOptions::default()
        })
        .unwrap_err();
        assert!(e.contains("rdpconnect-pcsc"), "{e}");
    }

    #[test]
    fn each_option_requests_exactly_its_channel() {
        let want = |o: ChannelOptions| -> Vec<String> {
            Channels::new(&o).unwrap().unwrap().report.requested
        };
        assert_eq!(
            want(ChannelOptions {
                audio: true,
                ..ChannelOptions::default()
            }),
            ["rdpsnd"]
        );
        assert_eq!(
            want(ChannelOptions {
                egfx: true,
                ..ChannelOptions::default()
            }),
            ["drdynvc"]
        );
        assert_eq!(
            want(ChannelOptions {
                clipboard_out: Some(std::env::temp_dir().join("rdpconnect-never-written")),
                ..ChannelOptions::default()
            }),
            ["cliprdr"]
        );
        let dir = std::env::temp_dir();
        assert_eq!(
            want(ChannelOptions {
                share_dir: Some(dir),
                ..ChannelOptions::default()
            }),
            ["rdpdr"]
        );
        assert_eq!(
            want(ChannelOptions {
                audio: true,
                egfx: true,
                ..ChannelOptions::default()
            }),
            ["rdpsnd", "drdynvc"]
        );
    }

    #[test]
    fn unicode_text_round_trips_and_stops_at_the_nul() {
        let t = "héllo \u{1F600}";
        let wire = unicode_text(t);
        assert_eq!(&wire[wire.len() - 2..], &[0, 0]);
        assert_eq!(text_of(CF_UNICODETEXT, &wire), t);
        let mut with_tail = wire.clone();
        with_tail.extend_from_slice(&[b'x', 0]);
        assert_eq!(text_of(CF_UNICODETEXT, &with_tail), t);
        assert_eq!(text_of(CF_TEXT, b"abc\0def"), "abc");
        assert_eq!(text_of(CF_TEXT, b"abc"), "abc");
    }

    #[test]
    fn a_missing_clipboard_in_file_is_refused_without_naming_it() {
        let e = Channels::new(&ChannelOptions {
            clipboard_in: Some(PathBuf::from("no-such-file-xyz.txt")),
            ..ChannelOptions::default()
        })
        .unwrap_err();
        assert!(!e.contains("no-such-file"), "{e}");
    }

    #[test]
    fn a_missing_share_dir_is_refused() {
        let e = Channels::new(&ChannelOptions {
            share_dir: Some(PathBuf::from("no-such-dir-xyz")),
            ..ChannelOptions::default()
        })
        .unwrap_err();
        assert!(
            e.contains("--share-dir") && !e.contains("no-such-dir"),
            "{e}"
        );
    }

    #[test]
    fn the_debug_of_channels_holds_no_content() {
        let c = Channels::new(&ChannelOptions {
            audio: true,
            ..ChannelOptions::default()
        })
        .unwrap()
        .unwrap();
        assert!(format!("{c:?}").contains("redacted"));
    }

    #[test]
    fn recording_avc420_offers_it_and_the_plain_pipeline_does_not() {
        use rdpkit::egfx::CAPS_FLAG_AVC420_ENABLED;
        let dir = std::env::temp_dir().join(format!("rdpconnect-avc-offer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let offers = |o: &ChannelOptions| {
            let c = Channels::new(o).unwrap().unwrap();
            assert_eq!(c.report.requested, ["drdynvc"]);
            c.egfx
                .unwrap()
                .advertised()
                .iter()
                .any(|s| matches!(s, CapSet::V81(f) if f & CAPS_FLAG_AVC420_ENABLED != 0))
        };
        assert!(!offers(&ChannelOptions {
            egfx: true,
            ..ChannelOptions::default()
        }));
        let record = ChannelOptions {
            avc420_record: Some(dir.clone()),
            ..ChannelOptions::default()
        };
        assert!(offers(&record));
        // The index of a run in progress is not overwritten, and the message names the option, not the path.
        let first = Channels::new(&record).unwrap();
        let e = Channels::new(&record).unwrap_err();
        assert!(
            e.contains("--avc420-record") && !e.contains("avc-offer"),
            "{e}"
        );
        drop(first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `--dvc-trace` writes the command, the channel and its name and the lengths of what the server sends on
    /// `drdynvc` and nothing from a payload; the commands of a graphics message are named by id and length.
    #[test]
    fn the_dvc_trace_names_commands_channels_and_lengths_and_no_content() {
        use rdpkit::dvc::{CapsRequest, DvcPdu};
        let mut c = Channels::new(&ChannelOptions {
            egfx: true,
            dvc_trace: true,
            ..ChannelOptions::default()
        })
        .unwrap()
        .unwrap();
        let ev = |data: Vec<u8>| Event::ChannelData {
            channel_id: 1004,
            data,
        };
        c.trace_dvc(
            &Event::BasicSettingsExchanged {
                io_channel_id: 1003,
                static_channel_ids: vec![1004],
            },
            1,
        );
        c.trace_dvc(
            &ev(DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap()),
            2,
        );
        c.trace_dvc(
            &ev(DvcPdu::CreateRequest {
                channel_id: 7,
                priority: 2,
                name: egfx::CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap()),
            3,
        );
        // One uncompressed RDPGFX_HEADER of 8 octets (cmdId 0x000b StartFrame is not needed: any id), then a payload
        // that must not be echoed.
        let mut gfx = vec![0x0b, 0x00, 0x00, 0x00, 12, 0, 0, 0];
        gfx.extend_from_slice(&[0xAA; 4]);
        c.trace_dvc(
            &ev(DvcPdu::Data {
                channel_id: 7,
                data: gfx,
            }
            .encode()
            .unwrap()),
            4,
        );
        // Data on a channel that is not the dynamic one is not traced.
        c.trace_dvc(
            &Event::ChannelData {
                channel_id: 1005,
                data: vec![1, 2, 3],
            },
            5,
        );
        let t = &c.report.dvc_trace;
        assert_eq!(t.len(), 3, "{t:?}");
        assert!(t[0].contains("caps_request V1"), "{t:?}");
        assert!(
            t[1].contains("create_request id=7 pri=2 name=Microsoft::Windows::RDS::Graphics"),
            "{t:?}"
        );
        assert!(t[2].contains("data id=7 gfx=0x000b/12 len=12"), "{t:?}");
        assert!(!t.join(" ").to_lowercase().contains("aa"), "{t:?}");
    }

    fn le16(v: u16) -> [u8; 2] {
        v.to_le_bytes()
    }
    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    /// The Server Core Capability Request of the Windows Server 2025 run (2026-12-05): five sets, versions 2, 1,
    /// 1, 2 and 1 (the general set is 44 octets long, the others 8).
    #[test]
    fn the_header_log_lists_the_capability_sets_of_the_servers_request() {
        let mut m = b"rDPS".to_vec();
        m.extend_from_slice(&le16(5));
        m.extend_from_slice(&le16(0));
        for (t, v) in [(1u16, 2u32), (2, 1), (3, 1), (4, 2), (5, 1)] {
            let len: u16 = if t == 1 { 44 } else { 8 };
            m.extend_from_slice(&le16(t));
            m.extend_from_slice(&le16(len));
            m.extend_from_slice(&le32(v));
            m.extend_from_slice(&vec![0; usize::from(len) - 8]);
        }
        let d = describe_header("rdpdr", &m);
        assert!(
            d.contains("PacketId=0x5350 caps=[1:v2,2:v1,3:v1,4:v2,5:v1]"),
            "{d}"
        );
    }

    #[test]
    fn the_header_log_names_the_io_request_fields_and_never_the_payload() {
        // A read: IRP header, then Length 0x10000 and Offset 0 (the request Windows sent for `copy`).
        let mut m = b"rDRI".to_vec();
        for v in [1u32, 0x14, 0, 3, 0, 0x10000, 0, 0] {
            m.extend_from_slice(&le32(v));
        }
        m.extend_from_slice(&[0xAB; 20]);
        let d = describe_header("rdpdr", &m);
        assert!(
            d.contains(
                "DeviceId=0x1 FileId=0x14 CompletionId=0x0 Major=0x3 Minor=0x0 Length=0x10000 Offset=0x0"
            ),
            "{d}"
        );
        assert!(!d.to_lowercase().contains("ab"), "{d}");
        // Query information: the class that Windows asked for after the basic and standard ones.
        let mut q = b"rDRI".to_vec();
        for v in [1u32, 0x14, 0, 5, 0, 35] {
            q.extend_from_slice(&le32(v));
        }
        assert!(describe_header("rdpdr", &q).contains("Major=0x5 Minor=0x0 FsInformationClass=35"));
        // A completion: its status.
        let mut c = b"rDCI".to_vec();
        for v in [1u32, 0, 0xC000_00BB] {
            c.extend_from_slice(&le32(v));
        }
        assert!(describe_header("rdpdr", &c).contains("IoStatus=0xc00000bb"));
        // Short or unknown input never panics.
        for n in 0..m.len() {
            let _ = describe_header("rdpdr", &m[..n]);
            let _ = describe_header("cliprdr", &m[..n]);
            let _ = describe_header("rdpsnd", &m[..n]);
        }
        assert_eq!(describe_header("other", b"abc"), "other len=3");
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn the_header_log_gives_clipboard_format_ids_and_audio_counts_without_names_or_samples() {
        // A Format List with long names: CF_UNICODETEXT with no name, and a private format with a name.
        let mut l = vec![2, 0, 0, 0];
        let mut body = Vec::new();
        body.extend_from_slice(&le32(13));
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&le32(0xC004));
        for u in "Native".encode_utf16() {
            body.extend_from_slice(&le16(u));
        }
        body.extend_from_slice(&[0, 0]);
        l.extend_from_slice(&le32(u32::try_from(body.len()).unwrap()));
        l.extend_from_slice(&body);
        let d = describe_header("cliprdr", &l);
        assert!(d.ends_with("formats=[13,49156]"), "{d}");
        assert!(!d.contains("Native"));
        let r = [4, 0, 0, 0, 4, 0, 0, 0, 13, 0, 0, 0];
        assert!(describe_header("cliprdr", &r).ends_with("formatId=13"));
        // Server Audio Formats and Version: two formats, version 8.
        let mut f = vec![7, 0, 0, 0];
        f.extend_from_slice(&[0; 12]);
        f.extend_from_slice(&le16(0));
        f.extend_from_slice(&le16(2));
        f.push(0);
        f.extend_from_slice(&le16(8));
        f.push(0);
        let d = describe_header("rdpsnd", &f);
        assert!(d.contains("NumberOfFormats=2 Version=8"), "{d}");
        // Wave2: the format number and the block number.
        let w = [
            0x0D, 0, 0, 0, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4,
        ];
        assert!(describe_header("rdpsnd", &w).contains("wFormatNo=1 cBlockNo=9"));
    }

    #[test]
    fn the_trace_keeps_the_first_lines_of_each_kind_and_every_distinct_status() {
        let mut log = TraceLog::default();
        let completion = |status: u32| {
            let mut c = b"rDCI".to_vec();
            for v in [1u32, 0, status] {
                c.extend_from_slice(&le32(v));
            }
            c
        };
        for _ in 0..100 {
            log.add("tx", "rdpdr", &completion(0));
        }
        log.add("tx", "rdpdr", &completion(0xC000_0022));
        assert_eq!(
            log.lines.len(),
            usize::try_from(TRACE_PER_KIND).unwrap() + 1
        );
        assert!(
            log.lines
                .last()
                .is_some_and(|l| l.contains("IoStatus=0xc0000022"))
        );
    }
}
