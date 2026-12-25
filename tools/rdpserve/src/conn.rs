//! One client connection, from the X.224 Connection Request to the end.
//!
//! [`serve_connection`] owns the socket and the order of the phases and hands the library what it documents:
//! `ServerSession::feed`, `poll_transmit`, `poll_event`, `attach_credssp` / `credssp_receive`, `security_upgrade_done`.
//! The phases are
//!
//! 1. the X.224 exchange in the clear (the library picks the protocol; this tool offers `CredSSP` only when an account is
//!    configured, TLS alone only on an explicit opt-in, no TLS at all only with `--no-tls`);
//! 2. the TLS handshake by tlskit ([`crate::tlsserver`]);
//! 3. `CredSSP` with NTLM over the TLS stream, one `TSRequest` per DER SEQUENCE;
//! 4. the library's connection sequence to the Active state;
//! 5. frames of the pattern, by Bitmap Updates or, when the client opens the graphics pipeline, by EGFX; input counted,
//!    clipboard text echoed, Refresh Rect, Suppress Output and Shutdown Request answered.
//!
//! The function never returns an `Err`: what went wrong is in [`Report::error`] beside the counts, in words that hold no
//! credential, key, clipboard octet, keystroke or pixel.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use rdpkit::caps::CapabilitySet;
use rdpkit::channel_host::HostError;
use rdpkit::disp;
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::egfx;
use rdpkit::fastpath::UpdateCode;
use rdpkit::input::{FastPathEvent, InputEvent};
use rdpkit::rdpdr_server::{self, Server as DriveServer};
use rdpkit::rdpsnd::{self, SndServer};
use rdpkit::server_channel_host::{
    DriveServerChannel, DvcServerChannel, ServerChannelHost, SndServerChannel,
};
use rdpkit::server_session::{
    PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX, PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession,
    ServerState,
};
use rdpkit::session::default_capabilities;
use rdpkit::update::SuppressOutput;
use tlskit_io::DriveError;
use tlskit_io::tcp::TcpDriver;

use crate::auth::{self, Account};
use crate::cert::Identity;
use crate::channels::{
    AudioStats, ClipboardEndpoint, ShareProbe, ShareReport, ToneState, tone_format,
};
use crate::clipboard::ClipStats;
use crate::disp::DispServer;
use crate::display::{self, EgfxChannel, EgfxCodec, Painter};
use crate::log::Log;
use crate::tlsserver::{self, Engine, TlsSetup, Versions};

/// `FASTPATH_OUTPUT_SUPPORTED` in the General capability set's `extraFlags`.
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// `NO_BITMAP_COMPRESSION_HDR` in the General capability set's `extraFlags` (MS-RDPBCGR 2.2.7.1.1).
const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;
/// How long a read waits when nothing else is due.
const POLL: Duration = Duration::from_millis(40);
/// The most octets coalesced into one write.
const COALESCE: usize = 48 * 1024;
/// The most octets of unparsed `TSRequest` kept.
const MAX_TS_REQUEST: usize = 1 << 20;
/// MS-RDPEDYC 3.3.2: the server waits ten seconds for the capabilities response.
const DVC_CAPS_TIMEOUT: Duration = Duration::from_secs(10);

/// Octets of each PDU shown by `--trace`.
const TRACE_HEAD: usize = 14;

/// What protects the connection.
pub enum Security {
    /// Standard RDP Security with no encryption: no TLS, no authentication. Loopback tests and nothing else.
    NoTls,
    /// TLS with the identity's certificate; `CredSSP` when an account is given, TLS alone otherwise.
    Tls {
        /// The certificate and key.
        identity: Identity,
        /// The versions served.
        versions: Versions,
        /// The one account; `None` means no authentication (an explicit opt-in the caller has already checked).
        account: Option<Account>,
    },
}

/// What the caller decides about one connection.
pub struct ServeOptions {
    /// The protection.
    pub security: Security,
    /// Desktop width.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// Bitmap Update colour depth: 16 or 24.
    pub depth: u16,
    /// Frames per second.
    pub fps: u32,
    /// Stop after this many frames (0 means until the client leaves).
    pub frames: u32,
    /// After the last frame, wait this long for the client's acknowledgements, then disconnect.
    pub linger: Duration,
    /// Offer the graphics pipeline when the client opens `drdynvc`.
    pub egfx: bool,
    /// The graphics pipeline coding.
    pub egfx_codec: EgfxCodec,
    /// Confirm only this capability set version (`None`: the highest the client lists).
    pub egfx_version: Option<u32>,
    /// How long to wait for the graphics pipeline before falling back to Bitmap Updates.
    pub egfx_wait: Duration,
    /// Serve the Display Control channel on `drdynvc` (`--disp`): send its capabilities, and resize the desktop to a valid
    /// monitor layout the client sends. Off by default. With the graphics pipeline in use the layout is counted and
    /// logged but not applied (no `ResetGraphics` here).
    pub disp: bool,
    /// Serve the clipboard channel.
    pub clipboard: bool,
    /// Send a generated tone on the audio output channel (`RDPSND`) when the client requests it. Off by default.
    pub audio_tone: bool,
    /// List the drives the client redirects (`RDPDR`) when it requests the channel. Off by default.
    pub share: bool,
    /// With `share`: read this file of the first drive and report its length and checksum. Implies `share`.
    pub share_read: Option<String>,
    /// The longest the connection may take to reach the Active state.
    pub connect_timeout: Duration,
    /// The computer name in the NTLM challenge.
    pub computer_name: String,
    /// Stop the picture at this frame number (a lab aid).
    pub freeze_at: Option<u32>,
    /// Write the frozen frame to this PNG file when it is committed. Needs `freeze_at`.
    pub screen_png: Option<String>,
    /// Log the size and the first octets of every PDU: the TPKT, X.224 and MCS headers and no payload.
    pub trace: bool,
}

impl ServeOptions {
    /// Defaults: 1024x768 at 24 bits, 10 frames a second without end, EGFX with `ClearCodec`, clipboard on.
    #[must_use]
    pub fn new(security: Security) -> Self {
        Self {
            security,
            width: 1024,
            height: 768,
            depth: 24,
            fps: 10,
            frames: 0,
            linger: Duration::from_millis(600),
            egfx: true,
            egfx_codec: EgfxCodec::Clear,
            egfx_version: None,
            egfx_wait: Duration::from_millis(2500),
            disp: false,
            clipboard: true,
            audio_tone: false,
            share: false,
            share_read: None,
            connect_timeout: Duration::from_secs(30),
            computer_name: "RDPSERVE".into(),
            trace: false,
            freeze_at: None,
            screen_png: None,
        }
    }

    /// The colour depth of the Bitmap Updates and of the Bitmap capability set: 32 when the graphics pipeline is offered,
    /// else `depth`. A Windows client that was told 32 bits in the capability set drops the connection on a 24 bit
    /// Bitmap Update (live, 2026-12-05: the fall-back after a capability set the server did not confirm), and one that
    /// was told 24 refuses the graphics pipeline (see [`server_capabilities`]), so the two must agree and the pipeline
    /// decides.
    #[must_use]
    pub fn bitmap_depth(&self) -> u16 {
        if self.egfx { 32 } else { self.depth }
    }

    fn enhanced_protocols(&self) -> u32 {
        match &self.security {
            Security::NoTls => 0,
            Security::Tls {
                account: Some(_), ..
            } => PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
            Security::Tls { account: None, .. } => PROTOCOL_SSL,
        }
    }
}

/// Counts of what the client sent, by kind. Never the contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputCounts {
    /// Key events (scancode or Unicode, press or release).
    pub keys: u32,
    /// Pointer events (move, button, wheel).
    pub mouse: u32,
    /// Synchronize and other events.
    pub other: u32,
}

/// The capability sets of the Demand Active.
///
/// `preferredBitsPerPixel` of the Bitmap set is 32 whenever the graphics pipeline is offered, and the Bitmap Update depth
/// otherwise. A Windows client (mstscax from Windows Server 2025, 2026-12-05) that is offered a 24 bit session answers the
/// pipeline's capability confirmation with `GfxEventConfirmCapsFailed` (client log event 226, disconnect reason 3334) and
/// logs "software memory for the frame buffer"; with 32 it logs "hardware memory" and runs the pipeline. The Bitmap Updates
/// of the fall-back keep their own depth in each header.
#[must_use]
pub fn server_capabilities(opts: &ServeOptions) -> Vec<CapabilitySet> {
    let mut caps = default_capabilities(opts.width, opts.height);
    for c in &mut caps {
        if let CapabilitySet::Bitmap(b) = c {
            b.preferred_bits_per_pixel = opts.bitmap_depth();
        }
    }
    caps
}

/// Whether the client's General capability set carries `NO_BITMAP_COMPRESSION_HDR`.
fn client_omits_compression_header(capabilities: &[CapabilitySet]) -> bool {
    capabilities.iter().any(
        |c| matches!(c, CapabilitySet::General(g) if g.extra_flags & NO_BITMAP_COMPRESSION_HDR != 0),
    )
}

/// What a connection did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// The protocol the Connection Confirm selected.
    pub selected_protocol: Option<u32>,
    /// `TLS 1.3` or `TLS 1.2`, when TLS ran.
    pub tls_version: Option<&'static str>,
    /// `CredSSP` finished with the client authenticated.
    pub credssp_complete: bool,
    /// The Client Info PDU arrived.
    pub client_info: bool,
    /// The session reached the Active state.
    pub active: bool,
    /// Frames sent (Bitmap or EGFX).
    pub frames: u32,
    /// Frames sent through the graphics pipeline.
    pub egfx_frames: u32,
    /// Frames the client acknowledged.
    pub egfx_acked: u32,
    /// Bitmap Update PDUs sent.
    pub bitmap_updates: u32,
    /// Display Control layouts that passed every check.
    pub disp_layouts: u32,
    /// Display Control messages refused.
    pub disp_rejected: u32,
    /// Desktop resizes applied (a Deactivate All and a Demand Active with the new size).
    pub resizes: u32,
    /// Input by kind.
    pub input: InputCounts,
    /// Refresh Rect requests.
    pub refresh_rects: u32,
    /// Suppress Output requests (either direction).
    pub suppress_requests: u32,
    /// A Shutdown Request arrived.
    pub shutdown_requested: bool,
    /// Clipboard counters.
    pub clip: ClipStats,
    /// The tone: what was sent and confirmed.
    pub audio: AudioStats,
    /// The client's drives and the file read, if one was asked for.
    pub share: ShareReport,
    /// Why the connection ended early, `None` for a clean end.
    pub error: Option<String>,
}

enum Link {
    Plain(TcpStream),
    Tls(Box<TcpDriver<Engine>>),
    Gone,
}

enum Recv {
    Data(Vec<u8>),
    Idle,
    Closed,
    Failed(String),
}

impl Link {
    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Plain(s) => s
                .write_all(bytes)
                .and_then(|()| s.flush())
                .map_err(|e| format!("write failed: {}", e.kind())),
            Self::Tls(d) => d.send(bytes).map_err(|e| match e {
                DriveError::Io(io) => format!("write failed: {}", io.kind()),
                other => format!("TLS send failed: {other}"),
            }),
            Self::Gone => Err("no connection".into()),
        }
    }

    fn recv(&mut self, wait: Duration) -> Recv {
        match self {
            Self::Plain(s) => {
                let _ = s.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
                let mut buf = vec![0u8; 16 * 1024];
                match s.read(&mut buf) {
                    Ok(0) => Recv::Closed,
                    Ok(n) => {
                        buf.truncate(n);
                        Recv::Data(buf)
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        Recv::Idle
                    }
                    Err(e) if is_reset(&e) => Recv::Closed,
                    Err(e) => Recv::Failed(format!("read failed: {}", e.kind())),
                }
            }
            Self::Tls(d) => match d.recv(wait.max(Duration::from_millis(1))) {
                Ok(Some(data)) => Recv::Data(data),
                Ok(None) | Err(DriveError::Closed | DriveError::Truncated) => Recv::Closed,
                Err(DriveError::Timeout) => Recv::Idle,
                Err(DriveError::Io(e)) if is_reset(&e) => Recv::Closed,
                Err(e) => Recv::Failed(format!("TLS: {e}")),
            },
            Self::Gone => Recv::Failed("no connection".into()),
        }
    }

    fn close(&mut self) {
        match self {
            Self::Tls(d) => {
                let _ = d.close();
            }
            Self::Plain(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::Gone => {}
        }
    }
}

fn is_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// The length of the first DER SEQUENCE in `buf` (header included), `None` while the header or the body is incomplete.
///
/// # Errors
/// A description for a first octet that is not a SEQUENCE tag, a length form longer than four octets or a length over
/// the `TSRequest` bound.
pub fn der_sequence_len(buf: &[u8]) -> Result<Option<usize>, String> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag != 0x30 {
        return Err("a TSRequest must be a DER SEQUENCE".into());
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return Err("unsupported DER length form".into());
        }
        let Some(octets) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        (
            octets
                .iter()
                .fold(0usize, |a, b| (a << 8) | usize::from(*b)),
            2 + n,
        )
    };
    if len > MAX_TS_REQUEST {
        return Err("the TSRequest is too large".into());
    }
    Ok((buf.len() >= header + len).then_some(header + len))
}

fn protocol_name(p: u32) -> &'static str {
    match p {
        0 => "Standard RDP Security (no TLS)",
        PROTOCOL_SSL => "TLS",
        PROTOCOL_HYBRID => "TLS with CredSSP",
        PROTOCOL_HYBRID_EX => "TLS with CredSSP and early user authorization",
        _ => "another protocol",
    }
}

struct Conn<'a> {
    opts: &'a ServeOptions,
    log: &'a Log,
    session: ServerSession,
    link: Link,
    report: Report,
    painter: Painter,
    mtlab: Option<crate::mtlab::MtLab>,
    fast_path: bool,
    /// The client's General set carries `NO_BITMAP_COMPRESSION_HDR`: compressed Bitmap Update rectangles go without the
    /// `TS_CD_HEADER`. A Windows client (mstscax from Windows Server 2025, 2026-12-05) that offers the bit disconnects
    /// (reason 3334, no log event) on the first rectangle compressed *with* the header although the rectangle's own flags
    /// say the header is present; without it, 127 frames ran. The reason is not known.
    no_comp_header: bool,
    // channels
    host: ServerChannelHost,
    t0: Instant,
    dvc_since: Option<Instant>,
    egfx_id: Option<u32>,
    disp_id: Option<u32>,
    dvc_name: Option<String>,
    clip_name: Option<String>,
    snd_name: Option<String>,
    drive_name: Option<String>,
    tone: ToneState,
    probe: ShareProbe,
    // pacing
    suppressed: bool,
    use_egfx: bool,
    active_at: Option<Instant>,
    next_tick: Instant,
    finish_at: Option<Instant>,
    done: bool,
}

impl Conn<'_> {
    fn fail(&mut self, why: impl Into<String>) {
        let why = why.into();
        self.log.line(&format!("ending: {why}"));
        self.report.error.get_or_insert(why);
        self.done = true;
    }

    /// Writes everything the session queued, coalesced.
    fn flush(&mut self) -> Result<(), String> {
        let mut batch: Vec<u8> = Vec::new();
        while let Some(p) = self.session.poll_transmit() {
            self.trace("tx", &p);
            batch.extend_from_slice(&p);
            if batch.len() >= COALESCE {
                self.link.send(&batch)?;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            self.link.send(&batch)?;
        }
        Ok(())
    }

    /// Header-only trace: the length and the first `TRACE_HEAD` octets, which hold the TPKT, X.224 and MCS headers and stop
    /// before the first octet of any Client Info PDU, so no credential can appear.
    fn trace(&self, dir: &str, bytes: &[u8]) {
        if self.opts.trace {
            let head: Vec<String> = bytes
                .iter()
                .take(TRACE_HEAD)
                .map(|b| format!("{b:02x}"))
                .collect();
            self.log
                .line(&format!("{dir} {} octets: {}", bytes.len(), head.join(" ")));
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Hands one session event to the channel host. `true` when a hosted channel consumed it.
    fn host_event(&mut self, ev: &ServerEvent) -> bool {
        let now = self.now_ms();
        match self.host.handle_event(&mut self.session, now, ev) {
            Ok(consumed) => consumed,
            Err(e) => {
                // The text names the channel and the library's static reason, never content.
                self.log.line(&format!("{e}"));
                if self.dvc_dead() {
                    self.log.line("dynamic channels ended");
                }
                matches!(e, HostError::Endpoint { .. })
            }
        }
    }

    /// Sends what the hosted drivers have queued.
    fn pump_host(&mut self) {
        if let Err(e) = self.host.pump(&mut self.session) {
            self.log.line(&format!("{e}"));
        }
    }

    fn dvc_channel(&mut self) -> Option<&mut DvcServerChannel> {
        let name = self.dvc_name.clone()?;
        self.host.endpoint_mut::<DvcServerChannel>(&name)
    }

    fn dvc_dead(&mut self) -> bool {
        self.dvc_channel().is_some_and(|d| d.manager().is_dead())
    }

    /// Whether the dynamic channel transport is attached and not ended.
    fn dvc_alive(&mut self) -> bool {
        self.dvc_channel().is_some_and(|d| !d.manager().is_dead())
    }

    fn egfx_state(&mut self) -> Option<&mut EgfxChannel> {
        let id = self.egfx_id?;
        self.dvc_channel()?
            .manager_mut()
            .handler_as_mut::<EgfxChannel>(id)
    }

    /// Attaches the drivers for the channels the client was granted and this run enables. Called with the granted
    /// names when the basic settings are exchanged; the host starts each one when the session is active.
    fn attach_channels(&mut self, granted: &[(String, u16)]) {
        let opts = self.opts;
        for (name, _) in granted {
            let attached = if name.eq_ignore_ascii_case("drdynvc") && (opts.egfx || opts.disp) {
                let mut dvc =
                    DvcServerChannel::new(DvcServerManager::new(DvcServerLimits::default()));
                let mut failed = None;
                if opts.egfx {
                    let handler = EgfxChannel::new(
                        opts.width,
                        opts.height,
                        opts.egfx_codec,
                        opts.egfx_version,
                    );
                    match dvc.create_channel(egfx::CHANNEL_NAME, 0, Box::new(handler)) {
                        Ok(id) => self.egfx_id = Some(id),
                        Err(e) => failed = Some(e.to_string()),
                    }
                }
                if opts.disp && failed.is_none() {
                    match dvc.create_channel(
                        disp::CHANNEL_NAME.as_bytes(),
                        0,
                        Box::new(DispServer::default()),
                    ) {
                        Ok(id) => self.disp_id = Some(id),
                        Err(e) => failed = Some(e.to_string()),
                    }
                }
                if let Some(e) = failed {
                    Err(e)
                } else {
                    self.dvc_name = Some(name.clone());
                    self.host
                        .attach(name, Box::new(dvc))
                        .map_err(|e| e.to_string())
                }
            } else if name.eq_ignore_ascii_case("cliprdr") && opts.clipboard {
                self.clip_name = Some(name.clone());
                self.host
                    .attach(name, Box::new(ClipboardEndpoint::new()))
                    .map_err(|e| e.to_string())
            } else if name.eq_ignore_ascii_case("rdpsnd") && opts.audio_tone {
                self.snd_name = Some(name.clone());
                SndServer::new(rdpsnd::ServerPolicy {
                    formats: vec![tone_format()],
                    ..rdpsnd::ServerPolicy::default()
                })
                .map_err(|e| e.to_string())
                .and_then(|server| {
                    self.host
                        .attach(name, Box::new(SndServerChannel::new(server)))
                        .map_err(|e| e.to_string())
                })
            } else if name.eq_ignore_ascii_case("rdpdr")
                && (opts.share || opts.share_read.is_some())
            {
                self.drive_name = Some(name.clone());
                DriveServer::new(rdpdr_server::ServerPolicy::default())
                    .map_err(|e| e.to_string())
                    .and_then(|server| {
                        self.host
                            .attach(name, Box::new(DriveServerChannel::new(server)))
                            .map_err(|e| e.to_string())
                    })
            } else {
                continue;
            };
            if let Err(e) = attached {
                self.log.line(&format!("channel not attached: {e}"));
            }
        }
    }

    /// Runs the tone and the drive probe on what the channels reported.
    fn service_channels(&mut self) {
        let now = self.now_ms();
        let mut lines = Vec::new();
        if let Some(name) = self.snd_name.clone() {
            if self.host.is_started(&name) {
                if let Some(snd) = self.host.endpoint_mut::<SndServerChannel>(&name) {
                    lines.extend(self.tone.service(snd, now));
                }
                self.report.audio = self.tone.stats;
            }
        }
        if let Some(name) = self.drive_name.clone() {
            if self.host.is_started(&name) {
                if let Some(drive) = self.host.endpoint_mut::<DriveServerChannel>(&name) {
                    lines.extend(self.probe.service(drive, now));
                }
                self.report.share = self.probe.report.clone();
            }
        }
        for l in lines {
            self.log.line(&l);
        }
        self.pump_host();
    }

    /// Whether a requested tone or file read is still going.
    fn channels_pending(&self) -> bool {
        self.tone.pending() || self.probe.pending()
    }

    /// When the graphics pipeline is confirmed and has no surface yet, create it.
    fn check_egfx(&mut self) {
        let log = self.log;
        let mut lines = Vec::new();
        let mut setup_error = None;
        let mut newly_ready = false;
        if let Some(g) = self.egfx_state() {
            lines = g.drain_events();
            if g.is_confirmed() && !g.is_ready() {
                match g.setup() {
                    Ok(()) => newly_ready = true,
                    Err(e) => setup_error = Some(format!("graphics pipeline setup: {e}")),
                }
            }
        }
        for l in lines {
            log.line(&l);
        }
        if let Some(e) = setup_error {
            log.line(&e);
            self.use_egfx = false;
        }
        if newly_ready {
            log.line("graphics pipeline surface created");
            self.use_egfx = true;
            // The new surface is empty: the next frame carries every tile.
            self.painter.forget();
        }
        self.pump_host();
    }

    fn disp_state(&mut self) -> Option<&mut DispServer> {
        let id = self.disp_id?;
        self.dvc_channel()?
            .manager_mut()
            .handler_as_mut::<DispServer>(id)
    }

    /// Logs what the Display Control endpoint saw and applies the layout it accepted.
    fn check_disp(&mut self) {
        let Some(d) = self.disp_state() else {
            return;
        };
        let lines = d.drain_lines();
        let pending = d.take_pending();
        let (accepted, rejected) = (d.accepted(), d.rejected());
        self.report.disp_layouts = accepted;
        self.report.disp_rejected = rejected;
        for l in lines {
            self.log.line(&l);
        }
        if let Some((w, h)) = pending {
            self.apply_resize(w, h);
        }
    }

    /// A Deactivate All and a Demand Active whose Bitmap capability set carries `w` by `h`, a new painter for that size
    /// and a full repaint with the next frame. Not with the graphics pipeline: its surface would need `ResetGraphics`
    /// (MS-RDPEGFX), which this server does not send, so there the layout is only counted.
    fn apply_resize(&mut self, w: u32, h: u32) {
        if self.use_egfx {
            self.log.line(&format!(
                "resize {w}x{h} not applied: the graphics pipeline is active (no ResetGraphics here)"
            ));
            return;
        }
        let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else {
            self.log
                .line(&format!("resize {w}x{h} not applied: too large"));
            return;
        };
        let mut painter = match Painter::new(w16, h16) {
            Ok(p) => p,
            Err(e) => {
                self.log.line(&format!("resize {w}x{h} not applied: {e}"));
                return;
            }
        };
        if let Some(n) = self.opts.freeze_at {
            painter.freeze_at(n);
        }
        match self.session.resize_desktop(w16, h16, None) {
            Ok(()) => {
                self.painter = painter;
                self.report.resizes += 1;
                self.log.line(&format!(
                    "resize {w}x{h}: Deactivate All and Demand Active sent"
                ));
            }
            Err(e) => self.log.line(&format!("resize {w}x{h} not applied: {e}")),
        }
    }

    fn count_slow(&mut self, events: &[rdpkit::input::SlowPathEvent]) {
        for e in events {
            match e.event {
                InputEvent::Scancode(_) | InputEvent::Unicode(_) => self.report.input.keys += 1,
                InputEvent::Mouse(_) | InputEvent::MouseX(_) | InputEvent::MouseRelative(_) => {
                    self.report.input.mouse += 1;
                }
                InputEvent::Sync(_) => self.report.input.other += 1,
            }
        }
    }

    fn count_fast(&mut self, events: &[FastPathEvent]) {
        for e in events {
            match e {
                FastPathEvent::Scancode { .. } | FastPathEvent::Unicode { .. } => {
                    self.report.input.keys += 1;
                }
                FastPathEvent::Mouse(_)
                | FastPathEvent::MouseX(_)
                | FastPathEvent::MouseRelative(_) => self.report.input.mouse += 1,
                _ => self.report.input.other += 1,
            }
        }
    }

    fn send_tiles(&mut self, tiles: &[display::Tile]) -> Result<(), String> {
        if self.use_egfx {
            let Some(g) = self.egfx_state() else {
                return Err("graphics pipeline gone".into());
            };
            g.send_frame(tiles)
                .map_err(|e| format!("graphics pipeline frame: {e}"))?;
            self.pump_host();
            return Ok(());
        }
        let bodies = display::bitmap_bodies(tiles, self.opts.bitmap_depth(), !self.no_comp_header)
            .map_err(|e| format!("bitmap update: {e}"))?;
        for b in bodies {
            let r = if self.fast_path {
                self.session.send_fast_path_update(UpdateCode::Bitmap, &b)
            } else {
                self.session.send_slow_path_update(&b)
            };
            r.map_err(|e| format!("bitmap update: {e}"))?;
            self.report.bitmap_updates += 1;
        }
        Ok(())
    }

    fn on_event(&mut self, ev: ServerEvent) {
        match ev {
            ServerEvent::ConnectionRequested {
                requested_protocols,
                ..
            } => {
                self.log.line(&format!(
                    "connection request, protocols requested {requested_protocols:?}"
                ));
            }
            ServerEvent::ProtocolSelected { selected_protocol } => {
                self.report.selected_protocol = Some(selected_protocol);
                self.log
                    .line(&format!("selected: {}", protocol_name(selected_protocol)));
            }
            ServerEvent::NegotiationFailed { failure_code } => {
                self.fail(format!("negotiation failed, code {failure_code:#x}"));
            }
            ServerEvent::CredSspComplete => {
                self.report.credssp_complete = true;
                self.log.line("CredSSP complete: the client authenticated");
            }
            ServerEvent::BasicSettingsExchanged {
                static_channels, ..
            } => {
                self.attach_channels(&static_channels);
                self.log.line(&format!(
                    "{} static channel(s) granted",
                    static_channels.len()
                ));
            }
            ServerEvent::ClientInfo(_) => {
                if let Some(lab) = self.mtlab.clone() {
                    let r = self.session.send_multitransport_request(
                        lab.request_id,
                        rdpkit::redirect::RequestedProtocol::UdpFecReliable,
                        rdpkit::redirect::SecurityCookie(lab.cookie),
                    );
                    self.log
                        .line(&format!("mtlab: multitransport request sent: {r:?}"));
                }
                self.host_event(&ev);
                self.report.client_info = true;
                self.log.line("client info received (contents not logged)");
            }
            ServerEvent::LicensingComplete => self.log.line("licensing complete (valid client)"),
            ServerEvent::LicensingRejected => self.fail("licensing rejected"),
            ServerEvent::ClientCapabilities {
                ref capabilities, ..
            } => {
                self.host_event(&ev);
                self.no_comp_header = client_omits_compression_header(capabilities);
                self.fast_path = capabilities.iter().any(|c| {
                    matches!(c, CapabilitySet::General(g) if g.extra_flags & FASTPATH_OUTPUT_SUPPORTED != 0)
                });
                self.log.line(&format!(
                    "client capabilities: {} sets, fast-path output {}",
                    capabilities.len(),
                    if self.fast_path { "yes" } else { "no" }
                ));
            }
            ServerEvent::Active if self.report.active => {
                // The finalization ran again after a Demand Active with a new desktop size. The channels stay as
                // they are; the client was told the new size, so the next frame is the whole picture.
                self.active_at = Some(Instant::now());
                self.next_tick = Instant::now();
                self.painter.forget();
                self.log.line("active again after the resize");
            }
            ServerEvent::Active => {
                self.report.active = true;
                self.active_at = Some(Instant::now());
                self.next_tick = Instant::now();
                self.log.line("active");
                self.host_event(&ServerEvent::Active);
                for (label, name) in [
                    ("clipboard", &self.clip_name),
                    ("audio", &self.snd_name),
                    ("drive redirection", &self.drive_name),
                ] {
                    if name.as_ref().is_some_and(|n| self.host.is_started(n)) {
                        self.log.line(&format!("{label} channel started"));
                    }
                }
                if self.dvc_name.is_some() {
                    self.dvc_since = Some(Instant::now());
                    self.log.line(if self.egfx_id.is_some() {
                        "dynamic channel transport started, graphics pipeline requested"
                    } else {
                        "dynamic channel transport started"
                    });
                }
            }
            ServerEvent::SlowPathInput(d) => self.count_slow(&d.events),
            ServerEvent::FastPathInput(events) => self.count_fast(&events),
            ServerEvent::RefreshRect(r) => {
                self.report.refresh_rects += 1;
                let areas: Vec<(u16, u16, u16, u16)> = r
                    .areas
                    .iter()
                    .map(|a| (a.left, a.top, a.right, a.bottom))
                    .collect();
                let tiles = self.painter.repaint(&areas);
                if !tiles.is_empty() && !self.suppressed {
                    if let Err(e) = self.send_tiles(&tiles) {
                        self.fail(e);
                    }
                }
            }
            ServerEvent::SuppressOutput(s) => {
                self.report.suppress_requests += 1;
                match s {
                    SuppressOutput::Suppress => {
                        self.suppressed = true;
                        self.log.line("output suppressed by the client");
                    }
                    SuppressOutput::Allow(_) => {
                        self.suppressed = false;
                        // The client may have discarded its picture: send all of it again with the next frame.
                        self.painter.forget();
                        self.log.line("output allowed by the client");
                    }
                }
            }
            ServerEvent::ShutdownRequest => {
                self.report.shutdown_requested = true;
                self.log.line("shutdown request: disconnecting");
                if let Err(e) = self.session.disconnect() {
                    self.fail(format!("disconnect: {e}"));
                }
                self.finish_at = Some(Instant::now());
            }
            ServerEvent::ChannelData { ref name, .. } => {
                let is_dvc = self.dvc_name.as_deref() == Some(name.as_str());
                if self.host_event(&ev) && is_dvc {
                    self.dvc_since = None;
                    self.check_egfx();
                    self.check_disp();
                }
            }
            ServerEvent::ChannelsConnected => {
                self.host_event(&ev);
            }
            ServerEvent::Disconnected { .. } => {
                self.log.line("the client disconnected");
                self.done = true;
            }
            _ => {}
        }
    }

    fn drain_events(&mut self) {
        while let Some(ev) = self.session.poll_event() {
            self.on_event(ev);
            if self.done {
                break;
            }
        }
    }

    /// The TLS handshake and, when selected, `CredSSP`. Returns false when the connection is over.
    fn upgrade(&mut self) -> bool {
        let opts = self.opts;
        let Security::Tls {
            identity,
            versions,
            account,
        } = &opts.security
        else {
            self.fail(
                "the client selected a protocol that needs a security upgrade, and TLS is off",
            );
            return false;
        };
        let Link::Plain(stream) = std::mem::replace(&mut self.link, Link::Gone) else {
            self.fail("security upgrade requested twice");
            return false;
        };
        let setup = TlsSetup {
            identity,
            versions: *versions,
        };
        let driver = match tlsserver::accept(stream, &[], &setup, self.opts.connect_timeout) {
            Ok(d) => d,
            Err(e) => {
                self.fail(e);
                return false;
            }
        };
        self.report.tls_version = Some(driver.engine().version_name());
        self.log.line(&format!(
            "{} handshake complete",
            driver.engine().version_name()
        ));
        self.link = Link::Tls(Box::new(driver));
        let selected = self.report.selected_protocol.unwrap_or(0);
        if selected & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) == 0 {
            if let Err(e) = self.session.security_upgrade_done() {
                self.fail(format!("security upgrade: {e}"));
                return false;
            }
            return true;
        }
        let Some(account) = account else {
            self.fail("CredSSP was selected and no account is configured");
            return false;
        };
        self.credssp(identity, account)
    }

    fn credssp(&mut self, identity: &Identity, account: &Account) -> bool {
        let mut challenge = [0u8; 8];
        if tlskit_io::os::fill_random(&mut challenge).is_err() {
            self.fail("the operating system's random generator failed");
            return false;
        }
        let server = identity
            .credssp_public_key()
            .and_then(|k| auth::credssp_server(account, k, challenge, &self.opts.computer_name));
        let server = match server {
            Ok(s) => s,
            Err(e) => {
                self.fail(e);
                return false;
            }
        };
        if let Err(e) = self.session.attach_credssp(server) {
            self.fail(format!("CredSSP hand-off: {e}"));
            return false;
        }
        let deadline = Instant::now() + self.opts.connect_timeout;
        let mut buf: Vec<u8> = Vec::new();
        while self.session.state() == ServerState::AwaitSecurityUpgrade {
            match der_sequence_len(&buf) {
                Err(e) => {
                    self.fail(e);
                    return false;
                }
                Ok(Some(n)) => {
                    let request: Vec<u8> = buf.drain(..n).collect();
                    match self.session.credssp_receive(&request) {
                        Ok(Some(reply)) => {
                            if let Err(e) = self.link.send(&reply) {
                                self.fail(e);
                                return false;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            // The library says why in static text; the client gets the error TSRequest if there is one.
                            let rsp = self
                                .session
                                .credssp()
                                .and_then(rdpkit::credssp_server::CredSspServer::error_response);
                            if let Some(r) = rsp {
                                let _ = self.link.send(&r);
                            }
                            self.fail(format!("CredSSP refused the client: {e}"));
                            return false;
                        }
                    }
                    continue;
                }
                Ok(None) => {}
            }
            if Instant::now() >= deadline {
                self.fail("timed out in CredSSP");
                return false;
            }
            match self.link.recv(POLL) {
                Recv::Data(d) => {
                    buf.extend_from_slice(&d);
                    if buf.len() > MAX_TS_REQUEST {
                        self.fail("the TSRequest is too large");
                        return false;
                    }
                }
                Recv::Idle => {}
                Recv::Closed => {
                    self.fail("the client closed during CredSSP");
                    return false;
                }
                Recv::Failed(e) => {
                    self.fail(e);
                    return false;
                }
            }
        }
        // Octets after the last TSRequest belong to the RDP stream.
        if !buf.is_empty() {
            self.trace("rx", &buf);
            if let Err(e) = self.session.feed(&buf) {
                self.fail(format!("session error: {e}"));
                return false;
            }
        }
        true
    }

    fn frame_period(&self) -> Duration {
        Duration::from_millis(1000 / u64::from(self.opts.fps.clamp(1, 60)))
    }

    /// Sends the next frame when it is due.
    fn tick(&mut self) {
        let Some(active_at) = self.active_at else {
            return;
        };
        // Not between a Deactivate All and the end of the finalization that follows the new Demand Active.
        if self.session.state() != ServerState::Active
            || self.suppressed
            || self.finish_at.is_some()
            || Instant::now() < self.next_tick
        {
            return;
        }
        // With the graphics pipeline requested, give it a moment before falling back to Bitmap Updates.
        if self.egfx_id.is_some() && !self.use_egfx && self.dvc_alive() {
            let waiting = Instant::now().duration_since(active_at) < self.opts.egfx_wait;
            let alive = self.egfx_state().is_some_and(|g| !g.egfx.is_failed());
            if waiting && alive {
                return;
            }
            if !self.use_egfx {
                self.log
                    .line("graphics pipeline not available: using Bitmap Updates");
                self.egfx_id = None;
            }
        }
        if self.use_egfx && !self.egfx_state().is_some_and(|g| g.can_send_frame()) {
            self.next_tick = Instant::now() + self.frame_period();
            return;
        }
        let prepared = self.painter.prepare(false);
        if self.painter.is_frozen() && prepared.tiles.is_empty() {
            self.next_tick = Instant::now() + self.frame_period();
            return;
        }
        let number = prepared.number;
        let tiles = prepared.tiles.clone();
        if let Err(e) = self.send_tiles(&tiles) {
            self.fail(e);
            return;
        }
        self.painter.commit(prepared);
        if self.opts.freeze_at == Some(number) {
            self.write_screen_png();
        }
        self.report.frames += 1;
        if self.use_egfx {
            self.report.egfx_frames += 1;
        }
        self.next_tick = Instant::now() + self.frame_period();
        let n = self.opts.frames;
        if n > 0 && self.painter.frames_committed() >= n {
            self.finish_at = Some(Instant::now());
            self.log.line(&format!("{n} frame(s) sent"));
        }
    }

    /// `--screen-png`: the committed frame, which the client is believed to show.
    fn write_screen_png(&mut self) {
        let Some(path) = self.opts.screen_png.clone() else {
            return;
        };
        let (w, h) = (self.painter.width(), self.painter.height());
        let Some(frame) = self.painter.current() else {
            return;
        };
        match crate::png::encode_bgrx(w, h, frame).and_then(|png| {
            std::fs::write(&path, png).map_err(|e| format!("writing {path}: {}", e.kind()))
        }) {
            Ok(()) => self.log.line(&format!(
                "frame {} written to {path} ({w}x{h})",
                self.painter.frames_committed().saturating_sub(1)
            )),
            Err(e) => self.log.line(&format!("screen png: {e}")),
        }
    }

    fn finish_check(&mut self) {
        let Some(since) = self.finish_at else {
            return;
        };
        if self.session.state() == ServerState::Disconnected {
            self.done = true;
            return;
        }
        let acked_all = self.egfx_state().is_none_or(|g| {
            let (sent, acked) = g.counts();
            sent == acked
        }) && !self.channels_pending();
        if acked_all || Instant::now().duration_since(since) >= self.opts.linger {
            if let Err(e) = self.session.disconnect() {
                self.log.line(&format!("disconnect: {e}"));
            }
            self.done = true;
        }
    }

    /// When the protocol was selected and the session waits for the security upgrade: flush the Connection Confirm
    /// (it must be on the wire before the client starts TLS) and run the upgrade. `false` when the connection is over.
    fn upgrade_if_due(&mut self) -> bool {
        if self.session.state() == ServerState::AwaitSecurityUpgrade
            && self.report.selected_protocol.is_some()
            && !self.done
        {
            if let Err(e) = self.flush() {
                self.fail(e);
            }
            if !self.done && !self.upgrade() {
                return false;
            }
        }
        true
    }

    fn run(&mut self) {
        let start = Instant::now();
        loop {
            if !self.upgrade_if_due() {
                break;
            }
            self.drain_events();
            // The Connection Request was fed in the last read: its events are only now drained, and the client
            // starts TLS as soon as it has the Connection Confirm, so the upgrade must not wait for the next loop.
            if !self.upgrade_if_due() {
                break;
            }
            if self.egfx_id.is_some() {
                self.check_egfx();
            }
            self.service_channels();
            self.check_disp();
            if !self.done {
                self.tick();
            }
            self.finish_check();
            if let Err(e) = self.flush() {
                if !self.done {
                    self.fail(e);
                }
            }
            match self.session.state() {
                ServerState::Failed => {
                    self.fail("the session failed");
                }
                ServerState::Disconnected => self.done = true,
                _ => {}
            }
            if self.done {
                break;
            }
            if self.active_at.is_none() && start.elapsed() >= self.opts.connect_timeout {
                self.fail("timed out before the session was active");
                break;
            }
            if let Some(t) = self.dvc_since {
                if t.elapsed() >= DVC_CAPS_TIMEOUT {
                    if let Some(d) = self.dvc_channel() {
                        d.manager_mut().capabilities_timeout();
                    }
                    self.dvc_since = None;
                    self.log
                        .line("the client never answered the dynamic channel capabilities");
                }
            }
            let wait = if self.active_at.is_some() {
                self.next_tick
                    .saturating_duration_since(Instant::now())
                    .min(POLL)
            } else {
                POLL
            };
            match self.link.recv(wait) {
                Recv::Data(bytes) => {
                    self.trace("rx", &bytes);
                    if let Err(e) = self.session.feed(&bytes) {
                        // Events queued before the error are still worth seeing.
                        self.drain_events();
                        self.fail(format!("session error: {e}"));
                        let _ = self.flush();
                        break;
                    }
                }
                Recv::Idle => {}
                Recv::Closed => {
                    self.log.line("the client closed the connection");
                    break;
                }
                Recv::Failed(e) => {
                    self.fail(e);
                    break;
                }
            }
        }
        // Whatever the session still wants to say (a disconnect) goes out before the socket does.
        let _ = self.flush();
        if let Some(g) = self.egfx_state() {
            let (sent, acked) = g.counts();
            self.report.egfx_frames = sent;
            self.report.egfx_acked = acked;
        }
        if let Some(name) = self.clip_name.clone() {
            if let Some(c) = self.host.endpoint::<ClipboardEndpoint>(&name) {
                self.report.clip = c.stats();
            }
        }
        self.service_channels();
        self.link.close();
    }
}

/// Serves one client on `stream` until it ends. See the module documentation.
#[must_use]
pub fn serve_connection(stream: TcpStream, opts: &ServeOptions, log: &Log) -> Report {
    let mut report = Report::default();
    let _ = stream.set_nodelay(true);
    let painter = match Painter::new(opts.width, opts.height) {
        Ok(mut p) => {
            if let Some(n) = opts.freeze_at {
                p.freeze_at(n);
            }
            p
        }
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let caps = server_capabilities(opts);
    let mtlab = crate::mtlab::MtLab::from_env();
    if let (Some(lab), Ok(addr)) = (&mtlab, stream.local_addr()) {
        match lab.listen(addr) {
            Ok(()) => log.line(&format!("mtlab: udp listening on {addr}")),
            Err(e) => log.line(&format!("mtlab: {e}")),
        }
    }
    let config = ServerConfig {
        multitransport: mtlab.as_ref().map(|m| m.flags),
        allow_standard_rdp: matches!(opts.security, Security::NoTls),
        enhanced_protocols: opts.enhanced_protocols(),
        capabilities: caps,
        ..ServerConfig::default()
    };
    let session = match ServerSession::new(config) {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(format!("session start: {e}"));
            return report;
        }
    };
    let mut conn = Conn {
        opts,
        log,
        session,
        link: Link::Plain(stream),
        report,
        painter,
        mtlab,
        fast_path: false,
        no_comp_header: false,
        host: ServerChannelHost::new(),
        t0: Instant::now(),
        dvc_since: None,
        egfx_id: None,
        disp_id: None,
        dvc_name: None,
        clip_name: None,
        snd_name: None,
        drive_name: None,
        tone: ToneState::default(),
        probe: ShareProbe::new(opts.share_read.as_deref()),
        suppressed: false,
        use_egfx: false,
        active_at: None,
        next_tick: Instant::now(),
        finish_at: None,
        done: false,
    };
    conn.run();
    conn.report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bitmap_bpp(opts: &ServeOptions) -> Vec<u16> {
        server_capabilities(opts)
            .iter()
            .filter_map(|c| match c {
                CapabilitySet::Bitmap(b) => Some(b.preferred_bits_per_pixel),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_compression_header_follows_the_clients_general_capability_set() {
        use rdpkit::caps::General;
        let general = |extra_flags: u16| {
            CapabilitySet::General(General {
                os_major_type: 1,
                os_minor_type: 3,
                protocol_version: 0x0200,
                extra_flags,
                refresh_rect_support: 0,
                suppress_output_support: 0,
            })
        };
        // The Windows client's own value (captured 2026-12-05) has the bit; a set without it, or none, keeps the header.
        assert!(client_omits_compression_header(&[general(0x040d)]));
        assert!(!client_omits_compression_header(&[general(0x000d)]));
        assert!(!client_omits_compression_header(&[]));
    }

    /// Live finding (Windows client, 2026-12-05): a 24 bit Bitmap set makes the client refuse the graphics pipeline.
    #[test]
    fn bitmap_capability_is_32_bit_when_the_graphics_pipeline_is_offered() {
        let mut opts = ServeOptions::new(Security::NoTls);
        opts.depth = 24;
        assert!(opts.egfx);
        assert_eq!(bitmap_bpp(&opts), vec![32]);
        opts.egfx = false;
        assert_eq!(bitmap_bpp(&opts), vec![24]);
        opts.depth = 16;
        assert_eq!(bitmap_bpp(&opts), vec![16]);
        assert_eq!(opts.bitmap_depth(), 16);
        opts.egfx = true;
        assert_eq!(
            opts.bitmap_depth(),
            32,
            "the fall-back updates agree with the capability set"
        );
    }

    #[test]
    fn sequence_lengths_by_every_header_form() {
        assert_eq!(der_sequence_len(&[]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30, 0x02, 1]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30, 0x02, 1, 2, 9]), Ok(Some(4)));
        assert_eq!(der_sequence_len(&[0x30, 0x81]), Ok(None));
        let mut long = vec![0x30, 0x82, 0x01, 0x00];
        long.extend(vec![0u8; 255]);
        assert_eq!(der_sequence_len(&long), Ok(None));
        long.push(0);
        assert_eq!(der_sequence_len(&long), Ok(Some(260)));
        assert!(der_sequence_len(&[0x31, 0]).is_err());
        assert!(der_sequence_len(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_err());
        assert!(der_sequence_len(&[0x30, 0x80]).is_err());
        assert!(der_sequence_len(&[0x30, 0x84, 0x7f, 0, 0, 0]).is_err());
    }
}
