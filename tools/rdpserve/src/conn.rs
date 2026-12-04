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
use rdpkit::dvc_manager::Route;
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::egfx;
use rdpkit::fastpath::UpdateCode;
use rdpkit::input::{FastPathEvent, InputEvent};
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
use crate::clipboard::{ClipStats, Clipboard};
use crate::display::{self, EgfxChannel, EgfxCodec, Painter};
use crate::log::Log;
use crate::tlsserver::{self, Engine, TlsSetup, Versions};

/// `FASTPATH_OUTPUT_SUPPORTED` in the General capability set's `extraFlags`.
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// How long a read waits when nothing else is due.
const POLL: Duration = Duration::from_millis(40);
/// The most octets coalesced into one write.
const COALESCE: usize = 48 * 1024;
/// The most octets of unparsed `TSRequest` kept.
const MAX_TS_REQUEST: usize = 1 << 20;
/// MS-RDPEDYC 3.3.2: the server waits ten seconds for the capabilities response.
const DVC_CAPS_TIMEOUT: Duration = Duration::from_secs(10);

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
    /// How long to wait for the graphics pipeline before falling back to Bitmap Updates.
    pub egfx_wait: Duration,
    /// Serve the clipboard channel.
    pub clipboard: bool,
    /// The longest the connection may take to reach the Active state.
    pub connect_timeout: Duration,
    /// The computer name in the NTLM challenge.
    pub computer_name: String,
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
            egfx_wait: Duration::from_millis(2500),
            clipboard: true,
            connect_timeout: Duration::from_secs(30),
            computer_name: "RDPSERVE".into(),
        }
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
    fast_path: bool,
    // channels
    dvc: Option<DvcServerManager>,
    dvc_since: Option<Instant>,
    egfx_id: Option<u32>,
    drdynvc_channel: Option<u16>,
    clip_channel: Option<u16>,
    clip: Option<Clipboard>,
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

    fn send_on(&mut self, channel: u16, msgs: &[Vec<u8>]) {
        for m in msgs {
            if let Err(e) = self.session.send_static_channel(channel, m) {
                self.fail(format!("channel send: {e}"));
                return;
            }
        }
    }

    fn pump_dvc(&mut self) {
        let (Some(dvc), Some(ch)) = (self.dvc.as_mut(), self.drdynvc_channel) else {
            return;
        };
        match dvc.poll() {
            Ok(out) => {
                let msgs: Vec<Vec<u8>> = out
                    .into_iter()
                    .filter(|o| o.route == Route::Static)
                    .map(|o| o.pdu)
                    .collect();
                self.send_on(ch, &msgs);
            }
            Err(e) => {
                self.log.line(&format!("dynamic channels ended: {e}"));
                self.dvc = None;
            }
        }
    }

    fn egfx_state(&mut self) -> Option<&mut EgfxChannel> {
        let id = self.egfx_id?;
        self.dvc.as_mut()?.handler_as_mut::<EgfxChannel>(id)
    }

    fn start_channels(&mut self) {
        if let (true, Some(ch)) = (self.opts.clipboard, self.clip_channel) {
            let mut clip = Clipboard::new();
            match clip.start() {
                Ok(msgs) => {
                    self.send_on(ch, &msgs);
                    self.clip = Some(clip);
                    self.log.line("clipboard channel started");
                }
                Err(e) => self
                    .log
                    .line(&format!("clipboard channel not started: {e}")),
            }
        }
        if let (true, Some(ch)) = (self.opts.egfx, self.drdynvc_channel) {
            let mut dvc = DvcServerManager::new(DvcServerLimits::default());
            let started = dvc.start().and_then(|caps| {
                let handler =
                    EgfxChannel::new(self.opts.width, self.opts.height, self.opts.egfx_codec);
                let (id, msgs) = dvc.create_channel(egfx::CHANNEL_NAME, 0, Box::new(handler))?;
                Ok((caps, id, msgs))
            });
            match started {
                Ok((caps, id, msgs)) => {
                    self.send_on(ch, &[caps]);
                    self.send_on(ch, &msgs);
                    self.egfx_id = Some(id);
                    self.dvc = Some(dvc);
                    self.dvc_since = Some(Instant::now());
                    self.log
                        .line("dynamic channel transport started, graphics pipeline requested");
                }
                Err(e) => self.log.line(&format!("dynamic channels not started: {e}")),
            }
        }
    }

    fn on_drdynvc(&mut self, data: &[u8]) {
        let Some(dvc) = self.dvc.as_mut() else {
            return;
        };
        let Some(ch) = self.drdynvc_channel else {
            return;
        };
        match dvc.handle(data) {
            Ok(msgs) => self.send_on(ch, &msgs),
            Err(e) => {
                self.log.line(&format!("dynamic channels ended: {e}"));
                self.dvc = None;
                return;
            }
        }
        self.dvc_since = None;
        self.check_egfx();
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
        self.pump_dvc();
    }

    fn on_clip(&mut self, data: &[u8]) {
        let (Some(clip), Some(ch)) = (self.clip.as_mut(), self.clip_channel) else {
            return;
        };
        match clip.on_message(data) {
            Ok(msgs) => {
                self.report.clip = clip.stats();
                self.send_on(ch, &msgs);
            }
            Err(e) => self.log.line(&format!("clipboard PDU refused: {e}")),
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
            self.pump_dvc();
            return Ok(());
        }
        let bodies = display::bitmap_bodies(tiles, self.opts.depth)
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
                for (name, id) in &static_channels {
                    if name.eq_ignore_ascii_case("drdynvc") {
                        self.drdynvc_channel = Some(*id);
                    } else if name.eq_ignore_ascii_case("cliprdr") {
                        self.clip_channel = Some(*id);
                    }
                }
                self.log.line(&format!(
                    "{} static channel(s) granted",
                    static_channels.len()
                ));
            }
            ServerEvent::ClientInfo(_) => {
                self.report.client_info = true;
                self.log.line("client info received (contents not logged)");
            }
            ServerEvent::LicensingComplete => self.log.line("licensing complete (valid client)"),
            ServerEvent::LicensingRejected => self.fail("licensing rejected"),
            ServerEvent::ClientCapabilities { capabilities, .. } => {
                self.fast_path = capabilities.iter().any(|c| {
                    matches!(c, CapabilitySet::General(g) if g.extra_flags & FASTPATH_OUTPUT_SUPPORTED != 0)
                });
                self.log.line(&format!(
                    "client capabilities: {} sets, fast-path output {}",
                    capabilities.len(),
                    if self.fast_path { "yes" } else { "no" }
                ));
            }
            ServerEvent::Active => {
                self.report.active = true;
                self.active_at = Some(Instant::now());
                self.next_tick = Instant::now();
                self.log.line("active");
                self.start_channels();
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
            ServerEvent::ChannelData {
                channel_id, data, ..
            } => {
                if Some(channel_id) == self.drdynvc_channel {
                    self.on_drdynvc(&data);
                } else if Some(channel_id) == self.clip_channel {
                    self.on_clip(&data);
                }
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
        if self.suppressed || self.finish_at.is_some() || Instant::now() < self.next_tick {
            return;
        }
        // With the graphics pipeline requested, give it a moment before falling back to Bitmap Updates.
        if self.egfx_id.is_some() && !self.use_egfx && self.dvc.is_some() {
            let waiting = Instant::now().duration_since(active_at) < self.opts.egfx_wait;
            let alive = self.egfx_state().is_some_and(|g| !g.egfx.is_failed());
            if waiting && alive {
                return;
            }
            if !self.use_egfx {
                self.log
                    .line("graphics pipeline not available: using Bitmap Updates");
                self.egfx_id = None;
                self.dvc = None;
            }
        }
        if self.use_egfx && !self.egfx_state().is_some_and(|g| g.can_send_frame()) {
            self.next_tick = Instant::now() + self.frame_period();
            return;
        }
        let prepared = self.painter.prepare(false);
        let tiles = prepared.tiles.clone();
        if let Err(e) = self.send_tiles(&tiles) {
            self.fail(e);
            return;
        }
        self.painter.commit(prepared);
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
        });
        if acked_all || Instant::now().duration_since(since) >= self.opts.linger {
            if let Err(e) = self.session.disconnect() {
                self.log.line(&format!("disconnect: {e}"));
            }
            self.done = true;
        }
    }

    fn run(&mut self) {
        let start = Instant::now();
        loop {
            if self.session.state() == ServerState::AwaitSecurityUpgrade
                && self.report.selected_protocol.is_some()
                && !self.done
            {
                // The Connection Confirm must be on the wire before the client starts TLS.
                if let Err(e) = self.flush() {
                    self.fail(e);
                }
                if !self.done && !self.upgrade() {
                    break;
                }
            }
            self.drain_events();
            if self.egfx_id.is_some() {
                self.check_egfx();
            }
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
                    if let Some(d) = self.dvc.as_mut() {
                        d.capabilities_timeout();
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
        if let Some(c) = &self.clip {
            self.report.clip = c.stats();
        }
        self.link.close();
    }
}

/// Serves one client on `stream` until it ends. See the module documentation.
#[must_use]
pub fn serve_connection(stream: TcpStream, opts: &ServeOptions, log: &Log) -> Report {
    let mut report = Report::default();
    let _ = stream.set_nodelay(true);
    let painter = match Painter::new(opts.width, opts.height) {
        Ok(p) => p,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let mut caps = default_capabilities(opts.width, opts.height);
    for c in &mut caps {
        if let CapabilitySet::Bitmap(b) = c {
            b.preferred_bits_per_pixel = opts.depth;
        }
    }
    let config = ServerConfig {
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
        fast_path: false,
        dvc: None,
        dvc_since: None,
        egfx_id: None,
        drdynvc_channel: None,
        clip_channel: None,
        clip: None,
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
