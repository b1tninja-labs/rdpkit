//! The Remote Programs server (MS-RDPERP 3.3): a sans-I/O state machine for the RAIL virtual channel,
//! the mirror of [`crate::rail::RailClient`].
//!
//! The machine does not launch programs, own windows or read a clock. The host tells it what the
//! server's desktop does (window and desktop orders it sends, execute results, a marker window it
//! made) and the machine decides what may be sent to this client, parses what the client sends and
//! reports [`ServerEvent`]s. Every input that is not allowed is an [`RailError`] and leaves the
//! state unchanged.
//!
//! # The state machine (3.1.1.1)
//!
//! [`ServerState::Uninitialized`] until [`RailServer::confirm_active`] has checked the client's
//! capability sets (3.3.5.1.5), then `Initializing` until the client's Handshake and Client Information
//! arrive (the Handshake first, 3.1.5.2), then `SyncDesktop` and `WaitForData`. The diagram's
//! transient states (`ExecuteApp`, `UpdateSysParam`, `UpdateLanguageBar`, `MoveWindow`,
//! `HandleWindowUpdates`) are the processing of one PDU and are not states here. `SyncDesktop` is
//! entered after the Client Information, by a Desktop Information order that begins a
//! synchronisation and by a non-monitored desktop order (a desktop switch); it ends with the order
//! that completes the synchronisation (3.3.5.1.8).
//!
//! # What is gated
//!
//! What the server may send follows what the client advertised in its Remote Programs capability set,
//! its Window List capability set and its Client Information flags, and what this server advertised.
//! See `docs/notes/rail.md` ("The server") for each rule and the reading it rests on.
//!
//! # Bounds and time
//!
//! The windows and notification icons the machine knows are capped ([`ServerPolicy`]), as are the
//! execute requests awaiting the host's result. Time is the caller's: `now_ms` is passed in and a clock
//! that goes backwards expires nothing.

#![allow(missing_docs)] // field names are the specification's own
#![allow(
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::doc_markdown,
    clippy::match_same_arms,
    clippy::large_enum_variant
)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::rail::{
    ClientExec, ClientPdu, ClientSysParam, Compartment, ExecResult, Handshake, HandshakeEx,
    LanguageImeInfo, NotifyEvent, RailError, RemoteProgramsCaps, ServerPdu, SysCommand, SysMenu,
    WString, WindowCachedIcon, WindowIcon, WindowInfo, WindowListCaps, WindowOrder, WindowRect,
    client_status, exec_result, handshake_ex, level, split_pdu, window_level,
};

/// The icon dimension limit without `TS_RAIL_CLIENTSTATUS_HIGH_DPI_ICONS_SUPPORTED` (2.2.2.2.2).
pub const ICON_SIDE_LIMIT: u16 = 32;
/// The icon dimension limit with `TS_RAIL_CLIENTSTATUS_HIGH_DPI_ICONS_SUPPORTED` (2.2.2.2.2).
pub const ICON_SIDE_LIMIT_HIGH_DPI: u16 = 96;
/// `CacheId` 0xFF, read as "do not cache" (see `docs/notes/rail.md`).
const NO_CACHE: u8 = 0xFF;

/// The server's choices and limits. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPolicy {
    /// `buildNumber` of the Handshake or HandshakeEx the server sends (3.1.5.1).
    pub build_number: u32,
    /// The `RailSupportLevel` this server put in its Demand Active.
    pub rail_level: u32,
    /// The Window List capability set this server put in its Demand Active: the most the client may
    /// confirm.
    pub window_caps: WindowListCaps,
    /// Whether this server supports Enhanced RemoteApp (3.3.5.1.3: enabled only when the client also
    /// asked for it).
    pub enhanced_remote_app: bool,
    /// The `railHandshakeFlags` bits other than `HIDEF` this server advertises in a HandshakeEx
    /// (extended system parameters, snap, text scale, caret blink). Not advertised when the server
    /// sends a plain Handshake.
    pub handshake_flags: u32,
    /// Whether this server supports local move/size (3.3.5.2.1.1).
    pub local_move_size: bool,
    /// How long to wait for the client's Handshake, from [`RailServer::start`]; `None` means no timer
    /// (3.1.2 says a timer MAY be used).
    pub handshake_timeout_ms: Option<u64>,
    /// How long the host may take to answer an execute request; `None` means for ever. When it
    /// runs out the machine answers `RAIL_EXEC_E_FAIL` itself.
    pub exec_timeout_ms: Option<u64>,
    /// The most execute requests awaiting the host's result; one more is answered `E_FAIL`.
    pub max_pending_exec: usize,
    /// The most windows the machine tracks.
    pub max_windows: usize,
    /// The most notification icons the machine tracks.
    pub max_notify_icons: usize,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            build_number: 0,
            rail_level: level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
            window_caps: WindowListCaps {
                wnd_support_level: window_level::SUPPORTED_EX,
                num_icon_caches: 3,
                num_icon_cache_entries: 12,
            },
            enhanced_remote_app: false,
            handshake_flags: 0,
            local_move_size: true,
            handshake_timeout_ms: None,
            exec_timeout_ms: None,
            max_pending_exec: 8,
            max_windows: 256,
            max_notify_icons: 256,
        }
    }
}

/// Where the server machine is (3.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// Waiting for the client's capability sets ([`RailServer::confirm_active`]).
    Uninitialized,
    /// Capabilities accepted; waiting for the client's Handshake and Client Information.
    Initializing,
    /// Synchronising the server's desktop with the client's.
    SyncDesktop,
    /// Waiting for the client's other PDUs.
    WaitForData,
    /// The client's capabilities were refused or the handshake timer ran out; the channel (and in the
    /// first case the connection, 3.3.5.1.5) is to be dropped.
    Failed,
}

/// What happened, for the host to act on. Strings and window data are the client's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The client's Handshake arrived.
    Handshake { build_number: u32 },
    /// The Client Information arrived and was recorded ([`RailServer::client_status`]).
    ClientInformation { flags: u32 },
    /// The client supports Z-order sync: create the marker window (3.3.1.3) and send its id with
    /// [`ServerPdu::ZOrderSync`] through [`RailServer::send`].
    MarkerWindowRequested,
    /// The client does not advertise Z-order sync and a marker window exists: destroy it (3.3.5.2.8.1,
    /// MUST). The machine has forgotten it.
    MarkerWindowDestroy { window_id: u32 },
    /// Launch the program, then answer with [`ServerPdu::ExecResult`] through [`RailServer::send`].
    Execute(ClientExec),
    /// The request could not be queued (the cap of [`ServerPolicy::max_pending_exec`]); the machine
    /// answered `E_FAIL`.
    ExecRejected { flags: u16, exe_or_file: WString },
    /// The host did not answer in [`ServerPolicy::exec_timeout_ms`]; the machine answered `E_FAIL`.
    ExecTimedOut { flags: u16, exe_or_file: WString },
    /// No Handshake from the client in [`ServerPolicy::handshake_timeout_ms`]; the machine is
    /// [`ServerState::Failed`].
    HandshakeTimedOut,
    /// Apply the system parameter (3.3.5.2.3.1 SHOULD).
    SysParam(ClientSysParam),
    /// Activate or deactivate the window (3.3.5.2.5.1).
    Activate { window_id: u32, enabled: bool },
    /// Post the system menu command to the window (3.3.5.2.5.2).
    SysMenu(SysMenu),
    /// Post the system command to the window (3.3.5.2.5.3).
    SysCommand(SysCommand),
    /// Post the message to the notification icon (3.3.5.2.5.4).
    NotifyEvent(NotifyEvent),
    /// The client asks for the window's application id (3.3.5.2.7.1); answer with
    /// [`ServerPdu::AppId`] or [`ServerPdu::AppIdEx`] if it can be found.
    GetAppId { window_id: u32 },
    /// Move the window (3.3.5.2.6.3). If a local move/size is in progress for it, the server also ends it
    /// with [`ServerPdu::LocalMoveSize`].
    WindowMove(WindowRect),
    /// Snap the window (3.3.5.2.6.5).
    WindowSnap(WindowRect),
    /// The client's language bar status; the machine has queued the server's own status first
    /// (3.3.5.2.5.5 MUST), the host adjusts the server-side language bar to this one.
    LangBar { status: u32 },
    /// The client's active language profile (3.3.7.2).
    LanguageImeInfo(LanguageImeInfo),
    /// The client's IME compartment values (3.3.7.3).
    Compartment(Compartment),
    /// Cloak or uncloak the window (3.3.5.2.9.1). The machine recorded the state, so reporting the
    /// resulting change to [`RailServer::cloak_changed`] sends nothing back (MUST NOT).
    Cloak { window_id: u32, cloaked: bool },
    /// The client's text scale (3.3.5.2.12.1).
    TextScale { factor: u32 },
    /// The client's caret blink rate (3.3.5.2.12.2).
    CaretBlink { rate: u32 },
    /// The PDU was valid and is ignored for the stated reason (the text says SHOULD ignore).
    Ignored(&'static str),
}

/// The result of one received PDU or one poll.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerOutput {
    /// PDUs to send, in order.
    pub send: Vec<ServerPdu>,
    pub events: Vec<ServerEvent>,
}

/// As [`ServerOutput`], with the PDUs encoded: each element of `send` is one channel message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerOutputOctets {
    pub send: Vec<Vec<u8>>,
    pub events: Vec<ServerEvent>,
}

impl ServerOutput {
    /// Encode every PDU to send.
    pub fn into_octets(self) -> Result<ServerOutputOctets, RailError> {
        let send = self
            .send
            .iter()
            .map(ServerPdu::encode)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ServerOutputOctets {
            send,
            events: self.events,
        })
    }
}

/// What [`RailServer::cloak_changed`] asks the host to send (3.3.5.2.9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloakAction {
    /// The window is already in that state (for instance the client asked for it): send nothing.
    None,
    /// Send this Window Cloak State Change PDU.
    Pdu(Vec<u8>),
    /// The client cannot process the cloak PDU and the window was cloaked: send a Deleted Window order
    /// (the machine keeps the window known as cloaked).
    DeletedWindowOrder,
    /// The client cannot process the cloak PDU and the window was uncloaked: send a new Window
    /// Information order for it.
    WindowInformationOrder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingExec {
    flags: u16,
    exe_or_file: WString,
    received_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WinRec {
    /// The client holds the window (a Deleted Window order for a cloaked one clears this and keeps the
    /// record).
    on_client: bool,
    cloaked: bool,
    /// A Min Max Info was sent and no Move/Size Start has followed.
    min_max_sent: bool,
    /// A Move/Size Start was sent and no End has followed.
    moving: bool,
}

/// The RAIL server for one connection. No I/O, no clock of its own.
#[derive(Debug, Clone)]
pub struct RailServer {
    policy: ServerPolicy,
    state: ServerState,
    started: bool,
    started_ms: u64,
    got_handshake: bool,
    got_client_info: bool,
    client_build: Option<u32>,
    client_status: u32,
    client_rail_level: u32,
    client_caps: WindowListCaps,
    enhanced: bool,
    advertised_flags: u32,
    local_move_size: bool,
    marker_window: Option<u32>,
    lang_bar_status: u32,
    hooked: bool,
    windows: BTreeMap<u32, WinRec>,
    notify: BTreeSet<(u32, u32)>,
    cached: BTreeSet<(u8, u16)>,
    pending: Vec<PendingExec>,
}

impl RailServer {
    /// A machine in [`ServerState::Uninitialized`].
    #[must_use]
    pub fn new(policy: ServerPolicy) -> Self {
        Self {
            policy,
            state: ServerState::Uninitialized,
            started: false,
            started_ms: 0,
            got_handshake: false,
            got_client_info: false,
            client_build: None,
            client_status: 0,
            client_rail_level: 0,
            client_caps: WindowListCaps {
                wnd_support_level: window_level::NOT_SUPPORTED,
                num_icon_caches: 0,
                num_icon_cache_entries: 0,
            },
            enhanced: false,
            advertised_flags: 0,
            local_move_size: false,
            marker_window: None,
            lang_bar_status: 0,
            hooked: false,
            windows: BTreeMap::new(),
            notify: BTreeSet::new(),
            cached: BTreeSet::new(),
            pending: Vec::new(),
        }
    }

    /// The two capability sets for the Demand Active PDU (3.3.5.1.4).
    #[must_use]
    pub fn demand_active_caps(&self) -> (RemoteProgramsCaps, WindowListCaps) {
        (
            RemoteProgramsCaps {
                rail_support_level: self.policy.rail_level,
            },
            self.policy.window_caps,
        )
    }

    /// Process the capability sets in the client's Confirm Active (3.3.5.1.5) and whether its Client
    /// Info asked for Enhanced RemoteApp (`INFO_HIDEF_RAIL_SUPPORTED`, 3.3.5.1.3). The connection is
    /// to be dropped, and the machine is [`ServerState::Failed`], when the Remote Programs set lacks
    /// `TS_RAIL_LEVEL_SUPPORTED`, the Window List set says `TS_WINDOW_LEVEL_NOT_SUPPORTED`, or its icon
    /// caches exceed what this server offered.
    pub fn confirm_active(
        &mut self,
        rail: &RemoteProgramsCaps,
        window: &WindowListCaps,
        hidef_requested: bool,
    ) -> Result<(), RailError> {
        if self.state != ServerState::Uninitialized {
            return Err(RailError::Unexpected("capability sets already processed"));
        }
        let offered = self.policy.window_caps;
        let refusal = if self.policy.rail_level & level::SUPPORTED == 0 {
            Some("this server does not support Remote Programs")
        } else if !rail.supported() {
            Some("client Remote Programs level lacks SUPPORTED")
        } else if window.wnd_support_level == window_level::NOT_SUPPORTED {
            Some("client does not support windowing")
        } else if window.num_icon_caches > offered.num_icon_caches
            || window.num_icon_cache_entries > offered.num_icon_cache_entries
        {
            Some("client icon caches exceed the server's")
        } else {
            None
        };
        if let Some(why) = refusal {
            self.state = ServerState::Failed;
            return Err(RailError::NotAllowed(why));
        }
        self.client_rail_level = rail.rail_support_level;
        self.client_caps = *window;
        self.enhanced = self.policy.enhanced_remote_app && hidef_requested;
        self.local_move_size = self.policy.local_move_size;
        self.state = ServerState::Initializing;
        Ok(())
    }

    /// The channel is open: the encoded Handshake or HandshakeEx to send first (3.1.5.1) and the
    /// handshake timer starts. A HandshakeEx (with `HIDEF` when Enhanced RemoteApp is enabled) is
    /// sent when Enhanced RemoteApp is enabled or both sides advertised
    /// `TS_RAIL_LEVEL_HANDSHAKE_EX_SUPPORTED` (2.2.2.2.3, 3.3.5.2.1.2); otherwise a plain Handshake.
    pub fn start(&mut self, now_ms: u64) -> Result<Vec<u8>, RailError> {
        if self.state != ServerState::Initializing || self.started {
            return Err(RailError::Unexpected("not waiting to start"));
        }
        let ex = self.enhanced || self.both(level::HANDSHAKE_EX_SUPPORTED);
        let pdu = if ex {
            let mut flags = self.policy.handshake_flags & !handshake_ex::HIDEF;
            if self.enhanced {
                flags |= handshake_ex::HIDEF;
            }
            self.advertised_flags = flags;
            ServerPdu::HandshakeEx(HandshakeEx {
                build_number: self.policy.build_number,
                flags,
            })
        } else {
            self.advertised_flags = 0;
            ServerPdu::Handshake(Handshake {
                build_number: self.policy.build_number,
            })
        };
        let bytes = pdu.encode()?;
        self.started = true;
        self.started_ms = now_ms;
        Ok(bytes)
    }

    /// Hand the machine a marker window that already exists, for a connection that reuses a session
    /// (3.3.1.3). When the client's Client Information asks for Z-order sync the machine sends its id;
    /// when it does not, the machine reports [`ServerEvent::MarkerWindowDestroy`].
    pub fn adopt_marker_window(&mut self, window_id: u32) {
        self.marker_window = Some(window_id);
    }

    #[must_use]
    pub fn state(&self) -> ServerState {
        self.state
    }
    /// The client's `buildNumber`, once its handshake arrived.
    #[must_use]
    pub fn client_build_number(&self) -> Option<u32> {
        self.client_build
    }
    /// The `Flags` of the Client Information PDU (zero before it arrived).
    #[must_use]
    pub fn client_status(&self) -> u32 {
        self.client_status
    }
    /// The Window List capability set the client confirmed.
    #[must_use]
    pub fn client_window_caps(&self) -> WindowListCaps {
        self.client_caps
    }
    /// Whether Enhanced RemoteApp is enabled for this session (3.3.5.1.3).
    #[must_use]
    pub fn enhanced_remote_app(&self) -> bool {
        self.enhanced
    }
    /// The `railHandshakeFlags` this server advertised (zero after a plain Handshake).
    #[must_use]
    pub fn advertised_handshake_flags(&self) -> u32 {
        self.advertised_flags
    }
    /// The client local move/size ability store (3.3.1.1): whether both sides support it.
    #[must_use]
    pub fn local_move_size(&self) -> bool {
        self.local_move_size && self.client_status & client_status::ALLOWLOCALMOVESIZE != 0
    }
    /// The marker window (3.3.1.3), when one exists.
    #[must_use]
    pub fn marker_window_id(&self) -> Option<u32> {
        self.marker_window
    }
    /// Whether a window with this id is known to the client.
    #[must_use]
    pub fn has_window(&self, window_id: u32) -> bool {
        self.windows.get(&window_id).is_some_and(|w| w.on_client)
    }
    /// Windows the machine tracks (including cloaked ones the client was told were deleted).
    #[must_use]
    pub fn window_count(&self) -> usize {
        self.windows.len()
    }
    #[must_use]
    pub fn notify_icon_count(&self) -> usize {
        self.notify.len()
    }
    /// Execute requests awaiting the host's result.
    #[must_use]
    pub fn pending_executions(&self) -> usize {
        self.pending.len()
    }
    /// Whether the last Desktop Information order that had an opinion said the desktop is monitored.
    #[must_use]
    pub fn desktop_hooked(&self) -> bool {
        self.hooked
    }

    fn both(&self, bit: u32) -> bool {
        self.policy.rail_level & bit != 0 && self.client_rail_level & bit != 0
    }

    fn client_flag(&self, bit: u32) -> bool {
        self.client_status & bit != 0
    }

    fn cloak_pdu_allowed(&self) -> bool {
        self.both(level::WINDOW_CLOAKING_SUPPORTED)
            && self.client_flag(client_status::BIDIRECTIONAL_CLOAK_SUPPORTED)
    }

    /// Timers: the handshake timer and the execute timeout. Call whenever the caller's clock moves; a
    /// clock that goes backwards expires nothing. An execute request that timed out is answered
    /// `RAIL_EXEC_E_FAIL` in the returned [`ServerOutput::send`].
    pub fn poll(&mut self, now_ms: u64) -> ServerOutput {
        let mut out = ServerOutput::default();
        if self.state == ServerState::Initializing && self.started && !self.got_handshake {
            if let Some(t) = self.policy.handshake_timeout_ms {
                if now_ms.saturating_sub(self.started_ms) >= t {
                    self.state = ServerState::Failed;
                    out.events.push(ServerEvent::HandshakeTimedOut);
                }
            }
        }
        if let Some(t) = self.policy.exec_timeout_ms {
            let mut i = 0;
            while i < self.pending.len() {
                if now_ms.saturating_sub(self.pending[i].received_ms) >= t {
                    let p = self.pending.remove(i);
                    out.send.push(ServerPdu::ExecResult(ExecResult {
                        flags: p.flags,
                        exec_result: exec_result::E_FAIL,
                        raw_result: 0,
                        exe_or_file: p.exe_or_file.clone(),
                    }));
                    out.events.push(ServerEvent::ExecTimedOut {
                        flags: p.flags,
                        exe_or_file: p.exe_or_file,
                    });
                } else {
                    i += 1;
                }
            }
        }
        out
    }

    /// As [`Self::receive`], with each PDU to send already encoded.
    pub fn receive_octets(
        &mut self,
        now_ms: u64,
        message: &[u8],
    ) -> Result<ServerOutputOctets, RailError> {
        self.receive(now_ms, message)?.into_octets()
    }

    /// Feed one whole channel message from the client. An error leaves the state unchanged.
    pub fn receive(&mut self, now_ms: u64, message: &[u8]) -> Result<ServerOutput, RailError> {
        match self.state {
            ServerState::Uninitialized => return Err(RailError::NotReady),
            ServerState::Failed => return Err(RailError::Unexpected("channel failed")),
            ServerState::Initializing if !self.started => return Err(RailError::NotReady),
            _ => {}
        }
        let (whole, _tail) = split_pdu(message)?;
        let pdu = ClientPdu::decode(whole)?;
        let mut out = ServerOutput::default();
        if self.state == ServerState::Initializing {
            return self.receive_initializing(&pdu, out);
        }
        let event = match pdu {
            ClientPdu::Handshake(_) | ClientPdu::Status(_) => {
                return Err(RailError::Unexpected("repeated initialization PDU"));
            }
            ClientPdu::Exec(e) => {
                if self.pending.len() >= self.policy.max_pending_exec {
                    out.send.push(ServerPdu::ExecResult(ExecResult {
                        flags: e.flags,
                        exec_result: exec_result::E_FAIL,
                        raw_result: 0,
                        exe_or_file: e.exe_or_file.clone(),
                    }));
                    ServerEvent::ExecRejected {
                        flags: e.flags,
                        exe_or_file: e.exe_or_file,
                    }
                } else {
                    self.pending.push(PendingExec {
                        flags: e.flags,
                        exe_or_file: e.exe_or_file.clone(),
                        received_ms: now_ms,
                    });
                    ServerEvent::Execute(e)
                }
            }
            ClientPdu::SysParam(p) => match p.required_handshake_flag() {
                Some(flag) if self.advertised_flags & flag == 0 => {
                    ServerEvent::Ignored("system parameter the server did not advertise")
                }
                _ => ServerEvent::SysParam(p),
            },
            ClientPdu::Activate { window_id, enabled } => {
                if self.has_window(window_id) {
                    ServerEvent::Activate { window_id, enabled }
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::SysMenu(m) => {
                if self.has_window(m.window_id) {
                    ServerEvent::SysMenu(m)
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::SysCommand(c) => {
                if self.has_window(c.window_id) {
                    ServerEvent::SysCommand(c)
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::NotifyEvent(n) => {
                if self.notify.contains(&(n.window_id, n.notify_icon_id)) {
                    ServerEvent::NotifyEvent(n)
                } else {
                    ServerEvent::Ignored("no such notification icon")
                }
            }
            ClientPdu::GetAppId { window_id } => {
                if self.has_window(window_id) {
                    ServerEvent::GetAppId { window_id }
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::WindowMove(r) => {
                if self.has_window(r.window_id) {
                    ServerEvent::WindowMove(r)
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::WindowSnap(r) => {
                if self.advertised_flags & handshake_ex::SNAP_ARRANGE_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed("window snap not advertised"));
                }
                if self.has_window(r.window_id) {
                    ServerEvent::WindowSnap(r)
                } else {
                    ServerEvent::Ignored("no such window")
                }
            }
            ClientPdu::LangBar { status } => {
                if !self.both(level::DOCKED_LANGBAR_SUPPORTED) {
                    return Err(RailError::NotAllowed("language bar not negotiated"));
                }
                out.send.push(ServerPdu::LangBar {
                    status: self.lang_bar_status,
                });
                ServerEvent::LangBar { status }
            }
            ClientPdu::LanguageImeInfo(i) => {
                if !self.both(level::LANGUAGE_IME_SYNC_SUPPORTED) {
                    return Err(RailError::NotAllowed("language IME sync not negotiated"));
                }
                ServerEvent::LanguageImeInfo(i)
            }
            ClientPdu::Compartment(c) => {
                if !self.both(level::LANGUAGE_IME_SYNC_SUPPORTED) {
                    return Err(RailError::NotAllowed("language IME sync not negotiated"));
                }
                ServerEvent::Compartment(c)
            }
            ClientPdu::Cloak { window_id, cloaked } => {
                if !self.both(level::WINDOW_CLOAKING_SUPPORTED) {
                    return Err(RailError::NotAllowed("window cloaking not negotiated"));
                }
                match self.windows.get_mut(&window_id) {
                    Some(w) if w.on_client => {
                        w.cloaked = cloaked;
                        ServerEvent::Cloak { window_id, cloaked }
                    }
                    _ => ServerEvent::Ignored("no such window"),
                }
            }
            ClientPdu::TextScale { factor } => {
                if self.advertised_flags & handshake_ex::TEXT_SCALE_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed("text scale not advertised"));
                }
                ServerEvent::TextScale { factor }
            }
            ClientPdu::CaretBlink { rate } => {
                if self.advertised_flags & handshake_ex::CARET_BLINK_SUPPORTED == 0 {
                    return Err(RailError::NotAllowed("caret blink not advertised"));
                }
                ServerEvent::CaretBlink { rate }
            }
        };
        out.events.push(event);
        Ok(out)
    }

    fn receive_initializing(
        &mut self,
        pdu: &ClientPdu,
        mut out: ServerOutput,
    ) -> Result<ServerOutput, RailError> {
        if !self.got_handshake {
            let ClientPdu::Handshake(h) = pdu else {
                return Err(RailError::Unexpected("PDU before the handshake"));
            };
            self.got_handshake = true;
            self.client_build = Some(h.build_number);
            out.events.push(ServerEvent::Handshake {
                build_number: h.build_number,
            });
            return Ok(out);
        }
        let ClientPdu::Status(s) = pdu else {
            return Err(RailError::Unexpected("PDU before the client information"));
        };
        self.client_status = s.flags;
        self.got_client_info = true;
        self.state = ServerState::SyncDesktop;
        out.events
            .push(ServerEvent::ClientInformation { flags: s.flags });
        if s.flags & client_status::ZORDER_SYNC != 0 {
            match self.marker_window {
                Some(id) => out.send.push(ServerPdu::ZOrderSync {
                    window_id_marker: id,
                }),
                None => out.events.push(ServerEvent::MarkerWindowRequested),
            }
        } else if let Some(id) = self.marker_window.take() {
            out.events
                .push(ServerEvent::MarkerWindowDestroy { window_id: id });
        }
        Ok(out)
    }

    fn known_window(&self, window_id: u32) -> Result<(), RailError> {
        if self.has_window(window_id) {
            Ok(())
        } else {
            Err(RailError::Unexpected("no such window"))
        }
    }

    /// Check and encode one PDU for the client. The Handshake and HandshakeEx are sent by
    /// [`Self::start`] and refused here. An execute result must answer a request awaiting one; the
    /// Z-Order Sync PDU records the marker window.
    pub fn send(&mut self, pdu: &ServerPdu) -> Result<Vec<u8>, RailError> {
        if !matches!(
            self.state,
            ServerState::SyncDesktop | ServerState::WaitForData
        ) {
            return Err(RailError::NotReady);
        }
        let mut exec_index = None;
        match pdu {
            ServerPdu::Handshake(_) | ServerPdu::HandshakeEx(_) => {
                return Err(RailError::Unexpected("sent by the machine"));
            }
            ServerPdu::ExecResult(r) => {
                exec_index = Some(
                    self.pending
                        .iter()
                        .position(|p| p.flags == r.flags && p.exe_or_file == r.exe_or_file)
                        .ok_or(RailError::Unsolicited("execute result"))?,
                );
            }
            ServerPdu::SysParam(_) => {}
            ServerPdu::MinMaxInfo(m) => {
                self.require_local_move_size()?;
                self.known_window(m.window_id)?;
            }
            ServerPdu::LocalMoveSize(m) => {
                self.require_local_move_size()?;
                self.known_window(m.window_id)?;
                let w = self.windows[&m.window_id];
                if m.start {
                    if w.moving {
                        return Err(RailError::Unexpected("move/size already started"));
                    }
                    if !w.min_max_sent {
                        return Err(RailError::Unexpected(
                            "move/size start without a min max info",
                        ));
                    }
                } else if !w.moving {
                    return Err(RailError::Unexpected("move/size end without a start"));
                }
            }
            ServerPdu::AppId(a) => self.known_window(a.window_id)?,
            ServerPdu::AppIdEx(a) => self.known_window(a.window_id)?,
            ServerPdu::LangBar { .. } if !self.both(level::DOCKED_LANGBAR_SUPPORTED) => {
                return Err(RailError::NotAllowed("language bar not negotiated"));
            }
            ServerPdu::Compartment(_)
                if !(self.both(level::LANGUAGE_IME_SYNC_SUPPORTED)
                    && self.both(level::SERVER_TO_CLIENT_IME_SYNC_SUPPORTED)) =>
            {
                return Err(RailError::NotAllowed(
                    "server to client IME sync not negotiated",
                ));
            }
            ServerPdu::ZOrderSync { .. } if !self.client_flag(client_status::ZORDER_SYNC) => {
                return Err(RailError::NotAllowed("Z-order sync not requested"));
            }
            ServerPdu::Cloak { window_id, cloaked } => {
                if !self.cloak_pdu_allowed() {
                    return Err(RailError::NotAllowed("window cloak PDU not negotiated"));
                }
                self.known_window(*window_id)?;
                if self.windows[window_id].cloaked == *cloaked {
                    return Err(RailError::NotAllowed("window already in that cloak state"));
                }
            }
            ServerPdu::PowerDisplayRequest { .. }
                if !self.client_flag(client_status::POWER_DISPLAY_REQUEST_SUPPORTED) =>
            {
                return Err(RailError::NotAllowed(
                    "power display request not advertised",
                ));
            }
            ServerPdu::TaskbarInfo(_) if !self.both(level::SHELL_INTEGRATION_SUPPORTED) => {
                return Err(RailError::NotAllowed("shell integration not negotiated"));
            }
            _ => {}
        }
        let bytes = pdu.encode()?;
        match pdu {
            ServerPdu::ExecResult(_) => {
                if let Some(i) = exec_index {
                    self.pending.remove(i);
                }
            }
            ServerPdu::MinMaxInfo(m) => {
                if let Some(w) = self.windows.get_mut(&m.window_id) {
                    w.min_max_sent = true;
                }
            }
            ServerPdu::LocalMoveSize(m) => {
                if let Some(w) = self.windows.get_mut(&m.window_id) {
                    w.min_max_sent = false;
                    w.moving = m.start;
                }
            }
            ServerPdu::LangBar { status } => self.lang_bar_status = *status,
            ServerPdu::ZOrderSync { window_id_marker } => {
                self.marker_window = Some(*window_id_marker);
            }
            ServerPdu::Cloak { window_id, cloaked } => {
                if let Some(w) = self.windows.get_mut(window_id) {
                    w.cloaked = *cloaked;
                }
            }
            _ => {}
        }
        Ok(bytes)
    }

    fn require_local_move_size(&self) -> Result<(), RailError> {
        if self.local_move_size() {
            Ok(())
        } else {
            Err(RailError::NotAllowed("local move/size not negotiated"))
        }
    }

    /// The server's window cloaked or uncloaked (3.3.5.2.9.2): what to send. Nothing when the window is
    /// already in that state, as after the client's own Window Cloak State Change PDU (3.3.5.2.9.1,
    /// MUST NOT send it back). When the client cannot process the PDU, the answer is the order to
    /// send instead.
    pub fn cloak_changed(
        &mut self,
        window_id: u32,
        cloaked: bool,
    ) -> Result<CloakAction, RailError> {
        if !matches!(
            self.state,
            ServerState::SyncDesktop | ServerState::WaitForData
        ) {
            return Err(RailError::NotReady);
        }
        let Some(w) = self.windows.get(&window_id).copied() else {
            return Err(RailError::Unexpected("no such window"));
        };
        if w.cloaked == cloaked {
            return Ok(CloakAction::None);
        }
        if self.cloak_pdu_allowed() {
            return self
                .send(&ServerPdu::Cloak { window_id, cloaked })
                .map(CloakAction::Pdu);
        }
        if let Some(w) = self.windows.get_mut(&window_id) {
            w.cloaked = cloaked;
        }
        Ok(if cloaked {
            CloakAction::DeletedWindowOrder
        } else {
            CloakAction::WindowInformationOrder
        })
    }

    fn check_icon_location(&self, cache_id: u8, cache_entry: u16) -> Result<(), RailError> {
        if cache_id == NO_CACHE {
            return Ok(());
        }
        if cache_id >= self.client_caps.num_icon_caches
            || cache_entry >= self.client_caps.num_icon_cache_entries
        {
            return Err(RailError::LimitExceeded("icon cache location"));
        }
        Ok(())
    }

    fn check_window_info(&self, w: &WindowInfo) -> Result<(), RailError> {
        if w.needs_supported_ex() && self.client_caps.wnd_support_level < window_level::SUPPORTED_EX
        {
            return Err(RailError::NotAllowed(
                "window field needs TS_WINDOW_LEVEL_SUPPORTED_EX",
            ));
        }
        if (w.resize_margin_x.is_some() || w.resize_margin_y.is_some())
            && !self.client_flag(client_status::WINDOW_RESIZE_MARGIN_SUPPORTED)
        {
            return Err(RailError::NotAllowed("resize margins not advertised"));
        }
        if (w.app_bar_state.is_some() || w.app_bar_edge.is_some())
            && !self.client_flag(client_status::APPBAR_REMOTING_SUPPORTED)
        {
            return Err(RailError::NotAllowed(
                "application desktop toolbars not advertised",
            ));
        }
        if w.is_new {
            if !self.windows.contains_key(&w.window_id)
                && self.windows.len() >= self.policy.max_windows
            {
                return Err(RailError::LimitExceeded("windows"));
            }
        } else {
            self.known_window(w.window_id)?;
        }
        Ok(())
    }

    fn check_window_icon(&self, w: &WindowIcon) -> Result<(), RailError> {
        if self.client_flag(client_status::SUPPRESS_ICON_ORDERS) {
            return Err(RailError::NotAllowed(
                "icon orders suppressed by the client",
            ));
        }
        self.known_window(w.window_id)?;
        let limit = if self.client_flag(client_status::HIGH_DPI_ICONS_SUPPORTED) {
            ICON_SIDE_LIMIT_HIGH_DPI
        } else {
            ICON_SIDE_LIMIT
        };
        if w.icon.width > limit || w.icon.height > limit {
            return Err(RailError::NotAllowed("icon larger than the client accepts"));
        }
        self.check_icon_location(w.icon.cache_id, w.icon.cache_entry)
    }

    fn check_cached_icon(&self, w: &WindowCachedIcon) -> Result<(), RailError> {
        if self.client_flag(client_status::SUPPRESS_ICON_ORDERS) {
            return Err(RailError::NotAllowed(
                "icon orders suppressed by the client",
            ));
        }
        self.known_window(w.window_id)?;
        self.check_cached(w.cached.cache_id, w.cached.cache_entry)
    }

    fn check_cached(&self, cache_id: u8, cache_entry: u16) -> Result<(), RailError> {
        if self.cached.contains(&(cache_id, cache_entry)) {
            Ok(())
        } else {
            Err(RailError::Unexpected("cached icon never specified"))
        }
    }

    fn remember_cached(&mut self, cache_id: u8, cache_entry: u16) {
        if cache_id != NO_CACHE {
            self.cached.insert((cache_id, cache_entry));
        }
    }

    /// Check and encode one windowing order (2.2.1.3) for the client, from the control octet on. The
    /// orders travel in the graphics update stream, not on the channel. Allowed once the client's
    /// Client Information has arrived. The machine tracks which windows and notification icons the
    /// client now holds.
    pub fn window_order(&mut self, order: &WindowOrder) -> Result<Vec<u8>, RailError> {
        if !matches!(
            self.state,
            ServerState::SyncDesktop | ServerState::WaitForData
        ) {
            return Err(RailError::NotReady);
        }
        match order {
            WindowOrder::Window(w) => self.check_window_info(w)?,
            WindowOrder::Icon(w) => self.check_window_icon(w)?,
            WindowOrder::CachedIcon(w) => self.check_cached_icon(w)?,
            WindowOrder::DeletedWindow { window_id } => {
                self.known_window(*window_id)?;
            }
            WindowOrder::NotifyIcon(n) => {
                let key = (n.window_id, n.notify_icon_id);
                if n.is_new {
                    if !self.notify.contains(&key)
                        && self.notify.len() >= self.policy.max_notify_icons
                    {
                        return Err(RailError::LimitExceeded("notification icons"));
                    }
                } else if !self.notify.contains(&key) {
                    return Err(RailError::Unexpected("no such notification icon"));
                }
                if let Some(i) = &n.icon {
                    self.check_icon_location(i.cache_id, i.cache_entry)?;
                }
                if let Some(c) = &n.cached_icon {
                    self.check_cached(c.cache_id, c.cache_entry)?;
                }
            }
            WindowOrder::DeletedNotifyIcon {
                window_id,
                notify_icon_id,
            } => {
                if !self.notify.contains(&(*window_id, *notify_icon_id)) {
                    return Err(RailError::Unexpected("no such notification icon"));
                }
            }
            WindowOrder::Desktop(d) => {
                if d.arc_completed && self.state != ServerState::SyncDesktop {
                    return Err(RailError::Unexpected("no synchronisation to complete"));
                }
            }
            WindowOrder::NonMonitoredDesktop => {}
        }
        let bytes = order.encode()?;
        match order {
            WindowOrder::Window(w) => {
                if w.is_new {
                    self.windows.insert(
                        w.window_id,
                        WinRec {
                            on_client: true,
                            cloaked: false,
                            min_max_sent: false,
                            moving: false,
                        },
                    );
                }
            }
            WindowOrder::Icon(w) => self.remember_cached(w.icon.cache_id, w.icon.cache_entry),
            WindowOrder::DeletedWindow { window_id } => {
                let keep = self.windows.get(window_id).is_some_and(|w| w.cloaked);
                if keep {
                    if let Some(w) = self.windows.get_mut(window_id) {
                        w.on_client = false;
                        w.min_max_sent = false;
                        w.moving = false;
                    }
                } else {
                    self.windows.remove(window_id);
                }
            }
            WindowOrder::NotifyIcon(n) => {
                self.notify.insert((n.window_id, n.notify_icon_id));
                if let Some(i) = &n.icon {
                    self.remember_cached(i.cache_id, i.cache_entry);
                }
            }
            WindowOrder::DeletedNotifyIcon {
                window_id,
                notify_icon_id,
            } => {
                self.notify.remove(&(*window_id, *notify_icon_id));
            }
            WindowOrder::Desktop(d) => {
                if d.hooked {
                    self.hooked = true;
                }
                if d.arc_began {
                    self.windows.clear();
                    self.notify.clear();
                    self.state = ServerState::SyncDesktop;
                } else if d.arc_completed || (d.hooked && self.state == ServerState::SyncDesktop) {
                    self.state = ServerState::WaitForData;
                }
            }
            WindowOrder::NonMonitoredDesktop => {
                self.hooked = false;
                self.windows.clear();
                self.notify.clear();
                self.state = ServerState::SyncDesktop;
            }
            WindowOrder::CachedIcon(_) => {}
        }
        Ok(bytes)
    }
}
