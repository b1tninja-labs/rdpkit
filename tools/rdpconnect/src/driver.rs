//! The connection driver: X.224 negotiation, the TLS upgrade, `CredSSP`, then the session to the active state.
//!
//! One function, [`run`], owns the socket and the order of the phases, and hands the library what it documents
//! (`Session::feed`, `poll_transmit`, `security_upgrade_done`, `set_time_ms`). It never returns `Err`: a failure is
//! in [`Outcome::error`] beside whatever trace, screen and fingerprint there are, because a failed run is still
//! evidence (and the fingerprint of a refused certificate is the thing the person came for).

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use rdpkit::gcc::{
    ClientBlock, ClientCoreData, ClientCoreOptional, ClientSecurityData, ConferenceCreateRequest,
};
use rdpkit::info::Password;
use rdpkit::input::{FastPathEvent, PointerEvent};
use rdpkit::mcs::{ConnectInitial, DomainParameters};
use rdpkit::screen::Screen;
use rdpkit::session::{Config, Event, SecurityPolicy, Session, State, X509Trust, client_info};
use rdpkit::share::{DataBody, DataPdu, STREAM_LOW};
use rdpkit::trace::{Trace, TraceConfig};
use rdpkit::update::{InclusiveRect, PDUTYPE2_REFRESH_RECT, RefreshRect};
use rdpkit::x224::{ConnectionRequest, NegReq};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::{ConfigBuilder, ExtendedMainSecret, ProtocolVersion};

use crate::channels::{ChannelOptions, ChannelReport, Channels};
use crate::gfx::{GfxOptions, UpdateStats};
use crate::nla::{Credentials, NlaParams, run_credssp};
use crate::rng::SharedRng;
use crate::tlschan::{Step, TlsAlerts, TlsChannel, TlsInfo};
use crate::trust::{Fingerprint, Observed, PinAuthenticator, TrustPolicy};

/// `PROTOCOL_RDP`, Standard RDP Security (MS-RDPBCGR 2.2.1.1.1): no TLS, the session encrypts.
pub const PROTOCOL_RDP: u32 = 0x0000_0000;
/// The encryption methods offered by default: 40-bit, 128-bit, 56-bit and FIPS (2.2.1.3.2).
pub const METHODS_ALL: u32 = 0x1b;
/// `PROTOCOL_SSL` (MS-RDPBCGR 2.2.1.1.1).
pub const PROTOCOL_SSL: u32 = 0x0000_0001;
/// `PROTOCOL_HYBRID` (MS-RDPBCGR 2.2.1.1.1).
pub const PROTOCOL_HYBRID: u32 = 0x0000_0002;
/// `PROTOCOL_HYBRID_EX` (MS-RDPBCGR 2.2.1.1.1).
pub const PROTOCOL_HYBRID_EX: u32 = 0x0000_0008;

/// What the caller decides.
#[allow(clippy::struct_excessive_bools)] // independent switches
#[derive(Clone)]
pub struct Options {
    /// The account. Its `Debug` is redacted.
    pub credentials: Credentials,
    /// Requested desktop width.
    pub width: u16,
    /// Requested desktop height.
    pub height: u16,
    /// The longest the connection may take to reach `State::Active`.
    pub connect_timeout: Duration,
    /// How long to keep reading after `State::Active`, so that the first screens arrive.
    pub hold: Duration,
    /// The `requestedProtocols` of the Connection Request: any of [`PROTOCOL_SSL`], [`PROTOCOL_HYBRID`],
    /// [`PROTOCOL_HYBRID_EX`]. `PROTOCOL_RDP` (Standard RDP Security) is followed only with
    /// [`Self::standard_security`]; otherwise a server that selects it is refused.
    pub protocols: u32,
    /// How the server's certificate is judged.
    pub trust: TrustPolicy,
    /// The name given to TLS as `server_name` (SNI), if any. tlskit sends none for an IP literal.
    pub server_name: Option<String>,
    /// The `CredSSP` version to offer (2 to 6).
    pub credssp_version: u32,
    /// Authenticate with Kerberos (`--kerberos`): the KDC, realm and service name.
    pub kerberos: Option<crate::kdc::KerberosTarget>,
    /// Carry NTLM in SPNEGO.
    pub spnego: bool,
    /// Refuse an NTLM server that clears sealing, 128-bit keys, key exchange or extended session security.
    pub strict_ntlm: bool,
    /// Accept a TLS 1.2 server that does not do the extended main secret (RFC 7627). Off by default.
    pub allow_no_extended_main_secret: bool,
    /// The static and dynamic channels to host. The default hosts none and requests none.
    pub channels: ChannelOptions,
    /// Record the redacted wire trace (record framing and `TSRequest` skeletons, never contents).
    pub wire_trace: bool,
    /// Offer TLS 1.2 at most (`--tls-max 1.2`).
    pub tls12_only: bool,
    /// TLS 1.3 middlebox compatibility mode: a legacy session id and the dummy `ChangeCipherSpec` (`--tls-compat`).
    pub tls_compat: bool,
    /// Ask for session tickets, which puts `psk_key_exchange_modes` in the TLS 1.3 `ClientHello`. **On by default
    /// because a Windows Server 2025 Schannel server ends a TLS 1.3 connection whose `ClientHello` lacks it**
    /// (`docs/notes/live-nla.md`); the tool keeps no ticket (the store holds none), so nothing resumes.
    pub request_tickets: bool,
    /// Standard RDP Security (`--security rdp`): `requestedProtocols` is zero and a server that selects it is
    /// followed (Security Exchange, encrypted Client Info) instead of refused. Off by default.
    pub standard_security: bool,
    /// The `encryptionMethods` of the Client Security Data (2.2.1.3.2); only read under Standard RDP Security.
    pub encryption_methods: u32,
    /// Accept a server that selects the 40-bit or 56-bit method (`--allow-weak-keys`); refused by default.
    pub allow_weak_keys: bool,
    /// Under Standard RDP Security, accept a server that selects encryption level none (`--allow-no-encryption`);
    /// refused by default.
    pub allow_no_encryption: bool,
    /// After the active state, send this many fast-path input PDUs (a character typed and erased in the focused
    /// field), each of which makes the server redraw a little: enough traffic to pass the 4,096-packet key update
    /// of Standard RDP Security in both directions (`--churn`). Zero sends nothing.
    pub churn: u32,
    /// After the churn, send this many Refresh Rect PDUs for the whole desktop, each of which makes the server send
    /// the screen again: the server-to-client traffic that passes the 4,096-packet key update (`--refresh`).
    pub refreshes: u32,
    /// The scripted input and its screenshot directory (`--script`).
    pub script: Option<(Vec<crate::script::Step>, std::path::PathBuf)>,
    /// Advertise large pointer shapes (`--large-pointer 96|384`); the default capability sets say nothing of them.
    pub large_pointer: Option<rdpkit::session::LargePointerSize>,
    /// The capability, compression and statistics switches of the classic output path measurement (`gfx.rs`).
    pub gfx: GfxOptions,
    /// Automatic reconnection (`--reconnect`, `reconnect.rs`).
    pub reconnect: crate::reconnect::ReconnectOptions,
    /// The RDP-UDP side channels (`--multitransport`, `multitransport.rs`).
    pub multitransport: Option<crate::multitransport::MtOptions>,
    /// The interactive viewer (`--view`, `view/`): the screen goes to it, its input to the server, and the run lasts
    /// until a side leaves instead of for `hold`.
    pub view: Option<std::sync::Arc<crate::view::Hub>>,
    /// The Hyper-V VM console (`--vmconnect`): this pre-connection PDU goes first in the clear, then TLS and `CredSSP`
    /// at once, and the connection sequence runs inside them (MS-RDPBCGR 5.4.2.2). `protocols` must then hold
    /// [`PROTOCOL_HYBRID`] and not [`PROTOCOL_HYBRID_EX`].
    pub vmconnect: Option<rdpkit::preconnect::PreconnectionPdu>,
}

impl Options {
    /// Defaults: 1024x768, 30 seconds to connect, 5 seconds of hold, TLS and `CredSSP` requested, trust refused,
    /// `CredSSP` version 6 over SPNEGO, strict NTLM.
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            width: 1024,
            height: 768,
            connect_timeout: Duration::from_secs(30),
            hold: Duration::from_secs(5),
            protocols: PROTOCOL_SSL | PROTOCOL_HYBRID,
            trust: TrustPolicy::Refuse,
            server_name: None,
            credssp_version: 6,
            kerberos: None,
            spnego: true,
            strict_ntlm: true,
            allow_no_extended_main_secret: false,
            channels: ChannelOptions::default(),
            wire_trace: false,
            tls12_only: false,
            tls_compat: false,
            request_tickets: true,
            standard_security: false,
            encryption_methods: METHODS_ALL,
            allow_weak_keys: false,
            allow_no_encryption: false,
            churn: 0,
            refreshes: 0,
            script: None,
            large_pointer: None,
            gfx: GfxOptions::default(),
            reconnect: crate::reconnect::ReconnectOptions::default(),
            multitransport: None,
            view: None,
            vmconnect: None,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("credentials", &self.credentials)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("connect_timeout", &self.connect_timeout)
            .field("hold", &self.hold)
            .field("protocols", &self.protocols)
            .field("trust", &self.trust)
            .field("credssp_version", &self.credssp_version)
            .field("spnego", &self.spnego)
            .field("strict_ntlm", &self.strict_ntlm)
            .field("channels", &self.channels)
            .finish_non_exhaustive()
    }
}

/// The Connect Initial: the domain parameters, selectors and core and security block values of the MS-RDPBCGR 4.1.3
/// dump with the desktop size changed and no static channel (read through
/// `tests/session_flow.rs`; this tool has no dependency on it).
///
/// # Panics
/// Never: the GCC encoding of these fixed blocks does not fail.
#[must_use]
pub fn connect_initial(width: u16, height: u16) -> ConnectInitial {
    connect_initial_with(width, height, 0, METHODS_ALL, &GfxOptions::default())
}

/// [`connect_initial`] with `early_flags` OR-ed into the Client Core Data `earlyCapabilityFlags`
/// (`ChannelHost::early_capability_flags`) and the colour depth and connection type of `gfx`: `Some(16)` or `Some(24)`
/// asks for that high colour depth alone; `Some(32)` sets `RNS_UD_CS_WANT_32BPP_SESSION` and `RNS_UD_32BPP_SUPPORT`,
/// with `highColorDepth` 24 as the fallback MS-RDPBCGR 2.2.1.3.2 asks for. `None` is the tool's default.
///
/// # Panics
/// Never: the GCC encoding of these fixed blocks does not fail.
#[must_use]
pub fn connect_initial_with(
    width: u16,
    height: u16,
    early_flags: u16,
    encryption_methods: u32,
    gfx: &GfxOptions,
) -> ConnectInitial {
    connect_initial_blocks(width, height, early_flags, encryption_methods, gfx, false)
}

/// [`connect_initial_with`], optionally with the `CS_MCS_MSGCHANNEL` block (MS-RDPBCGR 2.2.1.3.7): the server sends
/// the Initiate Multitransport Request on the message channel only, and creates that channel only when asked
/// (2.2.15.1, 2.2.1.4.5).
///
/// # Panics
/// Never: the GCC encoding of these fixed blocks does not fail.
#[must_use]
pub fn connect_initial_blocks(
    width: u16,
    height: u16,
    early_flags: u16,
    encryption_methods: u32,
    gfx: &GfxOptions,
    message_channel: bool,
) -> ConnectInitial {
    let (high, mut supported, mut early) = match gfx.bpp {
        Some(16) => (16, 0x0002, 1),
        Some(24) => (24, 0x0001, 1),
        Some(32) => (24, 0x000F, 0x0003),
        _ => (24, 7, 1),
    };
    // RNS_UD_32BPP_SUPPORT (0x0008) with the graphics pipeline: a Windows Server 2025 resets the connection after
    // the Connect Initial when RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL is set without it (captured 2026-12-05,
    // `docs/notes/live-dvc.md`). The pipeline's surfaces are 32 bits per pixel.
    if early_flags & rdpkit::channel_host::RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL != 0 {
        supported |= 8;
    }
    early |= early_flags;
    // RNS_UD_CS_VALID_CONNECTION_TYPE: the connectionType field is meaningful.
    if gfx.connection_type.is_some() {
        early |= 0x0020;
    }
    let mut client_name = [0u8; 32];
    for (i, u) in "RDPCONNECT".encode_utf16().enumerate() {
        client_name[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    let core = ClientCoreData {
        version: 0x0008_0004,
        desktop_width: width,
        desktop_height: height,
        color_depth: 0xCA01,
        sas_sequence: 0xAA03,
        keyboard_layout: 0x0409,
        client_build: 3790,
        client_name,
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: [0; 64],
        optional: ClientCoreOptional {
            post_beta2_color_depth: Some(0xCA01),
            client_product_id: Some(1),
            serial_number: Some(0),
            high_color_depth: Some(high),
            supported_color_depths: Some(supported),
            early_capability_flags: Some(early),
            client_dig_product_id: Some([0; 64]),
            // The session writes the selected protocol into the last of these (the block must carry the fields
            // up to it); the connection type is not flagged valid, so its value is ignored.
            connection_type: Some(gfx.connection_type.unwrap_or(0)),
            pad1octet: Some(0),
            server_selected_protocol: Some(0),
            ..ClientCoreOptional::default()
        },
    };
    let mut blocks = vec![
        ClientBlock::Core(core),
        ClientBlock::Security(ClientSecurityData {
            encryption_methods,
            ext_encryption_methods: 0,
        }),
    ];
    if message_channel {
        blocks.push(ClientBlock::MessageChannel);
    }
    let request = ConferenceCreateRequest { blocks };
    let params = |ch, us, tok, thr, pdu| DomainParameters {
        max_channel_ids: ch,
        max_user_ids: us,
        max_token_ids: tok,
        num_priorities: 1,
        min_throughput: thr,
        max_height: 1,
        max_mcs_pdu_size: pdu,
        protocol_version: 2,
    };
    ConnectInitial {
        calling_domain_selector: vec![1],
        called_domain_selector: vec![1],
        upward_flag: true,
        target_parameters: params(34, 2, 0, 0, 0xffff),
        minimum_parameters: params(1, 1, 1, 0, 0x420),
        maximum_parameters: params(0xffff, 0xfc17, 0xffff, 0, 0xffff),
        user_data: request.encode().expect("fixed GCC blocks encode"),
    }
}

/// `--compdesk`: the Desktop Composition capability set (MS-RDPBCGR 2.2.7.2.8) at level 1 added to `sets`, which are the
/// default sets when empty.
fn with_compdesk(
    opts: &Options,
    mut sets: Vec<rdpkit::caps::CapabilitySet>,
) -> Vec<rdpkit::caps::CapabilitySet> {
    use rdpkit::caps::{CapabilitySet, CompDesk};
    if !opts.channels.compdesk {
        return sets;
    }
    if sets.is_empty() {
        sets = rdpkit::session::CapabilityProfile::bitmap_only()
            .build(opts.width, opts.height)
            .unwrap_or_default();
    }
    sets.retain(|s| !matches!(s, CapabilitySet::CompDesk(_)));
    sets.push(CapabilitySet::CompDesk(CompDesk {
        comp_desk_support_level: 1,
    }));
    sets
}

/// The session `Config`: a Connection Request for `opts.protocols` and no cookie (the cookie would hold the user
/// name in the clear, before TLS).
#[must_use]
pub fn config(opts: &Options) -> Config {
    let correlation_id = opts.multitransport.as_ref().map(|m| m.correlation_id);
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: Vec::new(),
            neg_req: Some(NegReq {
                // MS-RDPBCGR 2.2.1.1.1: the correlation info follows the request when the flag says so; the
                // RDP-UDP SYN carries the same identifier (MS-RDPEUDP 2.2.2.8).
                flags: if correlation_id.is_some() {
                    rdpkit::x224::CORRELATION_INFO_PRESENT
                } else {
                    0
                },
                requested_protocols: opts.protocols,
            }),
            correlation_id,
        },
        connect_initial: connect_initial_blocks(
            opts.width,
            opts.height,
            // The graphics pipeline is only created for a client that says it supports it (MS-RDPBCGR 2.2.1.3.2).
            opts.channels.early_flags
                | if opts.channels.graphics() {
                    rdpkit::channel_host::RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL
                        | rdpkit::channel_host::RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT
                } else {
                    0
                },
            if opts.standard_security {
                opts.encryption_methods
            } else {
                METHODS_ALL
            },
            &opts.gfx,
            opts.multitransport.is_some(),
        ),
        capabilities: with_compdesk(
            opts,
            if opts.gfx.changes_session() {
                opts.gfx
                    .capabilities(opts.width, opts.height)
                    .unwrap_or_default()
            } else {
                opts.large_pointer
                    .and_then(|size| {
                        rdpkit::session::CapabilityProfile::bitmap_only()
                            .with_large_pointer(size)
                            .build(opts.width, opts.height)
                            .ok()
                    })
                    .unwrap_or_default()
            },
        ),
        source_descriptor: b"RDPCONNECT\0".to_vec(),
    }
}

/// What a run produced.
#[allow(clippy::struct_excessive_bools)] // independent facts about one run
pub struct Outcome {
    /// The redacted trace of the session's own PDUs (the TLS records and the `CredSSP` messages are not in it).
    pub trace: Trace,
    /// The rendered screen.
    pub screen: Screen,
    /// The session state when the run ended.
    pub final_state: State,
    /// Whether the session reached `State::Active`.
    pub reached_active: bool,
    /// Whether the peer closed the connection before the run ended by itself.
    pub closed_by_peer: bool,
    /// Why the run stopped early, in words that hold no credential and no address. `None` for a clean end.
    pub error: Option<String>,
    /// The run ended because the connection was lost, which another attempt may get past: a socket failure, a close
    /// without `close_notify`, or running out of time before the active state. Never set when the server said why
    /// (a Set Error Info code, a Disconnect Provider Ultimatum, a TLS alert or `close_notify`), for a refused
    /// certificate, for a `CredSSP` failure, for a protocol error, or for a session that was not [`State::Active`]
    /// when it had been (a sign-out starts with Deactivate All).
    pub link_lost: bool,
    /// Screen events that the screen refused.
    pub screen_errors: u64,
    /// Whether the server sent a licensing PDU that the session leaves to the caller.
    pub license_pdu_seen: bool,
    /// The licensing exchange this tool answered (`src/licclient.rs`).
    pub license: crate::licclient::LicenseClient,
    /// The protocol the server selected, once it has.
    pub selected_protocol: Option<u32>,
    /// TLS version and suite, once negotiated.
    pub tls: Option<TlsInfo>,
    /// What the trust step saw (fingerprints, verdict); empty when TLS never started.
    pub observed: Observed,
    /// The TLS alerts that crossed the connection, typed (a refused certificate shows as the alert this side sent).
    pub tls_alerts: TlsAlerts,
    /// The `CredSSP` version in force, when `CredSSP` ran to the end.
    pub credssp_version: Option<u32>,
    /// What the hosted channels did (counts and lengths only); empty when none was asked for.
    pub channels: ChannelReport,
    /// The redacted wire trace, when `Options::wire_trace` was set; empty otherwise.
    pub wire_trace: Vec<String>,
    /// Under Standard RDP Security: the method and level the session derived keys for.
    pub encryption: Option<String>,
    /// Under Standard RDP Security: `proprietary` or `x509`, the form of the server certificate.
    pub certificate_form: Option<&'static str>,
    /// Lifecycle and pointer events and script steps, one line each, no contents (`events.txt`).
    pub events: Vec<String>,
    /// What arrived, by kind, when `GfxOptions::stats` was set.
    pub update_stats: Option<UpdateStats>,
    /// The auto-reconnect cookie of the last Save Session Info that carried one (a secret: never written out).
    pub cookie: Option<rdpkit::update::ArcScPrivatePacket>,
    /// The server reported that automatic reconnection failed (Auto-Reconnect Status, MS-RDPBCGR 3.2.5.6.1): any
    /// cookie held for this session is to be discarded. [`Outcome::cookie`] then holds only one that arrived later.
    pub cookie_refused: bool,
    /// The session id of the last Logon Info Version 2 (MS-RDPBCGR 2.2.10.1.1.2).
    pub session_id: Option<u32>,
    /// `--multitransport`: the lines of `multitransport.txt` (times, lengths, flags; no cookie, key or payload).
    pub multitransport: Vec<String>,
    /// `--multitransport`: one summary line per transport.
    pub multitransport_summary: Vec<String>,
    /// The socket failed or closed with no word from the server; `link_lost` is judged from this at the end.
    io_failed: bool,
    /// A Set Error Info with a code arrived.
    server_gave_reason: bool,
    /// Request ids of the Initiate Multitransport Requests not yet taken up by the transport driver.
    mt_requests: Vec<u32>,
    /// `inputFlags` of the server's Input capability set, for the input the viewer sends.
    server_input_flags: u16,
    /// The user channel, I/O channel and share identifiers, for the PDUs this driver builds itself.
    ids: Ids,
}

#[derive(Default)]
struct Ids {
    user: u16,
    io: u16,
    share: u32,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The transport under the session.
enum Link {
    Plain(TcpStream),
    Tls(Box<TlsChannel<TcpStream>>),
    Gone,
}

enum Read1 {
    Data(Vec<u8>),
    /// TLS octets arrived and completed no application data yet: more of the record is on its way.
    Progress,
    /// The read timed out: nothing arrived.
    Idle,
    Closed,
}

impl Link {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Plain(s) => s
                .write_all(bytes)
                .and_then(|()| s.flush())
                .map_err(|e| format!("write failed: {}", e.kind())),
            Self::Tls(c) => c.send(bytes),
            Self::Gone => Err("no connection".into()),
        }
    }

    /// After a failed read or a close: whether the server gave no notice of it at the TLS layer.
    fn silent(&self) -> bool {
        match self {
            Self::Tls(c) => {
                let alerts = c.alerts();
                !c.peer_said_goodbye() && alerts.received.is_none() && alerts.sent.is_none()
            }
            Self::Plain(_) | Self::Gone => true,
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<Read1, String> {
        match self {
            Self::Plain(s) => match s.read(buf) {
                Ok(0) => Ok(Read1::Closed),
                Ok(n) => Ok(Read1::Data(buf[..n].to_vec())),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    Ok(Read1::Idle)
                }
                Err(e) => Err(format!("read failed: {}", e.kind())),
            },
            Self::Tls(c) => {
                let step = c.step()?;
                let plain = c.take_plain();
                if !plain.is_empty() {
                    return Ok(Read1::Data(plain));
                }
                // A `close_notify` in the same read as the last data was reported with the data: say so now, not
                // only once the socket closes.
                Ok(match step {
                    _ if c.has_ended() => Read1::Closed,
                    Step::Ended => Read1::Closed,
                    Step::Progress => Read1::Progress,
                    Step::Idle => Read1::Idle,
                })
            }
            Self::Gone => Err("no connection".into()),
        }
    }
}

fn tls_config(opts: &Options) -> Result<tlskit::tls::Config, String> {
    let mut b = ConfigBuilder::default();
    b.server_name.clone_from(&opts.server_name);
    b.floor = ProtocolVersion::Tls12;
    if opts.tls12_only {
        b.ceiling = ProtocolVersion::Tls12;
        // The TLS 1.3 suites (0x13xx) are refused below a TLS 1.3 ceiling.
        b.cipher_suites.retain(|c| c >> 8 != 0x13);
    }
    b.middlebox_compatibility = opts.tls_compat;
    if opts.request_tickets && !opts.tls12_only {
        // tlskit offers `psk_key_exchange_modes` only when resumption is configured, which needs a store and a name.
        // The store holds no entry (a bound of zero stores nothing), so a ticket the server issues is dropped and
        // no connection resumes: CredSSP must not resume. An IP literal as the name sends no `server_name`.
        b.session_store = Some(
            tlskit_io::store::LockedStore::new(MemorySessionStore::new(0, Policy12::default()))
                .handle(),
        );
        b.resumption = true;
        if b.server_name.is_none() {
            b.server_name = Some("0.0.0.0".into());
        }
    }
    if opts.allow_no_extended_main_secret {
        b.extended_main_secret = ExtendedMainSecret::OfferedAndTolerated;
    }
    b.build().map_err(|e| format!("TLS configuration: {e:?}"))
}

/// Everything the upgrade needs, so that the function reads top to bottom.
struct Upgrade<'a> {
    opts: &'a Options,
    rng: &'a SharedRng,
    selected: u32,
    expired: &'a mut dyn FnMut() -> bool,
}

/// TLS, then `CredSSP` when the server selected it. Returns the channel; fills `out`.
fn upgrade(
    stream: TcpStream,
    u: &mut Upgrade<'_>,
    out: &mut Outcome,
) -> Result<Box<TlsChannel<TcpStream>>, String> {
    let (auth, observed) = PinAuthenticator::new(u.opts.trust.clone());
    let cfg = tls_config(u.opts)?;
    let mut chan = TlsChannel::start(stream, cfg, Box::new(u.rng.clone()), auth)?;
    if u.opts.wire_trace {
        chan.enable_wire_log();
    }
    let r = chan.establish(u.expired);
    out.observed = observed.borrow().clone();
    out.tls = Some(chan.info());
    out.tls_alerts = chan.alerts();
    if r.is_ok() && !chan.peer_certificates().is_empty() {
        // The engine's own view of the accepted chain, not the authenticator's copy. The authenticator's record is
        // kept for a refusal, where tlskit may have cleared the chain (TLS 1.3) and the failed handshake has taken
        // the authenticator with it.
        out.observed.chain = chan
            .peer_certificates()
            .iter()
            .map(|c| Fingerprint::of(c))
            .collect();
    }
    if let Err(e) = r {
        out.io_failed = out.observed.refusal.is_none()
            && out.tls_alerts.received.is_none()
            && out.tls_alerts.sent.is_none()
            && !chan.peer_said_goodbye();
        // A refused certificate is the interesting case: say why, with the fingerprint left to the caller.
        return Err(match out.observed.refusal {
            Some(why) => format!("the server certificate was refused: {why}"),
            None => e,
        });
    }
    if u.selected & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) != 0 {
        let params = NlaParams {
            credentials: &u.opts.credentials,
            version: u.opts.credssp_version,
            spnego: u.opts.spnego,
            strict_ntlm: u.opts.strict_ntlm,
            server_public_key: out.observed.leaf_public_key.clone(),
            workstation: "RDPCONNECT",
            kerberos: u.opts.kerberos.as_ref(),
        };
        let r = run_credssp(&mut chan, &params, u.rng, u.expired);
        // The alerts and the wire trace are read after the exchange, so that an alert that ended CredSSP (the
        // server's `InternalError`, say) is in the summary and not only in the error text.
        out.tls_alerts = chan.alerts();
        out.wire_trace = chan.wire_lines();
        out.credssp_version = Some(r?);
    } else {
        out.wire_trace = chan.wire_lines();
    }
    Ok(Box::new(chan))
}

fn new_session(opts: &Options) -> Result<Session, rdpkit::Error> {
    let mut session = Session::new(config(opts))?;
    session.set_security_policy(SecurityPolicy {
        require_encryption: !opts.allow_no_encryption,
        allow_weak_keys: opts.allow_weak_keys,
        require_requested_protocol: true,
    })?;
    if opts.standard_security && matches!(opts.trust, TrustPolicy::InsecureAny) {
        // The chain of an X.509 server certificate is not validated: `--insecure-trust-any` says so.
        session.set_x509_trust(X509Trust::AcceptUnverified)?;
    }
    let c = &opts.credentials;
    let mut info = client_info(
        c.domain(),
        c.user(),
        Password::new(c.expose_password().to_string()),
    );
    opts.gfx.apply_info(&mut info);
    if let Some(r) = &opts.channels.rail {
        info.alternate_shell.clone_from(&r.shell);
    }
    if let Some(m) = &opts.multitransport {
        session.set_multitransport_request(m.flags)?;
    }
    crate::reconnect::apply(&opts.reconnect, &mut session, &mut info)?;
    session.set_client_info(info)?;
    if let Some(order) = opts.gfx.rdp6_order {
        session.set_rdp6_bit_order(order);
    }
    if let Some(pdu) = &opts.vmconnect {
        session.set_preconnection(pdu)?;
        session.set_direct_approach()?;
    }
    Ok(session)
}

fn flush(
    session: &mut Session,
    link: &mut Link,
    out: &mut Outcome,
    now_ms: &mut dyn FnMut() -> u64,
) -> Result<(), String> {
    // A security upgrade pending before any Connection Confirm is the Direct Approach: what goes out is the
    // pre-connection PDU, which names the VM, so the trace gets its length only.
    let preconnection =
        out.selected_protocol.is_none() && session.state() == State::AwaitSecurityUpgrade;
    while let Some(p) = session.poll_transmit() {
        out.trace.set_tick(now_ms());
        if preconnection {
            out.trace.record_preconnection(p.len());
        } else {
            out.trace.record_tx(&p);
        }
        link.write_all(&p)?;
    }
    Ok(())
}

/// After a failed write: how long nothing may arrive before there is taken to be nothing left to read. Longer than the
/// socket's own read timeout, which is as short as 5 ms and can fall between two segments of one record.
const DRAIN_QUIET: Duration = Duration::from_millis(200);
/// After a failed write: the most reads, and the longest time, spent on what is left.
const DRAIN_READS: usize = 4096;
const DRAIN_TIME: Duration = Duration::from_secs(5);

/// A write failed: whether the link was lost, or the server had ended the session and its reason was still unread.
/// What is left to read goes to the session, so that an Ultimatum or a Set Error Info is seen.
fn lost_on_write(session: &mut Session, link: &mut Link, buf: &mut [u8]) -> bool {
    drain_after_write(session, link, buf, DRAIN_READS, DRAIN_TIME)
}

/// [`lost_on_write`] within `reads` reads and `time`. Running out of either says "not lost": the server may still have
/// been saying why, and a session that is not retried is the safe mistake.
fn drain_after_write(
    session: &mut Session,
    link: &mut Link,
    buf: &mut [u8],
    reads: usize,
    time: Duration,
) -> bool {
    let start = Instant::now();
    let mut heard = start;
    for _ in 0..reads {
        if start.elapsed() >= time {
            break;
        }
        match link.read(buf) {
            Ok(Read1::Data(bytes)) => {
                heard = Instant::now();
                if session.feed(&bytes).is_err() {
                    return false;
                }
            }
            Ok(Read1::Progress) => heard = Instant::now(),
            Ok(Read1::Closed) | Err(_) => return link.silent(),
            Ok(Read1::Idle) => {
                if heard.elapsed() >= DRAIN_QUIET {
                    return true;
                }
            }
        }
    }
    false
}

/// [`Outcome::link_lost`] from how the loop ended.
fn link_lost(io_failed: bool, server_gave_reason: bool, reached_active: bool, last: State) -> bool {
    io_failed
        && !server_gave_reason
        && last != State::Disconnected
        && (!reached_active || last == State::Active)
}

fn drain_events(
    session: &mut Session,
    out: &mut Outcome,
    channels: &mut Option<Channels>,
    now_ms: &mut dyn FnMut() -> u64,
) {
    while let Some(ev) = session.poll_event() {
        out.trace.set_tick(now_ms());
        out.trace.record_event(&ev);
        if let Some(line) = crate::script::describe(&ev) {
            out.events.push(format!("t={} event {line}", now_ms()));
        }
        if let Event::ConnectionConfirmed { selected_protocol } = &ev {
            out.selected_protocol = Some(*selected_protocol);
        }
        if let Event::ServerCapabilities { capabilities, .. } = &ev {
            for c in capabilities {
                if let rdpkit::caps::CapabilitySet::Input(i) = c {
                    out.server_input_flags = i.input_flags;
                }
            }
        }
        match &ev {
            Event::ServerCertificate { .. } => out.certificate_form = Some("x509"),
            Event::UserAttached { user_id } => out.ids.user = *user_id,
            Event::BasicSettingsExchanged { io_channel_id, .. } => out.ids.io = *io_channel_id,
            Event::DemandActive { share_id } => out.ids.share = *share_id,
            Event::EncryptionEstablished { method, level } => {
                out.encryption = Some(format!("{method:?} level {level}"));
                out.certificate_form.get_or_insert("proprietary");
            }
            _ => {}
        }
        if let Event::License(pdu) = &ev {
            out.license_pdu_seen = true;
            for reply in out.license.on_pdu(pdu, &crate::rng::SharedRng::os()) {
                if let Err(e) = session.send_license_pdu(reply) {
                    out.license.log.push(format!("send refused: {e}"));
                }
            }
        }
        if matches!(&ev, Event::ErrorInfo(e) if !e.is_none()) {
            out.server_gave_reason = true;
        }
        if matches!(ev, Event::AutoReconnectStatus(_)) {
            out.cookie = None;
            out.cookie_refused = true;
        }
        if let Event::SessionInfo(info) = &ev {
            crate::reconnect::note_session_info(info, &mut out.cookie, &mut out.session_id);
        }
        if let Event::Multitransport(req) = &ev {
            out.mt_requests.push(req.request_id);
        }
        // A hosted channel consumes the data of its own channel; the screen sees the rest.
        if let Some(ch) = channels.as_mut() {
            if ch.handle_event(session, now_ms(), &ev) {
                continue;
            }
        }
        if let Some(st) = out.update_stats.as_mut() {
            st.on_event(&ev);
        }
        if let Err(e) = out.screen.on_event(&ev) {
            out.screen_errors += 1;
            out.trace.record_error(&e);
        }
    }
    if let Some(ch) = channels.as_mut() {
        out.screen_errors += ch.service(session, now_ms(), &mut out.screen);
        out.channels = ch.report.clone();
    }
}

/// The most `events.txt` lines kept for a viewer run, which has no natural end.
const MAX_VIEW_EVENTS: usize = 2000;

/// One turn of the viewer: the connection state and the screen to it; its input and clipboard text to the session.
fn serve_viewer(
    viewer: &mut crate::view::Bridge,
    session: &mut Session,
    out: &mut Outcome,
    channels: &mut Option<Channels>,
    now: u64,
) -> Result<(), String> {
    out.events.truncate(MAX_VIEW_EVENTS);
    let active = session.state() == State::Active;
    viewer.publish(&mut out.screen, now, false);
    if active {
        viewer.hub().set_connection(crate::view::Connection::Active);
    }
    if let Some(ch) = channels.as_mut() {
        if let Some(text) = ch.take_view_clipboard() {
            viewer.hub().set_remote_clipboard(text);
        }
        if let Some(text) = viewer.hub().take_local_clipboard() {
            ch.set_view_clipboard(text);
        }
    }
    if let Some(disp) = channels.as_ref().and_then(Channels::disp_state) {
        // Held until the Display Control channel is open and the server's limits are known, then sent once the
        // requests have been quiet (`resize::QUIET_MS`).
        let (ready, opened, caps) = {
            let s = disp.borrow();
            (s.channel.is_some() && s.caps.is_some(), s.opened, s.caps)
        };
        if let Some((w, h)) = viewer.due_resize(now, active && ready, opened) {
            let note = match crate::script::monitor_layout_bytes(caps.as_ref(), w, h) {
                Ok(bytes) => {
                    disp.borrow_mut().outgoing.push(bytes);
                    viewer.hub().set_resize_refusal(None);
                    "layout queued".to_string()
                }
                Err(e) => {
                    viewer
                        .hub()
                        .set_resize_refusal(Some(format!("resize {w}x{h} {e}")));
                    e
                }
            };
            out.events.push(format!("t={now} resize {w}x{h}: {note}"));
        }
    }
    if let (true, Some((w, h))) = (active, out.screen.size()) {
        let size = (
            u16::try_from(w).unwrap_or(u16::MAX),
            u16::try_from(h).unwrap_or(u16::MAX),
        );
        viewer
            .send_input(session, now, size, out.server_input_flags)
            .map_err(|e| format!("viewer input: {e}"))?;
    }
    Ok(())
}

/// Run one connection on `stream` to `State::Active`, then keep reading for `opts.hold`.
///
/// `now_ms` is the caller's monotonic clock in milliseconds; it is the trace's tick and the session's clock. The
/// stream's read timeout is set by this function.
#[must_use]
pub fn run(
    stream: TcpStream,
    opts: &Options,
    rng: &SharedRng,
    now_ms: &mut dyn FnMut() -> u64,
) -> Outcome {
    let out = connect_and_hold(stream, opts, rng, now_ms);
    // Said here as well, so that a run that stopped before its loop tells a waiting page.
    if let Some(hub) = &opts.view {
        hub.set_connection(crate::view::Connection::Ended);
    }
    out
}

// One loop that reads top to bottom as the connection does; splitting it would scatter the exit conditions.
#[allow(clippy::too_many_lines)]
fn connect_and_hold(
    stream: TcpStream,
    opts: &Options,
    rng: &SharedRng,
    now_ms: &mut dyn FnMut() -> u64,
) -> Outcome {
    let mut out = Outcome {
        trace: Trace::with_config(TraceConfig::new()),
        screen: Screen::new(),
        final_state: State::AwaitConnectionConfirm,
        reached_active: false,
        closed_by_peer: false,
        error: None,
        link_lost: false,
        io_failed: false,
        server_gave_reason: false,
        screen_errors: 0,
        license_pdu_seen: false,
        license: crate::licclient::LicenseClient::default(),
        selected_protocol: None,
        tls: None,
        observed: Observed::default(),
        tls_alerts: TlsAlerts::default(),
        credssp_version: None,
        channels: ChannelReport::default(),
        wire_trace: Vec::new(),
        encryption: None,
        certificate_form: None,
        ids: Ids::default(),
        cookie: None,
        cookie_refused: false,
        session_id: None,
        events: Vec::new(),
        update_stats: opts.gfx.stats.then(UpdateStats::default),
        multitransport: Vec::new(),
        multitransport_summary: Vec::new(),
        mt_requests: Vec::new(),
        server_input_flags: 0,
    };
    // A script paces its input in milliseconds, so the read must not hold the loop for 100.
    let poll = if opts.script.is_some() || opts.multitransport.is_some() || opts.view.is_some() {
        5
    } else if opts.churn > 0 || opts.refreshes > 0 {
        30
    } else {
        100
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(poll)));
    let mut churn_left = opts.churn;
    let mut refresh_left = opts.refreshes;
    let _ = stream.set_nodelay(true);
    // The UDP transports go to the same host and port as the TCP connection (MS-RDPEUDP 2.1).
    let mut mt = match (&opts.multitransport, stream.peer_addr()) {
        (Some(m), Ok(peer)) => Some(crate::multitransport::Mt::new(
            m.clone(),
            opts.trust.clone(),
            opts.server_name.clone(),
            peer,
            rng.clone(),
        )),
        _ => None,
    };
    let mut session = match new_session(opts) {
        Ok(s) => s,
        Err(e) => {
            out.trace.record_error(&e);
            out.error = Some(format!("session start: {e}"));
            return out;
        }
    };

    let mut channels = match Channels::new(&opts.channels) {
        Ok(c) => c,
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    if let Some(ch) = &channels {
        if let Err(e) = ch.configure(&mut session) {
            out.trace.record_error(&e);
            out.error = Some(format!("channel configuration: {e}"));
            return out;
        }
    }

    let start = now_ms();
    let deadline = start.saturating_add(millis(opts.connect_timeout));
    let mut link = Link::Plain(stream);
    let mut last_state: Option<State> = None;
    let mut active_at: Option<u64> = None;
    let mut runner = opts
        .script
        .as_ref()
        .map(|(steps, dir)| crate::script::Runner::new(steps.clone(), dir));
    let mut script_done_at: Option<u64> = None;
    let mut viewer = opts
        .view
        .as_ref()
        .map(|hub| crate::view::Bridge::new(std::sync::Arc::clone(hub)));
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        session.set_time_ms(now_ms());
        drain_events(&mut session, &mut out, &mut channels, now_ms);
        if let Some(m) = mt.as_mut() {
            for id in std::mem::take(&mut out.mt_requests) {
                m.open(&mut session, id);
            }
            m.service(
                &mut session,
                channels.as_mut().and_then(Channels::dvc_channel_mut),
            );
            // What the transports made the session want to say (an Initiate Multitransport Response).
            if let Err(e) = flush(&mut session, &mut link, &mut out, now_ms) {
                out.io_failed = lost_on_write(&mut session, &mut link, &mut buf);
                out.error = Some(e);
                break;
            }
        }
        // Checked before anything more is sent: the Connect Initial and, later, the Client Info must not go out in
        // the clear because the server chose Standard RDP Security.
        if out.selected_protocol == Some(0) && !opts.standard_security {
            out.error = Some(
                "the server selected Standard RDP Security (no TLS); it is followed only with --security rdp".into(),
            );
            break;
        }
        if let Err(e) = flush(&mut session, &mut link, &mut out, now_ms) {
            out.io_failed = lost_on_write(&mut session, &mut link, &mut buf);
            out.error = Some(e);
            break;
        }
        if session.state() == State::AwaitClientRandom {
            // 5.3.4: a fresh random per connection, from the operating system; the session wipes its copy.
            match rng.array::<32>() {
                Ok(mut random) => {
                    if let Err(e) = session.provide_client_random_wiping(&mut random) {
                        out.trace.record_error(&e);
                        out.error = Some(format!("client random: {e}"));
                        break;
                    }
                }
                Err(e) => {
                    out.error = Some(format!("client random: {}", e.kind()));
                    break;
                }
            }
            continue;
        }
        let state = session.state();
        if last_state != Some(state) {
            out.trace.set_tick(now_ms());
            out.trace.record_state(state);
            last_state = Some(state);
        }
        if state == State::Active && active_at.is_none() {
            active_at = Some(now_ms());
            out.reached_active = true;
        }
        if state == State::Active {
            if let Some(r) = runner.as_mut() {
                let disp = channels.as_ref().and_then(Channels::disp_state);
                let p = r.advance(&mut session, now_ms(), &out.screen, disp.as_ref());
                out.events.append(&mut r.log);
                if let Err(e) = flush(&mut session, &mut link, &mut out, now_ms) {
                    out.error = Some(e);
                    break;
                }
                match p {
                    crate::script::Progress::Done => {
                        script_done_at.get_or_insert_with(&mut *now_ms);
                    }
                    crate::script::Progress::Close => break,
                    crate::script::Progress::Running => {}
                }
            }
        }
        if state == State::Active
            && opts.reconnect.leave_on_cookie
            && out.cookie.is_some()
            && (runner.is_none() || script_done_at.is_some())
        {
            // Leave the session on the server (Disc) instead of logging off: the Ultimatum only.
            if let Err(e) = session.disconnect() {
                out.error = Some(format!("disconnect: {e}"));
            } else if let Err(e) = flush(&mut session, &mut link, &mut out, now_ms) {
                out.error = Some(e);
            }
            out.events.push(format!(
                "t={} disconnect provider ultimatum sent after the cookie arrived",
                now_ms()
            ));
            break;
        }
        if let Some(v) = viewer.as_mut() {
            if let Err(e) = serve_viewer(v, &mut session, &mut out, &mut channels, now_ms()) {
                out.error = Some(e);
                break;
            }
            if let Err(e) = flush(&mut session, &mut link, &mut out, now_ms) {
                out.io_failed = lost_on_write(&mut session, &mut link, &mut buf);
                out.error = Some(e);
                break;
            }
            if v.hub().disconnect_requested() {
                // As `disconnect` in a script: the Ultimatum, then the socket is closed.
                if state == State::Active {
                    let sent = session
                        .disconnect()
                        .map_err(|e| format!("disconnect: {e}"))
                        .and_then(|()| flush(&mut session, &mut link, &mut out, now_ms));
                    out.error = sent.err();
                }
                out.events
                    .push(format!("t={} disconnect asked for in the viewer", now_ms()));
                break;
            }
        }
        match state {
            State::Disconnected => break,
            State::Failed => {
                out.error.get_or_insert_with(|| "session failed".into());
                break;
            }
            State::AwaitSecurityUpgrade => {
                // The Direct Approach has no Connection Confirm yet: CredSSP is hard-coded.
                let selected = out
                    .selected_protocol
                    .unwrap_or(if opts.vmconnect.is_some() {
                        PROTOCOL_HYBRID
                    } else {
                        0
                    });
                let Link::Plain(stream) = std::mem::replace(&mut link, Link::Gone) else {
                    out.error = Some("security upgrade requested twice".into());
                    break;
                };
                if selected & (PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) == 0 {
                    out.error = Some(format!(
                        "the server selected protocol {selected:#x}, which this tool does not speak"
                    ));
                    break;
                }
                let mut expired = || now_ms() >= deadline;
                let mut up = Upgrade {
                    opts,
                    rng,
                    selected,
                    expired: &mut expired,
                };
                match upgrade(stream, &mut up, &mut out) {
                    Ok(mut chan) => {
                        if let Err(e) = session.security_upgrade_done() {
                            out.trace.record_error(&e);
                            out.error = Some(format!("security upgrade: {e}"));
                            break;
                        }
                        // The server may already have sent the first octets after CredSSP.
                        let early = chan.take_plain();
                        link = Link::Tls(chan);
                        if !early.is_empty() {
                            out.trace.set_tick(now_ms());
                            out.trace.record_rx(&early);
                            if let Err(e) = session.feed(&early) {
                                out.trace.record_error(&e);
                                drain_events(&mut session, &mut out, &mut channels, now_ms);
                                out.error = Some(format!("session error: {e}"));
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        out.error = Some(e);
                        break;
                    }
                }
                continue;
            }
            _ => {}
        }
        if churn_left > 0 && state == State::Active {
            // PTRFLAGS_MOVE; the position walks along a row so that no two PDUs are alike.
            let x = u16::try_from(churn_left % 1000).unwrap_or(0);
            let mv = FastPathEvent::Mouse(PointerEvent {
                flags: 0x0800,
                x,
                y: 10,
            });
            if let Err(e) = session.send_fast_path_input(&[mv]) {
                out.trace.record_error(&e);
                out.error = Some(format!("churn: {e}"));
                break;
            }
            churn_left -= 1;
        } else if refresh_left > 0 && state == State::Active {
            let body = RefreshRect {
                areas: vec![InclusiveRect {
                    left: 0,
                    top: 0,
                    right: opts.width.saturating_sub(1),
                    bottom: opts.height.saturating_sub(1),
                }],
            };
            let pdu = DataPdu {
                pdu_source: out.ids.user,
                share_id: out.ids.share,
                pad1: 0,
                stream_id: STREAM_LOW,
                uncompressed_length: None,
                body: DataBody::Other {
                    pdu_type2: PDUTYPE2_REFRESH_RECT,
                    data: body.encode().unwrap_or_default(),
                },
            };
            let sent = pdu
                .encode()
                .and_then(|b| session.send_protected(out.ids.io, 0, &b));
            if let Err(e) = sent {
                out.trace.record_error(&e);
                out.error = Some(format!("refresh: {e}"));
                break;
            }
            refresh_left -= 1;
        }
        let now = now_ms();
        let hold_from = if runner.is_some() {
            script_done_at
        } else {
            active_at
        };
        let over = match hold_from {
            _ if churn_left > 0 || refresh_left > 0 => false,
            Some(_) if viewer.is_some() => false,
            Some(t) => now.saturating_sub(t) >= millis(opts.hold),
            // The connect deadline ends the wait for the active state, not a script that is still running.
            None => active_at.is_none() && now >= deadline,
        };
        if over {
            if active_at.is_none() {
                out.io_failed = true;
                out.error = Some("timed out before the session was active".into());
            }
            break;
        }
        match link.read(&mut buf) {
            Ok(Read1::Closed) => {
                out.events
                    .push(format!("t={} link closed by the peer", now_ms()));
                out.closed_by_peer = true;
                out.io_failed = link.silent();
                if !out.reached_active {
                    out.error = Some("the server closed the connection".into());
                }
                break;
            }
            Ok(Read1::Data(bytes)) => {
                out.trace.set_tick(now_ms());
                out.trace.record_rx(&bytes);
                if let Err(e) = session.feed(&bytes) {
                    out.trace.record_error(&e);
                    drain_events(&mut session, &mut out, &mut channels, now_ms);
                    out.error = Some(format!("session error: {e}"));
                    break;
                }
            }
            Ok(Read1::Progress | Read1::Idle) => {}
            Err(e) => {
                out.events.push(format!("t={} link error: {e}", now_ms()));
                out.closed_by_peer = true;
                out.io_failed = link.silent();
                if !out.reached_active {
                    out.error = Some(e);
                }
                break;
            }
        }
    }
    if let Link::Tls(c) = &mut link {
        c.close();
    }
    if let Some(mut m) = mt {
        m.close();
        out.multitransport_summary = m.summary();
        out.multitransport = std::mem::take(&mut m.report);
    }
    // Whatever the last reads brought to the hosted channels.
    drain_events(&mut session, &mut out, &mut channels, now_ms);
    if let Some(v) = viewer.as_mut() {
        v.publish(&mut out.screen, now_ms(), true);
    }
    out.final_state = session.state();
    out.link_lost = link_lost(
        out.io_failed,
        out.server_gave_reason,
        out.reached_active,
        out.final_state,
    );
    if let Some(st) = out.update_stats.as_mut() {
        st.set_bulk(session.bulk_stats());
        let sets = config(opts).capabilities;
        st.set_client_sets(&if sets.is_empty() {
            rdpkit::session::default_capabilities(1024, 768)
        } else {
            sets
        });
    }
    out.trace.set_tick(now_ms());
    out.trace.record_state(out.final_state);
    let unsupported = out.screen.unsupported();
    out.trace.record_unsupported(&unsupported);
    out
}

/// The fingerprint line a person needs to decide, or `None` when the server never presented a certificate.
#[must_use]
pub fn fingerprint_report(observed: &Observed) -> Option<String> {
    let leaf: Fingerprint = observed.leaf()?;
    let mut s = format!("server certificate SHA-256: {}", leaf.colon_hex());
    for (i, extra) in observed.chain.iter().enumerate().skip(1) {
        let _ = write!(s, "\n  chain[{i}] SHA-256: {}", extra.colon_hex());
    }
    Some(s)
}

/// A clock for tests and the binary: milliseconds since creation.
pub fn monotonic_ms() -> impl FnMut() -> u64 {
    let t0 = std::time::Instant::now();
    move || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "testcert.rs"]
mod testcert;

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::channel_host::RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL as GFX;
    use rdpkit::server_session::{ServerConfig, ServerSession};
    use rdpkit::update::ErrorInfo;

    #[test]
    fn a_link_is_lost_only_when_the_server_said_nothing() {
        let active = State::Active;
        assert!(link_lost(true, false, true, active));
        assert!(link_lost(true, false, false, State::AwaitConnectionConfirm));
        // No socket failure; a reason from the server; an Ultimatum.
        assert!(!link_lost(false, false, true, active));
        assert!(!link_lost(true, true, true, active));
        assert!(!link_lost(true, false, false, State::Disconnected));
        // Live once and then deactivated, as a sign-out begins.
        assert!(!link_lost(true, false, true, State::AwaitDemandActive));
    }

    fn core(early: u16) -> ClientCoreData {
        core_gfx(early, &GfxOptions::default())
    }

    fn core_gfx(early: u16, gfx: &GfxOptions) -> ClientCoreData {
        let ci = connect_initial_with(800, 600, early, METHODS_ALL, gfx);
        let req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
        req.blocks
            .into_iter()
            .find_map(|b| match b {
                ClientBlock::Core(c) => Some(c),
                _ => None,
            })
            .unwrap()
    }

    /// MS-RDPBCGR 2.2.1.3.2: the graphics flag goes into `earlyCapabilityFlags` with `RNS_UD_32BPP_SUPPORT` in
    /// `supportedColorDepths`; a Windows Server 2025 resets the connection when the first is set without the second
    /// (captured from Windows Server 2025, 2026-12-05). Without the flag the block is what it was.
    #[test]
    fn the_graphics_flag_brings_32_bit_support_with_it() {
        let plain = core(0).optional;
        assert_eq!(plain.early_capability_flags, Some(1));
        assert_eq!(plain.supported_color_depths, Some(7));
        let gfx = core(GFX | 0x80).optional;
        assert_eq!(gfx.early_capability_flags, Some(1 | GFX | 0x80));
        assert_eq!(gfx.supported_color_depths, Some(15));
        // An extra flag that is not the graphics flag leaves the depths alone.
        assert_eq!(core(0x40).optional.supported_color_depths, Some(7));
    }

    /// A recording alone asks for the graphics pipeline, so the server is told of it as for `egfx`.
    #[test]
    fn a_recording_alone_sets_the_graphics_early_flag() {
        let mut opts = Options::new(crate::Credentials::new("D", "u", "p"));
        opts.channels.avc420_record = Some("unused".into());
        let ci = config(&opts).connect_initial;
        let req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
        let flags = req.blocks.into_iter().find_map(|b| match b {
            ClientBlock::Core(c) => c.optional.early_capability_flags,
            _ => None,
        });
        assert_eq!(flags.map(|f| f & GFX), Some(GFX));
    }

    /// `--bpp` and `--connection-type` change the Client Core Data and nothing else: 32 bpp is the
    /// `RNS_UD_CS_WANT_32BPP_SESSION` flag, `RNS_UD_32BPP_SUPPORT` and a `highColorDepth` of 24 as the fallback
    /// (MS-RDPBCGR 2.2.1.3.2); a connection type is valid only with its flag.
    #[test]
    fn the_depth_and_connection_type_switches_set_the_core_data() {
        let with = |bpp, ct| {
            core_gfx(
                0,
                &GfxOptions {
                    bpp,
                    connection_type: ct,
                    ..GfxOptions::default()
                },
            )
            .optional
        };
        let c = with(Some(32), None);
        assert_eq!(c.high_color_depth, Some(24));
        assert_eq!(c.supported_color_depths, Some(0x0F));
        assert_eq!(c.early_capability_flags, Some(0x03));
        let c = with(Some(16), None);
        assert_eq!(
            (c.high_color_depth, c.supported_color_depths),
            (Some(16), Some(0x02))
        );
        let c = with(Some(24), None);
        assert_eq!(
            (c.high_color_depth, c.supported_color_depths),
            (Some(24), Some(0x01))
        );
        let c = with(None, Some(6));
        assert_eq!(c.early_capability_flags, Some(1 | 0x20));
        assert_eq!(c.connection_type, Some(6));
        let c = with(None, None);
        assert_eq!(
            (c.early_capability_flags, c.connection_type),
            (Some(1), Some(0))
        );
    }

    enum Server {
        V13(Box<tlskit::tls13::Server<Signer>>),
        V12(Box<tlskit::tls12_server::Server>),
    }

    impl Server {
        fn new(version: ProtocolVersion) -> Self {
            let rng = SharedRng::os();
            let key = tlskit::p256::SecretKey::from_bytes(&rng.array::<32>().unwrap()).unwrap();
            let chain = vec![testcert::self_signed(&key, "drain test", &[9; 32])];
            if version == ProtocolVersion::Tls12 {
                let credential =
                    tlskit::tls12_server::Credential::ecdhe(chain, Box::new(Signer(key)));
                let cfg = tlskit::tls12_server::ServerConfig::new(vec![credential]);
                let server = tlskit::tls12_server::Server::new(cfg, Box::new(Random12(rng)));
                return Self::V12(Box::new(server.unwrap()));
            }
            let mut cfg = tlskit::tls13::ServerConfig::default();
            cfg.certificate_chain = chain;
            let mut inputs = tlskit::tls13::ServerInputs::new(rng.array().unwrap());
            inputs.x25519_secret = Some(rng.array().unwrap());
            inputs.p256_secret = Some(rng.array().unwrap());
            inputs.p384_secret = Some(rng.array().unwrap());
            let server = tlskit::tls13::Server::new(cfg, inputs, Signer(key)).unwrap();
            Self::V13(Box::new(server))
        }

        /// Takes what the client sent; whether the handshake completed with it.
        fn handle_input(&mut self, data: &[u8]) -> bool {
            let mut done = false;
            match self {
                Self::V13(s) => {
                    s.handle_input(data).unwrap();
                    while let Some(e) = s.poll_event() {
                        done |= matches!(e, tlskit::tls13::Event::HandshakeComplete);
                    }
                }
                Self::V12(s) => {
                    s.handle_input(data).unwrap();
                    while let Some(e) = s.poll_event() {
                        done |= matches!(e, tlskit::tls12::Event::HandshakeComplete);
                    }
                }
            }
            done
        }

        fn send_application_data(&mut self, data: &[u8]) {
            match self {
                Self::V13(s) => s.send_application_data(data).unwrap(),
                Self::V12(s) => s.send_application_data(data).unwrap(),
            }
        }

        fn close(&mut self) {
            match self {
                Self::V13(s) => s.close(),
                Self::V12(s) => s.close().unwrap(),
            }
        }

        fn take_output(&mut self) -> Vec<u8> {
            match self {
                Self::V13(s) => s.take_output(),
                Self::V12(s) => s.take_output(),
            }
        }
    }

    struct Random12(SharedRng);

    impl tlskit::tls12::Random for Random12 {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
            tlskit::tls::Random::fill(&mut self.0, out)
        }
    }

    impl tlskit::tls12_server::Signer for Signer {
        fn kind(&self) -> tlskit::tls12_server::SignerKind {
            tlskit::tls12_server::SignerKind::Ecdsa
        }
        fn schemes(&self) -> &[tlskit::auth::SignatureScheme] {
            &[tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256]
        }
        fn sign(
            &mut self,
            _scheme: tlskit::auth::SignatureScheme,
            content: &[u8],
        ) -> tlskit::Result<Vec<u8>> {
            Ok(testcert::der_sign(&self.0, content, &[7; 32]))
        }
    }

    /// A TLS server, and the client's link to it with the handshake done and a read timeout of 5 ms.
    struct Peer {
        sock: TcpStream,
        server: Server,
    }

    struct Signer(tlskit::p256::SecretKey);

    impl tlskit::tls13::Signer for Signer {
        fn scheme(&self) -> tlskit::auth::SignatureScheme {
            tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256
        }
        fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
            Ok(testcert::der_sign(&self.0, content, &[7; 32]))
        }
    }

    /// A connected pair of loopback sockets, the client's with a read timeout of 5 ms.
    fn sockets() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (sock, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        (client, sock)
    }

    /// Serves the handshake on `sock`; `None` when the client leaves in it.
    fn serve(
        mut sock: TcpStream,
        version: ProtocolVersion,
    ) -> std::thread::JoinHandle<Option<Peer>> {
        let mut server = Server::new(version);
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    return None;
                }
                let done = server.handle_input(&buf[..n]);
                sock.write_all(&server.take_output()).unwrap();
                if done {
                    return Some(Peer { sock, server });
                }
            }
        })
    }

    fn start_client<S: Read + Write>(stream: S, version: ProtocolVersion) -> TlsChannel<S> {
        let mut opts = options();
        opts.trust = TrustPolicy::InsecureAny;
        opts.tls12_only = version == ProtocolVersion::Tls12;
        let (auth, _observed) = PinAuthenticator::new(opts.trust.clone());
        TlsChannel::start(
            stream,
            tls_config(&opts).unwrap(),
            Box::new(SharedRng::os()),
            auth,
        )
        .unwrap()
    }

    /// The link, its server, and a second handle on the client's socket with which to break its writes.
    fn tls_link_of(version: ProtocolVersion) -> (Link, Peer, TcpStream) {
        let (client, sock) = sockets();
        let handle = client.try_clone().unwrap();
        let serving = serve(sock, version);
        let mut chan = start_client(client, version);
        chan.establish(&mut || false).unwrap();
        assert_eq!(chan.info().version, Some(version));
        (
            Link::Tls(Box::new(chan)),
            serving.join().unwrap().unwrap(),
            handle,
        )
    }

    fn tls_link() -> (Link, Peer) {
        let (link, peer, _) = tls_link_of(ProtocolVersion::Tls13);
        (link, peer)
    }

    /// Shuts the client's write half, and sees a write fail as one would in a run.
    fn fail_writes(link: &mut Link, handle: &TcpStream) {
        handle.shutdown(std::net::Shutdown::Write).unwrap();
        let e = link.write_all(b"input").unwrap_err();
        assert!(e.starts_with("write failed"), "{e}");
    }

    fn options() -> Options {
        Options::new(Credentials::new("", "u", "not-a-real-password"))
    }

    /// One full record that leaves a session waiting for more (the start of a long TPKT), then `close_notify`.
    fn record_then_goodbye(peer: &mut Peer) -> Vec<u8> {
        let mut data = vec![0; 16 * 1024];
        data[..4].copy_from_slice(&[3, 0, 0xff, 0xff]);
        peer.server.send_application_data(&data);
        peer.server.close();
        peer.server.take_output()
    }

    /// Whether the link was lost when the server's last words come in `pieces`, `gap` apart.
    fn lost_with_pieces(pieces: usize, gap: Duration) -> bool {
        let (mut link, mut peer) = tls_link();
        let wire = record_then_goodbye(&mut peer);
        let size = wire.len().div_ceil(pieces);
        let sending = std::thread::spawn(move || {
            for piece in wire.chunks(size) {
                peer.sock.write_all(piece).unwrap();
                std::thread::sleep(gap);
            }
            peer
        });
        let mut session = new_session(&options()).unwrap();
        let lost = lost_on_write(&mut session, &mut link, &mut vec![0; 16 * 1024]);
        drop(sending.join().unwrap());
        lost
    }

    #[test]
    fn a_goodbye_behind_a_record_that_outlasts_the_read_timeout_is_read() {
        assert!(!lost_with_pieces(2, Duration::from_millis(40)));
    }

    /// Octets that complete no record are still news: the quiet time starts again with each.
    #[test]
    fn a_goodbye_behind_a_slowly_arriving_record_is_read() {
        assert!(!lost_with_pieces(8, DRAIN_QUIET / 2));
    }

    #[test]
    fn a_link_that_stays_quiet_is_lost() {
        let (mut link, _peer) = tls_link();
        let mut session = new_session(&options()).unwrap();
        let start = Instant::now();
        assert!(lost_on_write(&mut session, &mut link, &mut [0; 64]));
        assert!(start.elapsed() >= DRAIN_QUIET && start.elapsed() < DRAIN_TIME);
    }

    /// A server still talking when a bound is reached may have been about to say why: no retry.
    #[test]
    fn running_out_of_reads_or_time_is_not_a_lost_link() {
        for (reads, time) in [(3, DRAIN_TIME), (usize::MAX, Duration::from_millis(300))] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut sock, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let sending = std::thread::spawn(move || {
                // The start of a long TPKT, then an octet now and then for a second.
                let _ = sock.write_all(&[3, 0, 0xff, 0xff]);
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(20));
                    if sock.write_all(&[0]).is_err() {
                        break;
                    }
                }
                sock
            });
            let mut link = Link::Plain(client);
            let mut session = new_session(&options()).unwrap();
            let start = Instant::now();
            assert!(
                !drain_after_write(&mut session, &mut link, &mut [0; 64], reads, time),
                "{reads} {time:?}"
            );
            assert!(
                start.elapsed() < Duration::from_millis(900),
                "{reads} {time:?}"
            );
            drop(link);
            drop(sending.join().unwrap());
        }
    }

    /// TLS 1.2 answers a `close_notify` at once; with the write side gone the answer fails, and the server's last
    /// data and its goodbye still count. `apart`: the gap before the `close_notify`, or one write for both.
    fn tls12_goodbye_after_a_failed_write(apart: Option<Duration>) {
        let (mut link, mut peer, handle) = tls_link_of(ProtocolVersion::Tls12);
        fail_writes(&mut link, &handle);
        let mut data = vec![0; 16 * 1024];
        data[..4].copy_from_slice(&[3, 0, 0xff, 0xff]);
        peer.server.send_application_data(&data);
        let mut wire = peer.server.take_output();
        peer.server.close();
        let goodbye = peer.server.take_output();
        let sending = std::thread::spawn(move || {
            if let Some(gap) = apart {
                peer.sock.write_all(&wire).unwrap();
                std::thread::sleep(gap);
                peer.sock.write_all(&goodbye).unwrap();
            } else {
                wire.extend(goodbye);
                peer.sock.write_all(&wire).unwrap();
            }
            peer
        });
        let mut session = new_session(&options()).unwrap();
        let lost = lost_on_write(&mut session, &mut link, &mut vec![0; 16 * 1024]);
        let peer = sending.join().unwrap();
        assert!(!lost);
        let Link::Tls(chan) = &link else {
            unreachable!()
        };
        assert!(chan.peer_said_goodbye());
        drop(peer);
    }

    #[test]
    fn a_tls12_goodbye_in_one_write_with_the_data_is_seen_after_a_failed_write() {
        tls12_goodbye_after_a_failed_write(None);
    }

    #[test]
    fn a_tls12_goodbye_after_the_data_is_seen_after_a_failed_write() {
        tls12_goodbye_after_a_failed_write(Some(DRAIN_QUIET / 4));
    }

    /// A client session and a server session, in memory, at the active state.
    fn active_sessions() -> (Session, ServerSession) {
        let mut opts = options();
        opts.protocols = PROTOCOL_SSL;
        let mut client = new_session(&opts).unwrap();
        let mut server = ServerSession::new(ServerConfig::default()).unwrap();
        let mut upgraded = false;
        loop {
            let mut moved = false;
            while let Some(p) = client.poll_transmit() {
                moved = true;
                server.feed(&p).unwrap();
            }
            while let Some(p) = server.poll_transmit() {
                moved = true;
                client.feed(&p).unwrap();
            }
            if !moved {
                if upgraded {
                    break;
                }
                client.security_upgrade_done().unwrap();
                server.security_upgrade_done().unwrap();
                upgraded = true;
            }
        }
        assert_eq!(client.state(), State::Active);
        while client.poll_event().is_some() {}
        (client, server)
    }

    /// The client session after the server's last words, `say`, were read behind a failed write.
    fn told_after_a_failed_write(say: fn(&mut ServerSession)) -> Session {
        let (mut session, mut server) = active_sessions();
        let (mut link, mut peer, handle) = tls_link_of(ProtocolVersion::Tls12);
        fail_writes(&mut link, &handle);
        say(&mut server);
        while let Some(p) = server.poll_transmit() {
            peer.server.send_application_data(&p);
        }
        peer.server.close();
        peer.sock.write_all(&peer.server.take_output()).unwrap();
        assert!(!lost_on_write(
            &mut session,
            &mut link,
            &mut vec![0; 16 * 1024]
        ));
        session
    }

    #[test]
    fn an_error_info_read_after_a_failed_write_reaches_the_session() {
        const CODE: ErrorInfo = ErrorInfo(0x0000_0001);
        let mut session = told_after_a_failed_write(|s| {
            s.send_error_info(CODE).unwrap();
        });
        let mut got = None;
        while let Some(e) = session.poll_event() {
            if let Event::ErrorInfo(info) = e {
                got = Some(info);
            }
        }
        assert_eq!(got, Some(CODE));
    }

    #[test]
    fn an_ultimatum_read_after_a_failed_write_reaches_the_session() {
        let session = told_after_a_failed_write(|s| s.disconnect().unwrap());
        assert_eq!(session.state(), State::Disconnected);
    }

    /// A stream whose writes fail once `left` have gone through.
    struct FailingWrites {
        sock: TcpStream,
        left: usize,
    }

    impl Read for FailingWrites {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.sock.read(buf)
        }
    }

    impl Write for FailingWrites {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.left = self.left.checked_sub(1).ok_or(io::ErrorKind::BrokenPipe)?;
            self.sock.write_all(buf)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Where the input did not end the connection, the failure to send the answer is still the error.
    #[test]
    fn a_handshake_flight_that_cannot_be_written_is_a_write_failure() {
        for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
            let (client, sock) = sockets();
            let serving = serve(sock, version);
            let stream = FailingWrites {
                sock: client,
                left: 1,
            };
            let mut chan = start_client(stream, version);
            let start = Instant::now();
            let e = chan
                .establish(&mut || start.elapsed() > DRAIN_TIME)
                .unwrap_err();
            assert!(e.starts_with("write failed"), "{version:?}: {e}");
            drop(chan);
            assert!(serving.join().unwrap().is_none());
        }
    }
}
