//! A Hyper-V VM console: TCP to the host, the pre-connection PDU, TLS against a pinned certificate, `CredSSP` as the
//! current Windows user, then the connection sequence in the Direct Approach (MS-RDPBCGR 5.4.2.2).
//!
//! The shape for a host application: [`Console::connect`] reports each [`Stage`] and returns an active console;
//! [`Console::poll`] reads once and says what part of [`Console::screen`] changed; [`Console::send_input`] takes
//! keyboard and mouse events; with [`Options::audio`], [`Console::take_audio`] hands out what the server plays. All calls block for at most the socket's read timeout except `connect`, which is bounded
//! by [`Options::timeout`]. A `Console` is used from one thread; [`Console::connect_cancellable`] takes a
//! [`Canceller`] through which another thread interrupts it.
//!
//! No password, token or key is stored, logged or put in an error. The only `TSCredentials` sent is the empty one.

use std::fmt;
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use rdpconnect::Fingerprint;
use rdpconnect::SharedRng;
use rdpconnect::channels::{ChannelOptions, Channels};
use rdpconnect::licclient::LicenseClient;
use rdpconnect::nla::der_sequence_len;
use rdpconnect::tlschan::{Step, TlsChannel};
use rdpconnect::trust::{PinAuthenticator, Refusal, TrustPolicy};
use rdpkit::credssp::{ContextCredSsp, ContextCredSspConfig, TsCredentials, TsRequest};
use rdpkit::info::Password;
use rdpkit::input::FastPathEvent;
use rdpkit::preconnect::PreconnectionPdu;
use rdpkit::screen::{Rect, Screen};
use rdpkit::session::{Config, Event, Session, State, client_info, default_capabilities};
use rdpkit::x224::{ConnectionRequest, NegReq};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::{ConfigBuilder, ProtocolVersion};

use crate::audio::Audio;
pub use crate::audio::{AUDIO_QUEUE_BLOCKS, AUDIO_QUEUE_BYTES, AudioFormatInfo, AudioRead};
pub use crate::cancel::Canceller;
use crate::cancel::Shared;
use crate::context::{SspiContext, console_spn};

/// The port a Hyper-V host serves VM consoles on.
pub const CONSOLE_PORT: u16 = 2179;

/// `PROTOCOL_HYBRID` (MS-RDPBCGR 2.2.1.1.1), the only protocol of the Direct Approach.
const PROTOCOL_HYBRID: u32 = 0x0000_0002;

/// The `CredSSP` version offered.
const CREDSSP_VERSION: u32 = 6;

/// How long one read of the socket waits, unless [`Options::read_wait`] says otherwise.
const READ_TIMEOUT: Duration = Duration::from_millis(50);

/// The longest one write may stall before the connection counts as broken.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often a wait for the TCP connection looks at the canceller.
const CANCEL_LOOK: Duration = Duration::from_millis(20);

/// What to connect to.
#[derive(Debug, Clone)]
pub struct Options {
    /// The Hyper-V host, by name or address.
    pub host: String,
    /// Its console port, normally [`CONSOLE_PORT`].
    pub port: u16,
    /// The VM's id, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    pub vm_id: String,
    /// Ask for the enhanced session (`;EnhancedMode=1`) instead of the basic console.
    pub enhanced: bool,
    /// The SHA-256 fingerprint the server's certificate must have. Without one the connection stops after the TLS
    /// handshake reports what the server presented, before any authentication.
    pub pin: Option<Fingerprint>,
    /// The host name of the service principal name; `host` when `None`.
    pub spn_host: Option<String>,
    /// The desktop width asked for.
    pub width: u16,
    /// The desktop height asked for.
    pub height: u16,
    /// The longest `connect` may take to reach the active state.
    pub timeout: Duration,
    /// The longest one [`Console::poll`] waits for the server when it has sent nothing. It must not be zero.
    pub read_wait: Duration,
    /// Ask for audio playback ([`Console::take_audio`]). Only the enhanced session has been seen to offer it.
    pub audio: bool,
    /// Offer `AVC420` on the graphics pipeline and write each payload into this directory without decoding it. The
    /// files hold screen content. Not together with [`Options::audio`].
    pub avc420_record: Option<PathBuf>,
}

impl Options {
    /// The basic console of `vm_id` on `host`, 1024x768, 30 seconds, no pin.
    #[must_use]
    pub fn new(host: &str, vm_id: &str) -> Self {
        Self {
            host: host.into(),
            port: CONSOLE_PORT,
            vm_id: vm_id.into(),
            enhanced: false,
            pin: None,
            spn_host: None,
            width: 1024,
            height: 768,
            timeout: Duration::from_secs(30),
            read_wait: READ_TIMEOUT,
            audio: false,
            avc420_record: None,
        }
    }
}

/// A step the connection reached. Lengths and names only, never a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage {
    /// The TCP connection is open.
    TcpConnected,
    /// The pre-connection PDU was written in the clear; its length.
    PreconnectionSent(usize),
    /// The server's certificate, whether or not it was accepted.
    Certificate(Fingerprint),
    /// The TLS handshake is complete.
    TlsEstablished {
        /// The protocol version.
        version: Option<ProtocolVersion>,
        /// The cipher suite code point.
        cipher_suite: Option<u16>,
    },
    /// One `TSRequest`, by the fields it holds.
    CredSsp {
        /// Whether this side sent it.
        sent: bool,
        /// Its `version`.
        version: u32,
        /// The length of its token, if it has one.
        token: Option<usize>,
        /// Whether it holds `pubKeyAuth`.
        pub_key_auth: bool,
        /// Whether it holds `authInfo`.
        auth_info: bool,
        /// Its `errorCode`.
        error_code: Option<u32>,
    },
    /// The client's side of `CredSSP` is done: the server's public-key binding verified and `authInfo` sent.
    CredSspComplete {
        /// The package `Negotiate` chose.
        package: String,
        /// The `CredSSP` version in force.
        version: u32,
    },
    /// The X.224 Connection Confirm, inside TLS.
    ConnectionConfirmed(u32),
    /// The MCS Connect Response.
    BasicSettings,
    /// The Attach User Confirm.
    UserAttached,
    /// Every channel is joined.
    ChannelsJoined,
    /// A licensing PDU the caller had to answer.
    Licensing,
    /// Licensing is over.
    LicensingComplete,
    /// The Demand Active arrived.
    DemandActive,
    /// The connection is finalized.
    Active,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TcpConnected => f.write_str("TCP connected"),
            Self::PreconnectionSent(n) => write!(f, "pre-connection PDU sent ({n} octets)"),
            Self::Certificate(fp) => write!(f, "server certificate SHA-256 {fp}"),
            Self::TlsEstablished {
                version,
                cipher_suite,
            } => {
                write!(f, "TLS established: {version:?}")?;
                match cipher_suite {
                    Some(c) => write!(f, ", suite {c:#06x}"),
                    None => Ok(()),
                }
            }
            Self::CredSsp {
                sent,
                version,
                token,
                pub_key_auth,
                auth_info,
                error_code,
            } => {
                let direction = if *sent { "sent" } else { "received" };
                write!(f, "CredSSP TSRequest {direction}: version {version}")?;
                if let Some(n) = token {
                    write!(f, ", negoTokens {n} octets")?;
                }
                if *pub_key_auth {
                    f.write_str(", pubKeyAuth")?;
                }
                if *auth_info {
                    f.write_str(", authInfo")?;
                }
                if let Some(c) = error_code {
                    write!(f, ", errorCode {c:#010x}")?;
                }
                Ok(())
            }
            Self::CredSspComplete { package, version } => {
                write!(f, "CredSSP complete: package {package}, version {version}")
            }
            Self::ConnectionConfirmed(p) => {
                write!(f, "X.224 Connection Confirm: selected protocol {p:#x}")
            }
            Self::BasicSettings => f.write_str("MCS Connect Response"),
            Self::UserAttached => f.write_str("MCS user attached"),
            Self::ChannelsJoined => f.write_str("channels joined"),
            Self::Licensing => f.write_str("licensing PDU answered"),
            Self::LicensingComplete => f.write_str("licensing complete"),
            Self::DemandActive => f.write_str("Demand Active"),
            Self::Active => f.write_str("Active"),
        }
    }
}

/// Why a connection or a poll failed. The text holds statuses and static words, no credential and no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Why [`Console::take_audio`] gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioError {
    /// The connection was made without [`Options::audio`].
    Off,
    /// The buffer does not hold one frame of the audio that waits.
    TooSmall(AudioFormatInfo),
    /// The confirm could not be sent.
    Failed(Error),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("audio was not asked for"),
            Self::TooSmall(format) => write!(
                f,
                "the buffer is under one frame of {} octets",
                format.block_align
            ),
            Self::Failed(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AudioError {}

fn fail(what: impl Into<String>) -> Error {
    Error(what.into())
}

/// The outcome of one `take_audio`: what was copied is returned even when its confirm failed, the failure waiting in
/// `deferred`; with nothing copied the failure is returned at once.
fn settle(
    read: AudioRead,
    sent: Result<(), Error>,
    deferred: &mut Option<Error>,
) -> Result<AudioRead, AudioError> {
    match sent {
        Ok(()) => Ok(read),
        Err(e) if read.len == 0 => Err(AudioError::Failed(e)),
        Err(e) => {
            *deferred = Some(e);
            Ok(read)
        }
    }
}

fn cancelled() -> Error {
    fail("cancelled")
}

fn io_fail(what: &str) -> impl FnOnce(io::Error) -> Error + '_ {
    move |e| fail(format!("{what}: {}", e.kind()))
}

/// What one [`Console::poll`] brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Update {
    /// The part of the screen that changed since the last poll.
    pub dirty: Option<Rect>,
    /// Drawing events taken from the server: bitmap updates, orders, surface commands.
    pub drawing: u32,
    /// The connection is over; `poll` brings nothing more.
    pub ended: bool,
}

/// An active VM console.
pub struct Console {
    session: Session,
    screen: Screen,
    channel: Box<TlsChannel<Shared>>,
    license: LicenseClient,
    rng: SharedRng,
    started: Instant,
    ended: bool,
    cancel: Canceller,
    /// Drawing events applied while connecting, for the first `poll` to report.
    uncounted: u32,
    audio: Option<Audio>,
    /// A confirm that failed to go out after audio had been copied; the next `take_audio` reports it.
    audio_failure: Option<Error>,
    graphics: Option<Channels>,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.cancel.detach();
    }
}

impl fmt::Debug for Console {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Console")
            .field("state", &self.session.state())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

fn new_session(options: &Options) -> Result<Session, rdpkit::Error> {
    let config = Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: Vec::new(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_HYBRID,
            }),
            correlation_id: None,
        },
        connect_initial: rdpconnect::driver::connect_initial_with(
            options.width,
            options.height,
            // The graphics pipeline is only created for a client that says it supports it (MS-RDPBCGR 2.2.1.3.2).
            if options.avc420_record.is_some() {
                rdpkit::channel_host::RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL
                    | rdpkit::channel_host::RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT
            } else {
                0
            },
            rdpconnect::driver::METHODS_ALL,
            &rdpconnect::gfx::GfxOptions::default(),
        ),
        capabilities: default_capabilities(options.width, options.height),
        source_descriptor: b"RDPVM\0".to_vec(),
    };
    let mut session = Session::new(config)?;
    // Licensing wants a Client Info PDU. The sign-in happened in `CredSSP`; this one names nobody.
    session.set_client_info(client_info("", "", Password::new(String::new())))?;
    session.set_preconnection(&PreconnectionPdu::hyperv(&options.vm_id, options.enhanced)?)?;
    session.set_direct_approach()?;
    Ok(session)
}

/// The graphics pipeline, when a recording asks for it. One channel host per session, so not together with audio.
fn graphics_channels(options: &Options, session: &mut Session) -> Result<Option<Channels>, Error> {
    let Some(dir) = &options.avc420_record else {
        return Ok(None);
    };
    if options.audio {
        return Err(fail(
            "audio and AVC420 recording cannot be asked for together",
        ));
    }
    let channels = Channels::new(&ChannelOptions {
        avc420_record: Some(dir.clone()),
        ..ChannelOptions::default()
    })
    .map_err(fail)?;
    if let Some(c) = &channels {
        c.configure(session)
            .map_err(|e| fail(format!("channels: {e}")))?;
    }
    Ok(channels)
}

fn tls_config() -> Result<tlskit::tls::Config, Error> {
    // A Windows Server 2025 ends a TLS 1.3 connection whose ClientHello has no `psk_key_exchange_modes`
    // (`docs/notes/live-nla.md`), which tlskit offers only with resumption configured. The store holds nothing, so
    // nothing resumes; the name is an address literal, which is not sent.
    let store = tlskit_io::store::LockedStore::new(MemorySessionStore::new(0, Policy12::default()));
    let mut builder = ConfigBuilder::default();
    builder.floor = ProtocolVersion::Tls12;
    builder.session_store = Some(store.handle());
    builder.resumption = true;
    builder.server_name = Some("0.0.0.0".into());
    builder
        .build()
        .map_err(|e| fail(format!("TLS configuration: {e:?}")))
}

fn request_stage(sent: bool, der: &[u8]) -> Option<Stage> {
    let r = TsRequest::decode(der).ok()?;
    Some(Stage::CredSsp {
        sent,
        version: r.version,
        token: r.nego_tokens.as_ref().map(|t| t.iter().map(Vec::len).sum()),
        pub_key_auth: r.pub_key_auth.is_some(),
        auth_info: r.auth_info.is_some(),
        error_code: r.error_code,
    })
}

fn credssp(
    channel: &mut TlsChannel<Shared>,
    options: &Options,
    server_public_key: Vec<u8>,
    deadline: Instant,
    cancel: &Canceller,
    report: &mut dyn FnMut(&Stage),
) -> Result<(), Error> {
    let spn = console_spn(options.spn_host.as_deref().unwrap_or(&options.host));
    let context = SspiContext::new(&spn).map_err(|e| fail(format!("SSPI: {e}")))?;
    let config = ContextCredSspConfig {
        version: CREDSSP_VERSION,
        credentials: TsCredentials::empty_password()
            .map_err(|e| fail(format!("CredSSP setup: {e}")))?,
        server_public_key,
        client_nonce: SharedRng::os()
            .array::<32>()
            .map_err(io_fail("randomness"))?,
    };
    let mut client =
        ContextCredSsp::new(config, context).map_err(|e| fail(format!("CredSSP setup: {e}")))?;
    // The SSPI status, when there is one, says more than the crate's static text.
    let describe = |client: &ContextCredSsp<SspiContext>, e: rdpkit::Error| {
        fail(match (client.server_error(), client.context().failure()) {
            (Some(code), _) => format!("CredSSP: the server sent errorCode {code:#010x}"),
            (None, Some(status)) => format!("CredSSP: {e}: {status}"),
            (None, None) => format!("CredSSP: {e}"),
        })
    };
    let mut out = match client.start() {
        Ok(first) => first,
        Err(e) => return Err(describe(&client, e)),
    };
    loop {
        if let Some(stage) = request_stage(true, &out) {
            report(&stage);
        }
        channel.send(&out).map_err(fail)?;
        if client.is_complete() {
            break;
        }
        let request = loop {
            if let Some(n) = der_sequence_len(channel.plain()).map_err(fail)? {
                break channel.consume(n);
            }
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            if Instant::now() >= deadline {
                return Err(fail("timed out in CredSSP"));
            }
            if channel.step().map_err(fail)? == Step::Ended
                && der_sequence_len(channel.plain()).map_err(fail)?.is_none()
            {
                return Err(fail("the server ended the connection during CredSSP"));
            }
        };
        if let Some(stage) = request_stage(false, &request) {
            report(&stage);
        }
        out = match client.receive(&request) {
            Ok(reply) => reply,
            Err(e) => return Err(describe(&client, e)),
        };
    }
    report(&Stage::CredSspComplete {
        package: client.context().package().unwrap_or("unknown").into(),
        version: client.negotiated_version(),
    });
    Ok(())
}

/// Looks the host up and connects, on a thread of its own so that `cancel` is seen while the system waits.
fn open_stream(options: &Options, cancel: &Canceller) -> Result<TcpStream, Error> {
    let (host, port, timeout) = (options.host.clone(), options.port, options.timeout);
    let deadline = Instant::now() + timeout;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("rdpvm-connect".into())
        .spawn(move || {
            let connected = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(io_fail("address"))
                .and_then(|mut found| {
                    found
                        .next()
                        .ok_or_else(|| fail("the host name has no address"))
                })
                .and_then(|address| {
                    TcpStream::connect_timeout(&address, timeout).map_err(io_fail("TCP connect"))
                });
            // Nobody is listening after a cancellation; the stream is then dropped here.
            let _ = sender.send(connected);
        })
        .map_err(io_fail("TCP connect thread"))?;
    loop {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        match receiver.recv_timeout(CANCEL_LOOK) {
            Ok(connected) => return connected,
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            Err(RecvTimeoutError::Timeout) => return Err(fail("TCP connect: timed out")),
            Err(RecvTimeoutError::Disconnected) => return Err(fail("TCP connect failed")),
        }
    }
}

impl Console {
    /// Connects and returns once the session is active.
    ///
    /// # Errors
    ///
    /// The stage that failed and why. Every stage reached before it has been given to `report`.
    pub fn connect(options: &Options, report: &mut dyn FnMut(&Stage)) -> Result<Self, Error> {
        Self::connect_cancellable(options, &Canceller::default(), report)
    }

    /// [`Console::connect`], which `cancel` can stop from another thread. `cancel` keeps working on the console
    /// returned: cancelling then breaks the connection, without the Ultimatum [`Console::disconnect`] sends.
    ///
    /// # Errors
    ///
    /// As [`Console::connect`]; "cancelled" when `cancel` was used.
    pub fn connect_cancellable(
        options: &Options,
        cancel: &Canceller,
        report: &mut dyn FnMut(&Stage),
    ) -> Result<Self, Error> {
        let connected = Self::establish(options, cancel, report);
        if connected.is_err() || cancel.is_cancelled() {
            cancel.detach();
        }
        match connected {
            _ if cancel.is_cancelled() => Err(cancelled()),
            other => other,
        }
    }

    fn establish(
        options: &Options,
        cancel: &Canceller,
        report: &mut dyn FnMut(&Stage),
    ) -> Result<Self, Error> {
        let started = Instant::now();
        let deadline = started + options.timeout;
        let mut session = new_session(options).map_err(|e| fail(format!("session: {e}")))?;
        let audio = options
            .audio
            .then(|| Audio::new(&mut session))
            .transpose()
            .map_err(fail)?;
        let graphics = graphics_channels(options, &mut session)?;

        let stream = open_stream(options, cancel)?;
        stream
            .set_read_timeout(Some(options.read_wait))
            .and_then(|()| stream.set_write_timeout(Some(WRITE_TIMEOUT)))
            .and_then(|()| stream.set_nodelay(true))
            .map_err(io_fail("TCP options"))?;
        let mut stream = Shared::new(stream);
        cancel.attach(&stream);
        report(&Stage::TcpConnected);

        // In the Direct Approach the only thing queued now is the pre-connection PDU.
        while let Some(packet) = session.poll_transmit() {
            stream
                .write_all(&packet)
                .map_err(io_fail("pre-connection PDU"))?;
            report(&Stage::PreconnectionSent(packet.len()));
        }

        let trust = options
            .pin
            .map_or(TrustPolicy::Refuse, |fp| TrustPolicy::Pin(vec![fp]));
        let (auth, observed) = PinAuthenticator::new(trust);
        let mut channel = TlsChannel::start(stream, tls_config()?, Box::new(SharedRng::os()), auth)
            .map_err(fail)?;
        let handshake =
            channel.establish(&mut || cancel.is_cancelled() || Instant::now() >= deadline);
        let observed = observed.borrow().clone();
        if let Some(fp) = observed.leaf() {
            report(&Stage::Certificate(fp));
        }
        if let Err(e) = handshake {
            return Err(fail(match observed.refusal {
                Some(Refusal::NoPolicy) => {
                    "the server certificate was refused: no fingerprint is pinned".into()
                }
                Some(why) => format!("the server certificate was refused: {why}"),
                None => format!("TLS: {e}"),
            }));
        }
        // The authenticator is the only way to accept, so this cannot differ; it is what guards the credentials.
        if !observed.accepted || observed.leaf() != options.pin {
            return Err(fail("TLS finished without the pinned certificate"));
        }
        let info = channel.info();
        report(&Stage::TlsEstablished {
            version: info.version,
            cipher_suite: info.cipher_suite,
        });

        credssp(
            &mut channel,
            options,
            observed.leaf_public_key,
            deadline,
            cancel,
            report,
        )?;
        session
            .security_upgrade_done()
            .map_err(|e| fail(format!("security upgrade: {e}")))?;

        let mut console = Self {
            session,
            screen: Screen::new(),
            channel: Box::new(channel),
            license: LicenseClient::default(),
            rng: SharedRng::os(),
            started,
            ended: false,
            cancel: cancel.clone(),
            uncounted: 0,
            audio,
            audio_failure: None,
            graphics,
        };
        console.flush()?;
        while console.session.state() != State::Active {
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            if Instant::now() >= deadline {
                return Err(fail(format!(
                    "timed out in the connection sequence, state {:?}",
                    console.session.state()
                )));
            }
            // Drawing that came in with the last of the connection sequence is still news to the first `poll`.
            console.uncounted = console.uncounted.saturating_add(console.pump(report)?);
            if console.ended {
                return Err(fail(format!(
                    "the server ended the connection, state {:?}",
                    console.session.state()
                )));
            }
        }
        Ok(console)
    }

    fn flush(&mut self) -> Result<(), Error> {
        while let Some(packet) = self.session.poll_transmit() {
            self.channel.send(&packet).map_err(fail)?;
        }
        Ok(())
    }

    /// Milliseconds since the connect began: the clock of the session and of the channels.
    fn millis(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// One read, the session, the screen, the replies.
    fn pump(&mut self, report: &mut dyn FnMut(&Stage)) -> Result<u32, Error> {
        let step = self.channel.step().map_err(fail)?;
        let bytes = self.channel.take_plain();
        let millis = self.millis();
        self.session.set_time_ms(millis);
        let fed = if bytes.is_empty() {
            Ok(())
        } else {
            self.session.feed(&bytes)
        };
        let mut drawing = 0;
        while let Some(event) = self.session.poll_event() {
            match &event {
                Event::ConnectionConfirmed { selected_protocol } => {
                    report(&Stage::ConnectionConfirmed(*selected_protocol));
                }
                Event::BasicSettingsExchanged { .. } => report(&Stage::BasicSettings),
                Event::UserAttached { .. } => report(&Stage::UserAttached),
                Event::ChannelsConnected => report(&Stage::ChannelsJoined),
                Event::License(pdu) => {
                    for reply in self.license.on_pdu(pdu, &self.rng) {
                        self.session
                            .send_license_pdu(reply)
                            .map_err(|e| fail(format!("licensing: {e}")))?;
                    }
                    report(&Stage::Licensing);
                }
                Event::LicensingComplete => report(&Stage::LicensingComplete),
                Event::DemandActive { .. } => report(&Stage::DemandActive),
                Event::Active => report(&Stage::Active),
                Event::Bitmap(_) | Event::Orders(_) | Event::SurfaceCommands(_) => drawing += 1,
                // MS-RDPBCGR 2.2.5.1.1: ERRINFO_NONE is no error and SHOULD be ignored.
                Event::ErrorInfo(info) if !info.is_none() => {
                    // The connection is over: later polls report it ended, and what was drawn first is not lost.
                    self.ended = true;
                    self.uncounted = self.uncounted.saturating_add(drawing);
                    return Err(fail(format!("the server sent error info {info:?}")));
                }
                Event::Redirect(_) => {
                    return Err(fail("the server redirected the connection"));
                }
                Event::Disconnected { .. } => self.ended = true,
                _ => {}
            }
            if let Some(audio) = self.audio.as_mut() {
                audio
                    .on_event(&mut self.session, millis, &event)
                    .map_err(fail)?;
            }
            if let Some(graphics) = self.graphics.as_mut() {
                if graphics.handle_event(&mut self.session, millis, &event) {
                    continue;
                }
            }
            self.screen
                .on_event(&event)
                .map_err(|e| fail(format!("screen: {e}")))?;
        }
        if let Some(graphics) = self.graphics.as_mut() {
            graphics.service(&mut self.session, millis, &mut self.screen);
        }
        fed.map_err(|e| fail(format!("session, state {:?}: {e}", self.session.state())))?;
        if step == Step::Ended {
            self.ended = true;
        } else {
            self.flush()?;
        }
        Ok(drawing)
    }

    /// Reads once and applies what arrived.
    ///
    /// # Errors
    ///
    /// A broken connection or a PDU the session refuses.
    pub fn poll(&mut self) -> Result<Update, Error> {
        let drawing = if self.ended {
            0
        } else {
            self.pump(&mut |_| {})?
        };
        Ok(Update {
            dirty: self.screen.take_dirty(),
            drawing: drawing.saturating_add(std::mem::take(&mut self.uncounted)),
            ended: self.ended,
        })
    }

    /// Copies audio the server has sent into `out`: whole frames of one format, oldest first, at most what fits.
    /// Each block used up is confirmed to the server. It does not read from the server; [`Console::poll`] does.
    /// Audio that was copied is never lost to a confirm that fails: the call returns it, and the failure comes with
    /// the next call (which takes nothing), the confirms still owed being sent again then.
    ///
    /// # Errors
    ///
    /// See [`AudioError`]. [`AudioError::TooSmall`] takes nothing.
    pub fn take_audio(&mut self, out: &mut [u8]) -> Result<AudioRead, AudioError> {
        let millis = self.millis();
        let audio = self.audio.as_mut().ok_or(AudioError::Off)?;
        if let Some(e) = self.audio_failure.take() {
            return Err(AudioError::Failed(e));
        }
        let read = audio.take(out).map_err(AudioError::TooSmall)?;
        let sent = if self.ended {
            Ok(())
        } else {
            audio
                .confirm_taken(&mut self.session, millis)
                .map_err(fail)
                .and_then(|()| self.flush())
        };
        settle(read, sent, &mut self.audio_failure)
    }

    /// What the graphics pipeline did, by command and event, when [`Options::avc420_record`] asked for it.
    #[must_use]
    pub fn graphics_summary(&self) -> Vec<String> {
        let Some(graphics) = &self.graphics else {
            return Vec::new();
        };
        let egfx = &graphics.report.egfx;
        let mut lines = vec![format!("egfx confirmed {}", egfx.confirmed)];
        lines.extend(
            egfx.commands
                .iter()
                .map(|(k, n)| format!("egfx_command {k} {n}")),
        );
        lines.extend(
            egfx.notes
                .iter()
                .map(|(k, n)| format!("egfx_event {k} {n}")),
        );
        lines
    }

    /// The pixels the server has drawn: BGRA, top down.
    #[must_use]
    pub fn screen(&self) -> &Screen {
        &self.screen
    }

    /// Sends keyboard and mouse events in one fast-path PDU (at most 255). The server does not acknowledge them.
    ///
    /// # Errors
    ///
    /// A server without fast-path input, events that do not encode, or a broken connection.
    pub fn send_input(&mut self, events: &[FastPathEvent]) -> Result<(), Error> {
        self.session
            .send_fast_path_input(events)
            .map_err(|e| fail(format!("input: {e}")))?;
        self.flush()
    }

    /// Leaves with a Disconnect Provider Ultimatum and `close_notify`. The guest's session is not logged off.
    ///
    /// # Errors
    ///
    /// The Ultimatum could not be sent; the socket is closed regardless.
    pub fn disconnect(mut self) -> Result<(), Error> {
        let sent = if self.ended {
            Ok(())
        } else {
            self.session
                .disconnect()
                .map_err(|e| fail(format!("disconnect: {e}")))
                .and_then(|()| self.flush())
        };
        self.channel.close();
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_copied_survives_a_failed_confirm_and_the_failure_comes_next() {
        let read = AudioRead {
            len: 8,
            ..AudioRead::default()
        };
        let mut deferred = None;
        let got = settle(read, Err(fail("flush")), &mut deferred);
        assert_eq!(got, Ok(read));
        assert_eq!(deferred, Some(fail("flush")));
        let mut deferred = None;
        let got = settle(AudioRead::default(), Err(fail("flush")), &mut deferred);
        assert_eq!(got, Err(AudioError::Failed(fail("flush"))));
        assert_eq!(deferred, None);
    }
}
