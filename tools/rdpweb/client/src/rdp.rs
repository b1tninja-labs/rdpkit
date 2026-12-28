//! One RDP connection with no I/O: octets from the server go in, octets for the server come out.
//!
//! The phases are those of `tools/rdpconnect`'s driver: the X.224 negotiation in the clear, the TLS handshake,
//! `CredSSP` when the server selected it, then the session. Two modes:
//!
//! * **probe** ([`Rdp::probe`]): no credential exists in this object. The handshake is run as far as the server's
//!   certificate, which is refused, and its fingerprint is kept for a person to judge;
//! * **sign-in** ([`Rdp::sign_in`]): only a certificate with the accepted fingerprint, whose handshake signature
//!   verifies, gets further.
//!
//! Standard RDP Security is never offered, and a server that selects it is refused before anything more is sent: here
//! it would put the Client Info, password included, where the host can read it.

use std::collections::VecDeque;
use std::fmt;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rdpkit::channel_host::{ChannelHost, DvcChannel};
use rdpkit::credssp::{
    AuthInputs, CredSsp, CredSspConfig, Credentials as NtlmCredentials, NtlmPolicy,
};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::gcc::{
    ClientBlock, ClientCoreData, ClientCoreOptional, ClientSecurityData, ConferenceCreateRequest,
};
use rdpkit::info::Password;
use rdpkit::input::{FastPathEvent, InputPduData, PTRFLAGS_MOVE, SlowPathEvent};
use rdpkit::mcs::{ConnectInitial, DomainParameters};
use rdpkit::screen::{PointerState, Screen};
use rdpkit::session::{Config, Event, SecurityPolicy, Session, State, client_info};
use rdpkit::x224::{ConnectionRequest, NegReq};
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
use tlskit::tls::{
    Client, ConfigBuilder, Event as TlsEvent, ProtocolVersion, Random, RandomError,
    SessionStoreHandle, SharedSessionStore,
};

use crate::dispchan::{DispHandler, DispShared, monitor_layout_bytes};
use crate::input;
use crate::resize::{Debounce, clamp_size};
use crate::trust::{Fingerprint, Observed, PinAuthenticator, TrustPolicy};

const PROTOCOL_SSL: u32 = 1;
const PROTOCOL_HYBRID: u32 = 2;
/// Random octets the pool is kept filled to.
pub const POOL: usize = 4096;
/// The longest `TSRequest` read.
const MAX_TS_REQUEST: usize = 1 << 20;
/// Input events per PDU and the time between PDUs, as the viewer paces them.
const PER_PDU: usize = 16;
const PACE_MS: u64 = 5;
/// The most input events waiting.
const MAX_QUEUED: usize = 4096;
/// How long a live desktop waits for the server's Display Control capabilities before the page is told.
const DISP_WAIT_MS: u64 = 10_000;
const NO_DISP: &str = "the server has not offered Display Control, so the desktop keeps its size";

/// Random octets handed in by the page. A draw that the pool cannot cover fails; nothing is invented.
#[derive(Clone, Default)]
pub struct Pool(Arc<Mutex<VecDeque<u8>>>);

impl Pool {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many octets are missing.
    #[must_use]
    pub fn wanted(&self) -> usize {
        POOL.saturating_sub(self.lock().len())
    }

    /// Adds octets from a secure generator.
    pub fn add(&self, bytes: &[u8]) {
        let mut g = self.lock();
        let room = POOL.saturating_sub(g.len());
        g.extend(bytes.iter().take(room));
    }

    /// `N` octets, each used once.
    ///
    /// # Errors
    /// [`RandomError`] when there are not enough.
    pub fn array<const N: usize>(&self) -> Result<[u8; N], RandomError> {
        let mut a = [0u8; N];
        self.clone().fill(&mut a)?;
        Ok(a)
    }
}

impl Random for Pool {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let mut g = self.lock();
        if g.len() < out.len() {
            return Err(RandomError);
        }
        // Only what is used leaves the pool.
        let n = out.len();
        for (to, from) in out.iter_mut().zip(g.drain(..n)) {
            *to = from;
        }
        Ok(())
    }
}

/// The clocks, as the page reads them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clock {
    /// Monotonic milliseconds.
    pub now_ms: u64,
    /// Milliseconds since 1970-01-01 UTC.
    pub unix_ms: u64,
}

impl Clock {
    /// A Windows FILETIME: 100 ns ticks since 1601-01-01.
    fn filetime(self) -> u64 {
        const EPOCH_DIFF_MS: u64 = 11_644_473_600_000;
        self.unix_ms
            .saturating_add(EPOCH_DIFF_MS)
            .saturating_mul(10_000)
    }
}

/// The account. Redacted in `Debug`, overwritten on drop (best effort).
pub struct Credentials {
    domain: String,
    user: String,
    password: String,
}

impl Credentials {
    /// Takes the three values.
    #[must_use]
    pub fn new(domain: &str, user: &str, password: &str) -> Self {
        Self {
            domain: domain.into(),
            user: user.into(),
            password: password.into(),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        for s in [&mut self.domain, &mut self.user, &mut self.password] {
            let mut bytes = std::mem::take(s).into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
        }
    }
}

/// A store that keeps nothing. It is there because tlskit sends `psk_key_exchange_modes` only with resumption
/// configured, and a Windows Server 2025 ends a TLS 1.3 connection without it (`rdpconnect`'s note `live-nla.md`).
struct NoStore(Mutex<MemorySessionStore>);

impl SharedSessionStore for NoStore {
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
        f(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        true
    }
}

struct Tls {
    client: Client<PinAuthenticator>,
    observed: Rc<std::cell::RefCell<Observed>>,
    established: bool,
}

/// Where the connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// X.224 and TLS.
    Securing,
    /// `CredSSP`.
    Authenticating,
    /// The connection sequence.
    Connecting,
    /// The desktop is live.
    Active,
    /// Over, cleanly or not.
    Ended,
}

/// The Display Control channel on `drdynvc`, there only when resizing was asked for.
struct Resize {
    host: ChannelHost,
    disp: DispShared,
    debounce: Debounce,
    /// Why the last layout was not sent.
    refusal: Option<String>,
    /// When the desktop was first seen live.
    live_since: Option<u64>,
    /// [`DISP_WAIT_MS`] have passed since and there is still no channel with capabilities.
    unoffered: bool,
}

/// One connection.
#[allow(clippy::struct_excessive_bools)] // independent facts, not one state
pub struct Rdp {
    session: Session,
    pool: Pool,
    trust: TrustPolicy,
    /// `None` for a probe, and after `CredSSP` has what it needs.
    credentials: Option<Credentials>,
    selected: Option<u32>,
    tls: Option<Tls>,
    credssp: Option<CredSsp>,
    upgraded: bool,
    plain: Vec<u8>,
    out: Vec<u8>,
    screen: Screen,
    size_sent: Option<(usize, usize)>,
    pointer_sent: Vec<u8>,
    held: input::State,
    queue: VecDeque<FastPathEvent>,
    next_send: u64,
    server_input_flags: u16,
    ended: bool,
    licensing: bool,
    resize: Option<Resize>,
    /// The desktop has been live: a Deactivation-Reactivation is then still [`Phase::Active`].
    activated: bool,
}

impl fmt::Debug for Rdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rdp({:?})", self.phase())
    }
}

/// The Connect Initial `rdpconnect` sends by default: the values of the MS-RDPBCGR 4.1.3 dump with the desktop size
/// changed and no static channel.
fn connect_initial(width: u16, height: u16) -> Result<ConnectInitial, rdpkit::Error> {
    let mut client_name = [0u8; 32];
    for (i, u) in "RDPWEB".encode_utf16().enumerate() {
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
            high_color_depth: Some(24),
            supported_color_depths: Some(7),
            early_capability_flags: Some(1),
            client_dig_product_id: Some([0; 64]),
            connection_type: Some(0),
            pad1octet: Some(0),
            server_selected_protocol: Some(0),
            ..ClientCoreOptional::default()
        },
    };
    let request = ConferenceCreateRequest {
        blocks: vec![
            ClientBlock::Core(core),
            ClientBlock::Security(ClientSecurityData {
                encryption_methods: 0x1b,
                ext_encryption_methods: 0,
            }),
        ],
    };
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
    Ok(ConnectInitial {
        calling_domain_selector: vec![1],
        called_domain_selector: vec![1],
        upward_flag: true,
        target_parameters: params(34, 2, 0, 0, 0xffff),
        minimum_parameters: params(1, 1, 1, 0, 0x420),
        maximum_parameters: params(0xffff, 0xfc17, 0xffff, 0, 0xffff),
        user_data: request.encode()?,
    })
}

fn new_session(width: u16, height: u16) -> Result<Session, String> {
    let fail = |e: rdpkit::Error| format!("session: {e}");
    let mut session = Session::new(Config {
        // No cookie: it would carry the user name in the clear.
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: Vec::new(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_SSL | PROTOCOL_HYBRID,
            }),
            correlation_id: None,
        },
        connect_initial: connect_initial(width, height).map_err(fail)?,
        capabilities: Vec::new(),
        source_descriptor: b"RDPWEB\0".to_vec(),
    })
    .map_err(fail)?;
    session
        .set_security_policy(SecurityPolicy {
            require_encryption: true,
            allow_weak_keys: false,
            require_requested_protocol: true,
        })
        .map_err(fail)?;
    Ok(session)
}

/// The length of the DER SEQUENCE that starts `buf`, `None` when more octets are needed.
fn der_sequence_len(buf: &[u8]) -> Result<Option<usize>, String> {
    let bad = || "CredSSP: not a TSRequest".to_string();
    let (Some(&tag), Some(&first)) = (buf.first(), buf.get(1)) else {
        return Ok(None);
    };
    if tag != 0x30 {
        return Err(bad());
    }
    let (header, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return Err(bad());
        }
        let Some(octets) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        let len = octets.iter().fold(0, |a, &b| (a << 8) | usize::from(b));
        (2 + n, len)
    };
    if len > MAX_TS_REQUEST {
        return Err(bad());
    }
    Ok((buf.len() >= header + len).then_some(header + len))
}

impl Rdp {
    fn new(width: u16, height: u16, pool: Pool, trust: TrustPolicy) -> Result<Self, String> {
        let mut me = Self {
            session: new_session(width, height)?,
            pool,
            trust,
            credentials: None,
            selected: None,
            tls: None,
            credssp: None,
            upgraded: false,
            plain: Vec::new(),
            out: Vec::new(),
            screen: Screen::new(),
            size_sent: None,
            pointer_sent: Vec::new(),
            held: input::State::default(),
            queue: VecDeque::new(),
            next_send: 0,
            server_input_flags: 0,
            ended: false,
            licensing: false,
            resize: None,
            activated: false,
        };
        me.flush()?;
        Ok(me)
    }

    /// A connection that only fetches the certificate fingerprint.
    ///
    /// # Errors
    /// A description with no secret in it.
    pub fn probe(pool: Pool) -> Result<Self, String> {
        Self::new(1024, 768, pool, TrustPolicy::Refuse)
    }

    /// A connection that signs in to a server whose certificate has the fingerprint `pin`.
    ///
    /// # Errors
    /// A description with no secret in it.
    pub fn sign_in(
        pool: Pool,
        pin: Fingerprint,
        credentials: Credentials,
        width: u16,
        height: u16,
    ) -> Result<Self, String> {
        let mut me = Self::new(width, height, pool, TrustPolicy::Pin(vec![pin]))?;
        // Queued in the session; it leaves only inside TLS to the pinned certificate.
        let info = client_info(
            &credentials.domain,
            &credentials.user,
            Password::new(credentials.password.clone()),
        );
        me.session
            .set_client_info(info)
            .map_err(|e| format!("session: {e}"))?;
        me.credentials = Some(credentials);
        Ok(me)
    }

    /// Lets the desktop be resized after the connection ([`Rdp::request_resize`]): `drdynvc` is requested and the
    /// Display Control endpoint registered on it. Call before the first octets from the server are taken in.
    ///
    /// # Errors
    /// A description with no secret in it.
    pub fn offer_resize(&mut self) -> Result<(), String> {
        let fail = |e: &dyn fmt::Display| format!("display control: {e}");
        let disp = DispShared::default();
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(
                rdpkit::disp::CHANNEL_NAME.as_bytes(),
                Box::new(DispHandler(Rc::clone(&disp))),
            )
            .map_err(|e| fail(&e))?;
        let mut host = ChannelHost::new();
        host.attach(DvcChannel::NAME, Box::new(DvcChannel::new(manager)))
            .map_err(|e| fail(&e))?;
        host.configure(&mut self.session).map_err(|e| fail(&e))?;
        self.resize = Some(Resize {
            host,
            disp,
            debounce: Debounce::default(),
            refusal: None,
            live_since: None,
            unoffered: false,
        });
        Ok(())
    }

    /// Asks for a desktop of `width` by `height`, brought within what a layout may carry. Nothing happens unless
    /// [`Rdp::offer_resize`] was called. The latest request is sent by [`Rdp::tick`] once it has been quiet for
    /// 300 ms, the desktop is live and the server has sent its Display Control capabilities.
    pub fn request_resize(&mut self, width: u32, height: u32, clock: Clock) {
        if let Some(r) = self.resize.as_mut() {
            r.debounce.request(clock.now_ms, clamp_size(width, height));
        }
    }

    /// Why the last resize was not sent, or why none can be, if so.
    #[must_use]
    pub fn resize_refusal(&self) -> Option<&str> {
        let r = self.resize.as_ref()?;
        r.refusal.as_deref().or(r.unoffered.then_some(NO_DISP))
    }

    /// The octets to send to the server.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// The SHA-256 fingerprint of the server's certificate, once the server has shown it.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.tls.as_ref().and_then(|t| t.observed.borrow().leaf())
    }

    /// Where it is.
    #[must_use]
    pub fn phase(&self) -> Phase {
        if self.ended {
            Phase::Ended
        } else if self.credssp.is_some() {
            Phase::Authenticating
        } else if !self.upgraded {
            Phase::Securing
        } else if self.session.state() == State::Active
            || (self.activated
                && matches!(
                    self.session.state(),
                    State::AwaitDemandActive | State::Finalizing
                ))
        {
            Phase::Active
        } else {
            Phase::Connecting
        }
    }

    /// Whether the server asked for a licensing exchange, which this client does not answer.
    #[must_use]
    pub fn licensing_requested(&self) -> bool {
        self.licensing
    }

    fn probing(&self) -> bool {
        self.trust == TrustPolicy::Refuse
    }

    /// Takes in octets from the server.
    ///
    /// # Errors
    /// Why the connection is over; [`Rdp::take_output`] may still hold an alert to send.
    pub fn receive(&mut self, bytes: &[u8], clock: Clock) -> Result<(), String> {
        if self.ended {
            return Ok(());
        }
        let r = self.step(bytes, clock);
        if r.is_err() {
            self.ended = true;
        }
        r
    }

    fn step(&mut self, bytes: &[u8], clock: Clock) -> Result<(), String> {
        self.session.set_time_ms(clock.now_ms);
        if self.tls.is_none() {
            return self.negotiate(bytes, clock);
        }
        self.tls_input(bytes, clock)?;
        if self.ended {
            return Ok(());
        }
        if self.credssp.is_some() {
            self.authenticate()?;
        }
        if self.upgraded && !self.plain.is_empty() {
            let plain = std::mem::take(&mut self.plain);
            let fed = self.session.feed(&plain);
            self.drain_events(clock.now_ms);
            fed.map_err(|e| format!("session: {e}"))?;
        }
        self.settle()
    }

    /// The clear-text part: the X.224 Connection Confirm.
    fn negotiate(&mut self, bytes: &[u8], clock: Clock) -> Result<(), String> {
        let fed = self.session.feed(bytes);
        self.drain_events(clock.now_ms);
        fed.map_err(|e| format!("negotiation: {e}"))?;
        // Looked at before anything more is written.
        if self
            .selected
            .is_some_and(|p| p & (PROTOCOL_SSL | PROTOCOL_HYBRID) == 0)
        {
            return Err("the server selected a protocol without TLS; refused".into());
        }
        match self.session.state() {
            State::AwaitSecurityUpgrade => self.start_tls(clock),
            State::Failed => Err("the negotiation failed".into()),
            _ => self.flush(),
        }
    }

    fn start_tls(&mut self, clock: Clock) -> Result<(), String> {
        let mut b = ConfigBuilder::default();
        let store = NoStore(Mutex::new(MemorySessionStore::new(0, Policy12::default())));
        b.session_store = Some(SessionStoreHandle::shared(Arc::new(store)));
        b.resumption = true;
        b.floor = ProtocolVersion::Tls12;
        // An IP literal is not sent as `server_name`.
        b.server_name = Some("0.0.0.0".into());
        let config = b.build().map_err(|e| format!("TLS configuration: {e:?}"))?;
        let (auth, observed) = PinAuthenticator::new(self.trust.clone());
        let mut client = Client::new_at(config, Box::new(self.pool.clone()), auth, clock.now_ms)
            .map_err(|e| format!("TLS start: {e}"))?;
        self.out.extend(client.take_output());
        self.tls = Some(Tls {
            client,
            observed,
            established: false,
        });
        Ok(())
    }

    fn tls_input(&mut self, bytes: &[u8], clock: Clock) -> Result<(), String> {
        let probing = self.probing();
        let Some(tls) = self.tls.as_mut() else {
            return Ok(());
        };
        let fed = tls.client.handle_input(bytes);
        // An alert the engine queued goes out whatever happened.
        self.out.extend(tls.client.take_output());
        let mut established = false;
        while let Some(event) = tls.client.poll_event() {
            match event {
                TlsEvent::HandshakeComplete => established = true,
                TlsEvent::ApplicationData(d) => self.plain.extend_from_slice(&d),
                TlsEvent::AlertReceived(a) => {
                    return Err(format!("the server sent the TLS alert {a:?}"));
                }
                TlsEvent::PeerClosed | TlsEvent::TruncatedClose => {
                    return Err("the server closed the TLS connection".into());
                }
                TlsEvent::LegacyProtocol(_) | TlsEvent::AuthenticationNeeded => {
                    return Err("unexpected TLS event".into());
                }
                _ => {}
            }
        }
        if let Err(e) = fed {
            let refusal = tls.observed.borrow().refusal;
            // The refusal of a probe is its purpose.
            if probing && tls.observed.borrow().leaf().is_some() {
                self.ended = true;
                return Ok(());
            }
            return Err(match refusal {
                Some(why) => format!("the server certificate was refused: {why}"),
                None => format!("TLS: {e}"),
            });
        }
        if established && !tls.established {
            tls.established = true;
            self.secured(clock)?;
        }
        Ok(())
    }

    /// The handshake is complete: `CredSSP` if the server selected it, else the session.
    fn secured(&mut self, clock: Clock) -> Result<(), String> {
        let key = self
            .tls
            .as_ref()
            .map(|t| t.observed.borrow().clone())
            .filter(|o| o.accepted)
            .map(|o| o.leaf_public_key)
            .ok_or("the certificate was not accepted")?;
        let Some(credentials) = self.credentials.take() else {
            return Err("no credentials".into());
        };
        if self.selected.unwrap_or(0) & PROTOCOL_HYBRID == 0 {
            return self.upgrade();
        }
        let no_random = |_| "not enough randomness".to_string();
        let config = CredSspConfig {
            version: 6,
            credentials: NtlmCredentials::new(
                &credentials.domain,
                &credentials.user,
                &credentials.password,
            ),
            workstation: "RDPWEB".into(),
            ntlm_version: None,
            server_public_key: key,
            client_nonce: self.pool.array().map_err(no_random)?,
            auth_inputs: AuthInputs {
                client_challenge: self.pool.array().map_err(no_random)?,
                random_session_key: self.pool.array().map_err(no_random)?,
                current_time: clock.filetime(),
                flags: None,
                with_mic: false,
            },
        };
        let mut credssp = CredSsp::new(config)
            .map_err(|e| format!("CredSSP: {e}"))?
            .with_spnego(true)
            .with_ntlm_policy(NtlmPolicy::strict());
        let first = credssp.start().map_err(|e| format!("CredSSP: {e}"))?;
        self.credssp = Some(credssp);
        self.send_tls(&first)
    }

    fn authenticate(&mut self) -> Result<(), String> {
        while let Some(mut credssp) = self.credssp.take() {
            let Some(n) = der_sequence_len(&self.plain)? else {
                self.credssp = Some(credssp);
                return Ok(());
            };
            let request: Vec<u8> = self.plain.drain(..n).collect();
            let reply = credssp
                .receive(&request)
                .map_err(|e| match credssp.server_error() {
                    Some(code) => format!("sign-in failed: the server sent errorCode {code:#010x}"),
                    None => format!("sign-in failed: {e}"),
                })?;
            self.send_tls(&reply)?;
            if credssp.is_complete() {
                return self.upgrade();
            }
            self.credssp = Some(credssp);
        }
        Ok(())
    }

    fn upgrade(&mut self) -> Result<(), String> {
        self.session
            .security_upgrade_done()
            .map_err(|e| format!("security upgrade: {e}"))?;
        self.upgraded = true;
        self.flush()
    }

    fn send_tls(&mut self, data: &[u8]) -> Result<(), String> {
        let tls = self.tls.as_mut().ok_or("no TLS")?;
        tls.client
            .send_application_data(data)
            .map_err(|e| format!("TLS send: {e}"))?;
        self.out.extend(tls.client.take_output());
        Ok(())
    }

    /// Moves what the session queued to the output, through TLS once it is up.
    fn flush(&mut self) -> Result<(), String> {
        while let Some(p) = self.session.poll_transmit() {
            if self.tls.is_some() {
                self.send_tls(&p)?;
            } else {
                self.out.extend(p);
            }
        }
        Ok(())
    }

    fn settle(&mut self) -> Result<(), String> {
        if self.upgraded {
            self.flush()?;
        }
        match self.session.state() {
            State::Failed => Err("the session failed".into()),
            State::Active => {
                self.activated = true;
                Ok(())
            }
            State::Disconnected => {
                self.ended = true;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn drain_events(&mut self, now_ms: u64) {
        while let Some(event) = self.session.poll_event() {
            match &event {
                Event::ConnectionConfirmed { selected_protocol } => {
                    self.selected = Some(*selected_protocol);
                }
                Event::ServerCapabilities { capabilities, .. } => {
                    for c in capabilities {
                        if let rdpkit::caps::CapabilitySet::Input(i) = c {
                            self.server_input_flags = i.input_flags;
                        }
                    }
                }
                Event::License(_) => self.licensing = true,
                _ => {}
            }
            // A channel message the driver refuses is not the end of the session either.
            if let Some(r) = self.resize.as_mut() {
                if let Err(e) = r.host.handle_event(&mut self.session, now_ms, &event) {
                    r.refusal = Some(format!("display control: {e}"));
                }
            }
            // An update the screen cannot draw is not the end of the session.
            let _ = self.screen.on_event(&event);
        }
    }

    fn desktop(&self) -> Option<(u16, u16)> {
        let (w, h) = self.screen.size()?;
        Some((u16::try_from(w).ok()?, u16::try_from(h).ok()?))
    }

    /// Takes the page's input lines (`input::parse`). While the server has the session deactivated what is typed or
    /// pointed is dropped, not kept for later (its coordinates are the old desktop's); a release is still kept, because
    /// the server holds that key or button from before.
    ///
    /// # Errors
    /// A fixed message when a line is malformed (never the line: it says what was typed).
    pub fn input(&mut self, lines: &str) -> Result<(), &'static str> {
        let commands = input::parse(lines)?;
        let Some(size) = self.desktop().filter(|_| self.phase() == Phase::Active) else {
            return Ok(());
        };
        let live = self.session.state() == State::Active;
        let mut events = Vec::new();
        for c in commands {
            let release = matches!(
                c,
                input::Command::ReleaseAll
                    | input::Command::Key { down: false, .. }
                    | input::Command::Button { down: false, .. }
            );
            if !live && !release {
                continue;
            }
            self.held
                .apply(c, size, self.server_input_flags, &mut events);
        }
        let motion =
            |e: &FastPathEvent| matches!(e, FastPathEvent::Mouse(p) if p.flags == PTRFLAGS_MOVE);
        for e in events {
            if motion(&e) && self.queue.back().is_some_and(motion) {
                self.queue.pop_back();
            }
            // Beyond the bound input is dropped; the session goes on.
            if self.queue.len() < MAX_QUEUED {
                self.queue.push_back(e);
            }
        }
        Ok(())
    }

    /// Sends the layout of a resize that is due.
    fn send_resize(&mut self, now_ms: u64) -> Result<(), String> {
        let Some(r) = self.resize.as_mut() else {
            return Ok(());
        };
        let (channel, caps, opened) = {
            let d = r.disp.borrow();
            (d.channel, d.caps, d.opened)
        };
        // The server's capabilities come first (MS-RDPEDISP 1.3).
        let ready = channel.filter(|_| caps.is_some());
        let since = *r.live_since.get_or_insert(now_ms);
        r.unoffered = ready.is_none() && now_ms.saturating_sub(since) >= DISP_WAIT_MS;
        let Some((width, height)) = r.debounce.poll(now_ms, ready.is_some(), opened) else {
            return Ok(());
        };
        let Some(channel) = ready else {
            return Ok(());
        };
        let sent = monitor_layout_bytes(caps.as_ref(), width, height).and_then(|bytes| {
            let dvc = r
                .host
                .endpoint_mut::<DvcChannel>(DvcChannel::NAME)
                .ok_or("no drdynvc")?;
            dvc.queue_message(channel, &bytes)
                .map_err(|e| e.to_string())?;
            r.host.pump(&mut self.session).map_err(|e| e.to_string())
        });
        r.refusal = sent.err().map(|e| format!("resize {width}x{height} {e}"));
        self.flush()
    }

    /// Sends the next PDU of input, and the layout of a resize, when due. Neither is sent while the server has the
    /// session deactivated.
    ///
    /// # Errors
    /// Why the connection is over.
    pub fn tick(&mut self, clock: Clock) -> Result<(), String> {
        self.session.set_time_ms(clock.now_ms);
        if self.ended || self.session.state() != State::Active {
            return Ok(());
        }
        self.send_resize(clock.now_ms)?;
        if self.queue.is_empty() || clock.now_ms < self.next_send {
            return Ok(());
        }
        let n = self.queue.len().min(PER_PDU);
        let chunk: Vec<FastPathEvent> = self.queue.drain(..n).collect();
        self.next_send = clock.now_ms + PACE_MS;
        if self.session.send_fast_path_input(&chunk).is_err() {
            let events = chunk
                .iter()
                .filter_map(input::slow)
                .map(|event| SlowPathEvent {
                    event_time: 0,
                    event,
                })
                .collect();
            self.session
                .send_input(InputPduData { events })
                .map_err(|e| format!("input: {e}"))?;
        }
        self.flush()
    }

    /// Leaves the session: the Disconnect Provider Ultimatum when active, then `close_notify`.
    pub fn disconnect(&mut self) {
        if !self.ended && self.session.disconnect().is_ok() {
            let _ = self.flush();
        }
        if let Some(tls) = self.tls.as_mut() {
            if tls.client.close().is_ok() {
                self.out.extend(tls.client.take_output());
            }
        }
        self.ended = true;
    }

    /// What changed on the screen since the last call: desktop width and height, then `x`, `y`, width, height (six
    /// `u16`, little-endian) and that rectangle's R, G, B, A.
    pub fn frame(&mut self) -> Option<Vec<u8>> {
        let size = self.screen.size()?;
        let dirty = self.screen.take_dirty();
        let (width, height) = size;
        let (left, top, right, bottom) = if self.size_sent == Some(size) {
            let d = dirty?;
            let edge = |v: u32, max: usize| usize::try_from(v).map_or(max, |v| v.min(max));
            (
                edge(d.left, width),
                edge(d.top, height),
                edge(d.right, width),
                edge(d.bottom, height),
            )
        } else {
            (0, 0, width, height)
        };
        let bgra = self.screen.bgra()?;
        if left >= right || top >= bottom || bgra.len() < width * height * 4 {
            return None;
        }
        self.size_sent = Some(size);
        let mut out = Vec::with_capacity(12 + (right - left) * (bottom - top) * 4);
        for v in [width, height, left, top, right - left, bottom - top] {
            out.extend_from_slice(&u16::try_from(v).ok()?.to_le_bytes());
        }
        for row in top..bottom {
            for p in bgra[(row * width + left) * 4..(row * width + right) * 4].chunks_exact(4) {
                out.extend_from_slice(&[p[2], p[1], p[0], 0xFF]);
            }
        }
        Some(out)
    }

    /// The pointer when it changed: kind (0 default, 1 hidden, 2 image), a zero octet, width, height, hot spot x and
    /// y (`u16`, little-endian) and, for an image, its R, G, B, A.
    pub fn pointer(&mut self) -> Option<Vec<u8>> {
        let mut out = vec![0u8; 10];
        match self.screen.pointer() {
            PointerState::Default => {}
            PointerState::Hidden => out[0] = 1,
            PointerState::Shape(_) => {
                if let Some(p) = self.screen.pointer_shape() {
                    out[0] = 2;
                    for (i, v) in [p.width, p.height, p.hot_x, p.hot_y]
                        .into_iter()
                        .enumerate()
                    {
                        out[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
                    }
                    out.extend_from_slice(&p.rgba);
                }
            }
        }
        if out == self.pointer_sent {
            return None;
        }
        self.pointer_sent.clone_from(&out);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::server_session::{ServerConfig, ServerSession};

    fn filled() -> Pool {
        let pool = Pool::default();
        let bytes: Vec<u8> = (0..POOL).map(|i| u8::try_from(i % 251).unwrap()).collect();
        pool.add(&bytes);
        pool
    }

    #[test]
    fn the_pool_gives_each_octet_once_and_fails_when_short() {
        let pool = Pool::default();
        assert_eq!(pool.wanted(), POOL);
        assert!(pool.array::<1>().is_err());
        pool.add(&[1, 2, 3]);
        assert!(pool.array::<4>().is_err(), "no partial fill");
        assert_eq!(pool.array::<2>().unwrap(), [1, 2]);
        assert_eq!(pool.array::<1>().unwrap(), [3]);
        pool.add(&vec![0; POOL * 2]);
        assert_eq!(pool.wanted(), 0);
    }

    #[test]
    fn the_filetime_of_the_unix_epoch() {
        let clock = Clock {
            now_ms: 0,
            unix_ms: 0,
        };
        assert_eq!(clock.filetime(), 116_444_736_000_000_000);
    }

    #[test]
    fn the_first_octets_ask_for_tls_and_name_nobody() {
        let credentials = Credentials::new("DOMAINX", "userx", "passwordx");
        assert_eq!(format!("{credentials:?}"), "Credentials(<redacted>)");
        let pin = Fingerprint([1; 32]);
        let mut rdp = Rdp::sign_in(filled(), pin, credentials, 800, 600).unwrap();
        let first = rdp.take_output();
        // TPKT, then an X.224 Connection Request ending in RDP_NEG_REQ for TLS and CredSSP.
        assert_eq!(first[0], 3);
        assert_eq!(first[first.len() - 4..], [3, 0, 0, 0]);
        assert!(!first.windows(5).any(|w| w == b"userx"));
    }

    // A Connection Confirm with RDP_NEG_RSP (MS-RDPBCGR 2.2.1.2.1) selecting `protocol`.
    fn confirm(protocol: u8) -> Vec<u8> {
        vec![
            3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, protocol, 0, 0, 0,
        ]
    }

    #[test]
    fn a_server_without_tls_gets_nothing_more() {
        let credentials = Credentials::new("", "u", "p");
        let mut rdp = Rdp::sign_in(filled(), Fingerprint([1; 32]), credentials, 800, 600).unwrap();
        let _ = rdp.take_output();
        assert!(rdp.receive(&confirm(0), Clock::default()).is_err());
        assert_eq!(rdp.take_output(), Vec::<u8>::new());
        assert_eq!(rdp.phase(), Phase::Ended);
    }

    #[test]
    fn a_tls_server_gets_a_client_hello_and_garbage_ends_it() {
        let mut rdp = Rdp::probe(filled()).unwrap();
        let _ = rdp.take_output();
        rdp.receive(&confirm(2), Clock::default()).unwrap();
        let hello = rdp.take_output();
        assert_eq!(hello[0], 0x16, "a handshake record");
        assert!(rdp.receive(&[0xFF; 64], Clock::default()).is_err());
        assert_eq!(rdp.fingerprint(), None);
    }

    #[test]
    fn without_randomness_there_is_no_handshake() {
        let mut rdp = Rdp::probe(Pool::default()).unwrap();
        let _ = rdp.take_output();
        assert!(rdp.receive(&confirm(2), Clock::default()).is_err());
        assert_eq!(rdp.take_output(), Vec::<u8>::new());
    }

    #[test]
    fn a_layout_waits_for_the_server_capabilities() {
        let mut rdp = Rdp::probe(filled()).unwrap();
        rdp.offer_resize().unwrap();
        // The channel is open, the capabilities PDU has not arrived.
        let disp = Rc::clone(&rdp.resize.as_ref().unwrap().disp);
        disp.borrow_mut().channel = Some(7);
        rdp.request_resize(800, 600, Clock::default());
        rdp.send_resize(1000).unwrap();
        assert!(rdp.resize.as_ref().unwrap().debounce.pending());
        assert_eq!(rdp.resize_refusal(), None);
        disp.borrow_mut().caps = Some(rdpkit::disp::CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 4096,
            max_monitor_area_factor_b: 4096,
        });
        rdp.send_resize(1001).unwrap();
        assert!(!rdp.resize.as_ref().unwrap().debounce.pending());
    }

    #[test]
    fn a_server_without_display_control_is_reported_after_a_wait() {
        let mut rdp = Rdp::probe(filled()).unwrap();
        rdp.offer_resize().unwrap();
        rdp.send_resize(1000).unwrap();
        rdp.send_resize(1000 + DISP_WAIT_MS - 1).unwrap();
        assert_eq!(rdp.resize_refusal(), None);
        rdp.send_resize(1000 + DISP_WAIT_MS).unwrap();
        assert_eq!(rdp.resize_refusal(), Some(NO_DISP));
        // A channel that opens late takes the notice away.
        let disp = Rc::clone(&rdp.resize.as_ref().unwrap().disp);
        disp.borrow_mut().channel = Some(7);
        disp.borrow_mut().caps = Some(rdpkit::disp::CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 4096,
            max_monitor_area_factor_b: 4096,
        });
        rdp.send_resize(1001 + DISP_WAIT_MS).unwrap();
        assert_eq!(rdp.resize_refusal(), None);
    }

    /// Moves octets between the session of `rdp` and `server`, without TLS, until neither has any.
    fn exchange(rdp: &mut Rdp, server: &mut ServerSession) {
        loop {
            let mut moved = false;
            while let Some(p) = rdp.session.poll_transmit() {
                moved = true;
                server.feed(&p).unwrap();
            }
            while let Some(p) = server.poll_transmit() {
                moved = true;
                rdp.session.feed(&p).unwrap();
                rdp.drain_events(0);
            }
            if !moved {
                break;
            }
        }
    }

    #[test]
    fn input_while_deactivated_is_dropped_and_a_release_is_kept() {
        let credentials = Credentials::new("", "u", "p");
        let mut rdp = Rdp::sign_in(filled(), Fingerprint([1; 32]), credentials, 800, 600).unwrap();
        let mut server = ServerSession::new(ServerConfig {
            enhanced_protocols: PROTOCOL_SSL,
            ..ServerConfig::default()
        })
        .unwrap();
        // `new` moved the Connection Request to the output.
        server.feed(&rdp.take_output()).unwrap();
        exchange(&mut rdp, &mut server);
        rdp.session.security_upgrade_done().unwrap();
        server.security_upgrade_done().unwrap();
        rdp.upgraded = true;
        exchange(&mut rdp, &mut server);
        rdp.settle().unwrap();
        assert_eq!(rdp.session.state(), State::Active);

        // Two keys and a button go down while the desktop is live, and are sent.
        rdp.input("k d ShiftLeft\nk d ControlLeft\nb d 0 5 5")
            .unwrap();
        rdp.tick(Clock::default()).unwrap();
        assert!(rdp.queue.is_empty());
        exchange(&mut rdp, &mut server);

        server.resize_desktop(640, 480, None).unwrap();
        let typed = "k d KeyA\nk u KeyA\nm 5 5\nb d 0 5 5\nw v 120 5 5\ns 0\ncad";
        let mut states = Vec::new();
        while let Some(p) = server.poll_transmit() {
            rdp.session.feed(&p).unwrap();
            rdp.drain_events(0);
            states.push(rdp.session.state());
            assert_eq!(rdp.phase(), Phase::Active);
            // `cad` releases what is held first, so it must be dropped whole for the keys and button to stay held.
            rdp.input(typed).unwrap();
            assert!(rdp.queue.is_empty(), "{:?}", rdp.session.state());
        }
        assert_eq!(states, [State::AwaitDemandActive, State::Finalizing]);
        rdp.input("b u 0 5 5").unwrap();
        let button = rdp.queue.len();
        assert!(button > 0, "the release of a button the server holds");
        rdp.input("k u ShiftLeft").unwrap();
        assert_eq!(
            rdp.queue.len(),
            button + 1,
            "the release of a key the server holds"
        );
        rdp.input("r").unwrap();
        assert_eq!(
            rdp.queue.len(),
            button + 2,
            "release-all lets go of the other key"
        );
        let releases = rdp.queue.len();
        rdp.tick(Clock {
            now_ms: 1000,
            unix_ms: 0,
        })
        .unwrap();
        assert_eq!(rdp.queue.len(), releases, "not sent while deactivated");

        exchange(&mut rdp, &mut server);
        rdp.settle().unwrap();
        assert_eq!(rdp.session.state(), State::Active);
        rdp.input("k d KeyA").unwrap();
        assert_eq!(rdp.queue.len(), releases + 1, "input is taken again");
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der_sequence_len(&[0x30]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30, 2, 1, 2, 9]), Ok(Some(4)));
        assert_eq!(der_sequence_len(&[0x30, 0x82, 1]), Ok(None));
        assert!(der_sequence_len(&[0x31, 0]).is_err());
        assert!(der_sequence_len(&[0x30, 0x80]).is_err());
        assert!(der_sequence_len(&[0x30, 0x83, 0x20, 0, 0]).is_err());
    }
}
