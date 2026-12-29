//! A lab runner for `rdpkit`: drives a [`Session`] over a plain TCP stream with Standard RDP Security (no TLS, no
//! `CredSSP`), records a redacted [`Trace`], and renders the framebuffer with a [`Screen`].
//!
//! Std only, no third-party crate, and outside the library's dependency graph. The library stays sans-I/O; this
//! crate is the one place that owns a socket, a clock and a source of randomness, and it hands them to the session
//! the way the library documents (`Session::provide_client_random`, `Trace::set_tick`).
//!
//! Nothing here prints or stores a credential: [`Options`] has a redacting `Debug`, the trace stores no payload
//! octet (`docs/notes/trace.md`), and the output files are the trace renderings, the screen and a summary.

#[cfg(not(unix))]
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
#[cfg(not(unix))]
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rdpkit::gcc::{
    ClientBlock, ClientCoreData, ClientCoreOptional, ClientSecurityData, ConferenceCreateRequest,
};
use rdpkit::info::Password;
use rdpkit::mcs::{ConnectInitial, DomainParameters};
use rdpkit::screen::Screen;
use rdpkit::session::{Config, Event, SecurityPolicy, Session, State, X509Trust, client_info};
use rdpkit::trace::{Trace, TraceConfig};
use rdpkit::x224::{ConnectionRequest, NegReq};

/// What the caller decides.
#[derive(Clone)]
pub struct Options {
    /// The account name. Never printed.
    pub user: String,
    /// The password. Never printed; `Debug` shows `<redacted>`.
    pub password: String,
    /// The domain, empty for none.
    pub domain: String,
    /// Requested desktop width.
    pub width: u16,
    /// Requested desktop height.
    pub height: u16,
    /// The longest the connection may take to reach `State::Active`.
    pub connect_timeout: Duration,
    /// How long to keep reading after `State::Active`, so that the first screens arrive.
    pub hold: Duration,
    /// Accept a server that selects encryption level none. Off by default; a lab server on the RDP security layer
    /// normally selects a level that encrypts.
    pub allow_no_encryption: bool,
    /// Use the key of an X.509 server certificate without validating the chain. Unsafe for authentication; a lab
    /// convenience for a throwaway guest. Off by default (the session then refuses such a certificate).
    pub accept_unverified_x509: bool,
}

impl Options {
    /// Defaults: 1024x768, 30 seconds to connect, 5 seconds of hold, both lab relaxations off.
    #[must_use]
    pub fn new(user: &str, password: &str, domain: &str) -> Self {
        Self {
            user: user.into(),
            password: password.into(),
            domain: domain.into(),
            width: 1024,
            height: 768,
            connect_timeout: Duration::from_secs(30),
            hold: Duration::from_secs(5),
            allow_no_encryption: false,
            accept_unverified_x509: false,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .field("domain", &"<redacted>")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("connect_timeout", &self.connect_timeout)
            .field("hold", &self.hold)
            .field("allow_no_encryption", &self.allow_no_encryption)
            .field("accept_unverified_x509", &self.accept_unverified_x509)
            .finish()
    }
}

/// Thirty-two random octets from the operating system, std only.
///
/// On Unix this reads `/dev/urandom`. Elsewhere (Windows) std has no direct call, so the octets come from
/// `std::collections::hash_map::RandomState`: every `RandomState::new` is keyed from the operating system's
/// generator (`BCryptGenRandom` on Windows, as std implements it), and a keyed `SipHash` of a counter turns each key
/// into eight octets. That is adequate for the throwaway client random of a lab session against a throwaway guest;
/// it is not a vetted CSPRNG interface and must not become the library's or a product's source of randomness.
///
/// # Errors
/// On Unix, the I/O error of reading `/dev/urandom`.
pub fn os_random32() -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    #[cfg(unix)]
    {
        std::fs::File::open("/dev/urandom")?.read_exact(&mut out)?;
    }
    #[cfg(not(unix))]
    {
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(i as u64);
            chunk.copy_from_slice(&h.finish().to_le_bytes());
        }
    }
    Ok(out)
}

/// The Connect Initial of the lab session. The domain parameters, the selectors and the core and security block
/// values are those of the MS-RDPBCGR 4.1.3 Connect Initial dump (read through `tests/session_flow.rs`), with the
/// desktop size changed and the static channel list omitted: the lab session needs no virtual channel.
///
/// # Panics
/// Never: the GCC encoding of these fixed blocks does not fail.
#[must_use]
pub fn connect_initial(width: u16, height: u16) -> ConnectInitial {
    let mut client_name = [0u8; 32];
    for (i, u) in "RDPKITLAB".encode_utf16().enumerate() {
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

/// The session `Config` for Standard RDP Security: a Connection Request that asks for `PROTOCOL_RDP` only and
/// carries no cookie (the cookie would hold the user name).
#[must_use]
pub fn config(opts: &Options) -> Config {
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: Vec::new(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: 0,
            }),
            correlation_id: None,
        },
        connect_initial: connect_initial(opts.width, opts.height),
        capabilities: Vec::new(),
        source_descriptor: b"RDPKITLAB\0".to_vec(),
    }
}

/// What a run produced.
pub struct Outcome {
    /// The redacted trace.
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
    /// Screen events that the screen refused (their `Error` is in the trace).
    pub screen_errors: u64,
    /// Whether the server sent a licensing PDU that the session leaves to the caller (this runner does not answer
    /// it; MS-RDPELE is not in the library).
    pub license_pdu_seen: bool,
}

fn new_session(opts: &Options) -> Result<Session, rdpkit::Error> {
    let mut session = Session::new(config(opts))?;
    session.set_security_policy(SecurityPolicy {
        require_encryption: !opts.allow_no_encryption,
        allow_weak_keys: true,
        require_requested_protocol: true,
    })?;
    if opts.accept_unverified_x509 {
        session.set_x509_trust(X509Trust::AcceptUnverified)?;
    }
    let info = client_info(
        &opts.domain,
        &opts.user,
        Password::new(opts.password.clone()),
    );
    session.set_client_info(info)?;
    Ok(session)
}

/// Run one connection on `stream` to `State::Active`, then keep reading for `opts.hold`.
///
/// `random` is the client random for Standard RDP Security and is wiped after use. `now_ms` is the caller's
/// monotonic clock in milliseconds; it is the trace's tick. The stream's read timeout is set by this function.
///
/// The run never returns `Err`: a failure is in [`Outcome::error`], with whatever trace and screen there are, so
/// that a failed run is still evidence.
#[must_use]
// One loop that reads top to bottom as the connection does; splitting it would scatter the exit conditions.
#[allow(clippy::too_many_lines)]
pub fn run(
    mut stream: TcpStream,
    opts: &Options,
    mut random: [u8; 32],
    now_ms: &mut dyn FnMut() -> u64,
) -> Outcome {
    let mut out = Outcome {
        trace: Trace::with_config(TraceConfig::new()),
        screen: Screen::new(),
        final_state: State::AwaitConnectionConfirm,
        reached_active: false,
        closed_by_peer: false,
        error: None,
        screen_errors: 0,
        license_pdu_seen: false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = stream.set_nodelay(true);
    let mut session = match new_session(opts) {
        Ok(s) => s,
        Err(e) => {
            out.trace.record_error(&e);
            out.error = Some(format!("session start: {e}"));
            return out;
        }
    };

    let start = now_ms();
    let mut last_state: Option<State> = None;
    let mut random_used = false;
    let mut active_at: Option<u64> = None;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // Out: everything the session queued; in: its events; then the state.
        if let Err(e) = flush(&mut session, &mut stream, &mut out, now_ms) {
            out.error = Some(format!("write failed: {}", e.kind()));
            break;
        }
        drain_events(&mut session, &mut out, now_ms);
        if session.state() == State::AwaitClientRandom && !random_used {
            random_used = true;
            if let Err(e) = session.provide_client_random_wiping(&mut random) {
                out.trace.record_error(&e);
                out.error = Some(format!("client random: {e}"));
                break;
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
        match state {
            State::Failed => {
                out.error.get_or_insert_with(|| "session failed".into());
                break;
            }
            State::AwaitSecurityUpgrade => {
                out.error = Some(
                    "the server selected TLS or CredSSP; set the lab server's security layer to RDP \
                     and turn off NLA (docs/notes/lab-runner.md)"
                        .into(),
                );
                break;
            }
            _ => {}
        }
        let now = now_ms();
        let over = match active_at {
            Some(t) => now.saturating_sub(t) >= millis(opts.hold),
            None => now.saturating_sub(start) >= millis(opts.connect_timeout),
        };
        if over {
            if active_at.is_none() {
                out.error = Some("timed out before the session was active".into());
            }
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                out.closed_by_peer = true;
                if !out.reached_active {
                    out.error = Some("the server closed the connection".into());
                }
                break;
            }
            Ok(n) => {
                out.trace.set_tick(now_ms());
                out.trace.record_rx(&buf[..n]);
                if let Err(e) = session.feed(&buf[..n]) {
                    out.trace.record_error(&e);
                    // The events produced before the failure are still worth keeping.
                    drain_events(&mut session, &mut out, now_ms);
                    out.error = Some(format!("session error: {e}"));
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                out.closed_by_peer = true;
                if !out.reached_active {
                    out.error = Some(format!("read failed: {}", e.kind()));
                }
                break;
            }
        }
    }
    random.fill(0);
    out.final_state = session.state();
    out.trace.set_tick(now_ms());
    out.trace.record_state(out.final_state);
    let unsupported = out.screen.unsupported();
    out.trace.record_unsupported(&unsupported);
    out
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn flush(
    session: &mut Session,
    stream: &mut TcpStream,
    out: &mut Outcome,
    now_ms: &mut dyn FnMut() -> u64,
) -> io::Result<()> {
    while let Some(p) = session.poll_transmit() {
        out.trace.set_tick(now_ms());
        out.trace.record_tx(&p);
        stream.write_all(&p)?;
    }
    stream.flush()
}

fn drain_events(session: &mut Session, out: &mut Outcome, now_ms: &mut dyn FnMut() -> u64) {
    while let Some(ev) = session.poll_event() {
        out.trace.set_tick(now_ms());
        out.trace.record_event(&ev);
        if matches!(ev, Event::License(_)) {
            out.license_pdu_seen = true;
        }
        if let Err(e) = out.screen.on_event(&ev) {
            out.screen_errors += 1;
            out.trace.record_error(&e);
        }
    }
}

/// The screen as a binary PPM (`P6`), or `None` when no canvas was ever created.
#[must_use]
pub fn screen_ppm(screen: &Screen) -> Option<Vec<u8>> {
    let (w, h) = screen.size()?;
    let rgba = screen.rgba8888()?;
    let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
    ppm.reserve(w * h * 3);
    for px in rgba.chunks_exact(4) {
        ppm.extend_from_slice(&px[..3]);
    }
    Some(ppm)
}

/// The summary file: facts about the run that hold no credential, address or host name.
#[must_use]
pub fn summary(out: &Outcome) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "final_state: {:?}", out.final_state);
    let _ = writeln!(s, "reached_active: {}", out.reached_active);
    let _ = writeln!(s, "closed_by_peer: {}", out.closed_by_peer);
    let _ = writeln!(s, "license_pdu_seen: {}", out.license_pdu_seen);
    let _ = writeln!(s, "screen_errors: {}", out.screen_errors);
    let _ = writeln!(s, "error: {}", out.error.as_deref().unwrap_or("none"));
    match out.screen.size() {
        Some((w, h)) => {
            let _ = writeln!(s, "screen: {w}x{h}");
        }
        None => {
            let _ = writeln!(s, "screen: none");
        }
    }
    let _ = writeln!(s, "checkpoint: {}", out.trace.checkpoint());
    for (kind, n) in out.screen.unsupported() {
        let _ = writeln!(s, "unsupported: {kind:?} {n}");
    }
    s
}

/// Whether `dir` or one of its ancestors holds a `.git` entry.
#[must_use]
pub fn inside_git_repo(dir: &Path) -> bool {
    let abs = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    abs.ancestors().any(|a| a.join(".git").exists())
}

/// Write `trace.txt`, `trace.json`, `summary.txt` and, when there is a canvas, `screen.ppm` into `dir`, which is
/// created if missing. A file that already exists is an error: two runs never overwrite each other.
///
/// # Errors
/// The I/O error of creating the directory or a file.
pub fn write_outputs(out: &Outcome, dir: &Path) -> io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let mut files: Vec<(&str, Vec<u8>)> = vec![
        ("trace.txt", out.trace.render().into_bytes()),
        ("trace.json", out.trace.render_json().into_bytes()),
        ("summary.txt", summary(out).into_bytes()),
    ];
    if let Some(ppm) = screen_ppm(&out.screen) {
        files.push(("screen.ppm", ppm));
    }
    let mut written = Vec::new();
    for (name, bytes) in files {
        let path = dir.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(&bytes)?;
        written.push(path);
    }
    Ok(written)
}
