//! Robustness sweep, part 2: the stateful and layered modules added after `tests/robustness.rs`.
//!
//! `tests/robustness.rs` feeds single decoders. The modules here keep state across messages (a
//! clipboard session, a graphics pipeline driver, a `CredSSP` acceptor, a DVC manager, a tunnel), so
//! each sweep replays a valid transcript and corrupts ONE message of it at a time: every state the
//! transcript reaches is hit by hostile bytes. For each message the corpus is
//!
//! * every truncation (strided above `RDPKIT_R2_PREFIX` octets),
//! * single-bit flips (all of them, or `RDPKIT_R2_FLIPS` evenly spaced ones),
//! * forged length fields (`u16`/`u32`, both byte orders, 0/1/max/max-1) at up to `RDPKIT_R2_FORGE`
//!   positions, trailing junk,
//! * `RDPKIT_R2_NOISE` xorshift cases: random buffers (half led by the seed's first octets) and the
//!   seed with one to four random octets replaced.
//!
//! A case fails when it panics, takes a second or more, holds more than the sweep's memory bound at
//! once (a counting allocator, `testsupport/alloc_counter`), or breaks a limit the module documents
//! (checked inside the case). A watchdog aborts the process, naming the case, on a 30 s hang or a
//! 1 GiB allocation request. See `docs/notes/robustness-2.md` for the knobs and the bounds.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::needless_range_loop,
    clippy::semicolon_if_nothing_returned,
    clippy::manual_assert,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::too_many_arguments,
    clippy::large_stack_arrays,
    clippy::format_collect
)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use rdpkit::bulk::{
    LITE_MAX_SEGMENT_OUTPUT, Rdp6BitOrder, Rdp6Compressor, Rdp6Decompressor, Rdp8Decompressor,
    Rdp8LiteCompressor,
};
use rdpkit::clip::{
    CB_CAN_LOCK_CLIPDATA, CB_STREAM_FILECLIP_ENABLED, CB_USE_LONG_FORMAT_NAMES, ClipPdu,
    FILE_ATTRIBUTE_NORMAL, FileContentsOp, FileContentsRequest, FileDescriptor, FileList,
    LongFormatName,
};
use rdpkit::clip_session::{ClipSession, Policy, Role as ClipRole};
use rdpkit::credssp::{
    AuthInputs, CredSsp, CredSspConfig, Credentials, KerberosConfig, KerberosOid, NtlmPolicy,
    SecretKey, ntowf_v2,
};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, KerberosServerConfig, NtlmServerConfig,
    ServiceKeyAcceptor,
};
use rdpkit::dvc::{
    CapsRequest, DvcPdu, SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
};
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager, Route};
use rdpkit::egfx::{
    CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_SMALL_CACHE, CapSet, CodecId, Color32, Pdu, PixelFormat,
    Point16, Rect16, Segment, SegmentedData, WireToSurface1,
};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig, EgfxLimits, PersistentEntry};
use rdpkit::kerberos::{
    ApReqParams, AuthorizationDatum, ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC, EncTicketPart,
    EncType, EncryptedData, EncryptionKey, HostAddress, KerberosTime, PrincipalName, Ticket,
    TransitedEncoding, WrapStyle, build_ap_req, flag as tkt_flag, gss_flag, name_type,
    usage as key_usage,
};
use rdpkit::planar;
use rdpkit::progressive::Decoder as ProgressiveDecoder;
use rdpkit::progressive::{self, parse_blocks};
use rdpkit::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwStartKind, BwStopKind, NetCharForm, SecurityCookie,
};
use rdpkit::screen::Screen;
use rdpkit::tunnel::{Subheader, TunnelClient, TunnelKind, TunnelPdu};

mod load;

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// Largest memory one case may hold at once unless the sweep says otherwise.
const ALLOC_LIMIT: usize = 64 << 20;
/// A case slower than this is a finding. The check scales it by the machine's load (`tests/load/mod.rs`),
/// never below this value.
const SLOW: Duration = Duration::from_secs(1);
/// A case slower than this is a hang: the watchdog aborts the process.
const HANG: Duration = Duration::from_secs(30);

/// Deterministic xorshift64* generator.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).expect("fits")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[5]
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b.iter().take(96) {
        write!(s, "{x:02x}").expect("string");
    }
    if b.len() > 96 {
        write!(s, "..(+{} bytes)", b.len() - 96).expect("string");
    }
    s
}

fn env_num(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// How much each message is corrupted. All counts are per message and are multiplied by
/// `RDPKIT_R2_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R2_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R2_PREFIX", 1500) * s,
            flips: env_num("RDPKIT_R2_FLIPS", 1200) * s,
            forge: env_num("RDPKIT_R2_FORGE", 40) * s,
            noise: env_num("RDPKIT_R2_NOISE", 200) * s,
        }
    }

    /// The same knobs at `pct` percent, for a target that does real work (cryptography, pixels) per case.
    fn part(self, pct: usize) -> Self {
        let f = |n: usize| (n * pct / 100).max(1);
        Self {
            prefix: f(self.prefix),
            flips: f(self.flips),
            forge: f(self.forge),
            noise: f(self.noise),
        }
    }
}

/// Every derived case of one seed, handed to `f`.
fn corpus(seed: &[u8], salt: u64, k: Knobs, f: &mut dyn FnMut(&[u8])) {
    let n = seed.len();
    // Truncations.
    let step = n.div_ceil(k.prefix.max(1)).max(1);
    for cut in (0..n).step_by(step) {
        f(&seed[..cut]);
    }
    if n > 0 {
        f(&seed[..n - 1]);
    }
    let mut buf = seed.to_vec();
    // Single-bit flips.
    let bits = n * 8;
    if bits > 0 {
        let step = bits.div_ceil(k.flips.max(1)).max(1);
        let off = usize::try_from(salt % step as u64).expect("fits");
        for b in (off..bits).step_by(step) {
            buf[b / 8] ^= 1 << (b % 8);
            f(&buf);
            buf[b / 8] = seed[b / 8];
        }
    }
    // Forged length fields.
    let step = n.div_ceil(k.forge.max(1)).max(1);
    for i in (0..n).step_by(step) {
        for width in [2usize, 4] {
            if i + width > n {
                continue;
            }
            let max = if width == 2 {
                u64::from(u16::MAX)
            } else {
                u64::from(u32::MAX)
            };
            for value in [0, 1, max, max - 1] {
                for little in [true, false] {
                    let bytes = value.to_le_bytes();
                    for j in 0..width {
                        buf[i + j] = if little {
                            bytes[j]
                        } else {
                            bytes[width - 1 - j]
                        };
                    }
                    if buf != seed {
                        f(&buf);
                    }
                }
            }
            buf[i..i + width].copy_from_slice(&seed[i..i + width]);
        }
    }
    // Trailing junk.
    let mut more = seed.to_vec();
    more.extend_from_slice(&[0xff; 32]);
    f(&more);
    // Noise.
    let mut rng = Rng::new(salt ^ 0x9E37_79B9_7F4A_7C15 ^ (n as u64) << 20);
    for i in 0..k.noise {
        let b: Vec<u8> = if i % 2 == 0 || n == 0 {
            let len = match rng.below(8) {
                0 => rng.below(2048),
                1..=3 => rng.below(256),
                _ => rng.below(48),
            };
            let mut b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            if n > 0 && rng.below(2) == 0 {
                let keep = rng.below(n.min(24) + 1);
                let mut head = seed[..keep].to_vec();
                head.extend_from_slice(&b);
                b = head;
            }
            b
        } else {
            let mut b = seed.to_vec();
            for _ in 0..=rng.below(4) {
                let at = rng.below(n);
                b[at] = rng.byte();
            }
            b
        };
        f(&b);
    }
}

/// What the watchdog reports if a case never returns.
struct Slot {
    label: String,
    input: Vec<u8>,
    start: Instant,
    active: bool,
}

static WATCH: Mutex<Vec<Arc<Mutex<Slot>>>> = Mutex::new(Vec::new());
static START: Once = Once::new();

thread_local! {
    static LOCATION: RefCell<String> = const { RefCell::new(String::new()) };
    static IN_CASE: Cell<bool> = const { Cell::new(false) };
}

fn install() {
    START.call_once(|| {
        load::seed();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !IN_CASE.with(Cell::get) {
                previous(info);
                return;
            }
            let at = info
                .location()
                .map_or_else(String::new, ToString::to_string);
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                String::new()
            };
            LOCATION.with(|l| *l.borrow_mut() = format!("{at}: {msg}"));
        }));
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let huge = alloc_counter::huge_request();
                let slots = WATCH.lock().expect("watch").clone();
                for s in slots {
                    let s = s.lock().expect("slot");
                    if !s.active {
                        continue;
                    }
                    let hung = s.start.elapsed() > HANG;
                    if hung || huge != 0 {
                        eprintln!(
                            "ROBUSTNESS-2 ABORT: {} {} on input {}",
                            if huge != 0 {
                                format!("allocation request of {huge} bytes")
                            } else {
                                "case still running after 30 s".to_string()
                            },
                            s.label,
                            hex(&s.input)
                        );
                        std::process::exit(86);
                    }
                }
            }
        });
    });
}

/// One sweep: runs cases, collects findings, asserts at the end.
struct Sweep {
    name: &'static str,
    limit: usize,
    slow: Duration,
    slot: Arc<Mutex<Slot>>,
    found: BTreeMap<(String, String), (Vec<u8>, usize, String)>,
    cases: usize,
    slowest: Duration,
    peak: usize,
    started: Instant,
}

impl Sweep {
    /// `limit` is the most memory one case may hold at once.
    fn new(name: &'static str, limit: usize) -> Self {
        install();
        let slot = Arc::new(Mutex::new(Slot {
            label: name.to_string(),
            input: Vec::new(),
            start: Instant::now(),
            active: false,
        }));
        WATCH.lock().expect("watch").push(Arc::clone(&slot));
        Self {
            name,
            limit,
            slow: SLOW,
            slot,
            found: BTreeMap::new(),
            cases: 0,
            slowest: Duration::ZERO,
            peak: 0,
            started: Instant::now(),
        }
    }

    /// A sweep whose inputs legitimately ask for large work (a 100 MiB output buffer is within the
    /// default limits) allows a case this long.
    fn with_slow(mut self, slow: Duration) -> Self {
        self.slow = slow;
        self
    }

    fn note(&mut self, label: &str, kind: &str, input: &[u8], detail: String) {
        let e = self
            .found
            .entry((label.to_string(), kind.to_string()))
            .or_insert_with(|| (input.to_vec(), 0, detail));
        e.1 += 1;
    }

    /// Run one case. `f` returns `Some(text)` when it saw a documented limit broken.
    fn case(&mut self, label: &str, input: &[u8], f: impl FnOnce() -> Option<String>) {
        {
            let mut s = self.slot.lock().expect("slot");
            s.label = format!("{}::{label}", self.name);
            s.input.clear();
            s.input.extend_from_slice(input);
            s.start = Instant::now();
            s.active = true;
        }
        alloc_counter::reset();
        let start = Instant::now();
        IN_CASE.with(|c| c.set(true));
        let r = catch_unwind(AssertUnwindSafe(f));
        IN_CASE.with(|c| c.set(false));
        let took = start.elapsed();
        let peak = alloc_counter::peak();
        self.slot.lock().expect("slot").active = false;
        self.cases += 1;
        self.slowest = self.slowest.max(took);
        self.peak = self.peak.max(peak);
        match r {
            Ok(None) => {}
            Ok(Some(text)) => self.note(label, "limit", input, text),
            Err(_) => {
                let loc = LOCATION.with(|l| std::mem::take(&mut *l.borrow_mut()));
                self.note(label, "panic", input, loc);
            }
        }
        if took >= self.slow && took >= load::allowed(self.slow) {
            self.note(label, "slow", input, format!("{took:?}"));
        }
        if peak > self.limit {
            self.note(
                label,
                "allocation",
                input,
                format!(
                    "{} MiB held at once (bound {} MiB)",
                    peak >> 20,
                    self.limit >> 20
                ),
            );
        }
    }

    fn finish(self) {
        println!(
            "[{}] {} cases in {:?}, slowest case {:?}, highest peak {} KiB",
            self.name,
            self.cases,
            self.started.elapsed(),
            self.slowest,
            self.peak >> 10
        );
        let mut bad = String::new();
        for ((label, kind), (input, count, detail)) in &self.found {
            writeln!(
                bad,
                "  {label}: {kind} x{count}: {detail}\n    first input ({} bytes): {}",
                input.len(),
                hex(input)
            )
            .expect("string");
        }
        assert!(
            bad.is_empty(),
            "robustness-2 findings in {}:\n{bad}",
            self.name
        );
    }
}

/// Corrupt each message of a transcript in turn. `run(index, bytes)` replays the transcript with
/// message `index` replaced by `bytes` (the pristine message when `bytes` is that message).
fn per_message(
    sweep: &mut Sweep,
    label: &str,
    msgs: &[Vec<u8>],
    only: Option<&[usize]>,
    k: Knobs,
    mut run: impl FnMut(usize, &[u8]) -> Option<String>,
) {
    for (i, m) in msgs.iter().enumerate() {
        if only.is_some_and(|o| !o.contains(&i)) {
            continue;
        }
        let name = format!("{label}[{i}]");
        sweep.case(&name, m, || run(i, m));
        let salt = (i as u64 + 1).wrapping_mul(0x1234_5678_9ABC_DEF1);
        corpus(m, salt, k, &mut |b| {
            sweep.case(&name, b, || run(i, b));
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Clipboard session
// ---------------------------------------------------------------------------------------------

fn fmt(id: u32, name: &str) -> LongFormatName {
    LongFormatName {
        format_id: id,
        name: name.into(),
    }
}

const CLIP_FLAGS: u32 =
    CB_USE_LONG_FORMAT_NAMES | CB_STREAM_FILECLIP_ENABLED | CB_CAN_LOCK_CLIPDATA;

/// The limits of the clipboard sweeps: tight, so that a forged size shows as memory.
const CLIP_BOUND: usize = 1 << 20;

fn clip_policy(initial: bool) -> Policy {
    Policy {
        general_flags: CLIP_FLAGS,
        temp_dir: initial.then(|| "C:\\tmp\\rdp".to_string()),
        initial_formats: if initial {
            vec![fmt(0xc004, "Native"), fmt(3, "")]
        } else {
            Vec::new()
        },
        max_formats: 64,
        max_outstanding: 8,
        max_locks: 8,
        max_format_data: CLIP_BOUND,
        max_file_data: CLIP_BOUND,
        ..Policy::default()
    }
}

type ClipHook<'a> = &'a mut dyn FnMut(usize, ClipRole, &[u8]) -> Option<Vec<u8>>;

/// A client and a server walking the whole clipboard conversation. `hook` sees every PDU on its way
/// and may replace it; errors are counted, never unwrapped, so a corrupted PDU ends nothing but
/// itself.
struct ClipFlow<'a> {
    client: ClipSession,
    server: ClipSession,
    hook: ClipHook<'a>,
    n: usize,
    errors: usize,
    max_output: usize,
}

impl ClipFlow<'_> {
    fn deliver(&mut self, to: ClipRole, pdus: Vec<ClipPdu>) {
        let mut queue: VecDeque<(ClipRole, ClipPdu)> = pdus.into_iter().map(|p| (to, p)).collect();
        while let Some((to, pdu)) = queue.pop_front() {
            let Ok(mut bytes) = pdu.encode() else {
                self.errors += 1;
                continue;
            };
            if let Some(m) = (self.hook)(self.n, to, &bytes) {
                bytes = m;
            }
            self.n += 1;
            let dest = if to == ClipRole::Client {
                &mut self.client
            } else {
                &mut self.server
            };
            match dest.receive_bytes(&bytes) {
                Ok(out) => {
                    for e in &out.events {
                        // Format the event as a caller would log it.
                        let _ = format!("{e:?}");
                    }
                    self.max_output = self.max_output.max(out.send.len());
                    let other = if to == ClipRole::Client {
                        ClipRole::Server
                    } else {
                        ClipRole::Client
                    };
                    queue.extend(out.send.into_iter().map(|p| (other, p)));
                }
                Err(_) => self.errors += 1,
            }
        }
    }

    fn client_does(
        &mut self,
        f: impl FnOnce(&mut ClipSession) -> Result<ClipPdu, rdpkit::clip_session::ClipError>,
    ) {
        match f(&mut self.client) {
            Ok(p) => self.deliver(ClipRole::Server, vec![p]),
            Err(_) => self.errors += 1,
        }
    }

    fn server_does(
        &mut self,
        f: impl FnOnce(&mut ClipSession) -> Result<ClipPdu, rdpkit::clip_session::ClipError>,
    ) {
        match f(&mut self.server) {
            Ok(p) => self.deliver(ClipRole::Client, vec![p]),
            Err(_) => self.errors += 1,
        }
    }
}

fn clip_flow(hook: ClipHook<'_>) -> (usize, usize, usize) {
    let (Ok(client), Ok(server)) = (
        ClipSession::new(ClipRole::Client, clip_policy(true)),
        ClipSession::new(ClipRole::Server, clip_policy(false)),
    ) else {
        return (0, 1, 0);
    };
    let mut f = ClipFlow {
        client,
        server,
        hook,
        n: 0,
        errors: 0,
        max_output: 0,
    };
    let _ = f.client.start();
    match f.server.start() {
        Ok(p) => f.deliver(ClipRole::Client, p),
        Err(_) => f.errors += 1,
    }
    let files = FileList {
        files: vec![
            FileDescriptor {
                flags: 0x0000_0044,
                attributes: FILE_ATTRIBUTE_NORMAL,
                last_write_time: 0x01d0_0000_0000_0000,
                size: 44,
                name: "a.txt".into(),
            },
            FileDescriptor {
                flags: 0x0000_0044,
                attributes: FILE_ATTRIBUTE_NORMAL,
                last_write_time: 1,
                size: 5,
                name: "dir\\b.bin".into(),
            },
        ],
    }
    .encode()
    .unwrap_or_default();
    // The server offers files; the client asks for the list and for the contents.
    f.server_does(|s| s.local_copy(&[fmt(0xc001, "FileGroupDescriptorW"), fmt(1, "")]));
    f.client_does(ClipSession::request_file_list);
    f.server_does(|s| s.respond_data(0xc001, Some(files)));
    f.client_does(|c| c.lock(5));
    f.client_does(|c| {
        c.request_file_contents(FileContentsRequest {
            stream_id: 1,
            index: 0,
            op: FileContentsOp::Size,
            clip_data_id: Some(5),
        })
    });
    f.server_does(|s| s.respond_file_size(1, 44));
    f.client_does(|c| {
        c.request_file_contents(FileContentsRequest {
            stream_id: 2,
            index: 0,
            op: FileContentsOp::Range {
                offset: 0,
                length: 4,
            },
            clip_data_id: Some(5),
        })
    });
    f.server_does(|s| s.respond_file_contents(2, Some(b"abcd".to_vec())));
    f.client_does(|c| c.unlock(5));
    // Plain text the other way: the client copies, the server pastes.
    f.client_does(|c| c.local_copy(&[fmt(13, ""), fmt(0xc004, "Native")]));
    f.server_does(|s| s.request_data(13));
    f.client_does(|c| c.respond_data(13, Some(vec![0x61, 0, 0x62, 0, 0, 0])));
    // The server pastes a format of the file list's own list and the client refuses it.
    f.server_does(|s| s.request_data(0xc004));
    f.client_does(|c| c.respond_data(0xc004, None));
    (f.n, f.errors, f.max_output)
}

#[test]
fn sweep_clip_session() {
    let k = Knobs::from_env();
    // Record the pristine transcript.
    let mut rec: Vec<(ClipRole, Vec<u8>)> = Vec::new();
    let (n, errors, _) = clip_flow(&mut |_, to, b| {
        rec.push((to, b.to_vec()));
        None
    });
    assert_eq!(errors, 0, "the pristine clipboard flow must run clean");
    assert_eq!(n, rec.len());
    assert!(n >= 20, "{n}");
    let msgs: Vec<Vec<u8>> = rec.iter().map(|(_, b)| b.clone()).collect();
    let mut sweep = Sweep::new("clip_session", 16 << 20);
    per_message(&mut sweep, "flow", &msgs, None, k, |at, bytes| {
        let mut seen = 0usize;
        let (_, _, _) = clip_flow(&mut |i, _, _| {
            seen = i;
            (i == at).then(|| bytes.to_vec())
        });
        let _ = seen;
        None
    });
    // Noise straight into fresh and connected sessions of both roles.
    let mut rng = Rng::new(0xC11B);
    for i in 0..k.noise * 4 {
        let len = rng.below(200);
        let b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let role = if i % 2 == 0 {
            ClipRole::Client
        } else {
            ClipRole::Server
        };
        sweep.case("noise", &b, || {
            if let Ok(mut s) = ClipSession::new(role, clip_policy(i % 4 < 2)) {
                let _ = s.receive_bytes(&b);
                let _ = s.start();
                let _ = s.receive_bytes(&b);
            }
            None
        });
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// EGFX client driver and Screen::apply_egfx_client
// ---------------------------------------------------------------------------------------------

const CHANNEL: u32 = 5;

fn r16(l: u16, t: u16, r: u16, b: u16) -> Rect16 {
    Rect16 {
        left: l,
        top: t,
        right: r,
        bottom: b,
    }
}

/// One channel message: the server wrapper of MS-RDPEGFX 2.1 around the PDUs.
fn wrap(pdus: &[Pdu]) -> Vec<u8> {
    let mut payload = Vec::new();
    for p in pdus {
        payload.extend_from_slice(&p.encode().unwrap());
    }
    SegmentedData::Single(Segment {
        compressed: false,
        data: payload,
    })
    .encode()
    .unwrap()
}

fn pblock(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn psync() -> Vec<u8> {
    let mut b = 0xCACC_ACCAu32.to_le_bytes().to_vec();
    b.extend_from_slice(&0x0100u16.to_le_bytes());
    pblock(progressive::WBT_SYNC, &b)
}

fn pcontext() -> Vec<u8> {
    pblock(progressive::WBT_CONTEXT, &[0, 0x40, 0, 0])
}

fn pframe_begin() -> Vec<u8> {
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(&1u16.to_le_bytes());
    pblock(progressive::WBT_FRAME_BEGIN, &b)
}

fn pframe_end() -> Vec<u8> {
    pblock(progressive::WBT_FRAME_END, &[])
}

fn plen(d: &[u8]) -> [u8; 2] {
    u16::try_from(d.len()).unwrap().to_le_bytes()
}

fn ptile_head(x: u16, y: u16) -> Vec<u8> {
    let mut v = vec![0, 0, 0];
    v.extend_from_slice(&x.to_le_bytes());
    v.extend_from_slice(&y.to_le_bytes());
    v
}

/// A first-pass tile of zero coefficients at progressive quality index `quality`.
fn ptile_first(x: u16, y: u16, quality: u8) -> Vec<u8> {
    let d = [0u8; 64];
    let mut b = ptile_head(x, y);
    b.push(0);
    b.push(quality);
    for _ in 0..3 {
        b.extend_from_slice(&plen(&d));
    }
    b.extend_from_slice(&[0, 0]);
    for _ in 0..3 {
        b.extend_from_slice(&d);
    }
    pblock(progressive::WBT_TILE_FIRST, &b)
}

/// A simple tile of zero coefficients.
fn ptile_simple(x: u16, y: u16) -> Vec<u8> {
    let d = [0u8; 64];
    let mut b = ptile_head(x, y);
    b.push(0);
    for _ in 0..3 {
        b.extend_from_slice(&plen(&d));
    }
    b.extend_from_slice(&[0, 0]);
    for _ in 0..3 {
        b.extend_from_slice(&d);
    }
    pblock(progressive::WBT_TILE_SIMPLE, &b)
}

/// An upgrade tile: zero SRL data and `raw_len` octets of raw bits per component.
fn ptile_upgrade(x: u16, y: u16, quality: u8, raw_len: usize) -> Vec<u8> {
    let srl = [0u8; 64];
    let raw = [0xB6u8, 0xDB, 0x6D].repeat(raw_len.div_ceil(3));
    let raw = &raw[..raw_len];
    let mut b = ptile_head(x, y);
    b.push(quality);
    for _ in 0..3 {
        b.extend_from_slice(&plen(&srl));
        b.extend_from_slice(&plen(raw));
    }
    for _ in 0..3 {
        b.extend_from_slice(&srl);
        b.extend_from_slice(raw);
    }
    pblock(progressive::WBT_TILE_UPGRADE, &b)
}

/// A region with one quantisation table, progressive tables for bit position 3 and 0, and `tiles`.
fn pregion(flags: u8, rects: &[[u16; 4]], tiles: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0x40];
    b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&[1, 2, flags]);
    b.extend_from_slice(&u16::try_from(tiles.len()).unwrap().to_le_bytes());
    let tb: Vec<u8> = tiles.concat();
    b.extend_from_slice(&u32::try_from(tb.len()).unwrap().to_le_bytes());
    for r in rects {
        for v in r {
            b.extend_from_slice(&v.to_le_bytes());
        }
    }
    b.extend_from_slice(&[0x66; 5]);
    for (q, n) in [(10u8, 3u8), (100, 0)] {
        b.push(q);
        b.extend_from_slice(&[n | (n << 4); 15]);
    }
    b.extend_from_slice(&tb);
    pblock(progressive::WBT_REGION, &b)
}

fn pstream(head: bool, regions: &[Vec<u8>]) -> Vec<u8> {
    let mut s = Vec::new();
    if head {
        s.extend(psync());
        s.extend(pcontext());
    }
    s.extend(pframe_begin());
    for r in regions {
        s.extend_from_slice(r);
    }
    s.extend(pframe_end());
    s
}

/// The progressive transcripts: a first pass and an upgrade, with and without the Reduce-Extrapolate
/// DWT (`RFX_DWT_REDUCE_EXTRAPOLATE`, region flag 0x01).
fn progressive_transcripts() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let rects = [[0u16, 0, 64, 64], [64, 0, 128, 64]];
    let normal = vec![
        pstream(
            true,
            &[pregion(
                0,
                &rects,
                &[
                    ptile_first(0, 0, 0),
                    ptile_simple(1, 0),
                    ptile_first(2, 0, 0xFF),
                ],
            )],
        ),
        pstream(
            false,
            &[pregion(0, &rects[..1], &[ptile_upgrade(0, 0, 1, 24)])],
        ),
    ];
    let re = progressive::RFX_DWT_REDUCE_EXTRAPOLATE;
    // Reduce-Extrapolate bands are larger: LL is 9 x 9, so 3 bits each is 31 octets.
    let extrapolate = vec![
        pstream(
            true,
            &[pregion(
                re,
                &rects,
                &[ptile_first(0, 0, 0), ptile_simple(1, 0)],
            )],
        ),
        pstream(
            false,
            &[pregion(re, &rects[..1], &[ptile_upgrade(0, 0, 1, 31)])],
        ),
    ];
    vec![("normal", normal), ("reduce_extrapolate", extrapolate)]
}

/// Heavy decoding per case is bounded by these limits, which `egfx_client` documents as the caller's.
fn tight_limits() -> EgfxLimits {
    EgfxLimits {
        max_surfaces: 16,
        max_surface_bytes: 4 << 20,
        max_cache_bytes: 2 << 20,
        max_output_bytes: 4 << 20,
        max_message_bytes: 1 << 20,
        max_work_pixels: 1 << 20,
        max_rects: 256,
        max_codec_contexts: 4,
        max_progressive_tiles: 16,
        max_events: 32,
    }
}

/// A bound that holds for the tight limits: surfaces, cache, output, the canvas copy of the output,
/// the progressive tile contexts (16 x 61 KiB x 4), one message twice, and working buffers.
const EGFX_BOUND: usize = 40 << 20;

fn persistent_entry() -> PersistentEntry {
    PersistentEntry {
        key: 0x1122_3344_5566_7788,
        width: 2,
        height: 1,
        bgra: vec![1, 2, 3, 0xFF, 4, 5, 6, 0xFF],
    }
}

/// The scenarios: each is a list of channel messages after the channel opens.
fn egfx_scenarios() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let confirm = wrap(&[Pdu::CapsConfirm {
        caps_set: CapSet::V10(CAPS_FLAG_AVC_DISABLED),
    }]);
    let reset = wrap(&[Pdu::ResetGraphics {
        width: 64,
        height: 64,
        monitors: vec![],
    }]);
    let fill = |id: u16, w: u16, h: u16| Pdu::SolidFill {
        surface_id: id,
        fill_pixel: Color32 {
            b: 0xFF,
            g: 0,
            r: 0,
            xa: 0xFF,
        },
        rects: vec![r16(0, 0, w, h)],
    };
    let mk = |id: u16, w: u16, h: u16| Pdu::CreateSurface {
        surface_id: id,
        width: w,
        height: h,
        pixel_format: PixelFormat::Xrgb8888,
    };
    let planar_raw: Vec<u8> = vec![0x20, 10, 20, 30, 40, 1, 2, 3, 4, 5, 6, 7, 8, 0x00];
    let mut uncompressed = Vec::new();
    for i in 0..6u8 {
        uncompressed.extend_from_slice(&[i, i + 1, i + 2, 0x00]);
    }
    let mut clear = vec![
        0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x4e, 0x00, 0x11, 0x00, 0x75, 0x00, 0x00, 0x00, 0x02, 0x0e, 0xff, 0xff,
        0xff, 0x00, 0x00, 0x00, 0xdb, 0xff, 0xff, 0x00, 0x3a, 0x90, 0xff, 0xb6, 0x66, 0x66, 0xb6,
        0xff, 0xb6, 0x66, 0x00, 0x90, 0xdb, 0xff, 0x00, 0x00, 0x3a, 0xdb, 0x90, 0x3a, 0x3a, 0x90,
        0xdb, 0x66, 0x00, 0x00, 0xff, 0xff, 0xb6, 0x64, 0x64, 0x64, 0x11, 0x04, 0x11, 0x4c, 0x11,
        0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x00, 0x47, 0x13, 0x00, 0x01, 0x01, 0x04, 0x00,
        0x01, 0x00, 0x00, 0x47, 0x16, 0x00, 0x11, 0x02, 0x00, 0x47, 0x29, 0x00, 0x11, 0x01, 0x00,
        0x49, 0x0a, 0x00, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x4a, 0x0a, 0x00, 0x09, 0x00,
        0x01, 0x00, 0x00, 0x47, 0x05, 0x00, 0x01, 0x01, 0x1c, 0x00, 0x01, 0x00, 0x11, 0x4c, 0x11,
        0x4c, 0x11, 0x4c, 0x00, 0x47, 0x0d, 0x4d, 0x00, 0x4d,
    ];
    clear.truncate(144);
    let general = vec![
        confirm.clone(),
        reset.clone(),
        wrap(&[Pdu::CacheImportReply {
            cache_slots: vec![1],
        }]),
        wrap(&[
            mk(1, 128, 64),
            mk(2, 8, 8),
            fill(1, 128, 64),
            Pdu::MapSurfaceToOutput {
                surface_id: 1,
                output_origin_x: 2,
                output_origin_y: 2,
            },
            Pdu::MapSurfaceToWindow {
                surface_id: 2,
                window_id: 0x1_0000_0001,
                mapped_width: 8,
                mapped_height: 8,
            },
            Pdu::MapSurfaceToScaledWindow {
                surface_id: 2,
                window_id: 9,
                mapped_width: 4,
                mapped_height: 4,
                target_width: 20,
                target_height: 30,
            },
        ]),
        wrap(&[
            Pdu::StartFrame {
                timestamp: 1,
                frame_id: 1,
            },
            fill(2, 8, 8),
            Pdu::SurfaceToSurface {
                surface_id_src: 1,
                surface_id_dest: 1,
                rect_src: r16(0, 0, 4, 4),
                dest_pts: vec![Point16 { x: 4, y: 4 }],
            },
            Pdu::SurfaceToCache {
                surface_id: 1,
                cache_key: 7,
                cache_slot: 2,
                rect_src: r16(0, 0, 2, 2),
            },
            Pdu::CacheToSurface {
                cache_slot: 2,
                surface_id: 1,
                dest_pts: vec![Point16 { x: 0, y: 6 }],
            },
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec: CodecId::Planar,
                pixel_format: PixelFormat::Argb8888,
                dest_rect: r16(1, 1, 3, 3),
                bitmap_data: planar_raw,
            }),
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec: CodecId::Uncompressed,
                pixel_format: PixelFormat::Argb8888,
                dest_rect: r16(1, 1, 4, 3),
                bitmap_data: uncompressed,
            }),
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec: CodecId::ClearCodec,
                pixel_format: PixelFormat::Xrgb8888,
                dest_rect: r16(10, 2, 88, 19),
                bitmap_data: clear,
            }),
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec: CodecId::Avc420,
                pixel_format: PixelFormat::Xrgb8888,
                dest_rect: r16(0, 0, 4, 4),
                bitmap_data: vec![0, 0, 0, 0, 1, 2, 3, 4],
            }),
            Pdu::EndFrame { frame_id: 1 },
        ]),
        wrap(&[
            Pdu::MapSurfaceToScaledOutput {
                surface_id: 2,
                output_origin_x: 10,
                output_origin_y: 10,
                target_width: 16,
                target_height: 16,
            },
            Pdu::EvictCacheEntry { cache_slot: 2 },
            Pdu::DeleteSurface { surface_id: 2 },
            Pdu::DeleteSurface { surface_id: 1 },
        ]),
    ];
    let mut out = vec![("general", general)];
    for (name, streams) in progressive_transcripts() {
        let mut msgs = vec![
            confirm.clone(),
            reset.clone(),
            wrap(&[mk(1, 128, 64), fill(1, 128, 64)]),
        ];
        for s in streams {
            msgs.push(wrap(&[Pdu::WireToSurface2 {
                surface_id: 1,
                codec_context_id: 1,
                pixel_format: PixelFormat::Xrgb8888,
                bitmap_data: s,
            }]));
        }
        msgs.push(wrap(&[Pdu::DeleteEncodingContext {
            surface_id: 1,
            codec_context_id: 1,
        }]));
        out.push((
            if name == "normal" {
                "progressive"
            } else {
                "progressive_re"
            },
            msgs,
        ));
    }
    out
}

/// Replay `msgs` into a fresh driver, message `at` replaced by `bytes`; then paint the output onto
/// screens of three starting sizes. Returns a documented-limit violation, if any.
fn egfx_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    egfx_replay(msgs, at, bytes).violation
}

/// What a replay saw.
struct Replay {
    violation: Option<String>,
    events: Vec<rdpkit::egfx_client::Event>,
    pixel: Option<[u8; 4]>,
    frames: u32,
}

fn egfx_replay(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Replay {
    let none = |v: &str| Replay {
        violation: Some(v.to_string()),
        events: Vec::new(),
        pixel: None,
        frames: 0,
    };
    let Ok(cfg) = EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)])
        .and_then(|c| {
            c.with_qoe(true)
                .with_persistent_cache(vec![persistent_entry()])
        })
    else {
        return none("config");
    };
    let cfg = cfg.with_limits(tight_limits());
    let client = EgfxClient::new(cfg);
    let mut handler = client.handler();
    if !handler.open(CHANNEL, 0) {
        return none("the channel did not open");
    }
    let mut all_events = Vec::new();
    let mut screens = [
        Screen::new(),
        {
            let mut s = Screen::new();
            let _ = s.set_desktop_size(10, 10);
            s
        },
        {
            let mut s = Screen::new();
            let _ = s.set_desktop_size(64, 64);
            s
        },
    ];
    let mut violation = None;
    for (i, m) in msgs.iter().enumerate() {
        let data = if i == at { bytes } else { m };
        let replies = handler.message(CHANNEL, data);
        let mut outgoing = client.take_outgoing();
        outgoing.extend(replies);
        let total: usize = outgoing.iter().map(Vec::len).sum();
        if total > 1 << 20 {
            violation = Some(format!(
                "{total} octets of replies to a {} octet message",
                data.len()
            ));
        }
        let events = client.take_events();
        if events.len() > tight_limits().max_events {
            violation = Some(format!(
                "{} events queued, limit {}",
                events.len(),
                tight_limits().max_events
            ));
        }
        for s in &mut screens {
            let _ = s.apply_egfx_client(&client);
            s.count_egfx_events(&events);
        }
        all_events.extend(events);
    }
    let pixel = client.with_surface(1, |v| [v.bgra[0], v.bgra[1], v.bgra[2], v.bgra[3]]);
    let frames = client.frames_decoded();
    let damage = client.take_damage();
    if damage.len() > 256 + 1 {
        violation = Some(format!("{} damage rectangles", damage.len()));
    }
    let _ = client.readvertise();
    let _ = client.window_mappings();
    let _ = client.surface_ids();
    let _ = client.confirmed();
    handler.closed(CHANNEL);
    // Reuse after close: a second open must not panic.
    let _ = handler.open(CHANNEL, 0);
    let _ = format!("{client:?}");
    Replay {
        violation,
        events: all_events,
        pixel,
        frames,
    }
}

#[test]
fn sweep_egfx_client_and_screen() {
    let k = Knobs::from_env().part(30);
    let mut sweep = Sweep::new("egfx_client+screen", EGFX_BOUND);
    for (name, msgs) in egfx_scenarios() {
        // The pristine transcript must run without a limit finding, and reach what it is a seed for.
        let r = egfx_replay(&msgs, usize::MAX, &[]);
        assert_eq!(r.violation, None, "{name}");
        let bad: Vec<_> = r
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    rdpkit::egfx_client::Event::Malformed(_)
                        | rdpkit::egfx_client::Event::Protocol(_)
                        | rdpkit::egfx_client::Event::Failed(_)
                        | rdpkit::egfx_client::Event::CapsMismatch(_)
                )
            })
            .collect();
        assert!(
            bad.is_empty(),
            "{name}: the seed transcript is refused: {bad:?}"
        );
        println!(
            "[egfx seed {name}] frames {}, events {:?}",
            r.frames, r.events
        );
        if name == "general" {
            assert!(
                r.events
                    .iter()
                    .any(|e| matches!(e, rdpkit::egfx_client::Event::FrameAcknowledged { .. })),
                "the general transcript acknowledges a frame"
            );
            assert!(
                !r.events
                    .iter()
                    .any(|e| matches!(e, rdpkit::egfx_client::Event::Dropped(_))),
                "nothing in the general transcript may be dropped: {:?}",
                r.events
            );
        } else {
            // The surface was filled blue; a decoded tile (the upgrade moves it off the neutral grey)
            // leaves its pixels something else.
            let px = r.pixel.expect("surface 1 exists");
            assert_ne!(
                px,
                [0xFF, 0, 0, 0xFF],
                "{name}: the progressive tile must paint"
            );
        }
        // The progressive scenarios corrupt only the stream messages (the others are in `general`).
        let only: Option<Vec<usize>> = (name != "general").then(|| (2..msgs.len() - 1).collect());
        per_message(&mut sweep, name, &msgs, only.as_deref(), k, |at, b| {
            egfx_run(&msgs, at, b)
        });
    }
    // A forged reset above the output limit, through the default limits and a real screen.
    sweep.finish();
}

/// Forged sizes against the DEFAULT limits (the ones a caller who sets none gets): each is refused or
/// held within `max_surface_bytes + max_output_bytes` plus the canvas copy of the output.
#[test]
fn sweep_egfx_default_limits_forged_sizes() {
    let defaults = EgfxLimits::default();
    let bound = defaults.max_surface_bytes + 2 * defaults.max_output_bytes + (64 << 20);
    let mut sweep =
        Sweep::new("egfx_client default limits", bound).with_slow(Duration::from_secs(20));
    let cfg = || EgfxConfig::new(vec![CapSet::V10(0)]).expect("caps");
    let confirm = wrap(&[Pdu::CapsConfirm {
        caps_set: CapSet::V10(CAPS_FLAG_AVC_DISABLED),
    }]);
    let sizes: [(u32, u32); 8] = [
        (64, 64),
        (4096, 4096),
        (5000, 5000),
        (8192, 8192),
        (16384, 16384),
        (32766, 32766),
        (65535, 65535),
        (u32::MAX, u32::MAX),
    ];
    for (w, h) in sizes {
        // The encoder itself refuses a dimension above 32766 (2.2.2.14); the decoder's refusal of
        // it is covered by the corpus of the other sweeps.
        let reset = Pdu::ResetGraphics {
            width: w,
            height: h,
            monitors: vec![],
        }
        .encode()
        .map(|b| {
            SegmentedData::Single(Segment {
                compressed: false,
                data: b,
            })
            .encode()
            .unwrap()
        })
        .unwrap_or_default();
        let surface = wrap(&[Pdu::CreateSurface {
            surface_id: 1,
            width: w.min(65535) as u16,
            height: h.min(65535) as u16,
            pixel_format: PixelFormat::Xrgb8888,
        }]);
        for (label, msg) in [("reset", &reset), ("surface", &surface)] {
            if msg.is_empty() {
                continue;
            }
            sweep.case(&format!("{label} {w}x{h}"), msg, || {
                let client = EgfxClient::new(cfg());
                let mut handler = client.handler();
                handler.open(CHANNEL, 0);
                let _ = handler.message(CHANNEL, &confirm);
                let _ = handler.message(CHANNEL, msg);
                let _ = handler.message(
                    CHANNEL,
                    &wrap(&[
                        Pdu::MapSurfaceToOutput {
                            surface_id: 1,
                            output_origin_x: u32::MAX,
                            output_origin_y: 0,
                        },
                        Pdu::SolidFill {
                            surface_id: 1,
                            fill_pixel: Color32 {
                                b: 1,
                                g: 2,
                                r: 3,
                                xa: 4,
                            },
                            rects: vec![r16(0, 0, u16::MAX, u16::MAX)],
                        },
                    ]),
                );
                let mut screen = Screen::new();
                let _ = screen.apply_egfx_client(&client);
                let _ = client.take_damage();
                None
            });
        }
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// Progressive decoder (direct) with the Reduce-Extrapolate path
// ---------------------------------------------------------------------------------------------

#[test]
fn sweep_progressive() {
    let k = Knobs::from_env().part(40);
    // 16 tiles per call and 32 contexts: a hostile stream cannot go past either.
    const PER_CALL: usize = 16;
    const CONTEXTS: usize = 32;
    let mut sweep = Sweep::new("progressive", 16 << 20);
    for (name, streams) in progressive_transcripts() {
        // The pristine transcript decodes: the first pass, then the upgrade.
        let mut d = ProgressiveDecoder::with_limits(PER_CALL, CONTEXTS);
        let first = d.process(&streams[0]).expect("first pass");
        assert_eq!(
            first.applied.len(),
            if name == "normal" { 3 } else { 2 },
            "{name}"
        );
        let up = d.process(&streams[1]).expect("upgrade");
        assert_eq!(up.applied.len(), 1, "{name}");
        assert_eq!(up.applied[0].kind, progressive::TileKind::Upgrade, "{name}");
        assert_eq!(
            d.tile(0, 0).map(|t| t.reduce_extrapolate),
            Some(name == "reduce_extrapolate")
        );
        for s in &streams {
            // Parsing alone.
            sweep.case("parse_blocks", s, || {
                let _ = parse_blocks(s);
                None
            });
        }
        let streams2 = streams.clone();
        per_message(&mut sweep, name, &streams, None, k, move |at, bytes| {
            let mut d = ProgressiveDecoder::with_limits(PER_CALL, CONTEXTS);
            let mut violation = None;
            for (i, s) in streams2.iter().enumerate() {
                let input = if i == at { bytes } else { s };
                let r = d.process(input);
                if d.tile_count() > CONTEXTS {
                    violation = Some(format!(
                        "{} tile contexts, limit {CONTEXTS}",
                        d.tile_count()
                    ));
                }
                if let Ok(o) = &r {
                    if o.applied.len() > PER_CALL {
                        violation = Some(format!("{} tiles applied in one call", o.applied.len()));
                    }
                }
                for (x, y) in [(0u16, 0u16), (1, 0), (2, 0)] {
                    if let Some(t) = d.tile(x, y) {
                        let _ = t.complete();
                        let _ = t.pixels();
                    }
                }
            }
            d.reset();
            violation
        });
    }
    // The tile budget itself: a stream with more tiles than the limit is refused before any decode.
    let many: Vec<Vec<u8>> = (0..=PER_CALL as u16).map(|x| ptile_simple(x, 0)).collect();
    let big = pstream(false, &[pregion(0, &[[0, 0, 64, 64]], &many)]);
    sweep.case("tile_budget", &big, || {
        let mut d = ProgressiveDecoder::with_limits(PER_CALL, CONTEXTS);
        match d.process(&big) {
            Err(_) if d.tile_count() == 0 => None,
            other => Some(format!(
                "a stream over the tile budget was not refused: {:?}",
                other.map(|o| o.applied.len())
            )),
        }
    });
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// Planar (RDP 6.0 bitmap compression) decoder
// ---------------------------------------------------------------------------------------------

/// A plane of `w` x `h` as RLE segments: each row a raw run and a run segment (w == 8) or one raw
/// segment of the whole row (w <= 15).
fn rle_plane(w: usize, h: usize) -> Vec<u8> {
    let mut v = Vec::new();
    for y in 0..h {
        if w == 8 {
            v.push(0x53);
            v.extend((0..5).map(|i| (y * 7 + i * 2) as u8));
        } else {
            v.push(((w as u8) << 4) & 0xF0);
            v.extend((0..w).map(|i| (y * 3 + i) as u8));
        }
    }
    v
}

fn planar_seeds() -> Vec<(Vec<u8>, usize, usize)> {
    let (w, h) = (8usize, 4usize);
    let raw_plane =
        |n: usize, s: u8| -> Vec<u8> { (0..n).map(|i| (i as u8).wrapping_mul(s)).collect() };
    let mut out = Vec::new();
    // No alpha, raw planes, one pad octet.
    let mut a = vec![0x20];
    for s in [3u8, 5, 7] {
        a.extend(raw_plane(w * h, s));
    }
    a.push(0);
    out.push((a, w, h));
    // Alpha, raw.
    let mut b = vec![0x00];
    for s in [1u8, 3, 5, 7] {
        b.extend(raw_plane(w * h, s));
    }
    b.push(0);
    out.push((b, w, h));
    // No alpha, RLE.
    let mut c = vec![0x30];
    for _ in 0..3 {
        c.extend(rle_plane(w, h));
    }
    out.push((c, w, h));
    // Colour loss 2, chroma subsampled, RLE (planes: luma w x h, chroma 4 x 2).
    let mut d = vec![0x3A];
    d.extend(rle_plane(w, h));
    for _ in 0..2 {
        d.extend(rle_plane(4, 2));
    }
    out.push((d, w, h));
    // Colour loss 3, not subsampled, raw, with alpha.
    let mut e = vec![0x03];
    for s in [1u8, 2, 3, 4] {
        e.extend(raw_plane(w * h, s));
    }
    e.push(0);
    out.push((e, w, h));
    out
}

#[test]
fn sweep_planar() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("planar", ALLOC_LIMIT);
    // Dimensions a caller can pass (u16 range) plus the ones that forge an allocation.
    let dims: [(usize, usize); 9] = [
        (8, 4),
        (4, 8),
        (8, 8),
        (0, 4),
        (8, 0),
        (1, 1),
        (300, 300),
        (65535, 1),
        (4096, 4096),
    ];
    for (idx, (seed, w, h)) in planar_seeds().into_iter().enumerate() {
        assert!(
            planar::decode(&seed, w, h).is_ok(),
            "planar seed {idx} must decode"
        );
        let name = format!("decode[{idx}]");
        let one = |sweep: &mut Sweep, b: &[u8], w: usize, h: usize| {
            sweep.case(&name, b, || match planar::decode(b, w, h) {
                Ok(px) if px.len() != w * h * 4 => {
                    Some(format!("{} octets of pixels for {w} x {h}", px.len()))
                }
                _ => None,
            });
        };
        one(&mut sweep, &seed, w, h);
        corpus(&seed, idx as u64 + 11, k, &mut |b| {
            one(&mut sweep, b, w, h);
        });
        // The valid stream against every other size: truncations and bad dimensions.
        for (dw, dh) in dims {
            one(&mut sweep, &seed, dw, dh);
        }
    }
    // The RLE plane on its own.
    let plane = rle_plane(8, 4);
    for (w, h) in [
        (8usize, 4usize),
        (8, 8),
        (16, 2),
        (0, 5),
        (5, 0),
        (65535, 65535),
    ] {
        sweep.case(
            "decode_rle_plane",
            &plane,
            || match planar::decode_rle_plane(&plane, w, h) {
                Ok((p, used)) if p.len() != w * h || used > plane.len() => {
                    Some(format!("{} octets, used {used}", p.len()))
                }
                _ => None,
            },
        );
        corpus(&plane, 99, k.part(50), &mut |b| {
            sweep.case("decode_rle_plane", b, || {
                let _ = planar::decode_rle_plane(b, w, h);
                None
            });
        });
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// NCRUSH (RDP 6.0 bulk) decoder and the RDP 8.0 one
// ---------------------------------------------------------------------------------------------

#[test]
fn sweep_bulk_ncrush_and_rdp8() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("bulk", ALLOC_LIMIT);
    let text = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|i| {
                format!("the quick brown fox {} jumps over {}; ", i % 7, i % 3).into_bytes()
            })
            .collect()
    };
    for order in [Rdp6BitOrder::LsbFirst, Rdp6BitOrder::MsbFirst] {
        // Three packets from the compressor, history carried across them.
        let mut comp = Rdp6Compressor::new(order);
        let mut packets: Vec<(u8, Vec<u8>)> = Vec::new();
        for n in [40usize, 200, 900] {
            let mut out = Vec::new();
            let flags = comp.compress(&text(n), &mut out).expect("compress");
            packets.push((flags, out));
        }
        // The pristine chain must decode to the input.
        let mut dec = Rdp6Decompressor::new(order);
        for ((flags, data), n) in packets.iter().zip([40usize, 200, 900]) {
            let mut out = Vec::new();
            dec.decompress(*flags, data, &mut out).expect("pristine");
            assert_eq!(out, text(n));
        }
        let msgs: Vec<Vec<u8>> = packets.iter().map(|(_, d)| d.clone()).collect();
        let name = format!("ncrush_{order:?}");
        let flags_of: Vec<u8> = packets.iter().map(|(f, _)| *f).collect();
        per_message(&mut sweep, &name, &msgs, None, k, |at, bytes| {
            let mut dec = Rdp6Decompressor::new(order);
            let mut violation = None;
            for (i, d) in msgs.iter().enumerate() {
                let input = if i == at { bytes } else { d };
                let mut out = Vec::new();
                let _ = dec.decompress(flags_of[i], input, &mut out);
                // A packet never yields more than the history (64 KiB) or, uncompressed, its own size.
                if out.len() > 65_536usize.max(input.len()) {
                    violation = Some(format!(
                        "{} octets out of a {} octet packet",
                        out.len(),
                        input.len()
                    ));
                }
                let _ = dec.history_offset();
                let _ = dec.offset_cache();
            }
            violation
        });
        // Every value of the flags octet over every packet, after the earlier ones.
        for at in 0..msgs.len() {
            for flags in 0..=255u8 {
                sweep.case(&format!("{name}_flags"), &[flags], || {
                    let mut dec = Rdp6Decompressor::new(order);
                    for i in 0..at {
                        let _ = dec.decompress(flags_of[i], &msgs[i], &mut Vec::new());
                    }
                    let mut out = Vec::new();
                    let _ = dec.decompress(flags, &msgs[at], &mut out);
                    (out.len() > 65_536usize.max(msgs[at].len()))
                        .then(|| format!("{} octets out", out.len()))
                });
            }
        }
    }
    // RDP 8.0 (and its Lite form): single segments and multipart, then corrupted after a valid one.
    let seeds = [
        "e024ce9b19621800",
        "e024209088711fb201",
        "e103002b000000110000000454686520717569636b2062726f776e200e00000004666f78206a756d7073206f7665100000002439080e91f8d8613d1e440643799c02",
        "e0262038c43ff474 01",
    ];
    let unhex = |s: &str| -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
            .collect()
    };
    let seeds: Vec<Vec<u8>> = seeds.iter().map(|s| unhex(s)).collect();
    const MAX_OUT: usize = 1 << 20;
    for lite in [false, true] {
        let name = if lite { "rdp8_lite" } else { "rdp8" };
        per_message(&mut sweep, name, &seeds, None, k.part(60), |at, bytes| {
            let mut dec = if lite {
                Rdp8Decompressor::new_lite()
            } else {
                Rdp8Decompressor::new()
            };
            let mut violation = None;
            for (i, s) in seeds.iter().enumerate() {
                let input = if i == at { bytes } else { s };
                if let Ok(out) = dec.decompress(input, MAX_OUT) {
                    if out.len() > MAX_OUT {
                        violation = Some(format!("{} octets over the cap {MAX_OUT}", out.len()));
                    }
                }
                let _ = dec.history_len();
            }
            violation
        });
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// Tunnel (MS-RDPEMT)
// ---------------------------------------------------------------------------------------------

const COOKIE: [u8; 16] = [
    0xe2, 0xf0, 0xd1, 0x08, 0x56, 0x7f, 0xb4, 0x3a, 0xdc, 0xf4, 0xb3, 0xdc, 0x16, 0x92, 0x1e, 0x3a,
];

fn tunnel_transcript(kind: TunnelKind) -> Vec<Vec<u8>> {
    let lossy = kind == TunnelKind::Lossy;
    let start = |seq: u16| {
        Subheader::AutoDetectRequest(AutoDetectRequest::BwStart {
            sequence_number: seq,
            kind: if lossy {
                BwStartKind::LossyUdp
            } else {
                BwStartKind::Continuous
            },
        })
    };
    let stop = |seq: u16| {
        Subheader::AutoDetectRequest(AutoDetectRequest::BwStop {
            sequence_number: seq,
            kind: if lossy {
                BwStopKind::LossyUdp
            } else {
                BwStopKind::Continuous
            },
        })
    };
    let data = |subs: Vec<Subheader>, payload: &[u8]| {
        TunnelPdu::Data {
            subheaders: subs,
            payload: payload.to_vec(),
        }
        .encode()
        .unwrap()
    };
    vec![
        TunnelPdu::CreateResponse { hr_response: 0 }
            .encode()
            .unwrap(),
        data(vec![start(1)], &[]),
        data(vec![], b"\x03\x03\x00\x00\x00"),
        data(vec![], &[0x55; 40]),
        data(vec![stop(1)], &[]),
        data(
            vec![Subheader::AutoDetectRequest(
                AutoDetectRequest::NetCharResult {
                    sequence_number: 2,
                    form: NetCharForm::All {
                        base_rtt: 10,
                        bandwidth: 1000,
                        average_rtt: 20,
                    },
                },
            )],
            &[],
        ),
        data(
            vec![
                Subheader::Unknown {
                    kind: 0x7f,
                    data: vec![1, 2, 3],
                },
                Subheader::AutoDetectResponse(AutoDetectResponse::BwResults {
                    sequence_number: 3,
                    kind: rdpkit::redirect::BwResultsKind::Continuous,
                    time_delta: 5,
                    byte_count: 6,
                }),
                start(4),
            ],
            b"tail",
        ),
        data(vec![stop(4)], b"x"),
    ]
}

#[test]
fn sweep_tunnel() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("tunnel", ALLOC_LIMIT);
    for kind in [TunnelKind::Lossy, TunnelKind::Reliable] {
        let msgs = tunnel_transcript(kind);
        let name = format!("{kind:?}");
        per_message(&mut sweep, &name, &msgs, None, k, |at, bytes| {
            let Ok((mut c, req)) = TunnelClient::new(kind, 7, SecurityCookie(COOKIE)) else {
                return None;
            };
            let mut violation = None;
            if req.len() != 28 {
                violation = Some("create request length".to_string());
            }
            for (i, m) in msgs.iter().enumerate() {
                let input = if i == at { bytes } else { m };
                if let Ok(out) = c.handle(1000 + 10 * i as u64, input) {
                    let replies: usize = out.replies.iter().map(Vec::len).sum();
                    // One 6..18 octet subheader answers with at most one 22 octet PDU.
                    if replies > 8 * (input.len() + 4) {
                        violation = Some(format!(
                            "{replies} octets of replies to {} octets",
                            input.len()
                        ));
                    }
                    for e in out.events {
                        if let rdpkit::tunnel::TunnelEvent::Data(d) = e {
                            if d.len() > input.len() {
                                violation = Some("payload longer than the datagram".to_string());
                            }
                        }
                    }
                }
                let _ = c.sequence_number_store();
                let _ = c.byte_count();
                let _ = c.encode_data(b"dvc");
            }
            violation
        });
        // The PDU codec by itself.
        for (i, m) in msgs.iter().enumerate() {
            sweep.case(&format!("{name}.decode[{i}]"), m, || {
                if let Ok(p) = TunnelPdu::decode(m) {
                    let _ = p.encode();
                }
                None
            });
            corpus(m, 77 + i as u64, k.part(50), &mut |b| {
                sweep.case(&format!("{name}.decode[{i}]"), b, || {
                    if let Ok(p) = TunnelPdu::decode(b) {
                        let _ = p.encode();
                    }
                    None
                });
            });
            corpus(m, 177 + i as u64, k.part(25), &mut |b| {
                sweep.case(&format!("{name}.subheader[{i}]"), b, || {
                    let _ = Subheader::decode(b);
                    None
                });
            });
        }
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// DVC manager: routed and compressed input
// ---------------------------------------------------------------------------------------------

struct Echo;

impl DvcHandler for Echo {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        vec![data.to_vec()]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

const FIRST_COMPRESSED: [u8; 12] = [
    0x64, 0x03, 0x78, 0x0c, 0xe0, 0x26, 0x38, 0xc4, 0x3f, 0xf4, 0x74, 0x01,
];
const NEXT_COMPRESSED: [u8; 9] = [0x70, 0x03, 0xe0, 0x26, 0x88, 0x7f, 0xe8, 0xf4, 0x02];

const DVC_LIMITS: DvcLimits = DvcLimits {
    max_version: 3,
    max_message: 64 << 10,
    max_channels: 4,
    max_pdu: 1600,
    max_queued: 64 << 10,
    compress: false,
};

enum Step {
    Msg(Route, Vec<u8>),
    TunnelReady(u32),
}

fn dvc_steps() -> Vec<Step> {
    let enc = |p: DvcPdu| p.encode().unwrap();
    let r = Route::Tunnel(TUNNELTYPE_UDPFECR);
    let l = Route::Tunnel(TUNNELTYPE_UDPFECL);
    let data = |id: u32, d: &[u8]| {
        enc(DvcPdu::Data {
            channel_id: id,
            data: d.to_vec(),
        })
    };
    vec![
        Step::TunnelReady(TUNNELTYPE_UDPFECR),
        Step::TunnelReady(TUNNELTYPE_UDPFECL),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CapsRequest(CapsRequest::V3([
                936, 3276, 9362, 21845,
            ]))),
        ),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CreateRequest {
                channel_id: 3,
                priority: 0,
                name: b"testdvc".to_vec(),
            }),
        ),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CreateRequest {
                channel_id: 4,
                priority: 1,
                name: b"other".to_vec(),
            }),
        ),
        Step::Msg(Route::Static, data(3, b"hello")),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::DataFirst {
                channel_id: 3,
                total_length: 6,
                data: b"abc".to_vec(),
            }),
        ),
        Step::Msg(Route::Static, data(3, b"def")),
        Step::Msg(Route::Static, FIRST_COMPRESSED.to_vec()),
        Step::Msg(Route::Static, NEXT_COMPRESSED.to_vec()),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::SoftSyncRequest {
                flags: rdpkit::dvc::SOFT_SYNC_TCP_FLUSHED
                    | rdpkit::dvc::SOFT_SYNC_CHANNEL_LIST_PRESENT,
                channel_lists: vec![
                    SoftSyncChannelList {
                        tunnel_type: TUNNELTYPE_UDPFECR,
                        dvc_ids: vec![3],
                    },
                    SoftSyncChannelList {
                        tunnel_type: TUNNELTYPE_UDPFECL,
                        dvc_ids: vec![4],
                    },
                ],
            }),
        ),
        Step::Msg(r, data(3, b"over the reliable tunnel")),
        Step::Msg(r, FIRST_COMPRESSED.to_vec()),
        Step::Msg(r, NEXT_COMPRESSED.to_vec()),
        Step::Msg(l, data(4, b"over the lossy tunnel")),
        Step::Msg(l, NEXT_COMPRESSED.to_vec()),
        Step::Msg(Route::Static, enc(DvcPdu::Close { channel_id: 4 })),
        Step::Msg(r, enc(DvcPdu::Close { channel_id: 3 })),
    ]
}

fn dvc_run(steps: &[Step], at: usize, bytes: &[u8]) -> Option<String> {
    let mut m = DvcManager::new(DVC_LIMITS);
    m.register(b"testdvc", Box::new(Echo)).ok()?;
    m.register(b"other", Box::new(Echo)).ok()?;
    let mut violation = None;
    for (i, s) in steps.iter().enumerate() {
        match s {
            Step::TunnelReady(t) => {
                let _ = m.tunnel_ready(*t);
            }
            Step::Msg(route, b) => {
                let input = if i == at { bytes } else { b };
                if let Ok(out) = m.handle_routed(*route, input) {
                    for o in &out {
                        if o.pdu.len() > DVC_LIMITS.max_pdu {
                            violation = Some(format!("a {} octet PDU over max_pdu", o.pdu.len()));
                        }
                    }
                }
            }
        }
        // Drive every other public path after every step: sends, the priority queue, close.
        for id in [3u32, 4, 99] {
            let _ = m.send(id, b"payload");
            let _ = m.send_routed(id, &[0u8; 4000]);
            let _ = m.queue_message(id, b"queued");
            let _ = m.route_of(id);
            let _ = m.is_open(id);
        }
        let mut guard = 0;
        while let Some(o) = m.next_outbound() {
            if o.pdu.len() > DVC_LIMITS.max_pdu {
                violation = Some(format!("a {} octet queued PDU over max_pdu", o.pdu.len()));
            }
            guard += 1;
            if guard > 10_000 {
                violation = Some("the outbound queue did not drain".to_string());
                break;
            }
        }
    }
    let _ = m.close(3);
    let _ = m.tunnel_closed(TUNNELTYPE_UDPFECR);
    violation
}

#[test]
fn sweep_dvc_manager_routed_and_compressed() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("dvc_manager", 16 << 20);
    let steps = dvc_steps();
    assert_eq!(dvc_run(&steps, usize::MAX, &[]), None);
    // Index the messages; the tunnel-ready steps are not corrupted.
    let msgs: Vec<Vec<u8>> = steps
        .iter()
        .map(|s| match s {
            Step::Msg(_, b) => b.clone(),
            Step::TunnelReady(_) => Vec::new(),
        })
        .collect();
    let only: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, Step::Msg(..)))
        .map(|(i, _)| i)
        .collect();
    per_message(
        &mut sweep,
        "flow",
        &msgs,
        Some(&only),
        k.part(50),
        |at, b| dvc_run(&steps, at, b),
    );
    // The same bytes on every route, after a full setup, through noise: compressed commands are
    // steered in by their command nibble.
    let mut rng = Rng::new(0xD7C);
    for i in 0..k.noise * 4 {
        let len = rng.below(48);
        let mut b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        if let Some(h) = b.first_mut() {
            if rng.below(2) == 0 {
                *h = 0x60 + 0x10 * (rng.byte() % 2) + rng.byte() % 3;
            }
        }
        if b.len() > 1 && rng.below(2) == 0 {
            b[1] = 3 + rng.byte() % 2;
        }
        let route = match i % 3 {
            0 => Route::Static,
            1 => Route::Tunnel(TUNNELTYPE_UDPFECR),
            _ => Route::Tunnel(TUNNELTYPE_UDPFECL),
        };
        sweep.case("noise", &b, || {
            let steps = dvc_steps();
            let mut m = DvcManager::new(DVC_LIMITS);
            m.register(b"testdvc", Box::new(Echo)).ok()?;
            m.register(b"other", Box::new(Echo)).ok()?;
            for s in steps.iter().take(11) {
                match s {
                    Step::TunnelReady(t) => {
                        let _ = m.tunnel_ready(*t);
                    }
                    Step::Msg(r, x) => {
                        let _ = m.handle_routed(*r, x);
                    }
                }
            }
            let _ = m.handle_routed(route, &b);
            let _ = m.handle_routed(Route::Static, &b);
            None
        });
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// DVC manager: the compressed send path
// ---------------------------------------------------------------------------------------------

/// `DVC_LIMITS` with the send side of RDP 8.0 Lite compression on.
const COMP_LIMITS: DvcLimits = DvcLimits {
    compress: true,
    ..DVC_LIMITS
};

type EchoLog = Arc<Mutex<Vec<(u32, Vec<u8>)>>>;

/// Echoes every message and records what it was given, so the reply can be compared with it.
struct LoggedEcho(EchoLog);

impl DvcHandler for LoggedEcho {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.0
            .lock()
            .expect("log")
            .push((channel_id, data.to_vec()));
        vec![data.to_vec()]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

/// What a peer sees: one RDP 8.0 Lite decompression context per channel, fed every PDU the manager
/// emitted, in order, and a reassembler on top.
#[derive(Default)]
struct Mirror {
    dec: BTreeMap<u32, Rdp8Decompressor>,
    partial: BTreeMap<u32, (usize, Vec<u8>)>,
    done: Vec<(u32, Vec<u8>)>,
    compressed_static: usize,
    compressed_reliable: usize,
    plain_lossy: usize,
}

impl Mirror {
    fn feed(&mut self, o: &rdpkit::dvc_manager::Outbound) -> Result<(), String> {
        if o.pdu.len() > COMP_LIMITS.max_pdu {
            return Err(format!("a {} octet PDU over max_pdu", o.pdu.len()));
        }
        let pdu = DvcPdu::decode(&o.pdu, rdpkit::dvc::Sender::Client)
            .map_err(|e| format!("an emitted PDU does not decode: {e:?}"))?;
        let lossy = o.route == Route::Tunnel(TUNNELTYPE_UDPFECL);
        let (id, total, block) = match pdu {
            DvcPdu::Close { channel_id } => {
                self.dec.remove(&channel_id);
                self.partial.remove(&channel_id);
                return Ok(());
            }
            DvcPdu::DataFirst {
                channel_id,
                total_length,
                data,
            } => {
                self.plain_lossy += usize::from(lossy);
                (channel_id, Some(total_length as usize), data)
            }
            DvcPdu::Data { channel_id, data } => {
                self.plain_lossy += usize::from(lossy);
                (channel_id, None, data)
            }
            DvcPdu::DataFirstCompressed {
                channel_id,
                total_length,
                data,
            } => (
                channel_id,
                Some(total_length as usize),
                self.inflate(channel_id, &data, o.route)?,
            ),
            DvcPdu::DataCompressed { channel_id, data } => {
                (channel_id, None, self.inflate(channel_id, &data, o.route)?)
            }
            _ => return Ok(()),
        };
        if let Some(t) = total {
            if block.len() > t {
                return Err("a first block longer than the message".to_string());
            }
            if block.len() == t {
                self.done.push((id, block));
            } else {
                self.partial.insert(id, (t, block));
            }
        } else if let Some((t, buf)) = self.partial.get_mut(&id) {
            buf.extend_from_slice(&block);
            if buf.len() > *t {
                return Err("blocks longer than the announced message".to_string());
            }
            if buf.len() == *t {
                let (_, buf) = self.partial.remove(&id).expect("partial");
                self.done.push((id, buf));
            }
        } else {
            self.done.push((id, block));
        }
        Ok(())
    }

    fn inflate(&mut self, id: u32, data: &[u8], route: Route) -> Result<Vec<u8>, String> {
        match route {
            Route::Tunnel(TUNNELTYPE_UDPFECL) => {
                return Err("a compressed PDU on the lossy tunnel".to_string());
            }
            Route::Static => self.compressed_static += 1,
            Route::Tunnel(_) => self.compressed_reliable += 1,
        }
        self.dec
            .entry(id)
            .or_insert_with(Rdp8Decompressor::new_lite)
            .decompress(data, LITE_MAX_SEGMENT_OUTPUT)
            .map_err(|e| format!("a compressed PDU the Lite decoder refuses: {e:?}"))
    }

    /// Forget the contexts of channels that are no longer open.
    fn prune(&mut self, m: &DvcManager) {
        self.dec.retain(|id, _| m.is_open(*id));
        self.partial.retain(|id, _| m.is_open(*id));
    }
}

/// A message of `len` octets: a run, a repeated phrase, noise, or noise followed by a copy of itself.
fn comp_payload(kind: usize, len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    match kind % 4 {
        0 => vec![0u8; len],
        1 => b"the quick brown fox "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect(),
        2 => (0..len).map(|_| rng.byte()).collect(),
        _ => {
            let half: Vec<u8> = (0..=len / 2).map(|_| rng.byte()).collect();
            half.iter().chain(half.iter()).copied().take(len).collect()
        }
    }
}

/// The sizes the send path is probed with: empty, 1, the single-PDU limit and one over it, and the
/// message limit.
const PROBE_FULL: [usize; 5] = [0, 1, 1590, 1591, 64 << 10];
/// The same without the message limit, for the corrupted runs: a 64 KiB message costs a debug build too much to repeat for every case.
const PROBE_MID: [usize; 4] = [0, 1, 1590, 1591];
const PROBE_LIGHT: [usize; 2] = [1, 1591];

/// Send messages of each size on the open channels by every send path, feed what comes out to the
/// mirror, and require the peer to read every message back.
fn comp_probe(
    m: &mut DvcManager,
    mirror: &mut Mirror,
    sizes: &[usize],
    salt: u64,
) -> Result<(), String> {
    for id in [3u32, 4] {
        if !m.is_open(id) {
            continue;
        }
        for (si, &len) in sizes.iter().enumerate() {
            let p = comp_payload(
                si + id as usize,
                len,
                salt ^ (si as u64) << 8 ^ u64::from(id),
            );
            mirror.done.clear();
            let sent = m.send_routed(id, &p);
            if let Ok(out) = &sent {
                for o in out {
                    mirror.feed(o)?;
                }
                if !p.is_empty() && mirror.done != [(id, p.clone())] {
                    return Err(format!(
                        "send_routed of {len} octets on channel {id} did not read back"
                    ));
                }
            }
            mirror.done.clear();
            if m.route_of(id) == Some(Route::Static) {
                if let Ok(v) = m.send(id, &p) {
                    for pdu in v {
                        mirror.feed(&rdpkit::dvc_manager::Outbound {
                            route: Route::Static,
                            pdu,
                        })?;
                    }
                    if !p.is_empty() && mirror.done != [(id, p.clone())] {
                        return Err(format!(
                            "send of {len} octets on channel {id} did not read back"
                        ));
                    }
                }
            }
            mirror.done.clear();
            let queued = m.queue_message(id, &p).is_ok();
            let mut guard = 0;
            while let Some(o) = m.next_outbound() {
                mirror.feed(&o)?;
                guard += 1;
                if guard > 10_000 {
                    return Err("the outbound queue did not drain".to_string());
                }
            }
            if queued && !p.is_empty() && mirror.done != [(id, p.clone())] {
                return Err(format!(
                    "queue_message of {len} octets on channel {id} did not read back"
                ));
            }
            if m.queued() != 0 {
                return Err("the outbound queue was not empty after draining".to_string());
            }
        }
    }
    Ok(())
}

fn comp_steps() -> Vec<Step> {
    let enc = |p: DvcPdu| p.encode().unwrap();
    let r = Route::Tunnel(TUNNELTYPE_UDPFECR);
    let l = Route::Tunnel(TUNNELTYPE_UDPFECL);
    let msg = |route: Route, id: u32, p: &[u8], out: &mut Vec<Step>| {
        for pdu in rdpkit::dvc::fragment(id, p, COMP_LIMITS.max_pdu).unwrap() {
            out.push(Step::Msg(route, enc(pdu)));
        }
    };
    let mut v = vec![
        Step::TunnelReady(TUNNELTYPE_UDPFECR),
        Step::TunnelReady(TUNNELTYPE_UDPFECL),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CapsRequest(CapsRequest::V3([
                936, 3276, 9362, 21845,
            ]))),
        ),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CreateRequest {
                channel_id: 3,
                priority: 0,
                name: b"testdvc".to_vec(),
            }),
        ),
        Step::Msg(
            Route::Static,
            enc(DvcPdu::CreateRequest {
                channel_id: 4,
                priority: 1,
                name: b"other".to_vec(),
            }),
        ),
    ];
    msg(Route::Static, 3, b"hello", &mut v);
    msg(Route::Static, 3, &comp_payload(1, 3200, 1), &mut v);
    msg(Route::Static, 4, &comp_payload(2, 2000, 2), &mut v);
    v.push(Step::Msg(
        Route::Static,
        enc(DvcPdu::SoftSyncRequest {
            flags: rdpkit::dvc::SOFT_SYNC_TCP_FLUSHED | rdpkit::dvc::SOFT_SYNC_CHANNEL_LIST_PRESENT,
            channel_lists: vec![
                SoftSyncChannelList {
                    tunnel_type: TUNNELTYPE_UDPFECR,
                    dvc_ids: vec![3],
                },
                SoftSyncChannelList {
                    tunnel_type: TUNNELTYPE_UDPFECL,
                    dvc_ids: vec![4],
                },
            ],
        }),
    ));
    msg(r, 3, &comp_payload(3, 4000, 3), &mut v);
    msg(l, 4, &comp_payload(2, 1591, 4), &mut v);
    msg(l, 4, &comp_payload(0, 1590, 5), &mut v);
    v.push(Step::Msg(
        Route::Static,
        enc(DvcPdu::Close { channel_id: 4 }),
    ));
    v.push(Step::Msg(r, enc(DvcPdu::Close { channel_id: 3 })));
    v
}

#[derive(Default)]
struct CompCover {
    compressed_static: usize,
    compressed_reliable: usize,
    plain_lossy: usize,
}

/// Replay `steps` against a manager that compresses what it sends, with step `at` replaced by
/// `bytes`; after each step probe the send paths and read back everything the manager emitted.
fn comp_run(steps: &[Step], at: usize, bytes: &[u8], cover: &mut CompCover) -> Option<String> {
    let log: EchoLog = Arc::new(Mutex::new(Vec::new()));
    let mut m = DvcManager::new(COMP_LIMITS);
    m.register(b"testdvc", Box::new(LoggedEcho(Arc::clone(&log))))
        .ok()?;
    m.register(b"other", Box::new(LoggedEcho(Arc::clone(&log))))
        .ok()?;
    let mut mirror = Mirror::default();
    // Full-size probes where both a context and a route are established.
    let full_at = [steps.len() - 9, steps.len() - 3];
    let mut result = None;
    'steps: for (i, s) in steps.iter().enumerate() {
        match s {
            Step::TunnelReady(t) => {
                let _ = m.tunnel_ready(*t);
            }
            Step::Msg(route, b) => {
                let input = if i == at { bytes } else { b };
                log.lock().expect("log").clear();
                mirror.done.clear();
                if let Ok(out) = m.handle_routed(*route, input) {
                    for o in &out {
                        if let Err(e) = mirror.feed(o) {
                            result = Some(format!("step {i}: {e}"));
                            break 'steps;
                        }
                    }
                    let want: Vec<_> = log
                        .lock()
                        .expect("log")
                        .iter()
                        .filter(|(_, d)| !d.is_empty())
                        .cloned()
                        .collect();
                    let got: Vec<_> = mirror
                        .done
                        .iter()
                        .filter(|(_, d)| !d.is_empty())
                        .cloned()
                        .collect();
                    if want != got {
                        result = Some(format!("step {i}: the echo did not read back"));
                        break 'steps;
                    }
                }
            }
        }
        mirror.prune(&m);
        let sizes: &[usize] = if full_at.contains(&i) {
            // The message limit only in the clean run (`at` is out of range there).
            if at == usize::MAX {
                &PROBE_FULL
            } else {
                &PROBE_MID
            }
        } else {
            &PROBE_LIGHT
        };
        if let Err(e) = comp_probe(&mut m, &mut mirror, sizes, i as u64) {
            result = Some(format!("step {i}: {e}"));
            break;
        }
    }
    cover.compressed_static += mirror.compressed_static;
    cover.compressed_reliable += mirror.compressed_reliable;
    cover.plain_lossy += mirror.plain_lossy;
    result
}

#[test]
fn sweep_dvc_manager_compressed_send() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("dvc_compress", 16 << 20);
    let steps = comp_steps();
    let mut cover = CompCover::default();
    // The clean transcript runs as a case, so its allocation (a 64 KiB message through every send
    // path) is held to the bound too.
    let mut clean = Some(String::new());
    sweep.case("clean", &[], || {
        clean = comp_run(&steps, usize::MAX, &[], &mut cover);
        None
    });
    assert_eq!(clean, None);
    assert!(
        cover.compressed_static > 0 && cover.compressed_reliable > 0 && cover.plain_lossy > 0,
        "the seed must compress on the static channel and the reliable tunnel and send plain on the \
         lossy one: {} {} {}",
        cover.compressed_static,
        cover.compressed_reliable,
        cover.plain_lossy
    );
    let msgs: Vec<Vec<u8>> = steps
        .iter()
        .map(|s| match s {
            Step::Msg(_, b) => b.clone(),
            Step::TunnelReady(_) => Vec::new(),
        })
        .collect();
    let only: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, Step::Msg(..)))
        .map(|(i, _)| i)
        .collect();
    per_message(
        &mut sweep,
        "flow",
        &msgs,
        Some(&only),
        k.part(5),
        |at, b| comp_run(&steps, at, b, &mut CompCover::default()),
    );
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// bulk::Rdp8LiteCompressor
// ---------------------------------------------------------------------------------------------

/// Compress `data` with `comp`, read it back with `dec`, and check the documented bound.
fn lite_roundtrip(
    comp: &mut Rdp8LiteCompressor,
    dec: &mut Rdp8Decompressor,
    data: &[u8],
) -> Option<String> {
    let seg = match comp.compress(data) {
        Ok(s) => s,
        Err(e) => return Some(format!("{} octets refused: {e:?}", data.len())),
    };
    if seg.len() > data.len() + 2 {
        return Some(format!("{} octets became {}", data.len(), seg.len()));
    }
    match dec.decompress(&seg, LITE_MAX_SEGMENT_OUTPUT) {
        Ok(back) if back == data => None,
        Ok(_) => Some(format!("{} octets read back different", data.len())),
        Err(e) => Some(format!(
            "{} octets: the Lite decoder refuses: {e:?}",
            data.len()
        )),
    }
}

#[test]
fn sweep_lite_compressor() {
    let mut sweep = Sweep::new("lite_compressor", 4 << 20);
    let mut sizes: Vec<usize> = (1..=300).collect();
    sizes.extend([
        511, 512, 513, 1023, 1024, 1025, 1589, 1590, 1591, 1592, 2047, 2048, 4095, 4096, 4097,
        5791, 5792, 5793, 8189, 8190, 8191, 8192,
    ]);
    // A fresh context per block, and one context chained over every block (its 8,192 octet history
    // wraps many times over).
    let mut chained = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
    for (n, &len) in sizes.iter().enumerate() {
        for kind in 0..4 {
            let data = comp_payload(kind, len, (len * 4 + kind) as u64);
            sweep.case(&format!("fresh {len} kind {kind}"), &data, || {
                lite_roundtrip(
                    &mut Rdp8LiteCompressor::new(),
                    &mut Rdp8Decompressor::new_lite(),
                    &data,
                )
            });
            sweep.case(&format!("chained {len} kind {kind}"), &data, || {
                lite_roundtrip(&mut chained.0, &mut chained.1, &data)
            });
        }
        // Refusals do not disturb the chained context.
        if n % 50 == 0 {
            sweep.case("refused", &[], || {
                let c = &mut chained.0;
                let before = c.history_len();
                let bad = [Vec::new(), vec![0u8; LITE_MAX_SEGMENT_OUTPUT + 1]];
                for b in &bad {
                    if c.compress(b).is_ok() {
                        return Some(format!("{} octets accepted", b.len()));
                    }
                }
                (c.history_len() != before).then(|| "a refusal changed the history".to_string())
            });
        }
    }
    // A second block that repeats the first one at a distance of exactly 8,192 octets (the largest a
    // Lite match may reach) and at 1, 2, 3 and 100 octets more (which it may not).
    for extra in [0usize, 1, 2, 3, 100] {
        let first = comp_payload(2, LITE_MAX_SEGMENT_OUTPUT, 0xFEED + extra as u64);
        let mut second = comp_payload(2, extra, 0xBEEF);
        second.extend_from_slice(&first[..LITE_MAX_SEGMENT_OUTPUT - extra]);
        sweep.case(&format!("far repeat +{extra}"), &second, || {
            let mut c = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
            lite_roundtrip(&mut c.0, &mut c.1, &first)
                .or_else(|| lite_roundtrip(&mut c.0, &mut c.1, &second))
        });
    }
    // Chained over blocks of random sizes, the history wrapping.
    let mut rng = Rng::new(0x117E);
    let mut c = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
    for i in 0..400 {
        let len = 1 + rng.below(LITE_MAX_SEGMENT_OUTPUT);
        let data = comp_payload(i, len, rng.next());
        sweep.case("random chain", &data, || {
            lite_roundtrip(&mut c.0, &mut c.1, &data)
        });
    }
    sweep.finish();
}

// ---------------------------------------------------------------------------------------------
// CredSSP server (NTLM, SPNEGO, Kerberos with ServiceKeyAcceptor) and EncTicketPart
// ---------------------------------------------------------------------------------------------

fn pubkey() -> Vec<u8> {
    (0..70u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
        .collect()
}

fn alice() -> Credentials {
    Credentials::new("DOM", "alice", "hunter2-DISTINCT")
}

struct Accounts(Vec<Credentials>);

impl CredentialLookup for Accounts {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        self.0
            .iter()
            .find(|c| c.user() == user && c.domain() == domain)
            .map(ntowf_v2)
    }
}

fn client_cfg(version: u32, creds: Credentials) -> CredSspConfig {
    CredSspConfig {
        version,
        credentials: creds,
        workstation: "WS".into(),
        ntlm_version: None,
        server_public_key: pubkey(),
        client_nonce: [0x5a; 32],
        auth_inputs: AuthInputs {
            client_challenge: [0xaa; 8],
            random_session_key: [0xbb; 16],
            current_time: 0x01d0_0000_0000_0000,
            flags: None,
            with_mic: false,
        },
    }
}

fn ntlm_server(timestamp: Option<u64>) -> CredSspServer {
    CredSspServer::new(CredSspServerConfig {
        version: 6,
        public_key: pubkey(),
        ntlm: Some(NtlmServerConfig {
            lookup: Box::new(Accounts(vec![alice()])),
            server_challenge: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            timestamp,
            nb_computer_name: "SRV".into(),
            nb_domain_name: "DOM".into(),
            version: None,
            require_128bit: true,
        }),
        kerberos: None,
    })
    .unwrap()
}

/// Run the exchange, optionally replacing client message `mutate.0` with `mutate.1`; record the
/// client's messages. Nothing here unwraps after the substitution.
fn drive(
    mut client: CredSsp,
    mut server: CredSspServer,
    mutate: Option<(usize, &[u8])>,
    rec: &mut Vec<Vec<u8>>,
) -> bool {
    let Ok(mut msg) = client.start() else {
        return false;
    };
    let mut i = 0;
    loop {
        rec.push(msg.clone());
        let sent = match mutate {
            Some((at, m)) if at == i => m.to_vec(),
            _ => msg,
        };
        i += 1;
        match server.receive(&sent) {
            Ok(Some(reply)) => match client.receive(&reply) {
                Ok(m) => msg = m,
                Err(_) => return false,
            },
            Ok(None) => {
                let _ = server.credentials();
                let _ = server.identity();
                let _ = format!("{server:?}");
                return server.is_complete();
            }
            Err(_) => {
                let _ = server.error_response();
                return false;
            }
        }
    }
}

#[test]
fn sweep_credssp_server_ntlm() {
    let k = Knobs::from_env().part(25);
    let mut sweep = Sweep::new("credssp_server (NTLM)", 16 << 20);
    for (spnego, ts) in [(false, None), (true, Some(0x01d0_1234_5678_9abcu64))] {
        let mk = move || {
            (
                CredSsp::new(client_cfg(6, alice()))
                    .unwrap()
                    .with_ntlm_policy(NtlmPolicy::strict())
                    .with_spnego(spnego),
                ntlm_server(ts),
            )
        };
        let mut rec = Vec::new();
        let (c, s) = mk();
        assert!(
            drive(c, s, None, &mut rec),
            "pristine NTLM exchange (spnego {spnego})"
        );
        assert!(rec.len() >= 3);
        let name = if spnego { "spnego" } else { "bare" };
        per_message(&mut sweep, name, &rec, None, k, |at, bytes| {
            let (c, s) = mk();
            drive(c, s, Some((at, bytes)), &mut Vec::new());
            None
        });
    }
    sweep.finish();
}

// ---- Kerberos ----

const CUSEC: u32 = 31_337;

fn ktime() -> KerberosTime {
    KerberosTime::from_unix(1_780_315_200).unwrap()
}

fn at_time(offset: i64) -> KerberosTime {
    KerberosTime::from_unix(ktime().unix() + offset).unwrap()
}

fn key_of(etype: i32, seed: u8) -> EncryptionKey {
    let len = EncType::from_code(etype).unwrap().key_len();
    EncryptionKey::new(
        etype,
        (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i).unwrap() * 7))
            .collect(),
    )
}

fn conf_for(etype: i32, seed: u8) -> Vec<u8> {
    let len = EncType::from_code(etype).unwrap().confounder_len();
    (0..len).map(|i| seed ^ u8::try_from(i).unwrap()).collect()
}

fn service_name() -> PrincipalName {
    PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"])
}

/// A ticket part with every optional field present, so that every branch of the decoder has a seed.
fn full_part(session: &EncryptionKey) -> EncTicketPart {
    EncTicketPart {
        flags: tkt_flag::FORWARDABLE
            | tkt_flag::RENEWABLE
            | tkt_flag::INITIAL
            | tkt_flag::TRANSITED_POLICY_CHECKED,
        key: session.clone(),
        crealm: "EXAMPLE.COM".into(),
        cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
        transited: TransitedEncoding {
            tr_type: 1,
            contents: b"A.B,C.D".to_vec(),
        },
        authtime: at_time(-3600),
        starttime: Some(at_time(-3500)),
        endtime: at_time(36_000),
        renew_till: Some(at_time(86_400)),
        caddr: Some(vec![
            HostAddress {
                addr_type: 2,
                address: vec![10, 0, 0, 1],
            },
            HostAddress {
                addr_type: 24,
                address: vec![0x20; 16],
            },
        ]),
        authorization_data: Some(vec![AuthorizationDatum {
            ad_type: rdpkit::kerberos::AD_IF_RELEVANT,
            ad_data: vec![0x30, 0x06, 0x30, 0x04, 0xa0, 0x02, 0x02, 0x01, 0x01],
        }]),
    }
}

struct Krb {
    etype: i32,
    service_key: EncryptionKey,
    session: EncryptionKey,
    ticket: Ticket,
}

impl Krb {
    fn new(etype: i32) -> Self {
        let service_key = key_of(etype, 90);
        let session = key_of(etype, 100);
        let mut k = Self {
            etype,
            service_key,
            ticket: Ticket {
                realm: "EXAMPLE.COM".into(),
                sname: service_name(),
                enc_part: EncryptedData {
                    etype,
                    kvno: Some(3),
                    cipher: Vec::new(),
                },
            },
            session,
        };
        let plain = full_part(&k.session).encode().unwrap();
        k.seal(&plain);
        k
    }

    /// Put `plain` under the service key as the ticket's `enc-part`.
    fn seal(&mut self, plain: &[u8]) {
        self.ticket.enc_part.cipher = self
            .service_key
            .encrypt(key_usage::TICKET, &conf_for(self.etype, 7), plain)
            .unwrap();
    }

    fn client(&self) -> CredSsp {
        let ctime = ktime();
        let ap_req = build_ap_req(
            &ApReqParams {
                ticket: &self.ticket,
                session_key: &self.session,
                crealm: "EXAMPLE.COM",
                cname: &PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
                ctime,
                cusec: CUSEC,
                subkey: None,
                seq_number: 0x0102_0304,
                gss_flags: gss_flag::MUTUAL
                    | gss_flag::REPLAY
                    | gss_flag::SEQUENCE
                    | gss_flag::CONF
                    | gss_flag::INTEG,
                channel_bindings: [0; 16],
                mutual_required: true,
            },
            &conf_for(self.etype, 11),
        )
        .unwrap();
        CredSsp::new(client_cfg(6, alice()))
            .unwrap()
            .with_kerberos(KerberosConfig {
                ap_req,
                session_key: self.session.clone(),
                subkey: None,
                ctime,
                cusec: CUSEC,
                seq_number: 0x0102_0304,
                oid: KerberosOid::Microsoft,
                confounders: [[0x11; 16], [0x22; 16]],
            })
    }

    fn server(&self) -> CredSspServer {
        let acceptor = ServiceKeyAcceptor::new(ktime(), 300)
            .without_startup_hold()
            .with_key(Some(3), self.service_key.clone())
            .with_service("EXAMPLE.COM", service_name());
        CredSspServer::new(CredSspServerConfig {
            version: 6,
            public_key: pubkey(),
            ntlm: None,
            kerberos: Some(KerberosServerConfig {
                acceptor: Box::new(acceptor),
                now: ktime(),
                max_skew_secs: 300,
                subkey: None,
                seq_number: 0x0a0b_0c0d,
                ap_rep_confounder: [0x33; 16],
                wrap_confounder: [0x44; 16],
                wrap_style: WrapStyle::default(),
            }),
        })
        .unwrap()
    }
}

#[test]
fn sweep_credssp_server_kerberos() {
    let k = Knobs::from_env().part(25);
    let mut sweep = Sweep::new("credssp_server (Kerberos, ServiceKeyAcceptor)", 16 << 20);
    for etype in [ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC] {
        let krb = Krb::new(etype);
        let mut rec = Vec::new();
        assert!(
            drive(krb.client(), krb.server(), None, &mut rec),
            "pristine Kerberos exchange (etype {etype})"
        );
        assert!(rec.len() >= 3);
        per_message(
            &mut sweep,
            &format!("etype{etype}"),
            &rec,
            None,
            k,
            |at, bytes| {
                drive(
                    krb.client(),
                    krb.server(),
                    Some((at, bytes)),
                    &mut Vec::new(),
                );
                None
            },
        );
        // The ticket's plaintext corrupted, sealed under the service key, and offered inside a
        // well-formed AP-REQ: the acceptor sees arbitrary `EncTicketPart` octets.
        let plain = full_part(&krb.session).encode().unwrap();
        let kk = k.part(40);
        corpus(&plain, 5 + etype as u64, kk, &mut |b| {
            sweep.case("sealed EncTicketPart", b, || {
                let mut k2 = Krb::new(etype);
                k2.seal(b);
                drive(k2.client(), k2.server(), None, &mut Vec::new());
                None
            });
        });
    }
    sweep.finish();
}

#[test]
fn sweep_enc_ticket_part() {
    let k = Knobs::from_env();
    let mut sweep = Sweep::new("kerberos EncTicketPart", ALLOC_LIMIT);
    for etype in [ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC] {
        let krb = Krb::new(etype);
        let mut seeds = vec![full_part(&krb.session).encode().unwrap()];
        let mut minimal = full_part(&krb.session);
        minimal.starttime = None;
        minimal.renew_till = None;
        minimal.caddr = None;
        minimal.authorization_data = None;
        minimal.transited.contents.clear();
        seeds.push(minimal.encode().unwrap());
        for (i, seed) in seeds.iter().enumerate() {
            assert!(EncTicketPart::decode(seed).is_ok(), "seed {i}");
            let name = format!("etype{etype}.decode[{i}]");
            let one = |sweep: &mut Sweep, b: &[u8]| {
                sweep.case(&name, b, || {
                    if let Ok(p) = EncTicketPart::decode(b) {
                        let _ = p.encode();
                        let _ = p.check_validity(ktime(), 300);
                        let _ = p.check_validity(at_time(200_000_000_000), 0);
                        let _ = format!("{p:?}");
                    }
                    None
                });
            };
            one(&mut sweep, seed);
            corpus(seed, 31 + i as u64, k, &mut |b| one(&mut sweep, b));
        }
        // `open` over a corrupted ciphertext: the integrity check must refuse it, never panic.
        let cipher = krb.ticket.enc_part.cipher.clone();
        corpus(&cipher, 71, k.part(10), &mut |b| {
            sweep.case("open", b, || {
                let mut t = krb.ticket.clone();
                t.enc_part.cipher = b.to_vec();
                let _ = EncTicketPart::open(&t, &krb.service_key);
                None
            });
        });
    }
    sweep.finish();
}
