//! Robustness sweep, part 6: the server's multitransport, connect-time auto-detect, heartbeat and
//! bulk-compression output of the last round, and the client's readers of compressed output.
//!
//! The method of part 5 (`tests/robustness_5.rs`, harness copied): replay a valid transcript and
//! corrupt ONE message of it at a time, so every state the transcript reaches is hit by hostile
//! bytes. For each message the corpus is every truncation (strided above `RDPKIT_R6_PREFIX` octets),
//! single-bit flips (all, or `RDPKIT_R6_FLIPS` evenly spaced), forged length fields (`u16`/`u32`, both
//! byte orders, 0/1/max/max-1) at up to `RDPKIT_R6_FORGE` positions, trailing junk, and
//! `RDPKIT_R6_NOISE` xorshift cases. A case fails when it panics, takes a second or more, holds more
//! than the sweep's memory bound at once (the counting allocator of `testsupport/alloc_counter`), or
//! breaks a limit the module documents (checked inside the case). A watchdog aborts the process,
//! naming the case, on a 30 s hang or a 1 GiB request. See `docs/notes/robustness-6.md` for the
//! targets, the knobs and the bounds.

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
    clippy::format_collect,
    clippy::unnecessary_wraps,
    clippy::struct_field_names,
    clippy::explicit_iter_loop,
    clippy::cast_lossless,
    clippy::match_same_arms,
    clippy::used_underscore_binding,
    clippy::unreadable_literal,
    clippy::needless_borrows_for_generic_args,
    clippy::ptr_arg,
    clippy::unused_self,
    dead_code,
    clippy::single_match,
    clippy::single_match_else,
    clippy::len_zero,
    clippy::useless_vec
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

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
/// `RDPKIT_R6_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R6_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R6_PREFIX", 500) * s,
            flips: env_num("RDPKIT_R6_FLIPS", 400) * s,
            forge: env_num("RDPKIT_R6_FORGE", 24) * s,
            noise: env_num("RDPKIT_R6_NOISE", 100) * s,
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
                            "ROBUSTNESS-6 ABORT: {} {} on input {}",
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
            "robustness-6 findings in {}:\n{bad}",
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
// Helpers shared by the sweeps of this file
// ---------------------------------------------------------------------------------------------

fn hx(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).expect("hex")).expect("nibble"))
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn pattern(mul: usize, add: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * mul + add) & 0xFF) as u8).collect()
}

fn arr32(v: Vec<u8>) -> [u8; 32] {
    v.try_into().expect("32 octets")
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A scenario drives a target and a well-behaved peer; every message the peer sends to the target
/// passes through `Hook::msg`. A pristine run records them; a corrupted run replaces message `n`.
struct Hook<'a> {
    target: Option<(usize, &'a [u8])>,
    n: usize,
    rec: Vec<Vec<u8>>,
}

impl<'a> Hook<'a> {
    fn pristine() -> Self {
        Self {
            target: None,
            n: 0,
            rec: Vec::new(),
        }
    }

    fn replacing(index: usize, bytes: &'a [u8]) -> Self {
        Self {
            target: Some((index, bytes)),
            n: 0,
            rec: Vec::new(),
        }
    }

    fn is_pristine(&self) -> bool {
        self.target.is_none()
    }

    /// The octets the target receives in place of `m`.
    fn msg(&mut self, m: &[u8]) -> Vec<u8> {
        let i = self.n;
        self.n += 1;
        match self.target {
            None => {
                self.rec.push(m.to_vec());
                m.to_vec()
            }
            Some((t, b)) if t == i => b.to_vec(),
            Some(_) => m.to_vec(),
        }
    }
}

/// Record a scenario once, then corrupt each recorded message in turn at `pct` percent of the knobs.
/// `run` returns `Some(text)` for a documented limit it saw broken.
fn scenario_sweep(
    name: &'static str,
    limit: usize,
    pct: usize,
    only: Option<&[usize]>,
    mut run: impl FnMut(&mut Hook<'_>) -> Option<String>,
) {
    let mut h = Hook::pristine();
    let v = run(&mut h);
    assert!(v.is_none(), "{name}: pristine run broke a limit: {v:?}");
    let msgs = std::mem::take(&mut h.rec);
    assert!(!msgs.is_empty(), "{name}: the scenario sent nothing");
    println!("[{name}] {} messages recorded", msgs.len());
    sweep_transcript(name, limit, pct, &msgs, only, |i, b| {
        let mut h = Hook::replacing(i, b);
        run(&mut h)
    });
}

/// Run one sweep over a transcript: every message corrupted in turn, at `pct` percent of the knobs.
fn sweep_transcript(
    name: &'static str,
    limit: usize,
    pct: usize,
    msgs: &[Vec<u8>],
    only: Option<&[usize]>,
    run: impl FnMut(usize, &[u8]) -> Option<String>,
) {
    let k = Knobs::from_env().part(pct);
    let mut s = Sweep::new(name, limit);
    per_message(&mut s, "msg", msgs, only, k, run);
    s.finish();
}

/// A sweep over plain inputs (no transcript): the corpus of each seed.
fn sweep_seeds(
    name: &'static str,
    limit: usize,
    pct: usize,
    seeds: &[Vec<u8>],
    mut run: impl FnMut(usize, &[u8]) -> Option<String>,
) {
    let k = Knobs::from_env().part(pct);
    let mut s = Sweep::new(name, limit);
    for (i, seed) in seeds.iter().enumerate() {
        let label = format!("seed[{i}]");
        s.case(&label, seed, || run(i, seed));
        let salt = (i as u64 + 7).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        corpus(seed, salt, k, &mut |b| {
            s.case(&label, b, || run(i, b));
        });
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Helpers shared by the sweeps of this file
// ---------------------------------------------------------------------------------------------

use rdpkit::bulk::Rdp6BitOrder;
use rdpkit::caps::CapabilitySet as Cap;
use rdpkit::fastpath::UpdateCode;
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::redirect::{
    InitiateMultitransportResponse, MultitransportResult, NetCharForm, RequestedProtocol,
    SOFTSYNC_TCP_TO_UDP, SecurityCookie, TRANSPORTTYPE_UDPFECL, TRANSPORTTYPE_UDPFECR,
};
use rdpkit::server_session::{MeasureKind, PROTOCOL_SSL, ServerConfig, ServerSession, ServerState};
use rdpkit::session::{
    Config, Event as CliEvent, McsPdu, Session, State, client_info, default_capabilities,
};
use rdpkit::tunnel::{
    AutoDetectStores, MultitransportRequestData, TunnelClient, TunnelKind, TunnelPdu, TunnelServer,
    TunnelServerEvent,
};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn text_of(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog; "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn noise_of(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|_| r.byte()).collect()
}

fn initial_dump() -> Vec<u8> {
    hx("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
}

fn ss_client_config(requested: Option<u32>, message_channel: bool) -> Config {
    let mut initial = ConnectInitial::decode(&initial_dump()).expect("initial");
    if message_channel {
        let mut req = ConferenceCreateRequest::decode(&initial.user_data).expect("gcc");
        req.blocks.push(ClientBlock::MessageChannel);
        initial.user_data = req.encode().expect("gcc encode");
    }
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req: requested.map(|r| NegReq {
                flags: 0,
                requested_protocols: r,
            }),
            correlation_id: None,
        },
        connect_initial: initial,
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

fn ss_rx_octets(server: &ServerSession) -> usize {
    let d = format!("{server:?}");
    d.split("rx_octets: ")
        .nth(1)
        .and_then(|r| r.split([',', ' ']).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn caps_with_chunk(chunk: Option<u32>, flags: u32) -> Vec<Cap> {
    let mut caps = default_capabilities(1024, 768);
    for c in &mut caps {
        if let Cap::VirtualChannel(v) = c {
            v.flags = flags;
            v.vc_chunk_size = chunk;
        }
    }
    caps
}

const ALL_T: u32 = TRANSPORTTYPE_UDPFECR | TRANSPORTTYPE_UDPFECL | SOFTSYNC_TCP_TO_UDP;

const COOKIE_A: [u8; 16] = [
    0xC3, 0x5A, 0x91, 0x0F, 0x72, 0xE8, 0x24, 0xB6, 0x4D, 0x1E, 0x88, 0xA7, 0x03, 0xF9, 0x6B, 0xD2,
];
const COOKIE_B: [u8; 16] = [
    0x08, 0x19, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x80, 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7,
];

/// What a connection turns on.
#[derive(Clone, Copy)]
struct Opt {
    /// The Client Info compression type (0 to 3), `None` for no compression.
    compression: Option<u8>,
    /// Hold the licensing exchange for the connect-time auto-detect phase.
    hold: bool,
    /// Multitransport on both ends.
    mt: bool,
    /// Feed the server in pieces of this many octets (0 for whole packets).
    cut: usize,
    /// Server packets through the hook too.
    both: bool,
}

const PLAIN: Opt = Opt {
    compression: None,
    hold: false,
    mt: false,
    cut: 0,
    both: false,
};

/// The connection pair of the sweeps: `ServerSession` against the client `Session`, TLS stub,
/// message channel on.
struct Rig {
    client: Session,
    server: ServerSession,
    opt: Opt,
    fed: usize,
    server_events: usize,
    client_events: usize,
    battery: Option<Rng>,
    calls: usize,
}

impl Rig {
    fn new(opt: Opt) -> Self {
        let mut config = ss_client_config(Some(PROTOCOL_SSL), true);
        let mut req =
            ConferenceCreateRequest::decode(&config.connect_initial.user_data).expect("gcc");
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                c.optional.early_capability_flags = Some(1);
            }
        }
        config.connect_initial.user_data = req.encode().expect("gcc encode");
        config.capabilities = caps_with_chunk(Some(4000), u32::from(opt.compression.is_some()));
        let mut client = Session::new(config).expect("client");
        let mut info = client_info("DOM", "alice", Password::new("hunter2-DISTINCT"));
        if let Some(t) = opt.compression {
            info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
        }
        client.set_client_info(info).expect("info");
        client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        client.set_autodetect_answers(true);
        if opt.mt {
            client.set_multitransport_request(ALL_T).expect("mt");
        }
        let mut server = ServerSession::new(ServerConfig {
            message_channel: true,
            multitransport: opt.mt.then_some(ALL_T),
            capabilities: caps_with_chunk(
                Some(4000),
                if opt.compression.is_some() { 2 } else { 0 },
            ),
            ..ServerConfig::default()
        })
        .expect("server");
        server.set_compression(opt.compression.is_some());
        server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        if opt.hold {
            server.hold_for_connect_time_autodetect(true).expect("hold");
        }
        Self {
            client,
            server,
            opt,
            fed: 0,
            server_events: 0,
            client_events: 0,
            battery: None,
            calls: 0,
        }
    }

    fn tick(&mut self, t: u64) {
        self.client.set_time_ms(t);
        self.server.set_time_ms(t);
    }

    fn feed_server(&mut self, m: &[u8]) {
        self.fed += m.len();
        if self.opt.cut == 0 {
            let _ = self.server.feed(m);
        } else {
            for c in m.chunks(self.opt.cut) {
                let _ = self.server.feed(c);
            }
        }
        self.poke();
    }

    fn poke(&mut self) {
        // The calls queue packets the peer answers, which poke again: cap the feedback.
        if self.calls >= 400 {
            return;
        }
        if let Some(mut rng) = self.battery.take() {
            for _ in 0..2 {
                self.calls += battery(&mut self.server, &mut rng);
            }
            self.battery = Some(rng);
        }
    }

    /// Octets both ways until quiet; the client's packets always pass through the hook, the
    /// server's too when `both`. The security upgrade is taken as done when both ends wait for it.
    /// A client that is told of a multitransport request answers it (the reliable one `S_OK`, the
    /// other `E_ABORT`).
    fn run(&mut self, hook: &mut Hook<'_>) {
        for _ in 0..400 {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                let m = hook.msg(&p);
                self.feed_server(&m);
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                if self.opt.both {
                    let m = hook.msg(&p);
                    let _ = self.client.feed(&m);
                } else {
                    let _ = self.client.feed(&p);
                }
                self.poke();
            }
            while let Some(e) = self.client.poll_event() {
                self.client_events += 1;
                if let CliEvent::Multitransport(req) = e {
                    let result = if req.requested_protocol == RequestedProtocol::UdpFecReliable {
                        MultitransportResult::Ok
                    } else {
                        MultitransportResult::Abort
                    };
                    let _ =
                        self.client
                            .send_multitransport_response(&InitiateMultitransportResponse {
                                request_id: req.request_id,
                                result,
                            });
                    moved = true;
                }
            }
            while self.server.poll_event().is_some() {
                self.server_events += 1;
            }
            if moved {
                continue;
            }
            if self.client.state() == State::AwaitSecurityUpgrade
                && self.server.state() == ServerState::AwaitSecurityUpgrade
            {
                let _ = self.client.security_upgrade_done();
                let _ = self.server.security_upgrade_done();
                continue;
            }
            break;
        }
    }

    /// The tunnels of the outstanding requests, each with a client end: create request, response,
    /// data, a bandwidth measurement, a network characteristics result. The client's datagrams
    /// pass through the hook.
    fn tunnels(&mut self, hook: &mut Hook<'_>, now: &mut u64) {
        let reqs = self.server.multitransport_requests();
        for req in &reqs {
            let kind = req.tunnel_kind();
            let mut srv = TunnelServer::new(kind, &reqs);
            let Ok((mut cli, create)) =
                TunnelClient::new(kind, req.request_id, req.security_cookie)
            else {
                continue;
            };
            let m = hook.msg(&create);
            let Ok(out) = srv.handle(&m) else {
                continue;
            };
            for rep in &out.replies {
                let _ = cli.handle(*now, rep);
            }
            for ev in &out.events {
                if let TunnelServerEvent::Opened { request_id, .. } = ev {
                    let _ = self.server.multitransport_tunnel_opened(*request_id);
                }
            }
            if let Ok(start) = srv.bandwidth_start() {
                let _ = cli.handle(*now, &start);
                for sz in [0usize, 100, 1200] {
                    if let Ok(d) = srv.encode_data(&vec![0x5A; sz]) {
                        let _ = cli.handle(*now, &d);
                    }
                }
                *now += 30;
                if let Ok(stop) = srv.bandwidth_stop() {
                    if let Ok(o) = cli.handle(*now, &stop) {
                        for rep in o.replies {
                            let m = hook.msg(&rep);
                            let _ = srv.handle(&m);
                        }
                    }
                }
            }
            if let Ok(nc) = srv.network_characteristics_result(NetCharForm::All {
                base_rtt: 20,
                bandwidth: 4000,
                average_rtt: 30,
            }) {
                let _ = cli.handle(*now, &nc);
            }
            if let Ok(d) = cli.encode_data(&[1, 2, 3, 4]) {
                let m = hook.msg(&d);
                let _ = srv.handle(&m);
            }
            let _ = format!("{srv:?} {cli:?}");
        }
    }
}

/// Every connection-level helper of the round, called with arbitrary arguments in whatever state
/// the server is in. Returns the number of calls made (for the bounds).
fn battery(s: &mut ServerSession, rng: &mut Rng) -> usize {
    let id = (rng.next() % 6) as u32;
    let proto = if rng.below(2) == 0 {
        RequestedProtocol::UdpFecReliable
    } else {
        RequestedProtocol::UdpFecLossy
    };
    let kind = if rng.below(2) == 0 {
        MeasureKind::ConnectTime
    } else {
        MeasureKind::Continuous
    };
    let cookie = SecurityCookie([rng.byte(); 16]);
    match rng.below(15) {
        0 => {
            let _ = s.hold_for_connect_time_autodetect(rng.below(2) == 0);
        }
        1 => {
            let _ = s.finish_connect_time_autodetect();
        }
        2 | 3 => {
            let _ = s.send_multitransport_request(id, proto, cookie);
        }
        4 => {
            let _ = s.multitransport_tunnel_opened(id);
        }
        5 => {
            let _ = s.send_heartbeat(rng.byte(), rng.byte(), rng.byte());
        }
        6 => {
            let _ = s.autodetect_rtt(kind);
        }
        7 => {
            let _ = s.autodetect_bandwidth_start(kind);
        }
        8 => {
            let n = [0usize, 1, 100, 16_371, 16_372, 70_000][rng.below(6)];
            let _ = s.autodetect_bandwidth_payload(vec![rng.byte(); n]);
        }
        9 => {
            let n = [0usize, 1, 100, 16_371, 16_372][rng.below(5)];
            let _ = s.autodetect_bandwidth_stop(vec![rng.byte(); n]);
        }
        10 => {
            let _ = s.autodetect_send_result();
        }
        11 => {
            let _ = s.multitransport_requests();
            let _ = s.network_characteristics();
            let _ = s.multitransport_softsync();
            let _ = s.compression_type();
        }
        12 => {
            let t = rng.next() % 5000;
            s.set_time_ms(t);
        }
        13 => {
            let n = rng.below(40);
            let _ = s.send_message_channel(rng.next() as u16, &vec![rng.byte(); n]);
        }
        _ => {
            let _ = s.send_slow_path_update(&text_of(rng.below(300)));
            let _ = s.send_fast_path_update(UpdateCode::Palette, &text_of(rng.below(300)));
        }
    }
    1
}

/// The limits every rig run keeps.
fn rig_limits(r: &Rig) -> Option<String> {
    let rx = ss_rx_octets(&r.server);
    if rx > 70_000 {
        return Some(format!("{rx} octets buffered by the server"));
    }
    if r.server_events > r.fed + r.calls + 64 {
        return Some(format!(
            "{} server events from {} octets and {} calls",
            r.server_events, r.fed, r.calls
        ));
    }
    if r.server.multitransport_requests().len() > 2 {
        return Some("more than two multitransport requests outstanding".to_string());
    }
    let dbg = format!("{:?}", r.server);
    if dbg.contains("195, 90, 145") || dbg.contains("8, 25, 42, 59") {
        return Some("a security cookie in the Debug output of the server".to_string());
    }
    None
}

// ---------------------------------------------------------------------------------------------
// The connect-time hold, multitransport initiation and heartbeat, over a whole connection
// ---------------------------------------------------------------------------------------------

fn mt_run(hook: &mut Hook<'_>, opt: Opt) -> Option<String> {
    let mut r = Rig::new(opt);
    r.run(hook);
    if hook.is_pristine() {
        let want = if opt.hold {
            ServerState::ConnectTimeAutoDetect
        } else {
            ServerState::Active
        };
        assert_eq!(r.server.state(), want, "pristine run, first stop");
    }
    let mut t = 1000u64;
    r.tick(t);
    if opt.hold {
        let k = MeasureKind::ConnectTime;
        let _ = r.server.autodetect_rtt(k);
        let _ = r.server.autodetect_bandwidth_start(k);
        let _ = r.server.autodetect_bandwidth_payload(pattern(3, 1, 700));
        let _ = r.server.autodetect_bandwidth_payload(pattern(5, 2, 300));
        t += 50;
        r.tick(t);
        let _ = r.server.autodetect_bandwidth_stop(pattern(7, 3, 60));
        let _ = r.server.send_multitransport_request(
            11,
            RequestedProtocol::UdpFecReliable,
            SecurityCookie(COOKIE_A),
        );
        let _ = r.server.send_multitransport_request(
            12,
            RequestedProtocol::UdpFecLossy,
            SecurityCookie(COOKIE_B),
        );
        // Refused in the hold, and more requests of every kind while it lasts.
        let _ = r.server.send_heartbeat(5, 3, 2);
        let _ = r.server.autodetect_rtt(MeasureKind::Continuous);
        let _ = r.server.autodetect_rtt(k);
        r.run(hook);
        let _ = r.server.autodetect_send_result();
        let _ = r.server.hold_for_connect_time_autodetect(false);
        r.run(hook);
        let _ = r.server.finish_connect_time_autodetect();
        let _ = r.server.finish_connect_time_autodetect();
        r.run(hook);
    } else if opt.mt {
        let _ = r.server.send_multitransport_request(
            11,
            RequestedProtocol::UdpFecReliable,
            SecurityCookie(COOKIE_A),
        );
        let _ = r.server.send_multitransport_request(
            12,
            RequestedProtocol::UdpFecLossy,
            SecurityCookie(COOKIE_B),
        );
        r.run(hook);
    }
    if hook.is_pristine() {
        assert_eq!(
            r.server.state(),
            ServerState::Active,
            "pristine run, Active"
        );
        assert_eq!(r.client.state(), State::Active);
    }
    // Active: heartbeat, continuous auto-detect, a third multitransport request that must be refused.
    let _ = r.server.send_heartbeat(5, 3, 2);
    let _ = r.server.send_heartbeat(0, 0, 0);
    let _ = r.server.send_heartbeat(255, 255, 255);
    t += 100;
    r.tick(t);
    let k = MeasureKind::Continuous;
    let _ = r.server.autodetect_rtt(k);
    r.run(hook);
    t += 40;
    r.tick(t);
    let _ = r.server.autodetect_bandwidth_start(k);
    let _ = r.server.autodetect_bandwidth_stop(Vec::new());
    r.run(hook);
    let _ = r.server.autodetect_send_result();
    let _ = r.server.send_multitransport_request(
        13,
        RequestedProtocol::UdpFecLossy,
        SecurityCookie(COOKIE_A),
    );
    r.run(hook);
    let mut now = t;
    r.tunnels(hook, &mut now);
    r.run(hook);
    let _ = r.server.send_slow_path_update(&text_of(500));
    let _ = r.server.disconnect_with_error(rdpkit::update::ErrorInfo(1));
    r.run(hook);
    let _ = r.client.disconnect();
    r.run(hook);
    rig_limits(&r)
}

const MT_HOLD: Opt = Opt {
    compression: None,
    hold: true,
    mt: true,
    cut: 0,
    both: false,
};

#[test]
fn sweep_connect_time_hold_client_packets() {
    scenario_sweep(
        "connect-time-hold/client-packets",
        64 << 20,
        30,
        None,
        |h| mt_run(h, MT_HOLD),
    );
}

#[test]
fn sweep_connect_time_hold_both_directions() {
    let opt = Opt {
        both: true,
        ..MT_HOLD
    };
    scenario_sweep("connect-time-hold/both-ways", 64 << 20, 15, None, |h| {
        mt_run(h, opt)
    });
}

#[test]
fn sweep_multitransport_and_heartbeat_active_both_directions() {
    let opt = Opt {
        hold: false,
        both: true,
        ..MT_HOLD
    };
    scenario_sweep("multitransport/active-both-ways", 64 << 20, 20, None, |h| {
        mt_run(h, opt)
    });
}

#[test]
fn sweep_multitransport_compressed_split_stream() {
    let opt = Opt {
        compression: Some(3),
        cut: 5,
        both: true,
        ..MT_HOLD
    };
    scenario_sweep("multitransport/compressed-split", 64 << 20, 8, None, |h| {
        mt_run(h, opt)
    });
}

// ---------------------------------------------------------------------------------------------
// The helpers called at every stage of the connection, with arbitrary arguments
// ---------------------------------------------------------------------------------------------

#[test]
fn sweep_server_helpers_at_every_stage() {
    install();
    let seeds = env_num("RDPKIT_R6_SEEDS", 600) * env_num("RDPKIT_R6_SCALE", 1);
    let mut s = Sweep::new("server-helpers/stages", 64 << 20);
    for seed in 0..seeds {
        let opt = Opt {
            hold: seed % 3 != 0,
            mt: seed % 5 != 0,
            compression: [None, Some(3), Some(0)][seed % 3],
            cut: [0, 0, 7][seed % 3],
            both: seed % 2 == 0,
        };
        s.case(
            &format!("seed {seed}"),
            &(seed as u64).to_le_bytes(),
            || {
                let mut r = Rig::new(opt);
                r.battery = Some(Rng::new(seed as u64 + 1));
                let mut h = Hook::pristine();
                r.run(&mut h);
                for _ in 0..20 {
                    r.poke();
                    r.run(&mut h);
                }
                rig_limits(&r)
            },
        );
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// TunnelServer
// ---------------------------------------------------------------------------------------------

fn tstore() -> Vec<MultitransportRequestData> {
    vec![
        MultitransportRequestData {
            request_id: 0x0A0B_0C0D,
            requested_protocol: RequestedProtocol::UdpFecLossy,
            security_cookie: SecurityCookie(COOKIE_A),
        },
        MultitransportRequestData {
            request_id: 0x0000_0101,
            requested_protocol: RequestedProtocol::UdpFecReliable,
            security_cookie: SecurityCookie(COOKIE_B),
        },
    ]
}

fn create_req(id: u32, cookie: [u8; 16]) -> Vec<u8> {
    TunnelPdu::CreateRequest {
        request_id: id,
        security_cookie: SecurityCookie(cookie),
    }
    .encode()
    .expect("encode")
}

fn data_pdu(sub: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x02];
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.push((4 + sub.len()) as u8);
    v.extend_from_slice(sub);
    v.extend_from_slice(payload);
    v
}

/// A Bandwidth Measure Results subheader (14 octets) for `seq`.
fn results_sub(seq: u16, rt: u16, delta: u32, count: u32) -> Vec<u8> {
    let mut v = vec![0x0E, 0x01];
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&rt.to_le_bytes());
    v.extend_from_slice(&delta.to_le_bytes());
    v.extend_from_slice(&count.to_le_bytes());
    v
}

fn open_tunnel(kind: TunnelKind) -> TunnelServer {
    let mut t = TunnelServer::new(kind, &tstore());
    let r = match kind {
        TunnelKind::Lossy => create_req(0x0A0B_0C0D, COOKIE_A),
        TunnelKind::Reliable => create_req(0x101, COOKIE_B),
    };
    t.handle(&r).expect("create");
    assert!(t.is_open());
    t
}

#[test]
fn sweep_tunnel_server_create_request() {
    // Wrong id, wrong cookie, wrong kind, and the right ones, each against both tunnel kinds.
    let mut seeds = vec![
        create_req(0x0A0B_0C0D, COOKIE_A),
        create_req(0x101, COOKIE_B),
        create_req(0x0A0B_0C0E, COOKIE_A),
        create_req(0x0A0B_0C0D, COOKIE_B),
        create_req(0x101, COOKIE_A),
        create_req(0, [0; 16]),
        create_req(u32::MAX, [0xFF; 16]),
    ];
    let mut flipped = COOKIE_A;
    flipped[15] ^= 0x80;
    seeds.push(create_req(0x0A0B_0C0D, flipped));
    sweep_seeds(
        "tunnel-server/create-request",
        64 << 20,
        100,
        &seeds,
        |i, b| {
            let kind = if i % 2 == 0 {
                TunnelKind::Lossy
            } else {
                TunnelKind::Reliable
            };
            let store = tstore();
            for k in [kind, TunnelKind::Lossy, TunnelKind::Reliable] {
                let mut t = TunnelServer::new(k, &store);
                let r = t.handle(b);
                if let Ok(out) = &r {
                    if out.events.len() > 1 || out.replies.len() > 1 {
                        return Some(format!(
                            "{} events, {} replies",
                            out.events.len(),
                            out.replies.len()
                        ));
                    }
                    if out
                        .events
                        .iter()
                        .any(|e| matches!(e, TunnelServerEvent::Opened { .. }))
                    {
                        // Opened only for a request that decodes to a store entry of this kind.
                        let ok = match TunnelPdu::decode(b) {
                            Ok(TunnelPdu::CreateRequest {
                                request_id,
                                security_cookie,
                            }) => store.iter().any(|s| {
                                s.request_id == request_id
                                    && s.security_cookie == security_cookie
                                    && s.tunnel_kind() == k
                            }),
                            _ => false,
                        };
                        if !ok || !t.is_open() {
                            return Some("tunnel opened for a request that matches nothing".into());
                        }
                    }
                }
                // Whatever happened, the next calls are safe.
                let _ = t.handle(&data_pdu(&[], b"after"));
                let _ = t.encode_data(b"x");
                let _ = t.bandwidth_start();
                let _ = t.bandwidth_stop();
                let _ = format!("{t:?}");
            }
            None
        },
    );
}

#[test]
fn sweep_tunnel_server_data_before_match() {
    let seeds = vec![
        data_pdu(&[], b"hello"),
        data_pdu(&[], &[0x77; 300]),
        // A Bandwidth Measure Start and Stop (only a server sends them), results, an unknown subheader.
        data_pdu(&[0x06, 0x00, 0x00, 0x00, 0x14, 0x00], &[]),
        data_pdu(&[0x06, 0x00, 0x01, 0x00, 0x29, 0x04], &[]),
        data_pdu(&results_sub(0, 0x0B, 125, 62_500), &[]),
        data_pdu(&results_sub(0, 0x03, 125, 62_500), b"zz"),
        data_pdu(&[0x04, 0x7F, 0xAA, 0xBB], b"u"),
        data_pdu(
            &[
                results_sub(0, 0x0B, 1, 2),
                results_sub(1, 0x0B, 3, 4),
                results_sub(2, 0x0B, 5, 6),
            ]
            .concat(),
            &[],
        ),
        vec![0x01, 0x04, 0x00, 0x04, 0, 0, 0, 0],
        vec![0x01, 0x04, 0x00, 0x04, 0x04, 0x40, 0x00, 0x80],
    ];
    sweep_seeds(
        "tunnel-server/data-before-match",
        64 << 20,
        100,
        &seeds,
        |i, b| {
            let kind = if i % 2 == 0 {
                TunnelKind::Lossy
            } else {
                TunnelKind::Reliable
            };
            let mut t = TunnelServer::new(kind, &tstore());
            let decoded = TunnelPdu::decode(b);
            let r = t.handle(b);
            let is_create = matches!(decoded, Ok(TunnelPdu::CreateRequest { .. }));
            if !is_create {
                if r.is_ok() {
                    return Some(
                        "a PDU that is not a Create Request was accepted before the match".into(),
                    );
                }
                if t.is_open() || t.encode_data(b"x").is_ok() || t.bandwidth_start().is_ok() {
                    return Some("the tunnel sends before it matched".into());
                }
                // The error leaves the tunnel usable: the right request still opens it.
                let good = match kind {
                    TunnelKind::Lossy => create_req(0x0A0B_0C0D, COOKIE_A),
                    TunnelKind::Reliable => create_req(0x101, COOKIE_B),
                };
                if t.handle(&good).is_err() || !t.is_open() {
                    return Some("the tunnel did not open after a hostile first datagram".into());
                }
            }
            None
        },
    );
}

#[test]
fn sweep_tunnel_server_open_data() {
    // An open tunnel with a measurement in progress (sequence number 0), data and results.
    let seeds = vec![
        data_pdu(&results_sub(0, 0x0B, 125, 62_500), &[]),
        data_pdu(&results_sub(1, 0x0B, 125, 62_500), b"p"),
        data_pdu(&results_sub(0, 0x0B, 0, 62_500), &[]),
        data_pdu(&results_sub(0, 0x0B, u32::MAX, u32::MAX), &[]),
        data_pdu(&results_sub(0, 0x0B, 1, u32::MAX), &[]),
        data_pdu(&results_sub(0, 0x03, 125, 62_500), &[]),
        data_pdu(&[], &[0x11; 1000]),
        data_pdu(&[0x06, 0x00, 0x00, 0x00, 0x14, 0x01], &[]),
        data_pdu(&[0x04, 0x01, 0x00, 0x00], &[]),
        data_pdu(
            &[results_sub(0, 0x0B, 1, 2), results_sub(0, 0x0B, 3, 4)].concat(),
            b"dd",
        ),
        data_pdu(&[0x02, 0x55], &[]),
        data_pdu(&[0x01, 0x00], &[]),
    ];
    sweep_seeds("tunnel-server/open-data", 64 << 20, 100, &seeds, |i, b| {
        let kind = if i % 2 == 0 {
            TunnelKind::Lossy
        } else {
            TunnelKind::Reliable
        };
        let mut t = open_tunnel(kind);
        let _ = t.bandwidth_start();
        let mut results = 0;
        for _ in 0..3 {
            if let Ok(out) = t.handle(b) {
                for e in &out.events {
                    match e {
                        TunnelServerEvent::BandwidthResults {
                            time_delta,
                            byte_count,
                            bandwidth_kbps,
                            ..
                        } => {
                            results += 1;
                            let want = (*time_delta != 0).then(|| {
                                u32::try_from(u64::from(*byte_count) * 8 / u64::from(*time_delta))
                                    .unwrap_or(u32::MAX)
                            });
                            if *bandwidth_kbps != want {
                                return Some("bandwidth is not (byteCount * 8) / timeDelta".into());
                            }
                        }
                        TunnelServerEvent::Data(d) => {
                            if d.len() > b.len() {
                                return Some("a payload longer than the datagram".into());
                            }
                        }
                        _ => return Some("an Opened or Refused event on an open tunnel".into()),
                    }
                }
                if !out.replies.is_empty() {
                    return Some("the server answered a data datagram".into());
                }
            }
        }
        if results > 1 {
            return Some(format!("{results} results events for one measurement"));
        }
        let _ = t.bandwidth_stop();
        let _ = t.network_characteristics_result(NetCharForm::BaseAndAverageRtt {
            base_rtt: 1,
            average_rtt: 2,
        });
        let _ = format!("{t:?}");
        None
    });
}

// ---------------------------------------------------------------------------------------------
// Bandwidth measurement storms: TunnelServer against TunnelClient
// ---------------------------------------------------------------------------------------------

/// `rounds` measurements in a row: start, a few data PDUs, stop, the answer back to the server, the
/// stop replayed. `mode` is the clock: 0 forward, 1 forward then back, 2 around `u64::MAX`, 3 frozen.
fn bw_storm(kind: TunnelKind, rounds: usize, mode: u8) -> Option<String> {
    let mut srv = open_tunnel(kind);
    let req = srv.request().copied().expect("matched");
    let (mut cli, create) =
        TunnelClient::new(kind, req.request_id, req.security_cookie).expect("client");
    let _ = create;
    let out = TunnelServer::new(kind, &tstore())
        .handle(&match kind {
            TunnelKind::Lossy => create_req(0x0A0B_0C0D, COOKIE_A),
            TunnelKind::Reliable => create_req(0x101, COOKIE_B),
        })
        .expect("create");
    cli.handle(0, &out.replies[0]).expect("open");
    let mut now: u64 = 0;
    let mut events = 0usize;
    for r in 0..rounds {
        now = match mode {
            0 => now + 1 + (r % 7) as u64,
            1 => (r as u64 * 37) % 1000,
            2 => u64::MAX - (r as u64 % 3),
            _ => 0,
        };
        let start = srv.bandwidth_start().ok()?;
        if cli.handle(now, &start).is_err() {
            return Some("the client refused the server's Bandwidth Measure Start".into());
        }
        let mut counted = 0u64;
        for k in 0..(r % 4) {
            let sz = [0usize, 1, 1200, 9000][(r + k) % 4];
            let d = srv.encode_data(&vec![0x55; sz]).ok()?;
            let o = cli.handle(now, &d).ok()?;
            if !o.replies.is_empty() {
                return Some("a reply to a data datagram".into());
            }
            counted += sz as u64;
        }
        let stop = srv.bandwidth_stop().ok()?;
        let o = cli.handle(now, &stop).ok()?;
        if o.replies.len() != 1 {
            return Some(format!("{} replies to a Stop", o.replies.len()));
        }
        let first = o.replies[0].clone();
        let back = srv.handle(&first).ok()?;
        for e in &back.events {
            if let TunnelServerEvent::BandwidthResults { byte_count, .. } = e {
                events += 1;
                if u64::from(*byte_count) != counted {
                    return Some(format!("byteCount {byte_count}, sent {counted}"));
                }
            }
        }
        // The answer again, and the Stop again: no second event; a reliable client stays silent, a
        // lossy one repeats its answer unchanged.
        let again = srv.handle(&first).ok()?;
        if !again.events.is_empty() {
            return Some("a repeated answer made a second event".into());
        }
        for _ in 0..3 {
            let o = cli.handle(now, &stop).ok()?;
            match kind {
                TunnelKind::Reliable => {
                    if !o.replies.is_empty() {
                        return Some("a reliable client answered a Stop twice".into());
                    }
                }
                TunnelKind::Lossy => {
                    if o.replies.len() != 1 || o.replies[0] != first {
                        return Some("a lossy client changed its repeated answer".into());
                    }
                }
            }
        }
    }
    if events != rounds {
        return Some(format!("{events} results for {rounds} measurements"));
    }
    let st: &AutoDetectStores = cli.stores();
    let _ = format!("{st:?} {cli:?} {srv:?}");
    None
}

#[test]
fn sweep_tunnel_bandwidth_storms() {
    install();
    let scale = env_num("RDPKIT_R6_SCALE", 1);
    let mut s = Sweep::new("tunnel/bandwidth-storm", 64 << 20).with_slow(Duration::from_secs(20));
    for kind in [TunnelKind::Reliable, TunnelKind::Lossy] {
        for mode in 0..4u8 {
            let label = format!("{kind:?}/clock {mode}");
            s.case(&label, &[mode], || bw_storm(kind, 3000 * scale, mode));
        }
        // The sequence number wraps (65,536 measurements).
        let label = format!("{kind:?}/wrap");
        s.case(&label, &[9], || bw_storm(kind, 70_000 * scale, 0));
    }
    // Starts and results without stops, and the results of a measurement nobody started, 100,000 times.
    s.case("starts-only", &[1], || {
        let mut srv = open_tunnel(TunnelKind::Lossy);
        let (mut cli, _) =
            TunnelClient::new(TunnelKind::Lossy, 0x0A0B_0C0D, SecurityCookie(COOKIE_A))
                .expect("client");
        let ok = TunnelServer::new(TunnelKind::Lossy, &tstore())
            .handle(&create_req(0x0A0B_0C0D, COOKIE_A))
            .expect("create");
        cli.handle(0, &ok.replies[0]).expect("open");
        for r in 0..100_000usize {
            let st = srv.bandwidth_start().ok()?;
            let _ = cli.handle(r as u64, &st);
            let junk = data_pdu(&results_sub(r as u16, 0x0B, r as u32, r as u32), &[]);
            let _ = srv.handle(&junk);
        }
        None
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// ServerSession helpers: storms in each state
// ---------------------------------------------------------------------------------------------

#[test]
fn sweep_multitransport_request_storm() {
    install();
    let n = 50_000 * env_num("RDPKIT_R6_SCALE", 1);
    let mut s =
        Sweep::new("multitransport/request-storm", 64 << 20).with_slow(Duration::from_secs(20));
    for hold in [false, true] {
        let label = format!("hold {hold}");
        s.case(&label, &[u8::from(hold)], || {
            let mut r = Rig::new(Opt { hold, ..MT_HOLD });
            let mut h = Hook::pristine();
            r.run(&mut h);
            let mut ok = 0usize;
            let mut rng = Rng::new(99);
            for i in 0..n {
                let proto = if i % 2 == 0 {
                    RequestedProtocol::UdpFecReliable
                } else {
                    RequestedProtocol::UdpFecLossy
                };
                let id = if i % 5 == 0 { 7 } else { rng.next() as u32 };
                if r.server
                    .send_multitransport_request(id, proto, SecurityCookie([rng.byte(); 16]))
                    .is_ok()
                {
                    ok += 1;
                }
                let _ = r.server.multitransport_tunnel_opened(rng.next() as u32);
                if i % 1000 == 0 {
                    while r.server.poll_transmit().is_some() {}
                }
            }
            if ok > 2 {
                return Some(format!("{ok} multitransport requests were accepted"));
            }
            let reqs = r.server.multitransport_requests();
            if reqs.len() > 2 {
                return Some(format!("{} requests in the store", reqs.len()));
            }
            // Every outstanding request opens one tunnel, once.
            for q in &reqs {
                if !r.server.multitransport_tunnel_opened(q.request_id)
                    || r.server.multitransport_tunnel_opened(q.request_id)
                {
                    return Some("a request opened twice".into());
                }
            }
            r.run(&mut h);
            rig_limits(&r)
        });
    }
    s.finish();
}

#[test]
fn sweep_hold_request_storm() {
    // Requests during the hold: 20,000 of each measurement helper, then hostile answers, 20,000 of them.
    install();
    let n = 20_000 * env_num("RDPKIT_R6_SCALE", 1);
    let mut s = Sweep::new("hold/request-storm", 64 << 20).with_slow(Duration::from_secs(20));
    s.case("storm", &[0], || {
        let mut r = Rig::new(MT_HOLD);
        let mut h = Hook::pristine();
        r.run(&mut h);
        if r.server.state() != ServerState::ConnectTimeAutoDetect {
            return Some("the hold did not start".into());
        }
        let mut rng = Rng::new(5);
        let k = MeasureKind::ConnectTime;
        for i in 0..n {
            r.server.set_time_ms(i as u64);
            let _ = r.server.autodetect_rtt(k);
            if i % 50 == 0 {
                let _ = r.server.autodetect_bandwidth_start(k);
            }
            let _ = r
                .server
                .autodetect_bandwidth_payload(pattern(3, 1, 1 + rng.below(700)));
            if i % 50 == 49 {
                let _ = r
                    .server
                    .autodetect_bandwidth_stop(pattern(7, 3, 1 + rng.below(60)));
                let _ = r.server.autodetect_send_result();
            }
            let _ = r.server.send_heartbeat(1, 2, 3);
            if i % 500 == 0 {
                // The client answers what it was sent, through its own session.
                while let Some(p) = r.server.poll_transmit() {
                    let _ = r.client.feed(&p);
                }
                while let Some(p) = r.client.poll_transmit() {
                    let _ = r.server.feed(&p);
                }
                while r.client.poll_event().is_some() {}
                while r.server.poll_event().is_some() {}
            }
        }
        r.run(&mut h);
        let _ = r.server.finish_connect_time_autodetect();
        r.run(&mut h);
        let c = r.server.network_characteristics();
        let _ = c;
        rig_limits(&r)
    });
    s.finish();
}

/// The packets the client sent in a pristine run of `opt`, taken to the end of the connection
/// (through the connect-time phase when `opt.hold`).
fn client_transcript(opt: Opt) -> Vec<Vec<u8>> {
    let mut h = Hook::pristine();
    let mut r = Rig::new(opt);
    r.run(&mut h);
    if opt.hold {
        r.tick(1000);
        let k = MeasureKind::ConnectTime;
        let _ = r.server.autodetect_rtt(k);
        let _ = r.server.autodetect_bandwidth_start(k);
        let _ = r.server.autodetect_bandwidth_payload(pattern(3, 1, 700));
        let _ = r.server.autodetect_bandwidth_stop(pattern(7, 3, 60));
        r.run(&mut h);
        let _ = r.server.autodetect_send_result();
        r.run(&mut h);
        let _ = r.server.finish_connect_time_autodetect();
        r.run(&mut h);
    }
    assert_eq!(r.server.state(), ServerState::Active);
    h.rec
}

/// Feed `msgs` to a fresh held server (no client), with `inject` fed before message `at`.
fn replay_to_server(opt: Opt, msgs: &[Vec<u8>], inject: Option<(usize, &[u8])>) -> Option<String> {
    let mut r = Rig::new(opt);
    let mut fed = 0usize;
    let mut events = 0usize;
    let mut step = |r: &mut Rig, m: &[u8], fed: &mut usize| {
        *fed += m.len();
        let _ = r.server.feed(m);
        while r.server.poll_transmit().is_some() {}
        while r.server.poll_event().is_some() {
            events += 1;
        }
    };
    for (i, m) in msgs.iter().enumerate() {
        if let Some((at, x)) = inject {
            if at == i {
                step(&mut r, x, &mut fed);
            }
        }
        step(&mut r, m, &mut fed);
        if i == 0 {
            let _ = r.server.security_upgrade_done();
        }
    }
    if let Some((at, x)) = inject {
        if at >= msgs.len() {
            step(&mut r, x, &mut fed);
        }
    }
    let _ = r.server.finish_connect_time_autodetect();
    let _ = r.server.send_multitransport_request(
        1,
        RequestedProtocol::UdpFecReliable,
        SecurityCookie(COOKIE_A),
    );
    let _ = r.server.send_heartbeat(5, 3, 2);
    while r.server.poll_transmit().is_some() {}
    let rx = ss_rx_octets(&r.server);
    if rx > 70_000 {
        return Some(format!("{rx} octets buffered by the server"));
    }
    if events > fed + 64 {
        return Some(format!("{events} events from {fed} octets"));
    }
    let _ = format!("{:?}", r.server);
    None
}

#[test]
fn sweep_hold_misordered_client_pdus() {
    // The client's packets of a plain connection (Confirm Active, finalization, input, channel data)
    // and of a held one, each plain packet fed to the held server before every packet of the held run:
    // the server in the Client Info state, in the hold, while the licence goes out, and so on.
    install();
    let held = client_transcript(MT_HOLD);
    let plain = client_transcript(Opt {
        hold: false,
        ..MT_HOLD
    });
    println!(
        "[hold/misordered] {} held packets, {} plain packets",
        held.len(),
        plain.len()
    );
    let mut s = Sweep::new("hold/misordered", 64 << 20);
    s.case("pristine replay", &[], || {
        replay_to_server(MT_HOLD, &held, None)
    });
    for (which, src) in [&plain, &held].into_iter().enumerate() {
        for (j, x) in src.iter().enumerate() {
            for at in 0..=held.len() {
                if which == 1 && j == at {
                    continue;
                }
                s.case(&format!("inject {j} at {at}"), x, || {
                    replay_to_server(MT_HOLD, &held, Some((at, x)))
                });
            }
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Heartbeat PDUs read by the client
// ---------------------------------------------------------------------------------------------

#[test]
fn sweep_heartbeat_to_client() {
    // Every heartbeat the server can send, and the packets corrupted.
    let mut r = Rig::new(Opt { ..MT_HOLD });
    let mut h = Hook::pristine();
    r.run(&mut h);
    let _ = r.server.finish_connect_time_autodetect();
    r.run(&mut h);
    assert_eq!(r.server.state(), ServerState::Active);
    while r.server.poll_transmit().is_some() {}
    let mut seeds = Vec::new();
    for (a, b, c) in [(5u8, 3u8, 2u8), (0, 0, 0), (255, 255, 255), (1, 255, 0)] {
        r.server.send_heartbeat(a, b, c).expect("heartbeat");
        seeds.push(r.server.poll_transmit().expect("packet"));
    }
    sweep_seeds("heartbeat/to-client", 64 << 20, 100, &seeds, |_, b| {
        let mut r = Rig::new(MT_HOLD);
        let mut h = Hook::pristine();
        r.run(&mut h);
        let _ = r.server.finish_connect_time_autodetect();
        r.run(&mut h);
        let _ = r.client.feed(b);
        let mut n = 0;
        while r.client.poll_event().is_some() {
            n += 1;
        }
        if n > b.len() + 64 {
            return Some(format!("{n} events from {} octets", b.len()));
        }
        let _ = format!("{:?}", r.client);
        None
    });
    // All 256 periods and counters, 100,000 heartbeats.
    install();
    let mut s = Sweep::new("heartbeat/storm", 64 << 20);
    s.case("storm", &[0], || {
        let mut r = Rig::new(MT_HOLD);
        let mut h = Hook::pristine();
        r.run(&mut h);
        let _ = r.server.finish_connect_time_autodetect();
        r.run(&mut h);
        for i in 0..100_000usize {
            let _ = r
                .server
                .send_heartbeat(i as u8, (i >> 8) as u8, (i >> 3) as u8);
            if i % 100 == 0 {
                while let Some(p) = r.server.poll_transmit() {
                    let _ = r.client.feed(&p);
                }
                while r.client.poll_event().is_some() {}
            }
        }
        None
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// The RDP 6.1 sender with hostile data sizes, and a level-1 receiver written for the check
// ---------------------------------------------------------------------------------------------

/// A level-1 receiver (MS-RDPEGDI 2.2.2.4.1, 3.1.8.2.1) that reports an error instead of panicking.
/// A chained level-2 stage is undone first, with the crate's 64K MPPC decompressor.
struct L1 {
    hist: Vec<u8>,
    off: usize,
    level2: rdpkit::bulk::MppcDecompressor,
}

impl L1 {
    fn new() -> Self {
        Self {
            hist: vec![0; 2_000_000],
            off: 0,
            level2: rdpkit::bulk::MppcDecompressor::new(rdpkit::bulk::MppcKind::Rdp5),
        }
    }

    fn put(&mut self, out: &mut Vec<u8>, b: u8) -> Result<(), String> {
        *self
            .hist
            .get_mut(self.off)
            .ok_or_else(|| "history overflow".to_string())? = b;
        self.off += 1;
        out.push(b);
        Ok(())
    }

    fn packet(&mut self, p: &[u8]) -> Result<Vec<u8>, String> {
        if p.len() < 2 {
            return Err("short level-1 packet".into());
        }
        let l1 = p[0];
        let mut plain;
        let p = if l1 & 0x10 == 0 {
            if p[1] != 0 {
                return Err("level-2 flags without L1_INNER_COMPRESSION".into());
            }
            p
        } else {
            plain = vec![l1, 0];
            self.level2
                .decompress(p[1], &p[2..], &mut plain)
                .map_err(|e| format!("level 2: {e}"))?;
            &plain[..]
        };
        if l1 & 0x04 != 0 {
            self.hist.fill(0);
            self.off = 0;
        }
        let mut out = Vec::new();
        if l1 & 0x02 != 0 {
            for &b in &p[2..] {
                self.put(&mut out, b)?;
            }
        } else if l1 & 0x01 != 0 {
            if p.len() < 4 {
                return Err("short".into());
            }
            let count = usize::from(u16::from_le_bytes([p[2], p[3]]));
            if count == 0 || p.len() < 4 + count * 8 {
                return Err("bad match count".into());
            }
            let mut lits = p[4 + count * 8..].iter();
            for m in p[4..4 + count * 8].chunks(8) {
                let len = usize::from(u16::from_le_bytes([m[0], m[1]]));
                let at = usize::from(u16::from_le_bytes([m[2], m[3]]));
                let src = u32::from_le_bytes([m[4], m[5], m[6], m[7]]) as usize;
                while out.len() < at {
                    let b = *lits.next().ok_or("literal for the gap")?;
                    self.put(&mut out, b)?;
                }
                if out.len() != at || src + len > 2_000_000 {
                    return Err("match out of order or range".into());
                }
                for k in 0..len {
                    let b = self.hist[src + k];
                    self.put(&mut out, b)?;
                }
            }
            for &b in lits {
                self.put(&mut out, b)?;
            }
        } else {
            return Err("neither L1_COMPRESSED nor L1_NO_COMPRESSION".into());
        }
        if out.len() >= 16_383 {
            return Err("block of 16,383 octets or more".into());
        }
        Ok(out)
    }
}

fn pat(kind: usize, n: usize) -> Vec<u8> {
    match kind {
        0 => vec![0; n],
        1 => vec![0xAB; n],
        2 => noise_of(n, 7),
        3 => text_of(n),
        4 => (0..n).map(|i| (i % 15) as u8).collect(),
        5 => (0..n).map(|i| (i % 16) as u8).collect(),
        6 => (0..n).map(|i| (i % 251) as u8).collect(),
        7 => (0..n)
            .map(|i| if i % 17 == 16 { 0xFF } else { (i % 16) as u8 })
            .collect(),
        _ => (0..n).map(|i| ((i / 3) % 5) as u8).collect(),
    }
}

const SIZES: [usize; 24] = [
    0, 1, 2, 3, 4, 5, 15, 16, 17, 31, 32, 49, 50, 51, 100, 1000, 16_381, 16_382, 16_383, 16_384,
    32_767, 32_768, 65_535, 70_000,
];

fn active_rig(opt: Opt) -> Rig {
    let mut r = Rig::new(opt);
    let mut h = Hook::pristine();
    r.run(&mut h);
    if opt.hold {
        let _ = r.server.finish_connect_time_autodetect();
        r.run(&mut h);
    }
    assert_eq!(r.server.state(), ServerState::Active);
    assert_eq!(r.client.state(), State::Active);
    while r.server.poll_transmit().is_some() {}
    r
}

fn mcs_user_data(pk: &[u8]) -> Option<Vec<u8>> {
    match McsPdu::decode(pk.get(7..)?) {
        Ok(McsPdu::SendData { user_data, .. }) => Some(user_data),
        _ => None,
    }
}

/// Send `body` three ways under compression type `t` (slow-path update, fast-path update, channel
/// data), the second time around in a history that holds the first, and check what comes out.
fn send_slow(r: &mut Rig, t: u8, body: &[u8], dec: &mut L1) -> Option<String> {
    // The slow-path update, read back with the level-1 receiver written here (type 3 only).
    match r.server.send_slow_path_update(body) {
        Ok(()) => {
            let mut n = 0;
            while let Some(pk) = r.server.poll_transmit() {
                n += 1;
                let Some(ud) = mcs_user_data(&pk) else {
                    return Some("a slow-path update that is not a Send Data PDU".into());
                };
                if ud.len() < 18 {
                    return Some("a short slow-path update".into());
                }
                if t == 3 {
                    let plain = if ud[15] == 0 {
                        ud[18..].to_vec()
                    } else if ud[15] == 0x23 {
                        match dec.packet(&ud[18..]) {
                            Ok(p) => p,
                            Err(e) => return Some(format!("level-1 receiver: {e}")),
                        }
                    } else {
                        return Some(format!("compressedType {:#04x}", ud[15]));
                    };
                    if plain != body {
                        return Some("the slow-path update did not round-trip".into());
                    }
                }
            }
            if n != 1 {
                return Some(format!("{n} packets for one slow-path update"));
            }
        }
        Err(_) => {
            if r.server.poll_transmit().is_some() {
                return Some("a slow-path update queued after an error".into());
            }
        }
    }
    None
}

/// The fast-path update through the client Session.
fn send_fast(r: &mut Rig, body: &[u8]) -> Option<String> {
    match r.server.send_fast_path_update(UpdateCode::Palette, body) {
        Ok(()) => {
            let mut sent = 0usize;
            while let Some(pk) = r.server.poll_transmit() {
                sent += pk.len();
                if r.client.feed(&pk).is_err() {
                    return Some("the client refused a fast-path update of the server".into());
                }
            }
            let mut got = None;
            while let Some(e) = r.client.poll_event() {
                if let CliEvent::Palette(d) = e {
                    got = Some(d);
                }
            }
            if !body.is_empty() && got.as_deref() != Some(body) {
                return Some("the fast-path update did not round-trip".into());
            }
            if sent > body.len() + body.len() / 8 + 64 {
                return Some(format!("{sent} octets sent for a body of {}", body.len()));
            }
        }
        Err(_) => {
            if r.server.poll_transmit().is_some() {
                return Some("a fast-path update queued after an error".into());
            }
        }
    }
    None
}

/// Static channel data (chunked and compressed), through the client.
fn send_chan(r: &mut Rig, body: &[u8]) -> Option<String> {
    if r.server.send_channel("rdpsnd", body).is_ok() {
        while let Some(pk) = r.server.poll_transmit() {
            let _ = r.client.feed(&pk);
        }
        let mut got = Vec::new();
        while let Some(e) = r.client.poll_event() {
            if let CliEvent::ChannelData { data, .. } = e {
                got.push(data);
            }
        }
        if !body.is_empty() && got.concat() != body {
            return Some("channel data did not round-trip".into());
        }
    }
    None
}

#[test]
fn sweep_rdp61_sender_hostile_sizes() {
    install();
    let scale = env_num("RDPKIT_R6_SCALE", 1);
    let mut s = Sweep::new("rdp61-sender/sizes", 64 << 20).with_slow(Duration::from_secs(5));
    let types: &[u8] = &[3, 0, 1, 2];
    for &t in types {
        for kind in 0..9usize {
            let label = format!("type {t}/pattern {kind}");
            s.case(&label, &[t, kind as u8], || {
                // One connection for each way to send: the session has one output history, which
                // the receiver must see whole.
                let opt = Opt {
                    compression: Some(t),
                    ..PLAIN
                };
                let (mut slow, mut fast, mut chan) =
                    (active_rig(opt), active_rig(opt), active_rig(opt));
                let mut dec = L1::new();
                let mut rng = Rng::new(kind as u64 + 1);
                for &n in &SIZES {
                    let body = pat(kind, n);
                    let junk = noise_of(1 + rng.below(400), rng.next());
                    // The body, the body again in the history of the first, then a block of noise
                    // that forces the restart, then the body once more.
                    let rounds: [(&str, &[u8]); 4] = [
                        ("", &body),
                        (" again", &body),
                        (" noise", &junk),
                        (" after noise", &body),
                    ];
                    for (i, (what, b)) in rounds.iter().enumerate() {
                        if i > 0 && n > 20_000 && scale == 1 {
                            break;
                        }
                        if let Some(m) = send_slow(&mut slow, t, b, &mut dec) {
                            return Some(format!("slow path, size {n}{what}: {m}"));
                        }
                        if let Some(m) = send_fast(&mut fast, b) {
                            return Some(format!("fast path, size {n}{what}: {m}"));
                        }
                        if let Some(m) = send_chan(&mut chan, b) {
                            return Some(format!("channel, size {n}{what}: {m}"));
                        }
                    }
                }
                None
            });
        }
    }
    s.finish();
}

#[test]
fn sweep_rdp61_sender_small_packet_storm() {
    // 5,000 small slow-path updates, alternating text and noise so that every other one is not
    // compressed and the next restarts the history; time per update is printed.
    install();
    // 1000 rounds: a type 3 update costs about 5 ms in a debug build (the test receiver included), and the
    // watchdog allows one case 30 s. Raise with RDPKIT_R6_SCALE.
    let rounds = 1000 * env_num("RDPKIT_R6_SCALE", 1);
    let mut s = Sweep::new("rdp61-sender/small-storm", 64 << 20).with_slow(Duration::from_secs(60));
    for t in [3u8, 0, 1, 2] {
        s.case(&format!("type {t}"), &[t], || {
            let mut r = active_rig(Opt {
                compression: Some(t),
                ..PLAIN
            });
            let mut dec = L1::new();
            let started = Instant::now();
            for i in 0..rounds {
                let body = if i % 2 == 0 {
                    noise_of(24 + i % 20, i as u64)
                } else {
                    text_of(80 + i % 50)
                };
                r.server.send_slow_path_update(&body).ok()?;
                let pk = r.server.poll_transmit()?;
                if t == 3 {
                    let ud = mcs_user_data(&pk)?;
                    let plain = if ud[15] == 0 {
                        ud[18..].to_vec()
                    } else {
                        match dec.packet(&ud[18..]) {
                            Ok(p) => p,
                            Err(e) => return Some(format!("round {i}: {e}")),
                        }
                    };
                    if plain != body {
                        return Some(format!("round {i}: no round trip"));
                    }
                }
            }
            println!(
                "[rdp61-sender/small-storm] type {t}: {rounds} updates in {:?}",
                started.elapsed()
            );
            None
        });
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// The client Session's readers of compressed slow-path and fast-path output
// ---------------------------------------------------------------------------------------------

/// The packets the server emits for `bodies` as slow-path updates (`fast` false) or fast-path
/// updates (`fast` true) under compression type `t`.
fn server_updates(t: u8, fast: bool, bodies: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut r = active_rig(Opt {
        compression: Some(t),
        ..PLAIN
    });
    let mut out = Vec::new();
    for b in bodies {
        if fast {
            r.server
                .send_fast_path_update(UpdateCode::Palette, b)
                .expect("send");
        } else {
            r.server.send_slow_path_update(b).expect("send");
        }
        while let Some(p) = r.server.poll_transmit() {
            out.push(p);
        }
    }
    out
}

fn update_bodies(fast: bool) -> Vec<Vec<u8>> {
    let mut v = vec![
        text_of(3000),
        noise_of(500, 3),
        text_of(9000),
        text_of(300),
        text_of(120),
    ];
    if fast {
        v.push(text_of(40_000));
        v.push(noise_of(20_000, 4));
    }
    v
}

/// Feed `packets` with packet `at` replaced by `bytes` to the client of a fresh connection.
fn feed_client(t: u8, packets: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut r = active_rig(Opt {
        compression: Some(t),
        ..PLAIN
    });
    for (j, p) in packets.iter().enumerate() {
        let m = if j == at { bytes } else { p };
        let _ = r.client.feed(m);
    }
    let mut seen = 0usize;
    let mut events = 0usize;
    while let Some(e) = r.client.poll_event() {
        events += 1;
        match e {
            CliEvent::Palette(d) => seen += d.len(),
            CliEvent::ChannelData { data, .. } => seen += data.len(),
            _ => {}
        }
    }
    let total: usize = packets.iter().map(Vec::len).sum::<usize>() + bytes.len();
    if seen > 64 << 20 || seen > total * 4096 + 65_536 {
        return Some(format!("{seen} octets delivered from {total} octets"));
    }
    if events > total + 64 {
        return Some(format!("{events} events from {total} octets"));
    }
    let _ = format!("{:?}", r.client);
    None
}

fn sweep_client_compressed(name: &'static str, t: u8, fast: bool, pct: usize) {
    let packets = server_updates(t, fast, &update_bodies(fast));
    assert!(packets.len() >= 5, "{name}: {} packets", packets.len());
    let compressed = packets
        .iter()
        .filter(|p| {
            if fast {
                // updateHeader at 2 or 3: compression bits 6 and 7.
                let at = if p[1] & 0x80 != 0 { 3 } else { 2 };
                p.get(at).is_some_and(|h| h >> 6 == 2)
            } else {
                mcs_user_data(p).is_some_and(|u| u.get(15).is_some_and(|c| c & 0x20 != 0))
            }
        })
        .count();
    assert!(compressed >= 2, "{name}: only {compressed} compressed");
    println!(
        "[{name}] {} packets, {compressed} compressed",
        packets.len()
    );
    sweep_transcript(name, 64 << 20, pct, &packets, None, |i, bytes| {
        feed_client(t, &packets, i, bytes)
    });
}

#[test]
fn sweep_client_compressed_slow_path_type_0() {
    sweep_client_compressed("client-slow/type0", 0, false, 30);
}

#[test]
fn sweep_client_compressed_slow_path_type_1() {
    sweep_client_compressed("client-slow/type1", 1, false, 30);
}

#[test]
fn sweep_client_compressed_slow_path_type_2() {
    sweep_client_compressed("client-slow/type2", 2, false, 30);
}

#[test]
fn sweep_client_compressed_slow_path_type_3() {
    sweep_client_compressed("client-slow/type3", 3, false, 40);
}

#[test]
fn sweep_client_compressed_fast_path_type_0() {
    sweep_client_compressed("client-fast/type0", 0, true, 30);
}

#[test]
fn sweep_client_compressed_fast_path_type_1() {
    sweep_client_compressed("client-fast/type1", 1, true, 30);
}

#[test]
fn sweep_client_compressed_fast_path_type_2() {
    sweep_client_compressed("client-fast/type2", 2, true, 30);
}

#[test]
fn sweep_client_compressed_fast_path_type_3() {
    sweep_client_compressed("client-fast/type3", 3, true, 40);
}

// ---- forged compression fields ----

/// Rewrap a slow-path packet with new user data.
fn rewrap(pk: &[u8], ud: Vec<u8>) -> Option<Vec<u8>> {
    match McsPdu::decode(pk.get(7..)?).ok()? {
        McsPdu::SendData {
            indication,
            initiator,
            channel_id,
            data_priority,
            segmentation,
            ..
        } => McsPdu::SendData {
            indication,
            initiator,
            channel_id,
            data_priority,
            segmentation,
            user_data: ud,
        }
        .to_packet()
        .ok(),
        _ => None,
    }
}

#[test]
fn sweep_client_forged_compression_fields() {
    install();
    let mut s = Sweep::new("client/forged-compression-fields", 64 << 20);
    for t in 0..=3u8 {
        // Slow path: every value of compressedType, and forged compressedLength, on each packet of a
        // compressed transcript, the earlier packets intact.
        let slow = server_updates(t, false, &update_bodies(false));
        for (i, p) in slow.iter().enumerate() {
            let Some(ud) = mcs_user_data(p) else { continue };
            if ud.len() < 19 {
                continue;
            }
            for v in 0..=255u8 {
                let mut f = ud.clone();
                f[15] = v;
                let Some(pk) = rewrap(p, f) else { continue };
                s.case(&format!("slow t{t} p{i} type {v:#04x}"), &pk, || {
                    feed_client(t, &slow, i, &pk)
                });
            }
            for len in [0u16, 1, 2, 3, 4, 17, 18, 19, 0x00FF, 0x4000, 0x7FFF, 0xFFFF] {
                let mut f = ud.clone();
                f[16..18].copy_from_slice(&len.to_le_bytes());
                let Some(pk) = rewrap(p, f) else { continue };
                s.case(
                    &format!("slow t{t} p{i} compressedLength {len}"),
                    &pk,
                    || feed_client(t, &slow, i, &pk),
                );
            }
            // The level-1 header octets of RDP 6.1 data: every first octet, every second octet.
            if t == 3 {
                for v in 0..=255u8 {
                    for pos in [18usize, 19] {
                        let mut f = ud.clone();
                        f[pos] = v;
                        let Some(pk) = rewrap(p, f) else { continue };
                        s.case(&format!("slow t3 p{i} L1[{pos}]={v:#04x}"), &pk, || {
                            feed_client(t, &slow, i, &pk)
                        });
                    }
                }
            }
        }
        // Fast path: every value of compressionFlags, the compression bits of updateHeader, forged sizes.
        let fast = server_updates(t, true, &update_bodies(true));
        for (i, p) in fast.iter().enumerate() {
            let at = if p[1] & 0x80 != 0 { 3 } else { 2 };
            if p.len() < at + 4 || p[at] >> 6 != 2 {
                continue;
            }
            for v in 0..=255u8 {
                let mut f = p.clone();
                f[at + 1] = v;
                s.case(&format!("fast t{t} p{i} flags {v:#04x}"), &f, || {
                    feed_client(t, &fast, i, &f)
                });
            }
            for bits in 0..4u8 {
                let mut f = p.clone();
                f[at] = (f[at] & 0x3F) | (bits << 6);
                s.case(
                    &format!("fast t{t} p{i} compression bits {bits}"),
                    &f,
                    || feed_client(t, &fast, i, &f),
                );
            }
            let size = u16::from_le_bytes([p[at + 2], p[at + 3]]);
            for sz in [
                0u16,
                1,
                size.wrapping_sub(1),
                size.wrapping_add(1),
                0x7FFF,
                0xFFFF,
            ] {
                let mut f = p.clone();
                f[at + 2..at + 4].copy_from_slice(&sz.to_le_bytes());
                s.case(&format!("fast t{t} p{i} size {sz}"), &f, || {
                    feed_client(t, &fast, i, &f)
                });
            }
            // The fragmentation bits with the compression field kept.
            for frag in 0..4u8 {
                let mut f = p.clone();
                f[at] = (f[at] & 0xCF) | (frag << 4);
                s.case(&format!("fast t{t} p{i} fragmentation {frag}"), &f, || {
                    feed_client(t, &fast, i, &f)
                });
            }
        }
    }
    s.finish();
}
