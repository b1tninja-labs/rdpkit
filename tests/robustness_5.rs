//! Robustness sweep, part 5: the modules added after `tests/robustness_4.rs`.
//!
//! The same method as part 2: replay a valid transcript and corrupt ONE message of it at a time, so
//! every state the transcript reaches is hit by hostile bytes. For each message the corpus is every
//! truncation (strided above `RDPKIT_R5_PREFIX` octets), single-bit flips (all, or `RDPKIT_R5_FLIPS`
//! evenly spaced), forged length fields (`u16`/`u32`, both byte orders, 0/1/max/max-1) at up to
//! `RDPKIT_R5_FORGE` positions, trailing junk, and `RDPKIT_R5_NOISE` xorshift cases. A case fails when
//! it panics, takes a second or more, holds more than the sweep's memory bound at once (the counting
//! allocator of `testsupport/alloc_counter`), or breaks a limit the module documents (checked inside
//! the case). A watchdog aborts the process, naming the case, on a 30 s hang or a 1 GiB request.
//! See `docs/notes/robustness-5.md` for the modules, the knobs and the bounds.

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
use std::rc::Rc;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use rdpkit::dvc::DvcPdu;
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager};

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
/// `RDPKIT_R5_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R5_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R5_PREFIX", 500) * s,
            flips: env_num("RDPKIT_R5_FLIPS", 400) * s,
            forge: env_num("RDPKIT_R5_FORGE", 24) * s,
            noise: env_num("RDPKIT_R5_NOISE", 100) * s,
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
                            "ROBUSTNESS-5 ABORT: {} {} on input {}",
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
            "robustness-5 findings in {}:\n{bad}",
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
// The shared dynamic-channel pair: DvcServerManager (target side) with the client DvcManager
// ---------------------------------------------------------------------------------------------

use rdpkit::dvc::Sender;
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

/// The octets exchanged, and the payloads the server sent (kept to be pushed back at it).
#[derive(Default)]
struct Ctx {
    sent: usize,
    seen: Vec<Vec<u8>>,
}

impl Ctx {
    fn note(&mut self, pdu: &[u8]) {
        if let Ok(DvcPdu::Data { data, .. }) = DvcPdu::decode(pdu, Sender::Server) {
            if self.seen.len() < 24 && data.len() <= 4000 {
                self.seen.push(data);
            }
        }
    }
}

/// Move messages between a server manager and a client manager until both are quiet. Every PDU the
/// client manager sends (replies and the driver's own messages) passes through the hook, so one PDU of
/// the transcript is replaced by hostile octets; a Data PDU carries its payload to its end, so a
/// truncated or flipped PDU is a truncated or flipped payload. `server_side` lets the driver
/// create channels it asks for and returns their first PDUs; `client_side` yields the client driver's
/// own messages as `(channel id, payload)`. The octets exchanged are bounded, and a pair that never
/// goes quiet is itself a finding.
fn dvc_settle(
    hook: &mut Hook<'_>,
    server: &mut DvcServerManager,
    client: &mut DvcManager,
    mut to_client: Vec<Vec<u8>>,
    server_side: &mut dyn FnMut(&mut DvcServerManager) -> Vec<Vec<u8>>,
    client_side: &mut dyn FnMut() -> Vec<(u32, Vec<u8>)>,
    ctx: &mut Ctx,
) -> Option<String> {
    for _ in 0..120 {
        to_client.extend(server_side(server));
        if let Ok(p) = server.poll() {
            to_client.extend(p.into_iter().map(|o| o.pdu));
        }
        let mut to_server = Vec::new();
        for m in to_client.drain(..) {
            ctx.sent += m.len();
            ctx.note(&m);
            if let Ok(v) = client.handle(&m) {
                to_server.extend(v);
            }
        }
        for (ch, d) in client_side() {
            if let Ok(v) = client.send(ch, &d) {
                to_server.extend(v);
            }
        }
        if to_server.is_empty() {
            let more = server_side(server);
            let polled = server.poll().unwrap_or_default();
            if more.is_empty() && polled.is_empty() {
                return None;
            }
            to_client.extend(more);
            to_client.extend(polled.into_iter().map(|o| o.pdu));
            continue;
        }
        for m in to_server {
            let m = hook.msg(&m);
            ctx.sent += m.len();
            if let Ok(v) = server.handle(&m) {
                to_client.extend(v);
            }
        }
        if ctx.sent > 64 << 20 {
            return Some(format!("{} octets exchanged", ctx.sent));
        }
    }
    Some("the two ends never go quiet".into())
}

/// What every dynamic channel sweep checks at the end: the channel cap and `Debug` output.
fn dvc_final(server: &DvcServerManager) -> Option<String> {
    let n = server.channel_ids().len();
    if n > DvcServerLimits::default().max_channels {
        return Some(format!("{n} channels"));
    }
    let _ = format!("{server:?}");
    None
}

/// In a pristine run a step must work; in a corrupted run it may be refused.
fn step<T, E: core::fmt::Debug>(hook: &Hook<'_>, what: &str, r: Result<T, E>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            assert!(!hook.is_pristine(), "pristine step {what} failed: {e:?}");
            None
        }
    }
}

/// Payloads sent to the server driver over `channel` at the end of a scenario, each client PDU
/// through the hook: a driver's own wire messages (or hand-built ones) pushed at it from the wrong
/// side. The pristine run records them, so each is then corrupted in turn.
fn reflect(
    hook: &mut Hook<'_>,
    server: &mut DvcServerManager,
    client: &mut DvcManager,
    channel: u32,
    seeds: &[Vec<u8>],
) {
    for s in seeds {
        if let Ok(v) = client.send(channel, s) {
            for p in v {
                let m = hook.msg(&p);
                let _ = server.handle(&m);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// camera_server
// ---------------------------------------------------------------------------------------------

use rdpkit::camera::{
    CameraBackend, CameraClient, CameraDevice, ENUMERATOR_CHANNEL_NAME, ErrorCode, Format,
    MEDIA_FLAG_DECODING_REQUIRED, MediaType, PROPERTY_CAP_AUTO, PROPERTY_CAP_MANUAL,
    PROPERTY_MODE_MANUAL, PropertyDescription, PropertyValue, SampleOutcome, StartStreamInfo,
    StreamDescription, StreamInfo,
};
use rdpkit::camera_server::{CameraConsumer, CameraServer, CameraServerLimits};

const CAM_CH: &str = "RDCamera_Device_0";

fn cam_mt(w: u32, h: u32) -> MediaType {
    MediaType {
        format: Format::H264,
        width: w,
        height: h,
        frame_rate_numerator: 30,
        frame_rate_denominator: 1,
        pixel_aspect_ratio_numerator: 1,
        pixel_aspect_ratio_denominator: 1,
        flags: MEDIA_FLAG_DECODING_REQUIRED,
    }
}

struct CamMock {
    samples: Rc<RefCell<Vec<SampleOutcome>>>,
    prop: i32,
}

impl CameraBackend for CamMock {
    fn activate(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn deactivate(&mut self) {}
    fn start(&mut self, _streams: &[StartStreamInfo]) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn stop(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn sample(&mut self, _stream_index: u8) -> SampleOutcome {
        let mut s = self.samples.borrow_mut();
        if s.is_empty() {
            SampleOutcome::Pending
        } else {
            s.remove(0)
        }
    }
    fn property(&mut self, _set: u8, _id: u8) -> Result<PropertyValue, ErrorCode> {
        Ok(PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: self.prop,
        })
    }
    fn set_property(&mut self, _set: u8, _id: u8, value: PropertyValue) -> Result<(), ErrorCode> {
        self.prop = value.value;
        Ok(())
    }
}

fn cam_device(channel: &str) -> CameraDevice {
    let stream = |sel| StreamInfo {
        description: StreamDescription {
            frame_source_types: 1,
            stream_category: 1,
            selected: sel,
            can_be_shared: true,
        },
        media_types: vec![cam_mt(640, 480), cam_mt(1920, 1080)],
        current: 0,
    };
    CameraDevice {
        name: "Mock Camera 1".into(),
        channel_name: channel.into(),
        streams: vec![stream(true), stream(false)],
        properties: vec![PropertyDescription {
            property_set: 2,
            property_id: 2,
            capabilities: PROPERTY_CAP_MANUAL | PROPERTY_CAP_AUTO,
            min_value: 0,
            max_value: 255,
            step: 1,
            default_value: 128,
        }],
    }
}

struct CamSink(Rc<RefCell<usize>>);

impl CameraConsumer for CamSink {
    fn sample(&mut self, _channel_name: &str, _stream_index: u8, sample: &[u8]) {
        *self.0.borrow_mut() += sample.len();
    }
}

fn camera_run(hook: &mut Hook<'_>, server_max: u8, client_max: u8) -> Option<String> {
    let cam = CameraClient::new(client_max).expect("client");
    let mut client = DvcManager::new(DvcLimits::default());
    client
        .register(ENUMERATOR_CHANNEL_NAME, cam.enumerator_handler())
        .expect("register");
    let samples = Rc::new(RefCell::new(vec![
        SampleOutcome::Ready(pattern(3, 1, 3000)),
        SampleOutcome::Failed(ErrorCode(5)),
        SampleOutcome::Ready(pattern(5, 2, 40)),
    ]));
    client
        .register(
            CAM_CH.as_bytes(),
            cam.add_device(
                cam_device(CAM_CH),
                Box::new(CamMock {
                    samples: Rc::clone(&samples),
                    prop: 128,
                }),
            )
            .expect("device"),
        )
        .expect("register device");
    let got = Rc::new(RefCell::new(0usize));
    let limits = CameraServerLimits::default();
    let srv = CameraServer::with_limits(server_max, Box::new(CamSink(Rc::clone(&got))), limits)
        .expect("server");
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let _ = server
        .create_channel(ENUMERATOR_CHANNEL_NAME, 0, srv.enumerator_handler())
        .expect("enumerator");
    let mut ctx = Ctx::default();
    let mut side = |s: &mut DvcServerManager| {
        let mut out = Vec::new();
        for r in srv.take_device_channel_requests() {
            if let Ok((_, o)) = s.create_channel(r.channel_name.as_bytes(), 0, r.handler) {
                out.extend(o);
            }
        }
        out
    };
    let mut cside = || {
        let mut v = Vec::new();
        if let Some(id) = cam.enumerator_channel_id() {
            v.extend(cam.take_enumerator_outgoing().into_iter().map(|d| (id, d)));
        }
        if let Some(id) = cam.device_channel_id(CAM_CH) {
            v.extend(cam.take_outgoing(CAM_CH).into_iter().map(|d| (id, d)));
        }
        v
    };
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    step(hook, "activate", srv.activate(CAM_CH));
    settle!(Vec::new());
    step(hook, "streams", srv.request_stream_list(CAM_CH));
    step(hook, "types", srv.request_media_types(CAM_CH, 0));
    step(hook, "current", srv.request_current_media_type(CAM_CH, 1));
    settle!(Vec::new());
    step(
        hook,
        "start",
        srv.start_streams(
            CAM_CH,
            vec![StartStreamInfo {
                stream_index: 0,
                media_type: cam_mt(1920, 1080),
            }],
        ),
    );
    settle!(Vec::new());
    for _ in 0..3 {
        step(hook, "sample", srv.request_sample(CAM_CH, 0));
    }
    if server_max.min(client_max) >= 2 {
        step(hook, "props", srv.request_property_list(CAM_CH));
        step(hook, "prop", srv.request_property_value(CAM_CH, 2, 2));
        step(
            hook,
            "setprop",
            srv.set_property_value(
                CAM_CH,
                2,
                2,
                PropertyValue {
                    mode: PROPERTY_MODE_MANUAL,
                    value: 77,
                },
            ),
        );
    }
    settle!(Vec::new());
    step(hook, "stop", srv.stop_streams(CAM_CH));
    settle!(Vec::new());
    step(hook, "deactivate", srv.deactivate(CAM_CH));
    settle!(Vec::new());
    let ev = srv.take_events();
    if ev.len() > limits.max_events {
        return Some(format!("{} events", ev.len()));
    }
    if hook.is_pristine() {
        assert_eq!(*got.borrow(), 3040, "the samples arrived");
    }
    if *got.borrow() > 8 * 1024 * 1024 {
        return Some("samples above the cap delivered".into());
    }
    if let Some(id) = cam.device_channel_id(CAM_CH) {
        let seeds = ctx.seen.clone();
        reflect(hook, &mut server, &mut client, id, &seeds);
    }
    dvc_final(&server)
}

#[test]
fn sweep_camera_server_v2() {
    scenario_sweep("camera_server/v2", 32 << 20, 100, None, |h| {
        camera_run(h, 2, 2)
    });
}

#[test]
fn sweep_camera_server_v1() {
    scenario_sweep("camera_server/v1", 32 << 20, 40, None, |h| {
        camera_run(h, 1, 2)
    });
}

// ---------------------------------------------------------------------------------------------
// rdpeai_server
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpeai::{AudioInputBackend, AudioInputClient, CHANNEL_NAME as EAI_NAME, OpenRequest};
use rdpkit::rdpeai_server::{AudioInputConsumer, AudioInputServer, AudioInputServerLimits};
use rdpkit::rdpsnd::AudioFormat;

fn pcm(channels: u16, rate: u32) -> AudioFormat {
    AudioFormat::pcm(channels, rate, 16).expect("pcm")
}

struct EaiMock;

impl AudioInputBackend for EaiMock {
    fn open(&mut self, _r: &OpenRequest<'_>) -> Result<(), u32> {
        Ok(())
    }
    fn close(&mut self) {}
}

struct EaiSink(Rc<RefCell<usize>>);

impl AudioInputConsumer for EaiSink {
    fn audio(&mut self, _index: u32, _format: &AudioFormat, data: &[u8]) {
        *self.0.borrow_mut() += data.len();
    }
}

fn eai_run(hook: &mut Hook<'_>, server_version: u32, client_version: u32) -> Option<String> {
    let cli = AudioInputClient::new(
        client_version,
        vec![pcm(1, 8000), pcm(2, 44100)],
        Box::new(EaiMock),
    )
    .expect("client");
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(EAI_NAME, cli.handler()).expect("register");
    let got = Rc::new(RefCell::new(0usize));
    let limits = AudioInputServerLimits::default();
    let srv = AudioInputServer::with_limits(
        server_version,
        vec![pcm(2, 44100), pcm(1, 22050), pcm(1, 8000)],
        Box::new(EaiSink(Rc::clone(&got))),
        limits,
    )
    .expect("server");
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let (channel, _) = server
        .create_channel(EAI_NAME, 0, srv.handler())
        .expect("create");
    let mut ctx = Ctx::default();
    let mut side = |_: &mut DvcServerManager| Vec::new();
    let mut cside = || {
        let mut v = Vec::new();
        if let Some(id) = cli.channel_id() {
            v.extend(cli.take_outgoing().into_iter().map(|d| (id, d)));
        }
        v
    };
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    step(hook, "open", srv.open_capture(441, 0, pcm(1, 8000)));
    settle!(Vec::new());
    for n in [882usize, 882, 100, 0] {
        let _ = cli.push_audio(pattern(3, 5, n));
    }
    settle!(Vec::new());
    step(hook, "change", srv.change_format(1));
    settle!(Vec::new());
    for n in [1764usize, 882] {
        let _ = cli.push_audio(pattern(7, 1, n));
    }
    settle!(Vec::new());
    let _ = srv.open_capture(441, 1, pcm(2, 44100));
    settle!(Vec::new());
    if srv.take_events().len() > limits.max_events {
        return Some("events above the bound".into());
    }
    let seeds = ctx.seen.clone();
    reflect(hook, &mut server, &mut client, channel, &seeds);
    dvc_final(&server)
}

#[test]
fn sweep_rdpeai_server_v2() {
    scenario_sweep("rdpeai_server/v2", 32 << 20, 100, None, |h| {
        eai_run(h, 2, 2)
    });
}

#[test]
fn sweep_rdpeai_server_v1() {
    scenario_sweep("rdpeai_server/v1", 32 << 20, 60, None, |h| eai_run(h, 2, 1));
}

// ---------------------------------------------------------------------------------------------
// rdpegt_server
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpegt::{CHANNEL_NAME as EGT_NAME, GeometryClient, Rect as EgtRect};
use rdpkit::rdpegt_server::{GeometryServer, GeometryServerLimits};

fn egt_rect(left: i32, top: i32, right: i32, bottom: i32) -> EgtRect {
    EgtRect {
        left,
        top,
        right,
        bottom,
    }
}

fn egt_run(hook: &mut Hook<'_>) -> Option<String> {
    let cli = GeometryClient::new();
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(EGT_NAME, cli.handler()).expect("register");
    let limits = GeometryServerLimits::default();
    let srv = GeometryServer::with_limits(limits);
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let (channel, _) = server
        .create_channel(EGT_NAME, 0, srv.handler())
        .expect("create");
    let mut ctx = Ctx::default();
    let mut side = |_: &mut DvcServerManager| Vec::new();
    let mut cside = Vec::new;
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    // The client never sends on this channel: the sweep corrupts what it replies to nothing, so the server
    // is fed the geometry messages themselves (its own output, the wrong way round) and the hook corrupts
    // them one at a time.
    let a = srv.new_mapping_id();
    step(
        hook,
        "window",
        srv.update_window(
            a,
            0x3_01E2,
            egt_rect(16, 138, 496, 382),
            egt_rect(291, 114, 1144, 714),
            vec![egt_rect(0, 0, 240, 244), egt_rect(240, 0, 480, 100)],
        ),
    );
    let b = srv.new_mapping_id();
    step(
        hook,
        "region",
        srv.update_region(
            b,
            300,
            200,
            egt_rect(50, 60, 350, 260),
            vec![egt_rect(10, 10, 20, 20)],
        ),
    );
    settle!(Vec::new());
    step(hook, "clear", srv.clear(a));
    settle!(Vec::new());
    let mut seeds = ctx.seen.clone();
    seeds.push(pattern(3, 1, 130));
    seeds.push(vec![0; 8]);
    reflect(hook, &mut server, &mut client, channel, &seeds);
    if srv.mapping_count() > limits.max_mappings {
        return Some("mappings above the bound".into());
    }
    if srv.take_events().len() > limits.max_events {
        return Some("events above the bound".into());
    }
    dvc_final(&server)
}

#[test]
fn sweep_rdpegt_server() {
    scenario_sweep("rdpegt_server", 32 << 20, 100, None, egt_run);
}

// ---------------------------------------------------------------------------------------------
// rdpev_server
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpev::{
    Allocator, CHANNEL_NAME as EV_NAME, DataSample, FormatSupport, GeometryInfo, MediaType as EvMt,
    Platform, PlaybackCommand, Rect as EvRect, SampleOutcome as EvOutcome, VideoBackend,
    VideoClient, VideoConfig, VideoLimits, capability, platform_cookie,
};
use rdpkit::rdpev_server::{VideoServer as EvServer, VideoServerConfig, VideoServerLimits};

struct EvMock;

impl VideoBackend for EvMock {
    fn platforms(&self) -> u32 {
        capability::PLATFORM_MF | capability::PLATFORM_DSHOW
    }
    fn audio_supported(&self) -> bool {
        true
    }
    fn check_format(&mut self, mt: &EvMt, _preferred: u32, _no_rollover: bool) -> FormatSupport {
        if mt.sub_type[0] == 0x62 {
            FormatSupport::Supported(Platform::MediaFoundation)
        } else {
            FormatSupport::Unsupported
        }
    }
    fn new_presentation(&mut self, _id: &[u8; 16], _cookie: u32) -> Result<(), u32> {
        Ok(())
    }
    fn add_stream(&mut self, _id: &[u8; 16], _stream_id: u32, _mt: &EvMt) -> Result<(), u32> {
        Ok(())
    }
    fn shutdown_presentation(&mut self, _id: &[u8; 16]) {}
    fn playback(&mut self, _id: &[u8; 16], _c: PlaybackCommand) {}
    fn set_allocator(&mut self, _id: &[u8; 16], _s: u32, _a: Allocator) {}
    fn notify_preroll(&mut self, _id: &[u8; 16], _s: u32) {}
    fn sample(&mut self, _id: &[u8; 16], _s: u32, _sample: &DataSample) -> EvOutcome {
        EvOutcome::Queued
    }
    fn flush(&mut self, _id: &[u8; 16], _s: u32) {}
    fn end_of_stream(&mut self, _id: &[u8; 16], _s: u32) {}
    fn set_video_window(&mut self, _id: &[u8; 16], _w: u64, _p: u64) {}
    fn update_geometry(&mut self, _id: &[u8; 16], _g: &GeometryInfo, _v: &[EvRect]) {}
    fn set_source_rect(&mut self, _id: &[u8; 16], _l: f32, _t: f32, _r: f32, _b: f32) {}
    fn stream_volume(&mut self, _id: &[u8; 16], _v: u32, _muted: bool) {}
    fn channel_volume(&mut self, _id: &[u8; 16], _v: u32, _ch: u32) {}
}

fn ev_mt() -> EvMt {
    EvMt {
        major_type: [
            0x61, 0x75, 0x64, 0x73, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71,
        ],
        sub_type: [
            0x62, 0x01, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71,
        ],
        fixed_size_samples: 0,
        temporal_compression: 1,
        sample_size: 0,
        format_type: [
            0x81, 0x9f, 0x58, 0x05, 0x56, 0xc3, 0xce, 0x11, 0xbf, 0x01, 0, 0xaa, 0, 0x55, 0x59,
            0x5a,
        ],
        format: pattern(5, 3, 40),
    }
}

fn ev_run(hook: &mut Hook<'_>, with_video: bool) -> Option<String> {
    let cli = VideoClient::with_config(
        Box::new(EvMock),
        VideoConfig::default(),
        VideoLimits::default(),
    );
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(EV_NAME, cli.handler()).expect("register");
    let limits = VideoServerLimits::default();
    let srv = EvServer::with_config(VideoServerConfig::default(), limits);
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let (control, _) = server
        .create_channel(
            EV_NAME,
            0,
            srv.control_handler([0x4a; 16]).expect("control"),
        )
        .expect("create");
    let mut ctx = Ctx::default();
    let mut side = |s: &mut DvcServerManager| {
        let mut out = Vec::new();
        for q in srv.take_channel_requests() {
            if let Ok((_, o)) = s.create_channel(EV_NAME, 0, q.handler) {
                out.extend(o);
            }
        }
        out
    };
    let mut cside = || cli.take_outgoing();
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    let p = [1u8; 16];
    step(
        hook,
        "check",
        srv.check_format(platform_cookie::MF, 0, ev_mt()),
    );
    step(
        hook,
        "new",
        srv.new_presentation(p, platform_cookie::MF, with_video),
    );
    step(hook, "add", srv.add_stream(p, 2, ev_mt()));
    settle!(Vec::new());
    step(hook, "topology", srv.set_topology(p));
    settle!(Vec::new());
    if with_video {
        step(hook, "window", srv.set_video_window(p, 0x2200, 0x2100));
        step(
            hook,
            "geometry",
            srv.update_geometry(
                p,
                GeometryInfo {
                    video_window_id: 0x2200,
                    video_window_state: 0,
                    width: 640,
                    height: 480,
                    left: 10,
                    top: 20,
                    reserved: 0,
                    client_left: 0,
                    client_top: 0,
                    padding: None,
                },
                vec![EvRect {
                    top: 0,
                    left: 0,
                    bottom: 100,
                    right: 100,
                }],
            ),
        );
    }
    step(hook, "allocator", srv.set_allocator(p, 2, 4, 4096, 1, 0));
    step(hook, "preroll", srv.notify_preroll(p, 2));
    step(hook, "start", srv.playback_started(p, 0, false));
    step(hook, "vol", srv.stream_volume(p, 500, false));
    step(hook, "chvol", srv.channel_volume(p, 100, 1));
    step(hook, "rate", srv.playback_rate_changed(p, 1.5));
    for n in [10usize, 2000, 5] {
        let _ = srv.on_sample(
            p,
            2,
            DataSample {
                start_time: 0,
                end_time: 10,
                throttle_duration: 7,
                sample_flags: 0,
                sample_extensions: 0,
                data: pattern(3, 1, n),
            },
        );
    }
    settle!(Vec::new());
    step(hook, "pause", srv.playback_paused(p));
    step(hook, "restart", srv.playback_restarted(p));
    step(hook, "flush", srv.flush(p, 2));
    step(hook, "eos", srv.end_of_stream(p, 2));
    step(hook, "stop", srv.playback_stopped(p));
    settle!(Vec::new());
    step(hook, "remove", srv.remove_stream(p, 2));
    step(hook, "shutdown", srv.shutdown_presentation(p));
    settle!(Vec::new());
    if srv.presentations().len() > limits.max_presentations {
        return Some("presentations above the bound".into());
    }
    if srv.take_events().len() > limits.max_events {
        return Some("events above the bound".into());
    }
    let seeds = ctx.seen.clone();
    reflect(hook, &mut server, &mut client, control, &seeds);
    dvc_final(&server)
}

#[test]
fn sweep_rdpev_server_audio() {
    scenario_sweep("rdpev_server/audio", 64 << 20, 100, None, |h| {
        ev_run(h, false)
    });
}

#[test]
fn sweep_rdpev_server_video() {
    scenario_sweep("rdpev_server/video", 64 << 20, 60, None, |h| {
        ev_run(h, true)
    });
}

// ---------------------------------------------------------------------------------------------
// rdpevor_server
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpevor::{
    CONTROL_CHANNEL_NAME as EVOR_CONTROL, DATA_CHANNEL_NAME as EVOR_DATA, PresentationRequest,
    VideoClient as EvorClient, VideoLimits as EvorLimits, VideoSample, VideoSink,
};
use rdpkit::rdpevor_server::{
    StartParams, VideoServer as EvorServer, VideoServerLimits as EvorServerLimits,
};

struct EvorSink(Rc<RefCell<usize>>);

impl VideoSink for EvorSink {
    fn start(&mut self, _r: &PresentationRequest) -> bool {
        true
    }
    fn sample(&mut self, s: &VideoSample) {
        *self.0.borrow_mut() += s.data.len();
    }
    fn stop(&mut self, _id: u8) {}
}

fn evor_run(hook: &mut Hook<'_>) -> Option<String> {
    let got = Rc::new(RefCell::new(0usize));
    let cli = EvorClient::with_limits(Box::new(EvorSink(Rc::clone(&got))), EvorLimits::default());
    let mut client = DvcManager::new(DvcLimits::default());
    client
        .register(EVOR_CONTROL, cli.control_handler())
        .expect("register control");
    client
        .register(EVOR_DATA, cli.data_handler())
        .expect("register data");
    let srv = EvorServer::with_limits(EvorServerLimits::default());
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let (control, _) = server
        .create_channel(EVOR_CONTROL, 0, srv.control_handler().expect("control"))
        .expect("create");
    let (_, _) = server
        .create_channel(EVOR_DATA, 0, srv.data_handler().expect("data"))
        .expect("create data");
    let mut ctx = Ctx::default();
    let mut side = |_: &mut DvcServerManager| Vec::new();
    let mut cside = || {
        let mut v = Vec::new();
        if let Some(id) = cli.control_channel_id() {
            v.extend(cli.take_outgoing().into_iter().map(|d| (id, d)));
        }
        v
    };
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    step(
        hook,
        "start",
        srv.start_presentation(StartParams::h264(640, 360)),
    );
    settle!(Vec::new());
    for (n, key) in [(1000usize, true), (50, false), (101, false)] {
        let _ = srv.send_sample(&pattern(3, 1, n), Some(100), 33, key);
    }
    settle!(Vec::new());
    let _ = cli.request_frame_rate(Some(15));
    settle!(Vec::new());
    let _ = cli.request_frame_rate(None);
    settle!(Vec::new());
    step(hook, "stop", srv.stop_presentation());
    settle!(Vec::new());
    let _ = srv.take_events();
    let seeds = ctx.seen.clone();
    reflect(hook, &mut server, &mut client, control, &seeds);
    if let Some(id) = cli.control_channel_id() {
        reflect(
            hook,
            &mut server,
            &mut client,
            id,
            &[hx("10000000 03000000 03010000 00000000")],
        );
    }
    dvc_final(&server)
}

#[test]
fn sweep_rdpevor_server() {
    scenario_sweep("rdpevor_server", 32 << 20, 100, None, evor_run);
}

// ---------------------------------------------------------------------------------------------
// rdpepnp_server
// ---------------------------------------------------------------------------------------------

use std::collections::VecDeque;

use rdpkit::rdpepnp::{
    CreateFile, DeviceDescription, INFO_CHANNEL_NAME as PNP_INFO, IO_CHANNEL_NAME as PNP_IO,
    PnpBackend, PnpClient, PnpDevice, PnpLimits, Reply as PnpReply, multisz_encode,
};
use rdpkit::rdpepnp_server::{PnpOpen, PnpServer, PnpServerLimits};

struct PnpMock {
    pending_reads: VecDeque<bool>,
}

impl PnpBackend for PnpMock {
    fn create(&mut self, _channel_id: u32, _request: &CreateFile) -> Result<(), u32> {
        Ok(())
    }
    fn read(
        &mut self,
        _channel_id: u32,
        _request_id: u32,
        max: usize,
        _offset: u64,
    ) -> PnpReply<Vec<u8>> {
        if self.pending_reads.pop_front() == Some(true) {
            PnpReply::Pending
        } else {
            PnpReply::Ready(Ok(vec![0x2d; max.min(64)]))
        }
    }
    fn write(&mut self, _c: u32, _r: u32, _offset: u64, data: &[u8]) -> Result<u32, u32> {
        Ok(u32::try_from(data.len()).unwrap_or(0))
    }
    fn io_control(
        &mut self,
        _c: u32,
        _r: u32,
        _code: u32,
        input: &[u8],
        max_output: usize,
    ) -> PnpReply<Vec<u8>> {
        PnpReply::Ready(Ok(input.iter().copied().take(max_output).collect()))
    }
}

fn pnp_device(id: u32) -> DeviceDescription {
    DeviceDescription {
        client_device_id: id,
        interface_guids: vec![[7; 16]],
        hardware_id: multisz_encode(&["WUDF\\LB"]),
        compatibility_id: Vec::new(),
        device_description: utf16("Ts Fake Device"),
        custom_flag: 2,
        container_id: None,
        device_caps: None,
    }
}

fn pnp_run(hook: &mut Hook<'_>, io_version: u16) -> Option<String> {
    let cli = PnpClient::with_limits(PnpLimits::default());
    let mut client = DvcManager::new(DvcLimits::default());
    client
        .register(PNP_INFO, cli.info_handler())
        .expect("register info");
    client
        .register(PNP_IO, cli.io_handler())
        .expect("register io");
    cli.add_device(
        PnpDevice {
            description: pnp_device(4),
        },
        Box::new(PnpMock {
            pending_reads: VecDeque::from([false, true, true]),
        }),
    )
    .expect("device");
    let limits = PnpServerLimits {
        io_version,
        ..PnpServerLimits::default()
    };
    let srv = PnpServer::with_limits(limits);
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let (info, out) = server
        .create_channel(PNP_INFO, 0, srv.info_handler())
        .expect("create info");
    let mut ctx = Ctx::default();
    let io_channels = RefCell::new(Vec::<u32>::new());
    let mut side = |_: &mut DvcServerManager| Vec::new();
    let mut cside = || {
        let mut v = Vec::new();
        if let Some(id) = cli.info_channel_id() {
            v.extend(cli.take_info_outgoing().into_iter().map(|d| (id, d)));
        }
        for &ch in io_channels.borrow().iter() {
            v.extend(cli.take_outgoing(ch).into_iter().map(|d| (ch, d)));
        }
        v
    };
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    let mut first = vec![caps];
    first.extend(out);
    settle!(first);
    srv.user_logged_on();
    settle!(Vec::new());
    let Some(handler) = step(hook, "io handler", srv.io_handler(PnpOpen::dump(4))) else {
        return dvc_final(&server);
    };
    let Some((io, out)) = step(hook, "create io", server.create_channel(PNP_IO, 0, handler)) else {
        return dvc_final(&server);
    };
    io_channels.borrow_mut().push(io);
    settle!(out);
    step(hook, "read", srv.read(io, 8, 0));
    step(hook, "write", srv.write(io, 0, &pattern(3, 1, 40)));
    step(
        hook,
        "ioctl",
        srv.io_control(io, 0x0022_4024, &pattern(5, 1, 12), 16),
    );
    settle!(Vec::new());
    let r = step(hook, "pending read", srv.read(io, 8, 0));
    settle!(Vec::new());
    if let Some(r) = r {
        let _ = srv.cancel(io, r);
    }
    for i in 0..4u32 {
        let _ = srv.read(io, 4 + i, u64::from(i));
    }
    settle!(Vec::new());
    step(hook, "close", srv.close_file(io));
    settle!(Vec::new());
    let _ = srv.devices();
    if srv.take_events().len() > limits.max_events {
        return Some("events above the bound".into());
    }
    if srv.pending(io) > limits.max_pending {
        return Some("requests pending above the bound".into());
    }
    let seeds = ctx.seen.clone();
    reflect(hook, &mut server, &mut client, info, &seeds);
    reflect(hook, &mut server, &mut client, io, &seeds);
    dvc_final(&server)
}

#[test]
fn sweep_rdpepnp_server() {
    scenario_sweep("rdpepnp_server", 32 << 20, 100, None, |h| pnp_run(h, 4));
}

#[test]
fn sweep_rdpepnp_server_io_v6() {
    scenario_sweep("rdpepnp_server/io-v6", 32 << 20, 60, None, |h| {
        pnp_run(h, 6)
    });
}

// ---------------------------------------------------------------------------------------------
// rdpexps_server
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpexps::{
    DRIVER_CHANNEL_NAME as XPS_DRIVER, Outcome, Request, Response,
    TICKET_CHANNEL_NAME as XPS_TICKET, XpsBackend, XpsClient, XpsLimits,
};
use rdpkit::rdpexps_server::{XpsServer, XpsServerLimits};

const XPS_PRINTER: u32 = 13;

struct XpsMock;

impl XpsBackend for XpsMock {
    fn handle(&mut self, _printer_id: u32, request: &Request) -> Outcome {
        let r = match request {
            Request::InitPrinter { .. } => Response::InitPrinter { result: 0 },
            Request::GetAllDevCaps => Response::GetAllDevCaps {
                caps: vec![],
                result: 0,
            },
            Request::GetDeviceCap { .. } => Response::GetDeviceCap {
                return_value: 1,
                output_buffer: vec![1, 2, 3],
                result: 0,
            },
            Request::DocProperties { .. } => Response::DocProperties {
                return_value: 1,
                error_code: 0,
                out_devmode: vec![5; 16],
                result: 0,
            },
            Request::AsyncPrinterProps { .. } => Response::AsyncPrinterProps { result: 0 },
            Request::AsyncDocProps { .. } => Response::AsyncDocProps { result: 0 },
            Request::CancelAsyncPrinterProps => Response::CancelAsyncPrinterProps { result: 0 },
            Request::MoveDocProperties { .. } => Response::MoveDocProperties { result: 0 },
            Request::GetSupportedVersions { .. } => Response::GetSupportedVersions {
                versions: vec![1],
                result: 0,
            },
            Request::BindPrinter { .. } => Response::BindPrinter {
                options: 0,
                devmode_flags: 0x0380_f60f,
                namespaces: vec![],
                result: 0,
            },
            Request::QueryDevNs => Response::QueryDevNs {
                default_namespace: Some("urn:ns".into()),
                result: 0,
            },
            Request::PrintTicketToDevmode { .. } => Response::PrintTicketToDevmode {
                devmode_out: vec![9, 9, 9],
                result: 0,
            },
            Request::DevmodeToPrintTicket { .. } => Response::DevmodeToPrintTicket {
                print_ticket: None,
                result: 0,
            },
            Request::PrintCaps => Response::PrintCaps {
                capabilities: Some(b"<caps/>".to_vec()),
                result: 0,
            },
            Request::PrintCapsFromPrintTicket { .. } => Response::PrintCapsFromPrintTicket {
                capabilities: None,
                result: 0,
            },
            Request::ValidatePrintTicket { .. } => Response::ValidatePrintTicket {
                print_ticket: Some(b"<ok/>".to_vec()),
                result: 0,
            },
            _ => return Outcome::Unsupported,
        };
        Outcome::Response(r)
    }
}

fn xps_run(hook: &mut Hook<'_>) -> Option<String> {
    let cli = XpsClient::with_limits(Box::new(XpsMock), XpsLimits::default());
    cli.add_printer(XPS_PRINTER).expect("printer");
    let mut client = DvcManager::new(DvcLimits::default());
    client
        .register(XPS_DRIVER, cli.driver_handler())
        .expect("driver");
    client
        .register(XPS_TICKET, cli.ticket_handler())
        .expect("ticket");
    let limits = XpsServerLimits::default();
    let srv = XpsServer::with_limits(limits);
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let caps = server.start().expect("start");
    let mut ctx = Ctx::default();
    let channels = RefCell::new(Vec::<u32>::new());
    let mut side = |_: &mut DvcServerManager| Vec::new();
    let mut cside = || {
        let mut v = Vec::new();
        for &ch in channels.borrow().iter() {
            v.extend(cli.take_outgoing(ch).into_iter().map(|d| (ch, d)));
        }
        v
    };
    macro_rules! settle {
        ($first:expr) => {
            if let Some(v) = dvc_settle(
                hook,
                &mut server,
                &mut client,
                $first,
                &mut side,
                &mut cside,
                &mut ctx,
            ) {
                return Some(v);
            }
        };
    }
    settle!(vec![caps]);
    let handler = srv.driver_handler(XPS_PRINTER).expect("driver handler");
    let Some((drv, out)) = step(
        hook,
        "create driver",
        server.create_channel(XPS_DRIVER, 0, handler),
    ) else {
        return dvc_final(&server);
    };
    channels.borrow_mut().push(drv);
    settle!(out);
    let handler = srv.ticket_handler(XPS_PRINTER).expect("ticket handler");
    let Some((tkt, out)) = step(
        hook,
        "create ticket",
        server.create_channel(XPS_TICKET, 0, handler),
    ) else {
        return dvc_final(&server);
    };
    channels.borrow_mut().push(tkt);
    settle!(out);
    let ticket = b"<PrintTicket/>".to_vec();
    macro_rules! call {
        ($ch:expr, $req:expr) => {
            step(hook, "call", srv.call($ch, $req));
            settle!(Vec::new());
        };
    }
    call!(
        tkt,
        Request::GetSupportedVersions {
            client_printer_id: XPS_PRINTER
        }
    );
    call!(
        tkt,
        Request::BindPrinter {
            client_printer_id: XPS_PRINTER,
            version: 1
        }
    );
    call!(tkt, Request::QueryDevNs);
    call!(
        tkt,
        Request::PrintTicketToDevmode {
            print_ticket: ticket.clone(),
            devmode_in: vec![1, 2]
        }
    );
    call!(
        tkt,
        Request::DevmodeToPrintTicket {
            devmode_in: vec![1],
            print_ticket: ticket.clone()
        }
    );
    call!(tkt, Request::PrintCaps);
    call!(
        tkt,
        Request::PrintCapsFromPrintTicket {
            print_ticket: ticket.clone()
        }
    );
    call!(
        tkt,
        Request::ValidatePrintTicket {
            print_ticket: ticket
        }
    );
    call!(
        drv,
        Request::InitPrinter {
            client_printer_id: XPS_PRINTER
        }
    );
    call!(drv, Request::GetAllDevCaps);
    call!(
        drv,
        Request::GetDeviceCap {
            devmode_in: vec![],
            device_cap: 0x0b,
            input_buffer_size: 0
        }
    );
    call!(
        drv,
        Request::DocProperties {
            f_mode: 2,
            h_server_window: 0,
            devmode_in: vec![],
            output_devmode_size_provided: 0x0001_0000
        }
    );
    let callback = srv.new_callback_id(drv).unwrap_or(1);
    call!(
        drv,
        Request::AsyncPrinterProps {
            flags: 1,
            h_server_window: 0x0021_0116,
            reserved: 1,
            callback
        }
    );
    let _ = cli.finish_printer_props(drv, callback, 1, 0);
    settle!(Vec::new());
    call!(
        drv,
        Request::AsyncDocProps {
            f_mode: 2,
            h_server_window: 0,
            devmode_in: vec![],
            output_devmode_size: 16,
            reserved: 1,
            callback: 3
        }
    );
    let _ = cli.finish_doc_props(drv, 3, 1, 0, vec![7; 8]);
    settle!(Vec::new());
    call!(drv, Request::CancelAsyncPrinterProps);
    call!(
        drv,
        Request::MoveDocProperties {
            x_pos: 10,
            y_pos: 20
        }
    );
    let _ = srv.release(drv, callback);
    let _ = srv.take_events();
    if srv.pending(drv) > limits.max_pending {
        return Some("requests pending above the bound".into());
    }
    let seeds = ctx.seen.clone();
    reflect(hook, &mut server, &mut client, drv, &seeds);
    reflect(hook, &mut server, &mut client, tkt, &seeds);
    let _ = srv.close_channel(drv);
    dvc_final(&server)
}

#[test]
fn sweep_rdpexps_server() {
    scenario_sweep("rdpexps_server", 32 << 20, 40, None, xps_run);
}

// ---------------------------------------------------------------------------------------------
// Shared by the session and channel host sweeps
// ---------------------------------------------------------------------------------------------

use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};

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

// ---------------------------------------------------------------------------------------------
// rdpdr_server with the device servers: scard_server, rdpepc_server, rdpesp_server, against
// rdpdr::Session with the attached devices
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::{DeferredResult, NoDrives, NtStatus, Policy as DrPolicy, Session as DrSession};
use rdpkit::rdpdr_server::{Server as DrServer, ServerEvent as DrServerEvent, ServerPolicy};
use rdpkit::rdpepc::{self, PrinterAnnounce, PrinterBackend, PrinterClient};
use rdpkit::rdpepc_server::{PrinterServer, PrinterServerPolicy};
use rdpkit::rdpesp::{
    self, PortBackend, PortClient, PortDevice, PortKind, Reply as PortReply, ioctl as port_ioctl,
};
use rdpkit::rdpesp_server::{PortServer, PortServerPolicy};
use rdpkit::scard::{
    Blocking, Bytes, CardState, CardStatus, Charset, IoRequest, ReaderStateCall, ReaderStateReturn,
    Return, ScardClient, ScardCode, ScardContext, ScardDevice, ScardHandle, SmartCardBackend,
    TransmitResponse, scope,
};
use rdpkit::scard_server::{ScardServer, ScardServerPolicy, calls};

const SCARD: u32 = 20;
const PRN: u32 = 2;
const XPS_PRN: u32 = 3;
const COM2: u32 = 4;
const LPT1: u32 = 5;

struct Reader {
    names: Vec<String>,
    next_context: u8,
}

impl SmartCardBackend for Reader {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        self.next_context += 1;
        ScardContext::new(&[0, 0, self.next_context, 0xCD]).map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        Ok(())
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        Ok(())
    }
    fn list_readers(
        &mut self,
        _c: &ScardContext,
        _groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        Ok(self.names.clone())
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        Ok(readers
            .iter()
            .map(|r| ReaderStateReturn {
                current_state: r.current_state,
                event_state: 0x22,
                atr: Bytes::from(&[0x3B, 0x00][..]),
            })
            .collect())
    }
    fn get_status_change_deferred(
        &mut self,
        c: &ScardContext,
        t: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        if t == 0xFFFF_FFFF {
            Blocking::Pending
        } else {
            Blocking::Ready(self.get_status_change(c, t, readers))
        }
    }
    fn connect(
        &mut self,
        c: &ScardContext,
        reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        if !self.names.iter().any(|n| n == reader) {
            return Err(ScardCode::E_UNKNOWN_READER);
        }
        Ok((
            ScardHandle::new(c.clone(), &[0, 0, 7, 0xEA]).map_err(|_| ScardCode::E_NO_MEMORY)?,
            1,
        ))
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        Ok(2)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        Ok(())
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        Ok(CardState {
            state: 6,
            protocol: 1,
            atr: Bytes::from(&[0x3B, 0x16][..]),
        })
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        Ok(CardStatus {
            reader_names: self.names.iter().take(1).cloned().collect(),
            state: 6,
            protocol: 1,
            atr: Bytes::from(&[0x3B, 0x16][..]),
        })
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &IoRequest,
        send: &[u8],
        _recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        let mut data = send.iter().rev().copied().collect::<Vec<u8>>();
        data.extend([0x90, 0x00]);
        Ok(TransmitResponse {
            recv_pci: None,
            data: Bytes(data),
        })
    }
    fn control(&mut self, _h: &ScardHandle, code: u32, input: &[u8]) -> Result<Vec<u8>, ScardCode> {
        let mut v = code.to_le_bytes().to_vec();
        v.extend_from_slice(input);
        Ok(v)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, id: u32) -> Result<Vec<u8>, ScardCode> {
        Ok(id.to_le_bytes().to_vec())
    }
}

struct PrnMock;

impl PrinterBackend for PrnMock {
    fn open(&mut self, _printer_id: u32, _file_id: u32, _xps: bool) -> Result<(), NtStatus> {
        Ok(())
    }
    fn write(
        &mut self,
        _printer_id: u32,
        _file_id: u32,
        _xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus> {
        Ok(data.len() / 2 + 1)
    }
    fn close(&mut self, _printer_id: u32, _file_id: u32) -> Result<(), NtStatus> {
        Ok(())
    }
}

struct ComMock;

impl PortBackend for ComMock {
    fn open(&mut self, _file_id: u32) -> Result<(), NtStatus> {
        Ok(())
    }
    fn close(&mut self, _file_id: u32) {}
    fn read(&mut self, _file_id: u32, max: usize) -> PortReply<Vec<u8>> {
        PortReply::Ready(Ok(vec![0x5A; max.min(300)]))
    }
    fn write(&mut self, _file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        Ok(data.len())
    }
    fn control(
        &mut self,
        _file_id: u32,
        code: u32,
        _input: &[u8],
        _max_output: usize,
    ) -> PortReply<Vec<u8>> {
        match code {
            port_ioctl::IOCTL_SERIAL_GET_BAUD_RATE => PortReply::Ready(Ok(vec![0x80, 0x25, 0, 0])),
            port_ioctl::IOCTL_SERIAL_WAIT_ON_MASK => PortReply::Pending,
            _ => PortReply::Ready(Ok(Vec::new())),
        }
    }
}

/// Deliver PDUs between the channel server and the client session until quiet. The client's PDUs go
/// through the hook; each server event goes to `on_event`, which returns the PDUs it wants sent. Work is
/// bounded: a pair that does not go quiet, or exchanges more than 64 MiB, is a finding.
fn dr_pump(
    hook: &mut Hook<'_>,
    srv: &mut DrServer,
    cli: &mut DrSession<NoDrives>,
    mut to_client: Vec<Vec<u8>>,
    mut to_server: Vec<Vec<u8>>,
    on_event: &mut dyn FnMut(&mut DrServer, &DrServerEvent) -> Vec<Vec<u8>>,
    sent: &mut usize,
) -> Option<String> {
    for _ in 0..200 {
        if to_client.is_empty() && to_server.is_empty() {
            return None;
        }
        for p in to_client.drain(..) {
            *sent += p.len();
            if let Ok(o) = cli.receive(&p) {
                to_server.extend(o.send);
            }
        }
        for p in std::mem::take(&mut to_server) {
            let m = hook.msg(&p);
            *sent += m.len();
            if let Ok(o) = srv.receive(&m) {
                to_client.extend(o.send);
                for ev in &o.events {
                    to_client.extend(on_event(srv, ev));
                }
            }
        }
        if *sent > 64 << 20 {
            return Some(format!("{sent} octets exchanged"));
        }
    }
    Some("the two ends never go quiet".into())
}

fn dr_session(scard: bool, printer: bool, port: bool) -> DrSession<NoDrives> {
    let mut cli = DrSession::new(
        NoDrives,
        DrPolicy {
            computer_name: "RDPKIT".into(),
            ..DrPolicy::default()
        },
        vec![],
    )
    .expect("session");
    if scard {
        cli.attach_device(ScardDevice::new(
            SCARD,
            ScardClient::new(Reader {
                names: vec!["Reader 0".into(), "Reader 1".into()],
                next_context: 0,
            }),
        ))
        .expect("scard");
    }
    if printer {
        let mut c = PrinterClient::new(PrnMock);
        let mut a = PrinterAnnounce::new(PRN, 1, "Generic / Text Only", "Office").expect("printer");
        a.flags = rdpepc::flags::DEFAULTPRINTER;
        a.cached_config = vec![9, 8, 7];
        c.add_printer(a).expect("add");
        let mut b = PrinterAnnounce::new(XPS_PRN, 2, "Microsoft XPS", "Archive").expect("xps");
        b.flags = rdpepc::flags::XPSFORMAT;
        c.add_printer(b).expect("add");
        cli.attach_device(c).expect("printer");
    }
    if port {
        cli.attach_device(
            PortDevice::new(PortClient::new(PortKind::Serial, COM2, ComMock), "COM2").expect("com"),
        )
        .expect("com");
        cli.attach_device(
            PortDevice::new(PortClient::new(PortKind::Parallel, LPT1, ComMock), "LPT1")
                .expect("lpt"),
        )
        .expect("lpt");
    }
    cli
}

fn sc_ctx() -> ScardContext {
    ScardContext::new(&[0, 0, 1, 0xCD]).expect("context")
}

fn sc_handle() -> ScardHandle {
    ScardHandle::new(sc_ctx(), &[0, 0, 7, 0xEA]).expect("handle")
}

fn sc_reader_state() -> ReaderStateCall {
    ReaderStateCall {
        reader: "Reader 0".into(),
        current_state: 0x10,
        event_state: 0,
        atr: Bytes::from(&[0x3B, 0x16][..]),
    }
}

/// Which device servers a run uses.
#[derive(Clone, Copy)]
struct Use {
    scard: bool,
    printer: bool,
    port: bool,
}

fn dr_run(hook: &mut Hook<'_>, u: Use) -> Option<String> {
    let mut srv = DrServer::new(ServerPolicy {
        user_logged_on: true,
        ..ServerPolicy::default()
    })
    .expect("server");
    let mut cli = dr_session(u.scard, u.printer, u.port);
    let sp = ScardServerPolicy {
        strict_handles: false,
        max_outstanding: 16,
        ..ScardServerPolicy::default()
    };
    let max_outstanding = sp.max_outstanding;
    let mut sc = ScardServer::new(SCARD, sp).expect("scard server");
    let pp = PrinterServerPolicy::default();
    let mut ps = PrinterServer::new(pp).expect("printer server");
    let mut pt = PortServer::new(PortServerPolicy::default()).expect("port server");
    let mut sent = 0usize;
    let now = 0u64;
    macro_rules! pump {
        ($c:expr, $s:expr) => {{
            let mut on = |srv: &mut DrServer, ev: &DrServerEvent| {
                let mut out = Vec::new();
                if u.scard {
                    if let Ok(o) = sc.on_event(srv, now, ev) {
                        out.extend(o.send);
                    }
                }
                if u.printer {
                    out.extend(ps.on_event(srv, now, ev).send);
                }
                if u.port {
                    let _ = pt.on_event(ev);
                }
                out
            };
            if let Some(v) = dr_pump(hook, &mut srv, &mut cli, $c, $s, &mut on, &mut sent) {
                return Some(v);
            }
        }};
    }
    let first = step(hook, "start", srv.start())?.send;
    pump!(first, Vec::new());
    // The smart card: a context, readers, blocking waits completed by the client later, a cancel storm.
    if u.scard {
        let mut ids = Vec::new();
        macro_rules! sc_send {
            ($call:expr) => {{
                if let Some((id, o)) = step(hook, "scard send", sc.send(&mut srv, now, $call)) {
                    ids.push(id);
                    pump!(o.send, Vec::new());
                }
            }};
        }
        if let Some((_, o)) = step(hook, "scard open", sc.open(&mut srv, now)) {
            pump!(o.send, Vec::new());
        }
        sc_send!(calls::establish_context(scope::SCARD_SCOPE_SYSTEM));
        sc_send!(calls::list_readers(&sc_ctx(), &[], Charset::Ascii));
        if let Some((_, o)) = step(
            hook,
            "scard small buffer",
            sc.send_with(
                &mut srv,
                now,
                calls::list_readers(&sc_ctx(), &[], Charset::Ascii),
                Some(4),
            ),
        ) {
            pump!(o.send, Vec::new());
        }
        sc_send!(calls::get_status_change(
            &sc_ctx(),
            0,
            vec![sc_reader_state()],
            Charset::Ascii
        ));
        // A storm of blocking waits (held by the client), some completed with the answer, then a Cancel.
        let first_wait = ids.len();
        // More blocking waits than the policy allows outstanding: the surplus is refused.
        for _ in 0..24 {
            if let Ok((id, o)) = sc.send(
                &mut srv,
                now,
                calls::get_status_change(
                    &sc_ctx(),
                    0xFFFF_FFFF,
                    vec![sc_reader_state()],
                    Charset::Ascii,
                ),
            ) {
                ids.push(id);
                pump!(o.send, Vec::new());
            }
            if sc.outstanding() > max_outstanding {
                return Some(format!("{} smart card calls outstanding", sc.outstanding()));
            }
        }
        let done = Return::StatusChange {
            code: ScardCode::S_SUCCESS,
            readers: vec![ReaderStateReturn {
                current_state: 0x10,
                event_state: 0x122,
                atr: Bytes::from(&[0x3B, 0x16][..]),
            }],
        };
        let waits: Vec<u32> = ids[first_wait..].to_vec();
        for (i, id) in waits.iter().enumerate().take(6) {
            if let Ok(o) = cli.complete_request(SCARD, *id, DeferredResult::Scard(done.clone())) {
                pump!(Vec::new(), o.send);
            }
            // The same completion twice, and one for a call that was never made: refused.
            if i % 2 == 0 {
                let _ = cli.complete_request(SCARD, *id, DeferredResult::Scard(done.clone()));
                let _ =
                    cli.complete_request(SCARD, 9000 + i as u32, DeferredResult::Data(Ok(vec![1])));
            }
        }
        sc_send!(calls::cancel(&sc_ctx()));
        for i in 0..8 {
            sc_send!(calls::get_status_change(
                &sc_ctx(),
                0xFFFF_FFFF,
                vec![sc_reader_state()],
                Charset::Ascii
            ));
            if i % 3 == 2 {
                sc_send!(calls::cancel(&sc_ctx()));
            }
        }
        sc_send!(calls::connect(&sc_ctx(), "Reader 0", 2, 3, Charset::Ascii));
        sc_send!(calls::connect(&sc_ctx(), "No reader", 2, 3, Charset::Ascii));
        let h = sc_handle();
        sc_send!(calls::status(&h, Charset::Ascii));
        sc_send!(calls::state(&h));
        sc_send!(calls::begin_transaction(&h));
        sc_send!(calls::transmit(&h, 1, &[0x00, 0xA4, 0x04, 0x00], 256));
        sc_send!(calls::control(&h, 0x0031_0000, &[1, 2, 3], 64));
        sc_send!(calls::get_attrib(&h, 0x0001_0100));
        sc_send!(calls::end_transaction(&h, 0));
        sc_send!(calls::disconnect(&h, 0));
        sc_send!(calls::release_context(&sc_ctx()));
        if let Some((_, o)) = step(hook, "scard close", sc.close(&mut srv, now)) {
            pump!(o.send, Vec::new());
        }
        if sc.outstanding() > max_outstanding {
            return Some(format!("{} smart card calls outstanding", sc.outstanding()));
        }
        let t = sc.terminate();
        let _ = t.send;
    }
    // The printers: an ordinary job, a job larger than one write, an XPS job.
    if u.printer {
        let jobs = [(PRN, false, 70_000usize), (XPS_PRN, true, 700)];
        for (printer, xps, len) in jobs {
            if let Some((job, o)) = step(hook, "open job", ps.open_job(&mut srv, now, printer, xps))
            {
                pump!(o.send, Vec::new());
                if let Some(o) = step(
                    hook,
                    "write",
                    ps.write(&mut srv, now, job, &pattern(7, 3, len)),
                ) {
                    pump!(o.send, Vec::new());
                }
                pump!(Vec::new(), Vec::new());
                if let Ok(o) = ps.close_job(&mut srv, now, job) {
                    pump!(o.send, Vec::new());
                }
            }
        }
        if ps.jobs() > pp.max_jobs {
            return Some(format!("{} jobs", ps.jobs()));
        }
        let _ = ps.terminate();
    }
    // The ports: serial and parallel, reads, writes, every control code, and a wait that never ends.
    if u.port {
        let mut files = Vec::new();
        for dev in [COM2, LPT1] {
            if let Some((_, o)) = step(hook, "open port", pt.open(&mut srv, now, dev)) {
                pump!(o.send, Vec::new());
                for f in 1..=3u32 {
                    if pt.is_open(dev, f) {
                        files.push((dev, f));
                    }
                }
            }
        }
        for (dev, file) in files {
            if let Ok((_, o)) = pt.write(&mut srv, now, dev, file, &pattern(3, 1, 520)) {
                pump!(o.send, Vec::new());
            }
            if let Ok((_, o)) = pt.read(&mut srv, now, dev, file, 400) {
                pump!(o.send, Vec::new());
            }
            for (code, _, _) in rdpesp::IOCTLS {
                if let Ok((_, o)) = pt.control(&mut srv, now, dev, file, code, &[1, 0, 0, 0], 8) {
                    pump!(o.send, Vec::new());
                }
            }
            if let Ok((_, o)) = pt.close(&mut srv, now, dev, file) {
                pump!(o.send, Vec::new());
            }
        }
        if pt.outstanding() > PortServerPolicy::default().max_outstanding {
            return Some(format!("{} port requests outstanding", pt.outstanding()));
        }
        pt.terminate();
    }
    if srv.outstanding() > ServerPolicy::default().max_outstanding {
        return Some("requests outstanding above the bound".into());
    }
    if srv.open_files() > ServerPolicy::default().max_open_files {
        return Some("open files above the bound".into());
    }
    let _ = format!("{srv:?}");
    let _ = srv.terminate();
    None
}

#[test]
fn sweep_scard_server() {
    let u = Use {
        scard: true,
        printer: false,
        port: false,
    };
    scenario_sweep("scard_server", 32 << 20, 25, None, |h| dr_run(h, u));
}

#[test]
fn sweep_rdpepc_server() {
    let u = Use {
        scard: false,
        printer: true,
        port: false,
    };
    scenario_sweep("rdpepc_server", 64 << 20, 25, None, |h| dr_run(h, u));
}

#[test]
fn sweep_rdpesp_server() {
    let u = Use {
        scard: false,
        printer: false,
        port: true,
    };
    scenario_sweep("rdpesp_server", 32 << 20, 50, None, |h| dr_run(h, u));
}

#[test]
fn sweep_rdpdr_attached_devices() {
    let u = Use {
        scard: true,
        printer: true,
        port: true,
    };
    scenario_sweep("rdpdr/attached", 64 << 20, 6, None, |h| dr_run(h, u));
}

// ---------------------------------------------------------------------------------------------
// server_channel_host: a ServerSession with every adapter against the client Session and ChannelHost
// ---------------------------------------------------------------------------------------------

use std::any::Any;

use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
use rdpkit::channel_host::{
    ChannelHost, ClipChannel, DriveChannel, DvcChannel, RailChannel, SndChannel,
};
use rdpkit::clip::CB_USE_LONG_FORMAT_NAMES;
use rdpkit::clip_session::{self, ClipSession, Role};
use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet, Color32, PixelFormat, Rect16};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
use rdpkit::egfx_server::{EgfxServer, ServerConfig as EgfxServerConfig};
use rdpkit::info::Password;
use rdpkit::mcs::ConnectInitial;
use rdpkit::rail::{
    self, ClientExec, ClientPdu as RailClientPdu, ExecResult, RailClient, RemoteProgramsCaps,
    ServerPdu as RailServerPdu, WString, WindowInfo, WindowListCaps, WindowOrder,
};
use rdpkit::rail_server::{self, RailServer};
use rdpkit::rdpdr::{
    self, DriveBackend, DriveSpec, OpenRequest as DriveOpen, RequestBody, WriteOffset,
};
use rdpkit::rdpdr_server::{self, Server as DriveServer};
use rdpkit::rdpsnd::{self, SndClient, SndServer};
use rdpkit::server_channel_host::{
    ClipServerChannel, DriveServerChannel, DvcServerChannel, EgfxServerHandler, RailServerChannel,
    ServerChannelHost, SndServerChannel,
};
use rdpkit::server_session::{PROTOCOL_SSL, ServerConfig, ServerSession, ServerState};
use rdpkit::session::{Config, Session, State, client_info, default_capabilities};
use rdpkit::x224::{ConnectionRequest, NegReq};

struct MemDrive;

impl DriveBackend for MemDrive {
    type Handle = String;

    fn open(&mut self, r: &DriveOpen) -> Result<String, rdpdr::NtStatus> {
        let p = r.path.to_backslash_string();
        if !r.path.is_root() && p != "\\hello.txt" {
            return Err(rdpdr::NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        Ok(p)
    }
    fn close(&mut self, _h: String, _delete: bool) -> Result<(), rdpdr::NtStatus> {
        Ok(())
    }
    fn read(
        &mut self,
        _h: &mut String,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, rdpdr::NtStatus> {
        let n = (length as usize).min(5000usize.saturating_sub(offset as usize));
        Ok(pattern(3, 1, n))
    }
    fn write(
        &mut self,
        _h: &mut String,
        _at: WriteOffset,
        _d: &[u8],
    ) -> Result<u32, rdpdr::NtStatus> {
        Err(rdpdr::NtStatus::NOT_SUPPORTED)
    }
}

struct HostEcho;

impl DvcHandler for HostEcho {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        vec![data.to_vec()]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

#[derive(Default)]
struct HostServerEcho {
    got: usize,
    say: Vec<Vec<u8>>,
}

impl DvcServerHandler for HostServerEcho {
    fn open(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        vec![b"hello".to_vec()]
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.got += data.len();
        Vec::new()
    }
    fn close(&mut self, _channel_id: u32) {}
    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.say)
    }
    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

fn pcm_fmt() -> rdpsnd::AudioFormat {
    rdpsnd::AudioFormat::pcm(2, 44100, 16).expect("pcm")
}

fn host_pair(rail_server_on: bool) -> (ChannelHost, ServerChannelHost, u32, Vec<CapabilitySet>) {
    let mut chost = ChannelHost::new();
    chost
        .attach(
            "RDPSND",
            Box::new(SndChannel::new(
                SndClient::new(rdpsnd::Policy {
                    formats: vec![pcm_fmt()],
                    ..rdpsnd::Policy::default()
                })
                .expect("snd"),
            )),
        )
        .expect("attach");
    chost
        .attach(
            "CLIPRDR",
            Box::new(ClipChannel::new(
                ClipSession::new(
                    Role::Client,
                    clip_session::Policy {
                        general_flags: CB_USE_LONG_FORMAT_NAMES,
                        ..clip_session::Policy::default()
                    },
                )
                .expect("clip"),
            )),
        )
        .expect("attach");
    chost
        .attach(
            "RDPDR",
            Box::new(DriveChannel::new(
                rdpdr::Session::new(
                    MemDrive,
                    rdpdr::Policy::default(),
                    vec![DriveSpec {
                        device_id: 3,
                        name: "Share".into(),
                        read_only: true,
                    }],
                )
                .expect("rdpdr"),
            )),
        )
        .expect("attach");
    let egfx_client = EgfxClient::new(
        EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).expect("egfx"),
    );
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"echo", Box::new(HostEcho)).expect("echo");
    m.register(
        egfx::CHANNEL_NAME,
        egfx_client.handler_with_initial_messages(),
    )
    .expect("egfx");
    chost
        .attach("drdynvc", Box::new(DvcChannel::new(m)))
        .expect("attach");
    let mut shost = ServerChannelHost::new();
    shost
        .attach(
            "RDPSND",
            Box::new(SndServerChannel::new(
                SndServer::new(rdpsnd::ServerPolicy {
                    formats: vec![pcm_fmt()],
                    formats_timeout_ms: Some(5000),
                    ..rdpsnd::ServerPolicy::default()
                })
                .expect("snd server"),
            )),
        )
        .expect("attach");
    shost
        .attach(
            "CLIPRDR",
            Box::new(ClipServerChannel::new(
                ClipSession::new(
                    Role::Server,
                    clip_session::Policy {
                        general_flags: CB_USE_LONG_FORMAT_NAMES,
                        ..clip_session::Policy::default()
                    },
                )
                .expect("clip server"),
            )),
        )
        .expect("attach");
    shost
        .attach(
            "RDPDR",
            Box::new(DriveServerChannel::new(
                DriveServer::new(rdpdr_server::ServerPolicy::default()).expect("drive server"),
            )),
        )
        .expect("attach");
    let mut dvc = DvcServerChannel::new(DvcServerManager::new(DvcServerLimits::default()));
    dvc.create_channel(b"echo", 0, Box::new(HostServerEcho::default()))
        .expect("echo");
    let egfx_id = dvc
        .create_channel(
            egfx::CHANNEL_NAME,
            0,
            Box::new(EgfxServerHandler::new(EgfxServer::new(
                EgfxServerConfig::new(),
            ))),
        )
        .expect("egfx");
    shost.attach("drdynvc", Box::new(dvc)).expect("attach");
    let mut caps = default_capabilities(1024, 768);
    if rail_server_on {
        chost
            .attach(
                "RAIL",
                Box::new(RailChannel::new(RailClient::new(rail::Policy {
                    build_number: 7601,
                    ..rail::Policy::default()
                }))),
            )
            .expect("attach");
        let server = RailServer::new(rail_server::ServerPolicy {
            build_number: 9600,
            enhanced_remote_app: true,
            ..rail_server::ServerPolicy::default()
        });
        let (srp, swl) = server.demand_active_caps();
        for (t, e) in [
            (CAPSTYPE_RAIL, srp.encode().expect("rail caps")),
            (CAPSTYPE_WINDOW, swl.encode().expect("window caps")),
        ] {
            caps.push(CapabilitySet::Unknown {
                cap_type: t,
                data: e[4..].to_vec(),
            });
        }
        shost
            .attach("RAIL", Box::new(RailServerChannel::new(server)))
            .expect("attach");
    }
    (chost, shost, egfx_id, caps)
}

fn host_client_session(chost: &ChannelHost, rail_on: bool) -> Session {
    let initial = ConnectInitial::decode(&initial_dump()).expect("initial");
    let config = Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_SSL,
            }),
            correlation_id: None,
        },
        connect_initial: initial,
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    };
    let mut s = Session::new(config).expect("session");
    s.set_client_info(client_info("DOM", "alice", Password::new("pw")))
        .expect("info");
    chost.configure(&mut s).expect("configure");
    if rail_on {
        s.set_remote_programs(
            RemoteProgramsCaps {
                rail_support_level: rail::level::SUPPORTED | rail::level::HANDSHAKE_EX_SUPPORTED,
            },
            WindowListCaps {
                wnd_support_level: rail::window_level::SUPPORTED_EX,
                num_icon_caches: 3,
                num_icon_cache_entries: 12,
            },
            false,
        )
        .expect("remote programs");
    }
    s
}

struct HostRig {
    client: Session,
    server: ServerSession,
    chost: ChannelHost,
    shost: ServerChannelHost,
    cut: usize,
    fed: usize,
    both_ways: bool,
    host_errors: usize,
}

impl HostRig {
    fn feed_server(&mut self, m: &[u8]) {
        self.fed += m.len();
        if self.cut == 0 {
            let _ = self.server.feed(m);
        } else {
            for c in m.chunks(self.cut) {
                let _ = self.server.feed(c);
            }
        }
    }

    /// Octets both ways until quiet; every packet either way goes through the hook when `both_ways`,
    /// the client's only otherwise.
    fn run(&mut self, hook: &mut Hook<'_>) {
        for _ in 0..300 {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                let m = hook.msg(&p);
                self.feed_server(&m);
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                if self.both_ways {
                    let m = hook.msg(&p);
                    let _ = self.client.feed(&m);
                } else {
                    let _ = self.client.feed(&p);
                }
            }
            while let Some(e) = self.server.poll_event() {
                moved = true;
                if self.shost.handle_event(&mut self.server, 0, &e).is_err() {
                    self.host_errors += 1;
                }
            }
            while let Some(e) = self.client.poll_event() {
                moved = true;
                let _ = self.chost.handle_event(&mut self.client, 0, &e);
            }
            if !moved {
                return;
            }
        }
    }

    fn pump_server(&mut self, hook: &mut Hook<'_>) {
        let _ = self.shost.pump(&mut self.server);
        self.run(hook);
    }

    fn pump_client(&mut self, hook: &mut Hook<'_>) {
        let _ = self.chost.pump(&mut self.client);
        self.run(hook);
    }
}

fn host_run(hook: &mut Hook<'_>, cut: usize, both_ways: bool) -> Option<String> {
    let (chost, shost, egfx_id, caps) = host_pair(true);
    let client = host_client_session(&chost, true);
    let server = ServerSession::new(ServerConfig {
        capabilities: caps,
        ..ServerConfig::default()
    })
    .expect("server");
    let mut r = HostRig {
        client,
        server,
        chost,
        shost,
        cut,
        fed: 0,
        both_ways,
        host_errors: 0,
    };
    r.run(hook);
    if r.client.state() == State::AwaitSecurityUpgrade
        && r.server.state() == ServerState::AwaitSecurityUpgrade
    {
        let _ = r.client.security_upgrade_done();
        let _ = r.server.security_upgrade_done();
        r.run(hook);
    }
    if hook.is_pristine() {
        assert_eq!(r.server.state(), ServerState::Active, "not active");
        assert_eq!(r.client.state(), State::Active);
        assert_eq!(r.host_errors, 0, "host errors in the pristine run");
    }
    // Audio: a sample longer than a chunk, the client's confirmation, a close.
    if let Some(snd) = r.shost.endpoint_mut::<SndServerChannel>("RDPSND") {
        let _ = snd.send_sample(10, 0, &pattern(3, 1, 3000));
        let _ = snd.take_events();
    }
    r.pump_server(hook);
    let confirm = r
        .chost
        .endpoint_mut::<SndChannel>("RDPSND")
        .and_then(|snd| {
            let block = snd.take_events().into_iter().find_map(|e| match e {
                rdpsnd::Event::Sample(s) => Some(s.block_no),
                _ => None,
            })?;
            snd.client_mut().confirm(block, 20).ok()
        });
    if let Some(c) = confirm {
        if let Ok(b) = c.encode() {
            let _ = r.client.send_channel("RDPSND", &b);
        }
    }
    r.run(hook);
    if let Some(snd) = r.shost.endpoint_mut::<SndServerChannel>("RDPSND") {
        let _ = snd.close();
    }
    r.pump_server(hook);
    // Clipboard both ways.
    let fmt = || rdpkit::clip::LongFormatName {
        format_id: 13,
        name: String::new(),
    };
    if let Some(clip) = r.chost.endpoint_mut::<ClipChannel>("CLIPRDR") {
        if let Ok(pdu) = clip.session_mut().local_copy(&[fmt()]) {
            let _ = clip.send(&pdu);
        }
    }
    r.pump_client(hook);
    if let Some(clip) = r.shost.endpoint_mut::<ClipServerChannel>("CLIPRDR") {
        let _ = clip.take_events();
        if let Ok(req) = clip.session_mut().request_data(13) {
            let _ = clip.send(&req);
        }
    }
    r.pump_server(hook);
    if let Some(clip) = r.chost.endpoint_mut::<ClipChannel>("CLIPRDR") {
        let _ = clip.take_events();
        if let Ok(rsp) = clip
            .session_mut()
            .respond_data(13, Some(pattern(5, 1, 4000)))
        {
            let _ = clip.send(&rsp);
        }
    }
    r.pump_client(hook);
    if let Some(clip) = r.shost.endpoint_mut::<ClipServerChannel>("CLIPRDR") {
        let _ = clip.take_events();
        if let Ok(pdu) = clip.session_mut().local_copy(&[fmt()]) {
            let _ = clip.send(&pdu);
        }
    }
    r.pump_server(hook);
    // The drive: open and read through the client's backend.
    let mut create = rdpdr::CreateRequest {
        desired_access: 0x80,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 7,
        create_disposition: 1,
        create_options: 0,
        path: vec![0, 0],
    };
    create.set_path("\\hello.txt");
    if let Some(d) = r.shost.endpoint_mut::<DriveServerChannel>("RDPDR") {
        let _ = d.send_request(0, 3, 0, RequestBody::Create(create));
    }
    r.pump_server(hook);
    let file = r
        .shost
        .endpoint_mut::<DriveServerChannel>("RDPDR")
        .and_then(|d| {
            d.take_events().into_iter().find_map(|e| match e {
                rdpdr_server::ServerEvent::Completion { completion, .. } => match completion.body {
                    rdpdr::CompletionBody::Create { file_id, .. } => Some(file_id),
                    _ => None,
                },
                _ => None,
            })
        });
    if let Some(file_id) = file {
        if let Some(d) = r.shost.endpoint_mut::<DriveServerChannel>("RDPDR") {
            let _ = d.send_request(
                0,
                3,
                file_id,
                RequestBody::Read {
                    length: 5000,
                    offset: 0,
                },
            );
        }
        r.pump_server(hook);
    }
    // The dynamic channels: a long message, a spontaneous one, the graphics server drawing a frame.
    if let Some(dvc) = r.shost.endpoint_mut::<DvcServerChannel>("drdynvc") {
        let _ = dvc.send(1, &pattern(3, 1, 9000));
        if let Some(e) = dvc.manager_mut().handler_as_mut::<HostServerEcho>(1) {
            e.say.push(b"spontaneous".to_vec());
        }
    }
    r.pump_server(hook);
    if let Some(g) = r
        .shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .and_then(|d| d.manager_mut().handler_as_mut::<EgfxServerHandler>(egfx_id))
    {
        let s = g.server_mut();
        let _ = s.reset_graphics(64, 64, vec![]);
        let _ = s.create_surface(1, 64, 64, PixelFormat::Xrgb8888);
        let _ = s.begin_frame(None);
        let _ = s.solid_fill(
            1,
            Color32 {
                b: 1,
                g: 2,
                r: 3,
                xa: 0xFF,
            },
            vec![Rect16 {
                left: 0,
                top: 0,
                right: 64,
                bottom: 64,
            }],
        );
        let _ = s.end_frame();
    }
    r.pump_server(hook);
    // Remote programs: the client launches, the server answers and draws a window.
    if let Some(rc) = r.chost.endpoint_mut::<RailChannel>("RAIL") {
        let _ = rc.send(
            0,
            &RailClientPdu::Exec(ClientExec {
                flags: 0,
                exe_or_file: WString::from_text("calc.exe"),
                working_dir: WString::from_text(""),
                arguments: WString::from_text(""),
            }),
        );
    }
    r.pump_client(hook);
    if let Some(rail) = r.shost.endpoint_mut::<RailServerChannel>("RAIL") {
        let _ = rail.take_events();
        let _ = rail.send(&RailServerPdu::ExecResult(ExecResult {
            flags: 0,
            exec_result: rail::exec_result::S_OK,
            raw_result: 0,
            exe_or_file: WString::from_text("calc.exe"),
        }));
        let _ = rail.window_order(&WindowOrder::Window(WindowInfo {
            window_id: 7,
            is_new: true,
            owner_window_id: Some(0),
            style: Some((0x00CF_0000, 0x100)),
            show_state: Some(5),
            title: Some(WString::from_text("calc")),
            window_offset: Some((10, 20)),
            window_size: Some((300, 200)),
            ..WindowInfo::default()
        }));
    }
    r.pump_server(hook);
    // Timers, then the end of the connection.
    let _ = r.shost.poll(&mut r.server, 100);
    let _ = r.shost.poll(&mut r.server, 60_000);
    r.run(hook);
    let _ = r.client.disconnect();
    r.run(hook);
    let _ = r.server.disconnect();
    let rx = ss_rx_octets(&r.server);
    if rx > 70_000 {
        return Some(format!("{rx} octets buffered by the server"));
    }
    if r.shost.queued() > 4096 {
        return Some(format!("{} messages queued in the host", r.shost.queued()));
    }
    let _ = format!("{:?}", r.server);
    None
}

#[test]
fn sweep_server_channel_host_client_packets() {
    scenario_sweep("server_channel_host", 64 << 20, 20, None, |h| {
        host_run(h, 0, false)
    });
}

#[test]
fn sweep_server_channel_host_both_directions() {
    scenario_sweep("server_channel_host/both", 64 << 20, 8, None, |h| {
        host_run(h, 0, true)
    });
}

#[test]
fn sweep_server_channel_host_split_stream() {
    scenario_sweep("server_channel_host/split-5", 64 << 20, 4, None, |h| {
        host_run(h, 5, false)
    });
}

// ---------------------------------------------------------------------------------------------
// server_session features: reactivation, monitor layout, auto-detect, Set Error Info, redirection,
// VCChunkSize, static channel and slow-path compression, the pre-connection PDU; and the client
// Session's compression and SHOW_PROTOCOL paths
// ---------------------------------------------------------------------------------------------

use rdpkit::bulk::Rdp6BitOrder;
use rdpkit::caps::CapabilitySet as Cap;
use rdpkit::channel::{
    CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST, CHANNEL_PACKET_COMPRESSED, ChannelPduHeader,
};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT};
use rdpkit::preconnect::PreconnectionPdu;
use rdpkit::redirect::{
    LB_DONTSTOREUSERNAME, Secret, ServerRedirectionPacket, encode_unicode_string,
};
use rdpkit::server_session::MeasureKind;
use rdpkit::session::{Event as CliEvent, McsPdu};
use rdpkit::update::{ErrorInfo, MonitorDef as LayoutDef};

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

/// What a features connection turns on.
#[derive(Clone, Copy)]
struct Feat {
    /// The Client Info compression type (0 to 2), `None` for no compression.
    compression: Option<u8>,
    /// Hand the channel headers to the client (`CHANNEL_FLAG_SHOW_PROTOCOL` path).
    show_protocol: bool,
    /// Send the pre-connection PDU first.
    preconnection: bool,
    /// The VCChunkSize of the server's Virtual Channel set.
    chunk: Option<u32>,
}

struct FeatRig {
    client: Session,
    server: ServerSession,
    cut: usize,
    fed: usize,
    server_events: usize,
    client_events: usize,
    both_ways: bool,
}

fn layout_def(left: i32, right: i32, flags: u32) -> LayoutDef {
    LayoutDef {
        left,
        top: 0,
        right,
        bottom: 767,
        flags,
    }
}

impl FeatRig {
    fn new(f: Feat, cut: usize, both_ways: bool) -> Self {
        let mut config = ss_client_config(Some(PROTOCOL_SSL), true);
        let mut req =
            ConferenceCreateRequest::decode(&config.connect_initial.user_data).expect("gcc");
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                c.optional.early_capability_flags = Some(1);
            }
        }
        config.connect_initial.user_data = req.encode().expect("gcc encode");
        config.capabilities = caps_with_chunk(f.chunk, u32::from(f.compression.is_some()));
        let mut client = Session::new(config).expect("client");
        let mut info = client_info("DOM", "alice", Password::new("hunter2-DISTINCT"));
        if let Some(t) = f.compression {
            info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
        }
        client.set_client_info(info).expect("info");
        client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        client.set_autodetect_answers(true);
        client.set_channel_headers(f.show_protocol);
        client
            .set_monitors(
                &[
                    rdpkit::gcc::MonitorDef {
                        left: 0,
                        top: 0,
                        right: 1023,
                        bottom: 767,
                        flags: 1,
                    },
                    rdpkit::gcc::MonitorDef {
                        left: 1024,
                        top: 0,
                        right: 2047,
                        bottom: 767,
                        flags: 0,
                    },
                ],
                Some(&[
                    rdpkit::gcc::MonitorAttributes {
                        physical_width: 520,
                        physical_height: 290,
                        orientation: 0,
                        desktop_scale_factor: 100,
                        device_scale_factor: 100,
                    },
                    rdpkit::gcc::MonitorAttributes {
                        physical_width: 600,
                        physical_height: 340,
                        orientation: 90,
                        desktop_scale_factor: 150,
                        device_scale_factor: 100,
                    },
                ]),
            )
            .expect("monitors");
        if f.preconnection {
            client
                .set_preconnection(&PreconnectionPdu::V2 {
                    id: 9,
                    pcb: "8e6b5b27-4f2a-4a52-b6c1-0123456789ab;EnhancedMode=1".into(),
                })
                .expect("preconnection");
        }
        let mut server = ServerSession::new(ServerConfig {
            message_channel: true,
            capabilities: caps_with_chunk(f.chunk, if f.compression.is_some() { 2 } else { 0 }),
            ..ServerConfig::default()
        })
        .expect("server");
        if f.preconnection {
            server.expect_preconnection().expect("expect");
        }
        server.set_compression(f.compression.is_some());
        server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        Self {
            client,
            server,
            cut,
            fed: 0,
            server_events: 0,
            client_events: 0,
            both_ways,
        }
    }

    fn feed_server(&mut self, m: &[u8]) {
        self.fed += m.len();
        if self.cut == 0 {
            let _ = self.server.feed(m);
        } else {
            for c in m.chunks(self.cut) {
                let _ = self.server.feed(c);
            }
        }
    }

    /// Octets both ways until quiet; the client's packets always pass through the hook, the server's too
    /// when `both_ways`. The security upgrade is taken as done when both ends wait for it.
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
                if self.both_ways {
                    let m = hook.msg(&p);
                    let _ = self.client.feed(&m);
                } else {
                    let _ = self.client.feed(&p);
                }
            }
            while self.client.poll_event().is_some() {
                self.client_events += 1;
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
}

fn text_of(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog; "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn feat_run(hook: &mut Hook<'_>, f: Feat, cut: usize, both_ways: bool) -> Option<String> {
    let mut r = FeatRig::new(f, cut, both_ways);
    r.run(hook);
    if hook.is_pristine() {
        assert_eq!(r.server.state(), ServerState::Active, "server not active");
        assert_eq!(r.client.state(), State::Active, "client not active");
    }
    // Auto-detect (the message channel), on the server's clock.
    let mut t = 100u64;
    let kind = MeasureKind::Continuous;
    r.client.set_time_ms(t);
    r.server.set_time_ms(t);
    let _ = r.server.autodetect_rtt(kind);
    r.run(hook);
    t += 40;
    r.client.set_time_ms(t);
    r.server.set_time_ms(t);
    let _ = r.server.autodetect_bandwidth_start(kind);
    let _ = r.server.autodetect_bandwidth_payload(pattern(3, 1, 600));
    let _ = r.server.autodetect_bandwidth_payload(pattern(5, 2, 900));
    t += 60;
    r.server.set_time_ms(t);
    let _ = r.server.autodetect_bandwidth_stop(pattern(7, 3, 100));
    r.run(hook);
    let _ = r.server.autodetect_send_result();
    r.run(hook);
    // Static channel data both ways, long enough to chunk and to compress: text, noise, text again.
    for m in [text_of(3000), pattern(37, 11, 1500), text_of(20_000)] {
        let _ = r.server.send_channel("rdpsnd", &m);
        let _ = r.client.send_channel("rdpdr", &m);
        r.run(hook);
    }
    // A slow-path update (compressed when the type is on), a Set Error Info and the monitor layout.
    let _ = r.server.send_slow_path_update(&text_of(300));
    let _ = r.server.send_error_info(ErrorInfo(3));
    let _ = r
        .server
        .send_monitor_layout(&[layout_def(0, 1023, 1), layout_def(1024, 2047, 0)]);
    r.run(hook);
    // A desktop resize is a reactivation with a new bitmap set and a monitor layout; then a plain one with
    // new sets, and Deactivate All by itself followed by a reactivation.
    let _ = r
        .server
        .resize_desktop(1280, 720, Some(&[layout_def(0, 1279, 1)]));
    r.run(hook);
    let _ = r.server.set_capabilities(caps_with_chunk(Some(8000), 2));
    let _ = r.server.begin_reactivation();
    r.run(hook);
    let _ = r.server.deactivate_all();
    r.run(hook);
    let _ = r.server.reactivate();
    r.run(hook);
    // Input and a channel message right after the reactivation, a redirection, a shutdown request.
    let _ = r.client.send_channel("cliprdr", &text_of(2000));
    let _ = r.client.request_shutdown();
    r.run(hook);
    let _ = r.server.deny_shutdown();
    let _ = r.server.send_redirection(&ServerRedirectionPacket {
        session_id: 0x0102_0304,
        modifiers: LB_DONTSTOREUSERNAME,
        target_net_address: Some(encode_unicode_string("10.1.2.3")),
        load_balance_info: Some(Secret::new(b"tsv://MS Terminal Services Plugin".to_vec())),
        user_name: Some(Secret::new(encode_unicode_string("alice"))),
        domain: Some(encode_unicode_string("DOM")),
        ..ServerRedirectionPacket::default()
    });
    r.run(hook);
    let _ = r.server.disconnect_with_error(ErrorInfo(1));
    r.run(hook);
    let _ = r.client.disconnect();
    r.run(hook);
    let rx = ss_rx_octets(&r.server);
    if rx > 70_000 {
        return Some(format!("{rx} octets buffered by the server"));
    }
    if r.server_events > r.fed + 64 {
        return Some(format!("{} events from {} octets", r.server_events, r.fed));
    }
    let _ = format!("{:?}", r.server);
    None
}

const F_TLS: Feat = Feat {
    compression: None,
    show_protocol: false,
    preconnection: false,
    chunk: Some(4000),
};

#[test]
fn sweep_server_session_features_plain() {
    scenario_sweep("server_session/features", 64 << 20, 8, None, |h| {
        feat_run(h, F_TLS, 0, false)
    });
}

#[test]
fn sweep_server_session_features_both_directions() {
    scenario_sweep("server_session/features-both", 64 << 20, 4, None, |h| {
        feat_run(h, F_TLS, 0, true)
    });
}

#[test]
fn sweep_server_session_features_compressed_8k() {
    let f = Feat {
        compression: Some(0),
        ..F_TLS
    };
    scenario_sweep("server_session/compress-8k", 64 << 20, 6, None, |h| {
        feat_run(h, f, 0, true)
    });
}

#[test]
fn sweep_server_session_features_compressed_64k_show_protocol() {
    let f = Feat {
        compression: Some(1),
        show_protocol: true,
        ..F_TLS
    };
    scenario_sweep("server_session/compress-64k", 64 << 20, 6, None, |h| {
        feat_run(h, f, 0, true)
    });
}

#[test]
fn sweep_server_session_features_compressed_rdp6() {
    let f = Feat {
        compression: Some(2),
        chunk: None,
        ..F_TLS
    };
    scenario_sweep("server_session/compress-rdp6", 64 << 20, 6, None, |h| {
        feat_run(h, f, 0, true)
    });
}

#[test]
fn sweep_server_session_features_preconnection_split() {
    let f = Feat {
        preconnection: true,
        compression: Some(1),
        ..F_TLS
    };
    scenario_sweep("server_session/preconnection", 64 << 20, 4, None, |h| {
        feat_run(h, f, 7, false)
    });
}

// ---- corrupt compressed chunks and SHOW_PROTOCOL chunks, fed to a fresh pair at each position ----

/// A fresh pair taken to Active without a hook.
fn feat_active(f: Feat) -> FeatRig {
    let mut r = FeatRig::new(f, 0, false);
    let mut h = Hook::pristine();
    r.run(&mut h);
    assert_eq!(r.server.state(), ServerState::Active);
    assert_eq!(r.client.state(), State::Active);
    r
}

/// The packets the server emits for the messages of `msgs` on `rdpsnd`.
fn server_chunks(f: Feat, msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut r = feat_active(f);
    while r.server.poll_transmit().is_some() {}
    let mut out = Vec::new();
    for m in msgs {
        r.server.send_channel("rdpsnd", m).expect("send");
        while let Some(p) = r.server.poll_transmit() {
            out.push(p);
        }
    }
    out
}

/// The packets the client emits for the messages of `msgs` on `rdpdr`.
fn client_chunks(f: Feat, msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut r = feat_active(f);
    while r.client.poll_transmit().is_some() {}
    let mut out = Vec::new();
    for m in msgs {
        r.client.send_channel("rdpdr", m).expect("send");
        while let Some(p) = r.client.poll_transmit() {
            out.push(p);
        }
    }
    out
}

fn sweep_chunks(name: &'static str, f: Feat, to_client: bool, pct: usize) {
    let msgs = [
        text_of(3000),
        pattern(37, 11, 1500),
        text_of(9000),
        text_of(500),
    ];
    let chunks = if to_client {
        server_chunks(f, &msgs)
    } else {
        client_chunks(f, &msgs)
    };
    assert!(chunks.len() >= 6, "{name}: {} chunks", chunks.len());
    let compressed = chunks
        .iter()
        .filter(|p| {
            McsPdu::decode(&p[7..]).is_ok_and(|m| match m {
                McsPdu::SendData { user_data, .. } => ChannelPduHeader::decode(&user_data)
                    .is_ok_and(|(h, _)| h.flags & CHANNEL_PACKET_COMPRESSED != 0),
                _ => false,
            })
        })
        .count();
    if f.compression.is_some() {
        assert!(compressed > 0, "{name}: nothing was compressed");
    }
    println!("[{name}] {} chunks, {compressed} compressed", chunks.len());
    sweep_transcript(name, 64 << 20, pct, &chunks, None, |i, bytes| {
        let mut r = feat_active(f);
        let mut h = Hook::pristine();
        let _ = r.server.poll_transmit();
        while r.server.poll_transmit().is_some() {}
        let _ = (CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST);
        for (j, c) in chunks.iter().enumerate() {
            let m = if j == i { bytes } else { c };
            if to_client {
                let _ = r.client.feed(m);
            } else {
                let _ = r.server.feed(m);
            }
        }
        r.run(&mut h);
        // Whatever the corruption did, the buffers are bounded.
        let rx = ss_rx_octets(&r.server);
        if rx > 70_000 {
            return Some(format!("{rx} octets buffered by the server"));
        }
        let mut seen = 0usize;
        while let Some(e) = r.client.poll_event() {
            if let CliEvent::ChannelData { data, .. } = &e {
                seen += data.len();
            }
        }
        if seen > 64 << 20 {
            return Some(format!(
                "{seen} octets of channel data from {} octets",
                bytes.len()
            ));
        }
        let _ = format!("{:?}", r.server);
        None
    });
}

#[test]
fn sweep_session_compressed_chunks_to_client_8k() {
    let f = Feat {
        compression: Some(0),
        ..F_TLS
    };
    sweep_chunks("compressed-chunks/to-client-8k", f, true, 100);
}

#[test]
fn sweep_session_compressed_chunks_to_client_64k_show_protocol() {
    let f = Feat {
        compression: Some(1),
        show_protocol: true,
        ..F_TLS
    };
    sweep_chunks("compressed-chunks/to-client-64k", f, true, 100);
}

#[test]
fn sweep_session_compressed_chunks_to_client_rdp6() {
    let f = Feat {
        compression: Some(2),
        chunk: None,
        ..F_TLS
    };
    sweep_chunks("compressed-chunks/to-client-rdp6", f, true, 100);
}

#[test]
fn sweep_session_compressed_chunks_to_server() {
    let f = Feat {
        compression: Some(0),
        ..F_TLS
    };
    sweep_chunks("compressed-chunks/to-server-8k", f, false, 100);
}

// ---------------------------------------------------------------------------------------------
// rail::LocalWindows and the RAIL window table under hostile orders
// ---------------------------------------------------------------------------------------------

use rdpkit::rail::Rect16 as RailRect;
use rdpkit::rail::{
    CachedIconInfo, IconInfo, IconSlot, InfoTip, LocalGeometry, LocalWindowBackend,
    LocalWindowPolicy, LocalWindows, MonitoredDesktop, NotifyIconInfo, WindowCachedIcon,
    WindowIcon, WindowLimits, WindowState, WindowTable, window_level,
};

#[derive(Default)]
struct Rec {
    live: i64,
    next: u32,
    refuse_every: u32,
    calls: u64,
}

impl LocalWindowBackend for Rec {
    type Handle = u32;
    fn create_window(
        &mut self,
        window_id: u32,
        _window: &WindowState,
        _geometry: Option<&LocalGeometry>,
    ) -> Option<u32> {
        self.calls += 1;
        if self.refuse_every != 0 && window_id % self.refuse_every == 0 {
            return None;
        }
        self.live += 1;
        self.next += 1;
        Some(self.next)
    }
    fn update_window(
        &mut self,
        _handle: &u32,
        _window_id: u32,
        _window: &WindowState,
        _geometry: Option<&LocalGeometry>,
    ) {
        self.calls += 1;
    }
    fn window_icon_changed(
        &mut self,
        _handle: &u32,
        _window_id: u32,
        _slot: IconSlot,
        _window: &WindowState,
    ) {
        self.calls += 1;
    }
    fn destroy_window(&mut self, _handle: u32) {
        self.live -= 1;
    }
    fn register_toolbar(&mut self, _handle: &u32, _edge: Option<u8>) {}
    fn deregister_toolbar(&mut self, _handle: &u32) {}
    fn toolbar_edge(&mut self, _handle: &u32, _edge: u8) {}
}

const WIN_MAX: usize = 8;

fn win_table() -> WindowTable {
    let mut t = WindowTable::new(WindowLimits {
        max_windows: WIN_MAX,
        max_notify_icons: 6,
        max_icon_octets: 4096,
    });
    t.set_caps(&WindowListCaps {
        wnd_support_level: window_level::SUPPORTED_EX,
        num_icon_caches: 3,
        num_icon_cache_entries: 4,
    });
    t
}

fn rail_icon(cache_id: u8, entry: u16, fill: u8, side: u16) -> IconInfo {
    IconInfo {
        cache_entry: entry,
        cache_id,
        bpp: 32,
        width: side,
        height: side,
        color_table: None,
        bits_mask: vec![0; usize::from(side) * usize::from(side) / 8],
        bits_color: vec![fill; usize::from(side) * usize::from(side) * 4],
    }
}

fn rail_window(id: u32, new: bool) -> WindowInfo {
    WindowInfo {
        window_id: id,
        is_new: new,
        owner_window_id: Some(0),
        style: Some((0x00CF_0000, 0x100)),
        show_state: Some(5),
        title: Some(WString::from_text("one")),
        window_offset: Some((10, 20)),
        window_size: Some((300, 200)),
        window_rects: Some(vec![RailRect {
            left: 0,
            top: 0,
            right: 300,
            bottom: 200,
        }]),
        visible_offset: Some((0, 0)),
        visibility_rects: Some(vec![RailRect {
            left: 0,
            top: 0,
            right: 300,
            bottom: 200,
        }]),
        resize_margin_x: Some((5, 7)),
        resize_margin_y: Some((3, 9)),
        client_area_size: Some((290, 180)),
        app_bar_state: Some(1),
        app_bar_edge: Some(2),
        ..WindowInfo::default()
    }
}

/// A scripted set of windowing orders, as their octets.
fn window_script() -> Vec<Vec<u8>> {
    let mut orders: Vec<WindowOrder> = Vec::new();
    orders.push(WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    }));
    for id in 1..=3 {
        orders.push(WindowOrder::Window(rail_window(id, true)));
    }
    orders.push(WindowOrder::Window(WindowInfo {
        window_id: 2,
        title: Some(WString::from_text(
            "renamed to something much longer than before",
        )),
        window_offset: Some((40, 50)),
        window_rects: Some(
            (0..20)
                .map(|i| RailRect {
                    left: i,
                    top: i,
                    right: i + 10,
                    bottom: i + 10,
                })
                .collect(),
        ),
        ..WindowInfo::default()
    }));
    orders.push(WindowOrder::Icon(WindowIcon {
        window_id: 1,
        is_new: false,
        big: true,
        overlay: false,
        icon: rail_icon(0, 1, 0xAA, 8),
    }));
    orders.push(WindowOrder::CachedIcon(WindowCachedIcon {
        window_id: 2,
        is_new: false,
        big: false,
        overlay: false,
        cached: CachedIconInfo {
            cache_entry: 1,
            cache_id: 0,
        },
    }));
    orders.push(WindowOrder::Icon(WindowIcon {
        window_id: 3,
        is_new: false,
        big: false,
        overlay: true,
        icon: rail_icon(2, 3, 0x55, 16),
    }));
    orders.push(WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 5,
        is_new: true,
        version: Some(3),
        tool_tip: Some(WString::from_text("tip")),
        info_tip: Some(InfoTip {
            timeout: 10,
            info_flags: 1,
            text: WString::from_text("balloon"),
            title: WString::from_text("title"),
        }),
        state: Some(1),
        icon: Some(rail_icon(1, 0, 0x11, 8)),
        cached_icon: None,
    }));
    orders.push(WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 6,
        is_new: true,
        version: None,
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: None,
        cached_icon: Some(CachedIconInfo {
            cache_entry: 1,
            cache_id: 0,
        }),
    }));
    orders.push(WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        active_window_id: Some(2),
        window_ids: Some(vec![3, 2, 1, 99]),
        ..MonitoredDesktop::default()
    }));
    orders.push(WindowOrder::DeletedNotifyIcon {
        window_id: 1,
        notify_icon_id: 5,
    });
    orders.push(WindowOrder::DeletedWindow { window_id: 2 });
    orders.push(WindowOrder::Window(rail_window(2, true)));
    orders.push(WindowOrder::Desktop(MonitoredDesktop {
        arc_completed: true,
        ..MonitoredDesktop::default()
    }));
    orders.push(WindowOrder::NonMonitoredDesktop);
    orders.iter().map(|o| o.encode().expect("encode")).collect()
}

/// What the table and the local windows must hold after any run.
fn windows_check(t: &WindowTable, lw: &LocalWindows<Rec>) -> Option<String> {
    if t.window_count() > WIN_MAX {
        return Some(format!("{} windows", t.window_count()));
    }
    if t.notify_icon_count() > 6 {
        return Some(format!("{} notification icons", t.notify_icon_count()));
    }
    if t.icon_octets() > 4096 {
        return Some(format!("{} icon octets", t.icon_octets()));
    }
    if lw.count() > 256 {
        return Some(format!("{} local windows", lw.count()));
    }
    if i64::try_from(lw.count()).unwrap_or(-1) != lw.backend().live {
        return Some(format!(
            "{} local windows held, the backend holds {}",
            lw.count(),
            lw.backend().live
        ));
    }
    if t.z_order().len() > 255 {
        return Some(format!("z-order of {}", t.z_order().len()));
    }
    let _ = (t.active_window(), t.desktop_hooked());
    for id in t.window_ids() {
        let _ = lw.geometry(t, id);
        let _ = lw.hit_test(t, id, -5, 7);
    }
    None
}

#[test]
fn sweep_rail_window_orders_transcript() {
    let msgs = window_script();
    // The pristine script must be accepted by the table and the local windows.
    {
        let mut t = win_table();
        let mut lw = LocalWindows::new(Rec::default(), LocalWindowPolicy::default());
        let mut most = 0;
        for (j, m) in msgs.iter().enumerate() {
            let (o, used) = WindowOrder::decode(m).expect("decode");
            assert_eq!(used, m.len(), "order {j}");
            lw.apply(&mut t, &o)
                .unwrap_or_else(|e| panic!("order {j}: {e:?}"));
            most = most.max(t.window_count());
        }
        assert!(most >= 3 && t.notify_icon_count() == 0);
    }
    sweep_transcript(
        "rail_windows/transcript",
        32 << 20,
        100,
        &msgs,
        None,
        |i, bytes| {
            let mut t = win_table();
            let mut lw = LocalWindows::new(
                Rec {
                    refuse_every: if i % 2 == 0 { 0 } else { 3 },
                    ..Rec::default()
                },
                LocalWindowPolicy {
                    resize_margins: i % 3 != 0,
                    max_windows: WIN_MAX,
                },
            );
            for (j, m) in msgs.iter().enumerate() {
                let b = if j == i { bytes } else { m };
                if let Ok((o, _)) = WindowOrder::decode(b) {
                    let _ = lw.apply(&mut t, &o);
                }
            }
            windows_check(&t, &lw)
        },
    );
}

fn random_order(rng: &mut Rng) -> WindowOrder {
    let id = |rng: &mut Rng| match rng.below(4) {
        0 => rng.below(4) as u32,
        1 => rng.below(40) as u32,
        2 => u32::MAX - rng.below(3) as u32,
        _ => rng.next() as u32,
    };
    let side = |rng: &mut Rng| match rng.below(4) {
        0 => 0u16,
        1 => 1,
        2 => rng.below(64) as u16 + 1,
        _ => u16::MAX,
    };
    let icon = |rng: &mut Rng| {
        let s = side(rng);
        let area = usize::from(s.min(64)) * usize::from(s.min(64));
        IconInfo {
            cache_entry: rng.below(6) as u16,
            cache_id: rng.below(5) as u8,
            bpp: [1u8, 4, 8, 16, 24, 32, 7][rng.below(7)],
            width: s,
            height: side(rng),
            color_table: if rng.below(3) == 0 {
                Some(vec![0; rng.below(1100)])
            } else {
                None
            },
            bits_mask: vec![0; rng.below(area / 8 + 2)],
            bits_color: vec![rng.byte(); rng.below(area * 4 + 2)],
        }
    };
    match rng.below(9) {
        0 | 1 => {
            let mut w = rail_window(id(rng), rng.below(3) != 0);
            if rng.below(3) == 0 {
                w.window_rects = Some(
                    (0..rng.below(300))
                        .map(|i| RailRect {
                            left: i as u16,
                            top: 0,
                            right: i as u16 + 1,
                            bottom: 1,
                        })
                        .collect(),
                );
            }
            if rng.below(3) == 0 {
                w.title = Some(WString::from_text(&"t".repeat(rng.below(300))));
            }
            if rng.below(4) == 0 {
                w.window_size = Some((u32::MAX, u32::MAX));
                w.window_offset = Some((i32::MAX, i32::MIN));
                w.resize_margin_x = Some((u32::MAX, u32::MAX));
                w.resize_margin_y = Some((u32::MAX, u32::MAX));
            }
            WindowOrder::Window(w)
        }
        2 => WindowOrder::Icon(WindowIcon {
            window_id: id(rng),
            is_new: false,
            big: rng.below(2) == 0,
            overlay: rng.below(3) == 0,
            icon: icon(rng),
        }),
        3 => WindowOrder::CachedIcon(WindowCachedIcon {
            window_id: id(rng),
            is_new: false,
            big: rng.below(2) == 0,
            overlay: rng.below(3) == 0,
            cached: CachedIconInfo {
                cache_entry: rng.below(6) as u16,
                cache_id: rng.below(5) as u8,
            },
        }),
        4 => WindowOrder::DeletedWindow { window_id: id(rng) },
        5 => WindowOrder::NotifyIcon(NotifyIconInfo {
            window_id: id(rng),
            notify_icon_id: id(rng),
            is_new: rng.below(2) == 0,
            version: [None, Some(0), Some(3), Some(4), Some(9)][rng.below(5)],
            tool_tip: None,
            info_tip: None,
            state: Some(rng.below(3) as u32),
            icon: if rng.below(2) == 0 {
                Some(icon(rng))
            } else {
                None
            },
            cached_icon: None,
        }),
        6 => WindowOrder::DeletedNotifyIcon {
            window_id: id(rng),
            notify_icon_id: id(rng),
        },
        7 => WindowOrder::Desktop(MonitoredDesktop {
            hooked: rng.below(2) == 0,
            arc_began: false,
            arc_completed: false,
            active_window_id: if rng.below(2) == 0 {
                Some(id(rng))
            } else {
                None
            },
            window_ids: if rng.below(2) == 0 {
                Some((0..rng.below(256)).map(|_| id(rng)).collect())
            } else {
                None
            },
        }),
        _ => WindowOrder::NonMonitoredDesktop,
    }
}

#[test]
fn sweep_rail_window_order_storms() {
    let mut s = Sweep::new("rail_windows/storms", 64 << 20);
    for seed in 0..40u64 {
        let label = format!("storm[{seed}]");
        s.case(&label, &seed.to_le_bytes(), || {
            let mut rng = Rng::new(0x5EED ^ seed.wrapping_mul(0x9E37_79B9));
            let mut t = win_table();
            let mut lw = LocalWindows::new(
                Rec {
                    refuse_every: if seed % 2 == 0 { 0 } else { 7 },
                    ..Rec::default()
                },
                LocalWindowPolicy {
                    resize_margins: seed % 3 != 0,
                    max_windows: WIN_MAX,
                },
            );
            for n in 0..4000 {
                let o = random_order(&mut rng);
                // The order must also survive its own encoding when it has one.
                if n % 16 == 0 {
                    if let Ok(b) = o.encode() {
                        let _ = WindowOrder::decode(&b);
                    }
                }
                let _ = lw.apply(&mut t, &o);
                if n % 250 == 0 {
                    if let Some(v) = windows_check(&t, &lw) {
                        return Some(v);
                    }
                }
            }
            windows_check(&t, &lw)
        });
    }
    // Distinct windows, notification icons and icons without end: the caps hold and the work stays linear.
    s.case("ids", b"100000 distinct ids", || {
        let mut t = win_table();
        let mut lw = LocalWindows::new(Rec::default(), LocalWindowPolicy::default());
        for i in 0..100_000u32 {
            let _ = lw.apply(&mut t, &WindowOrder::Window(rail_window(i, true)));
            let _ = lw.apply(
                &mut t,
                &WindowOrder::NotifyIcon(NotifyIconInfo {
                    window_id: i,
                    notify_icon_id: i,
                    is_new: true,
                    version: None,
                    tool_tip: None,
                    info_tip: None,
                    state: None,
                    icon: Some(rail_icon(0, (i % 4) as u16, 1, 8)),
                    cached_icon: None,
                }),
            );
            let _ = lw.apply(&mut t, &WindowOrder::DeletedWindow { window_id: i / 2 });
        }
        windows_check(&t, &lw)
    });
    // A desktop order naming 255 windows, repeated: the z-order is replaced, not grown.
    s.case("z-order", b"desktop orders", || {
        let mut t = win_table();
        let mut lw = LocalWindows::new(Rec::default(), LocalWindowPolicy::default());
        for i in 0..2000u32 {
            let _ = lw.apply(
                &mut t,
                &WindowOrder::Desktop(MonitoredDesktop {
                    hooked: true,
                    window_ids: Some((0..255).map(|k| k + i).collect()),
                    ..MonitoredDesktop::default()
                }),
            );
        }
        windows_check(&t, &lw)
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Channel PDU headers that claim a lot, with every compression bit, to both ends
// ---------------------------------------------------------------------------------------------

use rdpkit::channel::{
    CHANNEL_FLAG_SHOW_PROTOCOL, CHANNEL_PACKET_AT_FRONT, CHANNEL_PACKET_FLUSHED,
};

fn chunk_packet(
    indication: bool,
    initiator: u16,
    channel: u16,
    header: ChannelPduHeader,
    body: &[u8],
) -> Vec<u8> {
    let mut user_data = header.encode().to_vec();
    user_data.extend_from_slice(body);
    McsPdu::SendData {
        indication,
        initiator,
        channel_id: channel,
        data_priority: 1,
        segmentation: 3,
        user_data,
    }
    .to_packet()
    .expect("packet")
}

#[test]
fn sweep_session_channel_header_bombs() {
    let mut s = Sweep::new("channel_headers/bombs", 64 << 20);
    let lengths = [
        0u32,
        1,
        100,
        1600,
        65_535,
        1 << 20,
        1 << 24,
        u32::MAX - 1,
        u32::MAX,
    ];
    let compression = [
        0u32,
        CHANNEL_PACKET_COMPRESSED,
        CHANNEL_PACKET_COMPRESSED | 1 << 16,
        CHANNEL_PACKET_COMPRESSED | 2 << 16,
        CHANNEL_PACKET_COMPRESSED | 3 << 16,
        CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_FLUSHED,
        CHANNEL_PACKET_COMPRESSED | CHANNEL_PACKET_AT_FRONT | CHANNEL_PACKET_FLUSHED,
        CHANNEL_PACKET_COMPRESSED | 0xF << 16,
        CHANNEL_PACKET_FLUSHED,
    ];
    let framing = [
        CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST,
        CHANNEL_FLAG_FIRST,
        CHANNEL_FLAG_LAST,
        0,
        CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | CHANNEL_FLAG_SHOW_PROTOCOL,
        CHANNEL_FLAG_FIRST | CHANNEL_FLAG_SHOW_PROTOCOL,
    ];
    let bodies: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xFF],
        pattern(7, 1, 40),
        pattern(31, 5, 1500),
        vec![0xFF; 3000],
        vec![0; 3000],
    ];
    let mut n = 0usize;
    for compression_on in [false, true] {
        let f = Feat {
            compression: if compression_on { Some(1) } else { None },
            show_protocol: compression_on,
            ..F_TLS
        };
        for (li, &len) in lengths.iter().enumerate() {
            for (ci, &comp) in compression.iter().enumerate() {
                for (fi, &frame) in framing.iter().enumerate() {
                    let body = &bodies[(li + ci + fi) % bodies.len()];
                    let header = ChannelPduHeader {
                        length: len,
                        flags: comp | frame,
                    };
                    let label = format!("bomb[{compression_on}/{li}/{ci}/{fi}]");
                    let mut input = header.encode().to_vec();
                    input.extend_from_slice(&body[..body.len().min(32)]);
                    s.case(&label, &input, || {
                        let mut r = feat_active(f);
                        let mut h = Hook::pristine();
                        let user = r.server.user_channel_id();
                        let client_cid = r.client.static_channel_id("rdpsnd")?;
                        let server_cid = r.server.static_channel_id("rdpdr")?;
                        let to_client = chunk_packet(true, user, client_cid, header, body);
                        let to_server = chunk_packet(false, user, server_cid, header, body);
                        for _ in 0..3 {
                            let _ = r.client.feed(&to_client);
                            let _ = r.server.feed(&to_server);
                        }
                        // And an honest message after: the ends either work on or have failed, never hang.
                        let _ = r.server.send_channel("rdpsnd", b"after");
                        let _ = r.client.send_channel("rdpdr", b"after");
                        r.run(&mut h);
                        let rx = ss_rx_octets(&r.server);
                        if rx > 70_000 {
                            return Some(format!("{rx} octets buffered by the server"));
                        }
                        let _ = format!("{:?}", r.server);
                        None
                    });
                    n += 1;
                }
            }
        }
    }
    println!("[channel_headers/bombs] {n} header combinations");
    s.finish();
}
