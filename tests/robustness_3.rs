//! Robustness sweep, part 3: the modules added after `tests/robustness_2.rs`.
//!
//! The same method as part 2: replay a valid transcript and corrupt ONE message of it at a time, so
//! every state the transcript reaches is hit by hostile bytes. For each message the corpus is every
//! truncation (strided above `RDPKIT_R3_PREFIX` octets), single-bit flips (all, or `RDPKIT_R3_FLIPS`
//! evenly spaced), forged length fields (`u16`/`u32`, both byte orders, 0/1/max/max-1) at up to
//! `RDPKIT_R3_FORGE` positions, trailing junk, and `RDPKIT_R3_NOISE` xorshift cases. A case fails when
//! it panics, takes a second or more, holds more than the sweep's memory bound at once (the counting
//! allocator of `testsupport/alloc_counter`), or breaks a limit the module documents (checked inside
//! the case). A watchdog aborts the process, naming the case, on a 30 s hang or a 1 GiB request.
//! See `docs/notes/robustness-3.md` for the modules, the knobs and the bounds.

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

use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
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
/// `RDPKIT_R3_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R3_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R3_PREFIX", 500) * s,
            flips: env_num("RDPKIT_R3_FLIPS", 400) * s,
            forge: env_num("RDPKIT_R3_FORGE", 24) * s,
            noise: env_num("RDPKIT_R3_NOISE", 100) * s,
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
                            "ROBUSTNESS-3 ABORT: {} {} on input {}",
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
            "robustness-3 findings in {}:\n{bad}",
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

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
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

/// A `DvcManager` carrying driver handlers, driven the way a server's PDUs reach it.
struct DvcRig {
    manager: DvcManager,
    /// Octets the manager sent back over the rig's life.
    out_octets: usize,
    /// The manager returned an error (it is dead after one, MS-RDPEDYC 3.1.5.2.4).
    dead: bool,
}

impl DvcRig {
    fn new() -> Self {
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().expect("caps"))
            .expect("caps accepted");
        Self {
            manager,
            out_octets: 0,
            dead: false,
        }
    }

    fn register(&mut self, name: &[u8], h: Box<dyn DvcHandler>) {
        self.manager.register(name, h).expect("register");
    }

    fn pdu(&mut self, pdu: &[u8]) -> Vec<Vec<u8>> {
        if self.dead {
            return Vec::new();
        }
        match self.manager.handle(pdu) {
            Ok(v) => {
                self.out_octets += v.iter().map(Vec::len).sum::<usize>();
                v
            }
            Err(_) => {
                self.dead = true;
                Vec::new()
            }
        }
    }

    /// Open channel `id` under `name`; whether the manager accepted (status 0).
    fn open(&mut self, id: u32, name: &[u8]) -> bool {
        let pdu = DvcPdu::CreateRequest {
            channel_id: id,
            priority: 0,
            name: name.to_vec(),
        }
        .encode()
        .expect("create");
        let out = self.pdu(&pdu);
        out.first().is_some_and(|p| {
            matches!(
                DvcPdu::decode(p, Sender::Client),
                Ok(DvcPdu::CreateResponse { status: 0, .. })
            )
        })
    }

    /// One whole message on channel `id`; the PDUs the manager answers with.
    fn send(&mut self, id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(pdu) = (DvcPdu::Data {
            channel_id: id,
            data: data.to_vec(),
        })
        .encode() else {
            return Vec::new();
        };
        self.pdu(&pdu)
    }

    /// The payloads of the `Data` PDUs among `out` (a long reply goes out as Data First and Data).
    fn payloads(out: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        for p in out {
            match DvcPdu::decode(p, Sender::Client) {
                Ok(DvcPdu::Data { data, .. } | DvcPdu::DataFirst { data, .. }) => v.push(data),
                _ => {}
            }
        }
        v
    }
}

// ---------------------------------------------------------------------------------------------
// rdpsnd: SndClient and UdpWaveAssembler
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpsnd::{
    AudioFormat, Event as SndEvent, Formats as SndFormats, Policy as SndPolicy, SndClient, SndPdu,
    TSSNDCAPS_ALIVE, TSSNDCAPS_VOLUME, Training, Transport, UdpSample, UdpWave, UdpWaveAssembler,
    UdpWaveLast, Wave, Wave2, encode_wave_pair,
};

const SND_MAX_UNCONFIRMED: usize = 4;
const SND_MAX_SAMPLE: usize = 4096;

fn snd_policy(transport: Transport) -> SndPolicy {
    SndPolicy {
        transport,
        formats: vec![
            AudioFormat::pcm(2, 22050, 16).expect("pcm"),
            AudioFormat::pcm(2, 44100, 16).expect("pcm"),
        ],
        flags: TSSNDCAPS_ALIVE | TSSNDCAPS_VOLUME,
        max_formats: 8,
        max_unconfirmed: SND_MAX_UNCONFIRMED,
        max_sample: SND_MAX_SAMPLE,
        ..SndPolicy::default()
    }
}

/// The server's side of a playback session: formats, training, two samples as `WaveInfo` + Wave,
/// a `Wave2`, volume, pitch, close, and a restart.
fn snd_transcript() -> Vec<Vec<u8>> {
    let server_formats = SndFormats {
        flags: 0,
        volume: 0,
        pitch: 0,
        dgram_port: 0,
        last_block_confirmed: 255,
        version: 8,
        formats: vec![
            AudioFormat::pcm(2, 22050, 16).expect("pcm"),
            AudioFormat::pcm(2, 44100, 16).expect("pcm"),
            AudioFormat::pcm(1, 8000, 8).expect("pcm"),
        ],
    };
    let (info1, wave1) = encode_wave_pair(100, 0, 1, &[1, 2, 3, 4, 5, 6, 7, 8]).expect("pair");
    let (info2, wave2) = encode_wave_pair(110, 1, 2, &[9; 64]).expect("pair");
    let w2 = SndPdu::Wave2(Wave2 {
        timestamp: 120,
        format_no: 0,
        block_no: 3,
        audio_timestamp: 5000,
        data: vec![7; 32],
    })
    .encode()
    .expect("wave2");
    vec![
        SndPdu::Formats(server_formats.clone())
            .encode()
            .expect("formats"),
        SndPdu::Training(Training::new(77, vec![0x5a; 16]).expect("training"))
            .encode()
            .expect("training"),
        info1,
        wave1,
        info2,
        wave2,
        w2,
        SndPdu::Volume(0x0001_0002).encode().expect("volume"),
        SndPdu::Pitch(0x0001_0000).encode().expect("pitch"),
        SndPdu::Close.encode().expect("close"),
        SndPdu::Formats(server_formats).encode().expect("formats"),
    ]
}

fn snd_run(transport: Transport, msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = SndClient::new(snd_policy(transport)).expect("client");
    // The caller's clock sits just below the wrap of the 32-bit millisecond value.
    let mut now: u32 = 0xFFFF_FF00;
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        now = now.wrapping_add(7);
        if let Ok(out) = c.receive(m, now) {
            for e in &out.events {
                match e {
                    SndEvent::Sample(s) if s.data.len() > SND_MAX_SAMPLE + 4 => {
                        return Some(format!("sample of {} octets over max_sample", s.data.len()));
                    }
                    SndEvent::Negotiated { formats, .. } if formats.len() > 2 => {
                        return Some("negotiated more formats than the client offered".into());
                    }
                    _ => {}
                }
            }
            for p in &out.send {
                if p.encode().is_err() {
                    return Some("a PDU the client queued does not encode".into());
                }
            }
        }
        if c.unconfirmed() > SND_MAX_UNCONFIRMED {
            return Some(format!("{} unconfirmed samples", c.unconfirmed()));
        }
        for block in 0..4u8 {
            let _ = c.confirm(block, now.wrapping_add(3));
        }
    }
    None
}

#[test]
fn sweep_rdpsnd_client() {
    let msgs = snd_transcript();
    // The clean transcript negotiates, trains and delivers three samples.
    {
        let mut c = SndClient::new(snd_policy(Transport::Static)).expect("client");
        let mut samples = 0;
        let mut negotiated = 0;
        for m in &msgs {
            let out = c.receive(m, 1).expect("clean transcript");
            for e in out.events {
                match e {
                    SndEvent::Sample(_) => samples += 1,
                    SndEvent::Negotiated { .. } => negotiated += 1,
                    _ => {}
                }
            }
        }
        assert_eq!((samples, negotiated), (3, 2));
    }
    for (name, transport) in [
        ("rdpsnd_static", Transport::Static),
        ("rdpsnd_lossy", Transport::DynamicLossy),
    ] {
        sweep_transcript(name, 4 << 20, 100, &msgs, None, |at, b| {
            snd_run(transport, &msgs, at, b)
        });
    }
}

fn udp_frag(block_no: u8, frag_no: u16, data: &[u8]) -> Vec<u8> {
    SndPdu::UdpWave(UdpWave {
        block_no,
        frag_no,
        data: data.to_vec(),
    })
    .encode()
    .expect("udp wave")
}

fn udp_last(block_no: u8, total: u16, data: &[u8]) -> Vec<u8> {
    SndPdu::UdpWaveLast(UdpWaveLast {
        total_size: total,
        timestamp: 9,
        format_no: 0,
        block_no,
        data: data.to_vec(),
    })
    .encode()
    .expect("udp last")
}

#[test]
fn sweep_rdpsnd_udp_assembler() {
    const MAX_FRAGS: usize = 4;
    const MAX_BYTES: usize = 600;
    // Block 1: three fragments and a last one (total 8 + 100 + 100 + 50 + 30); block 2 uses a
    // two-octet fragment number; block 3 lies about its total size.
    let sig = [0xAAu8; 8];
    let mut f0 = sig.to_vec();
    f0.extend_from_slice(&[1; 100]);
    let msgs = vec![
        udp_frag(1, 0, &f0),
        udp_frag(1, 1, &[2; 100]),
        udp_frag(1, 2, &[3; 50]),
        udp_last(1, 8 + 100 + 100 + 50 + 30, &[4; 30]),
        udp_frag(2, 0x0123, &[5; 40]),
        udp_last(2, 48, &[6; 8]),
        udp_frag(3, 0, &[7; 20]),
        udp_last(3, 5000, &[8; 4]),
        udp_last(4, 8, &sig),
    ];
    let run = |at: usize, bytes: &[u8]| -> Option<String> {
        let mut a = UdpWaveAssembler::new(MAX_FRAGS, MAX_BYTES);
        for (i, m) in msgs.iter().enumerate() {
            let m: &[u8] = if i == at { bytes } else { m };
            match SndPdu::decode(m) {
                Ok(SndPdu::UdpWave(w)) => {
                    let _ = a.push_fragment(&w);
                }
                Ok(SndPdu::UdpWaveLast(w)) => {
                    if let Ok(UdpSample { data, .. }) = a.push_last(&w) {
                        if data.len() + 8 > MAX_BYTES {
                            return Some(format!("sample of {} octets over max_bytes", data.len()));
                        }
                    }
                }
                _ => {}
            }
        }
        None
    };
    // A fragment storm: every fragment number of the u16 range, then a last one.
    {
        let mut a = UdpWaveAssembler::new(MAX_FRAGS, MAX_BYTES);
        let mut accepted = 0;
        for n in 0..=0x7FFFu16 {
            if a.push_fragment(&UdpWave {
                block_no: 9,
                frag_no: n,
                data: vec![0; 100],
            })
            .is_ok()
            {
                accepted += 1;
            }
        }
        assert!(accepted <= MAX_FRAGS, "{accepted} fragments held");
        let _ = a.push_last(&UdpWaveLast {
            total_size: 1,
            timestamp: 0,
            format_no: 0,
            block_no: 9,
            data: Vec::new(),
        });
    }
    sweep_transcript("rdpsnd_udp_assembler", 2 << 20, 100, &msgs, None, run);
    // Silence the unused import on a build without the Wave type used elsewhere.
    let _ = Wave { data: Vec::new() };
}

// ---------------------------------------------------------------------------------------------
// rdpdr: Session over an in-memory DriveBackend
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::{
    CompletionBody, CompletionKind, CreateRequest, DeviceReply, DirectoryEntry, DriveBackend,
    DrivePath, DriveSpec, FileAttributeTagInformation, FileBasicInformation,
    FileStandardInformation, FsAttributeInformation, FsSizeInformation, FsVolumeInformation,
    IoCompletion, IoRequest, LockInfo, LockOperation, NotifyResult, NtStatus, OpenRequest,
    Pdu as DrPdu, Policy as DrPolicy, RdpFileRenameInformation, RequestBody, Session as DrSession,
    WriteOffset, code as dr_code,
};

fn u16s(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

const DR_DRIVE: u32 = 3;
const DR_MAX_OPEN: usize = 6;
const DR_MAX_PENDING: usize = 3;
const DR_MAX_READ: u32 = 4096;

fn dr_policy() -> DrPolicy {
    DrPolicy {
        computer_name: "ROBUST".into(),
        max_pdu: 64 << 10,
        max_open_files: DR_MAX_OPEN,
        max_pending: DR_MAX_PENDING,
        max_read: DR_MAX_READ,
        max_path_units: 64,
        max_drives: 4,
        ..DrPolicy::default()
    }
}

fn dr_session(read_only: bool) -> DrSession<MemFs> {
    DrSession::new(
        MemFs::new(),
        dr_policy(),
        vec![DriveSpec {
            device_id: DR_DRIVE,
            name: "Share".into(),
            read_only,
        }],
    )
    .expect("session")
}

fn dr_req(completion_id: u32, file_id: u32, body: RequestBody) -> Vec<u8> {
    IoRequest {
        device_id: DR_DRIVE,
        file_id,
        completion_id,
        body,
    }
    .encode()
    .expect("request")
}

fn dr_create(path: &str, disposition: u32, options: u32, access: u32) -> RequestBody {
    let mut c = CreateRequest {
        desired_access: access,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 7,
        create_disposition: disposition,
        create_options: options,
        path: vec![],
    };
    c.set_path(path);
    RequestBody::Create(c)
}

/// The server's side of a whole redirection: announce, capabilities, client id, logon, device
/// reply, then I/O requests of every kind (the file ids are learned from a live clean run).
fn dr_transcript() -> Vec<Vec<u8>> {
    let mut s = dr_session(false);
    let mut msgs: Vec<Vec<u8>> = vec![
        hx("72446e49 01000c00 01000000"),
        hx(
            "72445053 05000000 01002c00 02000000 02000000 00000000 01000c00 \
             ffff0000 00000000 07000000 00000000 00000000 02000000 02000800 01000000 03000800 01000000 \
             04000800 02000000 05000800 01000000",
        ),
        hx("72444343 01000c00 01000000"),
        hx("72444c55"),
        DrPdu::DeviceReply(DeviceReply {
            device_id: DR_DRIVE,
            result_code: NtStatus::SUCCESS,
        })
        .encode()
        .expect("reply"),
    ];
    for m in &msgs {
        s.receive(m).expect("handshake");
    }
    assert!(s.drive_accepted(DR_DRIVE));
    let learn = |s: &mut DrSession<MemFs>, msgs: &mut Vec<Vec<u8>>, m: Vec<u8>| -> u32 {
        let o = s.receive(&m).expect("clean request");
        msgs.push(m);
        o.send
            .first()
            .and_then(|c| IoCompletion::decode(c, CompletionKind::Create).ok())
            .and_then(|c| match c.body {
                CompletionBody::Create { file_id, .. } => Some(file_id),
                _ => None,
            })
            .unwrap_or(0)
    };
    let f = learn(
        &mut s,
        &mut msgs,
        dr_req(1, 0, dr_create("\\hello.txt", dr_code::FILE_OPEN, 0, 0x80)),
    );
    let d = learn(
        &mut s,
        &mut msgs,
        dr_req(
            2,
            0,
            dr_create("\\", dr_code::FILE_OPEN, dr_code::FILE_DIRECTORY_FILE, 0x80),
        ),
    );
    let rename = RdpFileRenameInformation {
        replace_if_exists: true,
        root_directory: 0,
        file_name: u16s("\\renamed.txt"),
    }
    .encode()
    .expect("rename");
    let mut label = 8u32.to_le_bytes().to_vec();
    label.extend_from_slice(&utf16z("Lbl"));
    let more: Vec<(u32, u32, RequestBody)> = vec![
        (
            3,
            f,
            RequestBody::Read {
                length: 5,
                offset: 0,
            },
        ),
        (
            4,
            f,
            RequestBody::Read {
                length: 0xFFFF_FFFF,
                offset: u64::MAX,
            },
        ),
        (
            5,
            f,
            RequestBody::Write {
                offset: 2,
                data: b"xyz".to_vec(),
            },
        ),
        (
            6,
            f,
            RequestBody::Write {
                offset: u64::MAX,
                data: b"tail".to_vec(),
            },
        ),
        (
            7,
            f,
            RequestBody::QueryInformation {
                class: 4,
                buffer: Vec::new(),
            },
        ),
        (
            8,
            f,
            RequestBody::QueryInformation {
                class: 5,
                buffer: Vec::new(),
            },
        ),
        (
            9,
            f,
            RequestBody::SetInformation {
                class: 20,
                buffer: 7u64.to_le_bytes().to_vec(),
            },
        ),
        (
            10,
            f,
            RequestBody::SetInformation {
                class: 10,
                buffer: rename,
            },
        ),
        (
            11,
            d,
            RequestBody::QueryDirectory {
                class: 3,
                initial_query: true,
                path: utf16z("\\*"),
            },
        ),
        (
            12,
            d,
            RequestBody::QueryDirectory {
                class: 3,
                initial_query: false,
                path: Vec::new(),
            },
        ),
        (
            13,
            d,
            RequestBody::NotifyChangeDirectory {
                watch_tree: true,
                completion_filter: 0x17,
            },
        ),
        (
            14,
            f,
            RequestBody::LockControl {
                operation: 2,
                wait: false,
                locks: vec![LockInfo {
                    length: 10,
                    offset: 0,
                }],
            },
        ),
        (
            15,
            f,
            RequestBody::QueryVolumeInformation {
                class: 5,
                buffer: Vec::new(),
            },
        ),
        (
            16,
            f,
            RequestBody::QueryVolumeInformation {
                class: 3,
                buffer: Vec::new(),
            },
        ),
        (
            17,
            f,
            RequestBody::SetVolumeInformation {
                class: 2,
                buffer: label,
            },
        ),
        (
            18,
            f,
            RequestBody::DeviceControl {
                output_buffer_length: 16,
                io_control_code: 0x1234,
                input: vec![1, 2, 3],
            },
        ),
        (
            19,
            f,
            RequestBody::Other {
                major: 0x99,
                minor: 0,
                body: vec![1, 2],
            },
        ),
        (20, f, RequestBody::Close),
        (
            21,
            0,
            dr_create(
                "\\new.txt",
                dr_code::FILE_CREATE,
                dr_code::FILE_DELETE_ON_CLOSE,
                0x1_0000,
            ),
        ),
        (22, 0, dr_create("\\..\\evil", dr_code::FILE_OPEN, 0, 0x80)),
        (23, d, RequestBody::Close),
    ];
    for (id, file, body) in more {
        let m = dr_req(id, file, body);
        let _ = learn(&mut s, &mut msgs, m);
    }
    msgs.push(hx("72446e49 01000c00 01000000"));
    msgs
}

fn dr_run(read_only: bool, msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut s = dr_session(read_only);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        if let Ok(out) = s.receive(m) {
            for p in &out.send {
                if p.len() > (DR_MAX_READ as usize) + (1 << 16) {
                    return Some(format!("a reply of {} octets", p.len()));
                }
            }
        }
        if s.open_files() > DR_MAX_OPEN {
            return Some(format!("{} files open", s.open_files()));
        }
        if s.pending_requests() > DR_MAX_PENDING {
            return Some(format!("{} requests pending", s.pending_requests()));
        }
    }
    // Many opens in a row: the table stays within the policy whatever state the transcript left.
    for id in 100..130u32 {
        let _ = s.receive(&dr_req(
            id,
            0,
            dr_create(r"\hello.txt", dr_code::FILE_OPEN, 0, 0x80),
        ));
        if s.open_files() > DR_MAX_OPEN {
            return Some(format!(
                "{} files open after a storm of opens",
                s.open_files()
            ));
        }
    }
    // The caller may complete a pending notification with hostile ids.
    let _ = s.complete_notify(DR_DRIVE, 13, Ok(vec![1; 10]));
    let _ = s.complete_notify(u32::MAX, u32::MAX, Err(NtStatus::UNSUCCESSFUL));
    None
}

#[test]
fn sweep_rdpdr_session() {
    let msgs = dr_transcript();
    // The clean transcript answers every request.
    {
        let mut s = dr_session(false);
        let mut answered = 0;
        for (i, m) in msgs.iter().enumerate() {
            let o = s
                .receive(m)
                .unwrap_or_else(|e| panic!("clean message {i}: {e}"));
            answered += o.send.len();
        }
        assert!(answered >= 20, "{answered} replies");
    }
    for (name, read_only) in [("rdpdr_rw", false), ("rdpdr_ro", true)] {
        sweep_transcript(name, 8 << 20, 60, &msgs, None, |at, b| {
            dr_run(read_only, &msgs, at, b)
        });
    }
}

#[derive(Default)]
struct MemHandle {
    path: String,
    dir: bool,
    cursor: usize,
    pattern: String,
}

#[derive(Default)]
struct MemFs {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
    opens: Vec<OpenRequest>,
    closed: Vec<(String, bool)>,
    label: String,
    notify_pending: bool,
    locks: Vec<(LockOperation, bool, usize)>,
}

impl MemFs {
    fn new() -> Self {
        let mut m = Self::default();
        m.dirs.push("\\".into());
        m.files
            .insert("\\hello.txt".into(), b"hello world".to_vec());
        m.files.insert("\\second.txt".into(), b"2".to_vec());
        m.label = "Share".into();
        m
    }
}

fn entry(name: &str, size: i64, dir: bool) -> DirectoryEntry {
    DirectoryEntry {
        end_of_file: size,
        allocation_size: size,
        file_attributes: if dir { 0x10 } else { 0x20 },
        file_name: u16s(name),
        ..DirectoryEntry::default()
    }
}

impl DriveBackend for MemFs {
    type Handle = MemHandle;

    fn open(&mut self, r: &OpenRequest) -> Result<MemHandle, NtStatus> {
        self.opens.push(r.clone());
        let path = r.path.to_backslash_string();
        let dir = self.dirs.contains(&path);
        let exists = dir || self.files.contains_key(&path);
        match r.create_disposition {
            dr_code::FILE_OPEN if !exists => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
            dr_code::FILE_CREATE if exists => return Err(NtStatus::OBJECT_NAME_COLLISION),
            _ => {}
        }
        if !exists {
            if r.is_directory() {
                self.dirs.push(path.clone());
            } else {
                self.files.insert(path.clone(), Vec::new());
            }
        }
        Ok(MemHandle {
            dir: r.is_directory() || dir,
            path,
            ..MemHandle::default()
        })
    }

    fn close(&mut self, h: MemHandle, delete: bool) -> Result<(), NtStatus> {
        if delete {
            self.files.remove(&h.path);
        }
        self.closed.push((h.path, delete));
        Ok(())
    }

    fn read(&mut self, h: &mut MemHandle, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let f = self.files.get(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(f.len());
        let end = (start + length as usize).min(f.len());
        Ok(f[start..end].to_vec())
    }

    fn write(&mut self, h: &mut MemHandle, at: WriteOffset, data: &[u8]) -> Result<u32, NtStatus> {
        let f = self.files.get_mut(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = match at {
            WriteOffset::At(o) => usize::try_from(o).unwrap_or(usize::MAX),
            WriteOffset::Append => f.len(),
        };
        let end = start
            .checked_add(data.len())
            .ok_or(NtStatus::UNSUCCESSFUL)?;
        if end > (1 << 20) {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        if f.len() < end {
            f.resize(end, 0);
        }
        f[start..end].copy_from_slice(data);
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    fn device_control(
        &mut self,
        _h: &mut MemHandle,
        code: u32,
        input: &[u8],
        max: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        if code == 0x1234 {
            Ok(input.iter().copied().take(max as usize + 5).collect())
        } else {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    fn query_basic(&mut self, h: &mut MemHandle) -> Result<FileBasicInformation, NtStatus> {
        Ok(FileBasicInformation {
            creation_time: 1,
            file_attributes: if h.dir { 0x10 } else { 0x20 },
            ..FileBasicInformation::default()
        })
    }

    fn query_standard(&mut self, h: &mut MemHandle) -> Result<FileStandardInformation, NtStatus> {
        let n = self.files.get(&h.path).map_or(0, Vec::len);
        Ok(FileStandardInformation {
            end_of_file: i64::try_from(n).unwrap_or(0),
            allocation_size: i64::try_from(n).unwrap_or(0),
            number_of_links: 1,
            delete_pending: false,
            directory: h.dir,
        })
    }

    fn query_attribute_tag(
        &mut self,
        _h: &mut MemHandle,
    ) -> Result<FileAttributeTagInformation, NtStatus> {
        Ok(FileAttributeTagInformation::default())
    }

    fn set_end_of_file(&mut self, h: &mut MemHandle, size: u64) -> Result<(), NtStatus> {
        self.files
            .get_mut(&h.path)
            .ok_or(NtStatus::UNSUCCESSFUL)?
            .resize(usize::try_from(size.min(1 << 20)).unwrap_or(0), 0);
        Ok(())
    }

    fn rename(&mut self, h: &mut MemHandle, to: &DrivePath, replace: bool) -> Result<(), NtStatus> {
        let dest = to.to_backslash_string();
        if self.files.contains_key(&dest) && !replace {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }
        let data = self.files.remove(&h.path).ok_or(NtStatus::UNSUCCESSFUL)?;
        self.files.insert(dest.clone(), data);
        h.path = dest;
        Ok(())
    }

    fn query_directory(
        &mut self,
        h: &mut MemHandle,
        _class: u32,
        pattern: Option<&str>,
    ) -> Result<Option<DirectoryEntry>, NtStatus> {
        if let Some(p) = pattern {
            h.cursor = 0;
            h.pattern = p.into();
        }
        let names: Vec<(String, i64)> = self
            .files
            .iter()
            .filter(|(k, _)| h.pattern.is_empty() || h.pattern == "*" || k.ends_with(&h.pattern))
            .map(|(k, v)| (k.trim_start_matches('\\').to_owned(), v.len() as i64))
            .collect();
        let e = names.get(h.cursor).map(|(n, s)| entry(n, *s, false));
        h.cursor += 1;
        Ok(e)
    }

    fn notify_change(
        &mut self,
        _h: &mut MemHandle,
        _w: bool,
        _f: u32,
    ) -> Result<NotifyResult, NtStatus> {
        if self.notify_pending {
            Ok(NotifyResult::Pending)
        } else {
            Ok(NotifyResult::Ready(vec![1, 2, 3]))
        }
    }

    fn lock(
        &mut self,
        _h: &mut MemHandle,
        op: LockOperation,
        wait: bool,
        locks: &[LockInfo],
    ) -> Result<(), NtStatus> {
        self.locks.push((op, wait, locks.len()));
        Ok(())
    }

    fn volume_information(&mut self, _id: u32) -> Result<FsVolumeInformation, NtStatus> {
        Ok(FsVolumeInformation {
            volume_serial_number: 7,
            volume_label: u16s(&"L".repeat(40)),
            ..FsVolumeInformation::default()
        })
    }

    fn size_information(&mut self, _id: u32) -> Result<FsSizeInformation, NtStatus> {
        Ok(FsSizeInformation {
            total_allocation_units: 100,
            available_allocation_units: 50,
            sectors_per_allocation_unit: 8,
            bytes_per_sector: 512,
        })
    }

    fn attribute_information(&mut self, _id: u32) -> Result<FsAttributeInformation, NtStatus> {
        Ok(FsAttributeInformation {
            file_system_attributes: 3,
            maximum_component_name_length: 255,
            file_system_name: u16s("RDPKITFS"),
        })
    }

    fn set_volume_label(&mut self, _id: u32, label: &[u16]) -> Result<(), NtStatus> {
        self.label = String::from_utf16_lossy(label);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// rail: RailClient and the window orders
// ---------------------------------------------------------------------------------------------

use rdpkit::rail::{
    AppIdResponse, AppIdResponseEx, CachedIconInfo, ClientExec, ClientPdu as RailClientPdu,
    Compartment, ExecResult, Handshake as RailHandshake, HandshakeEx, IconInfo, LocalMoveSize,
    MinMaxInfo, MonitoredDesktop, Policy as RailPolicy, RailClient, Rect16,
    ServerPdu as RailServerPdu, ServerSysParam, TaskbarInfo, WString, WindowCachedIcon, WindowIcon,
    WindowInfo, WindowOrder,
};

const RAIL_MAX_PENDING: usize = 3;

fn ws(s: &str) -> WString {
    WString::from_text(s)
}

fn rail_policy() -> RailPolicy {
    RailPolicy {
        build_number: 0x4a61,
        handshake_timeout_ms: Some(500),
        exec_timeout_ms: Some(300),
        max_pending_exec: RAIL_MAX_PENDING,
        ..RailPolicy::default()
    }
}

fn rail_transcript() -> Vec<Vec<u8>> {
    let e = |p: RailServerPdu| p.encode().expect("rail pdu");
    vec![
        e(RailServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0x1771,
            flags: 0x0000_001F,
        })),
        e(RailServerPdu::ExecResult(ExecResult {
            flags: 0,
            exec_result: 0,
            raw_result: 0,
            exe_or_file: ws("a.exe"),
        })),
        e(RailServerPdu::SysParam(ServerSysParam::ScreenSaveActive(
            true,
        ))),
        e(RailServerPdu::MinMaxInfo(MinMaxInfo {
            window_id: 0x1234,
            max_width: 800,
            max_height: 600,
            max_pos_x: 0,
            max_pos_y: 0,
            min_track_width: 100,
            min_track_height: 100,
            max_track_width: 1000,
            max_track_height: 1000,
        })),
        e(RailServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: 0x1234,
            start: true,
            move_size_type: 2,
            x: 10,
            y: 20,
        })),
        e(RailServerPdu::AppId(AppIdResponse {
            window_id: 0x1234,
            application_id: ws("org.example.app"),
        })),
        e(RailServerPdu::AppIdEx(AppIdResponseEx {
            window_id: 0x1234,
            application_id: ws("org.example.app"),
            process_id: 77,
            process_image_name: ws("app.exe"),
        })),
        e(RailServerPdu::LangBar { status: 1 }),
        e(RailServerPdu::Compartment(Compartment {
            ime_state: 1,
            ime_conv_mode: 2,
            ime_sentence_mode: 3,
            kana_mode: 4,
        })),
        e(RailServerPdu::ZOrderSync {
            window_id_marker: 0x3000,
        }),
        e(RailServerPdu::Cloak {
            window_id: 0x1234,
            cloaked: true,
        }),
        e(RailServerPdu::PowerDisplayRequest { active: true }),
        e(RailServerPdu::TaskbarInfo(TaskbarInfo {
            message: 1,
            window_id_tab: 0x1234,
            body: 2,
        })),
        e(RailServerPdu::ExecResult(ExecResult {
            flags: 1,
            exec_result: 5,
            raw_result: 0x80070002,
            exe_or_file: ws("never-asked.exe"),
        })),
        e(RailServerPdu::Handshake(RailHandshake {
            build_number: 0x1771,
        })),
    ]
}

fn rail_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = RailClient::new(rail_policy());
    let mut now = 1_000u64;
    if c.start(now).is_err() {
        return Some("start refused".into());
    }
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        now += 100;
        if i == 1 {
            // More requests than the policy allows: the surplus is refused, not queued.
            for name in ["a.exe", "b.exe", "c.exe", "d.exe", "a.exe"] {
                let _ = c.send(
                    now,
                    &RailClientPdu::Exec(ClientExec {
                        flags: 0,
                        exe_or_file: ws(name),
                        working_dir: WString::default(),
                        arguments: WString::default(),
                    }),
                );
            }
        }
        let _ = c.receive(now, m);
        let _ = c.poll(now + 50);
        if c.pending_executions() > RAIL_MAX_PENDING {
            return Some(format!("{} executions pending", c.pending_executions()));
        }
    }
    // A clock storm: huge jumps, a clock that goes backwards, the wrap of u64.
    for t in [u64::MAX, 0, 1 << 40, u64::MAX - 1, 5] {
        let _ = c.poll(t);
        let _ = c.receive(t, msgs.get(1).map_or(&[][..], Vec::as_slice));
    }
    if c.pending_executions() > RAIL_MAX_PENDING {
        return Some("pending executions grew in the clock storm".into());
    }
    None
}

#[test]
fn sweep_rail_client() {
    let msgs = rail_transcript();
    // The clean transcript gets through: the handshake is accepted and every PDU is decoded.
    {
        let mut c = RailClient::new(rail_policy());
        c.start(1_000).expect("start");
        let mut events = 0;
        for (i, m) in msgs.iter().enumerate() {
            let out = c.receive(1_100 + i as u64, m);
            if let Ok(o) = out {
                events += o.events.len();
            }
        }
        assert!(events >= 5, "{events} events");
    }
    sweep_transcript("rail_client", 4 << 20, 100, &msgs, None, |at, b| {
        rail_run(&msgs, at, b)
    });
}

const RAIL_WINDOW_DUMP: &str = "2e 81 00 9e df 08 19 58 01 12 00 00 00 00 00 00 \
    00 cf 14 00 01 00 00 05 1a 00 46 00 69 00 6c 00 \
    65 00 20 00 45 00 78 00 70 00 6c 00 6f 00 72 00 \
    65 00 72 00 1b 01 00 00 34 01 00 00 07 00 00 00 \
    07 00 00 00 00 00 00 00 07 00 00 00 8d 00 00 00 \
    9a 00 00 00 8e 00 00 00 9a 00 00 00 e6 05 00 00 \
    42 03 00 00 01 00 00 00 00 00 e6 05 42 03 8d 00 \
    00 00 9a 00 00 00 01 00 00 00 00 00 e6 05 42 03";

const RAIL_NOTIFY_DUMP: &str = "2e 9d 04 01 00 00 52 8e 00 01 00 d2 9c 00 00 40 \
    00 2a 20 0e 20 43 00 6f 00 6d 00 6d 00 75 00 6e \
    00 69 00 63 00 61 00 74 00 6f 00 72 00 20 00 2d \
    00 20 00 4e 00 6f 00 74 00 20 00 73 00 69 00 67 \
    00 6e 00 65 00 64 00 20 00 69 00 6e 00 0e 20 2c \
    20 00 00 02 20 10 00 10 00 40 00 00 04 fe 03 00 \
    00 fc 01 00 00 fc 01 00 00 c0 01 00 00 80 00 00";

fn window_order_seeds() -> Vec<Vec<u8>> {
    let icon = IconInfo {
        cache_entry: 1,
        cache_id: 0,
        bpp: 32,
        width: 2,
        height: 2,
        color_table: None,
        bits_mask: vec![0xC0, 0xC0],
        bits_color: (0..16).collect(),
    };
    let paletted = IconInfo {
        bpp: 4,
        color_table: Some(vec![9; 8]),
        bits_color: vec![7; 2],
        ..icon.clone()
    };
    let rect = Rect16 {
        left: 0,
        top: 0,
        right: 1510,
        bottom: 834,
    };
    let window = WindowInfo {
        window_id: 0x0012_0158,
        is_new: true,
        owner_window_id: Some(0),
        style: Some((0x14cf_0000, 0x100)),
        show_state: Some(5),
        title: Some(ws("File Explorer")),
        client_offset: Some((283, 308)),
        resize_margin_x: Some((7, 7)),
        resize_margin_y: Some((0, 7)),
        window_offset: Some((141, 154)),
        window_client_delta: Some((142, 154)),
        window_size: Some((1510, 834)),
        window_rects: Some(vec![rect, rect]),
        visible_offset: Some((141, 154)),
        visibility_rects: Some(vec![rect]),
        enforce_server_zorder: Some(0),
        ..WindowInfo::default()
    };
    let orders = vec![
        WindowOrder::Window(window),
        WindowOrder::Icon(WindowIcon {
            window_id: 0x20,
            is_new: true,
            big: true,
            overlay: false,
            icon: icon.clone(),
        }),
        WindowOrder::Icon(WindowIcon {
            window_id: 0x20,
            is_new: false,
            big: false,
            overlay: true,
            icon: paletted,
        }),
        WindowOrder::CachedIcon(WindowCachedIcon {
            window_id: 0x20,
            is_new: false,
            big: false,
            overlay: true,
            cached: CachedIconInfo {
                cache_entry: 0x0102,
                cache_id: 3,
            },
        }),
        WindowOrder::DeletedWindow { window_id: 0x20 },
        WindowOrder::DeletedNotifyIcon {
            window_id: 0x20,
            notify_icon_id: 4,
        },
        WindowOrder::Desktop(MonitoredDesktop {
            hooked: true,
            arc_began: true,
            arc_completed: false,
            active_window_id: Some(0x20),
            window_ids: Some(vec![1, 2, 3]),
        }),
        WindowOrder::NonMonitoredDesktop,
    ];
    let mut v: Vec<Vec<u8>> = orders
        .iter()
        .map(|o| o.encode().expect("window order"))
        .collect();
    let mut w = hx(RAIL_WINDOW_DUMP);
    w.resize(129, 0);
    v.push(w);
    let mut n = hx(RAIL_NOTIFY_DUMP);
    n.resize(1181, 0);
    v.push(n);
    v
}

#[test]
fn sweep_rail_window_orders() {
    let seeds = window_order_seeds();
    for (i, s) in seeds.iter().enumerate() {
        assert!(WindowOrder::decode(s).is_ok(), "seed {i} decodes");
    }
    // A decode never consumes more than it was given, and what decodes encodes again without a
    // panic (the encoder may refuse a value it cannot carry).
    sweep_transcript("rail_window_orders", 8 << 20, 100, &seeds, None, |_, b| {
        if let Ok((order, used)) = WindowOrder::decode(b) {
            if used > b.len() {
                return Some(format!("consumed {used} of {} octets", b.len()));
            }
            let _ = order.encode();
        }
        None
    });
}

// ---------------------------------------------------------------------------------------------
// camera: CameraClient through a DvcManager
// ---------------------------------------------------------------------------------------------

use rdpkit::camera::{
    CameraBackend, CameraClient, CameraDevice, CameraLimits, ENUMERATOR_CHANNEL_NAME, ErrorCode,
    Format, MEDIA_FLAG_DECODING_REQUIRED, MediaType, Message as CamMessage, PROPERTY_CAP_AUTO,
    PROPERTY_CAP_MANUAL, PROPERTY_MODE_MANUAL, Pdu as CamPdu, PropertyDescription, PropertyValue,
    SampleOutcome, StartStreamInfo, StreamDescription, StreamInfo,
};

const CAM_ENUM: u32 = 1;
const CAM_DEV: u32 = 2;
const CAM_CH: &str = "RDCamera_Device_0";
const CAM_MAX_OUTGOING: usize = 8;
const CAM_MAX_PENDING: usize = 3;
const CAM_MAX_EVENTS: usize = 16;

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
    n: u32,
}

impl CameraBackend for CamMock {
    fn start(&mut self, _streams: &[StartStreamInfo]) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn sample(&mut self, _stream_index: u8) -> SampleOutcome {
        self.n += 1;
        match self.n % 3 {
            0 => SampleOutcome::Pending,
            1 => SampleOutcome::Ready(vec![0xAB; 600]),
            _ => SampleOutcome::Failed(ErrorCode::ITEM_NOT_FOUND),
        }
    }
    fn property(&mut self, _set: u8, _id: u8) -> Result<PropertyValue, ErrorCode> {
        Ok(PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: 7,
        })
    }
    fn set_property(&mut self, _set: u8, _id: u8, _value: PropertyValue) -> Result<(), ErrorCode> {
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

fn cam_msg(pdu: CamPdu) -> Vec<u8> {
    CamMessage { version: 2, pdu }.encode().expect("camera pdu")
}

/// Message 0 goes to the enumerator channel, the rest to the device channel.
fn cam_transcript() -> Vec<Vec<u8>> {
    vec![
        cam_msg(CamPdu::SelectVersionResponse),
        cam_msg(CamPdu::ActivateDevice),
        cam_msg(CamPdu::StreamListRequest),
        cam_msg(CamPdu::MediaTypeListRequest { stream_index: 0 }),
        cam_msg(CamPdu::CurrentMediaTypeRequest { stream_index: 0 }),
        cam_msg(CamPdu::StartStreams(vec![StartStreamInfo {
            stream_index: 0,
            media_type: cam_mt(1920, 1080),
        }])),
        cam_msg(CamPdu::SampleRequest { stream_index: 0 }),
        cam_msg(CamPdu::SampleRequest { stream_index: 0 }),
        cam_msg(CamPdu::SampleRequest { stream_index: 0 }),
        cam_msg(CamPdu::SampleRequest { stream_index: 0 }),
        cam_msg(CamPdu::PropertyListRequest),
        cam_msg(CamPdu::PropertyValueRequest {
            property_set: 2,
            property_id: 2,
        }),
        cam_msg(CamPdu::SetPropertyValue {
            property_set: 2,
            property_id: 2,
            value: PropertyValue {
                mode: PROPERTY_MODE_MANUAL,
                value: 9,
            },
        }),
        cam_msg(CamPdu::StopStreams),
        cam_msg(CamPdu::DeactivateDevice),
        cam_msg(CamPdu::ActivateDevice),
        cam_msg(CamPdu::StopStreams),
    ]
}

fn cam_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let limits = CameraLimits {
        max_devices: 2,
        max_pending_samples: CAM_MAX_PENDING,
        max_sample: 4096,
        max_events: CAM_MAX_EVENTS,
        max_outgoing: CAM_MAX_OUTGOING,
        ..CameraLimits::default()
    };
    let client = CameraClient::with_limits(2, limits).expect("client");
    let mut rig = DvcRig::new();
    rig.register(ENUMERATOR_CHANNEL_NAME, client.enumerator_handler());
    let h = client
        .add_device(cam_device(CAM_CH), Box::new(CamMock { n: 0 }))
        .expect("device");
    rig.register(CAM_CH.as_bytes(), h);
    if !rig.open(CAM_ENUM, ENUMERATOR_CHANNEL_NAME) {
        return Some("the enumerator channel did not open".into());
    }
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        if i == 0 {
            rig.send(CAM_ENUM, m);
            if !rig.open(CAM_DEV, CAM_CH.as_bytes()) {
                // The device channel only opens once the enumerator exists; a corrupted message 0
                // may leave the version unselected, which is allowed.
            }
        } else {
            rig.send(CAM_DEV, m);
        }
        // The caller's side: answer waiting requests, take what is queued.
        let _ = client.push_sample(CAM_CH, 0, vec![1; 100]);
        let _ = client.push_sample(CAM_CH, 0, vec![1; 5000]);
        let _ = client.fail_sample(CAM_CH, 0, ErrorCode::ITEM_NOT_FOUND);
        let _ = client.push_sample("no-such-device", 9, Vec::new());
        let events = client.take_events();
        if events.len() > CAM_MAX_EVENTS {
            return Some(format!("{} events held", events.len()));
        }
        let q = client.take_outgoing(CAM_CH);
        if q.len() > CAM_MAX_OUTGOING {
            return Some(format!("{} messages queued on the device", q.len()));
        }
        if client.take_enumerator_outgoing().len() > CAM_MAX_OUTGOING {
            return Some("enumerator queue over its bound".into());
        }
    }
    // Without draining: hammer sample requests and see the queue stays bounded.
    let req = cam_msg(CamPdu::SampleRequest { stream_index: 0 });
    for _ in 0..200 {
        rig.send(CAM_DEV, &req);
    }
    let q = client.take_outgoing(CAM_CH);
    if q.len() > CAM_MAX_OUTGOING {
        return Some(format!("{} messages queued after a request storm", q.len()));
    }
    None
}

#[test]
fn sweep_camera_client() {
    let msgs = cam_transcript();
    // The clean transcript negotiates, activates, streams and answers.
    {
        let client = CameraClient::new(2).expect("client");
        let mut rig = DvcRig::new();
        rig.register(ENUMERATOR_CHANNEL_NAME, client.enumerator_handler());
        let h = client
            .add_device(cam_device(CAM_CH), Box::new(CamMock { n: 0 }))
            .expect("device");
        rig.register(CAM_CH.as_bytes(), h);
        assert!(rig.open(CAM_ENUM, ENUMERATOR_CHANNEL_NAME));
        rig.send(CAM_ENUM, &msgs[0]);
        assert!(rig.open(CAM_DEV, CAM_CH.as_bytes()));
        let mut replies = 0;
        for m in &msgs[1..] {
            replies += DvcRig::payloads(&rig.send(CAM_DEV, m)).len();
        }
        assert!(replies >= 10, "{replies} replies");
    }
    sweep_transcript("camera_client", 8 << 20, 80, &msgs, None, |at, b| {
        cam_run(&msgs, at, b)
    });
}

// ---------------------------------------------------------------------------------------------
// udp and udp2: the connection state machines against a live peer, a caller clock and hostile
// datagrams
// ---------------------------------------------------------------------------------------------

use rdpkit::udp::{
    self, Config as UdpConfig, Connection as UdpConn, Datagram, Event as UdpEvent, FLAG_ACK,
    FLAG_DATA, FLAG_FEC, Header as UdpHeader, Limits as UdpLimits, MTU_MAX, Mode, Payload, Role,
};
use rdpkit::udp2::{
    self, Ack as Udp2Ack, AckVec, Config as Udp2Config, Connection as Udp2Conn, DataPayload,
    Event as Udp2Event, LongLength, Packet,
};

const UDP_QUEUE: usize = 64 << 10;

fn udp_limits() -> UdpLimits {
    UdpLimits {
        send_queue_bytes: UDP_QUEUE,
        ..UdpLimits::default()
    }
}

#[derive(Clone, Copy)]
struct UdpVariant {
    name: &'static str,
    mode: Mode,
    version: u16,
    fec_every: u8,
    cookie: bool,
}

const UDP_VARIANTS: [UdpVariant; 4] = [
    UdpVariant {
        name: "udp_reliable_v2_fec",
        mode: Mode::Reliable,
        version: udp::PROTOCOL_VERSION_2,
        fec_every: 2,
        cookie: false,
    },
    UdpVariant {
        name: "udp_lossy_v2_fec",
        mode: Mode::Lossy,
        version: udp::PROTOCOL_VERSION_2,
        fec_every: 3,
        cookie: false,
    },
    UdpVariant {
        name: "udp_reliable_v1",
        mode: Mode::Reliable,
        version: udp::PROTOCOL_VERSION_1,
        fec_every: 0,
        cookie: false,
    },
    UdpVariant {
        name: "udp_v3_cookie",
        mode: Mode::Reliable,
        version: udp::PROTOCOL_VERSION_3,
        fec_every: 0,
        cookie: true,
    },
];

fn udp_pair(v: UdpVariant) -> (UdpConn, UdpConn) {
    let hash = udp::cookie_hash(b"a security cookie");
    let mut c = UdpConfig::client(0x1000);
    c.mode = v.mode;
    c.max_version = v.version;
    c.fec_every = v.fec_every;
    c.receive_window = 64;
    c.limits = udp_limits();
    c.correlation_id = Some([0x42; 16]);
    if v.cookie {
        c.cookie_hash = Some(hash);
    }
    let mut s = UdpConfig::server(0x9000);
    s.max_version = v.version;
    s.fec_every = v.fec_every;
    s.receive_window = 64;
    s.limits = udp_limits();
    if v.cookie {
        s.cookie_hash = Some(hash);
    }
    (
        UdpConn::new(c).expect("client config"),
        UdpConn::new(s).expect("server config"),
    )
}

/// What a scenario asks of the harness: which datagram toward the target to replace, and where to
/// record the pristine ones.
struct UdpTap<'a> {
    replace: Option<(usize, &'a [u8])>,
    record: Option<&'a mut Vec<Vec<u8>>>,
}

/// Move datagrams both ways until quiet at `now`. `to_target` counts those bound for the target.
fn udp_exchange(
    c: &mut UdpConn,
    s: &mut UdpConn,
    target_is_server: bool,
    now: u64,
    count: &mut usize,
    tap: &mut UdpTap<'_>,
    seen: &mut usize,
) -> Option<String> {
    for _ in 0..100 {
        let mut moved = false;
        for from_client in [true, false] {
            loop {
                let d = if from_client {
                    c.poll_transmit(now)
                } else {
                    s.poll_transmit(now)
                };
                let Some(d) = d else { break };
                moved = true;
                if d.len() > usize::from(MTU_MAX) {
                    return Some(format!("a datagram of {} octets over the MTU", d.len()));
                }
                *seen += 1;
                let to_target = from_client == target_is_server;
                let mut payload: &[u8] = &d;
                if to_target {
                    if let Some(r) = tap.record.as_deref_mut() {
                        r.push(d.clone());
                    }
                    if let Some((at, bytes)) = tap.replace {
                        if *count == at {
                            payload = bytes;
                        }
                    }
                    *count += 1;
                }
                let _ = if from_client {
                    s.handle_datagram(now, payload)
                } else {
                    c.handle_datagram(now, payload)
                };
            }
        }
        if !moved {
            break;
        }
    }
    None
}

fn udp_scenario(v: UdpVariant, target_is_server: bool, tap: &mut UdpTap<'_>) -> Option<String> {
    let (mut c, mut s) = udp_pair(v);
    let mut now = 0u64;
    let mut count = 0usize;
    let mut seen = 0usize;
    let mut delivered = 0usize;
    let drain = |c: &mut UdpConn, s: &mut UdpConn, delivered: &mut usize| {
        for conn in [c, s] {
            while let Some(e) = conn.poll_event() {
                if let UdpEvent::Data(d) = e {
                    *delivered += d.len();
                }
            }
        }
    };
    for round in 0..36u64 {
        now += if round < 28 { 20 } else { 400 };
        if round == 4 {
            let _ = c.send(&[1; 2600]);
            let _ = s.send(&[2; 2600]);
        }
        if round == 9 {
            let _ = c.send(&[3; 900]);
            let _ = s.send(&[4; 900]);
        }
        if round == 14 {
            let _ = c.send(&[5; 100]);
            let _ = s.send(&[6; 100]);
        }
        c.handle_timeout(now);
        s.handle_timeout(now);
        if let Some(why) = udp_exchange(
            &mut c,
            &mut s,
            target_is_server,
            now,
            &mut count,
            tap,
            &mut seen,
        ) {
            return Some(why);
        }
        drain(&mut c, &mut s, &mut delivered);
    }
    // The send queue holds what its limit says and no more.
    let big = vec![0u8; UDP_QUEUE + 1];
    if c.send(&big).is_ok()
        && s.send(&big).is_ok()
        && c.is_established()
        && !c.negotiated().is_some_and(|n| n.lossy)
    {
        return Some("a send over the queue limit was accepted".into());
    }
    // A timer storm: keepalives, retransmissions, the give-up and the dead interval, driven by a
    // clock that jumps (and once goes backwards).
    for jump in [5_000u64, 17_000, 17_000, 70_000, 130_000, 400_000] {
        now += jump;
        c.handle_timeout(now);
        s.handle_timeout(now);
        if let Some(why) = udp_exchange(
            &mut c,
            &mut s,
            target_is_server,
            now,
            &mut count,
            tap,
            &mut seen,
        ) {
            return Some(why);
        }
        drain(&mut c, &mut s, &mut delivered);
    }
    c.handle_timeout(1);
    s.handle_timeout(u64::MAX);
    let _ = udp_exchange(
        &mut c,
        &mut s,
        target_is_server,
        u64::MAX,
        &mut count,
        tap,
        &mut seen,
    );
    drain(&mut c, &mut s, &mut delivered);
    // Whatever the target delivered cannot exceed what was sent plus what hostile datagrams can
    // carry (one datagram's worth each): no amplification.
    let sent = 2 * (2600 + 900 + 100);
    let forged = tap.replace.map_or(0, |(_, b)| b.len());
    if delivered > sent + forged + 2 * 1232 {
        return Some(format!("{delivered} octets delivered for {sent} sent"));
    }
    if seen > 5000 {
        return Some(format!("{seen} datagrams produced in one scenario"));
    }
    None
}

#[test]
fn sweep_udp_connections() {
    for v in UDP_VARIANTS {
        for target_is_server in [true, false] {
            let mut rec = Vec::new();
            let mut tap = UdpTap {
                replace: None,
                record: Some(&mut rec),
            };
            if let Some(why) = udp_scenario(v, target_is_server, &mut tap) {
                panic!("{} clean run: {why}", v.name);
            }
            assert!(
                rec.len() >= 1,
                "{} recorded {} datagrams for the {}",
                v.name,
                rec.len(),
                if target_is_server { "server" } else { "client" }
            );
            // Corrupt the handshake and the first data datagrams in full, and a stride of the rest.
            let keep: Vec<usize> = (0..rec.len()).filter(|i| *i < 12 || i % 5 == 0).collect();
            let name: &'static str = Box::leak(
                format!(
                    "{}_{}",
                    v.name,
                    if target_is_server { "srv" } else { "cli" }
                )
                .into_boxed_str(),
            );
            sweep_transcript(name, 16 << 20, 100, &rec, Some(&keep), |at, b| {
                let mut tap = UdpTap {
                    replace: Some((at, b)),
                    record: None,
                };
                udp_scenario(v, target_is_server, &mut tap)
            });
        }
    }
}

/// Forged acknowledgment vectors, ranges and FEC packets delivered to an established pair.
#[test]
fn sweep_udp_forged_ack_fec_storms() {
    let mut s = Sweep::new("udp_forged_storms", 16 << 20);
    let mut rng = Rng::new(0xACC0_FEC0);
    for v in &UDP_VARIANTS[..3] {
        for target_is_server in [true, false] {
            let label = format!("{}_{}", v.name, target_is_server);
            let base: u32 = if target_is_server { 0x1000 } else { 0x9000 };
            // A freshly established pair with data in flight in both directions.
            let setup = || {
                let (mut c, mut sv) = udp_pair(*v);
                let mut count = 0;
                let mut seen = 0;
                let mut tap = UdpTap {
                    replace: None,
                    record: None,
                };
                udp_exchange(
                    &mut c,
                    &mut sv,
                    target_is_server,
                    0,
                    &mut count,
                    &mut tap,
                    &mut seen,
                );
                let _ = c.send(&[7; 5000]);
                let _ = sv.send(&[8; 5000]);
                (c, sv)
            };
            for case in 0..400usize {
                let mut vector = Vec::new();
                let n = match case % 4 {
                    0 => 1,
                    1 => 30,
                    2 => 1000,
                    _ => 2048,
                };
                for _ in 0..n {
                    // Run-length elements of every state, including the unused ones and 63 long runs.
                    vector.push(match rng.below(6) {
                        0 => 0x3F,
                        1 => 0xFF,
                        2 => 0x80 | rng.byte() & 0x3F,
                        _ => rng.byte(),
                    });
                }
                let sn_ack = match case % 5 {
                    0 => base,
                    1 => base.wrapping_add(1 + rng.below(64) as u32),
                    2 => u32::MAX - rng.below(8) as u32,
                    3 => base.wrapping_sub(1 + rng.below(64) as u32),
                    _ => rng.next() as u32,
                };
                let payload = match case % 3 {
                    0 => Payload::None,
                    1 => Payload::Source {
                        sn_coded: sn_ack.wrapping_add(1),
                        sn_source_start: sn_ack,
                        data: vec![9; rng.below(1100)],
                    },
                    _ => Payload::Fec {
                        sn_coded: sn_ack,
                        sn_source_start: sn_ack.wrapping_sub(rng.below(300) as u32),
                        range: rng.byte(),
                        fec_index: rng.byte(),
                        data: vec![rng.byte(); rng.below(1100)],
                    },
                };
                let mut flags = FLAG_ACK;
                match payload {
                    Payload::None => {}
                    Payload::Source { .. } => flags |= FLAG_DATA,
                    Payload::Fec { .. } => flags |= FLAG_DATA | FLAG_FEC,
                }
                let d = Datagram {
                    header: UdpHeader {
                        sn_source_ack: sn_ack,
                        receive_window: rng.next() as u16,
                        flags,
                    },
                    syn: None,
                    ack_vector: Some(vector),
                    ack_of_acks: (case % 2 == 0).then(|| rng.next() as u32),
                    correlation_id: None,
                    synex: None,
                    payload,
                };
                let Ok(wire) = d.encode() else { continue };
                s.case(&label, &wire, || {
                    let (mut c, mut sv) = setup();
                    for step in 0..6u64 {
                        let now = 100 + step * 700;
                        let target = if target_is_server { &mut sv } else { &mut c };
                        let _ = target.handle_datagram(now, &wire);
                        target.handle_timeout(now);
                        while target.poll_transmit(now).is_some() {}
                        while target.poll_event().is_some() {}
                    }
                    None
                });
            }
        }
    }
    s.finish();
}

// ---- RDP-UDP2 ----

#[derive(Clone, Copy)]
struct Udp2Variant {
    name: &'static str,
    log_window: u8,
    long: LongLength,
    reorder: usize,
}

const UDP2_VARIANTS: [Udp2Variant; 2] = [
    Udp2Variant {
        name: "udp2_window10",
        log_window: 10,
        long: LongLength::Seven,
        reorder: 16,
    },
    Udp2Variant {
        name: "udp2_window4_zero_long",
        log_window: 4,
        long: LongLength::Zero,
        reorder: 4,
    },
];

fn udp2_pair(v: Udp2Variant) -> (Udp2Conn, Udp2Conn) {
    let mut cfg = Udp2Config::new(1232);
    cfg.log_window_size = v.log_window;
    cfg.long_length = v.long;
    cfg.limits.send_queue_bytes = UDP_QUEUE;
    cfg.limits.reorder_buffer = v.reorder;
    (
        Udp2Conn::new(cfg).expect("udp2 config"),
        Udp2Conn::new(cfg).expect("udp2 config"),
    )
}

fn udp2_exchange(
    a: &mut Udp2Conn,
    b: &mut Udp2Conn,
    target_is_b: bool,
    now: u64,
    count: &mut usize,
    tap: &mut UdpTap<'_>,
    seen: &mut usize,
) -> Option<String> {
    for _ in 0..100 {
        let mut moved = false;
        for from_a in [true, false] {
            loop {
                let w = if from_a {
                    a.poll_transmit(now)
                } else {
                    b.poll_transmit(now)
                };
                let Some(w) = w else { break };
                moved = true;
                if w.len() > 1232 {
                    return Some(format!("a datagram of {} octets over the MTU", w.len()));
                }
                *seen += 1;
                let to_target = from_a == target_is_b;
                let mut payload: &[u8] = &w;
                if to_target {
                    if let Some(r) = tap.record.as_deref_mut() {
                        r.push(w.clone());
                    }
                    if let Some((at, bytes)) = tap.replace {
                        if *count == at {
                            payload = bytes;
                        }
                    }
                    *count += 1;
                }
                let _ = if from_a {
                    b.handle_datagram(now, payload)
                } else {
                    a.handle_datagram(now, payload)
                };
            }
        }
        if !moved {
            break;
        }
    }
    None
}

fn udp2_scenario(v: Udp2Variant, target_is_b: bool, tap: &mut UdpTap<'_>) -> Option<String> {
    let (mut a, mut b) = udp2_pair(v);
    let mut now = 0u64;
    let mut count = 0usize;
    let mut seen = 0usize;
    let mut delivered = 0usize;
    let drain = |a: &mut Udp2Conn, b: &mut Udp2Conn, delivered: &mut usize| {
        for conn in [a, b] {
            while let Some(e) = conn.poll_event() {
                if let Udp2Event::Data(d) = e {
                    *delivered += d.len();
                }
            }
        }
    };
    for round in 0..36u64 {
        now += if round < 28 { 20_000 } else { 400_000 };
        if round == 2 {
            let _ = a.send(&[1; 2600]);
            let _ = b.send(&[2; 2600]);
        }
        if round == 7 {
            let _ = a.send(&[3; 900]);
            let _ = b.send(&[4; 900]);
            let _ = a.send_dummy(now, 600);
        }
        if round == 12 {
            let _ = a.send(&[5; 100]);
            let _ = b.send(&[6; 100]);
        }
        a.handle_timeout(now);
        b.handle_timeout(now);
        if let Some(why) =
            udp2_exchange(&mut a, &mut b, target_is_b, now, &mut count, tap, &mut seen)
        {
            return Some(why);
        }
        drain(&mut a, &mut b, &mut delivered);
    }
    let big = vec![0u8; UDP_QUEUE + 1];
    if a.send(&big).is_ok() && b.send(&big).is_ok() {
        return Some("a send over the queue limit was accepted".into());
    }
    for jump in [1_000_000u64, 4_500_000, 4_500_000, 17_000_000, 30_000_000] {
        now += jump;
        a.handle_timeout(now);
        b.handle_timeout(now);
        if let Some(why) =
            udp2_exchange(&mut a, &mut b, target_is_b, now, &mut count, tap, &mut seen)
        {
            return Some(why);
        }
        drain(&mut a, &mut b, &mut delivered);
    }
    a.handle_timeout(1);
    b.handle_timeout(u64::MAX);
    let _ = udp2_exchange(
        &mut a,
        &mut b,
        target_is_b,
        u64::MAX,
        &mut count,
        tap,
        &mut seen,
    );
    drain(&mut a, &mut b, &mut delivered);
    let sent = 2 * (2600 + 900 + 100);
    let forged = tap.replace.map_or(0, |(_, x)| x.len());
    if delivered > sent + forged + 2 * 1232 {
        return Some(format!("{delivered} octets delivered for {sent} sent"));
    }
    if seen > 5000 {
        return Some(format!("{seen} datagrams produced in one scenario"));
    }
    None
}

#[test]
fn sweep_udp2_connections() {
    for v in UDP2_VARIANTS {
        for target_is_b in [true, false] {
            let mut rec = Vec::new();
            let mut tap = UdpTap {
                replace: None,
                record: Some(&mut rec),
            };
            if let Some(why) = udp2_scenario(v, target_is_b, &mut tap) {
                panic!("{} clean run: {why}", v.name);
            }
            assert!(
                rec.len() >= 3,
                "{} recorded {} datagrams",
                v.name,
                rec.len()
            );
            let keep: Vec<usize> = (0..rec.len()).filter(|i| *i < 14 || i % 5 == 0).collect();
            let name: &'static str = Box::leak(
                format!("{}_{}", v.name, if target_is_b { "b" } else { "a" }).into_boxed_str(),
            );
            sweep_transcript(name, 16 << 20, 100, &rec, Some(&keep), |at, b| {
                let mut tap = UdpTap {
                    replace: Some((at, b)),
                    record: None,
                };
                udp2_scenario(v, target_is_b, &mut tap)
            });
        }
    }
}

/// Forged acknowledgments, acknowledgment vectors and sequence numbers delivered to an
/// established RDP-UDP2 pair.
#[test]
fn sweep_udp2_forged_ack_storms() {
    let mut s = Sweep::new("udp2_forged_storms", 16 << 20);
    let mut rng = Rng::new(0x0DD2_ACC0);
    for v in UDP2_VARIANTS {
        let label = v.name;
        let setup = || {
            let (mut a, mut b) = udp2_pair(v);
            let _ = a.send(&[7; 5000]);
            let _ = b.send(&[8; 5000]);
            let mut count = 0;
            let mut seen = 0;
            let mut tap = UdpTap {
                replace: None,
                record: None,
            };
            udp2_exchange(&mut a, &mut b, true, 0, &mut count, &mut tap, &mut seen);
            let _ = a.send(&[9; 3000]);
            (a, b)
        };
        for case in 0..600usize {
            let mut p = Packet::new(v.log_window);
            if case % 2 == 0 {
                let mut gaps = Vec::new();
                for _ in 0..rng.below(17) {
                    gaps.push(rng.byte());
                }
                p.ack = Some(Udp2Ack {
                    seq_num: rng.next() as u16,
                    received_ts: rng.next() as u32 & 0xFF_FFFF,
                    send_ack_time_gap: rng.byte(),
                    delay_ack_time_scale: (rng.below(16)) as u8,
                    delay_ack_time_additions: gaps,
                });
            } else {
                let n = [1usize, 20, 300, 2000][case % 4];
                p.ack_vec = Some(AckVec {
                    base_seq_num: rng.next() as u16,
                    timestamp: (case % 3 == 0).then(|| (rng.next() as u32 & 0xFF_FFFF, rng.byte())),
                    coded: (0..n).map(|_| rng.byte()).collect(),
                });
            }
            if case % 5 == 0 {
                p.ack_of_acks = Some(rng.next() as u16);
            }
            if case % 7 == 0 {
                p.data = Some(DataPayload {
                    seq_num: rng.next() as u16,
                    channel_seq_num: rng.next() as u16,
                    data: vec![rng.byte(); rng.below(1100)],
                });
            }
            let Ok(layout) = p.encode() else { continue };
            let wire = udp2::to_wire(&layout, case % 11 == 0, v.long);
            let target_a = case % 3 == 0;
            s.case(label, &wire, || {
                let (mut a, mut b) = setup();
                for step in 0..6u64 {
                    let now = 100_000 + step * 700_000;
                    let t = if target_a { &mut a } else { &mut b };
                    let _ = t.handle_datagram(now, &wire);
                    t.handle_timeout(now);
                    while t.poll_transmit(now).is_some() {}
                    while t.poll_event().is_some() {}
                }
                None
            });
        }
    }
    s.finish();
    // Silence an unused import when the roles are not named elsewhere.
    let _ = Role::Client;
}

// ---------------------------------------------------------------------------------------------
// scard: ScardClient, every IOCTL with truncated, bit-flipped and forged-length NDR
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::NtStatus as ScNtStatus;
use rdpkit::scard::{
    AtrMask, Bytes, Call, CardState, CardStatus, Charset, IoRequest as ScIoRequest, Output,
    Policy as ScPolicy, ReaderStateCall, ReaderStateReturn, Return, SCARD_AUTOALLOCATE,
    ScardClient, ScardCode, ScardContext, ScardHandle, SmartCardBackend, StringOp,
    TransmitResponse, TwoStringOp, ioctl, reader_state, value,
};

const SC_MAX_CONTEXTS: usize = 4;
const SC_MAX_INPUT: usize = 4096;

fn sc_client() -> ScardClient<Mock> {
    let mut c = ScardClient::with_policy(
        Mock {
            readers: vec![READER.to_owned()],
            atr: ATR.to_vec(),
            response: vec![0x6F, 0x00],
            ..Mock::default()
        },
        ScPolicy {
            max_contexts: SC_MAX_CONTEXTS,
            max_input: SC_MAX_INPUT,
        },
    );
    // The first context the mock hands out is the one the seeds name.
    let r = c.dispatch(Call::EstablishContext { scope: 2 });
    assert!(matches!(r, Return::EstablishContext { .. }), "{r:?}");
    c
}

/// One input of the sweep: an IOCTL and the NDR the server sent for it.
fn sc_run(ios: &[u32], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = sc_client();
    let io = ios[at];
    for round in 0..2 {
        match c.handle_device_control(io, bytes) {
            Ok((status, out)) => {
                if out.len() > (1 << 20) {
                    return Some(format!("a reply of {} octets", out.len()));
                }
                if bytes.len() > SC_MAX_INPUT && status != ScNtStatus(0xC000_0017) {
                    return Some(format!("an input over max_input answered {status:?}"));
                }
            }
            Err(_) => {}
        }
        if c.contexts().len() > SC_MAX_CONTEXTS {
            return Some(format!("{} contexts held", c.contexts().len()));
        }
        // The second round is the same call against whatever state the first left.
        let _ = round;
    }
    // Every decode of this input in both directions, alone.
    let _ = Call::decode(io, bytes);
    let _ = Return::decode(io, bytes);
    None
}

#[test]
fn sweep_scard_every_ioctl() {
    let calls = samples();
    let mut ios: Vec<u32> = calls.iter().map(Call::ioctl).collect();
    let mut msgs: Vec<Vec<u8>> = calls.iter().map(|c| c.encode().expect("seed")).collect();
    // Returns too: the decoders of the answers face the same hostile octets (a peer's answer).
    for (io, r) in return_samples() {
        ios.push(io);
        msgs.push(r.encode().expect("return seed"));
    }
    // Every IOCTL of the table has a seed of its own, and every seed decodes.
    let mut seen: Vec<u32> = calls.iter().map(Call::ioctl).collect();
    seen.sort_unstable();
    seen.dedup();
    let mut want = ioctl::ALL.to_vec();
    want.sort_unstable();
    assert_eq!(seen, want, "one seed per IOCTL");
    sweep_transcript("scard_every_ioctl", 16 << 20, 100, &msgs, None, |at, b| {
        sc_run(&ios, at, b)
    });
    // Forged lengths where NDR keeps them: every aligned word of every seed, replaced by the
    // counts a hostile peer would use. (The generic corpus forges only a stride of positions.)
    let mut s = Sweep::new("scard_forged_words", 16 << 20);
    for (i, m) in msgs.iter().enumerate() {
        for at in (0..m.len().saturating_sub(3)).step_by(4) {
            for v in [
                0x7FFF_FFF0u32,
                0xFFFF_FFFF,
                0x0001_0000,
                0x0100_0000,
                0x8000_0000,
                0,
                1,
            ] {
                let mut b = m.clone();
                b[at..at + 4].copy_from_slice(&v.to_le_bytes());
                s.case(&format!("seed{i}@{at}"), &b, || sc_run(&ios, i, &b));
            }
        }
    }
    s.finish();
}

#[test]
fn sweep_scard_context_and_input_bounds() {
    let mut s = Sweep::new("scard_bounds", 4 << 20);
    // A storm of EstablishContext: the list never grows past the policy, whatever the backend does.
    s.case("establish storm", &[], || {
        let mut c = sc_client();
        for _ in 0..200 {
            let _ = c.dispatch(Call::EstablishContext { scope: 2 });
            if c.contexts().len() > SC_MAX_CONTEXTS {
                return Some(format!("{} contexts held", c.contexts().len()));
            }
        }
        c.release_all();
        if !c.contexts().is_empty() {
            return Some("release_all left contexts".into());
        }
        None
    });
    // An input over the policy is answered without being decoded, for every IOCTL.
    s.case("oversize input", &[], || {
        let mut c = sc_client();
        let big = vec![0u8; SC_MAX_INPUT + 1];
        for io in ioctl::ALL {
            match c.handle_device_control(*io, &big) {
                Ok((st, out)) if st == ScNtStatus(0xC000_0017) && out.is_empty() => {}
                other => return Some(format!("{io:#x}: {other:?}")),
            }
        }
        // And an IOCTL nobody defined is dropped without a reply.
        if c.handle_device_control(0x0009_0000, &[]).is_ok() {
            return Some("an unknown IOCTL was answered".into());
        }
        None
    });
    s.finish();
}
const CTX: [u8; 4] = [0x00, 0x00, 0x01, 0xCD];
const HND: [u8; 4] = [0x00, 0x00, 0x01, 0xEA];
const READER: &str = "Gemplus USB Smart Card Reader 0";
const ATR: [u8; 9] = [0x3B, 0x16, 0x94, 0x41, 0x73, 0x74, 0x72, 0x69, 0x64];
fn ctx() -> ScardContext {
    ScardContext::new(&CTX).unwrap()
}

fn hnd() -> ScardHandle {
    ScardHandle::new(ctx(), &HND).unwrap()
}

/// One sample of every call, in both character sets where the IOCTL has both.
fn samples() -> Vec<Call> {
    let mut v = vec![
        Call::EstablishContext { scope: 2 },
        Call::ReleaseContext { context: ctx() },
        Call::IsValidContext { context: ctx() },
        Call::Cancel { context: ctx() },
        Call::AccessStartedEvent,
        Call::Reconnect {
            handle: hnd(),
            share_mode: 2,
            preferred_protocols: 3,
            initialization: 1,
        },
        Call::Disconnect {
            handle: hnd(),
            disposition: 3,
        },
        Call::BeginTransaction {
            handle: hnd(),
            disposition: 0,
        },
        Call::EndTransaction {
            handle: hnd(),
            disposition: 0,
        },
        Call::State {
            handle: hnd(),
            atr_is_null: false,
            cb_atr_len: 36,
        },
        Call::Transmit {
            handle: hnd(),
            send_pci: ScIoRequest {
                protocol: 1,
                extra: vec![1, 2, 3].into(),
            },
            send: vec![0x00, 0xA4, 0x04, 0x00, 0x00].into(),
            recv_pci: Some(ScIoRequest {
                protocol: 2,
                extra: vec![9; 5].into(),
            }),
            recv_buffer_is_null: false,
            cb_recv_length: 258,
        },
        Call::Control {
            handle: hnd(),
            control_code: 0x0031_3520,
            input: vec![0xAA; 7].into(),
            out_buffer_is_null: false,
            cb_out_buffer_size: 64,
        },
        Call::GetAttrib {
            handle: hnd(),
            attr_id: 0x0009_0303,
            attr_is_null: false,
            cb_attr_len: SCARD_AUTOALLOCATE,
        },
        Call::SetAttrib {
            handle: hnd(),
            attr_id: 0x0009_0303,
            attr: vec![1, 2, 3, 4, 5].into(),
        },
        Call::GetTransmitCount { handle: hnd() },
        Call::GetReaderIcon {
            context: ctx(),
            reader: READER.into(),
        },
        Call::GetDeviceTypeId {
            context: ctx(),
            reader: READER.into(),
        },
    ];
    let rs = |name: &str| ReaderStateCall {
        reader: name.into(),
        current_state: 0x0001_0000 | reader_state::SCARD_STATE_PRESENT,
        event_state: 0,
        atr: ATR.as_slice().into(),
    };
    for cs in [Charset::Ascii, Charset::Unicode] {
        v.extend([
            Call::ListReaderGroups {
                charset: cs,
                context: ctx(),
                groups_is_null: false,
                cch_groups: 0,
            },
            Call::ListReaders {
                charset: cs,
                context: ctx(),
                groups: vec!["SCard$DefaultReaders".into(), "Other".into()],
                readers_is_null: true,
                cch_readers: 0,
            },
            Call::ContextAndString {
                op: StringOp::IntroduceReaderGroup,
                charset: cs,
                context: ctx(),
                sz: "grp".into(),
            },
            Call::ContextAndString {
                op: StringOp::ForgetReaderGroup,
                charset: cs,
                context: ctx(),
                sz: "grp".into(),
            },
            Call::ContextAndString {
                op: StringOp::ForgetReader,
                charset: cs,
                context: ctx(),
                sz: READER.into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::IntroduceReader,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "device".into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::AddReaderToGroup,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "grp".into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::RemoveReaderFromGroup,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "grp".into(),
            },
            Call::LocateCards {
                charset: cs,
                context: ctx(),
                cards: vec!["Card A".into(), "Card B".into()],
                readers: vec![rs("R0"), rs("R1")],
            },
            Call::LocateCardsByAtr {
                charset: cs,
                context: ctx(),
                atr_masks: vec![
                    AtrMask {
                        atr: ATR.as_slice().into(),
                        mask: vec![0xFF; 9].into(),
                    },
                    AtrMask {
                        atr: Bytes::default(),
                        mask: Bytes::default(),
                    },
                ],
                readers: vec![rs("R0")],
            },
            Call::GetStatusChange {
                charset: cs,
                context: ctx(),
                timeout: 0xFFFF_FFFF,
                readers: vec![rs("\\\\?PnP?\\Notification"), rs("R1")],
            },
            Call::Connect {
                charset: cs,
                context: ctx(),
                reader: READER.into(),
                share_mode: 1,
                preferred_protocols: 0x8000_0003,
            },
            Call::Status {
                charset: cs,
                handle: hnd(),
                reader_names_is_null: true,
                cch_reader_len: 0,
            },
            Call::ReadCache {
                charset: cs,
                lookup_name: "Cached_CardProperties".into(),
                context: ctx(),
                card_identifier: (0u8..16).collect::<Vec<_>>().into(),
                freshness_counter: 7,
                data_is_null: false,
                cb_data_len: SCARD_AUTOALLOCATE,
            },
            Call::WriteCache {
                charset: cs,
                lookup_name: "Cached_CardProperties".into(),
                context: ctx(),
                card_identifier: (0u8..16).collect::<Vec<_>>().into(),
                freshness_counter: 7,
                data: vec![5; 300].into(),
            },
        ]);
    }
    v
}

fn return_samples() -> Vec<(u32, Return)> {
    let ok = ScardCode::S_SUCCESS;
    let rr = |c, e| ReaderStateReturn {
        current_state: c,
        event_state: e,
        atr: ATR.as_slice().into(),
    };
    let mut v = vec![
        (ioctl::SCARD_IOCTL_RELEASECONTEXT, Return::Long { code: ok }),
        (
            ioctl::SCARD_IOCTL_ESTABLISHCONTEXT,
            Return::EstablishContext {
                code: ok,
                context: ctx(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LISTREADERSA,
            Return::List {
                code: ok,
                msz: Output::LengthOnly(66),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LISTREADERGROUPSW,
            Return::List {
                code: ok,
                msz: Output::Data(vec![0; 4].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LOCATECARDSA,
            Return::StatusChange {
                code: ok,
                readers: vec![rr(1, 2), rr(3, 4)],
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETSTATUSCHANGEW,
            Return::StatusChange {
                code: ok,
                readers: (0..11).map(|i| rr(i, i + 1)).collect(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_CONNECTA,
            Return::Connect {
                code: ok,
                handle: hnd(),
                active_protocol: 2,
            },
        ),
        (
            ioctl::SCARD_IOCTL_RECONNECT,
            Return::Reconnect {
                code: ok,
                active_protocol: 1,
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATE,
            Return::State {
                code: ok,
                state: 6,
                protocol: 1,
                atr: Output::Data(ATR.as_slice().into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATE,
            Return::State {
                code: ok,
                state: 6,
                protocol: 1,
                atr: Output::LengthOnly(9),
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATUSA,
            Return::Status {
                code: ok,
                names: Output::Data(b"R0\0\0".as_slice().into()),
                state: 4,
                protocol: 2,
                atr: ATR.as_slice().into(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_TRANSMIT,
            Return::Transmit {
                code: ok,
                recv_pci: Some(ScIoRequest {
                    protocol: 1,
                    extra: vec![4, 5].into(),
                }),
                recv: Output::Data(vec![0x90, 0x00].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_TRANSMIT,
            Return::Transmit {
                code: ok,
                recv_pci: None,
                recv: Output::LengthOnly(2),
            },
        ),
        (
            ioctl::SCARD_IOCTL_CONTROL,
            Return::Control {
                code: ok,
                out: Output::Data(vec![1; 70].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETATTRIB,
            Return::GetAttrib {
                code: ok,
                attr: Output::Data(b"Gemplus".as_slice().into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_READCACHEW,
            Return::ReadCache {
                code: ok,
                data: Output::Data(vec![3; 5].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETTRANSMITCOUNT,
            Return::GetTransmitCount {
                code: ok,
                count: 12,
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETREADERICON,
            Return::GetReaderIcon {
                code: ok,
                data: Output::Data(vec![0x42; 1000].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETDEVICETYPEID,
            Return::GetDeviceTypeId {
                code: ok,
                device_id: 0x0003_0000,
            },
        ),
    ];
    // The failure form of every shape.
    for io in ioctl::ALL {
        v.push((*io, Return::failure(*io, ScardCode::E_NO_SERVICE)));
    }
    v
}

#[derive(Default)]
struct Mock {
    log: Vec<&'static str>,
    next_ctx: u8,
    readers: Vec<String>,
    atr: Vec<u8>,
    response: Vec<u8>,
    states: Vec<ReaderStateReturn>,
    release_fails: bool,
}

impl SmartCardBackend for Mock {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        self.log.push("establish");
        self.next_ctx = self.next_ctx.wrapping_add(1);
        ScardContext::new(&[0, 0, 1, 0xCCu8.wrapping_add(self.next_ctx)])
            .map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("release");
        if self.release_fails {
            Err(ScardCode::E_SERVICE_STOPPED)
        } else {
            Ok(())
        }
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("cancel");
        Ok(())
    }
    fn list_readers(
        &mut self,
        _c: &ScardContext,
        _groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        self.log.push("list_readers");
        Ok(self.readers.clone())
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        self.log.push("status_change");
        if self.states.is_empty() {
            return Ok(readers
                .iter()
                .map(|_| ReaderStateReturn::default())
                .collect());
        }
        Ok(self.states.clone())
    }
    fn connect(
        &mut self,
        c: &ScardContext,
        reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        self.log.push("connect");
        if reader != READER {
            return Err(ScardCode::E_UNKNOWN_READER);
        }
        Ok((
            ScardHandle::new(c.clone(), &HND).unwrap(),
            value::SCARD_PROTOCOL_T1,
        ))
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        self.log.push("reconnect");
        Ok(value::SCARD_PROTOCOL_T0)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        self.log.push("disconnect");
        Ok(())
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        self.log.push("begin");
        Ok(())
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        self.log.push("end");
        Ok(())
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        self.log.push("state");
        Ok(CardState {
            state: value::SCARD_SPECIFICMODE,
            protocol: value::SCARD_PROTOCOL_T1,
            atr: self.atr.clone().into(),
        })
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        self.log.push("status");
        Ok(CardStatus {
            reader_names: self.readers.clone(),
            state: value::SCARD_SPECIFICMODE,
            protocol: value::SCARD_PROTOCOL_T1,
            atr: self.atr.clone().into(),
        })
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &ScIoRequest,
        _send: &[u8],
        recv_pci: Option<&ScIoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        self.log.push("transmit");
        Ok(TransmitResponse {
            recv_pci: recv_pci.cloned(),
            data: self.response.clone().into(),
        })
    }
    fn control(&mut self, _h: &ScardHandle, code: u32, input: &[u8]) -> Result<Vec<u8>, ScardCode> {
        self.log.push("control");
        let mut v = code.to_le_bytes().to_vec();
        v.extend_from_slice(input);
        Ok(v)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, _id: u32) -> Result<Vec<u8>, ScardCode> {
        self.log.push("get_attrib");
        Ok(b"Gemplus".to_vec())
    }
}

// ---------------------------------------------------------------------------------------------
// rdpepc (printers) and rdpesp (serial and parallel ports): drivers fed RDPDR PDUs
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::{PrnCacheData, PrnUsingXps};
use rdpkit::rdpepc::{
    Handled as PrnHandled, PrinterAnnounce, PrinterBackend, PrinterClient, PrinterLimits, flags,
};
use rdpkit::rdpesp::{
    Handled as PortHandled, IOCTLS, PortBackend, PortClient, PortKind, PortLimits, Reply,
};

const PRN_MAX_JOBS: usize = 3;
const PRN_MAX_WRITE: usize = 4096;
const PRN_MAX_CACHE: usize = 4;
const PRN_MAX_CONFIG: usize = 512;

struct PrnBackend {
    taken: usize,
}

impl PrinterBackend for PrnBackend {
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
        self.taken += data.len();
        Ok(data.len())
    }
    fn close(&mut self, _printer_id: u32, _file_id: u32) -> Result<(), NtStatus> {
        Ok(())
    }
}

fn prn_client() -> PrinterClient<PrnBackend> {
    let mut c = PrinterClient::with_limits(
        PrnBackend { taken: 0 },
        PrinterLimits {
            max_printers: 4,
            max_open_jobs: PRN_MAX_JOBS,
            max_write: PRN_MAX_WRITE,
            max_cache_entries: PRN_MAX_CACHE,
            max_config: PRN_MAX_CONFIG,
        },
    );
    let mut p = PrinterAnnounce::new(4, 4, "Apollo P-1200", "Apollo P-1200").expect("printer");
    p.flags = flags::XPSFORMAT;
    c.add_printer(p).expect("add");
    let mut q = PrinterAnnounce::new(3, 3, "Canon", "Canon").expect("printer");
    q.flags = flags::DEFAULTPRINTER;
    c.add_printer(q).expect("add");
    c
}

fn prn_req(device: u32, file: u32, completion: u32, body: RequestBody) -> Vec<u8> {
    IoRequest {
        device_id: device,
        file_id: file,
        completion_id: completion,
        body,
    }
    .encode()
    .expect("printer request")
}

fn prn_transcript() -> Vec<Vec<u8>> {
    let create = |dev, id| {
        prn_req(
            dev,
            0,
            id,
            RequestBody::Create(CreateRequest {
                desired_access: 0x0012_0089,
                allocation_size: 0,
                file_attributes: 0,
                shared_access: 7,
                create_disposition: 1,
                create_options: 0x60,
                path: Vec::new(),
            }),
        )
    };
    let write = |dev, file, id, n: usize| {
        prn_req(
            dev,
            file,
            id,
            RequestBody::Write {
                offset: 0,
                data: vec![0x41; n],
            },
        )
    };
    let cache = |p: PrnCacheData| DrPdu::PrnCacheData(p).encode().expect("cache pdu");
    vec![
        create(4, 1),
        DrPdu::PrnUsingXps(PrnUsingXps {
            printer_id: 4,
            flags: 0,
        })
        .encode()
        .expect("xps"),
        create(4, 2),
        write(4, 1, 3, 100),
        write(4, 2, 4, 5000),
        create(3, 5),
        write(3, 3, 6, 10),
        prn_req(4, 1, 7, RequestBody::Close),
        prn_req(3, 3, 8, RequestBody::Close),
        prn_req(4, 2, 9, RequestBody::Close),
        cache(PrnCacheData::Add {
            port_dos_name: *b"PRN7\0\0\0\0",
            pnp_name: utf16z("pnp"),
            driver_name: utf16z("drv"),
            printer_name: utf16z("Queue A"),
            config_data: vec![1, 2, 3],
        }),
        cache(PrnCacheData::Add {
            port_dos_name: *b"PRN8\0\0\0\0",
            pnp_name: utf16z("pnp"),
            driver_name: utf16z("drv"),
            printer_name: utf16z("Queue B"),
            config_data: vec![4; 100],
        }),
        cache(PrnCacheData::Update {
            printer_name: utf16z("Queue A"),
            config_data: vec![9; 4],
        }),
        cache(PrnCacheData::Rename {
            old_name: utf16z("Queue A"),
            new_name: utf16z("Queue C"),
        }),
        cache(PrnCacheData::Delete {
            printer_name: utf16z("Queue B"),
        }),
        cache(PrnCacheData::Add {
            port_dos_name: *b"PRN9\0\0\0\0",
            pnp_name: utf16z("pnp"),
            driver_name: utf16z("drv"),
            printer_name: utf16z("Queue D"),
            config_data: vec![6; 600],
        }),
        create(9, 11),
        prn_req(
            4,
            1,
            12,
            RequestBody::DeviceControl {
                output_buffer_length: 8,
                io_control_code: 0x1234,
                input: vec![1],
            },
        ),
    ]
}

fn prn_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = prn_client();
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        let Ok(pdu) = DrPdu::decode(m) else { continue };
        if let Ok(PrnHandled::Completion(done)) = c.handle_pdu(&pdu) {
            if let CompletionBody::Write { length } = done.body {
                if length as usize > PRN_MAX_WRITE {
                    return Some(format!("a write of {length} octets completed"));
                }
            }
        }
        if c.open_jobs() > PRN_MAX_JOBS {
            return Some(format!("{} jobs open", c.open_jobs()));
        }
        if c.cache().len() > PRN_MAX_CACHE {
            return Some(format!("{} cache entries", c.cache().len()));
        }
    }
    c.remove_printer(4);
    if c.open_jobs() > PRN_MAX_JOBS {
        return Some("jobs left after a printer was removed".into());
    }
    None
}

#[test]
fn sweep_rdpepc_printer_client() {
    let msgs = prn_transcript();
    // The clean transcript runs a job, applies the cache and refuses what is over its bounds.
    {
        let mut c = prn_client();
        let mut completions = 0;
        let mut cache_changes = 0;
        for m in &msgs {
            match c.handle_pdu(&DrPdu::decode(m).expect("decodes")) {
                Ok(PrnHandled::Completion(_)) => completions += 1,
                Ok(PrnHandled::Cache(_)) => cache_changes += 1,
                _ => {}
            }
        }
        assert!(completions >= 10, "{completions} completions");
        assert!(cache_changes >= 4, "{cache_changes} cache changes");
    }
    sweep_transcript("rdpepc_printer", 8 << 20, 100, &msgs, None, |at, b| {
        prn_run(&msgs, at, b)
    });
}

// ---- ports ----

const PORT_DEVICE: u32 = 2;
const PORT_MAX_OPEN: usize = 2;
const PORT_MAX_PENDING: usize = 3;
const PORT_MAX_READ: usize = 4096;
const PORT_MAX_CONTROL_OUT: usize = 512;

struct PortMock {
    n: u32,
}

impl PortBackend for PortMock {
    fn open(&mut self, _file_id: u32) -> Result<(), NtStatus> {
        Ok(())
    }
    fn close(&mut self, _file_id: u32) {}
    fn read(&mut self, _file_id: u32, max: usize) -> Reply<Vec<u8>> {
        self.n += 1;
        if self.n % 2 == 0 {
            Reply::Pending
        } else {
            Reply::Ready(Ok(vec![5; max.min(100)]))
        }
    }
    fn write(&mut self, _file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        Ok(data.len())
    }
    fn control(
        &mut self,
        _file_id: u32,
        _ioctl: u32,
        input: &[u8],
        max_output: usize,
    ) -> Reply<Vec<u8>> {
        self.n += 1;
        if self.n % 5 == 0 {
            Reply::Pending
        } else {
            Reply::Ready(Ok(vec![input.len() as u8; max_output.min(20)]))
        }
    }
}

fn port_client(kind: PortKind) -> PortClient<PortMock> {
    PortClient::with_limits(
        kind,
        PORT_DEVICE,
        PortMock { n: 0 },
        PortLimits {
            max_open: PORT_MAX_OPEN,
            max_pending: PORT_MAX_PENDING,
            max_read: PORT_MAX_READ,
            max_write: PORT_MAX_READ,
            max_control_input: 256,
            max_control_output: PORT_MAX_CONTROL_OUT,
            allow_unlisted_ioctls: false,
        },
    )
}

fn port_transcript(kind: PortKind) -> Vec<Vec<u8>> {
    let req = |id, file, body| prn_req(PORT_DEVICE, file, id, body);
    let mut v = vec![req(
        1,
        0,
        RequestBody::Create(CreateRequest {
            desired_access: 0x0012_0089,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: 1,
            create_options: 0x60,
            path: Vec::new(),
        }),
    )];
    v.push(req(
        2,
        1,
        RequestBody::Read {
            length: 100,
            offset: 0,
        },
    ));
    v.push(req(
        3,
        1,
        RequestBody::Read {
            length: 0xFFFF_FFFF,
            offset: 0,
        },
    ));
    v.push(req(
        4,
        1,
        RequestBody::Write {
            offset: 0,
            data: vec![0x55; 64],
        },
    ));
    let mut id = 10;
    for (code, _, k) in IOCTLS {
        if k == kind {
            id += 1;
            v.push(req(
                id,
                1,
                RequestBody::DeviceControl {
                    output_buffer_length: 64,
                    io_control_code: code,
                    input: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
                },
            ));
        }
    }
    v.push(req(
        90,
        1,
        RequestBody::DeviceControl {
            output_buffer_length: 0xFFFF_FFFF,
            io_control_code: 0x001B_0050,
            input: Vec::new(),
        },
    ));
    v.push(req(91, 1, RequestBody::Close));
    v
}

fn port_run(kind: PortKind, msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = port_client(kind);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        let Ok(pdu) = DrPdu::decode(m) else { continue };
        if let Ok(PortHandled::Completions(done)) = c.handle_pdu(&pdu) {
            for d in done {
                let n = match &d.body {
                    CompletionBody::DeviceControl(b) => b.len(),
                    CompletionBody::Read(b) => b.len(),
                    _ => 0,
                };
                if n > PORT_MAX_READ.max(PORT_MAX_CONTROL_OUT) {
                    return Some(format!("a completion of {n} octets"));
                }
            }
        }
        if c.open_files() > PORT_MAX_OPEN {
            return Some(format!("{} files open", c.open_files()));
        }
    }
    // The caller finishes pending calls with results of any size.
    let _ = c.complete(2, Ok(vec![0; 100_000]));
    for id in 1..100u32 {
        let _ = c.complete(id, Ok(vec![0; 700]));
        let _ = c.complete(id, Err(NtStatus::UNSUCCESSFUL));
    }
    // The direct device-control entry points take any ioctl and any output length.
    for (code, _, _) in IOCTLS.iter().step_by(7) {
        let _ = c.handle_device_control(*code, &[1; 300]);
        let _ = c.handle_device_control_bounded(*code, &[1; 8], usize::MAX);
    }
    None
}

#[test]
fn sweep_rdpesp_port_client() {
    for (name, kind) in [
        ("rdpesp_serial", PortKind::Serial),
        ("rdpesp_parallel", PortKind::Parallel),
    ] {
        let msgs = port_transcript(kind);
        {
            let mut c = port_client(kind);
            let mut answered = 0;
            for m in &msgs {
                if let Ok(PortHandled::Completions(d)) =
                    c.handle_pdu(&DrPdu::decode(m).expect("decodes"))
                {
                    answered += d.len();
                }
            }
            assert!(answered >= 10, "{name}: {answered} completions");
        }
        sweep_transcript(name, 8 << 20, 100, &msgs, None, |at, b| {
            port_run(kind, &msgs, at, b)
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Dynamic-channel drivers behind a DvcManager: rdpepnp, rdpexps, rdpeai, rdpegt, rdpev, rdpevor
// and the (channel-less) desktop composition client rdpedc
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpeai as eai;
use rdpkit::rdpedc as edc;
use rdpkit::rdpegt as egt;
use rdpkit::rdpepnp as pnp;
use rdpkit::rdpev as ev;
use rdpkit::rdpevor as evor;
use rdpkit::rdpexps as xps;

/// The most octets one case may make a driver send back in total.
const DVC_OUT_LIMIT: usize = 1 << 20;

// ---- rdpepnp ----

const PNP_SERVER_VERSION: &str = "14000000 65000000 01000000 06000000 01000000";
const PNP_AUTHENTICATED: &str = "08000000 67000000";
const PNP_CAPS_REQ: &str = "00000000 05000000 0600";
const PNP_CREATE_REQ: &str = "00000000 04000000 04000000 000000c0 03000000 03000000 80000040";
const PNP_READ_REQ: &str = "00000000 00000000 08000000 01000070 ffffffff";
const PNP_WRITE_REQ: &str = "00000000 01000000 08000000 00000000 01000000 01000000 2d000000 20";
const PNP_IOCTL_REQ: &str =
    "00000000 02000000 40242200 10000000 08000000 02000000 2d000000 20720000 6c590000 00";
const PNP_CANCEL_REQ: &str = "ffffffff 06000000 00000000";
const PNP_GUID: [u8; 16] = [
    0x46, 0x9c, 0x4a, 0x2b, 0x8d, 0x65, 0xf2, 0x4a, 0xa9, 0x1d, 0x1e, 0x69, 0x18, 0x61, 0x70, 0x6c,
];
const PNP_INFO: u32 = 1;
const PNP_IO: u32 = 2;
const PNP_MAX_EVENTS: usize = 8;

struct PnpMock {
    n: u32,
}

impl pnp::PnpBackend for PnpMock {
    fn create(&mut self, _channel_id: u32, _request: &pnp::CreateFile) -> Result<(), u32> {
        Ok(())
    }
    fn read(&mut self, _ch: u32, _id: u32, max: usize, _offset: u64) -> pnp::Reply<Vec<u8>> {
        self.n += 1;
        if self.n % 2 == 0 {
            pnp::Reply::Pending
        } else {
            pnp::Reply::Ready(Ok(vec![0x2d; max.min(32)]))
        }
    }
    fn write(&mut self, _ch: u32, _id: u32, _offset: u64, data: &[u8]) -> Result<u32, u32> {
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }
    fn io_control(
        &mut self,
        _ch: u32,
        _id: u32,
        _code: u32,
        input: &[u8],
        max: usize,
    ) -> pnp::Reply<Vec<u8>> {
        self.n += 1;
        if self.n % 3 == 0 {
            pnp::Reply::Pending
        } else {
            pnp::Reply::Ready(Ok(vec![input.len() as u8; max.min(32)]))
        }
    }
}

fn pnp_device() -> pnp::PnpDevice {
    pnp::PnpDevice {
        description: pnp::DeviceDescription {
            client_device_id: 4,
            interface_guids: vec![PNP_GUID],
            hardware_id: pnp::multisz_encode(&["WUDF\\LB"]),
            compatibility_id: Vec::new(),
            device_description: utf16("Ts Fake Device"),
            custom_flag: 2,
            container_id: None,
            device_caps: None,
        },
    }
}

fn pnp_transcript() -> (Vec<Vec<u8>>, Vec<u32>) {
    let seeds = [
        (PNP_SERVER_VERSION, PNP_INFO),
        (PNP_AUTHENTICATED, PNP_INFO),
        (PNP_CAPS_REQ, PNP_IO),
        (PNP_CREATE_REQ, PNP_IO),
        (PNP_READ_REQ, PNP_IO),
        (PNP_WRITE_REQ, PNP_IO),
        (PNP_IOCTL_REQ, PNP_IO),
        (PNP_READ_REQ, PNP_IO),
        (PNP_CANCEL_REQ, PNP_IO),
        (PNP_IOCTL_REQ, PNP_IO),
    ];
    (
        seeds.iter().map(|(h, _)| hx(h)).collect(),
        seeds.iter().map(|(_, c)| *c).collect(),
    )
}

fn pnp_run(msgs: &[Vec<u8>], chans: &[u32], at: usize, bytes: &[u8]) -> Option<String> {
    let client = pnp::PnpClient::with_limits(pnp::PnpLimits {
        max_pending: 3,
        max_io: 4096,
        max_events: PNP_MAX_EVENTS,
        ..pnp::PnpLimits::default()
    });
    client
        .add_device(pnp_device(), Box::new(PnpMock { n: 0 }))
        .expect("device");
    let mut rig = DvcRig::new();
    rig.register(pnp::INFO_CHANNEL_NAME, client.info_handler());
    rig.register(pnp::IO_CHANNEL_NAME, client.io_handler());
    rig.open(PNP_INFO, pnp::INFO_CHANNEL_NAME);
    rig.open(PNP_IO, pnp::IO_CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(chans[i], m);
        if client.take_events().len() > PNP_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
        let _ = client.take_info_outgoing();
        let _ = client.take_outgoing(PNP_IO);
        // The caller finishes pending requests with hostile ids and sizes.
        let _ = client.complete(PNP_IO, 0x00FF_FFFF, Ok(vec![0; 100_000]));
        let _ = client.complete(PNP_IO, 1, Ok(vec![0; 100_000]));
    }
    let _ = client.remove_device(4);
    if rig.out_octets > DVC_OUT_LIMIT {
        return Some(format!("{} octets sent back", rig.out_octets));
    }
    None
}

#[test]
fn sweep_rdpepnp_client() {
    let (msgs, chans) = pnp_transcript();
    sweep_transcript("rdpepnp", 8 << 20, 100, &msgs, None, |at, b| {
        pnp_run(&msgs, &chans, at, b)
    });
}

// ---- rdpexps ----

const XPS_INIT_REQ: &str = "00000000 00000000 00010000 0d000000";
const XPS_ALL_CAPS_REQ: &str = "00000000 00000000 01010000";
const XPS_CONVERT_REQ_1: &str = "00000000 00000000 02010000 04000000 00000000 00000000 00000000";
const XPS_DOC_REQ_1: &str =
    "00000000 00000000 05010000 00000000 0000000000000000 00000000 00000000";
const XPS_DOC_REQ_2: &str =
    "00000000 00000000 05010000 02000000 0000000000000000 00000000 00000100";
const XPS_ASYNC_PRINTER_REQ: &str =
    "00000000 00000000 07010000 01000000 1601210000000000 01000000 01000000";
const XPS_PRINTER_CALLBACK_REQ: &str = "01000000 00000000 00010000 01000000 00000000";
const XPS_CALLBACK_ACK: &str = "01000000 00000000 00000000";
const XPS_RELEASE_1: &str = "01000000 00000000 01000000";
const XPS_CANCEL_DOC_REQ: &str = "00000000 00000000 09010000";
const XPS_CANCEL_PRINTER_REQ: &str = "00000000 00000000 0a010000";
const XPS_GET_VERSIONS_REQ: &str = "00000000 00000000 00010000 0d000000";
const XPS_BIND_REQ: &str = "00000000 00000000 01010000 0d000000 01000000";
const XPS_QUERY_NS_REQ: &str = "00000000 00000000 02010000";
const XPS_CAP_REQ: &str = "00000000 00000000 04010000 00000000 0b00 00000000";
const XPS_DRIVER: u32 = 1;
const XPS_TICKET: u32 = 2;
const XPS_MAX_EVENTS: usize = 8;

struct XpsMock;

impl xps::XpsBackend for XpsMock {
    fn handle(&mut self, _printer_id: u32, request: &xps::Request) -> xps::Outcome {
        use xps::{Outcome, Response, ResponseKind as K};
        let Some(kind) = request.response_kind() else {
            return Outcome::Unsupported;
        };
        Outcome::Response(match kind {
            K::InitPrinter => Response::InitPrinter { result: 0 },
            K::GetSupportedVersions => Response::GetSupportedVersions {
                versions: vec![1],
                result: 0,
            },
            K::BindPrinter => Response::BindPrinter {
                options: 1,
                devmode_flags: 0,
                namespaces: vec![
                    "http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords"
                        .into(),
                ],
                result: 0,
            },
            K::QueryDevNs => Response::QueryDevNs {
                default_namespace: Some("ns".into()),
                result: 0,
            },
            K::ConvertDevmode => Response::ConvertDevmode {
                output_buffer: vec![1; 64],
                cb_needed: 64,
                return_value: 1,
                error_code: 0,
                result: 0,
            },
            K::GetDeviceCap => Response::GetDeviceCap {
                return_value: 1,
                output_buffer: vec![2; 16],
                result: 0,
            },
            K::DocProperties => Response::DocProperties {
                return_value: 1,
                error_code: 0,
                out_devmode: vec![3; 32],
                result: 0,
            },
            K::AsyncPrinterProps => Response::AsyncPrinterProps { result: 0 },
            K::AsyncDocProps => Response::AsyncDocProps { result: 0 },
            K::CancelAsyncPrinterProps => Response::CancelAsyncPrinterProps { result: 0 },
            K::CancelAsyncDocProps => Response::CancelAsyncDocProps { result: 0 },
            K::MoveDocProperties => Response::MoveDocProperties { result: 0 },
            _ => return Outcome::Unsupported,
        })
    }
}

fn xps_transcript() -> (Vec<Vec<u8>>, Vec<u32>) {
    let seeds = [
        (XPS_GET_VERSIONS_REQ, XPS_TICKET),
        (XPS_BIND_REQ, XPS_TICKET),
        (XPS_QUERY_NS_REQ, XPS_TICKET),
        (XPS_INIT_REQ, XPS_DRIVER),
        (XPS_ALL_CAPS_REQ, XPS_DRIVER),
        (XPS_CONVERT_REQ_1, XPS_DRIVER),
        (XPS_DOC_REQ_1, XPS_DRIVER),
        (XPS_DOC_REQ_2, XPS_DRIVER),
        (XPS_ASYNC_PRINTER_REQ, XPS_DRIVER),
        (XPS_PRINTER_CALLBACK_REQ, XPS_DRIVER),
        (XPS_CALLBACK_ACK, XPS_DRIVER),
        (XPS_CAP_REQ, XPS_DRIVER),
        (XPS_CANCEL_DOC_REQ, XPS_DRIVER),
        (XPS_CANCEL_PRINTER_REQ, XPS_DRIVER),
        (XPS_RELEASE_1, XPS_DRIVER),
    ];
    (
        seeds.iter().map(|(h, _)| hx(h)).collect(),
        seeds.iter().map(|(_, c)| *c).collect(),
    )
}

fn xps_run(msgs: &[Vec<u8>], chans: &[u32], at: usize, bytes: &[u8]) -> Option<String> {
    let client = xps::XpsClient::with_limits(
        Box::new(XpsMock),
        xps::XpsLimits {
            max_channels: 4,
            max_interfaces: 4,
            max_events: XPS_MAX_EVENTS,
            max_message: 64 << 10,
        },
    );
    client.add_printer(13).expect("printer");
    let mut rig = DvcRig::new();
    rig.register(xps::DRIVER_CHANNEL_NAME, client.driver_handler());
    rig.register(xps::TICKET_CHANNEL_NAME, client.ticket_handler());
    rig.open(XPS_DRIVER, xps::DRIVER_CHANNEL_NAME);
    rig.open(XPS_TICKET, xps::TICKET_CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(chans[i], m);
        if client.take_events().len() > XPS_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
        let _ = client.take_outgoing(XPS_DRIVER);
    }
    if rig.out_octets > DVC_OUT_LIMIT {
        return Some(format!("{} octets sent back", rig.out_octets));
    }
    None
}

#[test]
fn sweep_rdpexps_client() {
    let (msgs, chans) = xps_transcript();
    // The clean transcript is answered on both channels.
    {
        let client = xps::XpsClient::new(Box::new(XpsMock));
        client.add_printer(13).expect("printer");
        let mut rig = DvcRig::new();
        rig.register(xps::DRIVER_CHANNEL_NAME, client.driver_handler());
        rig.register(xps::TICKET_CHANNEL_NAME, client.ticket_handler());
        assert!(rig.open(XPS_DRIVER, xps::DRIVER_CHANNEL_NAME));
        assert!(rig.open(XPS_TICKET, xps::TICKET_CHANNEL_NAME));
        let mut replies = 0;
        for (m, c) in msgs.iter().zip(&chans) {
            replies += DvcRig::payloads(&rig.send(*c, m)).len();
        }
        assert!(replies >= 5, "{replies} replies");
    }
    sweep_transcript("rdpexps", 8 << 20, 100, &msgs, None, |at, b| {
        xps_run(&msgs, &chans, at, b)
    });
}

// ---- rdpeai ----

struct EaiMock;

impl eai::AudioInputBackend for EaiMock {
    fn open(&mut self, _request: &eai::OpenRequest<'_>) -> Result<(), u32> {
        Ok(())
    }
    fn close(&mut self) {}
}

const EAI_CH: u32 = 7;
const EAI_MAX_OUTGOING: usize = 8;
const EAI_MAX_EVENTS: usize = 8;

fn eai_transcript() -> Vec<Vec<u8>> {
    let server = match eai::Pdu::decode(&hx(EAI_SERVER_FORMATS)).expect("formats") {
        eai::Pdu::Formats(f) => f,
        other => panic!("not formats: {other:?}"),
    };
    let mut open = match eai::Pdu::decode(&hx(EAI_OPEN)).expect("open") {
        eai::Pdu::Open(o) => o,
        other => panic!("not open: {other:?}"),
    };
    open.initial_format = 1;
    let e = |p: eai::Pdu| p.encode().expect("eai pdu");
    vec![
        e(eai::Pdu::Version(2)),
        e(eai::Pdu::Formats(server)),
        e(eai::Pdu::Open(open.clone())),
        e(eai::Pdu::FormatChange(0)),
        e(eai::Pdu::FormatChange(2)),
        e(eai::Pdu::FormatChange(1)),
        e(eai::Pdu::Open(open)),
        e(eai::Pdu::Version(1)),
    ]
}

fn eai_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let pcm = |c, r| AudioFormatSnd::pcm(c, r, 16).expect("pcm");
    let server_formats = match eai::Pdu::decode(&msgs[1]) {
        Ok(eai::Pdu::Formats(f)) => f.formats,
        _ => Vec::new(),
    };
    let mut supported = Vec::new();
    supported.extend(server_formats.iter().take(2).cloned());
    supported.push(pcm(1, 8000));
    supported.push(pcm(2, 44100));
    let client = eai::AudioInputClient::with_limits(
        2,
        supported,
        Box::new(EaiMock),
        eai::AudioInputLimits {
            max_formats: 64,
            max_packet: 4096,
            max_outgoing: EAI_MAX_OUTGOING,
            max_events: EAI_MAX_EVENTS,
            ..eai::AudioInputLimits::default()
        },
    )
    .ok()?;
    let mut rig = DvcRig::new();
    rig.register(eai::CHANNEL_NAME, client.handler());
    rig.open(EAI_CH, eai::CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(EAI_CH, m);
        let _ = client.push_audio(vec![1; 100]);
        let _ = client.push_audio(vec![1; 5000]);
        if client.take_events().len() > EAI_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
        if client.take_outgoing().len() > EAI_MAX_OUTGOING {
            return Some("outgoing queue over its bound".into());
        }
    }
    // Audio pushed without draining stays within the queue bound.
    for _ in 0..100 {
        let _ = client.push_audio(vec![9; 64]);
    }
    if client.take_outgoing().len() > EAI_MAX_OUTGOING {
        return Some("outgoing queue over its bound after a push storm".into());
    }
    if rig.out_octets > DVC_OUT_LIMIT {
        return Some(format!("{} octets sent back", rig.out_octets));
    }
    None
}

use rdpkit::rdpsnd::AudioFormat as AudioFormatSnd;

#[test]
fn sweep_rdpeai_client() {
    let msgs = eai_transcript();
    // The clean sequence reaches the open state.
    {
        let client = eai::AudioInputClient::new(
            2,
            vec![AudioFormatSnd::pcm(2, 44100, 16).expect("pcm")],
            Box::new(EaiMock),
        )
        .expect("client");
        let mut rig = DvcRig::new();
        rig.register(eai::CHANNEL_NAME, client.handler());
        assert!(rig.open(EAI_CH, eai::CHANNEL_NAME));
        for m in msgs.iter().take(3) {
            rig.send(EAI_CH, m);
        }
    }
    sweep_transcript("rdpeai", 8 << 20, 100, &msgs, None, |at, b| {
        eai_run(&msgs, at, b)
    });
}

// ---- rdpegt ----

const EGT_UPDATE: &str = "78000000 01000000 22020400 BA7A0080 01000000 00000000 E2010300 00000000
10000000 8A000000 F0010000 7E010000 23010000 72000000 78040000 CA020000
02000000 30000000 20000000 01000000 01000000 00000000 00000000 00000000
E0010000 F4000000 00000000 00000000 E0010000 F4000000 00";
const EGT_CLEAR: &str = "48000000 01000000 22020400 BA7A0080 02000000 00000000 00000000 00000000
00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
00000000 00000000 00";
const EGT_CH: u32 = 3;
const EGT_MAX_MAPPINGS: usize = 3;
const EGT_MAX_EVENTS: usize = 8;

fn egt_transcript() -> Vec<Vec<u8>> {
    let update = match egt::Pdu::decode(&hx(EGT_UPDATE)).expect("update") {
        egt::Pdu::Update(u) => u,
        egt::Pdu::Clear { .. } => panic!("not an update"),
    };
    let with = |id: u64, top: i32| {
        let mut u = update.clone();
        u.mapping_id = id;
        u.tracked.top = top;
        egt::Pdu::Update(u).encode().expect("update")
    };
    vec![
        hx(EGT_UPDATE),
        with(0x8000_7ABA_0004_0222, 99),
        with(5, 0),
        with(6, 1),
        with(7, 2),
        with(8, 3),
        hx(EGT_CLEAR),
        with(9, 4),
        hx(EGT_CLEAR),
    ]
}

fn egt_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let client = egt::GeometryClient::with_limits(egt::GeometryLimits {
        max_mappings: EGT_MAX_MAPPINGS,
        max_events: EGT_MAX_EVENTS,
        max_rejections: 3,
        ..egt::GeometryLimits::default()
    });
    let mut rig = DvcRig::new();
    rig.register(egt::CHANNEL_NAME, client.handler());
    rig.open(EGT_CH, egt::CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(EGT_CH, m);
        if client.mapping_count() > EGT_MAX_MAPPINGS {
            return Some(format!("{} mappings held", client.mapping_count()));
        }
        if client.take_events().len() > EGT_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
    }
    None
}

#[test]
fn sweep_rdpegt_client() {
    let msgs = egt_transcript();
    {
        let client = egt::GeometryClient::new();
        let mut rig = DvcRig::new();
        rig.register(egt::CHANNEL_NAME, client.handler());
        assert!(rig.open(EGT_CH, egt::CHANNEL_NAME));
        rig.send(EGT_CH, &msgs[0]);
        assert_eq!(client.mapping_count(), 1);
    }
    sweep_transcript("rdpegt", 8 << 20, 100, &msgs, None, |at, b| {
        egt_run(&msgs, at, b)
    });
}

// ---- rdpedc (orders fed to the composition client, singly and as one stream) ----

fn edc_transcript() -> Vec<Vec<u8>> {
    use edc::{EventType, LogicalSurface, Order, SurfaceObject};
    let ls = |create, h, flags| {
        Order::LogicalSurface(LogicalSurface {
            create,
            flags,
            h_lsurface: h,
            width: 0,
            height: 0,
            hwnd: 0x1234,
            luid: 0,
        })
    };
    let so = |cache_id, destroy, h_surf, cx, cy| {
        Order::Surface(SurfaceObject {
            cache_id,
            destroy,
            bpp: 32,
            flags: 0,
            h_surf,
            cx,
            cy,
        })
    };
    let orders = vec![
        Order::Toggle(EventType::COMPOSITION_ON),
        ls(true, 1, edc::HLSURF_REDIRECTION),
        ls(true, 2, edc::HLSURF_COMPOSEONCE),
        ls(true, 3, 0),
        so(9, false, 0x70, 64, 32),
        so(10, false, 0x71, 128, 128),
        so(11, false, 0x72, 8, 8),
        Order::Associate {
            associate: true,
            h_lsurface: 1,
            h_surf: 0x70,
        },
        Order::Associate {
            associate: true,
            h_lsurface: 2,
            h_surf: 0x71,
        },
        Order::SwitchSurface { cache_id: 9 },
        Order::CompositorReferencePending { h_lsurface: 1 },
        Order::FlushComposeOnce {
            cache_id: 9,
            h_lsurface: 2,
        },
        Order::Toggle(EventType::DWM_DESK_ENTER),
        ls(false, 1, 0),
        so(9, true, 0x70, 0, 0),
        Order::Associate {
            associate: false,
            h_lsurface: 2,
            h_surf: 0x71,
        },
        Order::Toggle(EventType::COMPOSITION_OFF),
        // Over the pixel bound: refused, and the last order so that the clean run can skip it.
        so(12, false, 0x73, 1 << 20, 1 << 20),
    ];
    orders.iter().map(|o| o.encode().expect("order")).collect()
}

const EDC_MAX_LOGICAL: usize = 4;
const EDC_MAX_SURFACES: usize = 4;

fn edc_client() -> edc::CompositionClient {
    edc::CompositionClient::with_limits(edc::CompositionLimits {
        max_logical_surfaces: EDC_MAX_LOGICAL,
        max_surfaces: EDC_MAX_SURFACES,
        max_surface_pixels: 1 << 16,
    })
}

fn edc_run(msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = edc_client();
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        match c.process_bytes(m) {
            Ok((_, used)) if used == 0 || used > m.len() => {
                return Some(format!("{used} octets used of {}", m.len()));
            }
            _ => {}
        }
        let _ = c.compositor_opened(1);
        let _ = c.compositor_opened(u64::MAX);
        if c.logical_surface_count() > EDC_MAX_LOGICAL || c.surface_count() > EDC_MAX_SURFACES {
            return Some(format!(
                "{} logical surfaces, {} surfaces",
                c.logical_surface_count(),
                c.surface_count()
            ));
        }
    }
    // The same orders as one stream with the damaged one inside: the loop that walks it must
    // advance on every success.
    let mut c = edc_client();
    let mut all = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        all.extend_from_slice(if i == at { bytes } else { m });
    }
    let mut rest: &[u8] = &all;
    let mut steps = 0;
    while !rest.is_empty() {
        steps += 1;
        if steps > all.len() + 1 {
            return Some("the stream did not advance".into());
        }
        match c.process_bytes(rest) {
            Ok((_, used)) if used > 0 && used <= rest.len() => rest = &rest[used..],
            Ok(_) => return Some("a successful step used no octets or too many".into()),
            Err(_) => match edc::order_len(rest) {
                Ok(n) if n > 0 && n <= rest.len() => rest = &rest[n..],
                _ => break,
            },
        }
    }
    None
}

#[test]
fn sweep_rdpedc_composition_client() {
    let msgs = edc_transcript();
    {
        let mut c = edc_client();
        for m in &msgs[..msgs.len() - 1] {
            c.process_bytes(m)
                .unwrap_or_else(|e| panic!("clean order: {e}"));
        }
        assert!(
            c.process_bytes(&msgs[msgs.len() - 1]).is_err(),
            "the oversize surface is refused"
        );
    }
    sweep_transcript("rdpedc", 4 << 20, 100, &msgs, None, |at, b| {
        edc_run(&msgs, at, b)
    });
}

// ---- rdpev ----

const EV_P: [u8; 16] = *b"presentation-id!";
const EV_CTRL: u32 = 1;
const EV_S1: u32 = 2;
const EV_MAX_EVENTS: usize = 8;
const EV_MAX_OUTGOING: usize = 8;

fn ev_guid(s: &str) -> [u8; 16] {
    hx(s).try_into().expect("16 octets")
}

fn ev_audio_mt(fixed: u32) -> ev::MediaType {
    ev::MediaType {
        major_type: ev_guid("61756473 00001000 800000aa 00389b71"),
        sub_type: ev_guid("62010000 00001000 800000aa 00389b71"),
        fixed_size_samples: fixed,
        temporal_compression: 1,
        sample_size: 0,
        format_type: ev_guid("819f5805 56c3ce11 bf0100aa 0055595a"),
        format: hx(
            "62010200 00770100 c05d0000 00101800 12001800 03000000 00000000 00000000 e0000000",
        ),
    }
}

fn ev_sample(n: usize) -> ev::ServerPdu {
    ev::ServerPdu::OnSample {
        presentation_id: EV_P,
        stream_id: 1,
        sample: ev::DataSample {
            start_time: 1,
            end_time: 2,
            throttle_duration: 0,
            sample_flags: 0,
            sample_extensions: 1,
            data: vec![7; n],
        },
    }
}

fn ev_transcript() -> (Vec<Vec<u8>>, Vec<u32>) {
    use ev::ServerPdu as P;
    let items: Vec<(P, u32)> = vec![
        (
            P::SetChannelParams {
                presentation_id: EV_P,
                stream_id: 0,
            },
            EV_CTRL,
        ),
        (
            P::SetChannelParams {
                presentation_id: EV_P,
                stream_id: 1,
            },
            EV_S1,
        ),
        (
            P::RimExchangeCapabilityRequest {
                capability_value: 1,
            },
            EV_CTRL,
        ),
        (
            P::ExchangeCapabilitiesReq {
                capabilities: vec![ev::Capability::new(1, 2), ev::Capability::new(2, 1)],
            },
            EV_CTRL,
        ),
        (
            P::NewPresentation {
                presentation_id: EV_P,
                platform_cookie: 1,
            },
            EV_CTRL,
        ),
        (
            P::CheckFormatSupportReq {
                platform_cookie: 1,
                no_rollover_flags: 0,
                media_type: ev_audio_mt(0),
            },
            EV_CTRL,
        ),
        (
            P::AddStream {
                presentation_id: EV_P,
                stream_id: 1,
                media_type: ev_audio_mt(0),
            },
            EV_CTRL,
        ),
        (
            P::SetTopologyReq {
                presentation_id: EV_P,
            },
            EV_CTRL,
        ),
        (
            P::SetAllocator {
                presentation_id: EV_P,
                stream_id: 1,
                c_buffers: 4,
                cb_buffer: 4096,
                cb_align: 1,
                cb_prefix: 0,
            },
            EV_S1,
        ),
        (
            P::NotifyPreroll {
                presentation_id: EV_P,
                stream_id: 1,
            },
            EV_S1,
        ),
        (
            P::OnPlaybackStarted {
                presentation_id: EV_P,
                playback_start_offset: 0,
                is_seek: 0,
            },
            EV_CTRL,
        ),
        (ev_sample(1000), EV_S1),
        (ev_sample(70_000), EV_S1),
        (
            P::OnPlaybackRateChanged {
                presentation_id: EV_P,
                stream_id: Some(1),
                new_rate: 2.0,
            },
            EV_CTRL,
        ),
        (
            P::SetSourceVideoRect {
                presentation_id: EV_P,
                left: 0.0,
                top: 0.0,
                right: 1.0,
                bottom: 1.0,
            },
            EV_CTRL,
        ),
        (
            P::OnPlaybackPaused {
                presentation_id: EV_P,
            },
            EV_CTRL,
        ),
        (
            P::OnPlaybackRestarted {
                presentation_id: EV_P,
            },
            EV_CTRL,
        ),
        (
            P::OnPlaybackStopped {
                presentation_id: EV_P,
            },
            EV_CTRL,
        ),
        (
            P::RemoveStream {
                presentation_id: EV_P,
                stream_id: 1,
            },
            EV_CTRL,
        ),
        (
            P::ShutdownPresentationReq {
                presentation_id: EV_P,
            },
            EV_CTRL,
        ),
    ];
    let mut msgs = Vec::new();
    let mut chans = Vec::new();
    for (i, (p, c)) in items.into_iter().enumerate() {
        msgs.push(
            ev::ServerMessage::new(i as u32, p)
                .encode()
                .expect("rdpev message"),
        );
        chans.push(c);
    }
    (msgs, chans)
}

fn ev_run(msgs: &[Vec<u8>], chans: &[u32], at: usize, bytes: &[u8]) -> Option<String> {
    let log = Rc::new(RefCell::new(EvLog::default()));
    let client = ev::VideoClient::with_config(
        Box::new(EvMock {
            log: Rc::clone(&log),
            outcome: ev::SampleOutcome::Queued,
            fail_stream: None,
        }),
        ev::VideoConfig::default(),
        ev::VideoLimits {
            max_channels: 4,
            max_presentations: 2,
            max_streams: 4,
            max_sample: 64 << 10,
            max_pending_acks: 4,
            max_events: EV_MAX_EVENTS,
            max_outgoing: EV_MAX_OUTGOING,
        },
    );
    let mut rig = DvcRig::new();
    rig.register(ev::CHANNEL_NAME, client.handler());
    rig.open(EV_CTRL, ev::CHANNEL_NAME);
    rig.open(EV_S1, ev::CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(chans[i], m);
        let _ = client.sample_played(&EV_P, 1);
        if client.take_events().len() > EV_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
        if client.take_outgoing().len() > EV_MAX_OUTGOING {
            return Some("outgoing queue over its bound".into());
        }
    }
    // Samples that are never played: the acknowledgments owed stay bounded.
    for _ in 0..50 {
        rig.send(
            EV_S1,
            &ev::ServerMessage::new(99, ev_sample(10))
                .encode()
                .unwrap_or_default(),
        );
    }
    if client.take_outgoing().len() > EV_MAX_OUTGOING {
        return Some("outgoing queue over its bound after a sample storm".into());
    }
    if rig.out_octets > DVC_OUT_LIMIT {
        return Some(format!("{} octets sent back", rig.out_octets));
    }
    None
}

#[test]
fn sweep_rdpev_client() {
    let (msgs, chans) = ev_transcript();
    // The clean transcript is answered (capabilities, format check, topology).
    {
        let log = Rc::new(RefCell::new(EvLog::default()));
        let client = ev::VideoClient::new(Box::new(EvMock {
            log: Rc::clone(&log),
            outcome: ev::SampleOutcome::Played,
            fail_stream: None,
        }));
        let mut rig = DvcRig::new();
        rig.register(ev::CHANNEL_NAME, client.handler());
        assert!(rig.open(EV_CTRL, ev::CHANNEL_NAME));
        assert!(rig.open(EV_S1, ev::CHANNEL_NAME));
        let mut replies = 0;
        for (m, c) in msgs.iter().zip(&chans) {
            replies += DvcRig::payloads(&rig.send(*c, m)).len();
        }
        assert!(replies >= 4, "{replies} replies");
        assert!(log.borrow().calls.len() >= 6, "{:?}", log.borrow().calls);
    }
    sweep_transcript("rdpev", 12 << 20, 60, &msgs, None, |at, b| {
        ev_run(&msgs, &chans, at, b)
    });
}

// ---- rdpevor ----

struct EvorSink;

impl evor::VideoSink for EvorSink {
    fn start(&mut self, _request: &evor::PresentationRequest) -> bool {
        true
    }
    fn sample(&mut self, _sample: &evor::VideoSample) {}
    fn stop(&mut self, _presentation_id: u8) {}
}

const EVOR_CTRL: u32 = 1;
const EVOR_DATA: u32 = 2;
const EVOR_MAX_EVENTS: usize = 8;
const EVOR_MAX_OUTGOING: usize = 8;

fn evor_start() -> evor::PresentationRequest {
    evor::PresentationRequest {
        presentation_id: 3,
        version: 1,
        command: evor::COMMAND_START,
        frame_rate: 29,
        average_bitrate_kbps: 4800,
        reserved: 0,
        source_width: 480,
        source_height: 244,
        scaled_width: 480,
        scaled_height: 244,
        hns_timestamp_offset: 66_609_445_540,
        geometry_mapping_id: 0x8000_7ABA_0004_0222,
        video_subtype_id: evor::MF_VIDEO_FORMAT_H264,
        extra_data: hx(
            "00000001 6742C015 95A07821 F9E10000 03000100 0003003C 0DA08846 A0000000 0168CE3C 80",
        ),
    }
}

fn evor_packet(
    sample_number: u32,
    index: u16,
    of: u16,
    flags: u8,
    payload: &[u8],
) -> evor::Message {
    evor::Message::VideoData(evor::VideoData {
        presentation_id: 3,
        version: 1,
        flags,
        reserved: 0,
        hns_timestamp: 1000 * u64::from(sample_number),
        hns_duration: 333,
        current_packet_index: index,
        packets_in_sample: of,
        sample_number,
        sample: payload.to_vec(),
    })
}

fn evor_transcript() -> (Vec<Vec<u8>>, Vec<u32>) {
    let mut stop = evor_start();
    stop.command = evor::COMMAND_STOP;
    let items: Vec<(evor::Message, u32)> = vec![
        (evor::Message::PresentationRequest(evor_start()), EVOR_CTRL),
        (
            evor_packet(
                1,
                0,
                1,
                evor::DATA_FLAG_KEYFRAME | evor::DATA_FLAG_HAS_TIMESTAMPS,
                &[1; 200],
            ),
            EVOR_DATA,
        ),
        (
            evor_packet(2, 0, 3, evor::DATA_FLAG_HAS_TIMESTAMPS, &[2; 100]),
            EVOR_DATA,
        ),
        (evor_packet(2, 1, 3, 0, &[2; 100]), EVOR_DATA),
        (evor_packet(2, 2, 3, 0, &[2; 100]), EVOR_DATA),
        (
            evor_packet(3, 0, 2, evor::DATA_FLAG_HAS_TIMESTAMPS, &[3; 100]),
            EVOR_DATA,
        ),
        (evor_packet(3, 5, 2, 0, &[3; 10]), EVOR_DATA),
        (
            evor_packet(4, 0, 1, evor::DATA_FLAG_HAS_TIMESTAMPS, &[4; 5000]),
            EVOR_DATA,
        ),
        (evor::Message::PresentationRequest(evor_start()), EVOR_CTRL),
        (evor::Message::PresentationRequest(stop), EVOR_CTRL),
        (
            evor_packet(5, 0, 1, evor::DATA_FLAG_HAS_TIMESTAMPS, &[5; 10]),
            EVOR_DATA,
        ),
    ];
    let mut msgs = Vec::new();
    let mut chans = Vec::new();
    for (m, c) in items {
        msgs.push(m.encode().expect("rdpevor message"));
        chans.push(c);
    }
    (msgs, chans)
}

fn evor_run(msgs: &[Vec<u8>], chans: &[u32], at: usize, bytes: &[u8]) -> Option<String> {
    let client = evor::VideoClient::with_limits(
        Box::new(EvorSink),
        evor::VideoLimits {
            max_sample: 4096,
            max_events: EVOR_MAX_EVENTS,
            max_outgoing: EVOR_MAX_OUTGOING,
            ..evor::VideoLimits::default()
        },
    );
    let mut rig = DvcRig::new();
    rig.register(evor::CONTROL_CHANNEL_NAME, client.control_handler());
    rig.register(evor::DATA_CHANNEL_NAME, client.data_handler());
    rig.open(EVOR_CTRL, evor::CONTROL_CHANNEL_NAME);
    rig.open(EVOR_DATA, evor::DATA_CHANNEL_NAME);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        rig.send(chans[i], m);
        if client.take_events().len() > EVOR_MAX_EVENTS {
            return Some("event queue over its bound".into());
        }
        if client.take_outgoing().len() > EVOR_MAX_OUTGOING {
            return Some("outgoing queue over its bound".into());
        }
    }
    // Packets of one forged sample: the reassembly never holds more than max_sample.
    for n in 0..64u16 {
        rig.send(
            EVOR_DATA,
            &evor_packet(77, n, 64, 0, &[0; 1000])
                .encode()
                .unwrap_or_default(),
        );
    }
    if rig.out_octets > DVC_OUT_LIMIT {
        return Some(format!("{} octets sent back", rig.out_octets));
    }
    None
}

#[test]
fn sweep_rdpevor_client() {
    let (msgs, chans) = evor_transcript();
    {
        let client = evor::VideoClient::new(Box::new(EvorSink));
        let mut rig = DvcRig::new();
        rig.register(evor::CONTROL_CHANNEL_NAME, client.control_handler());
        rig.register(evor::DATA_CHANNEL_NAME, client.data_handler());
        assert!(rig.open(EVOR_CTRL, evor::CONTROL_CHANNEL_NAME));
        assert!(rig.open(EVOR_DATA, evor::DATA_CHANNEL_NAME));
        let out = rig.send(EVOR_CTRL, &msgs[0]);
        assert!(!DvcRig::payloads(&out).is_empty(), "the start is answered");
        assert_eq!(client.active_presentation(), Some(3));
    }
    sweep_transcript("rdpevor", 8 << 20, 100, &msgs, None, |at, b| {
        evor_run(&msgs, &chans, at, b)
    });
}
/// The Sound Formats PDU of 4.1.3: 21 formats, `cbSizeFormatsPacket` 0x80000000.
const EAI_SERVER_FORMATS: &str = "
02 15 00 00 00 00 00 00 80 01 00 02 00 44 ac 00
00 10 b1 02 00 04 00 10 00 00 00 02 00 02 00 44
ac 00 00 47 ad 00 00 00 08 04 00 20 00 f4 07 07
00 00 01 00 00 00 02 00 ff 00 00 00 00 c0 00 40
00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11 00 02
00 44 ac 00 00 db ac 00 00 00 08 04 00 02 00 f9
07 02 00 02 00 22 56 00 00 27 57 00 00 00 04 04
00 20 00 f4 03 07 00 00 01 00 00 00 02 00 ff 00
00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30 ff 88
01 18 ff 11 00 02 00 22 56 00 00 b9 56 00 00 00
04 04 00 02 00 f9 03 02 00 01 00 44 ac 00 00 a3
56 00 00 00 04 04 00 20 00 f4 07 07 00 00 01 00
00 00 02 00 ff 00 00 00 00 c0 00 40 00 f0 00 00
00 cc 01 30 ff 88 01 18 ff 11 00 01 00 44 ac 00
00 6d 56 00 00 00 04 04 00 02 00 f9 07 02 00 02
00 11 2b 00 00 19 2c 00 00 00 02 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 02 00 11 2b 00 00 a9 2b 00 00 00 02 04 00 02
00 f9 01 02 00 01 00 22 56 00 00 93 2b 00 00 00
02 04 00 20 00 f4 03 07 00 00 01 00 00 00 02 00
ff 00 00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30
ff 88 01 18 ff 11 00 01 00 22 56 00 00 5c 2b 00
00 00 02 04 00 02 00 f9 03 31 00 01 00 44 ac 00
00 fd 22 00 00 41 00 00 00 02 00 40 01 02 00 02
00 40 1f 00 00 00 20 00 00 00 02 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 02 00 40 1f 00 00 ae 1f 00 00 00 02 04 00 02
00 f9 01 02 00 01 00 11 2b 00 00 0c 16 00 00 00
01 04 00 20 00 f4 01 07 00 00 01 00 00 00 02 00
ff 00 00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30
ff 88 01 18 ff 11 00 01 00 11 2b 00 00 d4 15 00
00 00 01 04 00 02 00 f9 01 31 00 01 00 22 56 00
00 7e 11 00 00 41 00 00 00 02 00 40 01 02 00 01
00 40 1f 00 00 00 10 00 00 00 01 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 01 00 40 1f 00 00 d7 0f 00 00 00 01 04 00 02
00 f9 01 31 00 01 00 11 2b 00 00 bf 08 00 00 41
00 00 00 02 00 40 01 31 00 01 00 40 1f 00 00 59
06 00 00 41 00 00 00 02 00 40 01";

/// The Open PDU of 4.1.6.
const EAI_OPEN: &str = "03 9d 08 00 00 0b 00 00 00 fe ff 02 00 44 ac 00
00 10 b1 02 00 04 00 10 00 16 00 10 00 03 00 00
00 01 00 00 00 00 00 10 00 80 00 00 aa 00 38 9b
71";

#[derive(Default)]
struct EvLog {
    calls: Vec<String>,
}

struct EvMock {
    log: Rc<RefCell<EvLog>>,
    outcome: ev::SampleOutcome,
    fail_stream: Option<u32>,
}

impl EvMock {
    fn note(&self, s: String) {
        self.log.borrow_mut().calls.push(s);
    }
}

impl ev::VideoBackend for EvMock {
    fn platforms(&self) -> u32 {
        ev::capability::PLATFORM_MF | ev::capability::PLATFORM_DSHOW
    }
    fn audio_supported(&self) -> bool {
        true
    }
    fn check_format(
        &mut self,
        mt: &ev::MediaType,
        preferred: u32,
        no_rollover: bool,
    ) -> ev::FormatSupport {
        self.note(format!(
            "check {preferred} {no_rollover} {}",
            mt.format.len()
        ));
        if mt.sub_type[0] == 0x62 {
            ev::FormatSupport::Supported(ev::Platform::MediaFoundation)
        } else {
            ev::FormatSupport::Unsupported
        }
    }
    fn new_presentation(&mut self, _id: &[u8; 16], cookie: u32) -> Result<(), u32> {
        self.note(format!("new {cookie}"));
        Ok(())
    }
    fn add_stream(
        &mut self,
        _id: &[u8; 16],
        stream_id: u32,
        _mt: &ev::MediaType,
    ) -> Result<(), u32> {
        self.note(format!("add {stream_id}"));
        if self.fail_stream == Some(stream_id) {
            Err(0x8007_000e)
        } else {
            Ok(())
        }
    }
    fn remove_stream(&mut self, _id: &[u8; 16], stream_id: u32) {
        self.note(format!("remove {stream_id}"));
    }
    fn shutdown_presentation(&mut self, _id: &[u8; 16]) {
        self.note("shutdown".into());
    }
    fn playback(&mut self, _id: &[u8; 16], c: ev::PlaybackCommand) {
        self.note(format!("playback {c:?}"));
    }
    fn set_allocator(&mut self, _id: &[u8; 16], s: u32, a: ev::Allocator) {
        self.note(format!("allocator {s} {} {}", a.buffers, a.buffer_size));
    }
    fn sample(&mut self, _id: &[u8; 16], s: u32, sample: &ev::DataSample) -> ev::SampleOutcome {
        self.note(format!("sample {s} {}", sample.data.len()));
        self.outcome
    }
    fn flush(&mut self, _id: &[u8; 16], s: u32) {
        self.note(format!("flush {s}"));
    }
    fn set_source_rect(&mut self, _id: &[u8; 16], l: f32, _t: f32, r: f32, _b: f32) {
        self.note(format!("rect {l} {r}"));
    }
    fn stream_volume(&mut self, _id: &[u8; 16], v: u32, muted: bool) {
        self.note(format!("volume {v} {muted}"));
    }
}

// ---------------------------------------------------------------------------------------------
// rdstls, rdsaad and tsgu: byte-stream clients
// ---------------------------------------------------------------------------------------------

use rdpkit::rdsaad::{self, Assertion, AuthResult, ServerNonce};
use rdpkit::rdstls::{
    self, AuthRequest as StlsAuthRequest, AuthResponse as StlsAuthResponse, AutoReconnect,
    Capabilities as StlsCaps, Credential, PasswordCreds,
};
use rdpkit::tsgu::{
    self, ChannelResponse, Client as TsgClient, ClientConfig as TsgConfig, Opaque,
    Packet as TsgPacket, TunnelAuthResponse, TunnelResponse,
};

/// Feed `msgs` (message `at` replaced) whole or in chunks of `chunk` octets.
fn chunks_of(data: &[u8], chunk: usize) -> Vec<&[u8]> {
    if chunk == 0 || data.is_empty() {
        return vec![data];
    }
    data.chunks(chunk).collect()
}

fn stls_creds() -> PasswordCreds {
    PasswordCreds {
        redirection_guid: b"G\0U\0".to_vec(),
        user_name: utf16z("al"),
        domain: utf16z("D"),
        password: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01],
    }
}

fn stls_run(
    cookie: bool,
    chunk: usize,
    msgs: &[Vec<u8>],
    at: usize,
    bytes: &[u8],
) -> Option<String> {
    let cred = if cookie {
        Credential::AutoReconnect(AutoReconnect {
            session_id: 7,
            cookie: vec![0xAA; 28],
        })
    } else {
        Credential::Password(stls_creds())
    };
    let mut c = rdstls::Client::new(cred);
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        for part in chunks_of(m, chunk) {
            if let Ok(out) = c.feed(part) {
                for s in &out.send {
                    if s.len() > 1 << 20 {
                        return Some("an oversize request".into());
                    }
                }
            }
        }
    }
    let _ = c.take_remaining();
    None
}

#[test]
fn sweep_rdstls_client() {
    let msgs = vec![
        StlsCaps::version_1().encode(),
        StlsAuthResponse {
            result_code: rdstls::result::SUCCESS,
        }
        .encode(),
        vec![3, 0, 0, 11, 2, 0xf0, 0x80],
    ];
    for (name, cookie, chunk) in [
        ("rdstls_password", false, 0),
        ("rdstls_cookie_bytewise", true, 1),
    ] {
        sweep_transcript(name, 4 << 20, 100, &msgs, None, |at, b| {
            stls_run(cookie, chunk, &msgs, at, b)
        });
    }
    // Unbounded input after the end of the exchange is the next layer's, held for it: 1 MiB is
    // held as is (documented), and nothing quadratic happens when it arrives in small pieces.
    let mut c = rdstls::Client::new(Credential::Password(stls_creds()));
    let _ = c.feed(&msgs[0]);
    let _ = c.feed(&msgs[1]);
    for _ in 0..4096 {
        let _ = c.feed(&[0; 256]);
    }
    assert_eq!(c.take_remaining().len(), 4096 * 256);
    let _ = StlsAuthRequest::decode(&[]);
}

fn saad_run(chunk: usize, msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = rdsaad::Client::new();
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        for part in chunks_of(m, chunk) {
            if let Ok(Some(rdsaad::Event::ServerNonce(_))) = c.feed(part) {
                let _ = c.send_assertion(&Assertion::new("a.b.c".into()));
            }
        }
    }
    let _ = c.take_remaining();
    None
}

#[test]
fn sweep_rdsaad_client_and_json_reader() {
    let msgs = vec![
        ServerNonce {
            ts_nonce: "nonce-\u{20ac}-\"q\"\n".into(),
        }
        .encode(),
        AuthResult {
            code: rdsaad::result::S_OK,
        }
        .encode(),
        b"{\"x\":1}".to_vec(),
    ];
    for (name, chunk) in [("rdsaad_whole", 0), ("rdsaad_bytewise", 1)] {
        sweep_transcript(name, 4 << 20, 100, &msgs, None, |at, b| {
            saad_run(chunk, &msgs, at, b)
        });
    }
    // Hostile shapes of JSON, through the decoders and through the client, byte by byte too.
    let mut hostile: Vec<(String, Vec<u8>)> = Vec::new();
    for depth in [8usize, 16, 17, 100, 20_000] {
        let mut a = b"{\"a\":".to_vec();
        a.extend(std::iter::repeat_n(b'[', depth));
        a.extend(std::iter::repeat_n(b']', depth));
        a.extend_from_slice(b",\"ts_nonce\":\"n\"}");
        hostile.push((format!("array depth {depth}"), a));
        let mut o = Vec::new();
        for _ in 0..depth {
            o.extend_from_slice(b"{\"a\":");
        }
        o.push(b'1');
        o.extend(std::iter::repeat_n(b'}', depth));
        hostile.push((format!("object depth {depth}"), o));
    }
    let mut big = b"{\"ts_nonce\":\"".to_vec();
    big.extend(std::iter::repeat_n(b'x', 70_000));
    big.extend_from_slice(b"\"}");
    hostile.push(("string over the message bound".into(), big));
    let mut edge = b"{\"ts_nonce\":\"".to_vec();
    edge.extend(std::iter::repeat_n(b'\\', 1));
    edge.extend_from_slice(b"ud800\"}");
    hostile.push(("lone surrogate".into(), edge));
    hostile.push((
        "number only".into(),
        b"{\"authentication_result\":-99999999999999999999999}".to_vec(),
    ));
    hostile.push((
        "hex code".into(),
        b"{\"authentication_result\":\"0xFFFFFFFFF\"}".to_vec(),
    ));
    let mut s = Sweep::new("rdsaad_hostile_json", 8 << 20);
    for (label, data) in &hostile {
        s.case(label, data, || {
            let _ = ServerNonce::decode_prefix(data);
            let _ = AuthResult::decode_prefix(data);
            let _ = rdsaad::AuthRequest::decode(data);
            for chunk in [0usize, 1, 4096] {
                if chunk == 1 && data.len() > 1000 {
                    continue; // quadratic: see `bug_rdsaad_bytewise_feed_is_quadratic`
                }
                let mut c = rdsaad::Client::new();
                for part in chunks_of(data, chunk) {
                    let _ = c.feed(part);
                }
            }
            None
        });
    }
    s.finish();
}

fn tsg_cfg() -> TsgConfig {
    TsgConfig {
        version: (1, 0),
        extended_auth: 0,
        caps_flags: 0x3F,
        paa_cookie: None,
        reauth_tunnel_context: None,
        client_name: "RDG-Client1".into(),
        resources: vec!["host1".into()],
        alt_resources: vec![],
        port: 3389,
    }
}

fn tsg_transcript() -> Vec<Vec<u8>> {
    let e = |p: TsgPacket| p.encode().expect("tsgu packet");
    vec![
        e(TsgPacket::HandshakeResponse {
            error_code: 0,
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 0,
        }),
        e(TsgPacket::TunnelResponse(TunnelResponse {
            server_version: 1,
            status_code: 0,
            tunnel_id: Some(6),
            caps_flags: Some(0x3F),
            ..TunnelResponse::default()
        })),
        e(TsgPacket::TunnelAuthResponse(TunnelAuthResponse {
            error_code: 0,
            redir_flags: Some(0),
            idle_timeout: Some(30),
            ..TunnelAuthResponse::default()
        })),
        e(TsgPacket::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(1),
            udp_port: Some(3391),
            authn_cookie: Some(Opaque(vec![7; 20])),
        })),
        e(TsgPacket::Data(Opaque(vec![1; 300]))),
        e(TsgPacket::Keepalive),
        e(TsgPacket::ServiceMessage(vec![2; 40])),
        e(TsgPacket::ReauthMessage(0x1122_3344_5566_7788)),
        e(TsgPacket::Data(Opaque(vec![3; 3000]))),
        e(TsgPacket::CloseChannel { status_code: 0 }),
    ]
}

fn tsg_run(chunk: usize, msgs: &[Vec<u8>], at: usize, bytes: &[u8]) -> Option<String> {
    let mut c = TsgClient::new(tsg_cfg()).expect("client");
    let _ = c.start();
    for (i, m) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        for part in chunks_of(m, chunk) {
            if let Ok(out) = c.feed(part) {
                if out.send.len() > 1 << 20 {
                    return Some("an oversize reply".into());
                }
            }
        }
        if i == 1 {
            let _ = c.authorize_tunnel(Some(vec![1, 2, 3]));
        }
        let _ = c.send_data(&[5; 70_000]);
        let _ = c.keepalive();
    }
    let _ = c.close();
    let _ = c.feed(&[]);
    None
}

#[test]
fn sweep_tsgu_client() {
    let msgs = tsg_transcript();
    {
        let mut c = TsgClient::new(tsg_cfg()).expect("client");
        c.start().expect("start");
        for (i, m) in msgs.iter().enumerate() {
            c.feed(m)
                .unwrap_or_else(|e| panic!("clean packet {i}: {e}"));
            if i == 1 {
                c.authorize_tunnel(None).expect("authorize");
            }
        }
        assert_eq!(c.state(), tsgu::State::Closed);
    }
    for (name, chunk) in [("tsgu_whole", 0), ("tsgu_3_octets", 3)] {
        sweep_transcript(name, 8 << 20, 100, &msgs, None, |at, b| {
            tsg_run(chunk, &msgs, at, b)
        });
    }
}

/// `rdsaad::Client::feed` parses the whole buffered message again on every call
/// (`src/rdsaad.rs`, `Client::feed`, the `ServerNonce::decode_prefix(&self.buf)` call), so a
/// message at the 64 KiB bound delivered one octet at a time costs about n squared / 2 steps:
/// 24 s in a debug build (measured 2026-12-04). The work is bounded by `MAX_MESSAGE`, but a peer
/// that trickles octets pins a core for that long.
#[test]
fn rdsaad_bytewise_feed_is_linear() {
    let mut near = b"{\"ts_nonce\":\"".to_vec();
    near.extend(std::iter::repeat_n(b'y', 64 * 1024 - 20));
    near.extend_from_slice(b"\"}");
    let start = Instant::now();
    let mut c = rdsaad::Client::new();
    for part in near.chunks(1) {
        let _ = c.feed(part);
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------
// Session static-channel traffic and the ChannelHost with its drivers attached
// ---------------------------------------------------------------------------------------------

use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
use rdpkit::channel::{self, ChannelPduHeader};
use rdpkit::channel_host::{ChannelHost, ClipChannel, DriveChannel, DvcChannel, SndChannel};
use rdpkit::clip_session::{self, ClipSession, Role as ClipRole};
use rdpkit::gcc::{ConferenceCreateResponse, ServerBlock, ServerNetworkData, ServerSecurityData};
use rdpkit::info::{InfoPacket, Password, SEC_LICENSE_PKT, SecurityHeader};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
use rdpkit::session::{Config, McsPdu, Session, State as SessState, client_info};
use rdpkit::share::DemandActive;
use rdpkit::x224::{ConnectionRequest, NegReq};

const HOST_IDS: [u16; 4] = [1004, 1005, 1006, 1007];

/// Host with RDPSND, CLIPRDR, drdynvc (a handler that echoes) and RDPDR (one drive).
fn sess_host() -> ChannelHost {
    struct Echo;
    impl DvcHandler for Echo {
        fn open(&mut self, _id: u32, _p: u8) -> bool {
            true
        }
        fn message(&mut self, _id: u32, data: &[u8]) -> Vec<Vec<u8>> {
            vec![data.to_vec()]
        }
        fn closed(&mut self, _id: u32) {}
    }
    let mut host = ChannelHost::new();
    host.attach(
        "RDPSND",
        Box::new(SndChannel::new(
            SndClient::new(snd_policy(Transport::Static)).expect("snd"),
        )),
    )
    .expect("attach");
    host.attach(
        "CLIPRDR",
        Box::new(ClipChannel::new(
            ClipSession::new(
                ClipRole::Client,
                clip_session::Policy {
                    general_flags: rdpkit::clip::CB_USE_LONG_FORMAT_NAMES,
                    max_format_data: 1 << 16,
                    max_file_data: 1 << 16,
                    ..clip_session::Policy::default()
                },
            )
            .expect("clip"),
        )),
    )
    .expect("attach");
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"testdvc", Box::new(Echo)).expect("register");
    host.attach("drdynvc", Box::new(DvcChannel::new(m)))
        .expect("attach");
    host.attach("RDPDR", Box::new(DriveChannel::new(dr_session(false))))
        .expect("attach");
    host
}

fn sess_active() -> (Session, ChannelHost) {
    let mut s = sess();
    let host = sess_host();
    host.configure(&mut s).expect("configure");
    let mut pk = join_packets(&HOST_IDS);
    let _ = s.feed(&pk.remove(0));
    for p in &pk {
        s.feed(p).expect("join");
    }
    for p in &activation_packets(&demand_active(vec![], None)) {
        s.feed(p).expect("activation");
    }
    assert_eq!(s.state(), SessState::Active);
    (s, host)
}

fn sess_settle(s: &mut Session, host: &mut ChannelHost, now: u64) {
    while let Some(e) = s.poll_event() {
        let _ = host.handle_event(s, now, &e);
    }
    while s.poll_transmit().is_some() {}
}

/// The server's traffic as (channel index into `HOST_IDS`, whole message).
fn sess_messages() -> Vec<(usize, Vec<u8>)> {
    let mut v: Vec<(usize, Vec<u8>)> = snd_transcript().into_iter().map(|m| (0, m)).collect();
    let dvc = |p: DvcPdu| p.encode().expect("dvc");
    v.push((2, dvc(DvcPdu::CapsRequest(CapsRequest::V1))));
    v.push((
        2,
        dvc(DvcPdu::CreateRequest {
            channel_id: 5,
            priority: 0,
            name: b"testdvc".to_vec(),
        }),
    ));
    v.push((
        2,
        dvc(DvcPdu::Data {
            channel_id: 5,
            data: vec![1, 2, 3],
        }),
    ));
    v.push((2, dvc(DvcPdu::Close { channel_id: 5 })));
    v.extend(dr_transcript().into_iter().map(|m| (3, m)));
    v
}

fn sess_run(chunk: usize, msgs: &[(usize, Vec<u8>)], at: usize, bytes: &[u8]) -> Option<String> {
    let (mut s, mut host) = sess_active();
    for (i, (ch, m)) in msgs.iter().enumerate() {
        let m: &[u8] = if i == at { bytes } else { m };
        let id = HOST_IDS[*ch];
        if let Ok(chunks) = channel::encode_chunks(m, chunk) {
            for c in chunks {
                let _ = s.feed(&indication(id, &c));
                sess_settle(&mut s, &mut host, i as u64);
            }
        }
        if host.queued() > 4096 {
            return Some(format!("{} messages queued in the host", host.queued()));
        }
    }
    None
}

#[test]
fn sweep_session_static_channels_and_host() {
    let msgs = sess_messages();
    // The clean run delivers every message to its driver and the drivers answer.
    {
        let (mut s, mut host) = sess_active();
        for (ch, m) in &msgs {
            for c in channel::encode_chunks(m, 1600).expect("chunks") {
                s.feed(&indication(HOST_IDS[*ch], &c)).expect("feed");
                sess_settle(&mut s, &mut host, 1);
            }
        }
        assert_eq!(host.queued(), 0);
    }
    // Message level: each logical message corrupted, delivered whole and in 11-octet chunks.
    let plain: Vec<Vec<u8>> = msgs.iter().map(|(_, m)| m.clone()).collect();
    for (name, chunk) in [
        ("session_channels_1600", 1600usize),
        ("session_channels_11", 11),
    ] {
        sweep_transcript(name, 16 << 20, 25, &plain, None, |at, b| {
            sess_run(chunk, &msgs, at, b)
        });
    }
    // Chunk level: the Channel PDU Header and the first chunk of a few messages corrupted raw.
    let chunks: Vec<(u16, Vec<u8>)> = msgs
        .iter()
        .flat_map(|(ch, m)| {
            channel::encode_chunks(m, 1600)
                .expect("chunks")
                .into_iter()
                .map(move |c| (HOST_IDS[*ch], c))
        })
        .collect();
    let raw: Vec<Vec<u8>> = chunks.iter().map(|(_, c)| c.clone()).collect();
    sweep_transcript("session_raw_chunks", 16 << 20, 25, &raw, None, |at, b| {
        let (mut s, mut host) = sess_active();
        for (i, (id, c)) in chunks.iter().enumerate() {
            let c: &[u8] = if i == at { b } else { c };
            let _ = s.feed(&indication(*id, c));
            sess_settle(&mut s, &mut host, i as u64);
        }
        None
    });
    let _ = ChannelPduHeader::decode(&[]);
}
fn hxs(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// MS-RDPBCGR 4.1.3, 416 octets.
fn initial_dump() -> Vec<u8> {
    hxs("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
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

/// MS-RDPBCGR 4.1.4, 337 octets.
fn response_dump() -> Vec<u8> {
    hxs("03 00 01 51 02 f0 80 7f 66 82 01 45 0a 01 00 02
         01 00 30 1a 02 01 22 02 01 03 02 01 00 02 01 01
         02 01 00 02 01 01 02 03 00 ff f8 02 01 02 04 82
         01 1f 00 05 00 14 7c 00 01 2a 14 76 0a 01 01 00
         01 c0 00 4d 63 44 6e 81 08 01 0c 0c 00 04 00 08
         00 00 00 00 00 03 0c 10 00 eb 03 03 00 ec 03 ed
         03 ee 03 00 00 02 0c ec 00 02 00 00 00 02 00 00
         00 20 00 00 00 b8 00 00 00 10 11 77 20 30 61 0a
         12 e4 34 a1 1e f2 c3 9f 31 7d a4 5f 01 89 34 96
         e0 ff 11 08 69 7f 1a c3 d2 01 00 00 00 01 00 00
         00 01 00 00 00 06 00 5c 00 52 53 41 31 48 00 00
         00 00 02 00 00 3f 00 00 00 01 00 01 00 cb 81 fe
         ba 6d 61 c3 55 05 d5 5f 2e 87 f8 71 94 d6 f1 a5
         cb f1 5f 0c 3d f8 70 02 96 c4 fb 9b c8 3c 2d 55
         ae e8 ff 32 75 ea 68 79 e5 a2 01 fd 31 a0 b1 1f
         55 a6 1f c1 f6 d1 83 88 63 26 56 12 bc 00 00 00
         00 00 00 00 00 08 00 48 00 e9 e1 d6 28 46 8b 4e
         f5 0a df fd ee 21 99 ac b4 e1 8f 5f 81 57 82 ef
         9d 96 52 63 27 18 29 db b3 4a fd 9a da 42 ad b5
         69 21 89 0e 1d c0 4c 1a a8 aa 71 3e 0f 54 b9 9a
         e4 99 68 3f 6c d6 76 84 61 00 00 00 00 00 00 00
         00")
}

/// MS-RDPBCGR 4.1.2, 19 octets.
const CONNECTION_CONFIRM: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00,
];

/// MS-RDPBCGR 4.1.7.
const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];

const JOIN_CONF_1007: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
];

/// MS-RDPBCGR 4.1.8.2.2, channel 1003.
const JOIN_CONF_1003: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
];

const SERVER_SYNC: &str = "16 00 17 00 ea 03 ea 03 01 00 14 00 16 00 1f 00 00 00 01 00 63 44";

const SERVER_COOPERATE: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 b5 02 1a 00 14 00 00 00 04 00 00 00 00 00 00 00";

const SERVER_GRANTED: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 12 02 1a 00 14 00 00 00 02 00 ef 03 ea 03 00 00";

const SERVER_FONTMAP: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 45 02 1a 00 28 00 00 00 00 00 00 00 03 00 04 00";

const DEMAND_ACTIVE: &str = "
67 01 11 00 ea 03 ea 03 01 00 04 00 51 01 52 44 50 00 0d 00 00 00 09 00 08 00 ea 03 dc e2 01 00
18 00 01 00 03 00 00 02 00 00 00 00 1d 04 00 00 00 00 00 00 01 01 14 00 08 00 02 00 00 00 16 00
28 00 00 00 00 00 70 f6 13 f3 01 00 00 00 01 00 00 00 18 00 00 00 9c f6 13 f3 61 a6 82 80 00 00
00 00 00 50 91 bf 0e 00 04 00 02 00 1c 00 18 00 01 00 01 00 01 00 00 05 00 04 00 00 01 00 01 00
00 00 01 00 00 00 03 00 58 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 42 0f 00 01 00
14 00 00 00 01 00 00 00 22 00 01 01 01 01 01 00 00 01 01 01 01 01 00 00 00 01 01 01 01 01 01 01
01 00 01 01 01 01 00 00 00 00 a1 06 00 00 40 42 0f 00 40 42 0f 00 01 00 00 00 00 00 00 00 0a 00
08 00 06 00 00 00 12 00 08 00 01 00 00 00 08 00 0a 00 01 00 19 00 19 00 0d 00 58 00 35 00 00 00
a1 06 00 00 40 42 0f 00 0c f6 13 f3 93 5a 37 f3 00 90 30 e1 34 1c 38 f3 40 f6 13 f3 04 00 00 00
4c 54 dc e2 08 50 dc e2 01 00 00 00 08 50 dc e2 00 00 00 00 38 f6 13 f3 2e 05 38 f3 08 50 dc e2
2c f6 13 f3 00 00 00 00 08 00 0a 00 01 00 19 00 17 00 08 00 00 00 00 00 18 00 0b 00 00 00 00 00
00 00 00 00 00 00 00";

const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";

const SESS_USER: u16 = 1007;

const SESS_SERVER: u16 = 1002;

const SESS_IO: u16 = 1003;

const SHARE_ID: u32 = 0x0001_03ea;

fn x224_request() -> ConnectionRequest {
    ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0,
        }),
        correlation_id: None,
    }
}

fn indication(channel_id: u16, data: &[u8]) -> Vec<u8> {
    McsPdu::SendData {
        indication: true,
        initiator: SESS_SERVER,
        channel_id,
        data_priority: 1,
        segmentation: 3,
        user_data: data.to_vec(),
    }
    .to_packet()
    .unwrap()
}

fn join_confirm(channel: u16) -> Vec<u8> {
    McsPdu::ChannelJoinConfirm {
        result: McsResult::Successful,
        initiator: SESS_USER,
        requested: channel,
        channel_id: Some(channel),
    }
    .to_packet()
    .unwrap()
}

fn security_pdu(flags: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    SecurityHeader::basic(flags).encode_into(&mut v);
    v.extend_from_slice(body);
    v
}

const SESS_PASSWORD: &str = "hunter2-not-a-real-secret";
const OPT_PRI_HIGH: u32 = 0x0800_0000;
const OPT_PRI_MED: u32 = 0x0400_0000;
const OPT_PRI_LOW: u32 = 0x0200_0000;
const OPT_COMPRESS: u32 = 0x0040_0000;

fn sess_config() -> Config {
    Config {
        connection_request: x224_request(),
        connect_initial: ConnectInitial::decode(&initial_dump()).unwrap(),
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

fn credentials() -> InfoPacket {
    client_info("NTDEV", "eltons", Password::new(SESS_PASSWORD))
}

/// The 4.1.4 response with security none and the Server Network Data granting `ids`.
fn connect_response(ids: &[u16]) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        match b {
            ServerBlock::Security(_) => {
                *b = ServerBlock::Security(ServerSecurityData {
                    encryption_method: 0,
                    encryption_level: 0,
                    server_random: Vec::new(),
                    server_certificate: Vec::new(),
                });
            }
            ServerBlock::Network(_) => {
                *b = ServerBlock::Network(ServerNetworkData {
                    mcs_channel_id: SESS_IO,
                    channel_ids: ids.to_vec(),
                });
            }
            _ => {}
        }
    }
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// The 4.1.13 Demand Active (the share PDU) with `extra` capability sets appended and, when
/// `vc_chunk` is given, the server's `VCChunkSize` set to it.
fn demand_active(extra: Vec<CapabilitySet>, vc_chunk: Option<u32>) -> Vec<u8> {
    let mut da = DemandActive::decode(&hxs(DEMAND_ACTIVE)).unwrap();
    for c in &mut da.capabilities {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.vc_chunk_size = vc_chunk;
        }
    }
    // The dump already carries empty RAIL and Window List sets (a server with no Remote
    // Programs); the tests decide what the server advertises.
    da.capabilities.retain(|c| {
        !matches!(c, CapabilitySet::Unknown { cap_type, .. }
            if *cap_type == CAPSTYPE_RAIL || *cap_type == CAPSTYPE_WINDOW)
    });
    da.capabilities.extend(extra);
    da.encode().unwrap()
}

fn unknown_set(encoded: &[u8]) -> CapabilitySet {
    CapabilitySet::Unknown {
        cap_type: u16::from_le_bytes([encoded[0], encoded[1]]),
        data: encoded[4..].to_vec(),
    }
}

/// The packets from the Connection Confirm to the last Channel Join Confirm.
fn join_packets(ids: &[u16]) -> Vec<Vec<u8>> {
    let mut v = vec![
        CONNECTION_CONFIRM.to_vec(),
        connect_response(ids),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
    ];
    v.extend(ids.iter().map(|id| join_confirm(*id)));
    v
}

/// The packets from licensing to the Font Map.
fn activation_packets(da: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![indication(
        SESS_IO,
        &security_pdu(SEC_LICENSE_PKT, &hxs(LICENSE_DECRYPTED)),
    )];
    v.push(indication(SESS_IO, da));
    for s in [
        SERVER_SYNC,
        SERVER_COOPERATE,
        SERVER_GRANTED,
        SERVER_FONTMAP,
    ] {
        v.push(indication(SESS_IO, &hxs(s)));
    }
    v
}
/// A session with the credentials set, and a plain host.
fn sess() -> Session {
    let mut s = Session::new(sess_config()).unwrap();
    s.set_client_info(credentials()).unwrap();
    s
}
