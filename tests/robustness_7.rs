//! Robustness sweep, part 7: what the live-server stretch of 2026-12-05 changed in the library.
//!
//! The harness is part 6's, copied (`tests/robustness_6.rs`): a deterministic corpus (truncations,
//! single-bit flips, forged length fields, trailing junk, xorshift noise) per seed, a per-case watchdog
//! that aborts the process on a 30 s hang or a 1 GiB request, and the counting allocator of
//! `testsupport/alloc_counter`. Where the target is a state machine the sweep replays a valid history
//! and corrupts ONE input; where it is a decoder with a closed set of inputs (the MPPC copy, the RDP 6.0
//! length-of-match codes, the static channel flags) the sweep enumerates the set against a model written
//! in the test. A case fails on a panic, a case of one second or more, more than the sweep's memory bound
//! at once, or a documented limit broken inside the case. Knobs: `RDPKIT_R7_PREFIX`, `_FLIPS`, `_FORGE`,
//! `_NOISE` (per message), `_SCALE` (multiplies them), `_SEEDS`. See `docs/notes/robustness-7.md`.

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
    clippy::useless_vec,
    clippy::manual_let_else,
    clippy::ignored_unit_patterns,
    clippy::identity_op,
    clippy::int_plus_one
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
/// `RDPKIT_R7_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R7_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R7_PREFIX", 500) * s,
            flips: env_num("RDPKIT_R7_FLIPS", 400) * s,
            forge: env_num("RDPKIT_R7_FORGE", 24) * s,
            noise: env_num("RDPKIT_R7_NOISE", 100) * s,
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
                            "ROBUSTNESS-7 ABORT: {} {} on input {}",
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
            "robustness-7 findings in {}:\n{bad}",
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

// ---------------------------------------------------------------------------------------------
// Imports of the sweeps of this file
// ---------------------------------------------------------------------------------------------

use rdpkit::Error;
use rdpkit::bulk::{
    MppcCompressor, MppcDecompressor, MppcKind, PACKET_AT_FRONT, PACKET_COMPR_TYPE_RDP6,
    PACKET_COMPRESSED, Rdp6BitOrder, Rdp6Decompressor, Rdp61Level1Decompressor,
};
use rdpkit::fastpath::{self, OutputPdu, UpdateCode};
use rdpkit::info::{Mac, SEC_ENCRYPT, SEC_SECURE_CHECKSUM, SecurityHeader};
use rdpkit::security::{EncryptionMethod, EncryptionPolicy, Role, SecurityContext};
use rdpkit::update_server::FastPathBuilder;

fn pat(seed: u64, n: usize) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|_| r.byte()).collect()
}

// ---------------------------------------------------------------------------------------------
// FIPS packet path with chained CBC (MS-RDPBCGR 5.3.6.2, chained as a Windows Server 2025 does)
// ---------------------------------------------------------------------------------------------

const FIPS_SIZES: [usize; 12] = [0, 1, 7, 8, 9, 15, 16, 17, 24, 63, 100, 1023];
const FIPS_RUN: usize = 12;

fn fips_pair(cr_seed: u8) -> (SecurityContext, SecurityContext) {
    let cr = [cr_seed; 32];
    let sr: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(cr_seed));
    (
        SecurityContext::new(Role::Server, EncryptionMethod::Fips, &cr, &sr).expect("server"),
        SecurityContext::new(Role::Client, EncryptionMethod::Fips, &cr, &sr).expect("client"),
    )
}

/// The packets a FIPS sender produces for `FIPS_RUN` payloads, and the payloads.
fn fips_run(cr_seed: u8) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut tx, _) = fips_pair(cr_seed);
    let mut wires = Vec::new();
    let mut plains = Vec::new();
    for i in 0..FIPS_RUN {
        let p = pat(1000 + i as u64, FIPS_SIZES[i % FIPS_SIZES.len()]);
        wires.push(tx.protect(0, &p).expect("protect"));
        plains.push(p);
    }
    (wires, plains)
}

fn fips_open(rx: &mut SecurityContext, w: &[u8]) -> Result<Vec<u8>, Error> {
    rx.unprotect_expecting(w, EncryptionPolicy::Required)
        .map(|(_, p)| p)
}

/// Replay `k` packets, then hand the receiver `bytes` in place of packet `k`; whatever happened, the rest of the
/// genuine stream must be accepted exactly as the state demands (a failed packet changes nothing, an accepted one
/// moved the count and the chain once).
fn fips_case(
    wires: &[Vec<u8>],
    plains: &[Vec<u8>],
    k: usize,
    bytes: &[u8],
    seed: u8,
) -> Option<String> {
    let (_, mut rx) = fips_pair(seed);
    for i in 0..k {
        if fips_open(&mut rx, &wires[i]).ok().as_ref() != Some(&plains[i]) {
            return Some(format!("genuine packet {i} refused"));
        }
    }
    let r = fips_open(&mut rx, bytes);
    match r {
        Ok(p) => {
            if bytes == wires[k] {
                if p != plains[k] {
                    return Some("a genuine packet decoded to other octets".into());
                }
            } else if p != plains[k] {
                return Some(format!(
                    "a forged packet of {} octets was accepted with other contents",
                    bytes.len()
                ));
            }
            // Accepted: the genuine packet is now a replay and must be refused, the next one accepted.
            if fips_open(&mut rx, &wires[k]).is_ok() {
                return Some("a replay after an accepted packet was accepted".into());
            }
        }
        Err(_) => {
            if fips_open(&mut rx, &wires[k]).ok().as_ref() != Some(&plains[k]) {
                return Some("a refused packet desynchronised the receiver".into());
            }
        }
    }
    for i in k + 1..wires.len() {
        if fips_open(&mut rx, &wires[i]).ok().as_ref() != Some(&plains[i]) {
            return Some(format!("packet {i} after the case was refused"));
        }
    }
    None
}

#[test]
fn sweep_fips_chained_packet_corruption() {
    let (wires, plains) = fips_run(5);
    let k = Knobs::from_env().part(30);
    let mut s = Sweep::new("fips/corrupt", 8 << 20);
    for at in [0usize, 1, 3, 4, 7, 8, 11] {
        let label = format!("pkt[{at}]");
        s.case(&label, &wires[at], || {
            fips_case(&wires, &plains, at, &wires[at], 5)
        });
        corpus(&wires[at], 0x51 + at as u64, k, &mut |b| {
            s.case(&label, b, || fips_case(&wires, &plains, at, b, 5));
        });
    }
    s.finish();
}

/// Receive packets in a random order with duplicates and gaps: exactly the packet the count expects is accepted,
/// whatever came before it was refused without a trace.
#[test]
fn sweep_fips_replay_reorder_drop() {
    let (wires, plains) = fips_run(9);
    let mut s = Sweep::new("fips/schedule", 8 << 20);
    let seeds = env_num("RDPKIT_R7_SEEDS", 600);
    for seed in 0..seeds {
        let w = wires.clone();
        let p = plains.clone();
        s.case(&format!("seed{seed}"), &[], move || {
            let mut rng = Rng::new(seed as u64 * 977 + 3);
            let (_, mut rx) = fips_pair(9);
            let mut next = 0usize;
            for _ in 0..80 {
                let i = rng.below(FIPS_RUN);
                let mut bytes = w[i].clone();
                // Sometimes the packet is truncated by a whole block, which keeps the cipher aligned.
                match rng.below(6) {
                    0 if bytes.len() > 20 => bytes.truncate(bytes.len() - 8),
                    1 if bytes.len() > 20 => bytes.truncate(bytes.len() - 1),
                    _ => {}
                }
                let intact = bytes == w[i];
                let got = fips_open(&mut rx, &bytes);
                if intact && i == next {
                    if got.as_ref().ok() != Some(&p[i]) {
                        return Some(format!("in-order packet {i} refused"));
                    }
                    next += 1;
                } else if got.is_ok() {
                    return Some(format!(
                        "packet {i} accepted when {next} was due (intact {intact})"
                    ));
                }
            }
            None
        });
    }
    s.finish();
}

/// `padlen` is the only field the receiver reads besides the MAC: every value must be refused or give the
/// genuine octets, and none of them may disturb the chain.
#[test]
fn sweep_fips_forged_padlen_and_version() {
    let (wires, plains) = fips_run(11);
    let mut s = Sweep::new("fips/padlen", 8 << 20);
    for at in 0..FIPS_RUN {
        // The FIPS security header: flags (2), flagsHi (2), length (2), version (1), padlen (1), signature (8).
        for pad in 0..=255u8 {
            let mut b = wires[at].clone();
            b[7] = pad;
            s.case(&format!("pkt{at}/pad{pad}"), &b, || {
                fips_case(&wires, &plains, at, &b, 11)
            });
        }
        for ver in [0u8, 2, 255] {
            let mut b = wires[at].clone();
            b[6] = ver;
            s.case(&format!("pkt{at}/ver{ver}"), &b, || {
                fips_case(&wires, &plains, at, &b, 11)
            });
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Sealed fast-path output (OutputPdu::protect, FastPathBuilder::with_protection / build_sealed)
// ---------------------------------------------------------------------------------------------

fn sealed_pair(method: EncryptionMethod) -> (SecurityContext, SecurityContext) {
    let cr = [3u8; 32];
    let sr: [u8; 32] = std::array::from_fn(|i| (i as u8) ^ 0x5a);
    (
        SecurityContext::new(Role::Server, method, &cr, &sr).expect("server"),
        SecurityContext::new(Role::Client, method, &cr, &sr).expect("client"),
    )
}

/// What the client Session does with an encrypted fast-path PDU, in the test.
fn open_sealed(rx: &mut SecurityContext, pdu: &[u8], fips: bool) -> Result<Vec<u8>, Error> {
    let (p, used) = OutputPdu::decode(pdu, fips)?;
    if used != pdu.len() {
        return Err(Error::Invalid("trailing octets after the PDU"));
    }
    let sig = p.security.signature.ok_or(Error::Invalid("unsigned"))?;
    let mut wire = Vec::new();
    if fips {
        let info = p.security.fips.ok_or(Error::Invalid("fips information"))?;
        SecurityHeader {
            flags: SEC_ENCRYPT,
            flags_hi: 0,
            mac: Mac::Fips {
                version: info.version,
                pad_len: info.pad_len,
                data_signature: sig,
            },
        }
        .encode_into(&mut wire);
    } else {
        let mut flags = SEC_ENCRYPT;
        if p.security.secure_checksum {
            flags |= SEC_SECURE_CHECKSUM;
        }
        SecurityHeader {
            flags,
            flags_hi: 0,
            mac: Mac::NonFips(sig),
        }
        .encode_into(&mut wire);
    }
    wire.extend_from_slice(&p.updates);
    rx.unprotect_expecting(&wire, EncryptionPolicy::Required)
        .map(|(_, v)| v)
}

const METHODS: [EncryptionMethod; 4] = [
    EncryptionMethod::Bit40,
    EncryptionMethod::Bit56,
    EncryptionMethod::Bit128,
    EncryptionMethod::Fips,
];

#[test]
fn sweep_sealed_fast_path_every_bound() {
    let mut s = Sweep::new("sealed/bounds", 64 << 20).with_slow(Duration::from_secs(5));
    let mut bounds = vec![64usize, 65, 66, 70, 83, 84, 85, 100, 200, 1000];
    bounds.extend([4096, 16383, 16384, 0x7FFE, 0x7FFF]);
    for method in METHODS {
        for &max_pdu in &bounds {
            let over = OutputPdu::protection_overhead(method);
            let body = max_pdu - 3 - over;
            let mut sizes: Vec<usize> = vec![0, 1, 2, 3, 4, 5, 40, 41, 100];
            for d in 0..=9 {
                sizes.push(body.saturating_sub(d));
                sizes.push(body + d);
                sizes.push(body.saturating_sub(3).saturating_sub(d));
            }
            sizes.sort_unstable();
            sizes.dedup();
            for &n in &sizes {
                let label = format!("{method:?}/max{max_pdu}/n{n}");
                s.case(&label, &[], || {
                    let (mut tx, mut rx) = sealed_pair(method);
                    let fips = method == EncryptionMethod::Fips;
                    let fragmenting = n > 100;
                    let mut b = FastPathBuilder::new(max_pdu).ok()?.with_protection(method);
                    if fragmenting {
                        b = b.with_fragmentation(1 << 20);
                    }
                    let data = pat(n as u64 + 1, n);
                    let r = b.build_sealed(
                        &mut tx,
                        &[
                            (UpdateCode::Palette, &data),
                            (UpdateCode::Palette, &data[..n.min(5)]),
                        ],
                    );
                    let pdus = match r {
                        Ok(p) => p,
                        Err(_) => {
                            // A refusal leaves the cipher where it was: a following build works for the peer.
                            let again = FastPathBuilder::new(max_pdu)
                                .ok()?
                                .with_protection(method)
                                .build_sealed(&mut tx, &[(UpdateCode::Palette, &[1u8, 2, 3][..])]);
                            let Ok(again) = again else {
                                return Some("a build after a refusal failed".into());
                            };
                            for p in &again {
                                if open_sealed(&mut rx, p, fips).is_err() {
                                    return Some(
                                        "a refused build desynchronised the cipher".into(),
                                    );
                                }
                            }
                            return None;
                        }
                    };
                    let mut got = Vec::new();
                    for p in &pdus {
                        if p.len() > max_pdu {
                            return Some(format!(
                                "a sealed PDU of {} octets exceeds the bound {max_pdu}",
                                p.len()
                            ));
                        }
                        match fastpath::pdu_length(p) {
                            Ok(l) if l == p.len() => {}
                            other => {
                                return Some(format!(
                                    "pdu_length {other:?} for {} octets",
                                    p.len()
                                ));
                            }
                        }
                        match open_sealed(&mut rx, p, fips) {
                            Ok(v) => got.push(v),
                            Err(e) => {
                                return Some(format!("the peer could not open a sealed PDU: {e}"));
                            }
                        }
                    }
                    // Every update array parses; the data octets come back (fragments rejoined).
                    let mut joined = Vec::new();
                    for arr in &got {
                        let Ok(ups) = fastpath::parse_updates(arr) else {
                            return Some("the opened update array does not parse".into());
                        };
                        for u in ups {
                            joined.push(((), u.data.to_vec()));
                        }
                    }
                    let total: usize = joined.iter().map(|(_, d)| d.len()).sum();
                    if total != n + n.min(5) {
                        return Some(format!(
                            "{total} data octets came back for {}",
                            n + n.min(5)
                        ));
                    }
                    None
                });
            }
        }
    }
    s.finish();
}

/// Corrupt a sealed PDU in every way of the corpus: the opener never panics and a refusal leaves the context in
/// step for the genuine PDUs that follow.
#[test]
fn sweep_sealed_fast_path_corruption() {
    let k = Knobs::from_env().part(40);
    for method in METHODS {
        let fips = method == EncryptionMethod::Fips;
        let (mut tx, _) = sealed_pair(method);
        let pdus: Vec<Vec<u8>> = (0..4)
            .flat_map(|i| {
                FastPathBuilder::new(300)
                    .expect("builder")
                    .with_protection(method)
                    .build_sealed(
                        &mut tx,
                        &[(UpdateCode::Palette, &pat(i, 20 + 37 * i as usize)[..])],
                    )
                    .expect("build")
            })
            .collect();
        let name: &'static str = match method {
            EncryptionMethod::Bit40 => "sealed/corrupt/40",
            EncryptionMethod::Bit56 => "sealed/corrupt/56",
            EncryptionMethod::Bit128 => "sealed/corrupt/128",
            EncryptionMethod::Fips => "sealed/corrupt/fips",
        };
        let mut s = Sweep::new(name, 8 << 20);
        for at in 0..pdus.len() {
            let label = format!("pdu{at}");
            let run = |b: &[u8]| -> Option<String> {
                let (_, mut rx) = sealed_pair(method);
                for p in &pdus[..at] {
                    open_sealed(&mut rx, p, fips).ok()?;
                }
                let _ = open_sealed(&mut rx, b, fips);
                None
            };
            s.case(&label, &pdus[at], || run(&pdus[at]));
            corpus(&pdus[at], at as u64 + 40, k, &mut |b| {
                s.case(&label, b, || run(b));
            });
        }
        s.finish();
    }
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
// MPPC: the circular source of a match (every distance at the edges of the history)
// ---------------------------------------------------------------------------------------------

/// An MSB-first bit writer for the RDP 4.0 and 5.0 streams, written from the decoder's table, not from the crate.
#[derive(Default)]
struct MBits {
    bytes: Vec<u8>,
    n: usize,
}

impl MBits {
    fn bit(&mut self, b: u32) {
        if self.n % 8 == 0 {
            self.bytes.push(0);
        }
        if b & 1 == 1 {
            *self.bytes.last_mut().expect("byte") |= 0x80 >> (self.n % 8);
        }
        self.n += 1;
    }

    fn bits(&mut self, v: u32, width: u32) {
        for i in (0..width).rev() {
            self.bit(v >> i);
        }
    }

    fn literal(&mut self, c: u8) {
        if c < 0x80 {
            self.bit(0);
            self.bits(u32::from(c), 7);
        } else {
            self.bits(0b10, 2);
            self.bits(u32::from(c & 0x7F), 7);
        }
    }

    /// A copy-offset and a length-of-match (3.1.8.4.1.2, 3.1.8.4.2.2).
    fn matched(&mut self, wide: bool, dist: usize, len: usize) {
        self.bits(0b11, 2);
        let classes: &[(u32, usize)] = if wide {
            &[(16, 2368), (11, 320), (8, 64), (6, 0)]
        } else {
            &[(13, 320), (8, 64), (6, 0)]
        };
        let c = classes
            .iter()
            .position(|&(w, base)| dist >= base && dist - base < (1usize << w))
            .or_else(|| (dist >= classes[0].1).then_some(0))
            .expect("class");
        for _ in 0..c {
            self.bit(1);
        }
        if c + 1 < classes.len() {
            self.bit(0);
        }
        self.bits(
            (dist - classes[c].1) as u32 & ((1u32 << classes[c].0) - 1),
            classes[c].0,
        );
        if len == 3 {
            self.bit(0);
        } else {
            let k = usize::BITS - 1 - len.leading_zeros() - 1; // len in [2^(k+1), 2^(k+2))
            for _ in 0..k {
                self.bit(1);
            }
            self.bit(0);
            // `k` ones and a zero (the first of the ones is the "not 3" bit), then k + 1 bits.
            self.bits((len - (1usize << (k + 1))) as u32, k + 1);
        }
    }
}

fn mppc_stream(wide: bool, items: &[(Option<u8>, usize, usize)]) -> Vec<u8> {
    let mut w = MBits::default();
    for &(lit, d, l) in items {
        match lit {
            Some(c) => w.literal(c),
            None => w.matched(wide, d, l),
        }
    }
    w.bytes
}

/// The model of one packet against a circular history: `Ok(output)` or `Err` with nothing changed.
fn mppc_model(
    hist: &mut Vec<u8>,
    offset: &mut usize,
    items: &[(Option<u8>, usize, usize)],
) -> Result<Vec<u8>, ()> {
    let size = hist.len();
    let (h0, o0) = (hist.clone(), *offset);
    let mut out = Vec::new();
    for &(lit, d, l) in items {
        if let Some(c) = lit {
            if *offset >= size {
                *hist = h0;
                *offset = o0;
                return Err(());
            }
            hist[*offset] = c;
            *offset += 1;
            out.push(c);
        } else {
            if d == 0 || d > size || l > size - *offset {
                *hist = h0;
                *offset = o0;
                return Err(());
            }
            for _ in 0..l {
                let src = (*offset + size - d) % size;
                hist[*offset] = hist[src];
                out.push(hist[*offset]);
                *offset += 1;
            }
        }
    }
    Ok(out)
}

fn mppc_edges(kind: MppcKind) -> Vec<(usize, usize, usize)> {
    // (octets already in the history, distance, length)
    let s = kind.history_size();
    let wide = kind == MppcKind::Rdp5;
    let mut offs = vec![
        0usize,
        1,
        2,
        3,
        63,
        64,
        319,
        320,
        2367,
        2368,
        5000,
        s / 2,
        s - 40,
        s - 7,
        s - 4,
        s - 3,
        s - 1,
    ];
    offs.retain(|&o| o < s);
    let mut dists = vec![
        0usize, 1, 2, 3, 62, 63, 64, 65, 319, 320, 321, 2367, 2368, 2369, 4095, 8191, 8192, 8193,
    ];
    if wide {
        dists.extend([37_412, 65_535, 65_536, 65_537, 67_903]);
    }
    let mut v = Vec::new();
    for &o in &offs {
        let mut ds = dists.clone();
        ds.extend([
            o.saturating_sub(1),
            o,
            o + 1,
            s - o.min(s),
            s.saturating_sub(o + 1),
            s.saturating_sub(o) + 1,
        ]);
        ds.sort_unstable();
        ds.dedup();
        for d in ds {
            if d > 65_536 + 2368 + 65_535 || (!wide && d > 8191 + 320) {
                continue;
            }
            for l in [
                3usize,
                4,
                5,
                7,
                8,
                15,
                16,
                255,
                256,
                s - o,
                s - o + 1,
                s - o - 1,
            ] {
                if l >= 3 && l <= (1usize << (if wide { 16 } else { 13 })) - 1 {
                    v.push((o, d, l));
                }
            }
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

fn mppc_sweep(kind: MppcKind, name: &'static str) {
    let wide = kind == MppcKind::Rdp5;
    let s = kind.history_size();
    let mut sweep = Sweep::new(name, 32 << 20).with_slow(Duration::from_secs(5));
    let t = kind.type_code();
    let cases = mppc_edges(kind);
    // One filled history per offset, cloned for every (distance, length) of that offset.
    let mut by_offset: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    for (o, d, l) in cases {
        by_offset.entry(o).or_default().push((d, l));
    }
    for (o, list) in by_offset {
        // The first packet: `o` literals (both halves of the literal code), in two rounds so that the
        // history holds octets where the wrap will read.
        let fill: Vec<(Option<u8>, usize, usize)> = (0..o)
            .map(|i| (Some(((i * 131 + 7) % 251) as u8), 0, 0))
            .collect();
        let mut base = MppcDecompressor::new(kind);
        let mut model_h = vec![0u8; s];
        let mut model_o = 0usize;
        let fill_bytes = mppc_stream(wide, &fill);
        let mut out = Vec::new();
        if o > 0 {
            base.decompress(t | PACKET_COMPRESSED, &fill_bytes, &mut out)
                .expect("fill");
            let m = mppc_model(&mut model_h, &mut model_o, &fill).expect("model fill");
            assert_eq!(m, out);
        }
        for (d, l) in list {
            for front in [false, true] {
                let label = format!("o{o}/d{d}/l{l}/front{front}");
                let (b, mh, mo) = (base.clone(), model_h.clone(), model_o);
                sweep.case(&label, &[], move || {
                    let mut dec = b;
                    let (mut h, mut off) = (mh, mo);
                    let items = vec![(None, d, l)];
                    let stream = mppc_stream(wide, &items);
                    let mut flags = t | PACKET_COMPRESSED;
                    if front {
                        flags |= PACKET_AT_FRONT;
                        off = 0;
                    }
                    let want = mppc_model(&mut h, &mut off, &items);
                    let mut out = Vec::new();
                    let got = dec.decompress(flags, &stream, &mut out);
                    match (want, got) {
                        (Ok(w), Ok(())) => {
                            if w != out {
                                return Some(
                                    "a copy produced other octets than the circular model".into(),
                                );
                            }
                            if dec.history_offset() != off {
                                return Some("the history offset differs from the model".into());
                            }
                            None
                        }
                        (Err(()), Err(_)) => {
                            if dec.history_offset() != off {
                                return Some("a refused packet moved the offset".into());
                            }
                            None
                        }
                        (Ok(_), Err(e)) => Some(format!("refused a copy the model allows: {e}")),
                        (Err(()), Ok(())) => Some("accepted a copy the model refuses".into()),
                    }
                });
            }
        }
    }
    sweep.finish();
}

#[test]
fn sweep_mppc_64k_circular_copy_at_every_edge() {
    mppc_sweep(MppcKind::Rdp5, "mppc/64k");
}

#[test]
fn sweep_mppc_8k_circular_copy_at_every_edge() {
    mppc_sweep(MppcKind::Rdp4, "mppc/8k");
}

/// The compressor and the decompressor stay in step across wraps of the history: random packets, many more
/// octets than the history holds, a flush now and then.
#[test]
fn sweep_mppc_round_trip_across_history_wraps() {
    let mut s = Sweep::new("mppc/roundtrip", 32 << 20).with_slow(Duration::from_secs(10));
    for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
        for seed in 0..env_num("RDPKIT_R7_SEEDS", 600).min(40) {
            let label = format!("{kind:?}/seed{seed}");
            s.case(&label, &[], move || {
                let mut rng = Rng::new(seed as u64 * 31 + 5);
                let mut c = MppcCompressor::new(kind);
                let mut d = MppcDecompressor::new(kind);
                let size = kind.history_size();
                let mut total = 0usize;
                while total < size * 3 {
                    let n = match rng.below(5) {
                        0 => rng.below(8),
                        1 => size - 1 - rng.below(3),
                        2 => rng.below(size / 2),
                        _ => rng.below(3000),
                    };
                    let kindpat = rng.below(3);
                    let data: Vec<u8> = match kindpat {
                        0 => (0..n).map(|_| rng.byte()).collect(),
                        1 => (0..n).map(|i| (i % 37) as u8).collect(),
                        _ => (0..n).map(|i| b"abcabcabd"[i % 9]).collect(),
                    };
                    if rng.below(40) == 0 {
                        c.flush();
                    }
                    let mut wire = Vec::new();
                    let Ok(flags) = c.compress(&data, &mut wire) else {
                        return Some("the compressor refused a packet within the history".into());
                    };
                    let mut out = Vec::new();
                    if let Err(e) = d.decompress(flags, &wire, &mut out) {
                        return Some(format!(
                            "the decompressor refused the compressor's packet: {e}"
                        ));
                    }
                    if out != data {
                        return Some("round trip differs".into());
                    }
                    total += n.max(1);
                }
                None
            });
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// RDP 6.0 (NCRUSH): the length-of-match codes
// ---------------------------------------------------------------------------------------------

const LEC_LENGTHS: [u8; 293] = [
    6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 9, 8, 9, 9, 9, 9, 8, 8, 9, 9, 9, 9, 9, 9,
    8, 9, 9, 10, 9, 9, 9, 9, 9, 9, 9, 10, 9, 10, 10, 10, 9, 9, 10, 9, 10, 9, 10, 9, 9, 9, 10, 10,
    9, 10, 9, 9, 8, 9, 9, 9, 9, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10,
    10, 10, 9, 10, 10, 10, 10, 10, 10, 8, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 9, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 9, 7, 9, 9, 10, 9, 10, 10, 10, 9,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 13, 10, 10, 10, 10, 10, 10, 11, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 9, 10, 8, 9, 9, 10, 9, 10, 10, 10, 9, 10, 10, 10, 9, 9, 8, 7, 13, 13, 7, 7, 10,
    7, 7, 6, 6, 6, 6, 5, 6, 6, 6, 5, 6, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 8, 5, 6, 7, 7,
];
const L_LENGTHS: [u8; 32] = [
    4, 2, 3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 7, 8, 7, 8, 8, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];
const LOM_EXTRA: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 6, 6, 8, 8,
];
const LOM_BASE_T: [u32; 28] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 22, 26, 30, 34, 42, 50, 58, 66, 82, 98, 114, 130,
    194, 258, 514,
];

/// Canonical codes of the lengths: shorter first, equal lengths in symbol order.
fn canon(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut codes = vec![(0u32, 0u8); lengths.len()];
    let mut code = 0u32;
    for l in 1..=*lengths.iter().max().expect("max") {
        for (sym, &sl) in lengths.iter().enumerate() {
            if sl == l {
                codes[sym] = (code, l);
                code += 1;
            }
        }
        code <<= 1;
    }
    codes
}

struct RBits {
    bytes: Vec<u8>,
    n: usize,
    msb: bool,
}

impl RBits {
    fn bit(&mut self, b: bool) {
        if self.n % 8 == 0 {
            self.bytes.push(0);
        }
        if b {
            let sh = if self.msb { 7 - self.n % 8 } else { self.n % 8 };
            *self.bytes.last_mut().expect("byte") |= 1 << sh;
        }
        self.n += 1;
    }

    fn code(&mut self, (c, l): (u32, u8)) {
        for i in (0..u32::from(l)).rev() {
            self.bit((c >> i) & 1 == 1);
        }
    }

    fn extra(&mut self, v: u32, n: u8) {
        for i in 0..u32::from(n) {
            let k = if self.msb { u32::from(n) - 1 - i } else { i };
            self.bit((v >> k) & 1 == 1);
        }
    }
}

/// One literal `A`, then a match of distance 1 whose length is coded with length-of-match code `l` and the extra
/// bits `extra`, then the end of stream.
fn ncrush_stream(msb: bool, l: usize, extra: u32) -> Vec<u8> {
    let lec = canon(&LEC_LENGTHS);
    let lom = canon(&L_LENGTHS);
    let mut w = RBits {
        bytes: Vec::new(),
        n: 0,
        msb,
    };
    w.code(lec[usize::from(b'A')]);
    w.code(lec[258]); // copy-offset code 1: base 2, no extra bits, distance base + 0 - 1 = 1
    w.code(lom[l]);
    if l < 28 {
        w.extra(extra, LOM_EXTRA[l]);
    } else if l < 30 {
        w.extra(extra, 14);
    }
    w.code(lec[256]);
    w.bytes
}

#[test]
fn sweep_ncrush_every_length_of_match_code() {
    let mut s = Sweep::new("ncrush/lom", 16 << 20);
    for msb in [true, false] {
        for l in 0..32usize {
            let max_extra = match l {
                0..=27 => (1u32 << LOM_EXTRA[l]) - 1,
                28 | 29 => (1 << 14) - 1,
                _ => 0,
            };
            let mut extras: Vec<u32> = vec![
                0,
                1,
                2,
                max_extra.saturating_sub(1),
                max_extra,
                776,
                777,
                2433,
            ];
            extras.retain(|&e| e <= max_extra);
            extras.sort_unstable();
            extras.dedup();
            for e in extras {
                let label = format!("msb{msb}/code{l}/extra{e}");
                s.case(&label, &[], || {
                    let order = if msb {
                        Rdp6BitOrder::MsbFirst
                    } else {
                        Rdp6BitOrder::LsbFirst
                    };
                    let mut d = Rdp6Decompressor::new(order);
                    let stream = ncrush_stream(msb, l, e);
                    let mut out = Vec::new();
                    let r = d.decompress(
                        PACKET_COMPR_TYPE_RDP6 | PACKET_COMPRESSED,
                        &stream,
                        &mut out,
                    );
                    let want = match l {
                        0..=27 => Some((LOM_BASE_T[l] + e) as usize),
                        28 | 29 => Some(2 + e as usize),
                        _ => None,
                    };
                    match (want, r) {
                        (Some(len), Ok(())) => {
                            if out.len() != 1 + len || out.iter().any(|&b| b != b'A') {
                                return Some(format!(
                                    "code {l} extra {e}: {} octets for a match of {len}",
                                    out.len()
                                ));
                            }
                            None
                        }
                        (None, Err(Error::Unsupported(_))) => None,
                        (want, r) => {
                            Some(format!("code {l} extra {e}: expected {want:?}, got {r:?}"))
                        }
                    }
                });
            }
        }
    }
    s.finish();
}

/// Hostile NCRUSH streams: the corpus of a stream that uses the long codes.
#[test]
fn sweep_ncrush_long_code_streams_corrupted() {
    let seeds: Vec<Vec<u8>> = [(28usize, 777u32), (29, 16383), (27, 255), (30, 0)]
        .iter()
        .map(|&(l, e)| ncrush_stream(true, l, e))
        .collect();
    sweep_seeds("ncrush/corrupt", 32 << 20, 100, &seeds, |_, b| {
        for order in [Rdp6BitOrder::MsbFirst, Rdp6BitOrder::LsbFirst] {
            let mut d = Rdp6Decompressor::new(order);
            let mut out = Vec::new();
            let _ = d.decompress(PACKET_COMPR_TYPE_RDP6 | PACKET_COMPRESSED, b, &mut out);
            if out.len() > 65_536 {
                return Some("more output than the history".into());
            }
            // The next packet must work from a consistent state.
            let _ = d.decompress(
                PACKET_COMPR_TYPE_RDP6 | PACKET_COMPRESSED | PACKET_AT_FRONT,
                b,
                &mut out,
            );
        }
        None
    });
}

// ---------------------------------------------------------------------------------------------
// RDP 6.1 level 1: the at-front restart clears only what was written
// ---------------------------------------------------------------------------------------------

/// A random level-1 packet (uncompressed or with a match table that reads anywhere in the history).
fn l1_packet(rng: &mut Rng) -> (u8, Vec<u8>) {
    let front = if rng.below(3) == 0 { 4u8 } else { 0 };
    if rng.below(2) == 0 {
        let n = match rng.below(4) {
            0 => rng.below(8),
            1 => 16_300 + rng.below(100),
            _ => rng.below(2000),
        };
        let d: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        (front | 2, d)
    } else {
        let count = 1 + rng.below(4);
        let mut table = Vec::new();
        let mut lits = 0usize;
        let mut produced = 0usize;
        for _ in 0..count {
            let gap = rng.below(20);
            let len = rng.below(300);
            let hist = match rng.below(4) {
                0 => rng.below(64) as u32,
                1 => 1_999_900 + rng.below(100) as u32,
                2 => rng.below(2_000_000) as u32,
                _ => 0,
            };
            let out_off = produced + gap;
            table.extend_from_slice(&(len as u16).to_le_bytes());
            table.extend_from_slice(&(out_off as u16).to_le_bytes());
            table.extend_from_slice(&hist.to_le_bytes());
            lits += gap;
            produced = out_off + len;
        }
        let mut d = (count as u16).to_le_bytes().to_vec();
        d.extend_from_slice(&table);
        d.extend((0..lits + rng.below(10)).map(|_| rng.byte()));
        (front | 1, d)
    }
}

#[test]
fn sweep_level1_front_restart_equals_a_fresh_history() {
    let mut s = Sweep::new("level1/restart", 64 << 20).with_slow(Duration::from_secs(5));
    for seed in 0..env_num("RDPKIT_R7_SEEDS", 600).min(120) {
        s.case(&format!("seed{seed}"), &[], move || {
            let mut rng = Rng::new(seed as u64 * 7919 + 11);
            let mut long = Rdp61Level1Decompressor::new();
            let mut fresh = Rdp61Level1Decompressor::new();
            for step in 0..30 {
                let (flags, data) = l1_packet(&mut rng);
                if flags & 4 != 0 {
                    // The reference restarts from a new, zero-filled history.
                    fresh = Rdp61Level1Decompressor::new();
                }
                let (mut a, mut b) = (Vec::new(), Vec::new());
                let ra = long.decompress(flags, &data, &mut a);
                let rb = fresh.decompress(flags, &data, &mut b);
                if ra.is_ok() != rb.is_ok() || (ra.is_ok() && a != b) || long.history_offset() != fresh.history_offset() {
                    return Some(format!("step {step}: the restarted history differs from a fresh one (flags {flags:#x})"));
                }
            }
            None
        });
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Smaller changed entry points: the drive name, logon info, the planar bitmap rectangle
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::DeviceAnnounce;
use rdpkit::update::{LogonInfoV2, SaveSessionInfo};
use rdpkit::update_server::{BitmapCoding, bitmap_rect};

#[test]
fn sweep_drive_name_device_data_round_trip_and_garbage() {
    let mut s = Sweep::new("rdpdr/devicedata", 8 << 20);
    let names = [
        "a",
        "Xyzzy",
        "rdpshare",
        "Share Name 1",
        "with.dot",
        "caf\u{e9}",
        "\u{4e2d}\u{6587}",
        "emoji \u{1f600} x",
        "\u{100}",
        "A\u{100}",
        "\u{4100}",
        "x\u{ff}",
        "~!@#$%^&*()_+=-[]{};',.",
        &"n".repeat(300),
        &"\u{e9}".repeat(300),
    ];
    for n in names {
        s.case(n, n.as_bytes(), || {
            let Ok(a) = DeviceAnnounce::drive(3, "Share", Some(n)) else {
                return Some("a drive name was refused".into());
            };
            match a.full_name() {
                Ok(Some(back)) => {
                    // The 8-bit form reads each octet as Latin-1, so an ASCII name returns unchanged.
                    if back != n {
                        return Some(format!("the name came back as {back:?}"));
                    }
                    if n.is_ascii() && a.device_data.len() != n.len() + 1 {
                        return Some("an ASCII name is not null-terminated 8-bit".into());
                    }
                    None
                }
                other => Some(format!("full_name gave {other:?}")),
            }
        });
    }
    // Garbage in DeviceData: never a panic.
    let seeds: Vec<Vec<u8>> = vec![
        b"Xyzzy\0".to_vec(),
        b"X\0y\0\0\0".to_vec(),
        vec![0],
        vec![0, 0],
        b"\0\0\0".to_vec(),
        vec![0xff; 9],
    ];
    let k = Knobs::from_env().part(50);
    for (i, seed) in seeds.iter().enumerate() {
        corpus(seed, i as u64 + 1, k, &mut |b| {
            s.case("garbage", b, || {
                let mut a = DeviceAnnounce::drive(1, "x", Some("y")).expect("announce");
                a.device_data = b.to_vec();
                let _ = a.full_name();
                None
            });
        });
    }
    s.finish();
}

fn logon_v2(domain: &str, user: &str, tail: &[u8]) -> Vec<u8> {
    let mut v = SaveSessionInfo::LogonLong(LogonInfoV2 {
        session_id: 7,
        domain: domain.encode_utf16().collect(),
        user_name: user.encode_utf16().collect(),
    })
    .encode()
    .expect("encode");
    v.extend_from_slice(tail);
    v
}

#[test]
fn sweep_logon_info_v2_trailing_octets() {
    let mut s = Sweep::new("logon/v2", 16 << 20);
    let plain = logon_v2("DOM", "alice", &[]);
    let seeds = vec![
        plain.clone(),
        logon_v2("", "", &[]),
        logon_v2("D", "u", &[0; 562]),
    ];
    // Trailing octets: zeros of any count are accepted, one non-zero octet anywhere is refused.
    for n in [0usize, 1, 2, 7, 8, 100, 561, 562, 563, 4096, 65_536] {
        let tail = vec![0u8; n];
        let b = logon_v2("DOM", "alice", &tail);
        s.case(&format!("zeros{n}"), &b, || {
            match SaveSessionInfo::decode(&b) {
                Ok(SaveSessionInfo::LogonLong(v)) if v.user_name.len() == 5 => None,
                other => Some(format!("zeros accepted wrongly: {other:?}")),
            }
        });
        if n > 0 {
            for at in [0, n / 2, n - 1] {
                let mut t = tail.clone();
                t[at] = 1;
                let b = logon_v2("DOM", "alice", &t);
                s.case(
                    &format!("nonzero{n}@{at}"),
                    &b,
                    || match SaveSessionInfo::decode(&b) {
                        Err(_) => None,
                        Ok(_) => Some("a non-zero octet after the structure was accepted".into()),
                    },
                );
            }
        }
    }
    let k = Knobs::from_env().part(60);
    for (i, seed) in seeds.iter().enumerate() {
        corpus(seed, i as u64 + 90, k, &mut |b| {
            s.case("corpus", b, || {
                if let Ok(SaveSessionInfo::LogonLong(v)) = SaveSessionInfo::decode(b) {
                    // Whatever was accepted re-encodes and decodes to the same value.
                    let again = SaveSessionInfo::LogonLong(v.clone()).encode().ok()?;
                    if SaveSessionInfo::decode(&again).ok() != Some(SaveSessionInfo::LogonLong(v)) {
                        return Some("an accepted logon info does not round-trip".into());
                    }
                }
                None
            });
        });
    }
    s.finish();
}

/// 32 bits per pixel at every coding of `bitmap_rect`: the planar form decodes to the source.
#[test]
fn sweep_bitmap_rect_32bpp_planar_round_trip() {
    let mut s = Sweep::new("bitmap_rect/32", 64 << 20).with_slow(Duration::from_secs(5));
    for (w, h) in [
        (1u16, 1u16),
        (1, 9),
        (9, 1),
        (2, 2),
        (3, 3),
        (4, 4),
        (5, 7),
        (16, 16),
        (17, 3),
        (63, 5),
        (64, 2),
        (130, 4),
        (255, 3),
    ] {
        for pattern in 0..6u8 {
            for alpha in [false, true] {
                for coding in 0..4u8 {
                    let label = format!("{w}x{h}/p{pattern}/a{alpha}/c{coding}");
                    s.case(&label, &[], || {
                        let n = usize::from(w) * usize::from(h);
                        let mut rng =
                            Rng::new(u64::from(w) * 131 + u64::from(h) + u64::from(pattern) * 7);
                        let px: Vec<u8> = (0..n * 4)
                            .map(|i| match pattern {
                                0 => 0,
                                1 => 0xAB,
                                2 => rng.byte(),
                                3 => ((i / 4) % 5) as u8 * 40,
                                4 => (i % 4) as u8 * 60,
                                _ => {
                                    if (i / 4 / usize::from(w)) % 2 == 0 {
                                        0x10
                                    } else {
                                        (i % 251) as u8
                                    }
                                }
                            })
                            .enumerate()
                            .map(|(i, v)| {
                                if i % 4 == 3 {
                                    if alpha { v } else { 0xFF }
                                } else {
                                    v
                                }
                            })
                            .collect();
                        let coding = match coding {
                            0 => BitmapCoding::Uncompressed,
                            1 => BitmapCoding::Rle {
                                compression_header: true,
                            },
                            2 => BitmapCoding::Rle {
                                compression_header: false,
                            },
                            _ => BitmapCoding::Auto {
                                compression_header: coding == 3,
                            },
                        };
                        let rect = match bitmap_rect(&px, w, h, 32, 3, 4, coding) {
                            Ok(r) => r,
                            Err(e) => return Some(format!("refused: {e}")),
                        };
                        if rect.bits_per_pixel != 32 || rect.height != h {
                            return Some("the rectangle header is wrong".into());
                        }
                        // Uncompressed data is bottom-up BGRA; the compressed form is the planar bitmap.
                        let compressed =
                            rect.data.len() != n * 4 || matches!(coding, BitmapCoding::Rle { .. });
                        if !compressed {
                            return None;
                        }
                        // Skip the TS_CD_HEADER (8 octets) when it is there.
                        let body = if matches!(
                            coding,
                            BitmapCoding::Rle {
                                compression_header: true
                            } | BitmapCoding::Auto {
                                compression_header: true
                            }
                        ) {
                            rect.data.get(8..)?
                        } else {
                            &rect.data[..]
                        };
                        let wp = usize::from(rect.width);
                        let Ok(back) = rdpkit::planar::decode(body, wp, usize::from(h)) else {
                            return Some("the planar body does not decode".into());
                        };
                        // The encoder writes rows as given by the caller, which `bitmap_rect` flips to bottom-up
                        // first: compare the visible columns row by row, in the order the coding gives.
                        for row in 0..usize::from(h) {
                            let src_row = usize::from(h) - 1 - row;
                            for col in 0..usize::from(w) {
                                let a = &back[(row * wp + col) * 4..(row * wp + col) * 4 + 4];
                                let b = &px[(src_row * usize::from(w) + col) * 4
                                    ..(src_row * usize::from(w) + col) * 4 + 4];
                                if a != b {
                                    return Some(format!("pixel ({col},{row}) differs"));
                                }
                            }
                        }
                        None
                    });
                }
            }
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Session pair: static channel flags, bulk statistics, the Confirm Active size
// ---------------------------------------------------------------------------------------------

use rdpkit::caps::CapabilitySet as Cap;
use rdpkit::channel::{
    CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST, CHANNEL_FLAG_SHOW_PROTOCOL, ChannelPduHeader,
};
use rdpkit::dvc::{CapsRequest, DvcPdu};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::rdpeeco::{self, EchoClient, EchoLimits};
use rdpkit::rdpegt::{self, GeometryClient, GeometryLimits, GeometryUpdate, Pdu as GeoPdu};
use rdpkit::server_session::{PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState};
use rdpkit::session::{
    Config, Event as CliEvent, McsPdu, Session, State, client_info, default_capabilities,
};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn r7_initial_dump() -> Vec<u8> {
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

fn r7_caps(w: u16, h: u16, chunk: Option<u32>, flags: u32) -> Vec<Cap> {
    let mut caps = default_capabilities(w, h);
    for c in &mut caps {
        if let Cap::VirtualChannel(v) = c {
            v.flags = flags;
            v.vc_chunk_size = chunk;
        }
    }
    caps
}

/// A client `Session` against a `ServerSession`, TLS stub, three static channels (`rdpdr` without
/// `CHANNEL_OPTION_SHOW_PROTOCOL`, `cliprdr` with it, `rdpsnd` without).
struct Pair {
    client: Session,
    server: ServerSession,
    server_events: Vec<ServerEvent>,
    client_events: Vec<CliEvent>,
}

impl Pair {
    fn new(compression: Option<u8>, desktop: (u16, u16), chunk: Option<u32>) -> Self {
        let initial = ConnectInitial::decode(&r7_initial_dump()).expect("initial");
        let mut config = Config {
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
        let mut req =
            ConferenceCreateRequest::decode(&config.connect_initial.user_data).expect("gcc");
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                c.optional.early_capability_flags = Some(1);
            }
        }
        config.connect_initial.user_data = req.encode().expect("gcc encode");
        let mut client = Session::new(config).expect("client");
        let mut info = client_info("DOM", "alice", Password::new("hunter2-DISTINCT"));
        if let Some(t) = compression {
            info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
        }
        client.set_client_info(info).expect("info");
        client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        let mut server = ServerSession::new(ServerConfig {
            capabilities: r7_caps(
                desktop.0,
                desktop.1,
                chunk,
                if compression.is_some() { 2 } else { 0 },
            ),
            ..ServerConfig::default()
        })
        .expect("server");
        server.set_compression(compression.is_some());
        server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        Self {
            client,
            server,
            server_events: Vec::new(),
            client_events: Vec::new(),
        }
    }

    /// Octets both ways until quiet; the security upgrade is taken as done when both ends wait for it.
    fn settle(&mut self) {
        for _ in 0..400 {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                let _ = self.server.feed(&p);
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                let _ = self.client.feed(&p);
            }
            while let Some(e) = self.client.poll_event() {
                moved = true;
                self.client_events.push(e);
            }
            while let Some(e) = self.server.poll_event() {
                moved = true;
                self.server_events.push(e);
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

    fn active(compression: Option<u8>, desktop: (u16, u16), chunk: Option<u32>) -> Self {
        let mut p = Self::new(compression, desktop, chunk);
        p.settle();
        p
    }
}

fn user_data_of(pk: &[u8]) -> Option<(u16, Vec<u8>)> {
    match McsPdu::decode(pk.get(7..)?) {
        Ok(McsPdu::SendData {
            channel_id,
            user_data,
            ..
        }) => Some((channel_id, user_data)),
        _ => None,
    }
}

/// The chunks of one message as the peer sees them: `(flags, length field, data)` per packet.
fn chunks_of(packets: &[Vec<u8>]) -> Result<Vec<(u32, u32, Vec<u8>)>, String> {
    let mut v = Vec::new();
    for pk in packets {
        let (_, ud) = user_data_of(pk).ok_or("a packet that is not a Send Data PDU")?;
        let (h, rest) =
            ChannelPduHeader::decode(&ud).map_err(|e| format!("channel header: {e}"))?;
        v.push((h.flags, h.length, rest.to_vec()));
    }
    Ok(v)
}

/// Check what 3.1.5.2.1 and the live server (`docs/notes/live-channels.md`) say about the flags of the chunks of one
/// message: FIRST on the first, LAST on the last, the same total length everywhere, and `SHOW_PROTOCOL` on every
/// chunk when `protocol` is true, on none when it is false.
fn check_chunks(
    chunks: &[(u32, u32, Vec<u8>)],
    len: usize,
    chunk_size: usize,
    protocol: bool,
) -> Option<String> {
    let want = len.div_ceil(chunk_size).max(1);
    if chunks.len() != want {
        return Some(format!(
            "{} chunks for {len} octets at {chunk_size}, want {want}",
            chunks.len()
        ));
    }
    let mut total = 0usize;
    for (i, (flags, length, data)) in chunks.iter().enumerate() {
        let first = flags & CHANNEL_FLAG_FIRST != 0;
        let last = flags & CHANNEL_FLAG_LAST != 0;
        if first != (i == 0) || last != (i + 1 == chunks.len()) {
            return Some(format!("chunk {i}: flags {flags:#x} of {}", chunks.len()));
        }
        if (flags & CHANNEL_FLAG_SHOW_PROTOCOL != 0) != protocol {
            return Some(format!(
                "chunk {i}: SHOW_PROTOCOL {} but the channel wants {protocol}",
                flags & CHANNEL_FLAG_SHOW_PROTOCOL != 0
            ));
        }
        if *length as usize != len {
            return Some(format!(
                "chunk {i}: length field {length} for a message of {len}"
            ));
        }
        if data.len() > chunk_size {
            return Some(format!(
                "chunk {i}: {} octets over the chunk size {chunk_size}",
                data.len()
            ));
        }
        total += data.len();
    }
    (total != len).then(|| format!("{total} octets in the chunks of a message of {len}"))
}

#[test]
fn sweep_static_channel_flags_at_chunk_boundaries() {
    let mut s = Sweep::new("channels/flags", 64 << 20).with_slow(Duration::from_secs(5));
    for chunk in [None, Some(1600u32), Some(4000)] {
        let probe = Pair::active(None, (1024, 768), chunk);
        let c = probe.client.send_chunk_size();
        let sc = probe.server.send_chunk_size();
        drop(probe);
        let mut sizes = vec![0usize, 1, 2, 7, 8];
        for k in 1..=3usize {
            sizes.extend([k * c - 1, k * c, k * c + 1]);
        }
        sizes.extend([c / 2, 70_000, 65_535, 65_536]);
        sizes.sort_unstable();
        sizes.dedup();
        for (name, protocol) in [("rdpdr", false), ("cliprdr", true), ("rdpsnd", false)] {
            for &n in &sizes {
                let label = format!("{name}/chunk{chunk:?}/n{n}");
                s.case(&label, &[], || {
                    let mut p = Pair::active(None, (1024, 768), chunk);
                    if p.client.state() != State::Active || p.server.state() != ServerState::Active
                    {
                        return Some("the pair did not connect".into());
                    }
                    let msg = pat(n as u64 + 3, n);
                    // Client to server: the flags follow the channel option; the server reassembles.
                    p.server_events.clear();
                    if p.client.send_channel(name, &msg).is_err() {
                        return Some("the client refused to send".into());
                    }
                    let mut packets = Vec::new();
                    while let Some(pk) = p.client.poll_transmit() {
                        packets.push(pk);
                    }
                    let chunks = match chunks_of(&packets) {
                        Ok(c) => c,
                        Err(e) => return Some(e),
                    };
                    if let Some(f) = check_chunks(&chunks, n, c, protocol) {
                        return Some(format!("client: {f}"));
                    }
                    for pk in &packets {
                        if p.server.feed(pk).is_err() {
                            return Some("the server refused the client's chunks".into());
                        }
                    }
                    let mut got = None;
                    while let Some(e) = p.server.poll_event() {
                        if let ServerEvent::ChannelData { name: nm, data, .. } = e {
                            if nm.eq_ignore_ascii_case(name) {
                                got = Some(data);
                            }
                        }
                    }
                    if got.as_deref() != Some(&msg[..]) {
                        return Some("the server did not reassemble the client's message".into());
                    }
                    // Server to client: the specification's reading (SHOW_PROTOCOL on the chunks of a chunked
                    // message, none on a single chunk).
                    if p.server.send_channel(name, &msg).is_err() {
                        return Some("the server refused to send".into());
                    }
                    let mut packets = Vec::new();
                    while let Some(pk) = p.server.poll_transmit() {
                        packets.push(pk);
                    }
                    let chunks = match chunks_of(&packets) {
                        Ok(c) => c,
                        Err(e) => return Some(e),
                    };
                    let multi = n > sc;
                    if let Some(f) = check_chunks(&chunks, n, sc, multi) {
                        return Some(format!("server: {f}"));
                    }
                    for pk in &packets {
                        let _ = p.client.feed(pk);
                    }
                    let mut got = None;
                    while let Some(e) = p.client.poll_event() {
                        if let CliEvent::ChannelData { data, .. } = e {
                            got = Some(data);
                        }
                    }
                    if got.as_deref() != Some(&msg[..]) {
                        return Some("the client did not reassemble the server's message".into());
                    }
                    None
                });
            }
        }
    }
    s.finish();
}

/// Corrupt the flags and the length word of the Channel PDU Header of a chunked message, one chunk at a time; the
/// server never panics and never delivers more than one message's worth.
#[test]
fn sweep_static_channel_header_corruption() {
    let mut s = Sweep::new("channels/header", 64 << 20);
    let c = Pair::active(None, (1024, 768), Some(1600))
        .client
        .send_chunk_size();
    for protocol_channel in ["rdpdr", "cliprdr"] {
        for n in [100usize, c + 1, 3 * c + 5] {
            let probe = {
                let mut p = Pair::active(None, (1024, 768), Some(1600));
                p.client
                    .send_channel(protocol_channel, &pat(5, n))
                    .expect("send");
                let mut v = Vec::new();
                while let Some(pk) = p.client.poll_transmit() {
                    v.push(pk);
                }
                v
            };
            for at in 0..probe.len() {
                // The user data starts after the TPKT (4), the X.224 header (3) and the MCS Send Data header.
                let (_, ud) = user_data_of(&probe[at]).expect("user data");
                let hdr_at = probe[at].len() - ud.len();
                for flags in (0..=0xFFu32).map(|b| b << 0).chain([
                    0x1_0000,
                    0x20_0000,
                    0x40_0000,
                    0xFFFF_FFFF,
                    0x8000_0000,
                ]) {
                    let label = format!("{protocol_channel}/n{n}/chunk{at}/flags{flags:#x}");
                    s.case(&label, &flags.to_le_bytes(), || {
                        let mut p = Pair::active(None, (1024, 768), Some(1600));
                        let mut evil = probe.clone();
                        evil[at][hdr_at + 4..hdr_at + 8].copy_from_slice(&flags.to_le_bytes());
                        let mut delivered = 0usize;
                        for pk in &evil {
                            let _ = p.server.feed(pk);
                            while let Some(e) = p.server.poll_event() {
                                if let ServerEvent::ChannelData { data, .. } = e {
                                    delivered += data.len();
                                }
                            }
                        }
                        (delivered > n)
                            .then(|| format!("{delivered} octets delivered for a message of {n}"))
                    });
                }
                for len in [
                    0u32,
                    1,
                    1_000,
                    u32::MAX,
                    u32::MAX - 1,
                    1 << 31,
                    (n as u32) - 1,
                    n as u32 + 1,
                ] {
                    let label = format!("{protocol_channel}/n{n}/chunk{at}/len{len}");
                    s.case(&label, &len.to_le_bytes(), || {
                        let mut p = Pair::active(None, (1024, 768), Some(1600));
                        let mut evil = probe.clone();
                        evil[at][hdr_at..hdr_at + 4].copy_from_slice(&len.to_le_bytes());
                        let mut delivered = 0usize;
                        for pk in &evil {
                            let _ = p.server.feed(pk);
                            while let Some(e) = p.server.poll_event() {
                                if let ServerEvent::ChannelData { data, .. } = e {
                                    delivered += data.len();
                                }
                            }
                        }
                        (delivered > n)
                            .then(|| format!("{delivered} octets delivered for a message of {n}"))
                    });
                }
            }
        }
    }
    s.finish();
}

#[test]
fn sweep_bulk_stats_account_for_every_unit() {
    let mut s = Sweep::new("session/bulk_stats", 64 << 20).with_slow(Duration::from_secs(10));
    for t in 0..4u8 {
        for seed in 0..4u64 {
            let label = format!("type{t}/seed{seed}");
            s.case(&label, &[], || {
                let mut p = Pair::active(Some(t), (1024, 768), Some(1600));
                if p.client.state() != State::Active {
                    return Some("no connection".into());
                }
                let before = p.client.bulk_stats();
                let mut rng = Rng::new(seed * 7 + u64::from(t));
                let (mut slow, mut fast, mut chan) = (0u64, 0u64, 0u64);
                for _ in 0..40 {
                    let n = [0usize, 1, 31, 500, 1500, 5000, 16_000][rng.below(7)];
                    let body: Vec<u8> = match rng.below(3) {
                        0 => pat(rng.next(), n),
                        1 => vec![0x41; n],
                        _ => (0..n).map(|i| b"hello world "[i % 12]).collect(),
                    };
                    match rng.below(3) {
                        0 => {
                            if p.server.send_slow_path_update(&body).is_ok() {
                                slow += 1;
                            }
                        }
                        1 => {
                            if p.server
                                .send_fast_path_update(UpdateCode::Palette, &body)
                                .is_ok()
                            {
                                fast += 1;
                            }
                        }
                        _ => {
                            if p.server.send_channel("rdpsnd", &body).is_ok() {
                                chan += 1;
                            }
                        }
                    }
                    while let Some(pk) = p.server.poll_transmit() {
                        let _ = p.client.feed(&pk);
                    }
                    while p.client.poll_event().is_some() {}
                }
                let st = p.client.bulk_stats();
                let units: u64 = st.units.iter().sum::<u64>() - before.units.iter().sum::<u64>();
                let by_source = st.fast_path_units + st.share_data_units + st.channel_units
                    - (before.fast_path_units + before.share_data_units + before.channel_units);
                if units != by_source {
                    return Some(format!("{units} units by type but {by_source} by source"));
                }
                for k in 0..4 {
                    if st.compressed_units[k] > st.units[k] {
                        return Some(format!("type {k}: more compressed units than units"));
                    }
                    if st.units[k] == 0
                        && (st.octets_in[k] != 0
                            || st.octets_out[k] != 0
                            || st.compressed_units[k] != 0)
                    {
                        return Some(format!("type {k}: octets without units"));
                    }
                    if k != usize::from(t) && st.units[k] != before.units[k] {
                        return Some(format!(
                            "units counted under type {k} on a type {t} connection"
                        ));
                    }
                }
                if units > slow + fast + chan {
                    return Some(format!("{units} units for {} sends", slow + fast + chan));
                }
                if st.fast_path_units - before.fast_path_units > fast
                    || st.channel_units - before.channel_units > chan * 14
                {
                    return Some("a source counted more units than were sent".into());
                }
                None
            });
        }
    }
    s.finish();
}

/// The Confirm Active names the desktop of the Demand Active it answers (2.2.7.1.2), whatever size that is.
#[test]
fn sweep_confirm_active_follows_the_demand_active_desktop() {
    let mut s = Sweep::new("session/confirm_size", 64 << 20);
    let sizes = [
        (1024u16, 768u16),
        (800, 600),
        (1, 1),
        (0, 0),
        (0, 768),
        (1024, 0),
        (4096, 2160),
        (65_535, 65_535),
        (65_535, 1),
        (1, 65_535),
        (1919, 1079),
        (1366, 768),
    ];
    for (w, h) in sizes {
        s.case(&format!("{w}x{h}"), &[], || {
            let p = Pair::active(None, (w, h), Some(1600));
            let caps = p.server_events.iter().find_map(|e| match e {
                ServerEvent::ClientCapabilities { capabilities, .. } => Some(capabilities.clone()),
                _ => None,
            });
            let Some(caps) = caps else {
                // A refusal of a size is allowed; a panic is not.
                return None;
            };
            let bm = caps.iter().find_map(|c| match c {
                Cap::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
                _ => None,
            });
            (bm != Some((w, h)))
                .then(|| format!("the Confirm Active names {bm:?} for a {w}x{h} desktop"))
        });
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// ECHO (MS-RDPEECO): huge requests
// ---------------------------------------------------------------------------------------------

fn dvc_open(m: &mut DvcManager, name: &[u8], ch: u32) -> bool {
    let create = DvcPdu::CreateRequest {
        channel_id: ch,
        priority: 0,
        name: name.to_vec(),
    }
    .encode()
    .expect("create");
    m.handle(&create).is_ok()
}

#[test]
fn sweep_echo_huge_and_hostile_requests() {
    let mut s = Sweep::new("echo/requests", 160 << 20).with_slow(Duration::from_secs(10));
    for max in [0usize, 1, 100, 1 << 16, 1 << 20] {
        for n in [
            0usize,
            1,
            99,
            100,
            101,
            65_535,
            65_536,
            65_537,
            (1 << 20) - 1,
            1 << 20,
            (1 << 20) + 1,
            3 << 20,
        ] {
            let label = format!("max{max}/n{n}");
            s.case(&label, &[], || {
                let c = EchoClient::with_limits(EchoLimits {
                    max_request: max,
                    ..EchoLimits::default()
                });
                let mut m = DvcManager::new(DvcLimits::default());
                m.register(rdpeeco::CHANNEL_NAME, c.handler())
                    .expect("register");
                m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().expect("caps"))
                    .expect("caps");
                if !dvc_open(&mut m, rdpeeco::CHANNEL_NAME, 7) {
                    return Some("the channel did not open".into());
                }
                let msg = pat(n as u64, n);
                // As a whole PDU when it fits one, fragmented otherwise.
                let mut replies = 0usize;
                let mut got = 0usize;
                let ok = match rdpkit::dvc::fragment(7, &msg, 1600) {
                    Ok(pdus) => {
                        let mut ok = true;
                        for p in pdus {
                            match m.handle(&p.encode().expect("pdu")) {
                                Ok(out) => {
                                    for o in out {
                                        if let Ok(
                                            DvcPdu::Data { data, .. }
                                            | DvcPdu::DataFirst { data, .. },
                                        ) = DvcPdu::decode(&o, rdpkit::dvc::Sender::Client)
                                        {
                                            got += data.len();
                                        }
                                        replies += 1;
                                    }
                                }
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        ok
                    }
                    Err(_) => false,
                };
                if ok && n <= max && c.echoed() == 1 && got != n {
                    return Some(format!("echoed {got} of {n} octets"));
                }
                if c.echoed_octets() > n as u64 || c.echoed() > 1 {
                    return Some("echoed more than was sent".into());
                }
                if n > max && n > 0 && c.echoed() != 0 {
                    return Some("a request above the limit was echoed".into());
                }
                let _ = replies;
                None
            });
        }
    }
    // A storm of requests and a storm of refusals: the event queue stays bounded and the channel closes after
    // the permitted number of refusals.
    s.case("storm", &[], || {
        let c = EchoClient::with_limits(EchoLimits {
            max_request: 10,
            max_events: 16,
            max_rejections: 5,
        });
        let mut m = DvcManager::new(DvcLimits::default());
        m.register(rdpeeco::CHANNEL_NAME, c.handler())
            .expect("register");
        m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().expect("caps"))
            .expect("caps");
        dvc_open(&mut m, rdpeeco::CHANNEL_NAME, 7);
        let mut closed = false;
        for i in 0..20_000usize {
            let n = if i % 3 == 0 { 20 } else { 5 };
            let pdu = DvcPdu::Data {
                channel_id: 7,
                data: vec![1; n],
            }
            .encode()
            .expect("pdu");
            if m.handle(&pdu).is_err() {
                break;
            }
            if c.channel_id().is_none() {
                closed = true;
            }
        }
        let ev = c.take_events();
        if ev.len() > 16 {
            return Some(format!("{} events held, limit 16", ev.len()));
        }
        (!closed).then(|| "the channel stayed open after the permitted refusals".into())
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// Geometry (MS-RDPEGT): several channels at once
// ---------------------------------------------------------------------------------------------

fn geo_update(mapping: u64, seed: u8) -> GeometryUpdate {
    let raw = hx(
        "78000000 01000000 22020400 BA7A0080 01000000 00000000 E2010300 00000000
10000000 8A000000 F0010000 7E010000 23010000 72000000 78040000 CA020000
02000000 30000000 20000000 01000000 01000000 00000000 00000000 00000000
E0010000 F4000000 00000000 00000000 E0010000 F4000000 00",
    );
    let GeoPdu::Update(mut u) = GeoPdu::decode(&raw).expect("update") else {
        panic!("not an update")
    };
    u.mapping_id = mapping;
    u.top_level_id = u64::from(seed);
    u
}

#[test]
fn sweep_geometry_many_channels_against_a_model() {
    let mut s = Sweep::new("geometry/channels", 64 << 20).with_slow(Duration::from_secs(10));
    for limit in [1usize, 2, 4, 16] {
        for seed in 0..env_num("RDPKIT_R7_SEEDS", 600).min(120) {
            let label = format!("max{limit}/seed{seed}");
            s.case(&label, &[], || {
                let client = GeometryClient::with_limits(GeometryLimits {
                    max_channels: limit,
                    ..GeometryLimits::default()
                });
                let mut m = DvcManager::new(DvcLimits::default());
                m.register(rdpegt::CHANNEL_NAME, client.handler()).expect("register");
                m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().expect("caps")).expect("caps");
                // The model: open channels in order, the owner of each mapping.
                let mut open: Vec<u32> = Vec::new();
                let mut owner: BTreeMap<u64, u32> = BTreeMap::new();
                let mut rng = Rng::new(seed as u64 * 13 + limit as u64);
                for step in 0..120 {
                    let ch = 1 + rng.below(24) as u32;
                    let mapping = 0x100 + rng.below(6) as u64;
                    match rng.below(5) {
                        0 => {
                            if open.contains(&ch) {
                                // A second create of an open id is a protocol error that ends the manager.
                                continue;
                            }
                            let create = DvcPdu::CreateRequest { channel_id: ch, priority: 0, name: rdpegt::CHANNEL_NAME.to_vec() }
                                .encode()
                                .expect("create");
                            let accepted = m.handle(&create).map(|o| {
                                o.iter().any(|r| matches!(DvcPdu::decode(r, rdpkit::dvc::Sender::Client), Ok(DvcPdu::CreateResponse { status, .. }) if status >= 0))
                            });
                            let want = !open.contains(&ch) && open.len() < limit;
                            if accepted.as_ref().ok() != Some(&want) {
                                return Some(format!("step {step}: create {ch}: accepted {accepted:?}, model says {want}"));
                            }
                            if want {
                                open.push(ch);
                            }
                        }
                        1 => {
                            let close = DvcPdu::Close { channel_id: ch }.encode().expect("close");
                            let _ = m.handle(&close);
                            if open.contains(&ch) {
                                open.retain(|c| *c != ch);
                                owner.retain(|_, c| *c != ch);
                            }
                        }
                        2 | 3 => {
                            let data = GeoPdu::Update(geo_update(mapping, step as u8)).encode().expect("encode");
                            let pdu = DvcPdu::Data { channel_id: ch, data }.encode().expect("data");
                            let _ = m.handle(&pdu);
                            if open.contains(&ch) {
                                owner.insert(mapping, ch);
                            }
                        }
                        _ => {
                            let data = GeoPdu::Clear { mapping_id: mapping }.encode().expect("encode");
                            let pdu = DvcPdu::Data { channel_id: ch, data }.encode().expect("data");
                            let _ = m.handle(&pdu);
                            if open.contains(&ch) {
                                owner.remove(&mapping);
                            }
                        }
                    }
                    let want: Vec<u64> = owner.keys().copied().collect();
                    if client.mapping_ids() != want {
                        return Some(format!("step {step}: mappings {:?}, model {want:?}", client.mapping_ids()));
                    }
                    if client.channel_ids() != open {
                        return Some(format!("step {step}: channels {:?}, model {open:?}", client.channel_ids()));
                    }
                    if client.channel_ids().len() > limit {
                        return Some("more channels than the limit".into());
                    }
                    let _ = client.take_events();
                }
                None
            });
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// The tunnel rig of tests/server_channel_host.rs, copied: client Session + ChannelHost against
// ServerSession + ServerChannelHost, static channels tunnelled over dynamic ones.
// ---------------------------------------------------------------------------------------------

mod tun {
    #![allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]

    use std::any::Any;
    use std::collections::BTreeMap;

    use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
    use rdpkit::channel_host::{
        ChannelEndpoint, ChannelHost, ClipChannel, DriveChannel, DvcChannel, EndpointError,
        HostError, RailChannel, SndChannel,
    };
    use rdpkit::clip::{CB_USE_LONG_FORMAT_NAMES, ClipPdu, LongFormatName};
    use rdpkit::clip_session::{self, ClipSession, Role};
    use rdpkit::dvc_manager::{
        DvcHandler, DvcLimits, DvcManager, SOFTSYNC_TCP_TO_UDP, StaticChunk,
        TRANSPORTTYPE_UDP_PREFERRED,
    };
    use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};
    use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet, Color32, PixelFormat, Rect16};
    use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
    use rdpkit::egfx_server::{EgfxServer, ServerConfig as EgfxServerConfig};
    use rdpkit::info::Password;
    use rdpkit::mcs::ConnectInitial;
    use rdpkit::rail::{
        self, ClientExec, ClientPdu as RailClientPdu, ExecResult, RailClient, RemoteProgramsCaps,
        ServerPdu as RailServerPdu, WString, WindowListCaps,
    };
    use rdpkit::rail_server::{self, RailServer};
    use rdpkit::rdpdr::{
        self, CompletionBody, DriveBackend, DriveSpec, NtStatus, OpenRequest, RequestBody,
        WriteOffset,
    };
    use rdpkit::rdpdr_server::{self, Server as DriveServer};
    use rdpkit::rdpsnd::{self, AudioFormat, SndClient, SndServer};
    use rdpkit::server_channel_host::{
        ClipServerChannel, DriveServerChannel, DvcServerChannel, EgfxServerHandler,
        RailServerChannel, ServerChannelEndpoint, ServerChannelHost, SndServerChannel,
        TunnelRefusal,
    };
    use rdpkit::server_session::{
        PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState,
    };
    use rdpkit::session::{Config, Session, State, client_info, default_capabilities};
    use rdpkit::x224::{ConnectionRequest, NegReq};
    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// MS-RDPBCGR 4.1.3, 416 octets: the Connect Initial, with the channels rdpdr, cliprdr, rdpsnd.
    fn initial_dump() -> Vec<u8> {
        hex("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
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

    // ---------------------------------------------------------------------------------------------
    // The rig: a client Session with a ChannelHost against a ServerSession with a ServerChannelHost
    // ---------------------------------------------------------------------------------------------
    fn client_session(host: &ChannelHost) -> Session {
        client_session_with(host, Vec::new())
    }

    fn client_session_with(host: &ChannelHost, capabilities: Vec<CapabilitySet>) -> Session {
        let initial = ConnectInitial::decode(&initial_dump()).unwrap();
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
            capabilities,
            source_descriptor: b"MSTSC\0".to_vec(),
        };
        let mut s = Session::new(config).unwrap();
        s.set_client_info(client_info("DOM", "alice", Password::new("pw")))
            .unwrap();
        host.configure(&mut s).unwrap();
        s
    }

    struct Rig {
        client: Session,
        server: ServerSession,
        chost: ChannelHost,
        shost: ServerChannelHost,
        /// Events the hosts did not consume.
        server_rest: Vec<ServerEvent>,
        /// For each server event the host looked at: its tag and whether `RDPSND` was started after.
        started_log: Vec<(&'static str, bool)>,
    }

    fn tag(e: &ServerEvent) -> &'static str {
        match e {
            ServerEvent::ChannelsConnected => "joined",
            ServerEvent::ClientInfo(_) => "info",
            ServerEvent::ClientCapabilities { .. } => "caps",
            ServerEvent::Active => "active",
            _ => "other",
        }
    }
    impl Rig {
        fn new(chost: ChannelHost, shost: ServerChannelHost, config: ServerConfig) -> Self {
            let client = client_session(&chost);
            Self {
                client,
                server: ServerSession::new(config).unwrap(),
                chost,
                shost,
                server_rest: Vec::new(),
                started_log: Vec::new(),
            }
        }

        /// Move octets and events both ways until nothing is left; the errors the server host
        /// reported along the way are returned (the client host's errors fail the test).
        fn run_errs(&mut self) -> Vec<HostError> {
            let mut errs = Vec::new();
            for _ in 0..200 {
                let mut moved = false;
                while let Some(p) = self.client.poll_transmit() {
                    moved = true;
                    self.server.feed(&p).unwrap();
                }
                while let Some(p) = self.server.poll_transmit() {
                    moved = true;
                    self.client.feed(&p).unwrap();
                }
                while let Some(e) = self.server.poll_event() {
                    moved = true;
                    let t = tag(&e);
                    match self.shost.handle_event(&mut self.server, 0, &e) {
                        Ok(true) => {}
                        Ok(false) => self.server_rest.push(e),
                        Err(x) => errs.push(x),
                    }
                    self.started_log.push((t, self.shost.is_started("RDPSND")));
                }
                while let Some(e) = self.client.poll_event() {
                    moved = true;
                    self.chost.handle_event(&mut self.client, 0, &e).unwrap();
                }
                if !moved {
                    return errs;
                }
            }
            panic!("the exchange does not settle");
        }

        fn run(&mut self) {
            let errs = self.run_errs();
            assert!(errs.is_empty(), "{errs:?}");
        }

        fn connect(&mut self) {
            self.run();
            assert_eq!(self.client.state(), State::AwaitSecurityUpgrade);
            self.client.security_upgrade_done().unwrap();
            self.server.security_upgrade_done().unwrap();
            self.run();
            assert_eq!(self.client.state(), State::Active);
            assert_eq!(self.server.state(), ServerState::Active);
        }

        fn pump_server(&mut self) {
            self.shost.pump(&mut self.server).unwrap();
            self.run();
        }

        fn pump_client(&mut self) {
            self.chost.pump(&mut self.client).unwrap();
            self.run();
        }
    }
    fn pcm() -> AudioFormat {
        AudioFormat::pcm(2, 44100, 16).unwrap()
    }

    #[derive(Default)]
    struct Record {
        got: Vec<Vec<u8>>,
    }

    impl ChannelEndpoint for Record {
        fn receive(&mut self, _now_ms: u64, m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
            self.got.push(m.to_vec());
            Ok(Vec::new())
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    fn snd_server(formats_timeout_ms: Option<u32>) -> SndServerChannel {
        SndServerChannel::new(
            SndServer::new(rdpsnd::ServerPolicy {
                formats: vec![pcm()],
                formats_timeout_ms,
                ..rdpsnd::ServerPolicy::default()
            })
            .unwrap(),
        )
    }

    // Static channels tunnelled over dynamic channels (MS-RDPEDYC 3.1.5.4)
    // ---------------------------------------------------------------------------------------------

    const BOTH: u32 = TRANSPORTTYPE_UDP_PREFERRED | SOFTSYNC_TCP_TO_UDP;

    /// The client end of a tunnelled static channel: records every block with its flags, reassembles
    /// the messages, and either feeds them to a real driver or does nothing with them.
    #[derive(Default)]
    struct TunnelEnd {
        blocks: Vec<(u32, u32, usize)>,
        partial: Vec<u8>,
        whole: Vec<Vec<u8>>,
        snd: Option<SndChannel>,
    }

    impl DvcHandler for TunnelEnd {
        fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
            true
        }
        fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
            panic!("a tunnelled static channel is never reassembled by the manager");
        }
        fn closed(&mut self, _channel_id: u32) {}
        fn chunk(&mut self, _channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
            self.blocks
                .push((chunk.flags, chunk.total_length, chunk.data.len()));
            self.partial.extend_from_slice(chunk.data);
            if !chunk.last() {
                return Vec::new();
            }
            let m = std::mem::take(&mut self.partial);
            self.whole.push(m.clone());
            match &mut self.snd {
                Some(s) => s.receive(0, &m).unwrap(),
                None => Vec::new(),
            }
        }
        fn as_any(&self) -> Option<&dyn Any> {
            Some(self)
        }
        fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
            Some(self)
        }
    }

    /// A server driver that keeps what it gets and sends what it was given with `out`.
    #[derive(Default)]
    struct Keep {
        got: Vec<Vec<u8>>,
        out: Vec<Vec<u8>>,
    }

    impl ServerChannelEndpoint for Keep {
        fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
            Ok(vec![b"hi".to_vec()])
        }
        fn receive(&mut self, _now_ms: u64, m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
            self.got.push(m.to_vec());
            Ok(Vec::new())
        }
        fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
            Ok(std::mem::take(&mut self.out))
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    fn tunnel_client_host() -> ChannelHost {
        let mut host = ChannelHost::new();
        // The three static channels are requested (and joined) as the specification has it; whatever
        // arrives on them is kept, and with tunnelling nothing does.
        for n in ["RDPSND", "CLIPRDR", "RDPDR"] {
            host.attach(n, Box::new(Record::default())).unwrap();
        }
        let mut m = DvcManager::new(DvcLimits::default());
        m.register_static_channel(
            b"RDPSND",
            Box::new(TunnelEnd {
                snd: Some(SndChannel::new(
                    SndClient::new(rdpsnd::Policy {
                        formats: vec![pcm()],
                        ..rdpsnd::Policy::default()
                    })
                    .unwrap(),
                )),
                ..TunnelEnd::default()
            }),
        )
        .unwrap();
        m.register_static_channel(b"CLIPRDR", Box::new(TunnelEnd::default()))
            .unwrap();
        // RDPDR is requested by the client and attached on the server, but no handler is registered
        // here: the Create Request for it fails.
        m.enable_static_channel_tunnelling();
        host.attach("drdynvc", Box::new(DvcChannel::new(m)))
            .unwrap();
        host
    }

    fn tunnel_server_host() -> ServerChannelHost {
        let mut host = ServerChannelHost::new();
        host.attach("RDPSND", Box::new(snd_server(None))).unwrap();
        host.attach("CLIPRDR", Box::new(Keep::default())).unwrap();
        host.attach("RDPDR", Box::new(Keep::default())).unwrap();
        host.attach(
            "drdynvc",
            Box::new(DvcServerChannel::new(DvcServerManager::new(
                DvcServerLimits::default(),
            ))),
        )
        .unwrap();
        host
    }

    fn tunnel_rig(client_flags: Option<u32>, server_flags: Option<u32>) -> Rig {
        let mut shost = tunnel_server_host();
        shost.set_server_multitransport(server_flags);
        let mut r = Rig::new(
            tunnel_client_host(),
            shost,
            ServerConfig {
                multitransport: server_flags,
                ..ServerConfig::default()
            },
        );
        if let Some(f) = client_flags {
            r.client.set_multitransport_request(f).unwrap();
        }
        r.connect();
        r.run();
        r
    }

    fn tunnel_end<'a>(r: &'a mut Rig, name: &[u8]) -> &'a mut TunnelEnd {
        r.chost
            .endpoint_mut::<DvcChannel>("drdynvc")
            .unwrap()
            .manager_mut()
            .handler_as_mut::<TunnelEnd>(name)
            .unwrap()
    }

    // ---- the sweeps (inside the module so that the rig's private items are in reach) ----

    use super::{Duration, Knobs, Rng, Sweep, corpus, env_num, pat};
    use rdpkit::dvc::DvcPdu as P;

    fn raw(p: P) -> Vec<u8> {
        p.encode().expect("encode")
    }

    /// Hand `msgs` to the server as messages of the client's `drdynvc` static channel, run the exchange and return the
    /// errors the server host reported.
    fn inject(r: &mut Rig, msgs: &[Vec<u8>]) -> Vec<HostError> {
        let mut errs = Vec::new();
        for m in msgs {
            if r.client.send_channel("drdynvc", m).is_err() {
                break;
            }
            while let Some(p) = r.client.poll_transmit() {
                if r.server.feed(&p).is_err() {
                    return errs;
                }
            }
            while let Some(e) = r.server.poll_event() {
                let _ = r
                    .shost
                    .handle_event(&mut r.server, 0, &e)
                    .map_err(|x| errs.push(x));
            }
            while let Some(p) = r.server.poll_transmit() {
                let _ = r.client.feed(&p);
            }
            while let Some(e) = r.client.poll_event() {
                let _ = r.chost.handle_event(&mut r.client, 0, &e);
            }
        }
        errs
    }

    /// The messages of one tunnelled channel as the server driver received them.
    fn kept(r: &Rig, name: &str) -> (usize, usize) {
        let k = r.shost.endpoint::<Keep>(name).expect("keep");
        (k.got.len(), k.got.iter().map(Vec::len).sum())
    }

    /// Scripts of client-to-server DVC messages for the tunnelled `CLIPRDR` channel (id 2).
    fn scripts() -> Vec<(&'static str, Vec<Vec<u8>>, Option<(usize, usize)>)> {
        let data = |n: usize| {
            raw(P::Data {
                channel_id: 2,
                data: vec![0x5A; n],
            })
        };
        let first = |total: u32, n: usize| {
            raw(P::DataFirst {
                channel_id: 2,
                total_length: total,
                data: vec![0x5A; n],
            })
        };
        let mut v: Vec<(&'static str, Vec<Vec<u8>>, Option<(usize, usize)>)> = Vec::new();
        v.push(("whole", vec![data(10)], Some((1, 10))));
        v.push(("empty", vec![data(0)], None));
        v.push(("two-part", vec![first(100, 40), data(60)], Some((1, 100))));
        v.push((
            "many-parts",
            {
                let mut m = vec![first(1000, 1)];
                m.extend((0..999).map(|_| data(1)));
                m
            },
            Some((1, 1000)),
        ));
        v.push(("short", vec![first(100, 40), data(59)], Some((0, 0))));
        v.push(("long", vec![first(100, 40), data(61)], None));
        v.push(("first-in-first", vec![first(100, 40), first(100, 40)], None));
        v.push(("first-is-whole", vec![first(5, 5)], Some((1, 5))));
        v.push(("first-too-long", vec![first(5, 6)], None));
        v.push(("zero-total", vec![first(0, 0)], None));
        v.push((
            "huge-total-trickle",
            {
                let mut m = vec![first(u32::MAX, 100)];
                m.extend((0..300).map(|_| data(6000)));
                m
            },
            Some((0, 0)),
        ));
        v.push((
            "unknown-channel",
            vec![raw(P::Data {
                channel_id: 99,
                data: vec![1; 10],
            })],
            None,
        ));
        v.push((
            "storm",
            (0..3000).map(|_| data(1)).collect(),
            Some((3000, 3000)),
        ));
        v.push((
            "storm-first",
            (0..500).flat_map(|_| [first(10, 5), data(5)]).collect(),
            Some((500, 5000)),
        ));
        v.push((
            "data-after-close",
            vec![raw(P::Close { channel_id: 2 }), data(10)],
            None,
        ));
        v.push((
            "close-mid-message",
            vec![first(100, 40), raw(P::Close { channel_id: 2 }), data(60)],
            None,
        ));
        v
    }

    #[test]
    fn sweep_tunnelled_static_channel_scripts() {
        let mut s = Sweep::new("tunnel/scripts", 160 << 20).with_slow(Duration::from_secs(10));
        for (name, msgs, want) in scripts() {
            s.case(name, &[], || {
                let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
                let before = kept(&r, "CLIPRDR");
                let _ = inject(&mut r, &msgs);
                let after = kept(&r, "CLIPRDR");
                let got = (after.0 - before.0, after.1 - before.1);
                if let Some(w) = want {
                    if got != w {
                        return Some(format!("delivered {got:?}, expected {w:?}"));
                    }
                }
                let sent: usize = msgs.iter().map(Vec::len).sum();
                if got.1 > sent {
                    return Some(format!("{} octets delivered for {sent} sent", got.1));
                }
                if r.shost.queued() > 1000 {
                    return Some("an unbounded output queue".into());
                }
                None
            });
        }
        s.finish();
    }

    /// 16 MiB is the cap of a tunnelled message (`MAX_TUNNELLED_MESSAGE`): at the cap the message is delivered, one
    /// octet over it is dropped without ever being held, and the memory in use stays near the size of what was sent.
    #[test]
    fn sweep_tunnelled_message_cap_boundary() {
        let mut s = Sweep::new("tunnel/cap", 200 << 20).with_slow(Duration::from_secs(60));
        for (name, total, deliver) in [
            ("at-cap", 16u32 * 1024 * 1024, true),
            ("over-cap", 16 * 1024 * 1024 + 1, false),
            ("far-over", u32::MAX, false),
        ] {
            s.case(name, &[], || {
                let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
                let piece = 60_000usize;
                let sent_total = if total as usize <= 16 * 1024 * 1024 + 1 {
                    total as usize
                } else {
                    20 * 1024 * 1024
                };
                let mut msgs = vec![raw(P::DataFirst {
                    channel_id: 2,
                    total_length: total,
                    data: vec![7; piece],
                })];
                let mut left = sent_total - piece;
                while left > 0 {
                    let n = left.min(piece);
                    msgs.push(raw(P::Data {
                        channel_id: 2,
                        data: vec![7; n],
                    }));
                    left -= n;
                }
                let before = kept(&r, "CLIPRDR");
                let _ = inject(&mut r, &msgs);
                let after = kept(&r, "CLIPRDR");
                let got = after.1 - before.1;
                if deliver && got != total as usize {
                    return Some(format!("a message at the cap was not delivered ({got})"));
                }
                if !deliver && got != 0 {
                    return Some(format!("a message over the cap delivered {got} octets"));
                }
                None
            });
        }
        s.finish();
    }

    #[test]
    fn sweep_tunnelled_dvc_pdu_corruption() {
        let seeds: Vec<Vec<u8>> = vec![
            raw(P::DataFirst {
                channel_id: 2,
                total_length: 100,
                data: vec![1; 40],
            }),
            raw(P::Data {
                channel_id: 2,
                data: vec![2; 60],
            }),
            raw(P::Close { channel_id: 2 }),
            raw(P::CreateResponse {
                channel_id: 3,
                status: 0,
            }),
        ];
        let k = Knobs::from_env().part(15);
        let mut s = Sweep::new("tunnel/corrupt", 64 << 20);
        for (i, seed) in seeds.iter().enumerate() {
            let label = format!("seed{i}");
            corpus(seed, i as u64 + 30, k, &mut |b| {
                s.case(&label, b, || {
                    let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
                    let first = raw(P::DataFirst {
                        channel_id: 2,
                        total_length: 100,
                        data: vec![1; 40],
                    });
                    let _ = inject(&mut r, &[first, b.to_vec()]);
                    let _ = inject(
                        &mut r,
                        &[raw(P::Data {
                            channel_id: 2,
                            data: vec![3; 5],
                        })],
                    );
                    let _ = format!("{:?}", r.shost);
                    (r.shost.queued() > 1000).then(|| "an unbounded output queue".into())
                });
            });
        }
        s.finish();
    }

    /// Tunnelling happens exactly when both sides set `TRANSPORTTYPE_UDP_PREFERRED` (3.1.5.4.1), whatever else the
    /// flags hold.
    #[test]
    fn sweep_tunnelling_flag_grid() {
        let mut s = Sweep::new("tunnel/flags", 64 << 20);
        let flags = [
            None,
            Some(0u32),
            Some(TRANSPORTTYPE_UDP_PREFERRED),
            Some(SOFTSYNC_TCP_TO_UDP),
            Some(BOTH),
            Some(u32::MAX),
            Some(TRANSPORTTYPE_UDP_PREFERRED << 1),
        ];
        for c in flags {
            for sv in flags {
                s.case(&format!("client{c:?}/server{sv:?}"), &[], || {
                    let r = tunnel_rig(c, sv);
                    let want = c.unwrap_or(0) & sv.unwrap_or(0) & TRANSPORTTYPE_UDP_PREFERRED != 0;
                    for n in ["RDPSND", "CLIPRDR", "RDPDR"] {
                        if r.shost.is_tunnelled(n) != want {
                            return Some(format!(
                                "{n}: tunnelled {} but the flags say {want}",
                                r.shost.is_tunnelled(n)
                            ));
                        }
                    }
                    r.shost
                        .is_tunnelled("drdynvc")
                        .then(|| "drdynvc was tunnelled".into())
                });
            }
        }
        s.finish();
    }
}

// ---------------------------------------------------------------------------------------------
// The graphics client rig of tests/egfx_client.rs, copied: progressive context seeding
// ---------------------------------------------------------------------------------------------

mod gfx {
    #![allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]

    use rdpkit::dvc::{CapsRequest, DvcPdu, Sender, fragment};
    use rdpkit::dvc_manager;
    use rdpkit::dvc_manager::{DvcLimits, DvcManager};
    use rdpkit::egfx::{
        self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SMALL_CACHE, CapSet,
        CodecId, Color32, Pdu, PixelFormat, Point16, Rect16, Segment, SegmentedData,
        WireToSurface1,
    };
    use rdpkit::egfx_client::{
        EgfxClient, EgfxConfig, EgfxLimits, Event, OutputRect, PersistentEntry, QueueDepthPolicy,
        WindowMapping,
    };

    const CHANNEL: u32 = 5;

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
        Rect16 {
            left,
            top,
            right,
            bottom,
        }
    }

    fn config() -> EgfxConfig {
        EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap()
    }

    /// The server wrapper of 2.1: one uncompressed single segment holding the PDUs.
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

    struct Rig {
        manager: DvcManager,
        client: EgfxClient,
    }

    /// A negotiated manager with the graphics channel open and the advertisement sent; returns the
    /// advertisement octets the client produced.
    fn rig(cfg: EgfxConfig) -> (Rig, Vec<u8>) {
        let client = EgfxClient::new(cfg);
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(egfx::CHANNEL_NAME, client.handler())
            .unwrap();
        let caps = DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap();
        manager.handle(&caps).unwrap();
        let create = DvcPdu::CreateRequest {
            channel_id: CHANNEL,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        }
        .encode()
        .unwrap();
        let rsp = manager.handle(&create).unwrap();
        assert_eq!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse {
                channel_id: CHANNEL,
                status: 0
            }
        );
        let out = client.take_outgoing();
        assert_eq!(out.len(), 1, "one advertisement");
        let sent = manager.send(CHANNEL, &out[0]).unwrap();
        let DvcPdu::Data { data, .. } = DvcPdu::decode(&sent[0], Sender::Client).unwrap() else {
            panic!("data PDU")
        };
        (Rig { manager, client }, data)
    }

    impl Rig {
        /// Deliver one channel message from the server; returns the graphics PDUs the client sent back.
        fn serve(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
            let mut replies = Vec::new();
            for pdu in fragment(CHANNEL, message, 1600).unwrap() {
                for r in self.manager.handle(&pdu.encode().unwrap()).unwrap() {
                    let DvcPdu::Data { data, .. } = DvcPdu::decode(&r, Sender::Client).unwrap()
                    else {
                        panic!("reply is not a data PDU")
                    };
                    replies.push(data);
                }
            }
            replies
        }

        fn serve_pdus(&mut self, pdus: &[Pdu]) -> Vec<Vec<u8>> {
            self.serve(&wrap(pdus))
        }

        fn confirm(&mut self, set: CapSet) {
            let r = self.serve_pdus(&[Pdu::CapsConfirm { caps_set: set }]);
            assert_eq!(r.len(), 0);
        }
    }

    /// A rig with the confirmation accepted and a 64 x 64 output.
    fn ready(cfg: EgfxConfig) -> Rig {
        let (mut r, _) = rig(cfg);
        r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
        assert!(!r.client.is_failed());
        r.serve_pdus(&[Pdu::ResetGraphics {
            width: 64,
            height: 64,
            monitors: vec![],
        }]);
        let _ = r.client.take_events();
        r
    }

    fn create(id: u16, w: u16, h: u16) -> Pdu {
        Pdu::CreateSurface {
            surface_id: id,
            width: w,
            height: h,
            pixel_format: PixelFormat::Xrgb8888,
        }
    }

    /// DERIVED from 2.2.2.13: header (cmd 0x000D, flags 0, length 20), `queueDepth`, `frameId`,
    /// `totalFramesDecoded`, all little-endian (2.2).
    fn ack_bytes(queue_depth: u32, frame_id: u32, total: u32) -> Vec<u8> {
        let mut v = vec![0x0D, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00];
        v.extend_from_slice(&queue_depth.to_le_bytes());
        v.extend_from_slice(&frame_id.to_le_bytes());
        v.extend_from_slice(&total.to_le_bytes());
        v
    }

    fn pixel(r: &Rig, id: u16, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_surface(id, |s| {
                let i = (y * usize::from(s.width) + x) * 4;
                s.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    fn out_pixel(r: &Rig, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_output(|o| {
                let i = (y * o.width as usize + x) * 4;
                o.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    // ---- negotiation ----
    fn pblock(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_le_bytes().to_vec();
        v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    fn pframe_begin() -> Vec<u8> {
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend_from_slice(&1u16.to_le_bytes());
        pblock(0xCCC1, &b)
    }

    fn pframe_end() -> Vec<u8> {
        pblock(0xCCC2, &[])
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
        pblock(0xCCC6, &b)
    }

    /// An upgrade tile: zero SRL data and 24 octets of raw bits (3 bits for each of 64 LL elements) per component.
    fn ptile_upgrade(x: u16, y: u16, quality: u8) -> Vec<u8> {
        let srl = [0u8; 64];
        let raw = [0xB6u8, 0xDB, 0x6D].repeat(8);
        let mut b = ptile_head(x, y);
        b.push(quality);
        for _ in 0..3 {
            b.extend_from_slice(&plen(&srl));
            b.extend_from_slice(&plen(&raw));
        }
        for _ in 0..3 {
            b.extend_from_slice(&srl);
            b.extend_from_slice(&raw);
        }
        pblock(0xCCC7, &b)
    }

    /// A region with one quantisation table, progressive tables for bit position 3 and 0, and `tiles`.
    fn pregion(rects: &[[u16; 4]], tiles: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0x40];
        b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
        b.extend_from_slice(&[1, 2, 0]);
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
        pblock(0xCCC4, &b)
    }

    /// A stream with one frame holding `regions`.
    fn pstream(regions: &[Vec<u8>]) -> Vec<u8> {
        let mut s = pframe_begin();
        for r in regions {
            s.extend_from_slice(r);
        }
        s.extend(pframe_end());
        s
    }

    fn wire2(surface: u16, ctx: u32, stream: Vec<u8>) -> Pdu {
        Pdu::WireToSurface2 {
            surface_id: surface,
            codec_context_id: ctx,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: stream,
        }
    }

    fn blue_fill(surface: u16, w: u16, h: u16) -> Pdu {
        Pdu::SolidFill {
            surface_id: surface,
            fill_pixel: Color32 {
                b: 0xFF,
                g: 0,
                r: 0,
                xa: 0xFF,
            },
            rects: vec![rect(0, 0, w, h)],
        }
    }
    const GREY: [u8; 4] = [0x80, 0x80, 0x80, 0xFF];
    const BLUE: [u8; 4] = [0xFF, 0, 0, 0xFF];

    use super::{Duration, Knobs, Sweep, corpus, env_num};
    use rdpkit::dvc::DvcPdu as P;

    /// A stream that fills the tile grid `cols` x `rows` with first-pass tiles of zero coefficients.
    fn grid_stream(cols: u16, rows: u16) -> Vec<u8> {
        let tiles: Vec<Vec<u8>> = (0..rows)
            .flat_map(|y| (0..cols).map(move |x| ptile_first(x, y, 0)))
            .collect();
        pstream(&[pregion(&[[0, 0, cols * 64, rows * 64]], &tiles)])
    }

    fn empty_stream() -> Vec<u8> {
        pstream(&[])
    }

    fn counted(r: &Rig) -> usize {
        r.client.with_surface(1, |_| ()).map_or(0, |()| 1)
    }

    /// Codec contexts come and go on many surfaces: what the driver keeps for the state of deleted contexts must be
    /// bounded like the contexts are (`max_codec_contexts` times `max_progressive_tiles` tiles of 61 KiB), not by the
    /// number of surfaces.
    #[test]
    fn sweep_progressive_context_state_stays_bounded_over_many_surfaces() {
        let mut s = Sweep::new("progressive/prior", 256 << 20).with_slow(Duration::from_secs(20));
        // 48 is enough: tile state kept per surface would be about 46 MiB against the 38 MiB allowed below. 80 took over
        // 20 s in a debug build on a CI runner.
        for surfaces in [4u16, 24, 48] {
            let label = format!("surfaces{surfaces}");
            s.case(&label, &[], || {
            let limits = EgfxLimits {
                max_codec_contexts: 2,
                max_progressive_tiles: 16,
                ..EgfxLimits::default()
            };
            let mut r = ready(config().with_limits(limits));
            let stream = grid_stream(4, 4);
            for id in 1..=surfaces {
                r.serve_pdus(&[create(id, 256, 256)]);
            }
            for round in 0..2u32 {
                for id in 1..=surfaces {
                    let ctx = round * 1000 + u32::from(id);
                    r.serve_pdus(&[wire2(id, ctx, stream.clone())]);
                    r.serve_pdus(&[Pdu::DeleteEncodingContext { surface_id: id, codec_context_id: ctx }]);
                }
            }
            let _ = r.client.take_events();
            // The tile state kept for deleted contexts: bounded by the live-context limit, not by the surfaces.
            // 16 tiles of 61 KiB make a MiB; the bound allows several times what two contexts can hold, far below
            // `surfaces` MiB.
            let kept = alloc_counter::peak();
            let allowed = (8 << 20) + usize::from(surfaces) * (640 << 10);
            (kept > allowed).then(|| format!("{} KiB peak after {surfaces} surfaces' contexts were deleted (allowed {} KiB)", kept >> 10, allowed >> 10))
        });
        }
        s.finish();
    }

    /// A new context made from a surface with a full tile set costs a copy of that state: a storm of create and
    /// delete must not turn a few hundred octets of input into a copy of the whole tile set each time.
    #[test]
    fn sweep_progressive_create_delete_storm_costs_follow_the_input() {
        let mut s = Sweep::new("progressive/storm", 512 << 20).with_slow(Duration::from_secs(8));
        s.case("full-surface", &[], || {
            let mut r = ready(config());
            // 32 x 16 tiles: the default limit of 512 tile contexts, filled.
            r.serve_pdus(&[create(1, 2048, 1024)]);
            r.serve_pdus(&[wire2(1, 1, grid_stream(32, 16))]);
            r.serve_pdus(&[Pdu::DeleteEncodingContext {
                surface_id: 1,
                codec_context_id: 1,
            }]);
            let _ = r.client.take_events();
            let start = std::time::Instant::now();
            let mut sent = 0usize;
            for i in 0..400u32 {
                let m = wire2(1, 2 + i, empty_stream());
                let d = Pdu::DeleteEncodingContext {
                    surface_id: 1,
                    codec_context_id: 2 + i,
                };
                sent += m.encode().expect("pdu").len() + d.encode().expect("pdu").len();
                r.serve_pdus(&[m]);
                r.serve_pdus(&[d]);
            }
            let took = start.elapsed();
            println!("[progressive/storm] 400 create/delete rounds, {sent} octets, {took:?}");
            // 400 rounds of about 80 octets: well under a second of work if the cost follows the input.
            (took > Duration::from_secs(2) && took > super::load::allowed(Duration::from_secs(2)))
                .then(|| {
                    format!(
                        "{took:?} for {sent} octets of create/delete (a copy of 512 tiles each)"
                    )
                })
        });
        s.finish();
    }

    /// Delete / create storms with hostile ids and orders: never a panic, the surface set and the contexts stay within
    /// their limits.
    #[test]
    fn sweep_progressive_delete_create_storms() {
        let mut s = Sweep::new("progressive/ops", 256 << 20).with_slow(Duration::from_secs(20));
        for seed in 0..env_num("RDPKIT_R7_SEEDS", 600).min(60) {
            s.case(&format!("seed{seed}"), &[], || {
                let mut rng = super::Rng::new(seed as u64 * 17 + 1);
                let limits = EgfxLimits {
                    max_codec_contexts: 3,
                    max_progressive_tiles: 8,
                    max_surfaces: 6,
                    ..EgfxLimits::default()
                };
                let mut r = ready(config().with_limits(limits));
                let stream = grid_stream(3, 3);
                for step in 0..120 {
                    let id = (1 + rng.below(8)) as u16;
                    let ctx =
                        [0u32, 1, 2, 3, u32::MAX, 0x8000_0000, rng.below(5) as u32][rng.below(7)];
                    let pdu = match rng.below(6) {
                        0 => create(
                            id,
                            64 * (1 + rng.below(4)) as u16,
                            64 * (1 + rng.below(4)) as u16,
                        ),
                        1 => Pdu::DeleteSurface { surface_id: id },
                        2 | 3 => wire2(id, ctx, stream.clone()),
                        4 => Pdu::DeleteEncodingContext {
                            surface_id: id,
                            codec_context_id: ctx,
                        },
                        _ => wire2(id, ctx, empty_stream()),
                    };
                    r.serve_pdus(&[pdu]);
                    let _ = r.client.take_events();
                    if r.client.is_failed() {
                        return Some(format!("step {step}: the driver failed on a legal command"));
                    }
                }
                None
            });
        }
        s.finish();
    }

    #[test]
    fn sweep_progressive_seeded_context_corruption() {
        let first = grid_stream(2, 2);
        let upgrade = pstream(&[pregion(
            &[[0, 0, 128, 128]],
            &[ptile_upgrade(0, 0, 1), ptile_upgrade(1, 1, 1)],
        )]);
        let k = Knobs::from_env().part(10);
        let mut s = Sweep::new("progressive/corrupt", 128 << 20);
        for (i, seed) in [first.clone(), upgrade.clone()].iter().enumerate() {
            let label = format!("seed{i}");
            corpus(seed, i as u64 + 70, k, &mut |b| {
                s.case(&label, b, || {
                    let mut r = ready(config());
                    r.serve_pdus(&[create(1, 128, 128)]);
                    r.serve_pdus(&[wire2(1, 1, first.clone())]);
                    r.serve_pdus(&[Pdu::DeleteEncodingContext {
                        surface_id: 1,
                        codec_context_id: 1,
                    }]);
                    r.serve_pdus(&[wire2(1, 2, b.to_vec())]);
                    r.serve_pdus(&[wire2(1, 2, upgrade.clone())]);
                    let _ = r.client.take_events();
                    r.client
                        .is_failed()
                        .then(|| "the driver failed on a bad stream".to_string())
                });
            });
        }
        s.finish();
    }
}
