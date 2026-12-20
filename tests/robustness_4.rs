//! Robustness sweep, part 4: the modules added after `tests/robustness_3.rs`.
//!
//! The same method as part 2: replay a valid transcript and corrupt ONE message of it at a time, so
//! every state the transcript reaches is hit by hostile bytes. For each message the corpus is every
//! truncation (strided above `RDPKIT_R4_PREFIX` octets), single-bit flips (all, or `RDPKIT_R4_FLIPS`
//! evenly spaced), forged length fields (`u16`/`u32`, both byte orders, 0/1/max/max-1) at up to
//! `RDPKIT_R4_FORGE` positions, trailing junk, and `RDPKIT_R4_NOISE` xorshift cases. A case fails when
//! it panics, takes a second or more, holds more than the sweep's memory bound at once (the counting
//! allocator of `testsupport/alloc_counter`), or breaks a limit the module documents (checked inside
//! the case). A watchdog aborts the process, naming the case, on a 30 s hang or a 1 GiB request.
//! See `docs/notes/robustness-4.md` for the modules, the knobs and the bounds.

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

use rdpkit::dvc::{DvcPdu, SoftSyncChannelList};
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
/// `RDPKIT_R4_SCALE` (default 1); each can also be set alone.
#[derive(Clone, Copy)]
struct Knobs {
    prefix: usize,
    flips: usize,
    forge: usize,
    noise: usize,
}

impl Knobs {
    fn from_env() -> Self {
        let s = env_num("RDPKIT_R4_SCALE", 1);
        Self {
            prefix: env_num("RDPKIT_R4_PREFIX", 500) * s,
            flips: env_num("RDPKIT_R4_FLIPS", 400) * s,
            forge: env_num("RDPKIT_R4_FORGE", 24) * s,
            noise: env_num("RDPKIT_R4_NOISE", 100) * s,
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
                            "ROBUSTNESS-4 ABORT: {} {} on input {}",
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
            "robustness-4 findings in {}:\n{bad}",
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
// licensing_server
// ---------------------------------------------------------------------------------------------

use rdpkit::credssp::crypto::{Rc4, md5};
use rdpkit::info::{
    BB_DATA_BLOB, BB_ENCRYPTED_DATA_BLOB, BB_RANDOM_BLOB, ClientHardwareId, ClientLicenseInfo,
    ClientNewLicenseRequest, ClientPlatformChallengeResponse, LicenseBlob, LicenseMessage,
    LicensePdu, NewLicenseInfo, PREAMBLE_VERSION_3_0, PlatformChallengeResponseData, ProductInfo,
};
use rdpkit::licensing_server::{
    IssueError, IssueRequest, KEY_EXCHANGE_ALG_RSA, LicenseStatus, LicenseStore, LicensingConfig,
    LicensingKeys, LicensingServer,
};
use rdpkit::security::{RsaPrivateKey, RsaPublicKey, sha1};

const KEY_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
const KEY_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";

fn server_key() -> RsaPrivateKey {
    RsaPrivateKey::new(&hx(KEY_MODULUS), &hx(KEY_D)).expect("key")
}

fn lic_product() -> ProductInfo {
    ProductInfo {
        version: 0x0006_0000,
        company_name: utf16z("Microsoft Corporation"),
        product_id: utf16z("A02"),
    }
}

const LIC_CHALLENGE: (usize, usize, usize) = (13, 5, 10);

fn lic_config() -> LicensingConfig {
    let mut c = LicensingConfig::new(
        arr32(pattern(11, 7, 32)),
        lic_product(),
        pattern(LIC_CHALLENGE.0, LIC_CHALLENGE.1, LIC_CHALLENGE.2),
        server_key(),
    );
    c.server_certificate = pattern(3, 1, 120);
    c.scopes = vec![b"microsoft.com".to_vec(), b"lab".to_vec()];
    c
}

struct LicStore {
    status: LicenseStatus,
    fail: Option<IssueError>,
    calls: usize,
}

fn lic_grant(tag: u8) -> NewLicenseInfo {
    NewLicenseInfo {
        version: 0x0006_0000,
        scope: b"microsoft.com\0".to_vec(),
        company_name: lic_product().company_name,
        product_id: lic_product().product_id,
        license_info: vec![tag; 700],
    }
}

impl LicenseStore for LicStore {
    fn check(
        &mut self,
        _license: &[u8],
        _hardware_id: &ClientHardwareId,
        _product_info: &ProductInfo,
    ) -> LicenseStatus {
        self.calls += 1;
        self.status
    }
    fn issue(&mut self, _request: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
        self.calls += 1;
        self.fail.map_or_else(|| Ok(lic_grant(0xA1)), Err)
    }
    fn upgrade(
        &mut self,
        _old: &[u8],
        _request: &IssueRequest<'_>,
    ) -> Result<NewLicenseInfo, IssueError> {
        self.calls += 1;
        self.fail.map_or_else(|| Ok(lic_grant(0xB2)), Err)
    }
    fn cache(&mut self, _license: &[u8]) {
        self.calls += 1;
    }
}

fn salted(s: &[u8], label: &[u8], first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut inner = label.to_vec();
    inner.extend_from_slice(s);
    inner.extend_from_slice(first);
    inner.extend_from_slice(second);
    let mut outer = s.to_vec();
    outer.extend_from_slice(&sha1(&inner));
    md5(&outer).to_vec()
}

struct LicClient {
    mac_salt: Vec<u8>,
    enc: Vec<u8>,
    premaster: Vec<u8>,
    client_random: [u8; 32],
    hwid: ClientHardwareId,
}

impl LicClient {
    fn new(server_random: &[u8; 32]) -> Self {
        let premaster = pattern(5, 1, 48);
        let client_random = arr32(pattern(17, 9, 32));
        let mut master = Vec::new();
        for l in [&b"A"[..], b"BB", b"CCC"] {
            master.extend(salted(&premaster, l, &client_random, server_random));
        }
        let mut blob = Vec::new();
        for l in [&b"A"[..], b"BB", b"CCC"] {
            blob.extend(salted(&master, l, server_random, &client_random));
        }
        let mut fin = blob[16..32].to_vec();
        fin.extend_from_slice(&client_random);
        fin.extend_from_slice(server_random);
        Self {
            mac_salt: blob[..16].to_vec(),
            enc: md5(&fin).to_vec(),
            premaster,
            client_random,
            hwid: ClientHardwareId {
                platform_id: 0x0401_0000,
                data: [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444],
            },
        }
    }

    fn mac(&self, data: &[u8]) -> [u8; 16] {
        let mut inner = self.mac_salt.clone();
        inner.extend_from_slice(&[0x36; 40]);
        inner.extend_from_slice(&(data.len() as u32).to_le_bytes());
        inner.extend_from_slice(data);
        let mut outer = self.mac_salt.clone();
        outer.extend_from_slice(&[0x5C; 48]);
        outer.extend_from_slice(&sha1(&inner));
        md5(&outer)
    }

    fn rc4(&self, data: &[u8]) -> Vec<u8> {
        Rc4::new(&self.enc).apply(data)
    }

    fn encrypted_premaster(&self, padded: bool) -> LicenseBlob {
        let public = RsaPublicKey::new(&hx(KEY_MODULUS), 0x0001_0001).expect("public key");
        let mut c = public.public_op(&self.premaster).expect("encrypt");
        if padded {
            c.extend_from_slice(&[0; 8]);
        }
        LicenseBlob {
            blob_type: BB_RANDOM_BLOB,
            data: c,
        }
    }

    fn wire(msg: LicenseMessage) -> Vec<u8> {
        LicensePdu::from_message(&msg, PREAMBLE_VERSION_3_0)
            .expect("pdu")
            .encode()
            .expect("encode")
    }

    fn new_license_request(&self) -> Vec<u8> {
        Self::wire(LicenseMessage::NewLicenseRequest(ClientNewLicenseRequest {
            preferred_key_exchange_alg: KEY_EXCHANGE_ALG_RSA,
            platform_id: 0x0401_0000,
            client_random: self.client_random,
            encrypted_premaster_secret: self.encrypted_premaster(false),
            client_user_name: LicenseBlob {
                blob_type: 0x000F,
                data: b"Administrator\0".to_vec(),
            },
            client_machine_name: LicenseBlob {
                blob_type: 0x0010,
                data: b"RODENT\0".to_vec(),
            },
        }))
    }

    fn license_info(&self, license: &[u8]) -> Vec<u8> {
        let hwid = self.hwid.encode();
        Self::wire(LicenseMessage::LicenseInfo(ClientLicenseInfo {
            preferred_key_exchange_alg: KEY_EXCHANGE_ALG_RSA,
            platform_id: 0x0401_0000,
            client_random: self.client_random,
            encrypted_premaster_secret: self.encrypted_premaster(true),
            license_info: LicenseBlob {
                blob_type: BB_DATA_BLOB,
                data: license.to_vec(),
            },
            encrypted_hwid: LicenseBlob {
                blob_type: BB_DATA_BLOB,
                data: self.rc4(&hwid),
            },
            mac_data: self.mac(&hwid),
        }))
    }

    fn challenge_response(&self, challenge: &[u8]) -> Vec<u8> {
        let data = PlatformChallengeResponseData {
            version: 0x0100,
            client_type: 0xFF00,
            license_detail_level: 3,
            challenge: challenge.to_vec(),
        }
        .encode()
        .expect("response data");
        let hwid = self.hwid.encode();
        let mut covered = data.clone();
        covered.extend_from_slice(&hwid);
        Self::wire(LicenseMessage::PlatformChallengeResponse(
            ClientPlatformChallengeResponse {
                encrypted_response: LicenseBlob {
                    blob_type: BB_ENCRYPTED_DATA_BLOB,
                    data: self.rc4(&data),
                },
                encrypted_hwid: LicenseBlob {
                    blob_type: BB_ENCRYPTED_DATA_BLOB,
                    data: self.rc4(&hwid),
                },
                mac_data: self.mac(&covered),
            },
        ))
    }
}

/// One licensing exchange: the client's messages go through the hook and `LicensePdu::decode` (a
/// message that does not decode never reaches the state machine, as in `ServerSession`).
fn licensing_run(
    hook: &mut Hook<'_>,
    status: LicenseStatus,
    first_is_info: bool,
    personal: bool,
    fail: Option<IssueError>,
) -> Option<String> {
    let mut cfg = lic_config();
    cfg.personal = personal;
    let mut server = LicensingServer::new(
        cfg,
        LicStore {
            status,
            fail,
            calls: 0,
        },
    )
    .expect("server");
    let request = server.start().expect("start");
    request.encode().expect("request encodes");
    let client = LicClient::new(&arr32(pattern(11, 7, 32)));
    let first = if first_is_info {
        client.license_info(b"old licence")
    } else {
        client.new_license_request()
    };
    let challenge = pattern(LIC_CHALLENGE.0, LIC_CHALLENGE.1, LIC_CHALLENGE.2);
    let second = client.challenge_response(&challenge);
    for wire in [first, second] {
        let m = hook.msg(&wire);
        let Ok((pdu, _rest)) = LicensePdu::decode(&m) else {
            continue;
        };
        if let Ok(out) = server.handle(&pdu) {
            if out.len() > 4 {
                return Some(format!("{} PDUs from one message", out.len()));
            }
            for p in &out {
                if p.encode().is_err() {
                    return Some("an unencodable PDU".into());
                }
            }
        }
    }
    let _ = (server.state(), server.outcome());
    let _ = format!("{server:?}");
    None
}

#[test]
fn sweep_licensing_server() {
    // The new-licence flow, the upgrade flow for both statuses, the personal server, and the
    // refusal paths (Cases 2 and 3 of 3.2.5.5).
    for (label, status, info, personal, fail) in [
        ("new", LicenseStatus::Current, false, false, None),
        ("current", LicenseStatus::Current, true, false, None),
        ("renewable", LicenseStatus::Renewable, true, false, None),
        (
            "unusable-refused",
            LicenseStatus::Unusable,
            true,
            false,
            Some(IssueError::Refused),
        ),
        (
            "new-unreachable",
            LicenseStatus::Current,
            false,
            false,
            Some(IssueError::ServerUnreachable),
        ),
        ("personal", LicenseStatus::Current, true, true, None),
    ] {
        let name: &'static str = Box::leak(format!("licensing_server/{label}").into_boxed_str());
        scenario_sweep(name, 8 << 20, 100, None, |h| {
            licensing_run(h, status, info, personal, fail)
        });
    }
}

#[test]
fn sweep_licensing_keys_hostile_lengths() {
    let keys = LicensingKeys::derive(
        &[0x5a; 48],
        &arr32(pattern(17, 9, 32)),
        &arr32(pattern(11, 7, 32)),
    );
    let mut s = Sweep::new("licensing_keys", 16 << 20);
    for len in [
        0usize,
        1,
        15,
        16,
        17,
        63,
        64,
        65,
        1000,
        65_535,
        65_536,
        1 << 20,
    ] {
        let data = pattern(7, 3, len);
        s.case(&format!("len {len}"), &data, || {
            let enc = keys.encrypt(&data);
            let dec = keys.decrypt(&enc);
            let mac = keys.mac(&data);
            let mut bad = mac;
            bad[0] ^= 1;
            if enc.len() != data.len() {
                return Some(format!(
                    "encrypt changed the length {} -> {}",
                    data.len(),
                    enc.len()
                ));
            }
            if dec != data {
                return Some("decrypt(encrypt(x)) != x".into());
            }
            if !keys.verify(&data, &mac) || keys.verify(&data, &bad) {
                return Some("verify disagrees with mac".into());
            }
            None
        });
    }
    // Every byte value as premaster and randoms: the derivation is total.
    for b in 0..=255u8 {
        let input = [b; 8];
        s.case("derive", &input, || {
            let k = LicensingKeys::derive(&[b; 48], &[b ^ 0x55; 32], &[b.wrapping_add(1); 32]);
            let _ = k.mac(&[b]);
            let _ = format!("{k:?}");
            None
        });
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// dvc_server: DvcServerManager with the client DvcManager as the peer
// ---------------------------------------------------------------------------------------------

use rdpkit::dvc::{TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR};
use rdpkit::dvc_manager::Route;
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

/// The client's handler: echoes every message back.
struct EchoClient;

impl DvcHandler for EchoClient {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        vec![data.to_vec()]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

#[derive(Default)]
struct ProbeCounts {
    messages: usize,
    octets: usize,
    opened: usize,
    closed: usize,
}

/// The server's handler: counts, answers short messages, closes itself after `close_after` messages.
struct Probe {
    counts: Rc<RefCell<ProbeCounts>>,
    close_after: usize,
    initial: Vec<Vec<u8>>,
    seen: usize,
}

impl DvcServerHandler for Probe {
    fn open(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.counts.borrow_mut().opened += 1;
        std::mem::take(&mut self.initial)
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut c = self.counts.borrow_mut();
        c.messages += 1;
        c.octets += data.len();
        self.seen += 1;
        if data.len() <= 100 && self.seen <= 2 {
            vec![data.to_vec()]
        } else {
            Vec::new()
        }
    }
    fn close(&mut self, _channel_id: u32) {
        self.counts.borrow_mut().closed += 1;
    }
    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.counts.borrow().messages >= self.close_after
    }
}

const DVC_MAX_MESSAGE: usize = 1 << 16;
const DVC_MAX_CHANNELS: usize = 6;

/// Deliver client PDUs to the server through the hook, feeding what the server answers to the client
/// until the exchange is quiet (at most 40 rounds; more is itself a finding).
fn dvc_exchange(
    hook: &mut Hook<'_>,
    server: &mut DvcServerManager,
    client: &mut DvcManager,
    mut to_client: Vec<rdpkit::dvc_manager::Outbound>,
    sent: &mut usize,
) -> Option<String> {
    for _ in 0..40 {
        let mut to_server = Vec::new();
        for o in to_client.drain(..) {
            *sent += o.pdu.len();
            if let Ok(v) = client.handle_routed(o.route, &o.pdu) {
                to_server.extend(v);
            }
        }
        if to_server.is_empty() {
            return None;
        }
        for o in to_server {
            let m = hook.msg(&o.pdu);
            if let Ok(v) = server.handle_routed(o.route, &m) {
                to_client.extend(v);
            }
        }
        if *sent > 64 << 20 {
            return Some(format!("{sent} octets exchanged"));
        }
    }
    if to_client.is_empty() {
        None
    } else {
        Some("the exchange does not go quiet".into())
    }
}

fn outbound_static(v: Vec<Vec<u8>>) -> Vec<rdpkit::dvc_manager::Outbound> {
    v.into_iter()
        .map(|pdu| rdpkit::dvc_manager::Outbound {
            route: Route::Static,
            pdu,
        })
        .collect()
}

fn dvc_server_run(hook: &mut Hook<'_>, compress: bool) -> Option<String> {
    let counts = Rc::new(RefCell::new(ProbeCounts::default()));
    let mut server = DvcServerManager::new(DvcServerLimits {
        max_message: DVC_MAX_MESSAGE,
        max_channels: DVC_MAX_CHANNELS,
        compress,
        ..DvcServerLimits::default()
    });
    let mut client = DvcManager::new(DvcLimits {
        max_message: DVC_MAX_MESSAGE,
        compress,
        ..DvcLimits::default()
    });
    client
        .register(b"echo", Box::new(EchoClient))
        .expect("register");
    let mut sent = 0usize;
    let mut ids = Vec::new();
    let caps = server.start().expect("start");
    // Three channels asked for before the capabilities response: two the client has, one it has not.
    let mut first = Vec::new();
    for (name, close_after) in [(&b"echo"[..], usize::MAX), (b"echo", 3), (b"absent", 1)] {
        let (id, out) = server
            .create_channel(
                name,
                1,
                Box::new(Probe {
                    counts: Rc::clone(&counts),
                    close_after,
                    initial: vec![b"hello".to_vec()],
                    seen: 0,
                }),
            )
            .expect("create");
        ids.push(id);
        first.extend(out);
    }
    let mut out = outbound_static(vec![caps]);
    out.extend(outbound_static(first));
    if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
        return Some(v);
    }
    // Messages down: short, one that fragments, one over the cap (the server refuses to send it).
    for len in [7usize, 3000, 20_000] {
        let msg = pattern(3, 1, len);
        for &id in &ids {
            if let Ok(pdus) = server.send(id, &msg) {
                let out = outbound_static(pdus);
                if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
                    return Some(v);
                }
            }
        }
    }
    // Soft-sync: one tunnel type ready on both ends, the first channel moved to it.
    let _ = server.tunnel_ready(TUNNELTYPE_UDPFECR);
    let _ = client.tunnel_ready(TUNNELTYPE_UDPFECR);
    let _ = server.tunnel_ready(TUNNELTYPE_UDPFECL);
    if let Ok(req) = server.soft_sync_request(vec![SoftSyncChannelList {
        tunnel_type: TUNNELTYPE_UDPFECR,
        dvc_ids: vec![ids[0]],
    }]) {
        let out = outbound_static(vec![req]);
        if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
            return Some(v);
        }
        if let Ok(out) = server.send_routed(ids[0], &pattern(5, 2, 4000)) {
            if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
                return Some(v);
            }
        }
    }
    // Polling, then closing from the server.
    if let Ok(out) = server.poll() {
        if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
            return Some(v);
        }
    }
    if let Ok(pdu) = server.close(ids[1]) {
        let out = outbound_static(vec![pdu]);
        if let Some(v) = dvc_exchange(hook, &mut server, &mut client, out, &mut sent) {
            return Some(v);
        }
    }
    let _ = server.capabilities_timeout();
    if hook.is_pristine() {
        assert!(!server.is_dead(), "the pristine exchange ended the manager");
        assert!(counts.borrow().messages >= 3, "the echoes came back");
    }
    let open = server.channel_ids().len();
    if open > DVC_MAX_CHANNELS {
        return Some(format!("{open} channels, limit {DVC_MAX_CHANNELS}"));
    }
    if counts.borrow().octets > 64 * DVC_MAX_MESSAGE {
        return Some(format!(
            "{} octets of messages delivered",
            counts.borrow().octets
        ));
    }
    let _ = format!("{server:?}");
    None
}

#[test]
fn sweep_dvc_server_static_and_tunnel() {
    scenario_sweep("dvc_server", 16 << 20, 60, None, |h| {
        dvc_server_run(h, false)
    });
}

#[test]
fn sweep_dvc_server_compressed() {
    scenario_sweep("dvc_server/compressed", 16 << 20, 40, None, |h| {
        dvc_server_run(h, true)
    });
}

/// Storms against a started server manager with channels open: forged and repeated PDUs of every kind.
#[test]
fn sweep_dvc_server_storms() {
    let mut s = Sweep::new("dvc_server/storms", 32 << 20);
    let mk = || {
        let counts = Rc::new(RefCell::new(ProbeCounts::default()));
        let mut server = DvcServerManager::new(DvcServerLimits {
            max_message: DVC_MAX_MESSAGE,
            max_channels: DVC_MAX_CHANNELS,
            ..DvcServerLimits::default()
        });
        let mut client = DvcManager::new(DvcLimits::default());
        client
            .register(b"echo", Box::new(EchoClient))
            .expect("register");
        let caps = server.start().expect("start");
        let mut to_client = vec![caps];
        let mut ids = Vec::new();
        for _ in 0..3 {
            let (id, out) = server
                .create_channel(
                    b"echo",
                    0,
                    Box::new(Probe {
                        counts: Rc::clone(&counts),
                        close_after: usize::MAX,
                        initial: Vec::new(),
                        seen: 0,
                    }),
                )
                .expect("create");
            ids.push(id);
            to_client.extend(out);
        }
        for _ in 0..6 {
            let mut back = Vec::new();
            for m in to_client.drain(..) {
                back.extend(client.handle(&m).expect("client"));
            }
            for m in back {
                to_client.extend(server.handle(&m).expect("server"));
            }
        }
        (server, client, ids, counts)
    };
    // Soft-sync storm: repeated, forged and oversize responses and requests. Each response beyond the
    // first, or naming a tunnel nobody asked for, may end the manager; none may panic or grow it.
    s.case("soft-sync responses", b"", || {
        let (mut server, _c, ids, _k) = mk();
        server.tunnel_ready(TUNNELTYPE_UDPFECR).expect("tunnel");
        let _ = server.soft_sync_request(vec![SoftSyncChannelList {
            tunnel_type: TUNNELTYPE_UDPFECR,
            dvc_ids: vec![ids[0]],
        }]);
        for n in [0usize, 1, 2, 100, 5000, 30_000] {
            let rsp = DvcPdu::SoftSyncResponse {
                tunnels: (0..n).map(|i| i as u32).collect(),
            };
            if let Ok(b) = rsp.encode() {
                let _ = server.handle(&b);
            }
        }
        for _ in 0..2000 {
            let _ = server.soft_sync_request(Vec::new());
            let _ = server.tunnel_ready(TUNNELTYPE_UDPFECR);
            let _ = server.handle(&[0x70, 0x00]);
        }
        None
    });
    // Data storm: forged channel ids, Data First claims of 4 GiB, a thousand tiny Data PDUs.
    s.case("data forgeries", b"", || {
        let (mut server, _c, ids, counts) = mk();
        let id = ids[0];
        for claim in [0u32, 1, 65_535, 65_536, 1 << 24, u32::MAX] {
            let p = DvcPdu::DataFirst {
                channel_id: id,
                total_length: claim,
                data: vec![1; 10],
            };
            if let Ok(b) = p.encode() {
                let _ = server.handle(&b);
            }
        }
        let (mut server, _c, ids, _k) = mk();
        for i in 0..1000u32 {
            let p = DvcPdu::Data {
                channel_id: ids[(i % 3) as usize],
                data: vec![i as u8; 8],
            };
            let b = p.encode().expect("data");
            let _ = server.handle(&b);
        }
        if counts.borrow().octets > 64 * DVC_MAX_MESSAGE {
            return Some("storm delivered too much".into());
        }
        None
    });
    // A message of the cap's size and one octet over, in pieces.
    s.case("cap edges", b"", || {
        for total in [DVC_MAX_MESSAGE - 1, DVC_MAX_MESSAGE, DVC_MAX_MESSAGE + 1] {
            let (mut server, _c, ids, counts) = mk();
            let id = ids[0];
            let mut sent = 0usize;
            let first = DvcPdu::DataFirst {
                channel_id: id,
                total_length: total as u32,
                data: vec![9; 1000],
            };
            sent += 1000;
            let mut dead = server.handle(&first.encode().expect("first")).is_err();
            while sent < total && !dead {
                let n = 1500.min(total - sent);
                let d = DvcPdu::Data {
                    channel_id: id,
                    data: vec![9; n],
                };
                sent += n;
                dead = server.handle(&d.encode().expect("data")).is_err();
            }
            let got = counts.borrow().octets;
            if total <= DVC_MAX_MESSAGE && got != total {
                return Some(format!("{total} octets sent, {got} delivered"));
            }
            if total > DVC_MAX_MESSAGE && got != 0 {
                return Some(format!("{total} over the cap, {got} delivered"));
            }
        }
        None
    });
    // Channel cap: asking for more than allowed is refused, never grows past the limit.
    s.case("channel cap", b"", || {
        let (mut server, _c, _ids, counts) = mk();
        let mut made = 0;
        for _ in 0..200 {
            if server
                .create_channel(
                    b"echo",
                    0,
                    Box::new(Probe {
                        counts: Rc::clone(&counts),
                        close_after: usize::MAX,
                        initial: Vec::new(),
                        seen: 0,
                    }),
                )
                .is_ok()
            {
                made += 1;
            }
        }
        if server.channel_ids().len() > DVC_MAX_CHANNELS {
            return Some(format!(
                "{} channels, limit {DVC_MAX_CHANNELS}",
                server.channel_ids().len()
            ));
        }
        let _ = made;
        None
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// egfx_server: client PDUs corrupted, ack storms, frame caps, hostile builder parameters
// ---------------------------------------------------------------------------------------------

use rdpkit::egfx::{
    CAPS_FLAG_SMALL_CACHE, CacheEntryMetadata, CapSet, CodecId, Color32, FrameTime, MonitorDef,
    Pdu as GfxPdu, PixelFormat, Point16, Rect16, SUSPEND_FRAME_ACKNOWLEDGEMENT,
};
use rdpkit::egfx_server::{
    CacheImportPolicy, EgfxServer, ServerConfig as GfxServerConfig, ServerLimits as GfxLimits,
    UnackedPolicy,
};

const GFX_XRGB: PixelFormat = PixelFormat::Xrgb8888;
const GFX_WINDOW: usize = 4;

fn r16(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

fn gfx_limits() -> GfxLimits {
    GfxLimits {
        max_surfaces: 16,
        max_surface_bytes: 4 << 20,
        max_message_bytes: 1 << 20,
        max_outbox_bytes: 2 << 20,
        max_incoming_bytes: 1 << 16,
        max_rects: 64,
        max_codec_contexts: 4,
        max_windows: 4,
        max_events: 64,
    }
}

fn gfx_server(policy: UnackedPolicy, import: CacheImportPolicy) -> EgfxServer {
    let cfg = GfxServerConfig::new()
        .with_frame_window(GFX_WINDOW, policy)
        .with_cache_import(import)
        .with_limits(gfx_limits());
    let mut s = EgfxServer::new(cfg);
    assert!(s.open_channel(1));
    s
}

fn gfx_frame(s: &mut EgfxServer, id: u16) {
    if s.begin_frame(None).is_ok() {
        let _ = s.solid_fill(
            1,
            Color32 {
                b: id as u8,
                g: 2,
                r: 3,
                xa: 255,
            },
            vec![r16(0, 0, 8, 8)],
        );
        let _ = s.surface_to_cache(1, 0x1000 + u64::from(id), id % 8, r16(0, 0, 4, 4));
        let _ = s.end_frame();
    }
}

/// Everything a server driver may hold, checked after a case.
fn gfx_check(s: &mut EgfxServer, outbox_limit: usize) -> Option<String> {
    if s.unacked_frames().len() > GFX_WINDOW.max(8) {
        return Some(format!(
            "{} unacknowledged frames",
            s.unacked_frames().len()
        ));
    }
    if s.surface_count() > 16 {
        return Some(format!("{} surfaces", s.surface_count()));
    }
    let events = s.take_events();
    if events.len() > 64 {
        return Some(format!("{} events queued, limit 64", events.len()));
    }
    let out: usize = s.take_outgoing().iter().map(Vec::len).sum();
    if out > outbox_limit {
        return Some(format!("{out} octets in the outbox, limit {outbox_limit}"));
    }
    let _ = format!("{s:?}");
    None
}

fn gfx_run(
    hook: &mut Hook<'_>,
    policy: UnackedPolicy,
    import: CacheImportPolicy,
) -> Option<String> {
    let mut s = gfx_server(policy, import);
    let recv = |hook: &mut Hook<'_>, s: &mut EgfxServer, pdu: &GfxPdu| {
        let b = pdu.encode().expect("client pdu encodes");
        let m = hook.msg(&b);
        s.receive(&m);
    };
    let advertise = GfxPdu::CapsAdvertise {
        caps_sets: vec![
            CapSet::V10(0),
            CapSet::V81(CAPS_FLAG_SMALL_CACHE),
            CapSet::V8(0),
        ],
    };
    recv(hook, &mut s, &advertise);
    let _ = s.reset_graphics(
        64,
        64,
        vec![MonitorDef {
            left: 0,
            top: 0,
            right: 63,
            bottom: 63,
            flags: 1,
        }],
    );
    let _ = s.create_surface(1, 32, 32, GFX_XRGB);
    let _ = s.map_surface_to_output(1, 0, 0);
    for id in 0..6 {
        gfx_frame(&mut s, id);
    }
    if let Some(v) = gfx_check(&mut s, 4 << 20) {
        return Some(v);
    }
    // Acknowledgements: normal, suspend, an unknown frame, a QoE report, a cache import offer, two
    // acknowledgements in one message and a re-advertisement.
    recv(
        hook,
        &mut s,
        &GfxPdu::FrameAcknowledge {
            queue_depth: 3,
            frame_id: 0,
            total_frames_decoded: 1,
        },
    );
    recv(
        hook,
        &mut s,
        &GfxPdu::FrameAcknowledge {
            queue_depth: 0,
            frame_id: 99,
            total_frames_decoded: 2,
        },
    );
    recv(
        hook,
        &mut s,
        &GfxPdu::QoeFrameAcknowledge {
            frame_id: 2,
            timestamp: 5,
            time_diff_se: 1,
            time_diff_edr: 2,
        },
    );
    recv(
        hook,
        &mut s,
        &GfxPdu::CacheImportOffer {
            entries: (0..5)
                .map(|i| CacheEntryMetadata {
                    cache_key: 0x55 + i,
                    bitmap_length: 100 + i as u32,
                })
                .collect(),
        },
    );
    let mut two = GfxPdu::FrameAcknowledge {
        queue_depth: 1,
        frame_id: 3,
        total_frames_decoded: 4,
    }
    .encode()
    .expect("ack");
    two.extend(
        GfxPdu::FrameAcknowledge {
            queue_depth: 1,
            frame_id: 4,
            total_frames_decoded: 5,
        }
        .encode()
        .expect("ack"),
    );
    let m = hook.msg(&two);
    s.receive(&m);
    recv(
        hook,
        &mut s,
        &GfxPdu::FrameAcknowledge {
            queue_depth: SUSPEND_FRAME_ACKNOWLEDGEMENT,
            frame_id: 5,
            total_frames_decoded: 6,
        },
    );
    recv(hook, &mut s, &advertise);
    let _ = s.create_surface(1, 32, 32, GFX_XRGB);
    for id in 6..10 {
        gfx_frame(&mut s, id);
    }
    if hook.is_pristine() {
        assert!(!s.is_failed(), "the pristine exchange failed the driver");
        assert!(s.confirmed().is_some());
    }
    gfx_check(&mut s, 8 << 20)
}

#[test]
fn sweep_egfx_server_client_messages() {
    for (label, policy, import) in [
        ("refuse", UnackedPolicy::Refuse, CacheImportPolicy::Reject),
        (
            "forget",
            UnackedPolicy::ForgetOldest,
            CacheImportPolicy::AcceptUpTo(3),
        ),
    ] {
        let name: &'static str = Box::leak(format!("egfx_server/{label}").into_boxed_str());
        scenario_sweep(name, 32 << 20, 100, None, |h| gfx_run(h, policy, import));
    }
}

fn ack_bytes(frame: u32, depth: u32) -> Vec<u8> {
    GfxPdu::FrameAcknowledge {
        queue_depth: depth,
        frame_id: frame,
        total_frames_decoded: frame,
    }
    .encode()
    .expect("ack")
}

#[test]
fn sweep_egfx_server_storms_and_builders() {
    let mut s = Sweep::new("egfx_server/storms", 64 << 20);
    // An acknowledgement storm: 3,000 acks in one message (the incoming bound is 64 KiB), 5,000 as
    // separate messages, for frames that exist and frames that do not.
    s.case("ack storm", b"", || {
        let mut srv = gfx_server(UnackedPolicy::ForgetOldest, CacheImportPolicy::Reject);
        let adv = GfxPdu::CapsAdvertise {
            caps_sets: vec![CapSet::V10(0)],
        }
        .encode()
        .expect("adv");
        srv.receive(&adv);
        let _ = srv.create_surface(1, 32, 32, GFX_XRGB);
        for id in 0..50 {
            gfx_frame(&mut srv, id);
            let all: Vec<u8> = (0..3000u32).flat_map(|i| ack_bytes(i % 70, i)).collect();
            srv.receive(&all);
            srv.receive(&ack_bytes(u32::MAX, u32::MAX));
            if srv.is_failed() {
                break;
            }
        }
        for i in 0..5000u32 {
            srv.receive(&ack_bytes(i, i));
        }
        gfx_check(&mut srv, 8 << 20)
    });
    // Frame cap storms: 100,000 begin/end pairs without an acknowledgement.
    for policy in [UnackedPolicy::Refuse, UnackedPolicy::ForgetOldest] {
        s.case("frame cap", b"", || {
            let mut srv = gfx_server(policy, CacheImportPolicy::Reject);
            let adv = GfxPdu::CapsAdvertise {
                caps_sets: vec![CapSet::V10(0)],
            }
            .encode()
            .expect("adv");
            srv.receive(&adv);
            let _ = srv.create_surface(1, 32, 32, GFX_XRGB);
            let mut accepted = 0usize;
            let mut drained = 0usize;
            for i in 0..100_000u32 {
                if srv.begin_frame(None).is_ok() {
                    let _ = srv.end_frame();
                    accepted += 1;
                }
                if srv.unacked_frames().len() > GFX_WINDOW {
                    return Some(format!(
                        "{} unacknowledged, window {GFX_WINDOW}",
                        srv.unacked_frames().len()
                    ));
                }
                if i % 1000 == 999 {
                    drained += srv.take_outgoing().iter().map(Vec::len).sum::<usize>();
                    let _ = srv.take_events();
                }
            }
            let _ = (accepted, drained);
            // Without draining, the outbox stops growing at its bound.
            let mut srv = gfx_server(policy, CacheImportPolicy::Reject);
            srv.receive(&adv);
            let _ = srv.create_surface(1, 32, 32, GFX_XRGB);
            for _ in 0..200_000 {
                if srv.begin_frame(None).is_ok() {
                    let _ = srv.end_frame();
                    if matches!(policy, UnackedPolicy::Refuse) {
                        let id = srv.unacked_frames().first().copied();
                        if let Some(id) = id {
                            srv.receive(&ack_bytes(id, 0));
                        }
                    }
                }
            }
            gfx_check(&mut srv, 3 << 20)
        });
    }
    // Hostile parameters of every builder.
    s.case("builders", b"", || {
        let mut srv = gfx_server(UnackedPolicy::ForgetOldest, CacheImportPolicy::Reject);
        let adv = GfxPdu::CapsAdvertise {
            caps_sets: vec![CapSet::V10(0)],
        }
        .encode()
        .expect("adv");
        srv.receive(&adv);
        for (w, h) in [
            (0u32, 0u32),
            (1, 0),
            (0, 1),
            (u32::MAX, u32::MAX),
            (32_768, 32_768),
            (16_385, 1),
            (1, 16_385),
        ] {
            for mons in [0usize, 1, 16, 17, 1000] {
                let m = vec![
                    MonitorDef {
                        left: i32::MIN,
                        top: i32::MAX,
                        right: -1,
                        bottom: 0,
                        flags: u32::MAX,
                    };
                    mons
                ];
                let _ = srv.reset_graphics(w, h, m);
            }
        }
        for (w, h) in [
            (0u16, 0u16),
            (1, 0),
            (0, 1),
            (u16::MAX, u16::MAX),
            (4096, 4096),
            (1, 1),
        ] {
            for id in [0u16, 1, 2, u16::MAX] {
                let _ = srv.create_surface(id, w, h, GFX_XRGB);
                let _ = srv.create_surface(id, w, h, PixelFormat::Argb8888);
            }
        }
        for id in 0..2000u16 {
            let _ = srv.create_surface(id, 64, 64, GFX_XRGB);
        }
        if srv.surface_count() > 16 {
            return Some(format!(
                "{} surfaces after 2,000 creates",
                srv.surface_count()
            ));
        }
        let _ = srv.map_surface_to_output(u16::MAX, u32::MAX, u32::MAX);
        let _ = srv.map_surface_to_output(1, u32::MAX, u32::MAX);
        let _ = srv.map_surface_to_scaled_output(1, 0, 0, u32::MAX, 0);
        let _ = srv.map_surface_to_window(1, u64::MAX, 0, u32::MAX);
        let _ = srv.map_surface_to_scaled_window(1, u64::MAX, 1, 1, u32::MAX, 0);
        for t in [
            FrameTime {
                milliseconds: u16::MAX,
                seconds: u8::MAX,
                minutes: u8::MAX,
                hours: u16::MAX,
            },
            FrameTime {
                milliseconds: 999,
                seconds: 59,
                minutes: 59,
                hours: 23,
            },
        ] {
            let _ = srv.begin_frame(Some(t));
            let _ = srv.end_frame();
        }
        let _ = srv.begin_frame(None);
        let col = Color32 {
            b: 0,
            g: 0,
            r: 0,
            xa: 0,
        };
        for n in [0usize, 1, 64, 65, 100_000] {
            let _ = srv.solid_fill(1, col, vec![r16(0, 0, 1, 1); n]);
            let _ = srv.surface_to_surface(1, 1, r16(0, 0, 1, 1), vec![Point16 { x: 0, y: 0 }; n]);
            let _ = srv.cache_to_surface(0, 1, vec![Point16 { x: -1, y: i16::MIN }; n]);
        }
        for r in [
            r16(0, 0, 0, 0),
            r16(5, 5, 4, 4),
            r16(0, 0, u16::MAX, u16::MAX),
            r16(u16::MAX, u16::MAX, u16::MAX, u16::MAX),
            r16(0, 0, 32, 32),
        ] {
            let _ = srv.solid_fill(1, col, vec![r]);
            let _ = srv.surface_to_cache(1, u64::MAX, u16::MAX, r);
            let _ = srv.surface_to_cache(1, 0, 0, r);
            let _ = srv.surface_to_surface(
                1,
                1,
                r,
                vec![Point16 {
                    x: i16::MAX,
                    y: i16::MAX,
                }],
            );
            for len in [0usize, 1, 3, 4, 4096, 1 << 20] {
                let _ = srv.wire_to_surface_uncompressed(1, GFX_XRGB, r, vec![0; len]);
                for codec in [
                    CodecId::Uncompressed,
                    CodecId::CaVideo,
                    CodecId::ClearCodec,
                    CodecId::Planar,
                    CodecId::Avc420,
                    CodecId::Alpha,
                    CodecId::Avc444,
                    CodecId::Avc444V2,
                ] {
                    let _ = srv.wire_to_surface_1(1, codec, GFX_XRGB, r, vec![7; len]);
                }
            }
        }
        for ctx in [0u32, 1, u32::MAX] {
            let _ = srv.wire_to_surface_2(1, ctx, GFX_XRGB, vec![1; 100]);
            let _ = srv.delete_encoding_context(1, ctx);
        }
        for slot in [0u16, 1, 4095, 4096, u16::MAX] {
            let _ = srv.evict_cache_entry(slot);
        }
        let _ = srv.end_frame();
        for id in [0u16, 1, u16::MAX] {
            let _ = srv.delete_surface(id);
        }
        gfx_check(&mut srv, 8 << 20)
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// update_server: encoders with hostile parameters
// ---------------------------------------------------------------------------------------------

use rdpkit::bulk::{
    MppcCompressor, MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Compressor, Rdp6Decompressor,
};
use rdpkit::display::{Framebuffer, encode_bitmap_update};
use rdpkit::fastpath::{OutputPdu, Reassembler, Update, UpdateCode};
use rdpkit::update::{ColorPointer, Point, PointerUpdate};
use rdpkit::update_server::{
    BitmapCoding, FASTPATH_COMPRESS_THRESHOLD, FastPathBuilder, OutputCompression, PointerLimits,
    ServerUpdate, SlowPath, bitmap_rect, check_pointer, color_pointer_from_bgra,
    encode_pointer_checked, ex_bitmap, framed_surface_commands, new_pointer_from_bgra,
    pack_bitmap_updates, set_surface_bits, stream_surface_bits, tile_bitmap,
};

fn bpp_octets(bpp: u16) -> usize {
    match bpp {
        8 => 1,
        15 | 16 => 2,
        24 => 3,
        _ => 4,
    }
}

/// Pixel octets for `n` pixels of `px` octets each; `kind` picks the structure RLE and the
/// planar and subsampling encoders can latch onto (or not).
fn image_bytes(n: usize, px: usize, kind: u32, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed ^ (kind as u64) << 40 ^ (n as u64) << 8);
    let mut out = Vec::with_capacity(n * px);
    let mut run = 0usize;
    let mut cur = vec![0u8; px];
    for i in 0..n {
        match kind {
            0 => cur.iter_mut().for_each(|b| *b = rng.byte()),
            1 => cur.fill(0x40),
            2 => {
                for (j, b) in cur.iter_mut().enumerate() {
                    *b = ((i * (j + 3)) >> 2) as u8;
                }
            }
            3 => {
                if run == 0 {
                    run = 1 + rng.below(20);
                    for b in cur.iter_mut() {
                        *b = rng.byte();
                    }
                }
                run -= 1;
            }
            4 => cur.fill(if i % 2 == 0 { 0 } else { 0xFF }),
            5 => cur.fill(0),
            6 => cur.fill(0xFF),
            7 => {
                cur.fill(0x10);
                if rng.below(13) == 0 {
                    cur.fill(rng.byte());
                }
            }
            _ => {
                let c = [0u8, 0x55, 0xAA, 0xFF][rng.below(4)];
                cur.fill(c);
            }
        }
        out.extend_from_slice(&cur);
    }
    out
}

const IMAGE_KINDS: u32 = 9;

const SIZES: [(usize, usize); 20] = [
    (1, 1),
    (1, 2),
    (2, 1),
    (2, 2),
    (3, 5),
    (4, 4),
    (5, 3),
    (7, 7),
    (8, 8),
    (9, 1),
    (15, 17),
    (16, 16),
    (31, 2),
    (33, 9),
    (64, 64),
    (65, 3),
    (127, 5),
    (255, 1),
    (256, 2),
    (1, 300),
];

fn region_of(fb: &Framebuffer, w: usize, h: usize) -> Vec<u8> {
    let px = bpp_octets(fb.bits_per_pixel());
    let stride = usize::from(fb.width()) * px;
    let mut out = Vec::new();
    for y in 0..h {
        out.extend_from_slice(&fb.as_bytes()[y * stride..y * stride + w * px]);
    }
    out
}

#[test]
fn sweep_update_server_bitmaps_and_pointers() {
    let mut s = Sweep::new("update_server/bitmaps", 64 << 20);
    // Every depth the encoder knows and the ones it must refuse, every size, every image kind and
    // coding; a result that is Ok must show the same pixels in the client's framebuffer.
    for bpp in [8u16, 15, 16, 24, 32] {
        let px = bpp_octets(bpp);
        for &(w, h) in &SIZES {
            for kind in 0..IMAGE_KINDS {
                let mut img = image_bytes(w * h, px, kind, 77);
                if bpp == 15 {
                    for p in img.chunks_exact_mut(2) {
                        p[1] &= 0x7F;
                    }
                }
                for coding in [
                    BitmapCoding::Uncompressed,
                    BitmapCoding::Rle {
                        compression_header: true,
                    },
                    BitmapCoding::Rle {
                        compression_header: false,
                    },
                    BitmapCoding::Auto {
                        compression_header: true,
                    },
                    BitmapCoding::Auto {
                        compression_header: false,
                    },
                ] {
                    let label = format!("{bpp}bpp {w}x{h} kind {kind} {coding:?}");
                    s.case(&label, &[], || {
                        let Ok(r) = bitmap_rect(&img, w as u16, h as u16, bpp, 0, 0, coding) else {
                            return None;
                        };
                        let body = encode_bitmap_update(&[r.as_rect()]).ok()?;
                        let fw = (r.width as usize).max(w).next_multiple_of(4) as u16;
                        let mut fb = Framebuffer::new(fw, h as u16, bpp).ok()?;
                        if fb.apply_bitmap_update(&body).is_err() {
                            return Some("the client framebuffer refused an encoded rect".into());
                        }
                        if region_of(&fb, w, h) != img {
                            return Some("pixels differ after the round trip".into());
                        }
                        checked("bitmap-rect");
                        None
                    });
                }
            }
        }
    }
    // Hostile depths, sizes, offsets and lengths: no panic, no allocation from the claimed size.
    for bpp in [0u16, 1, 4, 7, 9, 12, 14, 17, 23, 25, 31, 33, 64, u16::MAX] {
        for (w, h) in [
            (0u16, 0u16),
            (0, 5),
            (5, 0),
            (1, 1),
            (u16::MAX, 1),
            (1, u16::MAX),
            (u16::MAX, u16::MAX),
            (4096, 4096),
        ] {
            for (left, top) in [
                (0u16, 0u16),
                (u16::MAX, 0),
                (0, u16::MAX),
                (u16::MAX, u16::MAX),
            ] {
                for len in [0usize, 1, 3, 4, 7, 4096] {
                    let data = vec![0x33u8; len];
                    let label = format!("hostile {bpp}bpp {w}x{h} at {left},{top} len {len}");
                    s.case(&label, &[], || {
                        for coding in [
                            BitmapCoding::Uncompressed,
                            BitmapCoding::Rle {
                                compression_header: true,
                            },
                            BitmapCoding::Auto {
                                compression_header: false,
                            },
                        ] {
                            let _ = bitmap_rect(&data, w, h, bpp, left, top, coding);
                        }
                        let _ = tile_bitmap(
                            &data,
                            w,
                            h,
                            bpp,
                            left,
                            top,
                            w.max(1),
                            h.max(1),
                            BitmapCoding::Uncompressed,
                        );
                        None
                    });
                }
            }
        }
    }
    // Tiling: every tile size against an image that exists; the tiles must cover the image.
    for &(w, h) in &SIZES {
        let img = image_bytes(w * h, 2, 3, 5);
        for (tw, th) in [
            (0u16, 0u16),
            (1, 1),
            (7, 3),
            (64, 64),
            (65535, 1),
            (w as u16, h as u16),
        ] {
            let label = format!("tile {w}x{h} by {tw}x{th}");
            s.case(&label, &[], || {
                match tile_bitmap(
                    &img,
                    w as u16,
                    h as u16,
                    16,
                    10,
                    20,
                    tw,
                    th,
                    BitmapCoding::Auto {
                        compression_header: true,
                    },
                ) {
                    Ok(t) => {
                        if tw == 0 || th == 0 {
                            return Some("a zero tile size was accepted".into());
                        }
                        let area: usize = t
                            .iter()
                            .map(|r| {
                                usize::from(r.dest_right - r.dest_left + 1)
                                    * usize::from(r.dest_bottom - r.dest_top + 1)
                            })
                            .sum();
                        fail_if_not(area == w * h, || {
                            format!("tiles cover {area}, image {}", w * h)
                        })
                    }
                    Err(_) => None,
                }
            });
        }
    }
    // Packing bodies at every bound.
    let rects: Vec<_> = (0..5u16)
        .filter_map(|i| {
            bitmap_rect(&[i as u8; 8], 4, 2, 8, i * 4, 0, BitmapCoding::Uncompressed).ok()
        })
        .collect();
    for max_body in [0usize, 1, 3, 4, 29, 30, 31, 55, 56, 57, 65_535, usize::MAX] {
        s.case(&format!("pack {max_body}"), &[], || {
            if let Ok(bodies) = pack_bitmap_updates(&rects, max_body) {
                if bodies.iter().any(|b| b.len() > max_body) {
                    return Some("a body above its bound".into());
                }
                let n: usize = bodies
                    .iter()
                    .map(|b| usize::from(u16::from_le_bytes([b[2], b[3]])))
                    .sum();
                return fail_if_not(n == rects.len(), || format!("{n} of {} rects", rects.len()));
            }
            None
        });
    }
    // Pointers: sizes either side of every limit, mask lengths either side of the right one.
    for (w, h) in [
        (0u16, 0u16),
        (1, 1),
        (3, 3),
        (31, 32),
        (32, 32),
        (33, 33),
        (96, 96),
        (97, 97),
        (384, 384),
        (385, 385),
        (u16::MAX, u16::MAX),
    ] {
        let n = usize::from(w) * usize::from(h);
        let bgra = if n <= 400 * 400 {
            image_bytes(n, 4, 3, 9)
        } else {
            Vec::new()
        };
        s.case(&format!("pointer {w}x{h}"), &[], || {
            let _ = color_pointer_from_bgra(0, Point { x: 0, y: 0 }, w, h, &bgra);
            let _ = new_pointer_from_bgra(
                u16::MAX,
                Point {
                    x: u16::MAX,
                    y: u16::MAX,
                },
                w,
                h,
                &bgra,
            );
            let _ = color_pointer_from_bgra(0, Point { x: 0, y: 0 }, w, h, &bgra[..bgra.len() / 2]);
            None
        });
        for max_dim in [32u16, 96, 384] {
            for cache_size in [0u16, 1, 20, u16::MAX] {
                let limits = PointerLimits {
                    max_dim,
                    cache_size,
                };
                for xor_len in [0usize, 1, 2, 3, 63, 64, 96, 4096] {
                    for and_len in [0usize, 1, 2, 3, 63, 64, 128, 4096] {
                        let cp = ColorPointer {
                            cache_index: cache_size,
                            hot_spot: Point { x: 0, y: 0 },
                            width: w,
                            height: h,
                            xor_mask: vec![0x11; xor_len],
                            and_mask: vec![0x22; and_len],
                        };
                        s.case("check_pointer", &[], || {
                            for up in [
                                PointerUpdate::Color(cp.clone()),
                                PointerUpdate::Cached(cache_size),
                            ] {
                                if check_pointer(&up, &limits).is_ok() {
                                    if encode_pointer_checked(&up, &limits).is_err() {
                                        return Some("a checked pointer does not encode".into());
                                    }
                                    if usize::from(w) > usize::from(max_dim)
                                        && matches!(up, PointerUpdate::Color(_))
                                    {
                                        return Some("a pointer over the limit passed".into());
                                    }
                                }
                            }
                            None
                        });
                    }
                }
            }
        }
    }
    // Surface commands and frame markers.
    s.case("surface commands", &[], || {
        for (l, t, w, h) in [
            (0u16, 0u16, 0u16, 0u16),
            (u16::MAX, 0, 1, 1),
            (0, u16::MAX, 1, 1),
            (u16::MAX, u16::MAX, u16::MAX, u16::MAX),
            (1, 1, 1, 1),
        ] {
            let bm = ex_bitmap(32, 0, w, h, None, vec![1; 16]);
            let _ = set_surface_bits(l, t, bm.clone());
            let _ = stream_surface_bits(l, t, bm);
        }
        let framed = framed_surface_commands(u32::MAX, Vec::new());
        if framed.len() != 2 {
            return Some("framed commands without commands are not two markers".into());
        }
        let _ = framed_surface_commands(0, vec![framed[0].clone(); 100_000]);
        None
    });
    // Slow path PDUs around the 65,535 octet bound.
    s.case("slow path", &[], || {
        let sp = SlowPath::new(u32::MAX);
        for len in [0usize, 1, 65_500, 65_520, 65_530, 65_535, 65_536, 1 << 20] {
            if let Ok(pdu) = sp.data_pdu(0x02, vec![0; len]) {
                if pdu.len() > 65_535 {
                    return Some(format!("a slow-path PDU of {} octets", pdu.len()));
                }
            }
        }
        for u in [
            ServerUpdate::bitmap(&[]),
            Ok(ServerUpdate::palette(&[[1, 2, 3]; 256])),
        ]
        .into_iter()
        .flatten()
        {
            let _ = sp.update(&u);
            let _ = u.fast_path();
        }
        None
    });
    s.finish();
    assert_checked("bitmap-rect", 1000);
}

static CHECKED: Mutex<BTreeMap<&'static str, usize>> = Mutex::new(BTreeMap::new());

/// Count one round trip that was really compared, so a sweep whose inputs were all refused (and
/// so compared nothing) cannot pass.
fn checked(what: &'static str) {
    *CHECKED.lock().expect("checked").entry(what).or_insert(0) += 1;
}

fn assert_checked(what: &'static str, at_least: usize) {
    let n = CHECKED
        .lock()
        .expect("checked")
        .get(what)
        .copied()
        .unwrap_or(0);
    assert!(
        n >= at_least,
        "only {n} {what} round trips were compared, expected {at_least}"
    );
}

fn fail_if_not(ok: bool, text: impl FnOnce() -> String) -> Option<String> {
    if ok { None } else { Some(text()) }
}

fn compression_for(kind: u8) -> (OutputCompression, Option<(MppcKind, Rdp6BitOrder)>) {
    match kind {
        0 => (OutputCompression::None, None),
        1 => (
            OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp4)),
            Some((MppcKind::Rdp4, Rdp6BitOrder::MsbFirst)),
        ),
        2 => (
            OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)),
            Some((MppcKind::Rdp5, Rdp6BitOrder::MsbFirst)),
        ),
        _ => (
            OutputCompression::Rdp6(Rdp6Compressor::new(Rdp6BitOrder::MsbFirst)),
            Some((MppcKind::Rdp4, Rdp6BitOrder::MsbFirst)),
        ),
    }
}

#[test]
fn sweep_fast_path_builder_edge_sizes() {
    let mut s = Sweep::new("update_server/fastpath", 128 << 20);
    for max_pdu in [
        0usize,
        1,
        63,
        64,
        65,
        127,
        128,
        129,
        300,
        1000,
        16_383,
        16_384,
        16_385,
        usize::MAX,
    ] {
        for kind in 0..4u8 {
            for fragmentation in [
                None,
                Some(0usize),
                Some(1),
                Some(63),
                Some(1 << 16),
                Some(1 << 20),
                Some(usize::MAX),
            ] {
                let label = format!("max_pdu {max_pdu} comp {kind} frag {fragmentation:?}");
                s.case(&label, &[], || {
                    let Ok(builder) = FastPathBuilder::new(max_pdu) else {
                        return None;
                    };
                    let mut builder = builder;
                    if let Some(f) = fragmentation {
                        builder = builder.with_fragmentation(f);
                    }
                    let (comp, decomp) = compression_for(kind);
                    builder = builder.with_compression(comp);
                    // The decompressors keep their history across builds, as the compressor does.
                    let mut mppc = decomp.map(|(k, _)| MppcDecompressor::new(k));
                    let mut rdp6 = decomp.map(|(_, o)| Rdp6Decompressor::new(o));
                    // Update sizes at every edge of this PDU size, and a few that are not.
                    let mut sizes = vec![
                        0usize, 1, 2, 3, 49, 50, 51, 127, 128, 129, 1000, 65_535, 65_536,
                    ];
                    if max_pdu <= 20_000 {
                        for d in [-5i64, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5] {
                            let v = max_pdu as i64 - 3 + d;
                            if v >= 0 {
                                sizes.push(v as usize);
                                sizes.push(2 * v as usize);
                            }
                        }
                    }
                    // Compressing a 64 KiB update three times per case is the slow part; the
                    // compressed kinds stop at 8 KiB and the plain kind goes to 64 KiB.
                    sizes.retain(|&s| kind == 0 || s <= 8192);
                    for &size in &sizes {
                        let bodies: Vec<Vec<u8>> = (0..3)
                            .map(|i| image_bytes(size, 1, [1, 3, 0][i], 11 + i as u64))
                            .collect();
                        let refs: Vec<(UpdateCode, &[u8])> = bodies
                            .iter()
                            .map(|b| (UpdateCode::Bitmap, b.as_slice()))
                            .collect();
                        for take in [0usize, 1, 3] {
                            let r = builder.build(&refs[..take]);
                            let Ok(pdus) = r else {
                                continue;
                            };
                            let mut asm = Reassembler::new(1 << 24);
                            let mut got: Vec<Vec<u8>> = Vec::new();
                            for pdu in &pdus {
                                if pdu.len() > max_pdu {
                                    return Some(format!(
                                        "a PDU of {} octets, bound {max_pdu}",
                                        pdu.len()
                                    ));
                                }
                                let (p, used) = OutputPdu::decode(pdu, false)
                                    .map_err(|e| format!("a built PDU does not decode: {e}"))
                                    .ok()?;
                                if used != pdu.len() {
                                    return Some("a built PDU has trailing octets".into());
                                }
                                for u in p.parse_updates().ok()? {
                                    let plain;
                                    let u2 = match u.compression_flags {
                                        Some(flags) => {
                                            let mut out = Vec::new();
                                            let r = if kind == 3 {
                                                rdp6.as_mut()?.decompress(flags, u.data, &mut out)
                                            } else {
                                                mppc.as_mut()?.decompress(flags, u.data, &mut out)
                                            };
                                            if r.is_err() {
                                                return Some(
                                                    "a compressed update does not decompress"
                                                        .into(),
                                                );
                                            }
                                            plain = out;
                                            Update {
                                                compression_flags: None,
                                                data: &plain,
                                                ..u
                                            }
                                        }
                                        None => u,
                                    };
                                    match asm.push(&u2) {
                                        Ok(Some(done)) => got.push(done.data),
                                        Ok(None) => {}
                                        Err(_) => {
                                            return Some(
                                                "reassembly refused the built updates".into(),
                                            );
                                        }
                                    }
                                }
                            }
                            if got.len() != take || got.iter().zip(&bodies).any(|(g, b)| g != b) {
                                return Some(format!(
                                    "size {size}, {take} updates: {} came back (or differ)",
                                    got.len()
                                ));
                            }
                        }
                    }
                    let _ = FASTPATH_COMPRESS_THRESHOLD;
                    None
                });
            }
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// The codec encoders: every size and parameter in range plus out of range
// ---------------------------------------------------------------------------------------------

use rdpkit::clearcodec::{
    Band as ClearBand, ClearCodec, ClearEncoder, Composite, EncodeOptions, SubCodec, SubRect,
};
use rdpkit::nscodec;
use rdpkit::planar;
use rdpkit::progressive::{Coeffs, Segment, encode_first_pass, encode_upgrade_pass};
use rdpkit::rfx::{
    Quant, Rlgr, decode_subbands, encode_subbands, encode_tile, rlgr_decode, rlgr_encode,
};

#[test]
fn sweep_nscodec_and_planar_encoders() {
    let mut s = Sweep::new("encoders/nscodec+planar", 128 << 20);
    for &(w, h) in &SIZES {
        for kind in 0..IMAGE_KINDS {
            let img = image_bytes(w * h, 4, kind, 3);
            for level in 0..=8u8 {
                for sub in [false, true] {
                    for alpha in [false, true] {
                        let label =
                            format!("nscodec {w}x{h} kind {kind} cll {level} sub {sub} a {alpha}");
                        s.case(&label, &[], || {
                            let p = nscodec::EncodeParams {
                                color_loss_level: level,
                                chroma_subsampling: sub,
                                alpha,
                            };
                            let Ok(enc) = nscodec::encode(&img, w as u16, h as u16, &p) else {
                                return fail_if_not(!(1..=7).contains(&level), || {
                                    "an in-range NSCodec parameter set was refused".into()
                                });
                            };
                            if !(1..=7).contains(&level) {
                                return Some(
                                    "an out-of-range colour loss level was accepted".into(),
                                );
                            }
                            let Ok(back) = nscodec::decode(&enc, w as u16, h as u16) else {
                                return Some("our own NSCodec stream does not decode".into());
                            };
                            if back.len() != img.len() {
                                return Some("decoded length differs".into());
                            }
                            // Level 1 without subsampling keeps every chroma bit, but the AYCoCg
                            // forward transform rounds (docs/notes/nscodec.md): colour within a
                            // few steps, alpha exact as sent or opaque.
                            if level == 1 && !sub {
                                for (b, a) in back.chunks_exact(4).zip(img.chunks_exact(4)) {
                                    let far = (0..3).any(|i| b[i].abs_diff(a[i]) > 3);
                                    if far || b[3] != if alpha { a[3] } else { 0xFF } {
                                        return Some(format!("NSCodec level 1: {b:?} from {a:?}"));
                                    }
                                }
                            }
                            checked("nscodec");
                            None
                        });
                    }
                }
            }
            for level in [0u8, 1, 5, 7, 8, 255] {
                for sub in [false, true] {
                    for rle in [false, true] {
                        for alpha in [false, true] {
                            let label = format!(
                                "planar {w}x{h} kind {kind} cll {level} sub {sub} rle {rle} a {alpha}"
                            );
                            s.case(&label, &[], || {
                                let p = planar::EncodeParams {
                                    color_loss_level: level,
                                    chroma_subsampling: sub,
                                    rle,
                                    alpha,
                                };
                                let Ok(enc) = planar::encode(&img, w, h, &p) else {
                                    let valid = level <= 7 && !(sub && level == 0);
                                    return fail_if_not(!valid, || {
                                        "an in-range planar parameter set was refused".into()
                                    });
                                };
                                if level > 7 || (sub && level == 0) {
                                    return Some(
                                        "an out-of-range planar parameter set was accepted".into(),
                                    );
                                }
                                let Ok(back) = planar::decode(&enc, w, h) else {
                                    return Some("our own planar stream does not decode".into());
                                };
                                if level == 0 && !sub {
                                    for (b, a) in back.chunks_exact(4).zip(img.chunks_exact(4)) {
                                        if b[..3] != a[..3]
                                            || b[3] != if alpha { a[3] } else { 0xFF }
                                        {
                                            return Some("lossless planar is not lossless".into());
                                        }
                                    }
                                }
                                checked("planar");
                                None
                            });
                        }
                    }
                }
            }
        }
    }
    // Hostile sizes and buffers.
    for (w, h) in [
        (0usize, 0usize),
        (0, 1),
        (1, 0),
        (65_535, 65_535),
        (65_536, 1),
        (1 << 12, 1 << 12),
        (1 << 12, (1 << 12) + 1),
        (usize::MAX, 2),
        (2, usize::MAX),
        (usize::MAX, usize::MAX),
    ] {
        for len in [0usize, 1, 3, 4, 5, 4096] {
            let buf = vec![0x77u8; len];
            s.case(&format!("hostile {w}x{h} len {len}"), &[], || {
                let p = planar::EncodeParams {
                    color_loss_level: 0,
                    chroma_subsampling: false,
                    rle: true,
                    alpha: true,
                };
                let _ = planar::encode(&buf, w, h, &p);
                let _ = planar::encode_rle_plane(&buf, w, h);
                if let (Ok(w), Ok(h)) = (u16::try_from(w), u16::try_from(h)) {
                    let n = nscodec::EncodeParams {
                        color_loss_level: 3,
                        chroma_subsampling: true,
                        alpha: true,
                    };
                    let _ = nscodec::encode(&buf, w, h, &n);
                }
                let _ = nscodec::encode_plane(&buf);
                None
            });
        }
    }
    s.finish();
    assert_checked("nscodec", 1000);
    assert_checked("planar", 1000);
}

#[test]
fn sweep_clearcodec_encoder() {
    let mut s = Sweep::new("encoders/clearcodec", 128 << 20);
    for &(w, h) in &SIZES {
        for kind in 0..IMAGE_KINDS {
            let label = format!("clear {w}x{h} kind {kind}");
            s.case(&label, &[], || {
                let mut enc = ClearEncoder::new();
                let mut dec = ClearCodec::new();
                // Three images through the same encoder and decoder, so caches are hit.
                for round in 0..3u64 {
                    let img = image_bytes(w * h, 4, kind, 5 + round % 2);
                    for (comp, opts) in [
                        (Composite::residual_only(), EncodeOptions::default()),
                        (
                            Composite::bands_for(w as u16, h as u16),
                            EncodeOptions {
                                glyph_index: (w * h <= 1024).then_some((round % 3) as u16),
                                reset_caches: round == 2,
                                trim_short_vbars: round % 2 == 1,
                            },
                        ),
                    ] {
                        let r = enc.encode(&img, w as u16, h as u16, &comp, &opts);
                        let Ok(stream) = r else {
                            return Some("an in-range ClearCodec encode was refused".into());
                        };
                        let Ok(back) = dec.decode(&stream, w as u16, h as u16) else {
                            return Some("our own ClearCodec stream does not decode".into());
                        };
                        for (b, a) in back.chunks_exact(4).zip(img.chunks_exact(4)) {
                            if b[..3] != a[..3] {
                                return Some("ClearCodec round trip differs".into());
                            }
                        }
                        checked("clearcodec");
                    }
                }
                None
            });
        }
    }
    // Hostile composites: bands and subcodec rectangles outside the bitmap, empty, oversized.
    for (w, h) in [(8usize, 8usize), (1, 1), (64, 60)] {
        let img = image_bytes(w * h, 4, 3, 5);
        for x_end in [0u16, 1, 7, 8, 63, u16::MAX] {
            for y_end in [0u16, 7, 51, 52, 53, u16::MAX] {
                for bg in [None, Some([1u8, 2, 3])] {
                    let comp = Composite {
                        residual: false,
                        bands: vec![ClearBand {
                            x_start: x_end.min(3),
                            x_end,
                            y_start: 0,
                            y_end,
                            background: bg,
                        }],
                        subcodecs: vec![
                            SubRect {
                                x: 1,
                                y: 1,
                                width: x_end,
                                height: y_end,
                                codec: SubCodec::Raw,
                            },
                            SubRect {
                                x: u16::MAX,
                                y: u16::MAX,
                                width: u16::MAX,
                                height: 0,
                                codec: SubCodec::Rlex,
                            },
                        ],
                    };
                    s.case(
                        &format!("clear composite {w}x{h} {x_end} {y_end}"),
                        &[],
                        || {
                            let mut enc = ClearEncoder::new();
                            if let Ok(stream) = enc.encode(
                                &img,
                                w as u16,
                                h as u16,
                                &comp,
                                &EncodeOptions::default(),
                            ) {
                                if ClearCodec::new()
                                    .decode(&stream, w as u16, h as u16)
                                    .is_err()
                                {
                                    return Some(
                                        "an accepted composite gives an undecodable stream".into(),
                                    );
                                }
                            }
                            None
                        },
                    );
                }
            }
        }
    }
    for (w, h) in [
        (0u16, 0u16),
        (0, 1),
        (u16::MAX, u16::MAX),
        (u16::MAX, 1),
        (4096, 4096),
    ] {
        for glyph in [None, Some(0u16), Some(3999), Some(4000), Some(u16::MAX)] {
            s.case(&format!("clear hostile {w}x{h} {glyph:?}"), &[], || {
                let mut enc = ClearEncoder::new();
                let _ = enc.encode(
                    &[1u8; 64],
                    w,
                    h,
                    &Composite::residual_only(),
                    &EncodeOptions {
                        glyph_index: glyph,
                        reset_caches: true,
                        trim_short_vbars: true,
                    },
                );
                None
            });
        }
    }
    s.finish();
    assert_checked("clearcodec", 100);
}

fn coeffs_of(n: usize, kind: u32, seed: u64) -> Vec<i16> {
    let mut rng = Rng::new(seed);
    (0..n)
        .map(|i| match kind {
            0 => 0,
            1 => {
                if rng.below(20) == 0 {
                    (rng.below(200) as i16) - 100
                } else {
                    0
                }
            }
            2 => (rng.next() as i16) >> (rng.below(15) as u32),
            3 => rng.next() as i16,
            4 => i16::MAX,
            5 => i16::MIN,
            6 => (i % 7) as i16 - 3,
            _ => {
                if i % 64 < 3 {
                    1000
                } else {
                    0
                }
            }
        })
        .collect()
}

#[test]
fn sweep_rfx_progressive_encoders() {
    let mut s = Sweep::new("encoders/rfx+progressive", 128 << 20);
    // The RLGR encoder: every length, both modes, every coefficient pattern; the decoder returns what
    // went in, or the encoder refused (values the entropy code cannot carry).
    for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
        for kind in 0..8u32 {
            for n in [
                0usize, 1, 2, 3, 7, 8, 63, 64, 65, 255, 1000, 4095, 4096, 4097, 8192, 65_535,
                65_536, 65_537,
            ] {
                let label = format!("rlgr {mode:?} kind {kind} n {n}");
                s.case(&label, &[], || {
                    let c = coeffs_of(n, kind, n as u64 + 1);
                    let r = rlgr_encode(mode, &c);
                    let Ok(bytes) = r else {
                        return fail_if_not(n > 65_536, || {
                            "an in-range RLGR input was refused".into()
                        });
                    };
                    if n > 65_536 {
                        return Some("an over-long RLGR input was accepted".into());
                    }
                    let mut out = vec![0i16; n];
                    if rlgr_decode(mode, &bytes, &mut out).is_err() {
                        return Some("our own RLGR stream does not decode".into());
                    }
                    if out != c {
                        return Some("RLGR round trip differs".into());
                    }
                    checked("rlgr");
                    None
                });
            }
        }
    }
    // Tiles: every quantisation index and factor, pixel patterns, both modes.
    let flat = Quant {
        ll3: 6,
        lh3: 6,
        hl3: 6,
        hh3: 6,
        lh2: 6,
        hl2: 6,
        hh2: 6,
        lh1: 6,
        hl1: 6,
        hh1: 6,
    };
    let coarse = Quant {
        ll3: 15,
        lh3: 15,
        hl3: 15,
        hh3: 15,
        lh2: 15,
        hl2: 15,
        hh2: 15,
        lh1: 15,
        hl1: 15,
        hh1: 15,
    };
    let bad = |v: u8| Quant { ll3: v, ..flat };
    for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
        for kind in 0..IMAGE_KINDS {
            let px: Vec<u32> = image_bytes(4096, 4, kind, 21)
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], 0]))
                .collect();
            for (qs, idx) in [
                (vec![flat], [0u8, 0, 0]),
                (vec![coarse], [0, 0, 0]),
                (vec![flat, coarse], [0, 1, 1]),
                (vec![flat], [0, 1, 0]),
                (vec![], [0, 0, 0]),
                (vec![bad(5)], [0, 0, 0]),
                (vec![bad(16)], [0, 0, 0]),
                (vec![bad(0)], [0, 0, 0]),
                (vec![flat], [255, 255, 255]),
            ] {
                let label = format!("tile {mode:?} kind {kind} quants {} idx {idx:?}", qs.len());
                s.case(&label, &[], || {
                    let r = encode_tile(mode, &qs, idx, 3, 4, &px);
                    let usable = idx.iter().all(|&i| usize::from(i) < qs.len())
                        && qs.iter().all(|q| {
                            [
                                q.ll3, q.lh3, q.hl3, q.hh3, q.lh2, q.hl2, q.hh2, q.lh1, q.hl1,
                                q.hh1,
                            ]
                            .iter()
                            .all(|f| (6..=15).contains(f))
                        });
                    let Ok(t) = r else {
                        // A valid request may still fail only for the 65,535 octet component bound.
                        return None;
                    };
                    if !usable {
                        return Some("a tile with an unusable quantisation was encoded".into());
                    }
                    for c in 0..3 {
                        if t.data[c].len() > 65_535 {
                            return Some("a component over 65,535 octets".into());
                        }
                        let q = &qs[usize::from(idx[c])];
                        if decode_subbands(mode, &t.data[c], q).is_err() {
                            return Some("our own tile component does not decode".into());
                        }
                    }
                    None
                });
            }
        }
    }
    // Wrong pixel counts.
    for n in [0usize, 1, 4095, 4097, 8192] {
        let px = vec![0x00FF_00FFu32; n];
        s.case(&format!("tile pixels {n}"), &[], || {
            let r = encode_tile(Rlgr::Rlgr1, &[flat], [0, 0, 0], 0, 0, &px);
            fail_if_not(r.is_err(), || "a tile of the wrong size was encoded".into())
        });
    }
    for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
        s.case("encode_subbands sizes", &[], || {
            for n in [0usize, 1, 4095, 4096, 4097] {
                let _ = encode_subbands(mode, &vec![7i32; n], &flat);
                let _ = encode_subbands(mode, &vec![i32::MAX; n], &flat);
                let _ = encode_subbands(mode, &vec![i32::MIN; n], &coarse);
            }
            None
        });
    }
    // Progressive passes: random layouts, bit positions in and out of range, targets across the range.
    let mut rng = Rng::new(0xFEED_F00D);
    for round in 0..400u32 {
        let n_seg = rng.below(12);
        let mut layout = Vec::new();
        let mut total = 0usize;
        for i in 0..n_seg {
            let len = if rng.below(8) == 0 { 0 } else { rng.below(300) };
            total += len;
            layout.push(Segment {
                len,
                ll: i + 1 == n_seg,
            });
        }
        let kind = round % 5;
        let target: Vec<i32> = (0..total)
            .map(|i| match kind {
                0 => 0,
                1 => (rng.next() as i32) >> 20,
                2 => (rng.next() as i32) >> (12 + rng.below(18)) as u32,
                3 => [i32::MIN, i32::MAX, -1, 1, 32767, 32768, -32768, -32769][i % 8],
                _ => ((i as i32) * 37) % 2001 - 1000,
            })
            .collect();
        let bit_pos: Vec<u8> = (0..n_seg)
            .map(|_| match rng.below(10) {
                0 => 16 + rng.below(200) as u8,
                _ => rng.below(16) as u8,
            })
            .collect();
        let label = format!("progressive round {round}");
        s.case(&label, &[], || {
            let r = encode_first_pass(&layout, &bit_pos, &target);
            if let Ok(data) = r {
                if total > 4096 || bit_pos.iter().any(|&b| b > 15) {
                    return Some("an out-of-range first pass was accepted".into());
                }
                let mut c = Coeffs::new(total);
                if c.first_pass(&layout, &bit_pos, &data, false).is_err() {
                    return Some("our own first pass does not decode".into());
                }
                let mut at = 0;
                for (seg, &bp) in layout.iter().zip(&bit_pos) {
                    for i in at..at + seg.len {
                        let v = i64::from(target[i]);
                        let want = if seg.ll {
                            (v >> bp) << bp
                        } else {
                            let m = (v.abs() >> bp) << bp;
                            if v < 0 { -m } else { m }
                        };
                        if i64::from(c.dwt[i]) != want {
                            return Some(format!("first pass round trip differs at {i}"));
                        }
                    }
                    at += seg.len;
                }
                checked("progressive-first-pass");
                // The upgrade to every lower position.
                let target_bp: Vec<u8> = bit_pos.iter().map(|b| b / 2).collect();
                if let Ok((srl, raw)) = encode_upgrade_pass(&layout, &bit_pos, &target_bp, &target)
                {
                    let mut c2 = c.clone();
                    if c2
                        .upgrade_pass(&layout, &bit_pos, &target_bp, &srl, &raw)
                        .is_err()
                    {
                        return Some("our own upgrade pass does not decode".into());
                    }
                }
            }
            // A layout that disagrees with the target, and one that overflows.
            let _ = encode_first_pass(
                &layout,
                &bit_pos[..bit_pos.len().saturating_sub(1)],
                &target,
            );
            let _ = encode_first_pass(&layout, &bit_pos, &target[..target.len().saturating_sub(1)]);
            let _ = encode_upgrade_pass(&layout, &bit_pos, &bit_pos, &target);
            let big = [
                Segment {
                    len: usize::MAX,
                    ll: false,
                },
                Segment { len: 2, ll: true },
            ];
            let _ = encode_first_pass(&big, &[0, 0], &target);
            let _ = encode_upgrade_pass(&big, &[1, 1], &[0, 0], &target);
            None
        });
    }
    s.finish();
    assert_checked("rlgr", 100);
    assert_checked("progressive-first-pass", 10);
}

/// `display::rle_compress` directly: every depth, random and adversarial pixels, every size.
#[test]
fn sweep_display_rle_compress() {
    let mut s = Sweep::new("encoders/rle_compress", 64 << 20);
    for bpp in [0u16, 8, 15, 16, 24, 32, 33] {
        let px = bpp_octets(bpp);
        for &(w, h) in &SIZES {
            for kind in 0..IMAGE_KINDS {
                let mut img = image_bytes(w * h, px, kind, 99);
                if bpp == 15 {
                    for p in img.chunks_exact_mut(2) {
                        p[1] &= 0x7F;
                    }
                }
                s.case(&format!("rle {bpp}bpp {w}x{h} kind {kind}"), &[], || {
                    match rdpkit::display::rle_compress(&img, w, h, bpp) {
                        Ok(c) => {
                            if !matches!(bpp, 8 | 15 | 16 | 24) {
                                return Some("an unsupported depth was accepted".into());
                            }
                            // The documented bound: at most the input plus three octets per 65,535
                            // literal pixels (plus slack of one for a lone trailing order).
                            let bound = img.len() + 3 * (w * h / 65_535 + 1) + 16;
                            if c.len() > bound {
                                return Some(format!("{} octets from {}", c.len(), img.len()));
                            }
                            None
                        }
                        Err(_) => None,
                    }
                });
            }
        }
    }
    for (w, h) in [
        (0usize, 0usize),
        (0, 9),
        (9, 0),
        (usize::MAX, 2),
        (65_536, 65_536),
        (1 << 13, 1 << 13),
    ] {
        for len in [0usize, 1, 3, 100] {
            let buf = vec![1u8; len];
            s.case(&format!("rle hostile {w}x{h} len {len}"), &[], || {
                for bpp in [8u16, 16, 24] {
                    let _ = rdpkit::display::rle_compress(&buf, w, h, bpp);
                }
                None
            });
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// server_session: the server connection driver against the crate's own client Session
// ---------------------------------------------------------------------------------------------

use rdpkit::credssp::{AuthInputs, CredSsp, CredSspConfig, Credentials, SecretKey, ntowf_v2};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, NtlmServerConfig,
};
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{Password, SEC_AUTODETECT_REQ};
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KeyboardEvent, PointerEvent, SlowPathEvent,
};
use rdpkit::mcs::ConnectInitial;
use rdpkit::security::{
    EncryptionMethod, RSA_MAGIC, certificate_signing_block, terminal_services_signing_key,
};
use rdpkit::server_session::{
    PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX, PROTOCOL_RDP, PROTOCOL_SSL, ServerConfig, ServerSession,
    ServerState, StandardSecurity,
};
use rdpkit::session::{Config, Session, State, client_info};
use rdpkit::update::PDUTYPE2_POINTER;
use rdpkit::x224::{ConnectionRequest, NegReq};

/// MS-RDPBCGR 4.1.3, 416 octets: the Connect Initial, with the channels rdpdr, cliprdr, rdpsnd.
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

const TS_PRIVATE_EXPONENT: &str = "
87 a7 19 32 da 11 87 55 58 00 16 16 25 65 68 f8 24 3e e6 fa e9 67 49 94 cf 92 cc 33 99 e8 08 60
17 9a 12 9f 24 dd b1 24 99 c7 3a b8 0a 7b 0d dd 35 07 79 17 0b 51 9b b3 c7 10 01 13 e7 3f f3 5f";

fn ss_client_random() -> [u8; 32] {
    core::array::from_fn(|i| {
        u8::try_from(i)
            .expect("small")
            .wrapping_mul(7)
            .wrapping_add(0xA1)
    })
}

fn ss_server_random() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i).expect("small") ^ 0x5C)
}

fn ss_certificate() -> Vec<u8> {
    let mut c = Vec::new();
    for v in [1u32, 1, 1] {
        c.extend(v.to_le_bytes());
    }
    c.extend(6u16.to_le_bytes());
    c.extend(0x5cu16.to_le_bytes());
    for v in [RSA_MAGIC, 72, 512, 63, 0x0001_0001] {
        c.extend(v.to_le_bytes());
    }
    c.extend(hx(KEY_MODULUS));
    c.extend([0u8; 8]);
    let signed = c.clone();
    let ts = terminal_services_signing_key();
    let key = RsaPrivateKey::new(ts.modulus(), &hx(TS_PRIVATE_EXPONENT)).expect("ts key");
    let sig = key
        .private_op(&certificate_signing_block(&signed))
        .expect("sign");
    c.extend(8u16.to_le_bytes());
    c.extend(72u16.to_le_bytes());
    c.extend(sig);
    c.extend([0u8; 8]);
    c
}

fn ss_standard(method: EncryptionMethod, level: u32) -> StandardSecurity {
    StandardSecurity {
        method,
        level,
        server_random: ss_server_random(),
        certificate: ss_certificate(),
        private_key: server_key(),
    }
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

struct SsAccounts(Vec<Credentials>);

impl CredentialLookup for SsAccounts {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        self.0
            .iter()
            .find(|c| c.user() == user && c.domain() == domain)
            .map(ntowf_v2)
    }
}

fn ss_credssp_public_key() -> Vec<u8> {
    (0..70u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
        .collect()
}

fn ss_credssp_pair() -> (CredSsp, CredSspServer) {
    let alice = Credentials::new("DOM", "alice", "hunter2-DISTINCT");
    let server = CredSspServer::new(CredSspServerConfig {
        version: 6,
        public_key: ss_credssp_public_key(),
        ntlm: Some(NtlmServerConfig {
            lookup: Box::new(SsAccounts(vec![alice])),
            server_challenge: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            timestamp: Some(0x01d0_0000_0000_0000),
            nb_computer_name: "SRV".into(),
            nb_domain_name: "DOM".into(),
            version: None,
            require_128bit: true,
        }),
        kerberos: None,
    })
    .expect("credssp server");
    let client = CredSsp::new(CredSspConfig {
        version: 6,
        credentials: Credentials::new("DOM", "alice", "hunter2-DISTINCT"),
        workstation: "WS".into(),
        ntlm_version: None,
        server_public_key: ss_credssp_public_key(),
        client_nonce: [0x5a; 32],
        auth_inputs: AuthInputs {
            client_challenge: [0xaa; 8],
            random_session_key: [0xbb; 16],
            current_time: 0x01d0_0000_0000_0000,
            flags: None,
            with_mic: true,
        },
    })
    .expect("credssp client");
    (client, server)
}

#[derive(Clone, Copy, Debug)]
enum SsKind {
    Tls,
    TlsMessageChannel,
    Standard(EncryptionMethod, u32),
    Hybrid(u32),
}

/// What the server holds at the end of a case, read from its `Debug` output (`rx_octets`).
fn ss_rx_octets(server: &ServerSession) -> usize {
    let d = format!("{server:?}");
    d.split("rx_octets: ")
        .nth(1)
        .and_then(|r| r.split([',', ' ']).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

struct SsRig {
    client: Session,
    server: ServerSession,
    cut: usize,
    kind: SsKind,
    fed: usize,
    server_events: usize,
}

impl SsRig {
    fn new(kind: SsKind, cut: usize) -> Self {
        let (requested, mc, standard) = match kind {
            SsKind::Tls => (PROTOCOL_SSL, false, None),
            SsKind::TlsMessageChannel => (PROTOCOL_SSL, true, None),
            SsKind::Standard(m, l) => (PROTOCOL_RDP, false, Some(ss_standard(m, l))),
            SsKind::Hybrid(p) => (p, false, None),
        };
        let mut client = Session::new(ss_client_config(Some(requested), mc)).expect("client");
        client
            .set_client_info(client_info(
                "DOM",
                "alice",
                Password::new("hunter2-DISTINCT"),
            ))
            .expect("info");
        if standard.is_some() {
            client
                .provide_client_random(ss_client_random())
                .expect("random");
        }
        let server = ServerSession::new(ServerConfig {
            standard_security: standard,
            message_channel: true,
            ..ServerConfig::default()
        })
        .expect("server");
        Self {
            client,
            server,
            cut,
            kind,
            fed: 0,
            server_events: 0,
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

    /// Move octets both ways until neither end has any, the client's through the hook.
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
                let _ = self.client.feed(&p);
            }
            while self.client.poll_event().is_some() {}
            while self.server.poll_event().is_some() {
                self.server_events += 1;
            }
            if moved {
                continue;
            }
            if self.client.state() == State::AwaitSecurityUpgrade
                && self.server.state() == ServerState::AwaitSecurityUpgrade
            {
                if let SsKind::Hybrid(_) = self.kind {
                    self.credssp(hook);
                    let _ = self.client.security_upgrade_done();
                    continue;
                }
                let _ = self.client.security_upgrade_done();
                let _ = self.server.security_upgrade_done();
                continue;
            }
            break;
        }
    }

    /// The CredSSP hand-off: the client's `TSRequest`s through the hook into `credssp_receive`.
    fn credssp(&mut self, hook: &mut Hook<'_>) {
        let (mut cc, cs) = ss_credssp_pair();
        if self.server.attach_credssp(cs).is_err() {
            return;
        }
        let Ok(mut msg) = cc.start() else {
            return;
        };
        for _ in 0..8 {
            let m = hook.msg(&msg);
            match self.server.credssp_receive(&m) {
                Ok(Some(reply)) => match cc.receive(&reply) {
                    Ok(next) => msg = next,
                    Err(_) => return,
                },
                _ => return,
            }
        }
    }
}

fn ss_run(hook: &mut Hook<'_>, kind: SsKind, cut: usize) -> Option<String> {
    let mut r = SsRig::new(kind, cut);
    r.run(hook);
    if hook.is_pristine() {
        assert_eq!(
            r.server.state(),
            ServerState::Active,
            "{kind:?}: not active"
        );
        assert_eq!(r.client.state(), State::Active);
    }
    // Active (or not, after a corruption): traffic both ways, then the end of the session.
    let up: Vec<u8> = pattern(7, 3, 5000);
    let _ = r.client.send_channel("cliprdr", &up);
    let _ = r.client.send_input(InputPduData {
        events: vec![SlowPathEvent {
            event_time: 0,
            event: InputEvent::Scancode(KeyboardEvent {
                flags: 0,
                key_code: 0x1e,
            }),
        }],
    });
    let _ = r.client.send_fast_path_input(&[
        FastPathEvent::Scancode {
            flags: 0,
            key_code: 0x30,
        },
        FastPathEvent::Mouse(PointerEvent {
            flags: 0x0800,
            x: 17,
            y: 23,
        }),
    ]);
    let _ = r.client.request_shutdown();
    let _ = r.server.send_channel("rdpsnd", b"short");
    let _ = r.server.send_channel("rdpdr", &pattern(13, 1, 4000));
    let _ = r
        .server
        .send_fast_path_update(UpdateCode::PointerPosition, &[0x02, 0x01, 0x04, 0x03]);
    let _ = r
        .server
        .send_slow_path_data(PDUTYPE2_POINTER, &[0x00, 0x00, 0x02, 0x01, 0x04, 0x03]);
    let _ = r.server.send_message_channel(SEC_AUTODETECT_REQ, b"opaque");
    r.run(hook);
    let _ = r.server.deny_shutdown();
    let _ = r.client.disconnect();
    r.run(hook);
    let _ = r.server.disconnect();
    let rx = ss_rx_octets(&r.server);
    if rx > 70_000 {
        return Some(format!("{rx} octets buffered by the server"));
    }
    if r.server_events > r.fed + 64 {
        return Some(format!("{} events from {} octets", r.server_events, r.fed));
    }
    None
}

#[test]
fn sweep_server_session_tls() {
    for (label, kind, cut, pct) in [
        ("tls", SsKind::Tls, 0, 60),
        ("tls-msg-channel", SsKind::TlsMessageChannel, 0, 30),
        ("tls-split-1", SsKind::Tls, 1, 8),
        ("tls-split-7", SsKind::Tls, 7, 12),
    ] {
        let name: &'static str = Box::leak(format!("server_session/{label}").into_boxed_str());
        scenario_sweep(name, 32 << 20, pct, None, |h| ss_run(h, kind, cut));
    }
}

// Standard RDP Security: each case does an RSA private operation (about 10 ms in a debug build), so
// each setting is its own test (they run in parallel) and runs a fraction of the knobs.
#[test]
fn sweep_server_session_standard_128_high() {
    let kind = SsKind::Standard(EncryptionMethod::Bit128, 3);
    scenario_sweep("server_session/std-128-high", 32 << 20, 20, None, |h| {
        ss_run(h, kind, 0)
    });
}

#[test]
fn sweep_server_session_standard_128_low() {
    let kind = SsKind::Standard(EncryptionMethod::Bit128, 1);
    scenario_sweep("server_session/std-128-low", 32 << 20, 10, None, |h| {
        ss_run(h, kind, 0)
    });
}

#[test]
fn sweep_server_session_standard_fips() {
    let kind = SsKind::Standard(EncryptionMethod::Fips, 4);
    scenario_sweep("server_session/std-fips", 32 << 20, 10, None, |h| {
        ss_run(h, kind, 0)
    });
}

#[test]
fn sweep_server_session_standard_split_stream() {
    let kind = SsKind::Standard(EncryptionMethod::Bit128, 3);
    scenario_sweep("server_session/std-128-split-5", 32 << 20, 5, None, |h| {
        ss_run(h, kind, 5)
    });
}

#[test]
fn sweep_server_session_credssp_handoff() {
    for (label, kind, pct) in [
        ("hybrid", SsKind::Hybrid(PROTOCOL_HYBRID), 40),
        ("hybrid-ex", SsKind::Hybrid(PROTOCOL_HYBRID_EX), 25),
    ] {
        let name: &'static str = Box::leak(format!("server_session/{label}").into_boxed_str());
        scenario_sweep(name, 32 << 20, pct, None, |h| ss_run(h, kind, 0));
    }
}

/// Storms against a server that is Active, and streams that never complete a PDU.
#[test]
fn sweep_server_session_stream_bombs() {
    let mut s = Sweep::new("server_session/bombs", 96 << 20);
    let active = |kind: SsKind| {
        let mut r = SsRig::new(kind, 0);
        let mut h = Hook::pristine();
        r.run(&mut h);
        assert_eq!(r.server.state(), ServerState::Active);
        r
    };
    // A header that claims 65,535 octets (TPKT) or 32,767 (fast path) and then a drip of junk: the
    // server waits, buffers at most what the header claims, and fails or stays put.
    for (label, head) in [
        ("tpkt-max", vec![0x03u8, 0x00, 0xFF, 0xFF]),
        ("tpkt-4", vec![0x03, 0x00, 0x00, 0x04]),
        ("tpkt-short", vec![0x03, 0x00, 0x00, 0x00]),
        ("fast-max", vec![0x00u8, 0xFF, 0xFF]),
        ("fast-long-form", vec![0x00, 0x80, 0x00]),
        ("fast-0", vec![0x00, 0x00]),
        ("garbage", vec![0xFF, 0xFF, 0xFF, 0xFF]),
    ] {
        s.case(label, &head, || {
            let mut r = active(SsKind::Tls);
            let _ = r.server.feed(&head);
            let junk = vec![0x41u8; 1024];
            for _ in 0..80 {
                let _ = r.server.feed(&junk);
            }
            let rx = ss_rx_octets(&r.server);
            fail_if_over(rx, 70_000, "octets buffered")
        });
        s.case(label, &head, || {
            let mut r = SsRig::new(SsKind::Tls, 0);
            let _ = r.server.feed(&head);
            let junk = vec![0x41u8; 1024];
            for _ in 0..80 {
                let _ = r.server.feed(&junk);
            }
            fail_if_over(ss_rx_octets(&r.server), 70_000, "octets buffered")
        });
    }
    // Ten thousand fast-path input PDUs: events grow with the input and not faster.
    s.case("fast-path input storm", &[], || {
        let mut r = active(SsKind::Tls);
        let one = {
            let mut c = Session::new(ss_client_config(Some(PROTOCOL_SSL), false)).expect("client");
            let _ = &mut c;
            vec![0x04u8, 0x06, 0x00, 0x1E]
        };
        let mut sent = 0usize;
        for _ in 0..10_000 {
            let _ = r.server.feed(&one);
            sent += one.len();
        }
        let mut n = 0usize;
        while r.server.poll_event().is_some() {
            n += 1;
        }
        fail_if_over(n, sent, "events from the storm")
    });
    // A Data First chunk claiming 4 MiB on every static channel, and nothing else: the server may
    // not allocate the claim up front for each channel.
    s.case("channel total-length claims", &[], || {
        let mut r = active(SsKind::Tls);
        let user = r.server.user_channel_id();
        let _ = user;
        for (name, _id) in r.server.static_channels() {
            // CHANNEL_PDU_HEADER: length (total), flags FIRST (0x01), then 8 octets of data.
            let mut chunk = (4u32 * 1024 * 1024).to_le_bytes().to_vec();
            chunk.extend_from_slice(&1u32.to_le_bytes());
            chunk.extend_from_slice(&[0u8; 8]);
            let _ = r.client.send_channel_chunks(&name, &[chunk]);
        }
        let mut h = Hook::pristine();
        r.run(&mut h);
        None
    });
    s.finish();
}

fn fail_if_over(n: usize, limit: usize, what: &str) -> Option<String> {
    (n > limit).then(|| format!("{n} {what}, limit {limit}"))
}

// ---------------------------------------------------------------------------------------------
// rdpdr_server: the server role of the redirection channel, with the crate's client as the peer
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::fsctl::{FsctlReply, FsctlRequest, code as fsctl_code};
use rdpkit::rdpdr::notify::{FileAction, FileNotifyInformation, filter};
use rdpkit::rdpdr::{
    CompletionBody, DriveBackend, DriveSpec, NotifyResult, NtStatus, OpenRequest,
    Policy as RdpdrPolicy, RequestBody, Session as RdpdrSession, WriteOffset, code as rdpdr_code,
};
use rdpkit::rdpdr_server::{
    Server as RdpdrServer, ServerEvent as RdpdrEvent, ServerPolicy as RdpdrServerPolicy,
};

#[derive(Default)]
struct MemDrive {
    files: BTreeMap<String, Vec<u8>>,
}

impl DriveBackend for MemDrive {
    type Handle = String;

    fn open(&mut self, r: &OpenRequest) -> Result<String, NtStatus> {
        let p = r.path.to_backslash_string();
        if r.create_disposition == rdpdr_code::FILE_OPEN
            && !self.files.contains_key(&p)
            && !r.path.is_root()
        {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        if !r.path.is_root() {
            self.files.entry(p.clone()).or_default();
        }
        Ok(p)
    }

    fn close(&mut self, _h: String, _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }

    fn read(&mut self, h: &mut String, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let f = self.files.get(h.as_str()).ok_or(NtStatus::UNSUCCESSFUL)?;
        let at = usize::try_from(offset).unwrap_or(usize::MAX).min(f.len());
        let end = at.saturating_add(length as usize).min(f.len());
        Ok(f[at..end].to_vec())
    }

    fn write(&mut self, h: &mut String, at: WriteOffset, data: &[u8]) -> Result<u32, NtStatus> {
        let f = self
            .files
            .get_mut(h.as_str())
            .ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = match at {
            WriteOffset::At(o) => usize::try_from(o).map_err(|_| NtStatus::UNSUCCESSFUL)?,
            WriteOffset::Append => f.len(),
        };
        if start > 1 << 20 {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        if f.len() < start + data.len() {
            f.resize(start + data.len(), 0);
        }
        f[start..start + data.len()].copy_from_slice(data);
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    fn fsctl(
        &mut self,
        _h: &mut String,
        request: &FsctlRequest,
        _raw: &[u8],
        _max: u32,
    ) -> Result<FsctlReply, NtStatus> {
        match request {
            FsctlRequest::GetCompression => Ok(FsctlReply::Compression(2)),
            FsctlRequest::SetSparse(_) => Ok(FsctlReply::Empty),
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    fn notify_change(
        &mut self,
        _h: &mut String,
        _w: bool,
        _f: u32,
    ) -> Result<NotifyResult, NtStatus> {
        Ok(NotifyResult::Pending)
    }
}

const RDPDR_MAX_OPEN: usize = 4;
const RDPDR_MAX_OUTSTANDING: usize = 6;

struct RdpdrRig {
    srv: RdpdrServer,
    cli: RdpdrSession<MemDrive>,
    events: usize,
    completions: Vec<(u32, CompletionBody)>,
}

impl RdpdrRig {
    fn new() -> Self {
        let srv = RdpdrServer::new(RdpdrServerPolicy {
            user_logged_on: true,
            max_open_files: RDPDR_MAX_OPEN,
            max_outstanding: RDPDR_MAX_OUTSTANDING,
            max_devices: 4,
            max_pdu: 1 << 20,
            request_timeout: Some(5000),
            ..RdpdrServerPolicy::default()
        })
        .expect("server");
        let mut mem = MemDrive::default();
        mem.files
            .insert("\\hello.txt".into(), b"hello world".to_vec());
        let cli = RdpdrSession::new(
            mem,
            RdpdrPolicy::default(),
            vec![DriveSpec {
                device_id: 3,
                name: "Share".into(),
                read_only: false,
            }],
        )
        .expect("client");
        Self {
            srv,
            cli,
            events: 0,
            completions: Vec::new(),
        }
    }

    /// Deliver PDUs to the client and the client's answers (through the hook) to the server.
    fn pump(&mut self, hook: &mut Hook<'_>, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..60 {
            if to_client.is_empty() {
                return;
            }
            let mut to_server = Vec::new();
            for p in to_client.drain(..) {
                if let Ok(o) = self.cli.receive(&p) {
                    to_server.extend(o.send);
                }
            }
            for p in to_server {
                let m = hook.msg(&p);
                if let Ok(o) = self.srv.receive(&m) {
                    self.events += o.events.len();
                    for e in o.events {
                        if let RdpdrEvent::Completion { completion, .. } = e {
                            self.completions
                                .push((completion.completion_id, completion.body));
                        }
                    }
                    to_client.extend(o.send);
                }
            }
        }
    }

    fn request(&mut self, hook: &mut Hook<'_>, file: u32, body: RequestBody) {
        if let Ok((_id, o)) = self.srv.send_request(0, 3, file, body) {
            self.pump(hook, o.send);
        }
    }

    fn file_id(&self) -> u32 {
        self.completions
            .iter()
            .find_map(|(_, b)| match b {
                CompletionBody::Create { file_id, .. } => Some(*file_id),
                _ => None,
            })
            .unwrap_or(1)
    }
}

fn rdpdr_create(path: &str) -> rdpkit::rdpdr::CreateRequest {
    let mut c = rdpkit::rdpdr::CreateRequest {
        desired_access: 0x80,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 7,
        create_disposition: 1,
        create_options: 0,
        path: vec![0, 0],
    };
    c.set_path(path);
    c
}

fn rdpdr_server_run(hook: &mut Hook<'_>) -> Option<String> {
    let mut r = RdpdrRig::new();
    let first = r.srv.start().expect("start").send;
    r.pump(hook, first);
    let after = r.srv.user_logged_on();
    if let Ok(o) = after {
        r.pump(hook, o.send);
    }
    if hook.is_pristine() {
        assert!(r.srv.has_device(3), "the drive was not accepted");
    }
    r.request(hook, 0, RequestBody::Create(rdpdr_create("\\hello.txt")));
    let f = r.file_id();
    r.request(
        hook,
        f,
        RequestBody::Read {
            length: 5,
            offset: 6,
        },
    );
    r.request(
        hook,
        f,
        RequestBody::Write {
            offset: 0,
            data: b"HELLO".to_vec(),
        },
    );
    let req = FsctlRequest::GetCompression;
    r.request(
        hook,
        f,
        RequestBody::DeviceControl {
            output_buffer_length: 2,
            io_control_code: req.control_code(),
            input: req.encode_input().expect("input"),
        },
    );
    r.request(
        hook,
        f,
        RequestBody::DeviceControl {
            output_buffer_length: 0,
            io_control_code: fsctl_code::FSCTL_RECALL_FILE,
            input: vec![],
        },
    );
    r.request(
        hook,
        f,
        RequestBody::QueryInformation {
            class: 4,
            buffer: Vec::new(),
        },
    );
    r.request(
        hook,
        f,
        RequestBody::QueryVolumeInformation {
            class: 1,
            buffer: Vec::new(),
        },
    );
    r.request(
        hook,
        f,
        RequestBody::NotifyChangeDirectory {
            watch_tree: true,
            completion_filter: filter::FILE_NOTIFY_CHANGE_FILE_NAME,
        },
    );
    // The caller completes the held notification with records.
    let changes = [FileNotifyInformation {
        action: FileAction::RenamedOldName,
        file_name: "a.txt".into(),
    }];
    if let Ok(out) = r.cli.complete_notify_changes(3, 8, &changes) {
        let mut to_server = out.send;
        to_server.truncate(4);
        for p in to_server {
            let m = hook.msg(&p);
            if let Ok(o) = r.srv.receive(&m) {
                r.events += o.events.len();
            }
        }
    }
    // Opens beyond the limit, then a close and a timeout poll with the clock going backwards.
    for i in 0..(RDPDR_MAX_OPEN + 3) {
        r.request(
            hook,
            0,
            RequestBody::Create(rdpdr_create(&format!("\\f{i}.txt"))),
        );
    }
    let _ = r.srv.poll_timeouts(1_000_000);
    let _ = r.srv.poll_timeouts(3);
    r.request(hook, f, RequestBody::Close);
    if let Ok(out) = r.cli.remove_drive(3) {
        for p in out.send {
            let m = hook.msg(&p);
            let _ = r.srv.receive(&m);
        }
    }
    let _ = r.srv.terminate();
    if r.srv.open_files() > RDPDR_MAX_OPEN {
        return Some(format!(
            "{} open files, limit {RDPDR_MAX_OPEN}",
            r.srv.open_files()
        ));
    }
    if r.srv.outstanding() > RDPDR_MAX_OUTSTANDING {
        return Some(format!(
            "{} outstanding requests, limit {RDPDR_MAX_OUTSTANDING}",
            r.srv.outstanding()
        ));
    }
    let _ = format!("{:?}", r.srv);
    None
}

#[test]
fn sweep_rdpdr_server() {
    scenario_sweep("rdpdr_server", 32 << 20, 60, None, rdpdr_server_run);
}

/// Storms against a ready server: forged completions for requests that were never sent, floods of
/// device lists, and requests past every limit.
#[test]
fn sweep_rdpdr_server_storms() {
    let mut s = Sweep::new("rdpdr_server/storms", 64 << 20);
    s.case("request limits", &[], || {
        let mut r = RdpdrRig::new();
        let mut h = Hook::pristine();
        let first = r.srv.start().expect("start").send;
        r.pump(&mut h, first);
        if let Ok(o) = r.srv.user_logged_on() {
            r.pump(&mut h, o.send);
        }
        // Reads and writes of every size, on files that do not exist and on one that does.
        r.request(&mut h, 0, RequestBody::Create(rdpdr_create("\\hello.txt")));
        let f = r.file_id();
        for len in [0u32, 1, 4096, 1 << 20, u32::MAX] {
            let _ = r.srv.send_request(
                0,
                3,
                f,
                RequestBody::Read {
                    length: len,
                    offset: u64::MAX,
                },
            );
        }
        for len in [0usize, 1, 4096, 1 << 20, (1 << 20) + 1] {
            let _ = r.srv.send_request(
                0,
                3,
                f,
                RequestBody::Write {
                    offset: u64::MAX,
                    data: vec![1; len],
                },
            );
        }
        // Past max_outstanding: refused, never queued.
        let mut accepted = 0;
        for _ in 0..1000 {
            if r.srv.send_request(0, 3, f, RequestBody::Close).is_ok() {
                accepted += 1;
            }
            if r.srv.outstanding() > RDPDR_MAX_OUTSTANDING {
                return Some(format!("{} outstanding", r.srv.outstanding()));
            }
        }
        let _ = accepted;
        // Forged completions: every completion id, every device id, unrelated file ids.
        for id in 0..400u32 {
            let mut p = b"rDIc".to_vec();
            p.extend_from_slice(&3u32.to_le_bytes());
            p.extend_from_slice(&id.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes());
            p.extend_from_slice(&pattern(3, id as usize, 12));
            let _ = r.srv.receive(&p);
        }
        None
    });
    s.case("device list flood", &[], || {
        let mut r = RdpdrRig::new();
        let mut h = Hook::pristine();
        let first = r.srv.start().expect("start").send;
        r.pump(&mut h, first);
        // A device list claiming 2^32 - 1 devices, and one with 5,000 real entries.
        for count in [0u32, 1, 4, 5, 1000, u32::MAX] {
            let mut p = b"rDAD".to_vec();
            p.extend_from_slice(&count.to_le_bytes());
            for d in 0..count.min(5000) {
                p.extend_from_slice(&8u32.to_le_bytes());
                p.extend_from_slice(&(100 + d).to_le_bytes());
                p.extend_from_slice(b"X:\0\0\0\0\0\0");
                p.extend_from_slice(&0u32.to_le_bytes());
            }
            let _ = r.srv.receive(&p);
            if r.srv.devices().count() > 4 {
                return Some(format!("{} devices, limit 4", r.srv.devices().count()));
            }
        }
        None
    });
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// rail_server and the window order encoders
// ---------------------------------------------------------------------------------------------

mod rail_sweeps {
    use super::{Hook, Sweep, scenario_sweep};
    use rdpkit::rail::*;
    use rdpkit::rail_server::{RailServer, ServerPolicy, ServerState};

    const MAX_PENDING: usize = 3;
    const MAX_WINDOWS: usize = 6;
    const MAX_ICONS: usize = 4;

    fn ws(s: &str) -> WString {
        WString::from_text(s)
    }

    fn win(id: u32) -> WindowInfo {
        WindowInfo {
            window_id: id,
            is_new: true,
            show_state: Some(5),
            title: Some(ws("w")),
            window_offset: Some((10, 20)),
            window_size: Some((300, 200)),
            ..WindowInfo::default()
        }
    }

    fn icon(cache_id: u8, entry: u16, side: u16) -> IconInfo {
        IconInfo {
            cache_entry: entry,
            cache_id,
            bpp: 32,
            width: side,
            height: side,
            color_table: None,
            bits_mask: vec![0; 2],
            bits_color: vec![1; 16],
        }
    }

    fn exec(flags: u16, name: &str) -> ClientExec {
        ClientExec {
            flags,
            exe_or_file: ws(name),
            working_dir: WString::default(),
            arguments: WString::default(),
        }
    }

    fn rect(l: u16, t: u16, r: u16, b: u16) -> Rect16 {
        Rect16 {
            left: l,
            top: t,
            right: r,
            bottom: b,
        }
    }

    fn client_pdus() -> Vec<ClientPdu> {
        let mut v = vec![
            ClientPdu::Status(ClientStatus { flags: 7 }),
            ClientPdu::Exec(exec(0, "calc.exe")),
            ClientPdu::Exec(exec(1, "notepad.exe")),
            ClientPdu::Exec(exec(0, "c:\\a\\b.exe")),
            ClientPdu::Exec(exec(0, "over-the-cap.exe")),
        ];
        for p in [
            ClientSysParam::DragFullWindows(true),
            ClientSysParam::WorkArea(rect(0, 0, 1024, 768)),
            ClientSysParam::CaretWidth(2),
            ClientSysParam::StickyKeys(3),
            ClientSysParam::FilterKeys(FilterKeys {
                flags: 1,
                wait_time: 2,
                delay_time: 3,
                repeat_time: 4,
                bounce_time: 5,
            }),
            ClientSysParam::HighContrast(HighContrast {
                flags: 1,
                color_scheme: ws("scheme"),
            }),
            ClientSysParam::ClosedCaption { param: 1, value: 2 },
            ClientSysParam::AppsUseLightTheme(true),
        ] {
            v.push(ClientPdu::SysParam(p));
        }
        v.extend([
            ClientPdu::Activate {
                window_id: 1,
                enabled: true,
            },
            ClientPdu::SysMenu(SysMenu {
                window_id: 1,
                left: 4,
                top: 5,
            }),
            ClientPdu::SysCommand(SysCommand {
                window_id: 1,
                command: 0xF020,
            }),
            ClientPdu::NotifyEvent(NotifyEvent {
                window_id: 1,
                notify_icon_id: 1,
                message: 0x201,
            }),
            ClientPdu::GetAppId { window_id: 1 },
            ClientPdu::WindowMove(WindowRect {
                window_id: 1,
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            }),
            ClientPdu::WindowSnap(WindowRect {
                window_id: 2,
                left: -5,
                top: -5,
                right: 100,
                bottom: 100,
            }),
            ClientPdu::LangBar { status: 1 },
            ClientPdu::LanguageImeInfo(LanguageImeInfo {
                profile_type: 1,
                language_id: 0x409,
                language_profile_clsid: Guid([1; 16]),
                profile_guid: Guid([2; 16]),
                keyboard_layout: 0x0409_0409,
            }),
            ClientPdu::Compartment(Compartment {
                ime_state: 1,
                ime_conv_mode: 2,
                ime_sentence_mode: 3,
                kana_mode: 4,
            }),
            ClientPdu::Cloak {
                window_id: 1,
                cloaked: true,
            },
            ClientPdu::TextScale { factor: 150 },
            ClientPdu::CaretBlink { rate: 500 },
        ]);
        v
    }

    fn rail_run(hook: &mut Hook<'_>) -> Option<String> {
        let mut s = RailServer::new(ServerPolicy {
            build_number: 0x1771,
            exec_timeout_ms: Some(1000),
            max_pending_exec: MAX_PENDING,
            max_windows: MAX_WINDOWS,
            max_notify_icons: MAX_ICONS,
            ..ServerPolicy::default()
        });
        let base = level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED;
        let mut c = RailClient::new(Policy {
            build_number: 0x4a61,
            rail_level: base,
            server_rail_level: base,
            ..Policy::default()
        });
        s.confirm_active(
            &RemoteProgramsCaps {
                rail_support_level: base,
            },
            &WindowListCaps {
                wnd_support_level: window_level::SUPPORTED_EX,
                num_icon_caches: 3,
                num_icon_cache_entries: 12,
            },
            false,
        )
        .expect("caps");
        let hs = s.start(10).expect("start");
        c.start(10).expect("client start");
        if let Ok(out) = c.receive_octets(11, &hs) {
            for m in out.send {
                let m = hook.msg(&m);
                let _ = s.receive_octets(12, &m);
            }
        }
        // The desktop synchronisation and some windows, icons and notification icons.
        let _ = s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
            hooked: true,
            arc_began: true,
            ..MonitoredDesktop::default()
        }));
        let _ = s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
            arc_completed: true,
            ..MonitoredDesktop::default()
        }));
        for id in 1..=(MAX_WINDOWS as u32 + 3) {
            let _ = s.window_order(&WindowOrder::Window(win(id)));
        }
        for n in 1..=(MAX_ICONS as u32 + 2) {
            let _ = s.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
                window_id: 1,
                notify_icon_id: n,
                is_new: true,
                version: Some(3),
                tool_tip: Some(ws("tip")),
                info_tip: None,
                state: Some(0),
                icon: Some(icon(1, n as u16, 2)),
                cached_icon: None,
            }));
        }
        let _ = s.cloak_changed(1, true);
        for (k, pdu) in client_pdus().iter().enumerate() {
            let Ok(bytes) = pdu.encode() else {
                continue;
            };
            let m = hook.msg(&bytes);
            let _ = s.receive(100 + k as u64, &m);
            if k % 4 == 3 {
                let _ = s.send(&ServerPdu::ExecResult(ExecResult {
                    flags: 0,
                    exec_result: 0,
                    raw_result: 0,
                    exe_or_file: ws("calc.exe"),
                }));
                let _ = s.poll(100 + k as u64 * 10_000);
                let _ = s.poll(1);
            }
            if s.pending_executions() > MAX_PENDING {
                return Some(format!("{} pending executions", s.pending_executions()));
            }
        }
        let _ = s.window_order(&WindowOrder::DeletedWindow { window_id: 1 });
        let _ = s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
            hooked: false,
            ..MonitoredDesktop::default()
        }));
        if s.window_count() > MAX_WINDOWS {
            return Some(format!("{} windows, limit {MAX_WINDOWS}", s.window_count()));
        }
        if s.notify_icon_count() > MAX_ICONS {
            return Some(format!(
                "{} notification icons, limit {MAX_ICONS}",
                s.notify_icon_count()
            ));
        }
        if hook.is_pristine() {
            assert_ne!(s.state(), ServerState::Failed);
        }
        let _ = format!("{s:?}");
        None
    }

    #[test]
    fn sweep_rail_server() {
        scenario_sweep("rail_server", 16 << 20, 80, None, rail_run);
    }

    /// The window order encoders with hostile content.
    #[test]
    fn sweep_rail_server_window_order_builders() {
        let mut s = Sweep::new("rail_server/builders", 64 << 20);
        s.case("hostile window orders", &[], || {
            let mut srv = RailServer::new(ServerPolicy::default());
            let base = level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED;
            let _ = srv.confirm_active(
                &RemoteProgramsCaps {
                    rail_support_level: base,
                },
                &WindowListCaps {
                    wnd_support_level: window_level::SUPPORTED_EX,
                    num_icon_caches: 3,
                    num_icon_cache_entries: 12,
                },
                true,
            );
            let _ = srv.start(0);
            for units in [0usize, 1, 519, 520, 521, 4096, 65_535, 65_536, 100_000] {
                let big = WString::new(vec![0x41; units]);
                let w = WindowInfo {
                    title: Some(big.clone()),
                    overlay_description: Some(big),
                    ..win(9)
                };
                let _ = srv.window_order(&WindowOrder::Window(w));
            }
            for n in [0usize, 1, 100, 1000, 70_000] {
                let rects = vec![rect(0, u16::MAX, 1, 0); n];
                let w = WindowInfo {
                    window_rects: Some(rects.clone()),
                    visibility_rects: Some(rects),
                    ..win(8)
                };
                let _ = srv.window_order(&WindowOrder::Window(w));
            }
            for (side, bpp) in [
                (0u16, 32u8),
                (1, 0),
                (32, 32),
                (33, 32),
                (96, 24),
                (97, 32),
                (u16::MAX, 32),
                (16, 255),
            ] {
                for masks in [0usize, 1, 100, 65_536] {
                    let ic = IconInfo {
                        bits_mask: vec![0; masks],
                        bits_color: vec![1; masks],
                        bpp,
                        ..icon(1, 1, side)
                    };
                    let _ = srv.window_order(&WindowOrder::Window(WindowInfo { ..win(7) }));
                    let _ = srv.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
                        window_id: 7,
                        notify_icon_id: 1,
                        is_new: true,
                        version: None,
                        tool_tip: None,
                        info_tip: None,
                        state: None,
                        icon: Some(ic),
                        cached_icon: None,
                    }));
                }
            }
            for id in [0u32, 1, u32::MAX] {
                let _ = srv.window_order(&WindowOrder::DeletedWindow { window_id: id });
                let _ = srv.cloak_changed(id, true);
                let _ = srv.cloak_changed(id, false);
            }
            None
        });
        s.finish();
    }
}

// ---------------------------------------------------------------------------------------------
// rdpsnd::SndServer, the channel and the UDP paths
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpsnd::{
    AudioFormat, Formats as SndFormats, QualityMode, SealedWave, ServerEvent as SndServerEvent,
    ServerPolicy as SndServerPolicy, ServerState as SndServerState, SndError, SndPdu, SndServer,
    TSSNDCAPS_ALIVE as SND_ALIVE, Training, UdpServerPolicy, WaveCipher, WaveConfirm,
};

struct XorCipher;

impl WaveCipher for XorCipher {
    fn seal(
        &mut self,
        seed: &[u8; 32],
        block_no: u8,
        audio: &[u8],
    ) -> Result<SealedWave, SndError> {
        Ok(SealedWave {
            data: audio.iter().map(|b| b ^ 0x5a).collect(),
            signature: rdpkit::rdpsnd::frag_signature(seed, block_no, audio),
        })
    }
}

fn snd_server_formats() -> Vec<AudioFormat> {
    vec![
        AudioFormat::pcm(2, 22050, 16).expect("pcm"),
        AudioFormat::pcm(2, 44100, 16).expect("pcm"),
    ]
}

fn snd_server_policy(version: u16, udp: bool) -> SndServerPolicy {
    let mut u = UdpServerPolicy::new([0x5a; 32]);
    u.training_timeout_ms = Some(1000);
    u.training_retries = 1;
    u.fragment_size = 10;
    SndServerPolicy {
        version,
        formats: snd_server_formats(),
        last_block_confirmed: 255,
        training_data: vec![0x11; 16],
        formats_timeout_ms: Some(5000),
        quality_timeout_ms: Some(1000),
        training_timeout_ms: Some(1000),
        max_formats: 8,
        max_unconfirmed: 4,
        udp: udp.then_some(u),
    }
}

/// The client's reply, quality mode, training confirms (channel and UDP), wave confirms, a UDP
/// datagram carrying each kind. Every client message is run on both receive paths (the channel and
/// the datagram): the wrong path is an error, never a panic.
fn snd_server_run(hook: &mut Hook<'_>, version: u16, udp: bool) -> Option<String> {
    let mut s = SndServer::new(snd_server_policy(version, udp)).expect("server");
    let first = s.start(0).expect("start");
    let _ = first.encode().expect("formats encode");
    let both = |hook: &mut Hook<'_>, s: &mut SndServer, bytes: &[u8], now: u32| {
        let m = hook.msg(bytes);
        let _ = s.receive(&m, now);
        let _ = s.receive_udp(&m, now);
    };
    let reply = SndPdu::Formats(SndFormats {
        flags: SND_ALIVE,
        volume: 0,
        pitch: 0,
        dgram_port: if udp { 3389 } else { 0 },
        last_block_confirmed: 0,
        version,
        formats: snd_server_formats(),
    })
    .encode()
    .expect("reply");
    both(hook, &mut s, &reply, 1);
    both(
        hook,
        &mut s,
        &SndPdu::QualityMode(QualityMode::Dynamic)
            .encode()
            .expect("quality"),
        2,
    );
    // The Training PDU the server sent, confirmed on whichever path it went.
    let training = Training::new(2, vec![0x11; 16]).expect("training");
    both(
        hook,
        &mut s,
        &SndPdu::Training(training.confirm())
            .encode()
            .expect("confirm"),
        3,
    );
    let _ = s.poll(1000);
    let _ = s.poll(3000);
    both(
        hook,
        &mut s,
        &SndPdu::Training(training.confirm())
            .encode()
            .expect("confirm"),
        4,
    );
    for k in 0..3u8 {
        let _ = s.send_sample(10 + u32::from(k), 0, &[k; 40]);
        let _ = s.send_sample_udp(20 + u32::from(k), 0, &[k; 33]);
        let _ = s.send_sample_encrypted(30 + u32::from(k), 0, &[k; 17], &mut XorCipher);
        both(
            hook,
            &mut s,
            &SndPdu::WaveConfirm(WaveConfirm {
                timestamp: 10 + u16::from(k),
                block_no: k,
            })
            .encode()
            .expect("wave confirm"),
            40,
        );
    }
    let _ = s.crypt_key_failed(50);
    let _ = s.close();
    if s.unconfirmed() > 4 {
        return Some(format!("{} unconfirmed samples, limit 4", s.unconfirmed()));
    }
    let _ = format!("{s:?}");
    None
}

#[test]
fn sweep_rdpsnd_server_channel_and_udp() {
    for (label, version, udp) in [
        ("v8-channel", 8u16, false),
        ("v8-udp", 8, true),
        ("v2-udp", 2, true),
        ("v5-udp", 5, true),
    ] {
        let name: &'static str = Box::leak(format!("rdpsnd_server/{label}").into_boxed_str());
        scenario_sweep(name, 8 << 20, 100, None, |h| {
            snd_server_run(h, version, udp)
        });
    }
}

#[test]
fn sweep_rdpsnd_server_hostile_samples() {
    let mut s = Sweep::new("rdpsnd_server/samples", 64 << 20);
    for udp_frag in [0usize, 1, 2, 10, 1200, usize::MAX] {
        for len in [
            0usize, 1, 7, 10, 11, 1200, 65_527, 65_528, 65_535, 65_536, 200_000,
        ] {
            s.case(&format!("fragment {udp_frag} sample {len}"), &[], || {
                let mut u = UdpServerPolicy::new([1; 32]);
                u.fragment_size = udp_frag;
                u.training_timeout_ms = Some(10);
                let mut srv = SndServer::new(SndServerPolicy {
                    udp: Some(u),
                    ..snd_server_policy(8, true)
                })
                .expect("server");
                let _ = srv.start(0);
                let reply = SndPdu::Formats(SndFormats {
                    flags: SND_ALIVE,
                    volume: 0,
                    pitch: 0,
                    dgram_port: 3389,
                    last_block_confirmed: 0,
                    version: 8,
                    formats: snd_server_formats(),
                })
                .encode()
                .expect("reply");
                let _ = srv.receive(&reply, 1);
                let _ = srv.receive(
                    &SndPdu::QualityMode(QualityMode::High).encode().expect("q"),
                    2,
                );
                let t = Training::new(2, vec![0x11; 16]).expect("training");
                let _ = srv.receive_udp(&SndPdu::Training(t.confirm()).encode().expect("c"), 3);
                let sample = vec![0xAB; len];
                if let Ok(pdus) = srv.send_sample_udp(4, 0, &sample) {
                    let n = pdus.iter().map(Vec::len).sum::<usize>();
                    if n > len * 2 + 64 * pdus.len().max(1) + 8 {
                        return Some(format!("{n} octets sent for a {len} octet sample"));
                    }
                }
                let _ = srv.send_sample_encrypted(5, 0, &sample, &mut XorCipher);
                let _ = srv.send_sample(6, 0, &sample);
                if matches!(srv.state(), SndServerState::Idle) {
                    return Some("a started server is idle".into());
                }
                let _ = SndServerEvent::UdpReady;
                None
            });
        }
    }
    s.finish();
}

// ---------------------------------------------------------------------------------------------
// rpce, tsgu_rpc, rdgudp, ndr
// ---------------------------------------------------------------------------------------------

mod rpc_sweeps {
    use super::{Hook, Rng, Sweep, pattern, scenario_sweep, sweep_seeds};
    use rdpkit::Error;
    use rdpkit::ndr;
    use rdpkit::rdgudp;
    use rdpkit::rpce::{
        AUTHN_LEVEL_PKT_PRIVACY, AUTHN_WINNT, Auth, AuthStep, AuthTrailer, BindAckBody, BindBody,
        Body, CallKind, Client, ClientConfig, ContextElement, ContextResult, NDR_SYNTAX,
        PFC_FIRST_FRAG, PFC_LAST_FRAG, PFC_OBJECT_UUID, Pdu, RESULT_ACCEPTANCE,
        RESULT_NEGOTIATE_ACK, SyntaxId, Uuid,
    };
    use rdpkit::tsgu::Opaque;
    use rdpkit::tsgu_rpc::{
        Call, ContextHandle, EndpointInfo, Event as TsgEvent, InitialPacket, MessageBody,
        MsgResponse, PacketAuth, PacketReauth, PacketResponse, QuarEncResponse, QuarRequest,
        RedirectionFlags, Return, StringMessage, TS_PROXY_INTERFACE, TsProxyClient, TsProxyConfig,
        TsgPacket, VersionCaps,
    };

    // ---- rpce ------------------------------------------------------------------------------

    fn bind_ack(call_id: u32, features: Option<u16>, auth: Option<Vec<u8>>) -> Vec<u8> {
        let mut results = vec![ContextResult {
            result: RESULT_ACCEPTANCE,
            reason: 0,
            transfer_syntax: NDR_SYNTAX,
        }];
        if let Some(f) = features {
            results.push(ContextResult {
                result: RESULT_NEGOTIATE_ACK,
                reason: f,
                transfer_syntax: SyntaxId::new(Uuid([0; 16]), 0, 0),
            });
        }
        Pdu {
            pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
            call_id,
            body: Body::BindAck(BindAckBody {
                max_xmit_frag: 5840,
                max_recv_frag: 5840,
                assoc_group_id: 0x1234,
                sec_addr: b"443\0".to_vec(),
                results,
            }),
            auth: auth.map(|t| AuthTrailer {
                auth_type: AUTHN_WINNT,
                auth_level: AUTHN_LEVEL_PKT_PRIVACY,
                context_id: 1,
                token: t,
            }),
        }
        .encode()
        .expect("bind ack")
    }

    fn response(call_id: u32, flags: u8, stub: &[u8]) -> Vec<u8> {
        Pdu {
            pfc_flags: flags,
            call_id,
            body: Body::Response {
                alloc_hint: u32::try_from(stub.len()).unwrap_or(u32::MAX),
                context_id: 0,
                cancel_count: 0,
                stub: stub.to_vec(),
            },
            auth: None,
        }
        .encode()
        .expect("response")
    }

    fn all_pdus() -> Vec<Pdu> {
        let iface = TS_PROXY_INTERFACE;
        let bind = BindBody {
            max_xmit_frag: 5840,
            max_recv_frag: 5840,
            assoc_group_id: 0,
            contexts: vec![
                ContextElement {
                    id: 0,
                    abstract_syntax: iface,
                    transfer_syntaxes: vec![NDR_SYNTAX],
                },
                ContextElement {
                    id: 1,
                    abstract_syntax: iface,
                    transfer_syntaxes: vec![NDR_SYNTAX, NDR_SYNTAX],
                },
            ],
        };
        let ack = BindAckBody {
            max_xmit_frag: 5840,
            max_recv_frag: 5840,
            assoc_group_id: 7,
            sec_addr: b"443\0".to_vec(),
            results: vec![ContextResult {
                result: RESULT_ACCEPTANCE,
                reason: 0,
                transfer_syntax: NDR_SYNTAX,
            }],
        };
        let trailer = Some(AuthTrailer {
            auth_type: AUTHN_WINNT,
            auth_level: AUTHN_LEVEL_PKT_PRIVACY,
            context_id: 1,
            token: vec![7; 40],
        });
        let mk = |pfc_flags: u8, body: Body, auth: Option<AuthTrailer>| Pdu {
            pfc_flags,
            call_id: 9,
            body,
            auth,
        };
        vec![
            mk(3, Body::Bind(bind.clone()), None),
            mk(3, Body::Bind(bind.clone()), trailer.clone()),
            mk(3, Body::AlterContext(bind), trailer.clone()),
            mk(3, Body::BindAck(ack.clone()), None),
            mk(3, Body::BindAck(ack.clone()), trailer.clone()),
            mk(3, Body::AlterContextResp(ack), trailer.clone()),
            mk(
                3,
                Body::BindNak {
                    reason: 4,
                    versions: vec![(5, 0), (5, 1)],
                    extended_error: None,
                },
                None,
            ),
            mk(
                3,
                Body::BindNak {
                    reason: 0,
                    versions: vec![],
                    extended_error: Some(vec![1; 30]),
                },
                None,
            ),
            mk(3, Body::Auth3, trailer.clone()),
            mk(
                3 | PFC_OBJECT_UUID,
                Body::Request {
                    alloc_hint: 10,
                    context_id: 0,
                    opnum: 3,
                    object: Some(Uuid([9; 16])),
                    stub: vec![1; 10],
                },
                None,
            ),
            mk(
                3,
                Body::Request {
                    alloc_hint: 100,
                    context_id: 0,
                    opnum: 3,
                    object: None,
                    stub: vec![2; 100],
                },
                trailer.clone(),
            ),
            mk(
                3,
                Body::Response {
                    alloc_hint: 5,
                    context_id: 0,
                    cancel_count: 0,
                    stub: vec![3; 5],
                },
                trailer,
            ),
            mk(
                3,
                Body::Fault {
                    alloc_hint: 0,
                    context_id: 0,
                    cancel_count: 1,
                    status: 0x1C01_0003,
                    has_extended_error: false,
                },
                None,
            ),
            mk(3, Body::Shutdown, None),
            mk(3, Body::CoCancel, None),
            mk(3, Body::Orphaned, None),
        ]
    }

    #[test]
    fn sweep_rpce_pdu_decoder() {
        let seeds: Vec<Vec<u8>> = all_pdus()
            .iter()
            .map(|p| p.encode().expect("pdu"))
            .collect();
        sweep_seeds("rpce/pdu", 8 << 20, 100, &seeds, |_i, b| {
            let _ = Pdu::frame_len(b);
            let _ = Pdu::auth_layout(b);
            if let Ok(p) = Pdu::decode(b) {
                // What decodes encodes, and encodes to something that decodes to the same value.
                if let Ok(again) = p.encode() {
                    return match Pdu::decode(&again) {
                        Ok(q) if q == p => None,
                        _ => Some("a decoded PDU does not survive re-encoding".into()),
                    };
                }
            }
            None
        });
    }

    /// Three-leg security provider whose checks return errors (the crate's own test one asserts).
    struct Toy;

    impl Auth for Toy {
        fn auth_type(&self) -> u8 {
            AUTHN_WINNT
        }
        fn level(&self) -> u8 {
            AUTHN_LEVEL_PKT_PRIVACY
        }
        fn context_id(&self) -> u32 {
            1
        }
        fn initiate(&mut self) -> Result<Vec<u8>, Error> {
            Ok(b"NEGOTIATE".to_vec())
        }
        fn step(&mut self, server_token: &[u8]) -> Result<AuthStep, Error> {
            if server_token == b"CHALLENGE" {
                Ok(AuthStep::Auth3(b"AUTHENTICATE".to_vec()))
            } else {
                Err(Error::Invalid("challenge"))
            }
        }
        fn token_len(&self) -> usize {
            8
        }
        fn protect(
            &mut self,
            header: &[u8],
            body: &mut [u8],
            trailer: &[u8],
            token: &mut [u8],
        ) -> Result<(), Error> {
            let sum: u64 = header.iter().chain(trailer).map(|b| u64::from(*b)).sum();
            for b in body.iter_mut() {
                *b ^= 0x5A;
            }
            token.copy_from_slice(&sum.to_le_bytes());
            Ok(())
        }
        fn unprotect(
            &mut self,
            header: &[u8],
            body: &mut [u8],
            trailer: &[u8],
            token: &[u8],
        ) -> Result<(), Error> {
            let sum: u64 = header.iter().chain(trailer).map(|b| u64::from(*b)).sum();
            if token != sum.to_le_bytes() {
                return Err(Error::Invalid("signature"));
            }
            for b in body.iter_mut() {
                *b ^= 0x5A;
            }
            Ok(())
        }
    }

    const RPC_MAX_STUB: usize = 1 << 16;
    const RPC_MAX_CALLS: usize = 4;

    fn rpc_cfg() -> ClientConfig {
        let mut c = ClientConfig::new(TS_PROXY_INTERFACE);
        c.max_stub = RPC_MAX_STUB;
        c.max_calls = RPC_MAX_CALLS;
        c.max_recv_frag = 1024;
        c
    }

    /// The server side of a plain bind, calls answered in fragments (one a pipe), a fault, a shutdown.
    fn rpce_run(hook: &mut Hook<'_>, auth: bool) -> Option<String> {
        let mut c =
            Client::new(rpc_cfg(), if auth { Some(Box::new(Toy)) } else { None }).expect("client");
        let _ = c.start().expect("start");
        let mut events = 0usize;
        let mut feed = |c: &mut Client, hook: &mut Hook<'_>, m: &[u8]| {
            let m = hook.msg(m);
            if let Ok(o) = c.feed(&m) {
                events += o.events.len();
                return o.send.len();
            }
            0
        };
        let token = auth.then(|| b"CHALLENGE".to_vec());
        feed(&mut c, hook, &bind_ack(1, Some(3), token));
        // Calls: a normal one, a pipe, one with a large stub, and more than the cap.
        let mut ids = Vec::new();
        for (op, len, kind) in [
            (1u16, 20usize, CallKind::Normal),
            (2, 50, CallKind::Pipe),
            (3, 3000, CallKind::Normal),
            (4, 1, CallKind::Normal),
            (5, 1, CallKind::Normal),
        ] {
            if let Ok((id, _wire)) = c.call(op, &pattern(3, 1, len), kind) {
                ids.push(id);
            }
        }
        let id = |n: usize| ids.get(n).copied().unwrap_or(2 + n as u32);
        feed(
            &mut c,
            hook,
            &response(id(0), PFC_FIRST_FRAG, &pattern(5, 1, 400)),
        );
        feed(
            &mut c,
            hook,
            &response(id(0), PFC_LAST_FRAG, &pattern(5, 2, 100)),
        );
        feed(&mut c, hook, &response(id(1), PFC_FIRST_FRAG, b"pipe one"));
        feed(&mut c, hook, &response(id(1), 0, b"pipe two"));
        feed(&mut c, hook, &response(id(1), PFC_LAST_FRAG, b"pipe end"));
        feed(&mut c, hook, &response(id(2), 3, &pattern(9, 4, 900)));
        let fault = Pdu {
            pfc_flags: 3,
            call_id: id(3),
            body: Body::Fault {
                alloc_hint: 0,
                context_id: 0,
                cancel_count: 0,
                status: 0x1C01_0003,
                has_extended_error: false,
            },
            auth: None,
        }
        .encode()
        .expect("fault");
        feed(&mut c, hook, &fault);
        let shutdown = Pdu {
            pfc_flags: 3,
            call_id: 0,
            body: Body::Shutdown,
            auth: None,
        }
        .encode()
        .expect("shutdown");
        feed(&mut c, hook, &shutdown);
        if c.calls_in_flight() > RPC_MAX_CALLS {
            return Some(format!("{} calls in flight", c.calls_in_flight()));
        }
        let _ = format!("{c:?}");
        let _ = events;
        None
    }

    #[test]
    fn sweep_rpce_client() {
        scenario_sweep("rpce/client", 16 << 20, 100, None, |h| rpce_run(h, false));
        scenario_sweep("rpce/client-auth", 16 << 20, 100, None, |h| {
            rpce_run(h, true)
        });
    }

    /// Fragment storms: responses forging every flag combination and sizes around the stub cap.
    #[test]
    fn sweep_rpce_client_storms() {
        let mut s = Sweep::new("rpce/storms", 64 << 20);
        s.case("stub cap", &[], || {
            let mut c = Client::new(rpc_cfg(), None).expect("client");
            let _ = c.start();
            let _ = c.feed(&bind_ack(1, None, None));
            let (id, _) = c.call(1, b"x", CallKind::Normal).expect("call");
            // FIRST fragment claiming a gigantic alloc_hint, then 200 fragments of 1,000 octets:
            // the stub is held up to the cap and the call fails after it, never grows past it.
            let first = Pdu {
                pfc_flags: PFC_FIRST_FRAG,
                call_id: id,
                body: Body::Response {
                    alloc_hint: u32::MAX,
                    context_id: 0,
                    cancel_count: 0,
                    stub: vec![1; 1000],
                },
                auth: None,
            }
            .encode()
            .expect("first");
            let _ = c.feed(&first);
            for _ in 0..200 {
                let _ = c.feed(&response(id, 0, &[2; 1000]));
            }
            None
        });
        s.case("call-id storm", &[], || {
            let mut c = Client::new(rpc_cfg(), None).expect("client");
            let _ = c.start();
            let _ = c.feed(&bind_ack(1, None, None));
            for i in 0..5000u32 {
                let _ = c.feed(&response(i, PFC_FIRST_FRAG, &[1; 64]));
            }
            for _ in 0..5000 {
                let _ = c.call(1, b"y", CallKind::Pipe);
            }
            if c.calls_in_flight() > RPC_MAX_CALLS {
                return Some(format!("{} calls in flight", c.calls_in_flight()));
            }
            None
        });
        s.case("client configurations", &[], || {
            for (x, r, stub, calls) in [
                (0u16, 0u16, 0usize, 0usize),
                (127, 127, 1, 1),
                (128, 128, 1, 1),
                (u16::MAX, u16::MAX, usize::MAX, usize::MAX),
                (5840, 128, 0, 1),
            ] {
                let mut cfg = ClientConfig::new(TS_PROXY_INTERFACE);
                cfg.max_xmit_frag = x;
                cfg.max_recv_frag = r;
                cfg.max_stub = stub;
                cfg.max_calls = calls;
                if let Ok(mut c) = Client::new(cfg, None) {
                    let _ = c.start();
                    let _ = c.feed(&bind_ack(1, None, None));
                    for len in [0usize, 1, 127, 128, 129, 5000, 70_000] {
                        let _ = c.call(1, &vec![1; len], CallKind::Normal);
                    }
                }
            }
            None
        });
        s.finish();
    }

    // ---- ndr -------------------------------------------------------------------------------

    /// A reader driven by the input: each octet picks an operation, and the arguments follow.
    fn ndr_program(b: &[u8]) -> Option<String> {
        let mut r = ndr::Reader::new(b);
        let mut ops = 0usize;
        let mut rng = Rng::new(
            b.iter()
                .fold(7u64, |a, &x| a.wrapping_mul(31).wrapping_add(u64::from(x))),
        );
        while r.remaining() > 0 && ops < 400 {
            ops += 1;
            let before = r.position();
            let _ = match rng.below(12) {
                0 => r.u16().map(|_| ()),
                1 => r.u32().map(|_| ()),
                2 => r.u64().map(|_| ()),
                3 => r.flag().map(|_| ()),
                4 => r.guid().map(|_| ()),
                5 => r.ptr().map(|_| ()),
                6 => r.count(1 << 20).map(|_| ()),
                7 => r.conformant_bytes(rng.below(64)).map(|_| ()),
                8 => r.conformant_wide(rng.below(64)).map(|_| ()),
                9 => r.wide_string(256, None).map(|_| ()),
                10 => r.wide_string(1 << 16, Some(rng.below(40))).map(|_| ()),
                _ => r.align([1usize, 2, 4, 8][rng.below(4)]),
            };
            if r.position() < before || r.position() > b.len() {
                return Some("the reader moved outside the input".into());
            }
            if rng.below(7) == 0 {
                let _ = r.take(rng.below(8));
            }
        }
        // Hostile direct arguments.
        for n in [0usize, 1, usize::MAX / 2, usize::MAX - 1, usize::MAX] {
            let mut r = ndr::Reader::new(b);
            let _ = r.take(n);
            let mut r = ndr::Reader::new(b);
            let _ = r.conformant_bytes(n);
            let mut r = ndr::Reader::new(b);
            let _ = r.conformant_wide(n);
            let mut r = ndr::Reader::new(b);
            let _ = r.count(n);
            let mut r = ndr::Reader::new(b);
            let _ = r.wide_string(n, Some(n));
            let mut r = ndr::Reader::new(b);
            let _ = r.align(n.clamp(1, 1 << 20));
        }
        None
    }

    #[test]
    fn sweep_ndr() {
        // Seeds are what the Writer produces; the Reader must read them back exactly.
        let mut w = ndr::Writer::new();
        w.u16(0x1234);
        w.u32(0xDEAD_BEEF);
        w.u64(u64::MAX - 5);
        w.flag(true);
        w.guid(&[0xAB; 16]);
        w.ptr(true);
        w.conformant_bytes(&[1, 2, 3, 4, 5]).expect("bytes");
        w.conformant_wide(&[0x41, 0x42, 0]).expect("wide");
        w.wide_string("hello", 64).expect("string");
        w.align(8);
        let seed = w.into_bytes();
        let mut r = ndr::Reader::new(&seed);
        assert_eq!(r.u16().expect("u16"), 0x1234);
        assert_eq!(r.u32().expect("u32"), 0xDEAD_BEEF);
        assert_eq!(r.u64().expect("u64"), u64::MAX - 5);
        let seeds = vec![
            seed.clone(),
            pattern(1, 0, 0),
            vec![0xFF; 64],
            vec![0; 64],
            [
                u32::MAX.to_le_bytes(),
                u32::MAX.to_le_bytes(),
                u32::MAX.to_le_bytes(),
                [0; 4],
            ]
            .concat(),
        ];
        sweep_seeds("ndr/reader", 8 << 20, 100, &seeds, |_i, b| ndr_program(b));
        // The writer with hostile sizes.
        let mut s = Sweep::new("ndr/writer", 64 << 20);
        s.case("writer", &[], || {
            for n in [0usize, 1, 7, 8, 65_535, 1 << 20] {
                let mut w = ndr::Writer::new();
                let _ = w.conformant_bytes(&vec![1u8; n]);
                let _ = w.conformant_wide(&vec![0x41u16; n]);
                let _ = w.wide_string(&"é".repeat(n.min(70_000)), 1 << 16);
                let _ = w.wide_string("x", 0);
                let _ = ndr::wide_units(&"z".repeat(n.min(70_000)), 100);
                let _ = ndr::len32(n);
                w.align(1);
                w.align(2);
                w.align(1 << 10);
                let bytes = w.into_bytes();
                let mut r = ndr::Reader::new(&bytes);
                let _ = r.conformant_bytes(n);
            }
            let _ = ndr::len32(usize::MAX);
            None
        });
        s.finish();
    }

    // ---- tsgu_rpc --------------------------------------------------------------------------

    fn handle(n: u8) -> ContextHandle {
        let mut h = [0u8; 20];
        h[4..].fill(n);
        ContextHandle(h)
    }

    fn quar_enc(caps: u32) -> QuarEncResponse {
        QuarEncResponse {
            flags: 0,
            cert_chain: Some("CERT".into()),
            nonce: [0x11; 16],
            version_caps: Some(VersionCaps::new(caps)),
        }
    }

    fn msg(body: MessageBody, present: bool) -> MsgResponse {
        MsgResponse {
            msg_id: 1,
            is_present: present,
            message: body,
        }
    }

    fn all_packets() -> Vec<TsgPacket> {
        let vc = VersionCaps::new(0x1F);
        let auth = PacketAuth {
            version_caps: vc.clone(),
            cookie: Opaque(vec![1, 2, 3, 4, 5]),
        };
        let service = StringMessage {
            display_mandatory: true,
            consent_mandatory: false,
            text: "Test".into(),
        };
        vec![
            TsgPacket::Header {
                component_id: 0x5452,
                packet_id: 9,
            },
            TsgPacket::VersionCaps(vc.clone()),
            TsgPacket::QuarConfigRequest { flags: 3 },
            TsgPacket::QuarRequest(QuarRequest {
                flags: 0,
                machine_name: "mymachine".into(),
                data: Some(Opaque(vec![7; 33])),
            }),
            TsgPacket::QuarRequest(QuarRequest {
                flags: 5,
                machine_name: String::new(),
                data: None,
            }),
            TsgPacket::Response(PacketResponse {
                flags: 0x5152,
                reserved: 0,
                response_data: Opaque(vec![9; 10]),
                redirection: RedirectionFlags {
                    drive_disabled: true,
                    pnp_disabled: true,
                    ..RedirectionFlags::default()
                },
            }),
            TsgPacket::QuarEncResponse(quar_enc(3)),
            TsgPacket::CapsResponse {
                quar_enc: quar_enc(0x0F),
                consent: msg(
                    MessageBody::Consent(StringMessage {
                        text: "Consent \u{1F600} text".into(),
                        ..service.clone()
                    }),
                    true,
                ),
            },
            TsgPacket::MsgRequest {
                max_messages_per_batch: 1,
            },
            TsgPacket::MsgResponse(msg(MessageBody::Service(service), true)),
            TsgPacket::MsgResponse(msg(
                MessageBody::Reauth {
                    tunnel_context: 0x0102_0304_0506_0708,
                },
                true,
            )),
            TsgPacket::Auth(auth.clone()),
            TsgPacket::Reauth(PacketReauth {
                tunnel_context: u64::MAX - 1,
                initial: InitialPacket::VersionCaps(vc),
            }),
            TsgPacket::Reauth(PacketReauth {
                tunnel_context: 77,
                initial: InitialPacket::Auth(auth),
            }),
        ]
    }

    fn ts_endpoint() -> EndpointInfo {
        EndpointInfo {
            resource_names: vec!["target.example".into(), "second".into()],
            alternate_names: vec!["alt".into()],
            port: EndpointInfo::port_word(3389),
        }
    }

    fn all_calls() -> Vec<Call> {
        let mut v = vec![
            Call::CloseChannel { channel: handle(2) },
            Call::CloseTunnel { tunnel: handle(1) },
            Call::SetupReceivePipe { channel: handle(2) },
            Call::SendToServer {
                channel: handle(2),
                buffers: vec![Opaque(vec![4, 0, 0, 3]), Opaque(vec![9; 40])],
            },
            Call::CreateChannel {
                tunnel: handle(1),
                endpoint: ts_endpoint(),
            },
        ];
        for p in all_packets() {
            v.push(Call::CreateTunnel { packet: p.clone() });
            v.push(Call::AuthorizeTunnel {
                tunnel: handle(1),
                packet: p.clone(),
            });
            v.push(Call::MakeTunnelCall {
                tunnel: handle(1),
                proc_id: 1,
                packet: p,
            });
        }
        v
    }

    fn all_returns() -> Vec<Return> {
        let mut v = vec![
            Return::CreateChannel {
                channel: handle(2),
                channel_id: 7,
                result: 0,
            },
            Return::Close {
                opnum: 6,
                handle: ContextHandle([0; 20]),
                result: 0,
            },
            Return::SendToServer { result: 0 },
        ];
        for p in all_packets() {
            v.push(Return::CreateTunnel {
                packet: Some(p.clone()),
                tunnel: handle(1),
                tunnel_id: 42,
                result: 0,
            });
            v.push(Return::Packet {
                opnum: 3,
                packet: Some(p),
                result: 0,
            });
        }
        v.push(Return::Packet {
            opnum: 2,
            packet: None,
            result: 0x8007_0057,
        });
        v
    }

    #[test]
    fn sweep_tsgu_rpc_decoders() {
        let mut seeds: Vec<Vec<u8>> = Vec::new();
        for p in all_packets() {
            seeds.push(p.encode().expect("packet"));
        }
        let calls = all_calls();
        let returns = all_returns();
        // Each call and return is a seed; the opnum is part of the case.
        let mut tagged: Vec<(bool, u16, Vec<u8>)> = Vec::new();
        for c in &calls {
            tagged.push((true, c.opnum(), c.encode().expect("call")));
        }
        for (i, r) in returns.iter().enumerate() {
            let op = match r {
                Return::CreateTunnel { .. } => 1,
                Return::Packet { opnum, .. } | Return::Close { opnum, .. } => *opnum,
                Return::CreateChannel { .. } => 4,
                Return::SendToServer { .. } => 9,
            };
            let _ = i;
            tagged.push((false, op, r.encode().expect("return")));
        }
        for t in &tagged {
            seeds.push(t.2.clone());
        }
        let n_packets = all_packets().len();
        sweep_seeds("tsgu_rpc/decoders", 16 << 20, 30, &seeds, |i, b| {
            if i < n_packets {
                if let Ok(p) = TsgPacket::decode(b) {
                    if let Ok(e) = p.encode() {
                        if TsgPacket::decode(&e).ok().as_ref() != Some(&p) {
                            return Some("a decoded packet does not survive re-encoding".into());
                        }
                    }
                }
                return None;
            }
            let (is_call, op, _) = &tagged[i - n_packets];
            // The recorded opnum, and every other one: a stub is decoded under whatever the header says.
            for opnum in [*op, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, u16::MAX] {
                if *is_call || opnum != *op {
                    if let Ok(c) = Call::decode(opnum, b) {
                        if let Ok(e) = c.encode() {
                            if Call::decode(opnum, &e).ok().as_ref() != Some(&c) {
                                return Some("a decoded call does not survive re-encoding".into());
                            }
                        }
                    }
                }
                if !*is_call || opnum != *op {
                    if let Ok(r) = Return::decode(opnum, b) {
                        if let Ok(e) = r.encode() {
                            if Return::decode(opnum, &e).ok().as_ref() != Some(&r) {
                                return Some(
                                    "a decoded return does not survive re-encoding".into(),
                                );
                            }
                        }
                    }
                }
            }
            None
        });
    }

    fn call_id_of(wire: &[u8]) -> u32 {
        Pdu::frame_len(wire)
            .ok()
            .flatten()
            .and_then(|n| Pdu::decode(&wire[..n.min(wire.len())]).ok())
            .map_or(0, |p| p.call_id)
    }

    fn ts_reply(call_id: u32, r: &Return) -> Vec<u8> {
        let stub = r.encode().expect("return");
        response(call_id, PFC_FIRST_FRAG | PFC_LAST_FRAG, &stub)
    }

    fn ts_fault(call_id: u32) -> Vec<u8> {
        Pdu {
            pfc_flags: 3,
            call_id,
            body: Body::Fault {
                alloc_hint: 0,
                context_id: 0,
                cancel_count: 0,
                status: 0x1C01_0003,
                has_extended_error: false,
            },
            auth: None,
        }
        .encode()
        .expect("fault")
    }

    const CAPS: u32 = 0x3F;

    /// The TsProxy sequence of MS-TSGU 4.1.1 with the gateway's messages through the hook.
    fn tsgu_rpc_run(hook: &mut Hook<'_>) -> Option<String> {
        let mut c = TsProxyClient::new(TsProxyConfig::default(), None).expect("client");
        let first = c.start().expect("start");
        let mut sent = 0usize;
        let feed = |c: &mut TsProxyClient, hook: &mut Hook<'_>, m: &[u8]| -> Vec<u8> {
            let m = hook.msg(m);
            match c.feed(&m) {
                Ok(o) => {
                    let _ = o
                        .events
                        .iter()
                        .filter(|e| matches!(e, TsgEvent::PipeData(_)))
                        .count();
                    o.send
                }
                Err(_) => Vec::new(),
            }
        };
        feed(&mut c, hook, &bind_ack(call_id_of(&first), None, None));
        let id = c
            .create_tunnel(TsgPacket::VersionCaps(VersionCaps::new(CAPS)))
            .map_or(0, |w| call_id_of(&w));
        let reply = Return::CreateTunnel {
            packet: Some(TsgPacket::CapsResponse {
                quar_enc: quar_enc(CAPS),
                consent: msg(
                    MessageBody::Consent(StringMessage {
                        display_mandatory: true,
                        consent_mandatory: true,
                        text: "Please consent".into(),
                    }),
                    true,
                ),
            }),
            tunnel: handle(1),
            tunnel_id: 42,
            result: 0,
        };
        feed(&mut c, hook, &ts_reply(id, &reply));
        let id = c
            .authorize_tunnel(QuarRequest {
                flags: 0,
                machine_name: "mymachine".into(),
                data: Some(Opaque(vec![0x11; 16])),
            })
            .map_or(0, |w| call_id_of(&w));
        let mut data = 15u32.to_le_bytes().to_vec();
        data.extend_from_slice(b"SOHR");
        let reply = Return::Packet {
            opnum: 2,
            packet: Some(TsgPacket::Response(PacketResponse {
                flags: 0x5152,
                reserved: 0,
                response_data: Opaque(data),
                redirection: RedirectionFlags::default(),
            })),
            result: 0,
        };
        feed(&mut c, hook, &ts_reply(id, &reply));
        let msg_id = c.request_message(1).map_or(0, |w| call_id_of(&w));
        let id = c
            .create_channel(ts_endpoint())
            .map_or(0, |w| call_id_of(&w));
        feed(
            &mut c,
            hook,
            &ts_reply(
                id,
                &Return::CreateChannel {
                    channel: handle(2),
                    channel_id: 7,
                    result: 0,
                },
            ),
        );
        let pipe_id = c.setup_receive_pipe().map_or(0, |w| call_id_of(&w));
        let send_id = c
            .send_to_server(vec![vec![4, 0, 0, 3]])
            .map_or(0, |w| call_id_of(&w));
        sent += 1;
        feed(
            &mut c,
            hook,
            &response(pipe_id, PFC_FIRST_FRAG, b"from target"),
        );
        feed(
            &mut c,
            hook,
            &ts_reply(send_id, &Return::SendToServer { result: 0 }),
        );
        feed(&mut c, hook, &response(pipe_id, 0, b" more"));
        feed(
            &mut c,
            hook,
            &ts_reply(
                msg_id,
                &Return::Packet {
                    opnum: 3,
                    packet: Some(TsgPacket::MsgResponse(msg(
                        MessageBody::Service(StringMessage {
                            display_mandatory: true,
                            consent_mandatory: false,
                            text: "Test".into(),
                        }),
                        true,
                    ))),
                    result: 0,
                },
            ),
        );
        let msg2 = c.request_message(1).map_or(0, |w| call_id_of(&w));
        let cancel = c.shutdown().map_or(0, |w| call_id_of(&w));
        let _ = sent;
        let mut wire = ts_reply(
            msg2,
            &Return::Packet {
                opnum: 3,
                packet: None,
                result: 0x8007_0057,
            },
        );
        wire.clear();
        wire.extend(ts_reply(
            msg2,
            &Return::Packet {
                opnum: 3,
                packet: None,
                result: 0x8007_0057,
            },
        ));
        feed(&mut c, hook, &wire);
        feed(
            &mut c,
            hook,
            &ts_reply(
                cancel,
                &Return::Packet {
                    opnum: 3,
                    packet: None,
                    result: 0,
                },
            ),
        );
        let close_id = id + 5;
        feed(
            &mut c,
            hook,
            &response(pipe_id, PFC_LAST_FRAG, &1u32.to_le_bytes()),
        );
        feed(
            &mut c,
            hook,
            &ts_reply(
                close_id,
                &Return::Close {
                    opnum: 6,
                    handle: ContextHandle([0; 20]),
                    result: 0,
                },
            ),
        );
        feed(&mut c, hook, &ts_fault(close_id + 1));
        let _ = format!("{c:?}");
        None
    }

    #[test]
    fn sweep_tsgu_rpc_client() {
        scenario_sweep("tsgu_rpc/client", 16 << 20, 100, None, tsgu_rpc_run);
    }

    // ---- rdgudp ----------------------------------------------------------------------------

    fn udp_packets() -> Vec<rdgudp::Packet> {
        vec![
            rdgudp::Packet::Connect(rdgudp::ConnectPkt {
                port: 3389,
                syn: rdgudp::AasynData {
                    up_stream_mtu: 1232,
                    down_stream_mtu: 1232,
                    lossy: true,
                    send_isn: -5,
                },
                authn_cookie: Opaque(vec![7; 60]),
            }),
            rdgudp::Packet::ConnectResp(rdgudp::ConnectPktResp {
                syn_response: rdgudp::AasynDataResp {
                    up_stream_mtu: 1100,
                    down_stream_mtu: 1200,
                    recv_isn: 99,
                },
                result: 0,
            }),
            rdgudp::Packet::ConnectResp(rdgudp::ConnectPktResp {
                syn_response: rdgudp::AasynDataResp {
                    up_stream_mtu: 0,
                    down_stream_mtu: 0,
                    recv_isn: 0,
                },
                result: 0x8000_0001,
            }),
            rdgudp::Packet::Data(Opaque(vec![1, 2, 3, 4, 5, 6])),
            rdgudp::Packet::Data(Opaque(Vec::new())),
            rdgudp::Packet::Disc(rdgudp::DiscPkt { reason: 3 }),
            rdgudp::Packet::ConnectFragment(rdgudp::ConnectFragment {
                fragment_id: 1,
                fragment_count: 3,
                fragment: Opaque(vec![0xAA; 100]),
            }),
        ]
    }

    #[test]
    fn sweep_rdgudp_packets_and_assembler() {
        let mut seeds: Vec<Vec<u8>> = udp_packets()
            .iter()
            .map(|p| p.encode().expect("packet"))
            .collect();
        let cookie = rdgudp::AuthnCookieData {
            user_name: "alice".into(),
            primary_scheme: "Basic".into(),
            expiry: 0x01d0_0000_0000_0000,
            server_ip: "10.0.0.1".into(),
            server_name: "srv.example".into(),
            ts_port: 3389,
        };
        seeds.push(cookie.encode().expect("cookie"));
        seeds.push(rdgudp::correlation_info(&[0x42; 16]).to_vec());
        let n_packets = udp_packets().len();
        sweep_seeds("rdgudp/decoders", 16 << 20, 100, &seeds, |i, b| {
            if i < n_packets {
                if let Ok(p) = rdgudp::Packet::decode(b) {
                    if let Ok(e) = p.encode() {
                        if rdgudp::Packet::decode(&e).ok().as_ref() != Some(&p) {
                            return Some("a decoded packet does not survive re-encoding".into());
                        }
                    }
                }
            } else {
                let _ = rdgudp::AuthnCookieData::decode(b);
                let _ = rdgudp::parse_correlation_info(b);
            }
            None
        });
        let mut s = Sweep::new("rdgudp/assembler", 32 << 20);
        s.case("fragment storm", &[], || {
            let mut a = rdgudp::FragmentAssembler::new();
            let mut rng = Rng::new(0x5151);
            let mut done = 0usize;
            for i in 0..100_000u32 {
                let frag = rdgudp::ConnectFragment {
                    fragment_id: rng.below(80) as u16,
                    fragment_count: [0u16, 1, 2, 70, 71, u16::MAX, 3][rng.below(7)],
                    fragment: Opaque(vec![i as u8; rng.below(1100)]),
                };
                if let Ok(Some(whole)) = a.push(&frag) {
                    done += 1;
                    if whole.len() > 70 * 1100 {
                        return Some(format!("an assembled request of {} octets", whole.len()));
                    }
                }
            }
            let _ = done;
            None
        });
        s.case("fragment_connect parameters", &[], || {
            for cookie_len in [0usize, 1, 1000, 1001, 5000, 69_000, 70_001, 100_000] {
                for max in [0usize, 1, 99, 100, 1100, 65_535, 1 << 20] {
                    let pkt = rdgudp::ConnectPkt {
                        port: 1,
                        syn: rdgudp::AasynData {
                            up_stream_mtu: 1232,
                            down_stream_mtu: 1232,
                            lossy: false,
                            send_isn: i32::MIN,
                        },
                        authn_cookie: Opaque(vec![3; cookie_len]),
                    };
                    if let Ok(frags) = rdgudp::fragment_connect(&pkt, max) {
                        if frags.len() > rdgudp::MAX_FRAGMENTS {
                            return Some("more fragments than MAX_FRAGMENTS".into());
                        }
                        // The pieces reassemble to the original packet.
                        let mut asm = rdgudp::FragmentAssembler::new();
                        let mut whole = None;
                        for f in &frags {
                            if let Ok(rdgudp::Packet::ConnectFragment(cf)) =
                                rdgudp::Packet::decode(f)
                            {
                                if let Ok(Some(w)) = asm.push(&cf) {
                                    whole = Some(w);
                                }
                            }
                        }
                        let want = rdgudp::Packet::Connect(pkt).encode().ok();
                        if whole != want {
                            return Some(format!(
                                "fragments of a {cookie_len} octet cookie do not reassemble"
                            ));
                        }
                    }
                }
            }
            None
        });
        s.finish();
    }

    fn udp_run(hook: &mut Hook<'_>, lossy: bool) -> Option<String> {
        let mut c = rdgudp::Client::new(rdgudp::ClientConfig {
            port: 3389,
            authn_cookie: vec![5; 80],
            syn: rdgudp::AasynData {
                up_stream_mtu: 1232,
                down_stream_mtu: 1232,
                lossy,
                send_isn: 1,
            },
            max_attempts: 3,
        })
        .expect("client");
        for d in c.start().expect("start") {
            if d.len() > 1232 {
                return Some("a connect datagram above the MTU".into());
            }
        }
        let packets = udp_packets();
        for p in [&packets[1], &packets[3], &packets[3], &packets[5]] {
            let m = hook.msg(&p.encode().expect("packet"));
            let _ = c.feed(&m);
            let _ = c.on_timeout();
            for len in [0usize, 1, 1000, 1132, 1133, 70_000] {
                if let Ok(d) = c.send_data(&vec![1; len]) {
                    // `fragment_limit` is advice for the caller's DTLS layer, not enforced here.
                    if d.len() > len + 64 {
                        return Some(format!(
                            "a datagram of {} octets for {len} of data",
                            d.len()
                        ));
                    }
                }
            }
        }
        let _ = c.disconnect(0);
        None
    }

    #[test]
    fn sweep_rdgudp_client() {
        scenario_sweep("rdgudp/client", 16 << 20, 100, None, |h| udp_run(h, false));
        let mut s = Sweep::new("rdgudp/configs", 32 << 20);
        s.case("hostile client configurations", &[], || {
            for mtu in [0u16, 99, 100, 101, 1232, u16::MAX] {
                for attempts in [0u32, 1, u32::MAX] {
                    for cookie in [0usize, 1, 1000, 69_000, 100_000] {
                        let cfg = rdgudp::ClientConfig {
                            port: 0,
                            authn_cookie: vec![1; cookie],
                            syn: rdgudp::AasynData {
                                up_stream_mtu: mtu,
                                down_stream_mtu: mtu,
                                lossy: true,
                                send_isn: i32::MAX,
                            },
                            max_attempts: attempts,
                        };
                        if let Ok(mut c) = rdgudp::Client::new(cfg) {
                            if let Ok(d) = c.start() {
                                if d.len() > rdgudp::MAX_FRAGMENTS {
                                    return Some("more datagrams than fragments allowed".into());
                                }
                            }
                            for _ in 0..4 {
                                let _ = c.on_timeout();
                            }
                        }
                    }
                }
            }
            None
        });
        s.finish();
    }
}

// ---------------------------------------------------------------------------------------------
// rdpdr::fsctl, rdpdr::notify and the directory information decoders
// ---------------------------------------------------------------------------------------------

use rdpkit::rdpdr::DirectoryEntry;

/// Every FSCTL the crate lists plus the codes around them, so a decoder is also run under codes it
/// does not know and codes of its neighbours.
fn fsctl_codes() -> Vec<u32> {
    let mut v: Vec<u32> = rdpkit::rdpdr::fsctl::LISTED_BY_RDPEFS.to_vec();
    v.extend([0, 1, 0x0009_003B, 0x0009_003D, 0x0009_C041, u32::MAX]);
    v
}

#[test]
fn sweep_fsctl_decoders() {
    let codes = fsctl_codes();
    // Seeds: every (code, input) pair the request decoder accepts, found by trying zero, one and
    // pattern-filled buffers of every length to 160, re-encoded to the canonical form; the same for
    // the reply decoder.
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    let mut tags: Vec<(bool, u32)> = Vec::new();
    for &c in &codes {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for len in 0..=160usize {
            for fill in [0u8, 1, 0x40, 0xFF] {
                let buf = vec![fill; len];
                if let Ok(req) = FsctlRequest::decode(c, &buf) {
                    if let Ok(enc) = req.encode_input() {
                        if seen.len() < 4 && !seen.contains(&enc) {
                            seen.push(enc.clone());
                            seeds.push(enc);
                            tags.push((true, c));
                        }
                    }
                }
            }
            let buf = pattern(7, len, len);
            if let Ok(req) = FsctlRequest::decode(c, &buf) {
                if let Ok(enc) = req.encode_input() {
                    if seen.len() < 4 && !seen.contains(&enc) {
                        seen.push(enc.clone());
                        seeds.push(enc);
                        tags.push((true, c));
                    }
                }
            }
        }
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for len in 0..=160usize {
            for fill in [0u8, 1, 0x40, 0xFF] {
                let buf = vec![fill; len];
                if let Ok(rep) = FsctlReply::decode(c, &buf) {
                    let enc = rep.encode();
                    if seen.len() < 4 && !seen.contains(&enc) {
                        seen.push(enc.clone());
                        seeds.push(enc);
                        tags.push((false, c));
                    }
                }
            }
        }
    }
    assert!(
        seeds.len() > 20,
        "only {} FSCTL seeds were found; the decoders accept nothing?",
        seeds.len()
    );
    println!("[fsctl] {} seeds", seeds.len());
    sweep_seeds("rdpdr/fsctl", 16 << 20, 100, &seeds, |i, b| {
        let (is_request, c) = tags[i];
        // Under the seed's own code, and under every other code.
        for code in std::iter::once(c).chain(codes.iter().copied()) {
            if is_request || code != c {
                if let Ok(req) = FsctlRequest::decode(code, b) {
                    let _ = req.control_code();
                    let _ = req.is_read_only_safe();
                    if let Ok(enc) = req.encode_input() {
                        if FsctlRequest::decode(code, &enc).ok().as_ref() != Some(&req) {
                            return Some(format!(
                                "FSCTL {code:#x}: a decoded request does not survive re-encoding"
                            ));
                        }
                    }
                }
            }
            if !is_request || code != c {
                if let Ok(rep) = FsctlReply::decode(code, b) {
                    let enc = rep.encode();
                    if FsctlReply::decode(code, &enc).ok().as_ref() != Some(&rep) {
                        return Some(format!(
                            "FSCTL {code:#x}: a decoded reply does not survive re-encoding"
                        ));
                    }
                }
            }
        }
        None
    });
}

#[test]
fn sweep_notify_and_directory_decoders() {
    // FILE_NOTIFY_INFORMATION buffers of one to many records, names of several lengths, every action.
    let rec = |a: FileAction, n: &str| FileNotifyInformation {
        action: a,
        file_name: n.into(),
    };
    let sets: Vec<Vec<FileNotifyInformation>> = vec![
        vec![],
        vec![rec(FileAction::RenamedOldName, "a.txt")],
        vec![
            rec(FileAction::RenamedOldName, "a.txt"),
            rec(FileAction::RenamedNewName, "b.txt"),
            rec(FileAction::RenamedOldName, ""),
            rec(FileAction::RenamedNewName, "\u{1F600}x"),
        ],
        (0..40)
            .map(|i| rec(FileAction::RenamedNewName, &"n".repeat(i)))
            .collect(),
    ];
    let mut seeds: Vec<Vec<u8>> = sets
        .iter()
        .map(|s| FileNotifyInformation::encode_buffer(s).expect("notify buffer"))
        .collect();
    let n_notify = seeds.len();
    // Directory entries of every class.
    for class in [
        rdpdr_code::FILE_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_FULL_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_BOTH_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_NAMES_INFORMATION,
    ] {
        let one = DirectoryEntry {
            file_index: 3,
            file_name: "x.txt".encode_utf16().collect(),
            ..DirectoryEntry::default()
        };
        let many: Vec<DirectoryEntry> = (0..6)
            .map(|i| DirectoryEntry {
                file_index: i,
                file_name: "y".repeat(i as usize).encode_utf16().collect(),
                ..DirectoryEntry::default()
            })
            .collect();
        for entries in [vec![one], many] {
            if let Ok(b) = DirectoryEntry::encode_buffer(class, &entries) {
                seeds.push(b);
            }
        }
    }
    let dir_classes = [
        rdpdr_code::FILE_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_FULL_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_BOTH_DIRECTORY_INFORMATION,
        rdpdr_code::FILE_NAMES_INFORMATION,
    ];
    sweep_seeds("rdpdr/notify+directory", 16 << 20, 100, &seeds, |i, b| {
        for max in [0usize, 1, 3, 64, usize::MAX] {
            if let Ok(v) = FileNotifyInformation::decode_buffer(b, max) {
                if v.len() > max {
                    return Some(format!("{} records, limit {max}", v.len()));
                }
                if let Ok(e) = FileNotifyInformation::encode_buffer(&v) {
                    if FileNotifyInformation::decode_buffer(&e, usize::MAX)
                        .ok()
                        .as_ref()
                        != Some(&v)
                    {
                        return Some("a decoded notify buffer does not survive re-encoding".into());
                    }
                }
            }
        }
        if i >= n_notify {
            let _ = n_notify;
        }
        for class in dir_classes.iter().copied().chain([0u32, 5, u32::MAX]) {
            for max in [0usize, 2, 1000] {
                if let Ok(v) = DirectoryEntry::decode_buffer(class, b, max) {
                    if v.len() > max {
                        return Some(format!("{} entries, limit {max}", v.len()));
                    }
                    if let Ok(e) = DirectoryEntry::encode_buffer(class, &v) {
                        if DirectoryEntry::decode_buffer(class, &e, usize::MAX)
                            .ok()
                            .as_ref()
                            != Some(&v)
                        {
                            return Some(
                                "a decoded directory buffer does not survive re-encoding".into(),
                            );
                        }
                    }
                }
            }
            let _ = DirectoryEntry::decode(class, b);
        }
        None
    });
}
