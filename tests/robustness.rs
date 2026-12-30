//! Robustness sweep: every public decoder is fed truncated, mutated, forged and random bytes.
//!
//! The crate decodes untrusted network bytes with `unsafe` forbidden, so the failure modes are a
//! panic (index, overflow, `unwrap`), an unbounded allocation and a loop that does not end. For each
//! module this sweep takes the seed vectors (copied from the module's own tests, plus a few built
//! by hand) and runs every public decoder over
//!
//! * every prefix of every seed,
//! * every single-byte mutation (`0x00 0x01 0x7f 0x80 0xfe 0xff`),
//! * length-field forgery: each `u16`, `u32` and `u64` position, little and big endian, set to
//!   `0`, `1`, max and max-1,
//! * the seed with trailing junk, and
//! * deterministic pseudo-random buffers of varied length, some keeping a seed's first octets.
//!
//! A case fails when it panics, when it takes a second or more, or when it holds more than 64 MiB
//! at once for an input under 64 KiB (a counting allocator, `testsupport/alloc_counter`, measures
//! it). A mutated input that decodes is re-encoded where an encoder exists: that must not panic.
//! A watchdog thread aborts the process, naming the input, if one case runs longer than 30 s or
//! asks for a single allocation of 1 GiB or more.
//!
//! The sweep reports what it finds in one assertion per module, so one run lists every finding.

// Test code that builds byte layouts: narrowing casts of small loop counters, long builder
// functions and short binding names are deliberate.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::match_same_arms,
    clippy::needless_range_loop,
    clippy::single_element_loop,
    clippy::let_unit_value,
    clippy::match_single_binding,
    clippy::semicolon_if_nothing_returned,
    clippy::manual_assert,
    clippy::unit_arg,
    clippy::cast_sign_loss,
    clippy::manual_div_ceil,
    clippy::single_match,
    clippy::single_match_else,
    clippy::range_plus_one,
    clippy::trivially_copy_pass_by_ref,
    clippy::doc_markdown,
    clippy::type_complexity,
    clippy::needless_pass_by_value
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use rdpkit::bulk::{Rdp8Decompressor, Rdp61Level1Decompressor};
use rdpkit::caps::{self, CapabilitySet};
use rdpkit::channel::{ChannelPduHeader, Reassembler as ChannelReassembler};
use rdpkit::clearcodec::ClearCodec;
use rdpkit::clip::ClipPdu;
use rdpkit::credssp::{
    self, AuthInputs, AuthenticateMessage, ChallengeMessage, CredSsp, CredSspConfig, Credentials,
    NegotiateMessage, NtlmSession, Role, SecretKey, TsCredentials, TsPasswordCreds, TsRequest,
};
use rdpkit::disp::{self, DispPdu};
use rdpkit::display::{self, Framebuffer};
use rdpkit::dvc::{DvcPdu, DvcReassembler, Sender};
use rdpkit::egfx::{self, Pdu as EgfxPdu, SegmentedData};
use rdpkit::fastpath::{self, InputPdu, OutputPdu, UpdateCode};
use rdpkit::gcc::{
    self, ConferenceCreateRequest, ConferenceCreateResponse, decode_client_blocks,
    decode_server_blocks,
};
use rdpkit::info::{
    ClientInfoPdu, HeaderForm, InfoPacket, LicenseDataPdu, LicensePdu, SecurityExchange,
    SecurityHeader,
};
use rdpkit::input::{self, FastPathEvent, InputPduData};
use rdpkit::mcs::{ConnectInitial, ConnectResponse};
use rdpkit::nscodec;
use rdpkit::orders::{self, Order, OrderDecoder, PrimaryOrder};
use rdpkit::redirect::{
    self, AutoDetectRequest, AutoDetectResponse, DeactivateAll, EnhancedServerRedirection,
    HeartbeatPdu, InitiateMultitransportRequest, InitiateMultitransportResponse,
    MultitransportChannelData, ServerRedirectionPacket,
};
use rdpkit::rfx::{self, Rlgr};
use rdpkit::security::{
    self, EncryptionMethod, ProprietaryCertificate, RsaPrivateKey, RsaPublicKey, SecurityContext,
};
use rdpkit::session::{self, Session};
use rdpkit::share::{
    ConfirmActive, DataPdu, DemandActive, ShareControlHeader, ShareDataHeader, SharePdu,
};
use rdpkit::spnego;
use rdpkit::touch;
use rdpkit::update::{
    self, AutoReconnectStatus, ErrorInfo, ExBitmapData, FrameAcknowledge, MonitorLayout, PlaySound,
    PointerUpdate, RefreshRect, SaveSessionInfo, SetKeyboardImeStatus, SetKeyboardIndicators,
    SuppressOutput, SurfaceCommand, SynchronizeUpdate,
};
use rdpkit::usb::{self, TsUrb, TsUrbKind, TsUrbResult, TsUrbResultKind};
use rdpkit::webauthn::{self, Value as CborValue};
use rdpkit::x224::{self, ConnectionConfirm, ConnectionRequest, NegData};

mod load;

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// Largest memory one decode of an input under 64 KiB may hold at once.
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
        usize::try_from(self.next() % (n as u64)).expect("fits")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[5]
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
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
    static IN_CASE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What the current case is, for sweeps whose input does not say it (a mutated stream).
    static NOTE: RefCell<String> = const { RefCell::new(String::new()) };
}

fn install() {
    START.call_once(|| {
        load::seed();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !IN_CASE.with(std::cell::Cell::get) {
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
                            "ROBUSTNESS ABORT: {} {} on input {}",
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

type Run = Box<dyn FnMut(&[u8]) -> bool>;

struct Target {
    name: &'static str,
    run: Run,
}

fn tg(name: &'static str, f: impl FnMut(&[u8]) -> bool + 'static) -> Target {
    Target {
        name,
        run: Box::new(f),
    }
}

/// Decode, and on success re-encode with `.encode()`.
macro_rules! rt {
    ($e:expr) => {
        match $e {
            Ok(v) => {
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }
    };
}

/// Decode a `(value, rest)` pair, and on success re-encode the value with `.encode()`.
macro_rules! rtt {
    ($e:expr) => {
        match $e {
            Ok((v, _)) => {
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }
    };
}

/// Decode only.
macro_rules! ok {
    ($e:expr) => {
        $e.is_ok()
    };
}

#[derive(Default)]
struct Findings {
    /// `(target, kind)` to `(first input, count, detail)`.
    by_key: BTreeMap<(String, String), (Vec<u8>, usize, String)>,
    cases: usize,
    seed_ok: BTreeMap<&'static str, (usize, usize)>,
    mutant_ok: BTreeMap<&'static str, usize>,
    slowest: Duration,
}

impl Findings {
    fn note(&mut self, target: &str, kind: &str, input: &[u8], detail: String) {
        let e = self
            .by_key
            .entry((target.to_string(), kind.to_string()))
            .or_insert_with(|| (input.to_vec(), 0, detail));
        e.1 += 1;
    }
}

fn run_case(
    module: &str,
    t: &mut Target,
    slot: &Arc<Mutex<Slot>>,
    f: &mut Findings,
    input: &[u8],
    unmutated: bool,
) -> bool {
    {
        let mut s = slot.lock().expect("slot");
        s.input.clear();
        s.input.extend_from_slice(input);
        s.start = Instant::now();
        s.active = true;
    }
    alloc_counter::reset();
    let start = Instant::now();
    IN_CASE.with(|c| c.set(true));
    let r = catch_unwind(AssertUnwindSafe(|| (t.run)(input)));
    IN_CASE.with(|c| c.set(false));
    let took = start.elapsed();
    let peak = alloc_counter::peak();
    slot.lock().expect("slot").active = false;
    f.cases += 1;
    if took > f.slowest {
        f.slowest = took;
    }
    let label = format!("{module}::{}", t.name);
    let mut decoded_ok = false;
    if let Ok(decoded) = r {
        decoded_ok = decoded;
        if unmutated {
            let e = f.seed_ok.entry(t.name).or_insert((0, 0));
            e.1 += 1;
            if decoded {
                e.0 += 1;
            }
        } else if decoded {
            *f.mutant_ok.entry(t.name).or_insert(0) += 1;
        }
    } else {
        let loc = LOCATION.with(|l| std::mem::take(&mut *l.borrow_mut()));
        let note = NOTE.with(|n| n.borrow().clone());
        let loc = if note.is_empty() {
            loc
        } else {
            format!("{loc} [{note}]")
        };
        f.note(&label, "panic", input, loc);
    }
    if took >= SLOW && took >= load::allowed(SLOW) {
        f.note(&label, "slow", input, format!("{took:?}"));
    }
    if input.len() < 64 << 10 && peak > ALLOC_LIMIT {
        f.note(
            &label,
            "allocation",
            input,
            format!("{} MiB held at once", peak >> 20),
        );
    }
    decoded_ok
}

/// Find inputs this target accepts: sub-slices of every seed and short random buffers. Exact-size
/// PDUs and nested structures are reached this way when no seed is the right size on its own.
fn discover(
    module: &str,
    t: &mut Target,
    slot: &Arc<Mutex<Slot>>,
    f: &mut Findings,
    seeds: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let mut found: Vec<Vec<u8>> = Vec::new();
    let offer = |b: &[u8], t: &mut Target, f: &mut Findings, found: &mut Vec<Vec<u8>>| {
        if found.len() < 12
            && !found.iter().any(|x| x.len() == b.len())
            && run_case(module, t, slot, f, b, false)
        {
            found.push(b.to_vec());
        } else if found.len() >= 12 {
            // Cap reached: still run the case for panics.
            run_case(module, t, slot, f, b, false);
        }
    };
    for s in seeds {
        for o in 0..s.len().min(24) {
            let rest = s.len() - o;
            for l in 0..=rest {
                if l <= 40 || l == rest {
                    offer(&s[o..o + l], t, f, &mut found);
                }
            }
        }
    }
    let mut rng = Rng::new(0xD15C_0FEE);
    for len in 0..=40usize {
        for _ in 0..16 {
            let b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            offer(&b, t, f, &mut found);
        }
    }
    found
}

const BYTE_VALUES: [u8; 6] = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff];

/// Every derived case of one seed, handed to `f`.
fn derive(seed: &[u8], f: &mut dyn FnMut(&[u8], bool)) {
    f(seed, true);
    // Every prefix.
    for n in 0..seed.len() {
        f(&seed[..n], false);
    }
    let mut buf = seed.to_vec();
    // Every single-byte mutation.
    for i in 0..seed.len() {
        for v in BYTE_VALUES {
            if v != seed[i] {
                buf[i] = v;
                f(&buf, false);
            }
        }
        buf[i] = seed[i];
    }
    // Length-field forgery: u16 and u32, both byte orders.
    for i in 0..seed.len() {
        for width in [2usize, 4, 8] {
            if i + width > seed.len() {
                continue;
            }
            let max = match width {
                2 => u64::from(u16::MAX),
                4 => u64::from(u32::MAX),
                _ => u64::MAX,
            };
            for value in [0, 1, max, max - 1] {
                for little in [true, false] {
                    let bytes = value.to_le_bytes();
                    for k in 0..width {
                        buf[i + k] = if little {
                            bytes[k]
                        } else {
                            bytes[width - 1 - k]
                        };
                    }
                    if buf != seed {
                        f(&buf, false);
                    }
                }
            }
            buf[i..i + width].copy_from_slice(&seed[i..i + width]);
        }
    }
    // Trailing junk and a doubled seed.
    let mut more = seed.to_vec();
    more.extend_from_slice(&[0xff; 32]);
    f(&more, false);
    let mut twice = seed.to_vec();
    twice.extend_from_slice(seed);
    f(&twice, false);
}

fn random_cases(seeds: &[Vec<u8>], seed: u64, count: usize, f: &mut dyn FnMut(&[u8], bool)) {
    let mut rng = Rng::new(seed);
    for _ in 0..count {
        // Length is spread over several orders of magnitude.
        let len = match rng.below(4) {
            0 => rng.below(16),
            1 => rng.below(64),
            2 => rng.below(512),
            _ if rng.below(50) == 0 => rng.below(60_000),
            _ => rng.below(4096),
        };
        let mut b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        // Half the time, start from a seed's header so the decoder gets past its first checks.
        if !seeds.is_empty() && rng.below(2) == 0 {
            let s = &seeds[rng.below(seeds.len())];
            let keep = rng.below(s.len().min(24) + 1);
            let mut head = s[..keep].to_vec();
            head.extend_from_slice(&b);
            b = head;
        }
        f(&b, false);
    }
}

fn sweep(module: &'static str, targets: Vec<Target>) {
    sweep_with(module, &[module], usize::MAX, targets);
}

/// The default budget of random buffers per target.
const RANDOM_CASES: usize = 400;

fn sweep_with(module: &'static str, seed_modules: &[&str], max_seed: usize, targets: Vec<Target>) {
    sweep_budget(module, seed_modules, max_seed, RANDOM_CASES, targets);
}

/// As `sweep_with`, with the number of random buffers per target chosen by the caller: a target
/// that does real cryptography per case gets a smaller budget so the file stays fast.
fn sweep_budget(
    module: &'static str,
    seed_modules: &[&str],
    max_seed: usize,
    random: usize,
    targets: Vec<Target>,
) {
    let seeds = {
        let mut s = Vec::new();
        for m in seed_modules {
            s.extend(self::seeds(m));
            s.extend(extra_seeds(m));
        }
        s.retain(|x| x.len() <= max_seed);
        s
    };
    sweep_seeds(module, seeds, random, targets);
}

/// As `sweep_budget`, with the seeds given by the caller (a sweep whose seeds are built by an
/// encoder rather than copied from a test file).
fn sweep_seeds(module: &'static str, seeds: Vec<Vec<u8>>, random: usize, mut targets: Vec<Target>) {
    install();
    assert!(!seeds.is_empty(), "no seeds for {module}");
    let slot = Arc::new(Mutex::new(Slot {
        label: module.to_string(),
        input: Vec::new(),
        start: Instant::now(),
        active: false,
    }));
    WATCH.lock().expect("watch").push(Arc::clone(&slot));
    let mut f = Findings::default();
    for t in &mut targets {
        slot.lock().expect("slot").label = format!("{module}::{}", t.name);
        let mut all = seeds.clone();
        all.extend(discover(module, t, &slot, &mut f, &seeds));
        for s in &all {
            derive(s, &mut |b, unmutated| {
                run_case(module, t, &slot, &mut f, b, unmutated);
            });
        }
        random_cases(
            &all,
            0x00C0_FFEE ^ module.len() as u64,
            random,
            &mut |b, _| {
                run_case(module, t, &slot, &mut f, b, false);
            },
        );
        run_case(module, t, &slot, &mut f, &[], false);
    }
    let mut report = String::new();
    writeln!(
        report,
        "[{module}] {} cases, {} seeds, slowest case {:?}",
        f.cases,
        seeds.len(),
        f.slowest
    )
    .expect("string");
    for t in &targets {
        let (ok, all) = f.seed_ok.get(t.name).copied().unwrap_or((0, 0));
        let mutants = f.mutant_ok.get(t.name).copied().unwrap_or(0);
        writeln!(
            report,
            "  {:<28} seeds decoded {ok}/{all}, mutants decoded {mutants}",
            t.name
        )
        .expect("string");
    }
    println!("{report}");
    let mut bad = String::new();
    for ((target, kind), (input, count, detail)) in &f.by_key {
        writeln!(
            bad,
            "  {target}: {kind} x{count}: {detail}\n    first input ({} bytes): {}",
            input.len(),
            hex(input)
        )
        .expect("string");
    }
    assert!(bad.is_empty(), "robustness findings in {module}:\n{bad}");
}

// ---------------------------------------------------------------------------------------------
// Seeds
// ---------------------------------------------------------------------------------------------

/// Seed vectors copied from the per-module test files (specification dumps and round-trip
/// vectors), keyed by module.
#[allow(clippy::too_many_lines)]
fn seeds(module: &str) -> Vec<Vec<u8>> {
    let table: &[&str] = match module {
        "bulk" => &[
            "e024ce9b19621800",
            "0102ff6565656565",
            "e024209088711fb201",
            "e103002b000000110000000454686520717569636b2062726f776e200e00000004666f78206a756d7073206f7665100000002439080e91f8d8613d1e440643799c02",
            "e0248801f400",
            "16806162636465666768696a",
            "11210200090005000300000004000e00000000006b6c6d6e6f75",
        ],
        "caps" => &[
            "0d00000009000800ea03dce201001800010003000002000000001d0400000000000001011400080002000000160028000000000070f613f30100000001000000180000009cf613f361a6828000000000005091bf0e00040002001c00180001000100010000050004000001000100000001000000030058000000000000000000000000000000000040420f000100140000000100000022000101010101000001010101010000000101010101010101000101010100000000a106000040420f0040420f0001000000000000000a00080006000000120008000100000008000a000100190019000d00580035000000a106000040420f000cf613f3935a37f3009030e1341c38f340f613f3040000004c54dce20850dce2010000000850dce20000000038f613f32e0538f30850dce22cf613f30000000008000a0001001900170008000000000018000b0000000000000000",
            "090114160e02030a12080d1718",
            "77770700010203",
            "14000c000100000040060000",
            "14000800020000",
            "0100080000000000",
            "020000000e000400",
            "010000000e00040000",
            "01001800010003000002000000001d040000000000000000",
            "02001c00180001000100010000050004000001000100000001000000",
            "030058000000000000000000000000000000000000000000010014000000010000002a000101010101000001010100010000000101010101010101000101010000000000a1060000000000000084030000000000e4040000",
            "13002800030000037800000078000000fb0900800000000000000000000000000000000000000000",
            "0a00080006000000",
            "07000c000000000000000000",
            "05000c000000000002000200",
            "08000a00010014001500",
            "0900080000000000",
            "0d005800150020000904000004000000000000000c000000",
            "0c00080001000000",
            "0e00080001000000",
            "10003400fe000400fe000400fe000800fe000800fe001000fe002000fe004000fe008000fe000001400000080001000103000000",
            "0f00080001000000",
            "11000c0001000000001e6400",
            "1400080001000000",
            "15000c0002000000000a0001",
            "16002800000000000000000000000000000000000000000000000000000000000000000000000000",
            "c800000258020008ffff0020",
            "1b0006000300",
            "1c000c005200000000000000",
            "1a0008002b480900",
            "190006000100",
            "1e00080002000000",
            "0800080001001900",
            "b91b8dca0f004f15589fae2d1a87e2d6",
            "122f777672bd6344afb3b73c9c6f7886",
            "d4cc44278a9d744e803c0ecbeea19c54",
            "a651439c3535ae42910ccdfce5760b58",
            "010300aabbcc",
            "1d0006000000",
            "010000000d0c0b0a01000000",
            "0a00050005000a000200",
            "0002000800044000",
            "001000018000",
            "1b0006000200",
            "1b00080002000000",
        ],
        "channel" => &["08000000030000000300010000000000"],
        "clearcodec" => &[
            "010203ff040506ff09",
            "030201ff060504ff09",
            "000d000000000000000082000000000000004e00110075000000020effffff000000dbffff003a90ffb66666b6ffb6660090dbff00003adb903a3a90db660000ffffb66464641104114c114c114c114c114c0047130001010400010000471600110200472900110100490a00010004000100004a0a00090001000047050001011c000100114c114c114c00470d4d004d",
            "000000000f000100",
            "00df0e0000008b00000000000000fefefeff8005ffffff40fefefe4000003f0003000b00fefefec5d0c6d0c7d068d469d46ad46bd46cd46dd41ad41ad4a6d06ed46fd470d471d472d473d474d421d422d423d424d425d4d9d0dad0dbd0c5d0c5d0dcd0c2d021d422d423d424d425d4c9d0cad05ad42bd128d12cd175d427d428d429d42ad41ad41ad41ad4b7d0b8d0b9d0bad0bbd0bcd0bdd0bed0bfd0c0d0c1d0c2d0c3d0c4d0",
            "010b78000000000046000000000000000000060000000e00000000000fffffffffffffffffffb6ffffffffffffffffffb666ffffffffffffffb666db903affffb6ffffffffffffffffff46914791489149914a911b91",
            "0100010000000100112233",
            "00ff0000ff00",
            "03000100010001000300000000",
            "0000010000000300010203",
            "00000000000000000000000001070707",
            "090909ff2c01",
            "080808ffffff70110100",
            "0000000000003300010203",
        ],
        "clip" => &[
            "07000000100000000100000001000c00020000000e000000",
            "020000002400000004c000004e00610074006900760065000000030000000000080000000000110000000000",
            "0100000000000000",
            "060000000802000043003a005c0044004f00430055004d0045007e0031005c0045004c0054004f004e0053007e0031002e004e00540044005c004c004f00430041004c0053007e0031005c00540065006d0070005c0063006400650070006f00740073006c0068007200640070005f0031005c005f00540053004100420044002e0074006d007000",
            "0300010000000000",
            "04000000040000000d000000",
            "0500010018000000680065006c006c006f00200077006f0072006c0064000000",
            "0200040048000000",
            "04000000040000000d0000",
            "010000000000000000",
            "07000000100000000100000001002000020000000e000000",
            "0200000006000000030000004100",
            "020000000400000003000000",
            "0300000000000000",
            "0a0000000400000001020304",
            "ff00123402000000aabb",
        ],
        "credssp" => &[
            "0123456789abcdef",
            "eb93429a8bd952f8b89c55b87f475edc",
            "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef00000000000000002400240044000000060070170000000f53006500720076006500720002000c0044006f006d00610069006e0001000c0053006500720076006500720000000000",
            "4e544c4d5353500003000000180018006c00000054005400840000000c000c00480000000800080054000000100010005c00000010001000d8000000358288e20501280a0000000f44006f006d00610069006e00550073006500720043004f004d005000550054004500520086c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa68cd0ab851e51c96aabc927bebef6a1c01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000c5dad2544fc9799094ce1ce90bc9d03e",
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "31d6cfe0d16ae931b73c59d7e0c089c0",
            "bde52cb31de33e46245e05fbdbd6fb24",
            "a448017aaf21d8525fc10ae87aa6729d",
            "d9130a8164549fe818874806e1c7014b",
            "d79e1c308aa5bbcdeea8ed63df412da9",
            "043f8582f241db351ce627e153e7f0e4",
            "e33b4ddc9c38f2199c3e7b164fcc0536",
            "d41d8cd98f00b204e9800998ecf8427e",
            "0cc175b9c0f1b6a831c399e269772661",
            "900150983cd24fb0d6963f7d28e17f72",
            "f96b697d7cb7938d525a2f31aaf161d0",
            "c3fcd3d76192e4007dfb496cca67e13b",
            "d174ab98d277d9f5a5611c2c9f419d9f",
            "57edf4a22be3c955ac49da2e2107b67a",
            "9294727a3638bb1c13f48ef8158bfc9d",
            "750c783e6ab0b503eaa86e310a5db738",
            "56be34521d144c88dbb8c733f0e8b3f6",
            "697eaf0aca3a3aea3a75164746ffaa79",
            "56461ef2342edc00f9bab995690efd4c",
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
            "6f630fad67cda0ee1fb1f562db3aa53e",
            "8de40ccadbc14a82f15cb0ad0de95ca3",
            "c5dad2544fc9799094ce1ce90bc9d03e",
            "0c868a403bfd7a93a3001ef22ef02e3f",
            "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa",
            "68cd0ab851e51c96aabc927bebef6a1c",
            "55555555555555555555555555555555",
            "3012a003020106a10b30093007a0050403010203",
            "300da003020103a4060204c000006d",
            "3005a003020107",
            "3080a0030201060000",
            "308105a003020106",
            "3005a003020101",
            "3006a00402020006",
            "300fa003020106a303040100a203040100",
            "300ca003020106a5050403000000",
            "3082010fa003020102a1820106048201023081ffa01a0418620062006200620062006200620062006200620062006200a181e03081dda003020101a22e042c4f004d004e0049004b0045005900200043006100720064004d0061006e002000330078003200310020003000a350044e6c0065002d004d00530053006d00610072007400630061007200640055007300650072002d00380062006400610030003100390066002d0031003200360036002d002d0035003300320036003800a45404524d006900630072006f0073006f006600740020004200610073006500200053006d00610072007400200043006100720064002000430072007900700074006f002000500072006f0076006900640065007200",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "01234567012345670123456701234567",
            "594847328451bdfa85056225462cc1d867d877fb388df0ce35f25ab5562bfbb5",
            "68aa2e2ee5dff96e3355e6c7ee373e3d6a4e17f75f9518d843709c0c9bc3e3d4",
            "50006c00610069006e007400650078007400",
            "59f600973cc4960a25480a7c196e4c58",
            "4788dc861b4782f35d43fd98fe1a2d39",
            "54e50165bf1936dc996020c1811b0f06fb5f",
            "010000007fb38ec5c55d497600000000",
            "04dd7f014d8504d265a25cc86a3a7c06",
            "60e799be5c72fc92922ae8ebe961fb8d",
            "a02372f6530273f3aa1eb90190ce5200c99d",
            "01000000ff2aeb52f681793a00000000",
            "56fe04d861f9319af0d7238a2e3b4d457fb8",
            "0100000045c844e509dcd1df2e459d36",
            "00010203040506a0",
            "0001020304e538b0",
            "300c060a2b06010401823702020a",
        ],
        "display" => &[
            "13ff20fefd60017df5c29a386001678ba378af",
            "fffffffffefd",
            "fec084604b19",
            "fd8c3e0e87c1",
            "02ff8064640afd05fe00",
            "2800000000000000",
            "2001020304050600",
            "30200102200304200506",
            "010203ee040506ee",
            "60000720010021",
            "6b01400aff05",
            "82030201060504",
        ],
        "dvc" => &[
            "58000200333311113d0aa704",
            "100300000000",
            "80001c00000003000200",
            "80000800000001000000",
            "900002000000",
        ],
        "egfx" => &[
            "e103002b000000110000000454686520717569636b2062726f776e200e00000004666f78206a756d7073206f7665100000002439080e91f8d8613d1e440643799c02",
            "e024ce9b19621800",
            "ce9b19621800",
            "e102001d000000",
            "e1ffff00000000",
            "0c0000000c00000005000000",
            "0b000000100000000403020109000000",
            "090000000f00000001000004000320",
            "0a0000000a0000000700",
            "04000000180000000200010203ff01000000000010001000",
            "060000001c0000000100887766554433221103000100020003000400",
            "0700000012000000020104030100ffff0200",
            "080000000a0000000201",
            "050000001e00000001000200000000000800080002000a001400f6ffecff",
            "0f000000140000000100000064000000c8000000",
            "0d00000014000000ffffffff0100000002000000",
            "0e0000005401000080070000380400000100000000000000000000007f070000370400000100000000000000",
            "1300000014000000040008000400000002000000",
            "1200000022000000010000010a0010000000",
            "10000000160000000100010203040506070800010000",
            "11000000100000000300060009000200",
            "10000000000000005615",
            "0102030405060708",
            "0100000021000000",
            "0000000002000100",
            "080000000102030405060708",
            "0200000017000000010009000d0c0b0a2002000000aabb",
            "030000000e000000010002000000",
            "0102ff6565656565",
            "0400000010000000010000000000ffff",
            "120000000a000000ffff",
        ],
        "fastpath" => &[
            "c41130356b5bb534c84726185e760ede28",
            "200008ab026f01",
            "30356b5bb534c847",
            "26185e760ede28",
            "0102030405060708",
            "80101000010301020304050607080909",
            "800601020304",
            "210300070809",
            "030000050000",
        ],
        "gcc" => &[
            "0d00000000000000",
            "01c0080004000800",
            "03c0080020000000",
            "02c00d00010000000000000000",
            "030c0e00eb030300010002000300",
            "030c1000eb0302000100020000000000",
            "020c140002000000020000001000000000000000",
            "020c1400020000000200000020000000ffffff7f",
            "010c0a00040008000000",
            "000500147c0001812a000800100001c00044756361811c01c0d800040008000005000401ca03aa09040000ce0e000045004c0054004f004e0053002d0044004500560032000000000000000000000004000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ca010000000000180007000100360039003700310032002d003700380033002d0030003300350037003900370034002d003400320037003100340000000000000000000000000000000000000000000000000004c00c000d0000000000000002c00c001b0000000000000003c02c0003000000726470647200000000008080636c6970726472000000a0c0726470736e640000000000c0",
            "000500147c00012a14760a01010001c0004d63446e8108010c0c000400080000000000030c1000eb030300ec03ed03ee030000020cec00020000000200000020000000b80000001011772030610a12e434a11ef2c39f317da45f01893496e0ff1108697f1ac3d201000000010000000100000006005c005253413148000000000200003f00000001000100cb81feba6d61c35505d55f2e87f87194d6f1a5cbf15f0c3df8700296c4fb9bc83c2d55aee8ff3275ea6879e5a201fd31a0b11f55a61fc1f6d1838863265612bc000000000000000008004800e9e1d628468b4ef50adffdee2199acb4e18f5f815782ef9d965263271829dbb34afd9ada42adb56921890e1dc04c1aa8aa713e0f54b99ae499683f6cd67684610000000000000000",
        ],
        "info" => &[
            "45ca46fa5ea7bebc",
            "0102030405060708",
            "1c001c000000",
            "0300005e02f08064000603eb7050010200004800000091ac0c8f648c39f4e7ff0a3b79115c13512acb728f9db7422ef7084c8eae559962d28181e466c805ead473063fc85faf2afdfcf164b33f0a151ddb2c109d30110000000000000000",
            "4800000045ca46fa5ea7bebc",
            "09040904b34300000a000c000000000000004e005400440045005600000065006c0074006f006e007300000000000000000002001e003100350037002e00350039002e003200340032002e003100350036000000840043003a005c006400650070006f00740073005c00770032006b0033005f0031005c007400650072006d007300720076005c006e006500770063006c00690065006e0074005c006c00690062005c00770069006e00330032005c006f0062006a005c0069003300380036005c006d007300740073006300610078002e0064006c006c000000e0010000500061006300690066006900630020005300740061006e0064006100720064002000540069006d0065000000000000000000000000000000000000000000000000000a0000000500020000000000000000000000500061006300690066006900630020004400610079006c0069006700680074002000540069006d0065000000000000000000000000000000000000000000000000000400000001000200000000000000c4ffffff00000000010000000000",
            "0300002a02f08068000103eb701c880202038d439aabd52a3139624dc1ec0d9988e6daab2c02724d4990",
            "ff031000070000000200000004000000",
            "08000000100001050102030405060708",
            "0123456789abcdef",
            "ff031100070000000200000001000100aa",
        ],
        "input" => &["200008ab026f01", "21000800000000"],
        "mcs" => &[
            "0102030405060708",
            "030001a002f0807f658201940401010401010101ff30190201220201020201000201010201000201010202ffff020102301902010102010102010102010102010002010102020420020102301c0202ffff0202fc170202ffff0201010201000201010202ffff02010204820133000500147c0001812a000800100001c00044756361811c01c0d800040008000005000401ca03aa09040000ce0e000045004c0054004f004e0053002d0044004500560032000000000000000000000004000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ca010000000000180007000100360039003700310032002d003700380033002d0030003300350037003900370034002d003400320037003100340000000000000000000000000000000000000000000000000004c00c000d0000000000000002c00c001b0000000000000003c02c0003000000726470647200000000008080636c6970726472000000a0c0726470736e640000000000c0",
            "0300015102f0807f668201450a0100020100301a020122020103020100020101020100020101020300fff80201020482011f000500147c00012a14760a01010001c0004d63446e8108010c0c000400080000000000030c1000eb030300ec03ed03ee030000020cec00020000000200000020000000b80000001011772030610a12e434a11ef2c39f317da45f01893496e0ff1108697f1ac3d201000000010000000100000006005c005253413148000000000200003f00000001000100cb81feba6d61c35505d55f2e87f87194d6f1a5cbf15f0c3df8700296c4fb9bc83c2d55aee8ff3275ea6879e5a201fd31a0b11f55a61fc1f6d1838863265612bc000000000000000008004800e9e1d628468b4ef50adffdee2199acb4e18f5f815782ef9d965263271829dbb34afd9ada42adb56921890e1dc04c1aa8aa713e0f54b99ae499683f6cd67684610000000000000000",
        ],
        "nscodec" => &[
            "0002000004060000",
            "1010020701020304",
            "101010100701020304",
            "1010ff1c00000001020304",
            "0505ff1d00000001020304",
            "0505ffffffffff01020304",
            "0505ff1c0000000102030409",
            "71000000070000000b000000070000000301000063630164640063630264640063630064640163630164640163630164640063630064640163630064640c63630064640c63630064640c63630064640c6364640463646363006464036364640363630064636300646403656364640163646400656464066364640063630064640464656565222222222222223737193637370637373737ffff90ffffffff",
            "ff3f0fffff3f0fffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff3f0fffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff3f0fffff4010ffff4010ffff4010ffff3f0fffff3f0fffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff3c14ffff3b13ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff3b13ffff3b13ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4111ffff3f0fffff4010ffff4010ffff4010ffff3f0fffff4010ffff4010ffff4111ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff3f0fffff4010ffff4010ffff3f0fffff3f0fffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4010ffff4111ffff4111ff",
        ],
        "redirect" => &[
            "00040402020000001d0b00004600000032003000300031003a0034003800390038003a00320062003a0032003a0039006400650037003a0034003500360039003a0066006200330039003a00650066003200390000001c000000610064006d0069006e006900730074007200610074006f007200000016000000540053002d005300540052004500530053003100000078000000",
            "020000804453484c066f271b2910f9d958fb467df9e10214a215aa00345c76a45276fd04d62d858d646988801b8d0eb0b79bd3d884c610a2e9b6e006995d85162dbfd8f19977752dbee277a63f5efb86caed04813111d3b9fc32ad45dfadcab78d026f9265c6d7b468cdf649bcb888876e01ced095fd0000",
            "020000804453484c0210f3e3bfb137952880b756f37c274a43cc50985905b56b509762f8cfc01b6a0616dbb9b1ba2101f4ea82dc3717657dbe58ec34e9330712c1768df5bca29f2cef32a7a480a905f70294968d95b82cdb554a7808eb8710c78ba90ae644abec6bee42bb32e7b0ef3cae4573a669690000",
            "5a0000006a00690061007a006f0075002d00740065007300740032002e00740073002d0073007400720065007300730031002e006e00740074006500730074002e006d006900630072006f0073006f00660074002e0063006f006d0000001a0000004a00490041005a004f0055002d0054004500530054003200000070000000020000004600000032003000300031003a0034003800390038003a00320062003a0032003a0039006400650037003a0034003500360039003a0066006200330039003a00650066003200390000001e0000003100350037002e00350039002e003200340030002e003100340034000000c0c0c0c0c0c0c0c0",
            "0d020a00ea035f59",
            "070000000900000001000000",
            "060002010110",
            "060001000100",
            "060002001410",
            "060002001401",
            "0800030002000300aabbcc",
            "080004002b0002000908",
            "060004002904",
            "060004002906",
            "0e00050040081100000033000000",
            "0e00050080082200000033000000",
            "12000500c008110000002200000033000000",
            "080001000100",
            "060101000100",
            "060001009999",
            "06000100010000",
            "080004002b000000",
            "080003000200ff7f00",
            "0600050040080000000000000000",
            "060102010000",
            "0e01060003006400000000100000",
            "0e0106000b000100000002000000",
            "0e0107001800bc0a000012000000",
            "060001000000",
            "0e01010000000000000000000000",
            "060101007700",
            "7856341202000000",
            "0100000004400080",
            "0200000000000000",
            "0200000001000000",
            "0ac0080005010000",
            "080c080001020000",
            "01c0080000000000",
            "0ac00c0000000000",
            "0d001600ea03ea030100010000",
        ],
        "rfx" => &[
            "00010000000000000000000000000000",
            "00000000000000000000000100000000",
            "c4cc0e0000000100000000000100c6cc170000000100cd010000000000400040",
            "00c1ca0100c7ccd90300000100c2ca0000515001400100be0300006666778898",
            "c3cabe0300000000000000000026013d01480119821d10629d28852ca214b288",
            "52ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214b2",
            "8852ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214",
            "b28852ca214b28852ca214b00020f4400cc11e202622203323c423888650f122",
            "684c918510344c8478a20d13211e290689908f148344f423c520d13d08f14834",
            "4f423c520d13d08f148344f423c520d13d08f148344f423c520d13d08f148344",
            "f423c520000847701502e07fe49dc25171f499c957ff32879d17d6506e062fac",
            "a09c0c5f59413818beb28270317d65000010ff9c3341f1c4b03cffa215bd7bea",
            "869b5ffc788cf5eda868dafd3c457af4d4346d7e9e22bd7a6a1a36bf4f115ebd",
            "350d1b5fa788af5e9a868dafd3c457af4d4346d7e9e22030001b047f04315fc2",
            "94af05295e0a52bc14a578292578292578292568524af0524af0524ad0a495e0",
            "a495e0a495a1492bc1492bc1492b4292578292578292568524af0524af0524ad",
            "0a495e0a495e0a495a1492bc1492bc1492b429257829257800020f0200ac13fc",
            "c00a20102b27f980b008aa3d608c0b24ff3080c0aa13fcc20305909fe610182c",
            "84ff308182c84ff308182c84ff310305909fffd840605909fe6101816427f984",
            "060b213fcc20305909fe610305909fe610305909fe620000421500101501fe20",
            "84d5010a8ff140337817f9c203830178e101c100bc7080e0805e384070402f1c",
            "203820178e10000087d50870ef81a2d8fffffffbd12d4ea6ce20a4ef0578353a",
            "9b388293bc15e0d4ea66710527782bc129d4cce20a4ef0578253a999c4149de0",
            "af04a7533388293bc15e094ea66710527782bc0018001bfc11c10f4ac14f4ac1",
            "4f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a550a6caa",
            "14f4aa14f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a5",
            "50a6caa14f4aa14f4aa14d95429e95429e95429b2a800041e3803fe2099c0022",
            "0703e1267006071f04670061df0267000c3bfe013380061dff0099c0030eff80",
            "4ce001877fc0267000c3bfe013380061dff0099c0030eff804ce001877fc0267",
            "000c3bfe013380061dff0099c0030eff804ce001877fc026700000083c201ff1",
            "00f0050293843d20f05281c7ffffea54018005f54a803000b6a54018005f54a8",
            "03000bea950060016d4a80300000223fba08102b1ff2203e499c1f6e0f5a0ffb",
            "1846ae279b83cb41f31846ae279b83c5a0f98c22d7138dc1e2d07cc6116b89c6",
            "e0f1683e6308b5c4e37078b41f31845ae271b83c5a0f98c22d713083c000c5cc",
            "080000000100",
            "c7cc3e0b00000100c2ca0000515001400100230b00006666778898c3ca230b00",
            "0000000000000000ae03cf039303c00101154899c741a1126811dc222974effd",
            "2092e04ea8693bfd4183bf28530c1fe2540c777ca3057c30d09ce809391a5dff",
            "e2012213809087d29ffdfd50090d24a08fabfe3c0484c69cdef880c32250af4c",
            "2a7ffee05ca9528a067d3d090365a3afd2611f7204508d3e164a3ffffd414287",
            "243706172e56059c1cb3846afffb438ba37a324328e11f5054fccaa5dfff0804",
            "481561d97643f82a07e965f7c6892d40a1c3358df5edf591ae2fcc01ce0348c0",
            "8d63f4fd50202d0c9bb08d13c08a09521b026e423bd0134e840126886a048434",
            "2aa500ba544858ea5402b41da7fa4782ec7a77fd0092666204a69bfff680c069",
            "01c23e9014202ffc409659580cb11368202eb5f5dffff8fc5688602453b54146",
            "5ff8f17ede4a0897e055038fe5756103f2e19001a28e88049805936bffeac060",
            "a1880449bff7ff8cb4599080306453fff5c448dadacb80386157b2af00e87b46",
            "e6d802038a0618143283d08aeebc81b428c47ff9a1690091c551fffe3fe9f170",
            "302410a7cb1f8a2493ed83003620d150e7d8ad5820092280d0ca5d1ad7f16075",
            "2af2d7f8c0324586004301fe80f7428174844ca1604ccb1458014d18a1aa470e",
            "111a407d4102e330cd338134064683a2471c04aa2012a28b81c49ca02e0632f8",
            "868501e870f946096abfe0f5a4c878e7d2970bbc3c97ffd54094b2c11818111f",
            "43c118c3837f9a31c48e7056daf617ded1020d422113dc3a3c409ef40143ea0c",
            "4673a27b0c80ffe4ad2e09b463b08c5459faac76361005f098888342002071cc",
            "c1a9973e5a0d04509223200d0a1c57d7ff10f2030f581ba511f8f1b412db1a48",
            "561fe3c750e916b4bcb04093eab55b2ffc500a6fcc25e006ab5f24fe8bcb4243",
            "7e690225c738006ee580a8a43044158fe90cd3a6c214344afe037f06a5910254",
            "f1a1a153bf11f28f8367800908123ffd4491c28330500702824d31340641796f",
            "f0cc0379002c0524ec8d2915af44c8eb4fe1fdf141488108affe5148cee7f9b6",
            "0a308311f00c3bd2a62424ef25fa5a3e923e790e3561c8aa1c2e9a277ffff07d",
            "305bbc91fffe43242866a77099286e2b182bd4a1773b969ff7ebbe1f04347584",
            "31424c65aa0950a0c45131d3263a1bf46e4a4e172584787d2c3f4618ca5ff9e5",
            "382fd8719494e2cca315b0daa9cb58e41877938a51c623c44e6dd9141e9b8dbc",
            "cb9dc41805f5a929f86d2938c744e53acdba61984a5702964202d93711de2dd4",
            "3ffe61e733d7894addb03447f4dcadaac99d7e6d4bccdc178957fdbb3775475a",
            "ec2c6e3c159254642cab9eab2bdd3c66a08f475e931a3716f489230000b03356",
            "fa141eff487a7e0f101ff491c8105684ff08ecb4ac0e0fffadc5e01a2f82049f",
            "91c20efe483679014214fffe30f00818f181459a60c179f0141210ceea315aff",
            "fc2013822fc9021f81cb00e110d2b4be87ffb01e2781b704063cc204f6060e28",
            "bc40bf121e86d46a7f181b96854c1680df2ca58d86a34a8ab41ba138a9d5ffff",
            "ea0620d2951ef42fb2120e61784a17525de4251ffec0b31fffffec0282809041",
            "88de482c42520b2f437e5078f2677841343dc80f67a1eb21fec01f2260416c00",
            "924b6010d00d0135050e87a2a05d1fa3af7ff1be8fcda5001c104015768105ef",
            "ee0060840099404a8217e9fcc47ffffd04800606dcafa77e9475740100e09100",
            "857f8ed60b202130ca628e0704e945405f474a301541cbdffffcbfc3b4466a01",
            "40d0a73418241c2a45fea8050861fda8807101259cc1471737027a15fff30145",
            "7fd680608367f89d2ff4dd8c30015142bc437a6b9f841e0048c1e0b7e07e99f2",
            "4ae9400281c300243ac5520f91c868254099a4251a04d0a291ddeb9300214924",
            "8b40753814a1fd3f8825bf3200e319fcb9f86f81c001b3932009082584e134d4",
            "1b488811a01559d70781813ba1402e2f487009c476490f2e502e4619a416a21b",
            "84a28958fc4f3f40904ca301320902809c91132cbade5d99f2ffff3d5a1fa902",
            "908ff308bd01f8d02a95410c400a20c4d4cc6b0ff080b15d283d08c2f8310249",
            "881428ede8863b009f95063715a459c880b610f0e5b81800561cff95210e7f2b",
            "c5085910e146318dece0a199bb21fffe3010d005e30850fcf30e008d688e07a6",
            "803442ed1f8800f08a21aef7fb8028860fffff82ea479591e00401440c29ff0e",
            "33e8c0540423fc815bf03c07107030d8216fefde460943fa5fff0d7230dd00db",
            "e44824970846b149c44d801260ffa4a6fff68c00400502b40ff03efc84388194",
            "8bfe49efc010498828a21c2a8b64d486d7ffffffeb916b111000694cbfb41cd8",
            "00071680600a1c8242278243c90a64205a5f4ebf8c388236020772790723b4bb",
            "575fe804dd39e90795be042bdd8e22dc142c61a3a9cd4f825da044dff496fff5",
            "2bfffe0119d2a29e43a57ff04c4c2b3c33e255ff0406292c0d225d7c93ba18af",
            "f932a6c3994679e306a6388b92224bdb1b3620b06c20ce3742e166d44934428b",
            "fa9c1299dc0687fa46f82f04a9d88207a6300fc0df35e890f0ffffa8e0d70260",
            "1ac32028a231293ceb04a5dd480e82a4b656220657e0da1027310e1177fe0260",
            "1648818c0d05177fcbbb7e252a41fd8a7fc9367ce0987e92ef7e0603133e203a",
            "bf4cc30f2e8074bf393cf0a6b2e93f41551f2cf5d27e8cae4eaa613cbc3fc4c7",
            "36dc23c8b852e28a80180000b246a2560d1294aabd0107fffa340c5ff80c1250",
            "afd6d18940a4ffe0cec449259dc1ff7e60245dcc10c0be5a12d3c3fe2d407c28",
            "9e7101d26e860bc8f29b45084c04527ef27ed9cc0b1c2080aeaffeb06d23f241",
            "e32e20114b7489ddffa838a3958215f0d0d5f1928eeec02681e947ffee0d2034",
            "313aef40b22947197f0427f1908509867d42e2545d5fe80ed02caa16bf04a7f8",
            "a2460b087a79e928627c33f40b1482fa61ebc1ff4ca4117f036844c11f813a6c",
            "7795022b5380e5101e90e8fd1fa6400b13ff4e4d7f52e8af9ac1800f0a14023c",
            "c00913e7dcc01a28a0e4838e0388d5af1abd9100b74ebadff8dbcc0243c4142a",
            "3fc80d091c44f4013cca285680a68500ea3e8feb9ffc6e07c4e03078a01e6f54",
            "7851ff564a0147024c213bfb900acc1dd247fffc701822c0b92fe97f91d3662f",
            "802c24a7fa8451ab6b7200ab3304cf43ff1751840c0150108f90344144848e08",
            "1904485084383d0252f97cd2d01f1342a02141c402023d09c8fd607d354f7fff",
            "f9976ad800c3830009504b908ac7944d47c16232282409522e2e1c9644a009c8",
            "ce64a91c190e523e3e1993a0362622089a00dd663a93d589d14006d4a822737b",
            "3d3fe30494ffffffff0c5677ace0c4061fb8a580fd681c321603de712a3d1419",
            "bec288d924925fc5900a85c23f8703a82617c406861287760a4816ed9693ec1b",
            "3073e81a3fff4dce40f30c514b849e672b15401aa0fc100fd8813587ff980f40",
            "00bac071e2001828b382cc806aa043ff2dd6048a68fffffffc1af31a2a06c001",
            "400c30c1d0d74fcb741f07d3b40d8898eada9fce2b3c55b34014ffffffeadb9b",
            "92d868080b410926408cf1b09a98c0808bf03de7ec19682103297fe16d4c0f01",
            "d151011a502a592780c16e33f180e14908e917ffffff805a1010365ecaf83a00",
            "1eb0068401f3071b4ac01e21438ea55577c7657cc2df5e0c4220d24861c81c65",
            "f8fe4c88711f825081a35409132852f5e082c3067ffa2ccff8f47ffffd0149a4",
            "b8de6284feed651f3c3cb25076305b03c008a66490c8cd146e69467ac61c87d7",
            "487b49052d5e7fcb67f0d90d1e9e53b764a5a5103906113fb1a9a6e84d4777da",
            "437689450970c2380f096fe72d823507fe64182eb80442548043126c9a55c90a",
            "a0794752652aff5011c94efe5b30a4e83063ff21121bdc1c0141511ffffac3e3",
            "55f166e2d5785efa4df261012615a9f9d9324190364eaee30b16568c6e425dd8",
            "1efe1d403a509f0914eb6e487a91887b7d8f724239b01c6518238b603000",
            "c0cc0c000000caacccca0001",
            "c3cc0d00000001ff00400028a8",
            "c1cc0a00000001010001",
            "c2cc0c000000010040004000",
            "ffcc06000000",
            "c0cb06000000",
        ],
        "share" => &[
            "16001700ef03ea030100000108001f0000000100ea03",
            "1a001700ef03ea03010000010c00140000000400000000000000",
            "1a001700ef03ea03010000010c00140000000100000000000000",
            "1a001700ef03ea03010000013bda270000000000000003003200",
            "16001700ea03ea030100140016001f00000001006344",
            "1a001700ea03ea030100b5021a00140000000400000000000000",
            "1a001700ea03ea03010012021a00140000000200ef03ea030000",
            "1a001700ea03ea03010045021a00280000000000000003000400",
            "67011100ea03ea03010004005101524450000d00000009000800ea03dce201001800010003000002000000001d0400000000000001011400080002000000160028000000000070f613f30100000001000000180000009cf613f361a6828000000000005091bf0e00040002001c00180001000100010000050004000001000100000001000000030058000000000000000000000000000000000040420f000100140000000100000022000101010101000001010101010000000101010101010101000101010100000000a106000040420f0040420f0001000000000000000a00080006000000120008000100000008000a000100190019000d00580035000000a106000040420f000cf613f3935a37f3009030e1341c38f340f613f3040000004c54dce20850dce2010000000850dce20000000038f613f32e0538f30850dce22cf613f30000000008000a0001001900170008000000000018000b000000000000000000000000",
            "ec011300ef03ea030100ea030600d6014d53545343001200000001001800010003000002000000001d04000000000000000002001c00180001000100010000050004000001000100000001000000030058000000000000000000000000000000000000000000010014000000010000002a000101010101000001010100010000000101010101010101000101010000000000a1060000000000000084030000000000e404000013002800030000037800000078000000fb09008000000000000000000000000000000000000000000a0008000600000007000c00000000000000000005000c00000000000200020008000a0001001400150009000800000000000d005800150020000904000004000000000000000c000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c000800010000000e0008000100000010003400fe000400fe000400fe000800fe000800fe001000fe002000fe004000fe008000fe0000014000000800010001030000000f0008000100000011000c0001000000001e6400140008000100000015000c0002000000000a000116002800000000000000000000000000000000000000000000000000000000000000000000000000",
            "06001300ef03",
            "ec011700ea03",
            "05001700ef03",
            "00801700ef03",
            "06001600ea03",
            "06001a00ea03",
            "06001200ea03",
        ],
        "spnego" => &[
            "2b06010401823702021e",
            "6082015d06062b0601050502a08201513082014da01a3018060a2b06010401823702021e060a2b06010401823702020aa28201010481fe4e45474f4558545301000000000000006000000070000000cffa11765e12599a347d766852bfce7097458710bb8242b4c7dfbad2da897aa311a7d868463430952562dc13c554f2010000000000000000600000000100000000000000000000005c33530deaf90d4db2ec4ae3786ec3084e45474f455854530300000001000000400000008e000000cffa11765e12599a347d766852bfce705c33530deaf90d4db2ec4ae3786ec308400000004e000000304ca04a3048302a80283026312430220603550403131b584d4c50726f766964657220496e7465726d656469617465204341301a80183016311430120603550403130b584d4c50726f7669646572a32a3028a0261b246e6f745f646566696e65645f696e5f5246433431373840706c656173655f69676e6f7265",
            "602906062b0601050502a01f301da00e300c060a2b06010401823702020aa20b04094e544c4d5353500000",
            "300c060a2b06010401823702020a",
            "300b06092a864886f712010202",
            "a1073005a0030a0101",
            "a18030000000",
            "a181073005a0030a0101",
            "a1073005a0030a0109",
            "a10c300aa203040101a0030a0101",
            "a10c300aa0030a0101a0030a0101",
            "a0063004a0023000",
            "a00a3008a006300406028001",
            "a0193017a00e300c060a2b06010401823702020aa105030305ffff",
        ],
        "update" => &[
            "a802e725e24c82b752a553503498a1a8",
            "080d0e13141516",
            "0300000002010403",
            "0300aabb02010403",
            "0100000000000000",
            "01000000007f0000",
            "0100000001000000",
            "020000000000",
            "060000000200010001000300030006001e00",
            "0800000020000500000001000200020004001000",
            "070000000201",
            "07000000020100",
            "2000010002000300020002000400000010000000",
            "200001000200030002000200ffffffffffffffff",
            "00000100000009000000",
            "000001000000090000",
            "f4010000b8010000",
            "0100000000000000ff03ff02",
            "000000000000000000000000",
            "020000000000000000000000",
            "0200000001000200030004000a0014001e002800",
            "ff0000000100",
            "0200000000000000000000007f070000370400000100000000fbffff00000000ffffffffff03000000000000",
            "70021700ea03ea0302000001700226000000",
            "01000000010012000000020000000c0000000e000000",
            "4e005400440045005600000065006c0074006f006e0073000000",
            "56021700ea03ea0302000001560226000000",
            "2600010000001c0000001c0000000100000002000000a802e725e24c82b752a553503498a1a8",
            "76021700ea03ea0302000001760226000000",
            "030000003200030000001c0000001c0000000100000009000000",
            "08000000ffffffff00000000",
            "000000000a000000",
            "43004f00520050000000",
            "01000a0014000e001600200000030400020003000000deadbe",
            "0600000000000100010018010000010001000100000001000000020000000300000000000000040000000000000009",
            "0400000004030201",
            "0400010004030201",
            "0400020000000000",
            "010000000000000000002000000001000100ffffffff00",
            "200200000100010000000000",
            "200100000100010000000000",
            "20000000010001000000000000",
            "2000ff000100010000000000",
        ],
        "usb" => &[
            "090219000101008032",
            "8006000100001200",
            "020000400000000000010000010000000000000000000000",
            "030000400000000000010000010000000000000000000000",
            "00000040000000000301000000402200000000000400000000000000",
            "00000040000000000001000000000000000000000400000004000000534b5f1a",
            "0000004000000000050100001000000010000900020000000200ffff0300000032000000",
            "000000400000000001010000020000000800000008000900000000000000000032000000000000000100000002000000030000000400000005000000060000000700000008000000090000000a0000000b0000000000",
            "020000400700000000010000aa",
            "020000400700000000010000",
            "0500008001000000",
            "000000c000000000",
            "10000900030000800100ffff00000000",
            "0800000000000000",
            "00000000010000000001000001000000",
            "00000000010000000100000000000000",
            "010000400000000000010000",
            "00000040000000000201000000000000ffffffff",
            "10000040090000000001000003000000",
            "100000400a000000040100000100000009040000",
            "100000800a0000000300000048006900000000000000",
            "100000400a0000000000000000000000",
            "100000800a000000ffffffff0000",
            "100000400b0000000701000001000000",
            "10000040090000000701000003000000",
            "1000004009000000000100000300",
            "10002a00050000000102030504000000",
            "10002a0005000000e102030504ffffff",
            "11000000010000000000000000000000aa",
            "100000000100000000000000ffffffff",
            "1800000001000000010000001000010000000000ffffffff",
            "0c00330001000000deadbeef",
            "0c0000000000000001000000",
            "100000000000000001000000ffffffff",
        ],
        "webauthn" => &[
            "0000000004000000",
            "0000000001000000",
            "9bffffffffffffffff",
            "a467636f6d6d616e640565666c616773006774696d656f7574006d7472616e73616374696f6e49645000000000000000000000000000000000",
            "a467636f6d6d616e640665666c616773006774696d656f7574006d7472616e73616374696f6e49645000000000000000000000000000000000",
            "a567636f6d6d616e640765666c616773006774696d656f7574006772657175657374507fdfbddf0000000000000000000000006d7472616e73616374696f6e49645000000000000000000000000000000000",
            "7fdfbddf000000000000000000000000",
        ],
        "x224" => &[
            "0300002c27e00000000000436f6f6b69653a206d737473686173683d656c746f6e730d0a0100080000000000",
            "0300000b06e00000123400",
            "010108000b000000",
            "0300000b06d00000123400",
            "0201080002000000",
            "0300080005000000",
            "0301080005000000",
            "0900080000000000",
            "0ed00102030400",
        ],
        "disp" => &[
            "0500000014000000020000000010000070080000",
            "0200000038000000280000000100000001000000000000000000000080070000380400005802000054010000000000006400000064000000",
            "02000000600000002800000002000000010000000000000000000000800700003804000058020000540100000000000064000000640000000000000000fbffff00000000000500000004000000000000000000005a000000960000008c000000",
            "02000000100000002800000000000000",
        ],
        "touch" => &[
            "da1b1c1d1e1f2a",
            "c0400000",
            "ffffffff",
            "c0200000",
            "dfffffff",
            "9fffffffff",
            "a02000000000",
            "ffffffffffffffff",
            "01000a00000000000100",
            "01000e0000000000030001000000",
            "02001000000003000000000003000a00",
            "040006000000",
            "050006000000",
            "06000700000005",
            "03001000000000010100010040642519",
            "0300240000009a1b1c0101da1b1c1d1e1f2a0207ba1b1c5a1b1a42039a1bda1b413b4400",
            "08001800000005010100001f0a140a0142008167c05a805a",
            "070006000000",
            "01000b0000000000010000",
            "010006000000",
            "04000700000000",
            "060006000000",
            "02001100000003000000000003000a0000",
            "03000900000000ffff",
            "08000900000000ffff",
            "03000b0000000001ffff00",
        ],
        "security" => &[
            "1011772030610a12e434a11ef2c39f317da45f01893496e0ff1108697f1ac3d2",
            "01000000010000000100000006005c005253413148000000000200003f00000001000100cb81feba6d61c35505d55f2e87f87194d6f1a5cbf15f0c3df8700296c4fb9bc83c2d55aee8ff3275ea6879e5a201fd31a0b11f55a61fc1f6d1838863265612bc000000000000000008004800e9e1d628468b4ef50adffdee2199acb4e18f5f815782ef9d965263271829dbb34afd9ada42adb56921890e1dc04c1aa8aa713e0f54b99ae499683f6cd67684610000000000000000",
            "37a870fe9ab9a854cb9879447ab9eb3806ea26a147ea19705df352887021b59e50b4e1f51ad82d514d1aad797c8946b0cc667402d8285d9dd7cafc600f38f9b3",
            "c107e7d4d3388d36f59e8b960d5565082825a32ec768d644852d32f672a89bba5e8282f05c0ceb6b126aa74515ce41e003e5e66ddffd58610b07a47bb3f37194",
            "ffee0000000000000000000000000000000000000000000000000000000000ff",
            "c0129666be28607bb0b403feda386ab9399d10a276b88b4ce4259a229ee00134d4c13738b7ef500955c5b335179ebd9e45933cd85de67ca9c3702e18f2237109",
            "87a71932da11875558001616256568f8243ee6fae9674994cf92cc3399e80860179a129f24ddb12499c73ab80a7b0ddd350779170b519bb3c7100113e73ff35f",
            "f5cc18ee45e94da67902ca765133e17f00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01",
            "0fc43bc6e7f59ea76d1959c2598c9bac3a1d8c420f011aae69f87dfa9551a6ff9d75b67132cd35bfe6f36595bd3ae2f10d1319e6103519e22131e82900b7f70f",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
            "01234567012345670123456701234567",
            "dea356a2cddd90c7a7ecedc5ebb563934f460452",
            "b617318655057264e28bc0b6fb378c8ef146be00",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            "b2396305f03dc027ccc3524a0a1118a8",
            "010200004800000091ac0c8f648c39f4e7ff0a3b79115c13512acb728f9db7422ef7084c8eae559962d28181e466c805ead473063fc85faf2afdfcf164b33f0a151ddb2c109d30110000000000000000",
            "ec531a8b7aad52da47918d3e3ac7eb10",
            "98d1265c3a1ba2469d7a2acfbc0fafd9",
            "b99465830113eabd70a17644c9bc8a24",
            "480000006d88655d8feb53f68e34ebe18b3fbdf96759ed623f9658786c7863b8abee3c56490c54864373391e",
            "480000006d88655d8feb53f6acd79b3d7804ff03e1d2309d65673e8953412f08959450555c1445b678f47dab",
            "48080000234b5cd6cb7b7c898e34ebe18b3fbdf96759ed623f9658786c7863b8abee3c56490c54864373391e",
            "48080000e39f4456f874137eacd79b3d7804ff03e1d2309d65673e8953412f08959450555c1445b678f47dab",
            "d1531a8b7aad52da",
            "d1d1265c3a1ba246",
            "d19465830113eabd",
            "4800000093b2b6a35faca0324377955f6978f73f46fd327c078a2b27bc2e0e3221cc6c5e3efd9a2fb0cae70e",
            "4800000093b2b6a35faca0322ac0f792702c5a2f8d60cb2bd272551bddf7d765a43bd0bb98594d92d369aafa",
            "4808000092d1babd097c83234377955f6978f73f46fd327c078a2b27bc2e0e3221cc6c5e3efd9a2fb0cae70e",
            "4808000022b3db7596728f732ac0f792702c5a2f8d60cb2bd272551bddf7d765a43bd0bb98594d92d369aafa",
            "d1269e8b7aad52da",
            "d1269e5c3a1ba246",
            "d1269e830113eabd",
            "4800000069c2127a5b114ea7696c0fe256467053b1d3542828126133c5a39ad116e10f145b24d1303cac7561",
            "4800000069c2127a5b114ea7ef90398ed74d449ae43df95df9bcac899c1fff334e988258e4b127c5d3ca6e0c",
            "4808000079bbd6f28709816f696c0fe256467053b1d3542828126133c5a39ad116e10f145b24d1303cac7561",
            "4808000008d12a009d0893eaef90398ed74d449ae43df95df9bcac899c1fff334e988258e4b127c5d3ca6e0c",
            "4800000045ca46fa5ea7bebc7421",
            "45ca46fa5ea7bebc",
        ],
        "orders" => &[
            "09000c48003701",
            "090f7f12012d01a0000c0055020d00048112812d80580c806080400c",
            "09017f021a00c3010d000d00f0ffff005bef0081",
            "0910df31e400b7000e02c5015affff00aeb2041900084080e480b7820e1b1b810732813980d532fec732820e8178",
            "090a3c00040003730206",
            "090a7c00040003730206",
            "0912bf0187011c01f10012005cef04160008408187811c80f10101011080f00110ff101080f101",
            "09027d0700a101f100cc2f018e",
            "09027d0700a101f100cc2f018e00",
            "0911ff012d034e0110001000cc2d030501104a000000000000000000832d815d1001017f0f01017f0e01017f0d01017f0c01017f0b01017f0a01017f0901017f0801017f0701017f0601017f0501017f0401017f0301017f0201017f0101",
            "490d97ff000200060115001500",
            "490e3f8e01003c011f0140000c00b8ffff003b1eff7f",
            "0d091e000f0100e7000200f3003a035e013d035b01",
            "1d091e02a53d031a4a031b03b10ea65bef00",
            "190b1b74450000797010",
            "191b0001206a0227380039073a063b073c063d0618041f06170214041b061906450518061f061f0214024606ff1524",
            "191be83f3800ffffff0c026e014d027b0109026e01f6027b010c02790103fe0400",
            "0913ff70070003ffff00743b000e00710042007e0000807c0015000001060204030805090606060607060802ff0012",
            "0913e0205901610166016401",
            "1913e060e2d5e2e203fe1c00",
            "0d18fb7e0f8b00b1002c04bd00060003ffff008b00b1009300be000d00fe7f00800080bb001300014a060a808080b8c4848484848400006800",
            "808080b8c484848484840000",
            "0d147f43ae00b2005c36020d030d0120ba0036d0000000000000000000000000000080c07680b54a809fffa18081ff7d805dff5f33ff4c08ff3f5cff3effb1ff46ff8aff59ff6bff73ff52ff96ff42ffbeff3e69ff4115ff518040ff688069ff87808bffad80a75880b90380c22f80c1805980b5807e80a1809d808580b1806080c03880c30c80bb6080abffb58091ff8e8070ff6e8049ff541eff4471ff3d46ff41ff9dff4fff7aff65ff5dff83ff49ffaaff3f53ff3e7fff492bff5b8055ff76807bff9a80994180b16e80bf1980c3804580bc806c80ad808e809480a88073817d806f",
            "0915ef1bea0046010d010800000403810803058809260977",
            "2d1673f801b80200c000206c0000000000040000ff7e76ff416cff2462ff2b59ff5551ff9c497343804dffbe8099ffba80cdffb780deffb680caffb68096ffb78048ffba6fffbeff9743ff524aff2b51ff2459ff4463ff816c56762f80820a80bf1480dd1e80d42780ab2f8064370d3dffb38042ff678046",
            "0d197f29ca00fb3c02ca004701eb033c020d02c02100",
            "0d1aff0cb003b9c909008efe10015e020d01ffff006030000205",
            "0d070c0f0000000000001e0126002800",
            "1d071c87390386004e037dfbf90d",
            "1d071c87390386004e037dfbf90d00",
            "09080c02000100",
            "1d087c039b007cfe0302a40001050040809b051a",
            "41042000",
            "0900081100",
            "4901020500",
            "510303ff",
            "4901036400c800",
            "05003105fe",
            "090f602e010000",
            "03030000040200001001080100000010",
            "03da00a10c052040dcffff",
            "030000000105",
            "78563412f0debc9a05060903",
            "03fc0300000100000100000000000080000080000000808000",
            "033700100003070331000000f8ff05000800c0c0c0c0c0c0c0f832000000faff060008007ccccccccc7c0c7833000000f8ff070008007cc6c6c6c6c6c67c4c0067004f00",
            "c0c0c0c0c0c0c0f8",
            "7ccccccccc7c0c78",
            "0304003701033400490303a0a0a0002200",
            "030000000003010105000000000008000800ffffffffffffffff",
            "030700000007000108088108aa55aa55aa55aa55",
            "aa55aa55aa55aa55",
            "030100341206aabb9999999999999999",
            "aabb999999999999",
            "030000a10c0803001111111122222222dead",
            "03ff7f000001",
            "03f0ff0000010000",
            "0600806001100001000200",
            "06008060011000ffff0200",
            "3601000000",
            "1220050040003000050000000800070002000300ff000000",
            "0a0520010010000800030000000300aabbcc",
            "0a0520010010000800040000000300aabbcc",
            "0e0101000200aabb",
            "160002000a00000014000000dead",
            "1a000100de",
            "220104000700010009000000de",
            "0000eeee0200dddd",
            "ffff09000c48003701",
            "09027f0100020003000400cc05000600",
            "090a7f0100020003000400050607",
            "09071f01000200030004000500",
            "0d00000f00000000f3020000",
            "0d00000f0100020003000400",
            "0d00000f00004c0100040000",
            "0d00000f2e0089000005ad00",
            "411f6400c8000a000a00f0",
            "19000101",
            "4901043601",
            "4d0b212c0105",
            "033700300c08ff7f3550ecbc745265b72000000005000200280000005b4f45ff5b4f45ff5b4f45ff5b4f45ff5b4f45ff5b5045ff5b5045ff5b5045ff5b5045ff5b5045ff",
            "180100020400030003000000",
            "122041000800ab0105000000000007000700020001000000",
            "4bdc28e702",
            "0a0720010004001e007a0100007a01021cdf600290df6002fc19f56c8f6a9a025f07000088df600202000000a8e68d02000000000000000000000000000000000000000000000000000000000000000000000000010000000100000084df60026fe328e7080000000540008000000000ee719a02a8e06002e357ec6c020000008f6a9a025f07000090e060020400000005739a021fe799021e00000001000000a8e68d0201000000d0df600202000000fcc33800ff170000102f99020f739a0200000000f02e9902baed7c02000000018d6a9a02ffff000000000000002f99024852f8000d0000000000000004000000baed7c02000000000a000000000100000a00000010339902ee719a0210739902ff1f0000ffff0000ffff000068e060021a4ced6cd0ec7c02ea00000000000000b8e16002a8e16002f02e990202000000020000000400000087dc28e7b0e060020162e56c080000000400000000000000080000008f6a9a028f6a9a025f07000000000000c8d87a02ee719a0200000000000000004bdc28e702",
            "0e0201000010ff0371f8f8f8ff03c001",
            "22000400000000101c220000",
            "220001000800280028000000000000000000000100000000040003030000803f00000000000000000000803f0000204300000000",
            "2600040000000010",
            "2a00040000001c021c220000",
            "162400102422000024220000",
            "1aef0010",
            "1ee724022422000024220000",
            "10101010",
        ],
        "clipnew" => &[
            "0100000000000000deadbeef",
            "04000000040000000d00000000000000",
            "01000000000000000000000000",
            "04000000100000000d00000000000000",
            "0c0000000400000001020304",
            "02000000e00000008ac00000520069006300680020005400650078007400200046006f0072006d0061007400000045c10000520069006300680020005400650078007400200046006f0072006d0061007400200057006900740068006f007500740020004f0062006a006500630074007300000043c100005200540046002000410073002000540065007800740000000100000000000d000000000004c000004e006100740069007600650000000ec000004f0062006a006500630074002000440065007300630072006900700074006f0072000000030000000000100000000000070000000000",
            "0a0000000400000008000000",
            "0b0000000400000008000000",
            "0a0001000400000008000000",
            "0b00000003000000080000",
            "0b000000050000000800000000",
            "0800000018000000020000000100000001000000000000000000000008000000",
            "0800000018000000020000000100000002000000000000000000000000000100",
            "080000001c00000007000000ffffffff0200000078563412cdab00001000000009000000",
            "03000000",
            "00000000",
            "04000000",
            "08000000",
            "01000000",
            "080000001400000002000000010000000100000000000000",
            "090001000c000000020000002c00000000000000",
            "090001003000000002000000",
            "090002000400000005000000",
            "090000000400000005000000",
            "09000100020000000500",
            "ffffffff01000000",
            "2c000000",
            "460069006c00650031002e00740078007400",
            "0a000000",
            "460069006c00650032002e00740078007400",
            "020000002e00000079c00000",
            "040000000400000079c00000",
            "0807060504030201",
            "02000000",
            "ffffff7f",
            "080000002c020000a7010000010009000003",
            "010009000003",
            "00000000330000006600000099000000cc000000ff00000000330000",
        ],
        "usbnew" => &["07000080", "deadbeef"],
        _ => &[],
    };
    table.iter().map(|s| unhex(s)).collect()
}

/// Seeds built here because the module's tests build theirs with the encoders.
#[allow(clippy::too_many_lines)]
fn extra_seeds(module: &str) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = Vec::new();
    if module == "channel" {
        let payload: Vec<u8> = (0..40u8).collect();
        if let Ok(chunks) = rdpkit::channel::encode_chunks(&payload, 16) {
            v.extend(chunks);
        }
    }
    if module == "dvc" {
        // Data, DataFirst and Create shaped PDUs, hand-laid per MS-RDPEDYC 2.2.
        v.push(vec![0x30, 0x03, 1, 2, 3, 4]);
        v.push(vec![0x24, 0x05, 0x0a, 1, 2, 3, 4, 5]);
        v.push(vec![0x10, 0x05, b'a', b'b', b'c', 0]);
        v.push(vec![0x20, 0x07, 0x04, 0x00, 0x00, 0x00, 1, 2, 3, 4]);
        v.push(vec![0x50, 0x00, 0x03, 0x00, 0x01, 0x00]);
        v.push(vec![
            0x40, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    if module == "input" {
        v.push(vec![
            0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x1e, 0x00, 0, 0, 0, 0,
        ]);
        v.push(vec![0x20, 0x01, 0x00, 0x02, 0x00, 0x64, 0x00]);
        v.push(vec![0x00, 0x1e, 0x20, 0x01, 0x00, 0x10, 0x00, 0x20, 0x00]);
    }
    if module == "fastpath" {
        // An output PDU: header, length, one 6-byte update.
        v.push(vec![
            0x00, 0x0b, 0x80, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        v.push(vec![0x04, 0x07, 0x02, 0x00, 0x01, 0x00, 0x00]);
        v.push(vec![0x02, 0x04, 0x00, 0x1e]);
    }
    if module == "display" {
        // updateType 1, one rectangle 2x2 at 8 bpp uncompressed, then a palette update.
        let mut b = vec![0x01, 0x00, 0x01, 0x00];
        b.extend_from_slice(&[
            0, 0, 0, 0, 1, 0, 1, 0, 2, 0, 2, 0, 8, 0, 0, 0, 4, 0, 1, 2, 3, 4,
        ]);
        v.push(b);
        let mut p = vec![0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00];
        for i in 0..12u8 {
            p.push(i * 20);
        }
        v.push(p);
        // Planar-ish RLE control bytes.
        v.push(vec![
            0x08, 0x08, 0x21, 0x22, 0x23, 0x24, 0x41, 0x42, 0x81, 0x82, 0xe1, 0x01,
        ]);
    }
    if module == "credssp" {
        let target_info = credssp::encode_av_pairs(&[
            credssp::AvPair {
                id: credssp::av::NB_DOMAIN_NAME,
                value: b"D\0O\0".to_vec(),
            },
            credssp::AvPair {
                id: credssp::av::TIMESTAMP,
                value: 0x01d9_0000_0000_0000u64.to_le_bytes().to_vec(),
            },
        ])
        .expect("av pairs");
        let challenge = ChallengeMessage {
            flags: 0xe28a_8233,
            server_challenge: [9; 8],
            target_name: b"S\0".to_vec(),
            target_info,
            version: None,
        }
        .encode()
        .expect("challenge");
        let mut req = TsRequest::new(6);
        req.nego_tokens = Some(vec![challenge.clone()]);
        v.push(req.encode().expect("tsrequest"));
        v.push(challenge);
        let mut req = TsRequest::new(6);
        req.pub_key_auth = Some(vec![0x5a; 40]);
        req.client_nonce = Some([3; 32]);
        v.push(req.encode().expect("tsrequest"));
        v.push(vec![
            0x30, 0x17, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
            0x01, 0x05, 0x00, 0x03, 0x06, 0x00, 0x30, 0x03, 0x02, 0x01, 0x01,
        ]);
        if let Ok(mut client) = NtlmSession::new(
            &SecretKey::new([9; 16]),
            credssp::flag::NEGOTIATE_SEAL | credssp::flag::NEGOTIATE_SIGN,
            Role::Client,
        ) {
            if let Ok(b) = client.seal_message(b"hello world") {
                v.push(b);
            }
        }
        v.push(
            NegotiateMessage::client_default(None)
                .encode()
                .expect("negotiate"),
        );
        v.push(
            TsPasswordCreds::from_credentials(&Credentials::new("D", "u", "p"))
                .encode()
                .expect("creds"),
        );
    }
    if module == "egfx" {
        // RDP_SEGMENTED_DATA (single, uncompressed RDP8 segment) around each decodable PDU.
        for s in seeds("egfx") {
            if EgfxPdu::decode(&s).is_ok() {
                let mut w = vec![0xe0, 0x04];
                w.extend_from_slice(&s);
                v.push(w);
            }
        }
    }
    if module == "info" {
        for s in seeds("info") {
            if InfoPacket::decode(&s).is_ok() {
                let mut basic = vec![0x40, 0x00, 0x00, 0x00];
                basic.extend_from_slice(&s);
                v.push(basic);
                let mut nonfips = vec![0x40, 0x00, 0x00, 0x00];
                nonfips.extend_from_slice(&[0x11; 8]);
                nonfips.extend_from_slice(&s);
                v.push(nonfips);
            }
        }
    }
    if module == "redirect" {
        let enc = redirect::encode_unicode_string;
        let packet = ServerRedirectionPacket {
            session_id: 1,
            modifiers: 0,
            target_net_address: Some(enc("10.0.0.1")),
            load_balance_info: Some(redirect::Secret::new(
                b"tsv://x
"
                .to_vec(),
            )),
            user_name: Some(redirect::Secret::new(enc("user"))),
            domain: Some(enc("DOM")),
            password: Some(redirect::Secret::new(vec![1, 2, 3, 4])),
            target_fqdn: Some(enc("h.example.com")),
            target_netbios_name: Some(enc("HOST")),
            tsv_url: Some(b"tsv://a".to_vec()),
            redirection_guid: Some(vec![7; 16]),
            target_certificate: Some(vec![0x30, 0x03, 0x02, 0x01, 0x01]),
            target_net_addresses: Some(vec![enc("1.2.3.4"), enc("::1")]),
            pad: Some([0; 8]),
        };
        if let Ok(b) = packet.encode() {
            v.push(b);
        }
        let mut small = packet.clone();
        small.load_balance_info = None;
        small.user_name = None;
        small.password = None;
        small.tsv_url = None;
        small.target_certificate = None;
        if let Ok(b) = small.encode() {
            v.push(b);
        }
        let e = EnhancedServerRedirection {
            pdu_source: 0x03ea,
            pad2: [0; 2],
            packet,
            pad1: Some(0),
        };
        if let Ok(b) = e.encode() {
            v.push(b);
        }
    }
    if module == "update" {
        let logon = update::LogonInfoV1 {
            domain: vec![0x44, 0x4f],
            user_name: vec![0x75],
            session_id: Some(7),
        };
        for info in [
            SaveSessionInfo::Logon(logon),
            SaveSessionInfo::LogonLong(update::LogonInfoV2 {
                session_id: 9,
                domain: vec![0x44],
                user_name: vec![0x75, 0x73],
            }),
            SaveSessionInfo::PlainNotify,
        ] {
            if let Ok(b) = info.encode() {
                v.push(b);
            }
        }
    }
    if module == "usb" {
        let add = usb::AddDevice {
            message_id: 5,
            usb_device: 1,
            device_instance_id: vec![0x55, 0x53, 0x42],
            hardware_ids: vec![0x56, 0x49],
            compatibility_ids: vec![0x43],
            container_id: vec![0x7b, 0x7d],
            capabilities: usb::UsbDeviceCapabilities {
                usb_bus_interface_version: 2,
                usbdi_version: 0x600,
                supported_usb_version: 0x200,
                hcd_capabilities: 0,
                device_is_high_speed: 1,
                no_ack_isoch_write_jitter_buffer_size_in_ms: 0,
            },
        };
        if let Ok(b) = add.encode() {
            v.push(b);
        }
    }
    if module == "display" {
        let mut p = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
        for i in 0..768usize {
            p.push(u8::try_from(i % 251).expect("fits"));
        }
        v.push(p);
        v.push(vec![7, 1, 0x13, 5, 0x13, 6, 0x13, 7, 0x13, 8]);
    }
    if module == "bulk" {
        v.push(vec![0xe0, 0x04, 1, 2, 3, 4]);
        v.push(vec![
            0xe1, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5,
        ]);
        v.push(vec![0x24, 0xff, 0x80, 0x12, 0x34, 0xc0, 0x55, 0x00]);
    }
    if module == "security" {
        v.extend(security_extra_seeds());
    }
    if module == "kerberos" {
        v.extend(kerberos_seeds());
    }
    if module == "kerberos_crypto" {
        v.extend(kerberos_crypto_seeds());
    }
    if module == "egfx_forged" {
        v.extend(egfx_forged_seeds());
    }
    if module == "fastpath_seq" {
        // Pairs of (fragmentation and update code, size / 4): a valid fragment sequence, a
        // single update, a code mismatch, a continuation with no first, a compressed update.
        v.push(vec![0x20, 10, 0x30, 10, 0x30, 3, 0x10, 5]);
        v.push(vec![0x01, 40, 0x00, 1]);
        v.push(vec![0x21, 2, 0x32, 2]);
        v.push(vec![0x30, 2, 0x10, 2, 0x20, 2, 0x10, 2]);
        v.push(vec![0x81, 2, 0x20, 2, 0x20, 2, 0x00, 1]);
        v.push(vec![0x20, 255, 0x30, 255, 0x30, 255, 0x10, 255]);
    }
    if module == "orders" {
        let mut enc = orders::OrderEncoder::new();
        let rects = [
            orders::DeltaRect {
                left: 5,
                top: 6,
                width: 7,
                height: 8,
            },
            orders::DeltaRect {
                left: 5,
                top: 9,
                width: 70,
                height: 200,
            },
            orders::DeltaRect {
                left: -3,
                top: 9,
                width: 1,
                height: 1,
            },
        ];
        let (n_rects, list) = orders::encode_delta_rects(&rects).expect("rects");
        let (n_points, points) =
            orders::encode_delta_points((10, 10), &[(11, 10), (11, 20), (-5, 20)]).expect("points");
        let list_orders = [
            PrimaryOrder::DstBlt(orders::DstBlt {
                left: 1,
                top: 2,
                width: 30,
                height: 40,
                rop: 0xcc,
            }),
            PrimaryOrder::OpaqueRect(orders::OpaqueRect {
                left: 10,
                top: 20,
                width: 300,
                height: 400,
                color: orders::Color::default(),
            }),
            PrimaryOrder::MultiOpaqueRect(orders::MultiOpaqueRect {
                left: 1,
                top: 2,
                width: 3,
                height: 4,
                delta_entries: n_rects,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            PrimaryOrder::MultiDstBlt(orders::MultiDstBlt {
                left: 1,
                top: 2,
                width: 3,
                height: 4,
                rop: 0xaa,
                delta_entries: n_rects,
                coded_delta_list: list,
            }),
            PrimaryOrder::Polyline(orders::Polyline {
                x_start: 10,
                y_start: 10,
                rop2: 6,
                num_delta_entries: n_points,
                coded_delta_list: points,
                ..Default::default()
            }),
            PrimaryOrder::LineTo(orders::LineTo {
                x_start: 1,
                y_start: 2,
                x_end: 300,
                y_end: 400,
                ..Default::default()
            }),
            PrimaryOrder::ScrBlt(orders::ScrBlt {
                left: 1,
                top: 2,
                width: 3,
                height: 4,
                rop: 0xcc,
                x_src: 100,
                y_src: 200,
            }),
            PrimaryOrder::EllipseSc(orders::EllipseSc {
                left: 1,
                top: 2,
                right: 30,
                bottom: 40,
                rop2: 6,
                fill_mode: 1,
                ..Default::default()
            }),
        ];
        let mut all = Vec::new();
        for (i, order) in list_orders.iter().enumerate() {
            let mut one = Vec::new();
            if enc
                .encode(
                    Some(orders::Bounds {
                        left: 0,
                        top: 0,
                        right: 639,
                        bottom: 479,
                    }),
                    order,
                    &mut one,
                )
                .is_ok()
            {
                let mut body = vec![1, 0];
                body.extend_from_slice(&one);
                v.push(body);
                all.extend_from_slice(&one);
                let _ = i;
            }
        }
        let mut body = u16::try_from(list_orders.len())
            .expect("small")
            .to_le_bytes()
            .to_vec();
        body.extend_from_slice(&all);
        v.push(body);
    }
    if module == "touch" {
        let contact = |id: u8, flags: u32| touch::TouchContact {
            contact_id: id,
            x: -5,
            y: 70_000,
            contact_flags: flags,
            contact_rect: Some(touch::ContactRect {
                left: -3,
                top: -3,
                right: 3,
                bottom: 3,
            }),
            orientation: Some(90),
            pressure: Some(512),
        };
        let down =
            touch::CONTACT_FLAG_DOWN | touch::CONTACT_FLAG_INRANGE | touch::CONTACT_FLAG_INCONTACT;
        for pdu in [
            touch::Pdu::ScReady {
                protocol_version: touch::RDPINPUT_PROTOCOL_V300,
                supported_features: Some(1),
            },
            touch::Pdu::CsReady {
                flags: 1,
                protocol_version: touch::RDPINPUT_PROTOCOL_V200,
                max_touch_contacts: 10,
            },
            touch::Pdu::Touch(touch::TouchEvent {
                encode_time: 123_456,
                frames: vec![touch::TouchFrame {
                    frame_offset: 5,
                    contacts: vec![contact(1, down), contact(2, down)],
                }],
            }),
            touch::Pdu::Pen(touch::PenEvent {
                encode_time: 7,
                frames: vec![touch::PenFrame {
                    frame_offset: 0,
                    contacts: vec![touch::PenContact {
                        device_id: 1,
                        x: 10,
                        y: 20,
                        contact_flags: down,
                        pen_flags: Some(1),
                        pressure: Some(100),
                        rotation: Some(180),
                        tilt_x: Some(-45),
                        tilt_y: Some(45),
                    }],
                }],
            }),
            touch::Pdu::SuspendInput,
            touch::Pdu::DismissHoveringTouchContact { contact_id: 3 },
        ] {
            if let Ok(b) = pdu.encode() {
                v.push(b);
            }
        }
    }
    if module == "disp" {
        let mon = |i: i32, flags: u32| disp::Monitor {
            flags,
            left: i * 1920,
            top: 0,
            width: 1920,
            height: 1080,
            physical_width: 600,
            physical_height: 340,
            orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        };
        for monitors in [
            vec![mon(0, disp::MONITOR_PRIMARY)],
            vec![mon(0, disp::MONITOR_PRIMARY), mon(1, 0), mon(-1, 0)],
        ] {
            if let Ok(b) = DispPdu::MonitorLayout(disp::MonitorLayoutPdu { monitors }).encode() {
                v.push(b);
            }
        }
    }
    if module == "clip" {
        v.extend(seeds("clipnew"));
        let file = |name: &str, size: u64| rdpkit::clip::FileDescriptor {
            flags: rdpkit::clip::FD_ATTRIBUTES
                | rdpkit::clip::FD_FILESIZE
                | rdpkit::clip::FD_WRITESTIME,
            attributes: rdpkit::clip::FILE_ATTRIBUTE_ARCHIVE,
            last_write_time: 132_000_000_000_000_000,
            size,
            name: name.to_string(),
        };
        for files in [
            Vec::new(),
            vec![file("a.txt", 5)],
            vec![
                file("dir", 0),
                file("dir\\\u{e9}\u{4e2d}\u{1f600}.bin", u64::MAX),
                file("c", 1 << 33),
            ],
        ] {
            if let Ok(b) = (rdpkit::clip::FileList { files }).encode() {
                v.push(b.clone());
                let pdu = ClipPdu::FormatDataResponse {
                    status: rdpkit::clip::ResponseStatus::Ok,
                    data: b,
                };
                if let Ok(wire) = pdu.encode() {
                    v.push(wire);
                }
            }
        }
        let request = ClipPdu::FileContentsRequest(rdpkit::clip::FileContentsRequest {
            stream_id: 9,
            index: -1,
            op: rdpkit::clip::FileContentsOp::Range {
                offset: 1 << 40,
                length: u32::MAX,
            },
            clip_data_id: Some(4),
        });
        if let Ok(wire) = request.encode() {
            v.push(wire);
        }
        let size_request = ClipPdu::FileContentsRequest(rdpkit::clip::FileContentsRequest {
            stream_id: 1,
            index: 0,
            op: rdpkit::clip::FileContentsOp::Size,
            clip_data_id: None,
        });
        if let Ok(wire) = size_request.encode() {
            v.push(wire);
        }
        let response = ClipPdu::FileContentsResponse {
            status: rdpkit::clip::ResponseStatus::Ok,
            stream_id: 1,
            data: u64::MAX.to_le_bytes().to_vec(),
        };
        if let Ok(wire) = response.encode() {
            v.push(wire);
        }
    }
    v
}

// ---------------------------------------------------------------------------------------------
// Targets, one list per module
// ---------------------------------------------------------------------------------------------

const FORMS: [HeaderForm; 3] = [HeaderForm::Basic, HeaderForm::NonFips, HeaderForm::Fips];

fn targets_x224() -> Vec<Target> {
    vec![
        tg("decode_tpkt_header", |b| ok!(x224::decode_tpkt_header(b))),
        tg("ConnectionRequest", |b| rt!(ConnectionRequest::decode(b))),
        tg("ConnectionConfirm", |b| rt!(ConnectionConfirm::decode(b))),
        tg("NegData::from_bytes", |b| match NegData::from_bytes(b) {
            Ok(v) => {
                let _ = v.to_bytes();
                true
            }
            Err(_) => false,
        }),
    ]
}

fn targets_mcs() -> Vec<Target> {
    vec![
        tg("ConnectInitial", |b| rt!(ConnectInitial::decode(b))),
        tg("ConnectResponse", |b| rt!(ConnectResponse::decode(b))),
    ]
}

fn targets_gcc() -> Vec<Target> {
    vec![
        tg("ConferenceCreateRequest", |b| {
            rt!(ConferenceCreateRequest::decode(b))
        }),
        tg("ConferenceCreateResponse", |b| {
            rt!(ConferenceCreateResponse::decode(b))
        }),
        tg("decode_client_blocks", |b| match decode_client_blocks(b) {
            Ok(v) => {
                let _ = gcc::encode_client_blocks(&v);
                true
            }
            Err(_) => false,
        }),
        tg("decode_server_blocks", |b| match decode_server_blocks(b) {
            Ok(v) => {
                let _ = gcc::encode_server_blocks(&v);
                true
            }
            Err(_) => false,
        }),
    ]
}

fn targets_caps() -> Vec<Target> {
    vec![
        tg("CapabilitySet::decode", |b| {
            match CapabilitySet::decode(b) {
                Ok((v, _)) => {
                    let mut o = Vec::new();
                    let _ = v.encode(&mut o);
                    true
                }
                Err(_) => false,
            }
        }),
        tg("decode_list", |b| match caps::decode_list(b) {
            Ok(v) => {
                let _ = caps::encode_list(&v);
                true
            }
            Err(_) => false,
        }),
    ]
}

fn targets_share() -> Vec<Target> {
    vec![
        tg("ShareControlHeader", |b| {
            match ShareControlHeader::decode(b) {
                Ok((v, _)) => {
                    let mut o = Vec::new();
                    let _ = v.encode_into(&mut o);
                    true
                }
                Err(_) => false,
            }
        }),
        tg("ShareDataHeader", |b| ok!(ShareDataHeader::decode(b))),
        tg("DemandActive", |b| rt!(DemandActive::decode(b))),
        tg("ConfirmActive", |b| rt!(ConfirmActive::decode(b))),
        tg("DataPdu", |b| rt!(DataPdu::decode(b))),
        tg("SharePdu", |b| rt!(SharePdu::decode(b))),
    ]
}

fn targets_input() -> Vec<Target> {
    vec![
        tg("InputPduData", |b| rt!(InputPduData::decode(b))),
        tg("FastPathEvent::decode", |b| {
            match FastPathEvent::decode(b) {
                Ok((v, _)) => {
                    let mut o = Vec::new();
                    let _ = v.encode_into(&mut o);
                    true
                }
                Err(_) => false,
            }
        }),
        tg("decode_fast_path_events", |b| {
            let mut any = false;
            for count in [1usize, 4, 255, 65535] {
                if let Ok(v) = input::decode_fast_path_events(b, count) {
                    let _ = input::encode_fast_path_events(&v);
                    any = true;
                }
            }
            any
        }),
    ]
}

fn targets_info() -> Vec<Target> {
    vec![
        tg("SecurityHeader", |b| {
            let mut any = false;
            for form in FORMS {
                if let Ok((v, _)) = SecurityHeader::decode(b, form) {
                    let mut o = Vec::new();
                    v.encode_into(&mut o);
                    any = true;
                }
            }
            any
        }),
        tg("SecurityExchange", |b| rt!(SecurityExchange::decode(b))),
        tg("InfoPacket", |b| rt!(InfoPacket::decode(b))),
        tg("ClientInfoPdu", |b| {
            let mut any = false;
            for form in FORMS {
                any |= rt!(ClientInfoPdu::decode(b, form));
            }
            any
        }),
        tg("LicensePdu", |b| rtt!(LicensePdu::decode(b))),
        tg("LicenseDataPdu", |b| {
            let mut any = false;
            for form in FORMS {
                any |= rt!(LicenseDataPdu::decode(b, form));
            }
            any
        }),
    ]
}

fn targets_fastpath() -> Vec<Target> {
    let mut reasm = fastpath::Reassembler::new(1 << 20);
    vec![
        tg("pdu_length", |b| ok!(fastpath::pdu_length(b))),
        tg("InputPdu", |b| {
            let mut any = false;
            for fips in [false, true] {
                if let Ok((v, _)) = InputPdu::decode(b, fips) {
                    let _ = v.decoded_events();
                    let _ = v.encode();
                    any = true;
                }
            }
            any
        }),
        tg("OutputPdu", |b| {
            let mut any = false;
            for fips in [false, true] {
                if let Ok((v, _)) = OutputPdu::decode(b, fips) {
                    let _ = v.parse_updates();
                    let _ = v.encode();
                    any = true;
                }
            }
            any
        }),
        tg("parse_update", |b| match fastpath::parse_update(b) {
            Ok((u, _)) => {
                let mut o = Vec::new();
                let _ = u.encode_into(&mut o);
                true
            }
            Err(_) => false,
        }),
        tg(
            "parse_updates+Reassembler",
            move |b| match fastpath::parse_updates(b) {
                Ok(v) => {
                    for u in &v {
                        let _ = reasm.push(u);
                    }
                    true
                }
                Err(_) => false,
            },
        ),
        tg("UpdateCode::from_value", |b| {
            b.first()
                .is_some_and(|x| UpdateCode::from_value(*x).is_ok())
        }),
        tg("bitmap_rects+palette", |b| {
            let mut fb = Framebuffer::new(64, 64, 8).expect("fb");
            let a = fastpath::bitmap_rects(UpdateCode::Bitmap, b).is_ok();
            let p = fastpath::apply_palette_update(&mut fb, UpdateCode::Palette, b).is_ok();
            a | p
        }),
    ]
}

fn targets_update() -> Vec<Target> {
    vec![
        tg("SynchronizeUpdate", |b| {
            let a = rt!(SynchronizeUpdate::decode(b));
            let c = ok!(SynchronizeUpdate::decode_fastpath(b));
            a | c
        }),
        tg("PointerUpdate", |b| {
            let mut any = rt!(PointerUpdate::decode(b));
            any |= ok!(PointerUpdate::decode_with_limit(b, 96));
            if let Some((code, data)) = b.split_first() {
                any |= ok!(PointerUpdate::decode_fastpath(*code & 0x0f, data));
                any |= ok!(PointerUpdate::decode_fastpath_with_limit(
                    *code & 0x0f,
                    data,
                    u16::MAX
                ));
            }
            for code in [
                update::FASTPATH_UPDATETYPE_PTR_NULL,
                update::FASTPATH_UPDATETYPE_PTR_DEFAULT,
                update::FASTPATH_UPDATETYPE_PTR_POSITION,
                update::FASTPATH_UPDATETYPE_COLOR,
                update::FASTPATH_UPDATETYPE_CACHED,
                update::FASTPATH_UPDATETYPE_POINTER,
                update::FASTPATH_UPDATETYPE_LARGE_POINTER,
            ] {
                if let Ok(v) = PointerUpdate::decode_fastpath(code, b) {
                    let _ = v.encode_fastpath();
                    any = true;
                }
            }
            any
        }),
        tg("ErrorInfo", |b| rt!(ErrorInfo::decode(b))),
        tg("SetKeyboardIndicators", |b| {
            rt!(SetKeyboardIndicators::decode(b))
        }),
        tg("SetKeyboardImeStatus", |b| {
            rt!(SetKeyboardImeStatus::decode(b))
        }),
        tg("PlaySound", |b| rt!(PlaySound::decode(b))),
        tg("AutoReconnectStatus", |b| {
            rt!(AutoReconnectStatus::decode(b))
        }),
        tg("FrameAcknowledge", |b| rt!(FrameAcknowledge::decode(b))),
        tg("SuppressOutput", |b| rt!(SuppressOutput::decode(b))),
        tg("RefreshRect", |b| rt!(RefreshRect::decode(b))),
        tg("MonitorLayout", |b| rt!(MonitorLayout::decode(b))),
        tg("SaveSessionInfo", |b| rt!(SaveSessionInfo::decode(b))),
        tg("ExBitmapData", |b| rt!(ExBitmapData::decode(b))),
        tg("SurfaceCommand::decode", |b| {
            rtt!(SurfaceCommand::decode(b))
        }),
        tg(
            "SurfaceCommand::decode_all",
            |b| match SurfaceCommand::decode_all(b) {
                Ok(v) => {
                    let _ = SurfaceCommand::encode_all(&v);
                    true
                }
                Err(_) => false,
            },
        ),
    ]
}

fn targets_redirect() -> Vec<Target> {
    vec![
        tg("decode_unicode_string", |b| {
            ok!(redirect::decode_unicode_string(b))
        }),
        tg("ServerRedirectionPacket", |b| {
            let a = rt!(ServerRedirectionPacket::decode(b));
            let c = rtt!(ServerRedirectionPacket::decode_prefix(b));
            a | c
        }),
        tg("EnhancedServerRedirection", |b| {
            rt!(EnhancedServerRedirection::decode(b))
        }),
        tg(
            "decode_certificate_container",
            |b| match redirect::decode_certificate_container(b) {
                Ok(v) => {
                    let _ = redirect::certificate_der(&v);
                    let _ = redirect::encode_certificate_container(&v);
                    true
                }
                Err(_) => false,
            },
        ),
        tg("AutoDetectRequest", |b| rt!(AutoDetectRequest::decode(b))),
        tg("AutoDetectResponse", |b| {
            match AutoDetectResponse::decode(b) {
                Ok(v) => {
                    let _ = v.encode();
                    true
                }
                Err(_) => false,
            }
        }),
        tg(
            "InitiateMultitransportRequest",
            |b| match InitiateMultitransportRequest::decode(b) {
                Ok(v) => {
                    let _ = v.encode();
                    true
                }
                Err(_) => false,
            },
        ),
        tg(
            "InitiateMultitransportResponse",
            |b| match InitiateMultitransportResponse::decode(b) {
                Ok(v) => {
                    let _ = v.encode();
                    true
                }
                Err(_) => false,
            },
        ),
        tg(
            "MultitransportChannelData",
            |b| match MultitransportChannelData::decode(b) {
                Ok((side, v)) => {
                    let _ = v.encode(side);
                    true
                }
                Err(_) => false,
            },
        ),
        tg("HeartbeatPdu", |b| match HeartbeatPdu::decode(b) {
            Ok(v) => {
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }),
        tg("DeactivateAll", |b| rt!(DeactivateAll::decode(b))),
    ]
}

fn targets_channel() -> Vec<Target> {
    let mut re = ChannelReassembler::new(1 << 20);
    vec![
        tg("ChannelPduHeader", |b| match ChannelPduHeader::decode(b) {
            Ok((v, _)) => {
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }),
        tg("Reassembler::push", move |b| {
            let a = re.push(b).is_ok();
            let c = re.push(b).is_ok();
            a | c
        }),
    ]
}

fn targets_dvc() -> Vec<Target> {
    let mut server = DvcReassembler::new(5, 1 << 20);
    let mut client = DvcReassembler::new(5, 1 << 20);
    vec![
        tg("DvcPdu::decode", |b| {
            let a = rt!(DvcPdu::decode(b, Sender::Server));
            let c = rt!(DvcPdu::decode(b, Sender::Client));
            a | c
        }),
        tg("DvcReassembler::push", move |b| {
            let mut any = false;
            if let Ok(p) = DvcPdu::decode(b, Sender::Server) {
                let _ = server.push(&p);
                let _ = server.push(&p);
                any = true;
            }
            if let Ok(p) = DvcPdu::decode(b, Sender::Client) {
                let _ = client.push(&p);
                any = true;
            }
            any
        }),
    ]
}

fn targets_clip() -> Vec<Target> {
    vec![tg("ClipPdu", |b| {
        let a = rt!(ClipPdu::decode(b, false));
        let c = rt!(ClipPdu::decode(b, true));
        a | c
    })]
}

fn targets_webauthn() -> Vec<Target> {
    vec![
        tg("Value (CBOR)", |b| match CborValue::decode(b) {
            Ok(v) => {
                let mut o = Vec::new();
                v.encode(&mut o);
                true
            }
            Err(_) => false,
        }),
        tg("Request", |b| match webauthn::Request::decode(b) {
            Ok(v) => {
                let _ = v.encode();
                let _ = v.web_authn_payload();
                true
            }
            Err(_) => false,
        }),
        tg("Response", |b| match webauthn::Response::decode(b) {
            Ok(v) => {
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }),
    ]
}

const URB_KINDS: [TsUrbKind; 15] = [
    TsUrbKind::SelectConfiguration,
    TsUrbKind::SelectInterface,
    TsUrbKind::PipeRequest,
    TsUrbKind::GetCurrentFrameNumber,
    TsUrbKind::ControlTransfer,
    TsUrbKind::BulkOrInterruptTransfer,
    TsUrbKind::IsochTransfer,
    TsUrbKind::ControlDescriptorRequest,
    TsUrbKind::ControlFeatureRequest,
    TsUrbKind::ControlGetStatusRequest,
    TsUrbKind::ControlVendorOrClassRequest,
    TsUrbKind::ControlGetConfigurationRequest,
    TsUrbKind::ControlGetInterfaceRequest,
    TsUrbKind::OsFeatureDescriptorRequest,
    TsUrbKind::ControlTransferEx,
];

const URB_RESULT_KINDS: [TsUrbResultKind; 5] = [
    TsUrbResultKind::HeaderOnly,
    TsUrbResultKind::SelectConfiguration,
    TsUrbResultKind::SelectInterface,
    TsUrbResultKind::GetCurrentFrameNumber,
    TsUrbResultKind::IsochTransfer,
];

fn targets_usb() -> Vec<Target> {
    vec![
        tg("SharedHeader", |b| {
            let mut any = false;
            for f in [false, true] {
                if let Ok((v, _)) = usb::SharedHeader::decode(b, f) {
                    let mut o = Vec::new();
                    let _ = v.encode_into(&mut o);
                    any = true;
                }
            }
            any
        }),
        tg("CapabilityRequest", |b| {
            rt!(usb::CapabilityRequest::decode(b))
        }),
        tg("CapabilityResponse", |b| {
            rt!(usb::CapabilityResponse::decode(b))
        }),
        tg("ChannelCreated", |b| rt!(usb::ChannelCreated::decode(b))),
        tg("AddVirtualChannel", |b| {
            rt!(usb::AddVirtualChannel::decode(b))
        }),
        tg("AddDevice", |b| rt!(usb::AddDevice::decode(b))),
        tg("RegisterRequestCallback", |b| {
            rt!(usb::RegisterRequestCallback::decode(b))
        }),
        tg("IoControl", |b| rt!(usb::IoControl::decode(b))),
        tg("TsUrbHeader::parse", |b| ok!(usb::TsUrbHeader::parse(b))),
        tg("TransferRequest", |b| rt!(usb::TransferRequest::decode(b))),
        tg("IoControlCompletion", |b| {
            rt!(usb::IoControlCompletion::decode(b))
        }),
        tg("UrbCompletion", |b| rt!(usb::UrbCompletion::decode(b))),
        tg("TsUrbResultHeader::parse", |b| {
            ok!(usb::TsUrbResultHeader::parse(b))
        }),
        tg("CancelRequest", |b| rt!(usb::CancelRequest::decode(b))),
        tg("QueryDeviceText", |b| rt!(usb::QueryDeviceText::decode(b))),
        tg("QueryDeviceTextResponse", |b| {
            rt!(usb::QueryDeviceTextResponse::decode(b))
        }),
        tg("RetractDevice", |b| rt!(usb::RetractDevice::decode(b))),
        tg("parse_bus_time_output", |b| {
            ok!(usb::parse_bus_time_output(b))
        }),
        tg("TsUrb::decode (all kinds)", |b| {
            let mut any = false;
            for k in URB_KINDS {
                any |= rt!(TsUrb::decode(b, k));
            }
            any |= rt!(TsUrb::decode_by_function(b));
            any
        }),
        tg("TsUrbResult::decode (all kinds)", |b| {
            let mut any = false;
            for k in URB_RESULT_KINDS {
                any |= rt!(TsUrbResult::decode(b, k));
            }
            any
        }),
    ]
}

fn make_credssp() -> CredSsp {
    CredSsp::new(CredSspConfig {
        version: 6,
        credentials: Credentials::new("DOM", "user", "password"),
        workstation: "WS".to_string(),
        ntlm_version: None,
        server_public_key: vec![0x30, 0x03, 0x02, 0x01, 0x01],
        client_nonce: [7; 32],
        auth_inputs: AuthInputs {
            client_challenge: [1; 8],
            random_session_key: [2; 16],
            current_time: 132_000_000_000_000_000,
            flags: None,
            with_mic: true,
        },
    })
    .expect("config")
}

fn targets_credssp() -> Vec<Target> {
    vec![
        tg("TsRequest", |b| rt!(TsRequest::decode(b))),
        tg("TsCredentials", |b| rt!(TsCredentials::decode(b))),
        tg("TsPasswordCreds", |b| rt!(TsPasswordCreds::decode(b))),
        tg("NegotiateMessage", |b| rt!(NegotiateMessage::decode(b))),
        tg("ChallengeMessage", |b| match ChallengeMessage::decode(b) {
            Ok(v) => {
                let _ = v.timestamp();
                let _ = v.encode();
                true
            }
            Err(_) => false,
        }),
        tg("AuthenticateMessage", |b| {
            rt!(AuthenticateMessage::decode(b))
        }),
        tg("parse_av_pairs", |b| match credssp::parse_av_pairs(b) {
            Ok(v) => {
                let _ = credssp::encode_av_pairs(&v);
                true
            }
            Err(_) => false,
        }),
        tg("subject_public_key", |b| {
            ok!(credssp::subject_public_key(b))
        }),
        tg("NtlmSession::unseal_message", |b| {
            let mut s = NtlmSession::new(
                &SecretKey::new([9; 16]),
                credssp::flag::NEGOTIATE_SEAL | credssp::flag::NEGOTIATE_SIGN,
                Role::Server,
            )
            .expect("session");
            ok!(s.unseal_message(b))
        }),
        tg("CredSsp::receive", |b| {
            let mut c = make_credssp();
            let _ = c.start();
            let first = c.receive(b).is_ok();
            let _ = c.receive(b);
            first
        }),
    ]
}

fn targets_spnego() -> Vec<Target> {
    vec![
        tg("decode_negotiation_token", |b| {
            ok!(spnego::decode_negotiation_token(b))
        }),
        tg(
            "decode_initial_context_token",
            |b| match spnego::decode_initial_context_token(b) {
                Ok(v) => {
                    let _ = v.encode();
                    let _ = v.encode_initial_context_token();
                    true
                }
                Err(_) => false,
            },
        ),
    ]
}

fn targets_nscodec() -> Vec<Target> {
    vec![
        tg("Header::parse", |b| ok!(nscodec::Header::parse(b))),
        tg("decode 15x10", |b| ok!(nscodec::decode(b, 15, 10))),
        tg("decode 32x32", |b| ok!(nscodec::decode(b, 32, 32))),
        tg("decode 1x1", |b| ok!(nscodec::decode(b, 1, 1))),
    ]
}

fn targets_rfx() -> Vec<Target> {
    let quant = rfx::Quant {
        ll3: 6,
        lh3: 6,
        hl3: 6,
        hh3: 6,
        lh2: 7,
        hl2: 7,
        hh2: 8,
        lh1: 8,
        hl1: 8,
        hh1: 9,
    };
    vec![
        tg("parse_message", |b| ok!(rfx::parse_message(b))),
        tg("parse_messages+tiles", |b| match rfx::parse_messages(b) {
            Ok(msgs) => {
                for m in &msgs {
                    if let rfx::Message::TileSet(ts) = m {
                        for t in &ts.tiles {
                            if let Ok(sb) = rfx::decode_tile_subbands(ts, t) {
                                for p in &sb.planes {
                                    if p.len() == 4096 {
                                        let _ = rfx::inverse_dwt_ll2(p);
                                    }
                                }
                            }
                        }
                    }
                }
                true
            }
            Err(_) => false,
        }),
        tg("rlgr_decode", |b| {
            let mut any = false;
            for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
                for n in [64usize, 4096] {
                    let mut out = vec![0i16; n];
                    any |= rfx::rlgr_decode(mode, b, &mut out).is_ok();
                }
            }
            any
        }),
        tg("decode_subbands", move |b| {
            let a = rfx::decode_subbands(Rlgr::Rlgr1, b, &quant).is_ok();
            let c = rfx::decode_subbands(Rlgr::Rlgr3, b, &quant).is_ok();
            a | c
        }),
    ]
}

fn targets_egfx() -> Vec<Target> {
    let mut dec = Rdp8Decompressor::new();
    let mut dec2 = Rdp8Decompressor::new();
    vec![
        tg("Header::decode", |b| ok!(egfx::Header::decode(b))),
        tg("Pdu::decode", |b| rtt!(EgfxPdu::decode(b))),
        tg("Pdu::decode_all", |b| match EgfxPdu::decode_all(b) {
            Ok(v) => {
                for p in &v {
                    let _ = p.encode();
                }
                true
            }
            Err(_) => false,
        }),
        tg("Pdu::decode_segmented", |b| {
            ok!(EgfxPdu::decode_segmented(b))
        }),
        tg("Pdu::decode_segmented_with", move |b| {
            ok!(EgfxPdu::decode_segmented_with(b, &mut dec))
        }),
        tg("SegmentedData", move |b| match SegmentedData::decode(b) {
            Ok(s) => {
                let _ = s.encode();
                let _ = s.clone().into_bytes();
                let _ = s.into_bytes_with(&mut dec2);
                true
            }
            Err(_) => false,
        }),
    ]
}

/// A decoder whose glyph and V-Bar caches hold entries, so cache-hit records can decode.
fn clearcodec_primed() -> ClearCodec {
    let mut c = ClearCodec::new();
    for i in 0..32 {
        let _ = c.store_glyph(i, &[0x40; 72 * 3]);
        let _ = c.store_vbar(i, &[0x80; 3 * 8]);
    }
    c
}

fn targets_clearcodec() -> Vec<Target> {
    vec![
        tg("decode 78x17 (primed)", |b| {
            ok!(clearcodec_primed().decode(b, 78, 17))
        }),
        tg("decode 8x9 (primed)", |b| {
            ok!(clearcodec_primed().decode(b, 8, 9))
        }),
        tg("decode 4x2 (primed)", |b| {
            ok!(clearcodec_primed().decode(b, 4, 2))
        }),
        tg("decode 300x40 (fresh)", |b| {
            ok!(ClearCodec::new().decode(b, 300, 40))
        }),
        tg("decode 1x1", |b| ok!(ClearCodec::new().decode(b, 1, 1))),
    ]
}

fn targets_bulk() -> Vec<Target> {
    let mut a = Rdp8Decompressor::new();
    let mut b2 = Rdp8Decompressor::new();
    let mut c = Rdp8Decompressor::new();
    let mut l1 = Rdp61Level1Decompressor::new();
    let mut l2 = Rdp61Level1Decompressor::new();
    vec![
        tg("Rdp8::decompress_segment", move |b| {
            let mut out = Vec::new();
            a.decompress_segment(b, &mut out).is_ok()
        }),
        tg("Rdp8::decompress", move |b| {
            b2.decompress(b, 1 << 20).is_ok()
        }),
        tg("Rdp8::decompress (max 64)", move |b| {
            c.decompress(b, 64).is_ok()
        }),
        tg("Rdp61L1::decompress_packet", move |b| {
            let mut out = Vec::new();
            l1.decompress_packet(b, &mut out).is_ok()
        }),
        tg("Rdp61L1::decompress(flags)", move |b| {
            let mut out = Vec::new();
            match b.split_first() {
                Some((f, rest)) => l2.decompress(*f, rest, &mut out).is_ok(),
                None => false,
            }
        }),
    ]
}

fn targets_display() -> Vec<Target> {
    let mut fbs: Vec<Framebuffer> = [8u16, 15, 16, 24, 32]
        .iter()
        .map(|&bpp| Framebuffer::new(640, 480, bpp).expect("fb"))
        .collect();
    let mut pal = Framebuffer::new(16, 16, 8).expect("fb");
    vec![
        tg("parse_bitmap_update", |b| {
            ok!(display::parse_bitmap_update(b))
        }),
        tg("Framebuffer::apply_bitmap_update", move |b| {
            let mut any = false;
            for fb in &mut fbs {
                any |= fb.apply_bitmap_update(b).is_ok();
                let _ = fb.pixel(3, 3);
            }
            any
        }),
        tg("Framebuffer::apply_palette_update", move |b| {
            let r = pal.apply_palette_update(b).is_ok();
            let _ = pal.palette_rgb(1, 1);
            r
        }),
        tg("decode_rle_plane", |b| {
            if b.len() < 2 {
                return false;
            }
            let w = 1 + usize::from(b[0]) % 80;
            let h = 1 + usize::from(b[1]) % 80;
            ok!(display::decode_rle_plane(&b[2..], w, h))
        }),
    ]
}

/// Parameters the caller picks (sizes, limits, counts) taken to their extremes: a decoder that
/// trusts a limit by pre-allocating it, or a splitter that loops on a zero step, shows here.
fn targets_params() -> Vec<Target> {
    let extremes = [
        0usize,
        1,
        2,
        3,
        1 << 16,
        1 << 32,
        usize::MAX / 2,
        usize::MAX,
    ];
    vec![
        tg("ClearCodec::decode w*h huge", |b| {
            let mut any = false;
            for (w, h) in [(65535u16, 65535u16), (65535, 1), (1, 65535), (0, 5), (5, 0)] {
                any |= ok!(ClearCodec::new().decode(b, w, h));
            }
            any
        }),
        tg("nscodec::decode w*h huge", |b| {
            let mut any = false;
            for (w, h) in [(65535u16, 65535u16), (65535, 1), (1, 65535), (0, 5), (5, 0)] {
                any |= ok!(nscodec::decode(b, w, h));
            }
            any
        }),
        tg("decode_rle_plane extremes", move |b| {
            let mut any = false;
            for w in extremes {
                for h in [0usize, 1, 3, usize::MAX] {
                    any |= ok!(display::decode_rle_plane(b, w, h));
                }
            }
            any
        }),
        tg("Rdp8::decompress max_output extremes", move |b| {
            let mut any = false;
            for m in extremes {
                any |= Rdp8Decompressor::new().decompress(b, m).is_ok();
            }
            any
        }),
        tg("channel::Reassembler::new extremes", move |b| {
            let mut any = false;
            for m in extremes {
                any |= ChannelReassembler::new(m).push(b).is_ok();
            }
            any
        }),
        tg("DvcReassembler::new extremes", move |b| {
            let mut any = false;
            for m in extremes {
                if let Ok(p) = DvcPdu::decode(b, Sender::Server) {
                    let mut r = DvcReassembler::new(1, m);
                    any |= r.push(&p).is_ok();
                }
            }
            any
        }),
        tg("fastpath::Reassembler::new extremes", move |b| {
            let mut any = false;
            for m in extremes {
                if let Ok(v) = fastpath::parse_updates(b) {
                    let mut r = fastpath::Reassembler::new(m);
                    for u in &v {
                        any |= r.push(u).is_ok();
                    }
                }
            }
            any
        }),
        tg("decode_fast_path_events count extremes", move |b| {
            let mut any = false;
            for m in extremes {
                any |= ok!(input::decode_fast_path_events(b, m));
            }
            any
        }),
        tg("fragmenters step extremes", move |b| {
            let mut any = false;
            for m in extremes {
                any |= ok!(rdpkit::channel::encode_chunks(b, m));
                any |= ok!(rdpkit::dvc::fragment(7, b, m));
                any |= ok!(fastpath::fragment(b, m));
            }
            any
        }),
    ]
}

// ---------------------------------------------------------------------------------------------
// One test per module
// ---------------------------------------------------------------------------------------------

macro_rules! module_test {
    ($test:ident, $name:literal, $targets:ident) => {
        #[test]
        fn $test() {
            sweep($name, $targets());
        }
    };
}

module_test!(sweep_x224, "x224", targets_x224);
module_test!(sweep_mcs, "mcs", targets_mcs);
module_test!(sweep_gcc, "gcc", targets_gcc);
module_test!(sweep_caps, "caps", targets_caps);
module_test!(sweep_share, "share", targets_share);
module_test!(sweep_input, "input", targets_input);
module_test!(sweep_info, "info", targets_info);
module_test!(sweep_fastpath, "fastpath", targets_fastpath);
module_test!(sweep_update, "update", targets_update);
module_test!(sweep_redirect, "redirect", targets_redirect);
module_test!(sweep_channel, "channel", targets_channel);
module_test!(sweep_dvc, "dvc", targets_dvc);
module_test!(sweep_clip, "clip", targets_clip);
module_test!(sweep_webauthn, "webauthn", targets_webauthn);
module_test!(sweep_usb, "usb", targets_usb);
module_test!(sweep_credssp, "credssp", targets_credssp);
module_test!(sweep_spnego, "spnego", targets_spnego);
module_test!(sweep_nscodec, "nscodec", targets_nscodec);
module_test!(sweep_rfx, "rfx", targets_rfx);
module_test!(sweep_egfx, "egfx", targets_egfx);
module_test!(sweep_clearcodec, "clearcodec", targets_clearcodec);
module_test!(sweep_bulk, "bulk", targets_bulk);
module_test!(sweep_display, "display", targets_display);

// ---------------------------------------------------------------------------------------------
// Second wave: security, kerberos, disp, touch, orders, the typed caps and clip payloads, usb
// URB bodies with a consistent size, fast-path reassembly sequences, bulk back-references, and the
// session driver
// ---------------------------------------------------------------------------------------------

/// Limits what a target sees to `n` octets: the cryptographic targets copy and hash their input
/// several times, and a 60 KB random buffer costs seconds in a debug build.
fn capped(targets: Vec<Target>, n: usize) -> Vec<Target> {
    targets
        .into_iter()
        .map(|mut t| {
            let mut run = std::mem::replace(&mut t.run, Box::new(|_| false));
            t.run = Box::new(move |b| run(&b[..b.len().min(n)]));
            t
        })
        .collect()
}

/// `buf` cut or zero-padded to `len` octets.
fn fit(buf: &[u8], len: usize) -> Vec<u8> {
    let mut v = buf[..buf.len().min(len)].to_vec();
    v.resize(len, 0);
    v
}

/// A 32-bit little-endian value written at `at`, if the buffer is long enough.
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    if let Some(s) = buf.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    if let Some(s) = buf.get_mut(at..at + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// A seed for `b`'s deterministic generator.
fn seed_of(b: &[u8]) -> u64 {
    b.iter().take(16).fold(0x9E37_79B9_7F4A_7C15, |a, x| {
        (a ^ u64::from(*x)).wrapping_mul(0x0100_0000_01B3)
    })
}

// ----- security ------------------------------------------------------------------------------

const SEC_CLIENT_RANDOM: [u8; 32] = [0x11; 32];
const SEC_SERVER_RANDOM: [u8; 32] = [0x22; 32];
const SEC_METHODS: [EncryptionMethod; 3] = [
    EncryptionMethod::Bit40,
    EncryptionMethod::Bit56,
    EncryptionMethod::Bit128,
];

fn sec_context(role: security::Role, method: EncryptionMethod) -> SecurityContext {
    SecurityContext::new(role, method, &SEC_CLIENT_RANDOM, &SEC_SERVER_RANDOM).expect("context")
}

/// A 512-bit key (the modulus and private exponent of the RSA example of MS-RDPBCGR 4.8, which
/// `tests/security.rs` uses), as little-endian octets.
const SEC_MODULUS: &str = "37a870fe9ab9a854cb9879447ab9eb3806ea26a147ea19705df352887021b59e50b4e1f51ad82d514d1aad797c8946b0cc667402d8285d9dd7cafc600f38f9b3";
const SEC_EXPONENT: &str = "c107e7d4d3388d36f59e8b960d55650828 25a32ec768d644852d32f672a89bba5e8282f05c0ceb6b126aa74515ce41e003e5e66ddffd58610b07a47bb3f37194";

fn sec_private() -> RsaPrivateKey {
    let exponent: String = SEC_EXPONENT.split_whitespace().collect();
    RsaPrivateKey::new(&unhex(SEC_MODULUS), &unhex(&exponent)).expect("key")
}

fn security_extra_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    // Protected packets from a server context: first packets of fresh streams.
    for (method, salted, payload) in [
        (EncryptionMethod::Bit128, false, 0usize),
        (EncryptionMethod::Bit128, true, 16),
        (EncryptionMethod::Bit128, false, 70),
        (EncryptionMethod::Bit40, false, 24),
        (EncryptionMethod::Bit56, true, 5),
    ] {
        let mut server = sec_context(security::Role::Server, method);
        server.set_salted_mac(salted);
        let data: Vec<u8> = (0..payload)
            .map(|i| u8::try_from(i).expect("small"))
            .collect();
        if let Ok(p) = server.protect(0x0002, &data) {
            v.push(p);
        }
    }
    // A public key blob (4.8: 512 bits) and a Proprietary Certificate around it.
    let modulus = unhex(SEC_MODULUS);
    let mut blob = Vec::new();
    blob.extend_from_slice(&security::RSA_MAGIC.to_le_bytes());
    blob.extend_from_slice(&72u32.to_le_bytes());
    blob.extend_from_slice(&512u32.to_le_bytes());
    blob.extend_from_slice(&63u32.to_le_bytes());
    blob.extend_from_slice(&0x0001_0001u32.to_le_bytes());
    blob.extend_from_slice(&modulus);
    blob.extend_from_slice(&[0; 8]);
    v.push(blob.clone());
    let mut cert = Vec::new();
    cert.extend_from_slice(&security::CERT_CHAIN_VERSION_1.to_le_bytes());
    cert.extend_from_slice(&security::ALG_RSA.to_le_bytes());
    cert.extend_from_slice(&security::ALG_RSA.to_le_bytes());
    cert.extend_from_slice(&security::BB_RSA_KEY_BLOB.to_le_bytes());
    cert.extend_from_slice(&u16::try_from(blob.len()).expect("small").to_le_bytes());
    cert.extend_from_slice(&blob);
    cert.extend_from_slice(&security::BB_RSA_SIGNATURE_BLOB.to_le_bytes());
    cert.extend_from_slice(&72u16.to_le_bytes());
    cert.extend_from_slice(&[0x5a; 64]);
    cert.extend_from_slice(&[0; 8]);
    v.push(cert);
    v
}

fn targets_security_rsa() -> Vec<Target> {
    let private = sec_private();
    let public = RsaPublicKey::new(&unhex(SEC_MODULUS), 0x0001_0001).expect("key");
    vec![tg("RsaPrivateKey/RsaPublicKey ops", move |b| {
        let mut any = false;
        for input in [b.to_vec(), fit(b, 64), fit(b, 63), fit(b, 65)] {
            any |= private.private_op(&input).is_ok();
            any |= public.public_op(&input).is_ok();
        }
        any |= private.decrypt_client_random(b).is_ok();
        any |= private.decrypt_client_random(&fit(b, 64)).is_ok();
        any |= private.decrypt_client_random(&fit(b, 72)).is_ok();
        any
    })]
}

fn targets_security() -> Vec<Target> {
    let mut stateful = sec_context(security::Role::Client, EncryptionMethod::Bit128);
    vec![
        tg(
            "RsaPublicKey::from_blob",
            |b| match RsaPublicKey::from_blob(b) {
                Ok(k) => {
                    let _ = k.public_op(&[1, 2, 3]);
                    let _ = k.encrypt_client_random(&[9; 32]);
                    let _ = k.security_exchange(&[7; 32], true);
                    let _ = (k.bit_len(), k.exponent(), k.modulus().len());
                    true
                }
                Err(_) => false,
            },
        ),
        tg(
            "ProprietaryCertificate::parse",
            |b| match ProprietaryCertificate::parse(b) {
                Ok(c) => {
                    let _ = c.verify_signature();
                    true
                }
                Err(_) => false,
            },
        ),
        tg("SecurityContext::unprotect (fresh)", |b| {
            let mut any = false;
            for method in [EncryptionMethod::Bit128] {
                let mut c = sec_context(security::Role::Client, method);
                c.set_salted_mac(b.first().is_some_and(|x| x & 1 == 1));
                any |= c.unprotect(b).is_ok();
                // After a failure the stream is out of step, but nothing may panic.
                let _ = c.unprotect(b);
                let _ = c.protect(0, b);
            }
            any
        }),
        tg("SecurityContext::unprotect (one context)", move |b| {
            stateful.unprotect(b).is_ok()
        }),
        tg("SecurityContext::protect then unprotect", |b| {
            let flags = b.get(..2).map_or(0, |x| u16::from_le_bytes([x[0], x[1]]));
            let method = SEC_METHODS[usize::from(b.first().copied().unwrap_or(0)) % 3];
            let mut server = sec_context(security::Role::Server, method);
            let mut client = sec_context(security::Role::Client, method);
            let salted = b.get(2).is_some_and(|x| x & 1 == 1);
            server.set_salted_mac(salted);
            let Ok(packet) = server.protect(flags, b) else {
                return false;
            };
            let (header, plain) = client.unprotect(&packet).expect("own packet unprotects");
            assert_eq!(plain, b, "plaintext differs after protect and unprotect");
            assert_ne!(header.flags & rdpkit::info::SEC_ENCRYPT, 0);
            true
        }),
        tg("mac, hmac, sha1, key derivation", |b| {
            let k = usize::from(b.first().copied().unwrap_or(0)) % (b.len() + 1);
            let (key, data) = b.split_at(k);
            let _ = security::sha1(b);
            let _ = security::hmac_sha1(key, data);
            let _ = security::mac_signature(key, data, None);
            let _ = security::mac_signature(key, data, Some(0xffff_ffff));
            let r1: [u8; 32] = fit(b, 32).try_into().expect("32");
            let r2: [u8; 32] = fit(data, 32).try_into().expect("32");
            for method in [
                EncryptionMethod::Bit40,
                EncryptionMethod::Bit56,
                EncryptionMethod::Bit128,
                EncryptionMethod::Fips,
            ] {
                let _ = security::derive_session_keys(method, &r1, &r2);
            }
            let hk: [u8; 20] = fit(key, 20).try_into().expect("20");
            let _ = security::fips_signature(&hk, data, u32::MAX);
            let k21: [u8; 21] = fit(b, 21).try_into().expect("21");
            let _ = security::expand_fips_key(&k21);
            let _ = security::derive_fips_keys(&r1, &r2);
            let _ = security::certificate_signing_block(data);
            true
        }),
    ]
}

// ----- kerberos ------------------------------------------------------------------------------

/// Fixtures built with the module's own encoders and a test KDC made of its own primitives (the
/// shape `tests/kerberos.rs` uses): no vector from a capture.
#[allow(clippy::cast_possible_truncation)]
mod kfix {
    use rdpkit::kerberos as k;

    pub const REALM: &str = "EXAMPLE.COM";
    pub const NONCE: u32 = 0x1234_5678;

    pub fn time(s: &str) -> k::KerberosTime {
        k::KerberosTime::parse(s.as_bytes()).expect("time")
    }

    pub fn key(etype: i32, seed: u8) -> k::EncryptionKey {
        let len = k::EncType::from_code(etype).expect("type").key_len();
        k::EncryptionKey::new(
            etype,
            (0..len)
                .map(|i| seed.wrapping_add((i as u8).wrapping_mul(7)))
                .collect(),
        )
    }

    pub fn confounder(etype: i32, seed: u8) -> Vec<u8> {
        let len = k::EncType::from_code(etype).expect("type").confounder_len();
        (0..len).map(|i| seed ^ (i as u8)).collect()
    }

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if c.len() < 128 {
            v.push(c.len() as u8);
        } else if c.len() < 256 {
            v.extend_from_slice(&[0x81, c.len() as u8]);
        } else {
            v.extend_from_slice(&[0x82, (c.len() >> 8) as u8, c.len() as u8]);
        }
        v.extend_from_slice(c);
        v
    }

    /// `METHOD-DATA` holding `(padata-type, padata-value)` pairs.
    pub fn method_data(pairs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut all = Vec::new();
        for (ty, value) in pairs {
            let mut one = tlv(0xa1, &tlv(0x02, &[*ty]));
            one.extend_from_slice(&tlv(0xa2, &tlv(0x04, value)));
            all.extend_from_slice(&tlv(0x30, &one));
        }
        tlv(0x30, &all)
    }

    pub struct Fixture {
        pub long_key: k::EncryptionKey,
        pub grant: k::TicketGrant,
        pub service: k::TicketGrant,
        pub tgs_nonce: u32,
        pub ap_ctime: k::KerberosTime,
        pub ap_cusec: u32,
        /// Every message, for the decoder sweep.
        pub messages: Vec<Vec<u8>>,
        pub as_rep: Vec<u8>,
        pub tgs_rep: Vec<u8>,
        pub ap_rep: Vec<u8>,
        pub ciphers: Vec<(i32, Vec<u8>)>,
        pub gss_key: k::EncryptionKey,
        pub gss_tokens: Vec<Vec<u8>>,
        pub rc4_params: k::TgsParams,
        pub rc4_reps: Vec<Vec<u8>>,
    }

    #[allow(clippy::too_many_lines)]
    pub fn fixture() -> Fixture {
        let now = time("20260601120000Z");
        let till = time("20260601220000Z");
        let long_key = key(18, 9);
        let params = k::AsParams::for_tgt("alice", REALM, till, NONCE);
        let client =
            k::AsClient::new(params, k::ClientSecret::key(long_key.clone())).expect("client");
        let as_req = client.build_as_req().expect("as-req");
        let as_req_preauth = client
            .build_as_req_preauth(now, 123_456, &confounder(18, 1))
            .expect("preauth");

        let info2 = k::EtypeInfoEntry::encode_list(
            &[k::EtypeInfoEntry {
                etype: 18,
                salt: Some(b"EXAMPLE.COMalice".to_vec()),
                s2kparams: Some(vec![0, 0, 0x10, 0]),
            }],
            true,
        )
        .expect("info2");
        let info1 = k::EtypeInfoEntry::encode_list(
            &[k::EtypeInfoEntry {
                etype: 23,
                salt: None,
                s2kparams: None,
            }],
            false,
        )
        .expect("info");
        let md = method_data(&[
            (k::PA_ETYPE_INFO2 as u8, &info2),
            (k::PA_ETYPE_INFO as u8, &info1),
        ]);
        let error = |code: i32, e_data: Option<Vec<u8>>| {
            k::KrbError {
                ctime: Some(now),
                cusec: Some(1),
                stime: now,
                susec: 2,
                error_code: code,
                crealm: Some(REALM.into()),
                cname: Some(k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"])),
                realm: REALM.into(),
                sname: k::PrincipalName::krbtgt(REALM),
                e_text: Some("text".into()),
                e_data,
            }
            .encode()
            .expect("error")
        };
        let krb_error = error(k::KDC_ERR_PREAUTH_REQUIRED, Some(md.clone()));
        let krb_error_plain = error(6, None);

        let ticket = k::Ticket {
            realm: REALM.into(),
            sname: k::PrincipalName::krbtgt(REALM),
            enc_part: k::EncryptedData {
                etype: 18,
                kvno: Some(3),
                cipher: (0..60).collect(),
            },
        };
        let session = key(17, 40);
        let part = |exchange, key: &k::EncryptionKey, nonce, sname| k::EncKdcRepPart {
            exchange,
            key: key.clone(),
            last_req: vec![k::LastReqEntry {
                lr_type: 0,
                lr_value: now,
            }],
            nonce,
            key_expiration: Some(till),
            flags: k::flag::FORWARDABLE | k::flag::INITIAL | k::flag::PRE_AUTHENT,
            authtime: now,
            starttime: Some(now),
            endtime: till,
            renew_till: None,
            srealm: REALM.into(),
            sname,
            caddr: Some(vec![k::HostAddress {
                addr_type: 2,
                address: vec![10, 0, 0, 1],
            }]),
        };
        let rep = |exchange, enc_key: &k::EncryptionKey, usage, body: &k::EncKdcRepPart| {
            let plain = body.encode().expect("part");
            k::KdcRep {
                exchange,
                padata: vec![k::PaData {
                    padata_type: k::PA_ETYPE_INFO2,
                    padata_value: info2.clone(),
                }],
                crealm: REALM.into(),
                cname: k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"]),
                // The cleartext ticket names must equal those in the encrypted part (RFC 4120
                // 3.3.5): the ticket the reply carries is for the server the part names.
                ticket: k::Ticket {
                    realm: body.srealm.clone(),
                    sname: body.sname.clone(),
                    ..ticket.clone()
                },
                enc_part: k::EncryptedData {
                    etype: enc_key.keytype,
                    kvno: None,
                    cipher: enc_key
                        .encrypt(usage, &confounder(enc_key.keytype, 5), &plain)
                        .expect("encrypt"),
                },
            }
            .encode()
            .expect("rep")
        };
        let as_part = part(
            k::Exchange::As,
            &session,
            NONCE,
            k::PrincipalName::krbtgt(REALM),
        );
        let as_rep = rep(
            k::Exchange::As,
            &long_key,
            k::usage::AS_REP_ENC_PART,
            &as_part,
        );
        let grant = match client.process_as_rep(&as_rep).expect("as-rep") {
            k::Reply::Granted(g) => g,
            k::Reply::Error(_) => panic!("fixture AS-REP refused"),
        };

        let tgs_nonce = 0x0bad_cafe;
        let service_key = key(18, 77);
        let svc_name = k::PrincipalName::new(k::name_type::SRV_HST, &["host", "srv.example.com"]);
        let tgs_part = part(k::Exchange::Tgs, &service_key, tgs_nonce, svc_name.clone());
        let tgs_rep = rep(
            k::Exchange::Tgs,
            &grant.session_key,
            k::usage::TGS_REP_ENC_PART_SESSION,
            &tgs_part,
        );
        let service = match k::process_tgs_rep(&tgs_rep, &grant, None, tgs_nonce).expect("tgs-rep")
        {
            k::Reply::Granted(g) => g,
            k::Reply::Error(_) => panic!("fixture TGS-REP refused"),
        };
        let tgs_params = k::TgsParams {
            sname: svc_name,
            realm: REALM.into(),
            kdc_options: k::flag::FORWARDABLE,
            till,
            nonce: tgs_nonce,
            etypes: vec![18, 17, 23],
            now,
            usec: 77,
            subkey: Some(key(18, 33)),
        };
        let tgs_req = k::build_tgs_req(&grant, &tgs_params, &confounder(17, 2)).expect("tgs-req");
        // The same request with an RC4-HMAC authenticator subkey, and the reply sealed under it
        // with each reading of key usage 9.
        let rc4_params = k::TgsParams {
            subkey: Some(key(23, 33)),
            etypes: vec![23],
            ..tgs_params.clone()
        };
        let rc4_reps: Vec<Vec<u8>> = [k::Rc4Usage9::Rfc4757Text, k::Rc4Usage9::Erratum2562]
            .into_iter()
            .map(|policy| {
                rep(
                    k::Exchange::Tgs,
                    &key(23, 33).with_rc4_usage9(policy),
                    k::usage::TGS_REP_ENC_PART_SUBKEY,
                    &tgs_part,
                )
            })
            .collect();

        let (ap_ctime, ap_cusec) = (time("20260601120005Z"), 4242);
        let sub = key(18, 61);
        let ap_req = k::build_ap_req(
            &k::ApReqParams {
                ticket: &service.ticket,
                session_key: &service.session_key,
                crealm: REALM,
                cname: &service.cname,
                ctime: ap_ctime,
                cusec: ap_cusec,
                subkey: Some(&sub),
                seq_number: 100,
                gss_flags: k::gss_flag::INTEG | k::gss_flag::MUTUAL,
                channel_bindings: [0; 16],
                mutual_required: true,
            },
            &confounder(18, 3),
        )
        .expect("ap-req");
        let ap_part = k::EncApRepPart {
            ctime: ap_ctime,
            cusec: ap_cusec,
            subkey: Some(key(18, 62)),
            seq_number: Some(200),
        };
        let ap_rep = k::ApRep {
            enc_part: k::EncryptedData {
                etype: 18,
                kvno: None,
                cipher: service
                    .session_key
                    .encrypt(
                        k::usage::AP_REP_ENC_PART,
                        &confounder(18, 4),
                        &ap_part.encode().expect("part"),
                    )
                    .expect("encrypt"),
            },
        }
        .encode()
        .expect("ap-rep");
        let authenticator = k::Authenticator {
            crealm: REALM.into(),
            cname: k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"]),
            cksum: Some(k::Checksum {
                cksumtype: -138,
                checksum: vec![5; 16],
            }),
            cusec: 5,
            ctime: now,
            subkey: Some(key(17, 1)),
            seq_number: Some(7),
            authorization_data: Some(vec![k::AuthorizationDatum {
                ad_type: 1,
                ad_data: vec![1, 2],
            }]),
        }
        .encode()
        .expect("authenticator");
        let gss_ap_req = k::gss_frame(k::OID_MS_KERBEROS_V5, k::TOK_AP_REQ, &ap_req).expect("gss");

        let mut ciphers = Vec::new();
        for etype in [17, 18, 23] {
            let key = key(etype, 90);
            for len in [0usize, 7, 40] {
                let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
                ciphers.push((
                    etype,
                    key.encrypt(7, &confounder(etype, 6), &plain)
                        .expect("encrypt"),
                ));
            }
        }

        let gss_key = key(18, 150);
        let mut acceptor =
            k::GssContext::new(gss_key.clone(), false, false, 200, 100).expect("ctx");
        let gss_tokens = vec![
            acceptor
                .wrap(b"hello world", true, &confounder(18, 8))
                .expect("wrap"),
            acceptor
                .wrap(b"hello world", false, &confounder(18, 8))
                .expect("wrap"),
            acceptor.get_mic(b"hello world").expect("mic"),
        ];

        let mut messages = vec![
            as_req,
            as_req_preauth,
            tgs_req,
            as_rep.clone(),
            tgs_rep.clone(),
            krb_error,
            krb_error_plain,
            ticket.encode().expect("ticket"),
            ap_req,
            ap_rep.clone(),
            authenticator,
            as_part.encode().expect("part"),
            tgs_part.encode().expect("part"),
            ap_part.encode().expect("part"),
            k::PaEncTsEnc {
                patimestamp: now,
                pausec: Some(9),
            }
            .encode()
            .expect("pa-enc-ts"),
            md,
            info2,
            info1,
            gss_ap_req,
        ];
        messages.retain(|m| !m.is_empty());
        Fixture {
            long_key,
            grant,
            service,
            tgs_nonce,
            ap_ctime,
            ap_cusec,
            messages,
            as_rep,
            tgs_rep,
            ap_rep,
            ciphers,
            gss_key,
            gss_tokens,
            rc4_params,
            rc4_reps,
        }
    }
}

fn kerberos_seeds() -> Vec<Vec<u8>> {
    kfix::fixture().messages
}

fn kerberos_crypto_seeds() -> Vec<Vec<u8>> {
    let f = kfix::fixture();
    let mut v = vec![f.as_rep, f.tgs_rep, f.ap_rep];
    v.extend(f.gss_tokens);
    for (etype, c) in f.ciphers {
        // One ciphertext per key type is enough to seed the mutations.
        if c.len() > 40 {
            let _ = etype;
            v.push(c);
        }
    }
    v
}

/// Decode, re-encode, and decode the encoding again: the second decode must equal the first.
macro_rules! rt_eq {
    ($t:ty, $e:expr) => {
        match $e {
            Ok(v) => {
                if let Ok(enc) = v.encode() {
                    let w = <$t>::decode(&enc).expect("decode of this module's own encoding");
                    assert!(w == v, "decode of the re-encoding differs");
                }
                true
            }
            Err(_) => false,
        }
    };
}

fn targets_kerberos() -> Vec<Target> {
    use rdpkit::kerberos as k;
    vec![
        tg("KdcReq::decode", |b| {
            rt_eq!(k::KdcReq, k::KdcReq::decode(b))
        }),
        tg("KdcRep::decode", |b| {
            rt_eq!(k::KdcRep, k::KdcRep::decode(b))
        }),
        tg("EncKdcRepPart::decode", |b| {
            rt_eq!(k::EncKdcRepPart, k::EncKdcRepPart::decode(b))
        }),
        tg("Ticket::decode", |b| {
            rt_eq!(k::Ticket, k::Ticket::decode(b))
        }),
        tg("ApReq::decode", |b| rt_eq!(k::ApReq, k::ApReq::decode(b))),
        tg("ApRep::decode", |b| rt_eq!(k::ApRep, k::ApRep::decode(b))),
        tg("Authenticator::decode", |b| {
            rt_eq!(k::Authenticator, k::Authenticator::decode(b))
        }),
        tg("EncApRepPart::decode", |b| {
            rt_eq!(k::EncApRepPart, k::EncApRepPart::decode(b))
        }),
        tg(
            "KrbError::decode (+etype_info)",
            |b| match k::KrbError::decode(b) {
                Ok(e) => {
                    let _ = e.etype_info();
                    let again = k::KrbError::decode(&e.encode().expect("encode"))
                        .expect("decode of this module's own encoding");
                    assert!(again == e, "decode of the re-encoding differs");
                    true
                }
                Err(_) => false,
            },
        ),
        tg("PaEncTsEnc::decode", |b| {
            rt_eq!(k::PaEncTsEnc, k::PaEncTsEnc::decode(b))
        }),
        tg("decode_method_data", |b| match k::decode_method_data(b) {
            Ok(v) => {
                let _ = k::etype_info_from(&v);
                true
            }
            Err(_) => false,
        }),
        tg("ETYPE-INFO and ETYPE-INFO2", |b| {
            let mut any = false;
            for (ty, info2) in [(k::PA_ETYPE_INFO2, true), (k::PA_ETYPE_INFO, false)] {
                let pa = [k::PaData {
                    padata_type: ty,
                    padata_value: b.to_vec(),
                }];
                if let Ok(entries) = k::etype_info_from(&pa) {
                    if !entries.is_empty() {
                        any = true;
                    }
                    let _ = k::EtypeInfoEntry::encode_list(&entries, info2);
                }
            }
            any
        }),
        tg("gss_unframe", |b| match k::gss_unframe(b) {
            Ok(t) => {
                let _ = k::gss_frame(&t.mech, t.tok_id, &t.message);
                true
            }
            Err(_) => false,
        }),
        tg("KerberosTime::parse", |b| match k::KerberosTime::parse(b) {
            Ok(t) => {
                assert_eq!(k::KerberosTime::parse(&t.to_string_der()), Ok(t));
                true
            }
            Err(_) => false,
        }),
        tg("AsClient::process_error", |b| {
            let params =
                k::AsParams::for_tgt("alice", kfix::REALM, kfix::time("20260601220000Z"), 1);
            let mut c = k::AsClient::new(params, k::ClientSecret::password("pw")).expect("client");
            c.process_error(b).is_ok()
        }),
    ]
}

fn targets_kerberos_crypto() -> Vec<Target> {
    use rdpkit::kerberos as k;
    let f = kfix::fixture();
    let (long_key, grant, service) = (f.long_key.clone(), f.grant.clone(), f.service.clone());
    let (grant2, service2, gss_key) = (grant.clone(), service.clone(), f.gss_key.clone());
    let (tgs_nonce, ap_ctime, ap_cusec) = (f.tgs_nonce, f.ap_ctime, f.ap_cusec);
    let keys = [kfix::key(17, 90), kfix::key(18, 90), kfix::key(23, 90)];
    vec![
        tg("AsClient::process_as_rep", move |b| {
            let params = k::AsParams::for_tgt(
                "alice",
                kfix::REALM,
                kfix::time("20260601220000Z"),
                kfix::NONCE,
            );
            let c =
                k::AsClient::new(params, k::ClientSecret::key(long_key.clone())).expect("client");
            c.process_as_rep(b).is_ok()
        }),
        tg("process_tgs_rep", move |b| {
            let a = k::process_tgs_rep(b, &grant, None, tgs_nonce).is_ok();
            let s = kfix::key(18, 33);
            let c = k::process_tgs_rep(b, &grant2, Some(&s), tgs_nonce).is_ok();
            a | c
        }),
        tg("process_ap_rep", move |b| {
            k::process_ap_rep(b, &service.session_key, ap_ctime, ap_cusec).is_ok()
        }),
        tg("EncryptionKey::decrypt / verify_checksum", move |b| {
            let mut any = false;
            for key in &keys {
                any |= key.decrypt(7, b).is_ok();
                any |= key.verify_checksum(7, b"data", b).is_ok();
            }
            let _ = &service2;
            any
        }),
        tg("GssContext::unwrap / verify_mic", move |b| {
            let mut any = false;
            for (initiator, rs) in [(true, 200u64), (true, 0), (false, 100)] {
                let mut c =
                    k::GssContext::new(gss_key.clone(), initiator, false, 100, rs).expect("ctx");
                any |= c.unwrap(b).is_ok();
                let mut c =
                    k::GssContext::new(gss_key.clone(), initiator, false, 100, rs).expect("ctx");
                any |= c.verify_mic(b, b"hello world").is_ok();
            }
            any
        }),
        tg("crypto::cts_decrypt / derive_key", |b| {
            let mut any = false;
            for key in [&b[..b.len().min(16)], &b[..b.len().min(32)]] {
                any |= k::crypto::cts_decrypt(key, b).is_ok();
                any |= k::crypto::derive_key(key, b).is_ok();
            }
            any
        }),
    ]
}

// ----- disp and touch ------------------------------------------------------------------------

fn targets_disp() -> Vec<Target> {
    vec![
        tg("DispPdu::decode", |b| match disp::DispPdu::decode(b) {
            Ok(v) => {
                let _ = v.encode();
                match &v {
                    DispPdu::Caps(c) => {
                        let _ = c.max_area();
                    }
                    DispPdu::MonitorLayout(l) => {
                        let _ = (l.area(), l.check_geometry());
                        for m in &l.monitors {
                            let _ = (
                                m.is_primary(),
                                m.physical_size(),
                                m.orientation(),
                                m.scale_factors(),
                            );
                        }
                        let caps = disp::CapsPdu {
                            max_num_monitors: 2,
                            max_monitor_area_factor_a: 4096,
                            max_monitor_area_factor_b: 2160,
                        };
                        let _ = caps.check_layout(l);
                    }
                }
                true
            }
            Err(_) => false,
        }),
        tg("DispPdu::decode (length and counts consistent)", |b| {
            // Type and body from the input; `Length`, `MonitorLayoutSize` and `NumMonitors` made
            // to agree with it, so the per-monitor checks run.
            let mut buf = b.to_vec();
            let Ok(len) = u32::try_from(buf.len()) else {
                return false;
            };
            put_u32(&mut buf, 4, len);
            if buf.get(..4) == Some(&[2, 0, 0, 0]) {
                put_u32(&mut buf, 8, 40);
                put_u32(&mut buf, 12, len.saturating_sub(16) / 40);
            }
            let ok = disp::DispPdu::decode(&buf).is_ok();
            let mut caps = fit(b, 20);
            put_u32(&mut caps, 0, 5);
            put_u32(&mut caps, 4, 20);
            ok | disp::DispPdu::decode(&caps).is_ok()
        }),
    ]
}

fn targets_touch() -> Vec<Target> {
    vec![
        tg("touch::Pdu::decode", |b| rt!(touch::Pdu::decode(b))),
        tg("touch::Pdu::decode (event id and length consistent)", |b| {
            let mut any = false;
            let Ok(len) = u32::try_from(b.len()) else {
                return false;
            };
            for id in [1u16, 2, 3, 4, 5, 6, 8] {
                let mut buf = fit(b, b.len().max(6));
                put_u16(&mut buf, 0, id);
                put_u32(&mut buf, 2, len.max(6));
                any |= rt!(touch::Pdu::decode(&buf));
            }
            any
        }),
        tg("touch variable-length integers", |b| {
            let mut any = false;
            if let Ok((v, n)) = touch::read_two_byte_unsigned(b) {
                assert!((1..=2).contains(&n) && n <= b.len());
                let mut o = Vec::new();
                touch::write_two_byte_unsigned(&mut o, v).expect("write");
                assert_eq!(touch::read_two_byte_unsigned(&o), Ok((v, o.len())));
                any = true;
            }
            if let Ok((v, n)) = touch::read_two_byte_signed(b) {
                assert!((1..=2).contains(&n) && n <= b.len());
                let mut o = Vec::new();
                touch::write_two_byte_signed(&mut o, v).expect("write");
                assert_eq!(touch::read_two_byte_signed(&o).map(|x| x.0), Ok(v));
                any = true;
            }
            if let Ok((v, n)) = touch::read_four_byte_unsigned(b) {
                assert!((1..=4).contains(&n) && n <= b.len());
                let mut o = Vec::new();
                touch::write_four_byte_unsigned(&mut o, v).expect("write");
                assert_eq!(touch::read_four_byte_unsigned(&o), Ok((v, o.len())));
                any = true;
            }
            if let Ok((v, n)) = touch::read_four_byte_signed(b) {
                assert!((1..=4).contains(&n) && n <= b.len());
                let mut o = Vec::new();
                touch::write_four_byte_signed(&mut o, v).expect("write");
                assert_eq!(touch::read_four_byte_signed(&o).map(|x| x.0), Ok(v));
                any = true;
            }
            if let Ok((v, n)) = touch::read_eight_byte_unsigned(b) {
                assert!((1..=8).contains(&n) && n <= b.len());
                let mut o = Vec::new();
                touch::write_eight_byte_unsigned(&mut o, v).expect("write");
                assert_eq!(touch::read_eight_byte_unsigned(&o), Ok((v, o.len())));
                any = true;
            }
            any
        }),
    ]
}

// ----- orders --------------------------------------------------------------------------------

/// `(orderType, number of fields)` of the primary orders, as `field_count` has them.
const PRIMARY_TYPES: [(u8, usize); 22] = [
    (0x00, 5),
    (0x01, 12),
    (0x02, 7),
    (0x07, 5),
    (0x08, 7),
    (0x09, 10),
    (0x0A, 7),
    (0x0B, 6),
    (0x0D, 9),
    (0x0E, 16),
    (0x0F, 7),
    (0x10, 14),
    (0x11, 9),
    (0x12, 9),
    (0x13, 15),
    (0x14, 7),
    (0x15, 13),
    (0x16, 7),
    (0x18, 15),
    (0x19, 7),
    (0x1A, 13),
    (0x1B, 22),
];

/// A drawing order of `order_type` with every field present, its remaining octets taken from `b`.
fn primary_with_all_fields(order_type: u8, fields: usize, b: &[u8]) -> Vec<u8> {
    let extra = b.first().copied().unwrap_or(0) & 0x34;
    let mut v = vec![
        orders::TS_STANDARD | orders::TS_TYPE_CHANGE | extra,
        order_type,
    ];
    v.extend(std::iter::repeat_n(0xffu8, (fields + 8) / 8));
    v.extend_from_slice(b.get(1..).unwrap_or(&[]));
    v
}

const ENCODE_OPTIONS: [orders::EncodeOptions; 3] = [
    orders::EncodeOptions {
        delta_coordinates: true,
        delta_bounds: true,
        zero_bounds_deltas: true,
    },
    orders::EncodeOptions {
        delta_coordinates: false,
        delta_bounds: false,
        zero_bounds_deltas: false,
    },
    orders::EncodeOptions {
        delta_coordinates: true,
        delta_bounds: false,
        zero_bounds_deltas: false,
    },
];

/// Replaces the list and count of a list-carrying order with forged ones.
fn forge_list(order: &mut PrimaryOrder, rng: &mut Rng) {
    let len = rng.below(120);
    let list: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
    let count = rng.byte();
    match order {
        PrimaryOrder::MultiDstBlt(o) => (o.delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::MultiPatBlt(o) => (o.delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::MultiOpaqueRect(o) => (o.delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::MultiScrBlt(o) => (o.delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::MultiDrawNineGrid(o) => (o.delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::PolygonSc(o) => (o.num_delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::PolygonCb(o) => (o.num_delta_entries, o.coded_delta_list) = (count, list),
        PrimaryOrder::Polyline(o) => (o.num_delta_entries, o.coded_delta_list) = (count, list),
        _ => {}
    }
}

/// Encode `orders` in sequence with `enc`; whatever encodes must decode, in sequence, to the
/// same order from a fresh decoder. An encode error is fine; a panic or a mismatch is not.
fn assert_encode_round_trip(enc: &mut orders::OrderEncoder, list: &[Order]) -> usize {
    let mut dec = OrderDecoder::new();
    let mut encoded = 0;
    for order in list {
        let mut out = Vec::new();
        if enc.encode_order(order, &mut out).is_ok() {
            let (back, used) = dec.decode_order(&out).expect("an encoded order decodes");
            assert_eq!(used, out.len(), "decoder used a different length");
            assert!(&back == order, "decoded order differs from the encoded one");
            encoded += 1;
        }
    }
    encoded
}

/// Exercises every accessor of a decoded order.
fn poke_order(o: &Order) {
    match o {
        Order::Primary { order, .. } => {
            match order {
                PrimaryOrder::MultiDstBlt(x) => drop(x.rects()),
                PrimaryOrder::MultiPatBlt(x) => drop(x.rects()),
                PrimaryOrder::MultiOpaqueRect(x) => drop(x.rects()),
                PrimaryOrder::MultiScrBlt(x) => drop(x.rects()),
                PrimaryOrder::MultiDrawNineGrid(x) => drop(x.rects()),
                PrimaryOrder::PolygonSc(x) => drop(x.points()),
                PrimaryOrder::PolygonCb(x) => drop(x.points()),
                PrimaryOrder::Polyline(x) => drop(x.points()),
                PrimaryOrder::FastIndex(x) | PrimaryOrder::FastGlyph(x) => {
                    let _ = (x.origin(), x.opaque_rect(), x.opaque_rect_checked());
                    let _ = x.fast_glyph_data();
                }
                _ => {}
            }
            let _ = order.order_type();
        }
        Order::CacheBitmapV3(x) => {
            if let Ok(e) = x.extended_bitmap_data() {
                let _ = e.to_bytes();
            }
            let _ = (x.do_not_cache(), x.bits_per_pixel());
        }
        Order::CacheBrush(x) => drop(x.data()),
        Order::CreateNineGridBitmap(x) => drop(x.transparent_color()),
        _ => {}
    }
}

fn targets_orders() -> Vec<Target> {
    let mut persistent = OrderDecoder::new();
    let mut persistent2 = OrderDecoder::new();
    vec![
        tg(
            "decode_order (fresh decoder)",
            |b| match OrderDecoder::new().decode_order(b) {
                Ok((o, used)) => {
                    assert!(used <= b.len());
                    poke_order(&o);
                    true
                }
                Err(_) => false,
            },
        ),
        tg(
            "decode_order (one decoder for all cases)",
            move |b| match persistent.decode_order(b) {
                Ok((o, _)) => {
                    poke_order(&o);
                    true
                }
                Err(_) => false,
            },
        ),
        tg(
            "decode_slow_path_update / decode_fast_path_update",
            move |b| {
                let mut any = false;
                if let Ok(v) = OrderDecoder::new().decode_slow_path_update(b) {
                    v.iter().for_each(poke_order);
                    any = true;
                }
                if let Ok(v) = persistent2.decode_fast_path_update(b) {
                    v.iter().for_each(poke_order);
                    any = true;
                }
                any
            },
        ),
        tg("every primary type with all fields present", |b| {
            let mut dec = OrderDecoder::new();
            let mut any = false;
            for (ty, fields) in PRIMARY_TYPES {
                let input = primary_with_all_fields(ty, fields, b);
                if let Ok((o, _)) = dec.decode_order(&input) {
                    poke_order(&o);
                    any = true;
                }
            }
            any
        }),
        tg("decode, encode, decode (and forged lists)", |b| {
            let mut dec = OrderDecoder::new();
            let mut list = Vec::new();
            for (ty, fields) in PRIMARY_TYPES {
                let input = primary_with_all_fields(ty, fields, b);
                if let Ok((o, _)) = dec.decode_order(&input) {
                    list.push(o);
                }
            }
            if let Ok(v) = OrderDecoder::new().decode_fast_path_update(b) {
                list.extend(v);
            }
            if list.is_empty() {
                return false;
            }
            for options in ENCODE_OPTIONS {
                assert_encode_round_trip(&mut orders::OrderEncoder::with_options(options), &list);
            }
            // The encoder restricted by a capability set built from the input.
            let mut support = [0u8; 32];
            for (i, s) in support.iter_mut().enumerate() {
                *s = b.get(i).copied().unwrap_or(1) & 1;
            }
            let flags = b
                .get(40..42)
                .map_or(0xffff, |x| u16::from_le_bytes([x[0], x[1]]));
            let restricted = orders::OrderSupport::from_raw(flags, support, flags);
            assert_encode_round_trip(
                &mut orders::OrderEncoder::new().with_support(restricted),
                &list,
            );
            // Resume from a decoder, then forge the lists and counts.
            let mut rng = Rng::new(seed_of(b));
            let forged: Vec<Order> = list
                .iter()
                .map(|o| match o {
                    Order::Primary { bounds, order } => {
                        let mut order = order.clone();
                        forge_list(&mut order, &mut rng);
                        Order::Primary {
                            bounds: *bounds,
                            order,
                        }
                    }
                    other => other.clone(),
                })
                .collect();
            let mut e = orders::OrderEncoder::resume(&dec, orders::EncodeOptions::default());
            let mut peer = dec.clone();
            let mut out = Vec::new();
            for o in &forged {
                // A forged list is refused, or it encodes to something that decodes to itself.
                let before = out.len();
                if e.encode_order(o, &mut out).is_ok() {
                    let (back, used) = peer
                        .decode_order(&out[before..])
                        .expect("an encoded order decodes");
                    assert_eq!(used, out.len() - before);
                    assert!(&back == o, "decoded order differs from the encoded one");
                } else {
                    assert_eq!(out.len(), before, "a failed encode appended octets");
                }
            }
            true
        }),
        tg("every secondary type, synthetic header", |b| {
            let mut any = false;
            let body = b.get(2..).unwrap_or(&[]);
            let extra = b.get(..2).unwrap_or(&[0, 0]);
            let Ok(total) = i32::try_from(body.len() + 6) else {
                return false;
            };
            let Ok(order_length) = i16::try_from(total - 13) else {
                return false;
            };
            for ty in 0..=0x0Au8 {
                let mut v = vec![0x03];
                v.extend_from_slice(&order_length.to_le_bytes());
                v.extend_from_slice(&[
                    extra.first().copied().unwrap_or(0),
                    extra.get(1).copied().unwrap_or(0),
                ]);
                v.push(ty);
                v.extend_from_slice(body);
                if let Ok((o, _)) = OrderDecoder::new().decode_order(&v) {
                    poke_order(&o);
                    any = true;
                }
            }
            any
        }),
        tg("every alternate secondary type", |b| {
            let mut any = false;
            for ty in 0..=0x0Fu8 {
                let mut v = vec![(ty << 2) | orders::TS_SECONDARY];
                v.extend_from_slice(b);
                if let Ok((o, _)) = OrderDecoder::new().decode_order(&v) {
                    poke_order(&o);
                    any = true;
                }
            }
            any
        }),
        tg("delta lists and integers", |b| {
            let mut any = false;
            let (count, rest) = b.split_first().unwrap_or((&0, &[]));
            if let Ok(rects) = orders::decode_delta_rects(rest, *count) {
                if let Ok((n, enc)) = orders::encode_delta_rects(&rects) {
                    assert_eq!(orders::decode_delta_rects(&enc, n), Ok(rects));
                }
                any = true;
            }
            let start = (
                i16::from(rest.first().copied().unwrap_or(0) as i8),
                i16::from(rest.get(1).copied().unwrap_or(0) as i8),
            );
            if let Ok(points) = orders::decode_delta_points(rest, *count, start) {
                if let Ok((n, enc)) = orders::encode_delta_points(start, &points) {
                    assert_eq!(orders::decode_delta_points(&enc, n, start), Ok(points));
                }
                any = true;
            }
            any |= orders::read_two_byte_unsigned(b).is_ok();
            any |= orders::read_two_byte_signed(b).is_ok();
            any |= orders::read_four_byte_unsigned(b).is_ok();
            any
        }),
        tg("extended bitmap data, brushes, tables", |b| {
            let mut any = false;
            if let Ok(e) = orders::ExtendedBitmapData::parse(b) {
                if let Ok(out) = e.to_bytes() {
                    assert_eq!(orders::ExtendedBitmapData::parse(&out), Ok(e));
                }
                any = true;
            }
            for format in 0..=8u8 {
                if let Ok(c) = orders::CompressedColorBrush::parse(format, b) {
                    assert_eq!(
                        orders::CompressedColorBrush::parse(format, &c.to_bytes()),
                        Ok(c)
                    );
                    any = true;
                }
            }
            let word = |i: usize| {
                b.get(i..i + 4)
                    .map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
            };
            let _ = orders::save_bitmap_area(
                u16::try_from(word(0) & 0xffff).expect("masked"),
                u16::try_from(word(0) >> 16).expect("shifted"),
                u16::try_from(word(4) & 0xffff).expect("masked"),
                u16::try_from(word(4) >> 16).expect("shifted"),
            );
            let _ = orders::save_bitmap_position_xy(
                word(8),
                u16::try_from(word(4) & 0xffff).expect("masked"),
            );
            let i = b.first().copied().unwrap_or(0);
            let _ = (
                orders::rop3::code(i),
                orders::rop3::rpn(i),
                orders::rop3::eval(
                    i,
                    b.get(1).copied().unwrap_or(0),
                    b.get(2).copied().unwrap_or(0),
                    b.get(3).copied().unwrap_or(0),
                ),
                orders::rop3::index_of_code(word(0)),
                orders::rop3::index_of_name(&String::from_utf8_lossy(b)),
                orders::negotiation_index(i),
                orders::paired_negotiation_index(i),
            );
            any
        }),
    ]
}

// ----- caps, clip, usb -----------------------------------------------------------------------

/// Every capability set type this crate types, plus neighbours and an unknown one.
const CAP_TYPES: [u16; 36] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x0100, 0xffff,
];

fn targets_caps_typed() -> Vec<Target> {
    vec![tg("CapabilitySet::decode (header forged per type)", |b| {
        let Ok(len) = u16::try_from(b.len() + 4) else {
            return false;
        };
        let mut any = false;
        for ty in CAP_TYPES {
            let mut buf = Vec::with_capacity(b.len() + 4);
            buf.extend_from_slice(&ty.to_le_bytes());
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(b);
            if let Ok((set, used)) = CapabilitySet::decode(&buf) {
                assert_eq!(used, buf.len());
                assert_eq!(set.cap_type(), ty);
                let mut out = Vec::new();
                if set.encode(&mut out).is_ok() {
                    let (again, _) = CapabilitySet::decode(&out).expect("own encoding decodes");
                    assert!(again == set, "decode of the re-encoding differs");
                }
                any = true;
            }
        }
        any
    })]
}

fn targets_clip_files() -> Vec<Target> {
    use rdpkit::clip;
    vec![
        tg("FileList::decode", |b| match clip::FileList::decode(b) {
            Ok(l) => {
                let again = l.encode().expect("encode");
                assert_eq!(clip::FileList::decode(&again).as_ref(), Ok(&l));
                true
            }
            Err(_) => false,
        }),
        tg("FileList::decode (cItems consistent)", |b| {
            let mut buf = fit(b, b.len().max(4));
            let n = (buf.len() - 4) / clip::FILE_DESCRIPTOR_LEN;
            buf.truncate(4 + n * clip::FILE_DESCRIPTOR_LEN);
            put_u32(&mut buf, 0, u32::try_from(n).expect("small"));
            match clip::FileList::decode(&buf) {
                Ok(l) => {
                    let again = l.encode().expect("encode");
                    assert_eq!(clip::FileList::decode(&again).as_ref(), Ok(&l));
                    true
                }
                Err(_) => false,
            }
        }),
        tg("payloads of format data and file contents responses", |b| {
            let mut any = false;
            for long in [false, true] {
                if let Ok(pdu) = ClipPdu::decode(b, long) {
                    match &pdu {
                        ClipPdu::FormatDataResponse { data, .. }
                        | ClipPdu::FileContentsResponse { data, .. } => {
                            let _ = clip::FileList::decode(data);
                            let _ = clip::PackedMetafile::decode(data);
                            let _ = clip::decode_palette(data);
                            let _ = clip::file_size_from_response(data);
                        }
                        _ => {}
                    }
                    for caps in [clip::ClipCaps::default()] {
                        let _ = caps.allows(&pdu);
                    }
                    any = true;
                }
            }
            any
        }),
        tg("PackedMetafile, palette, size", |b| {
            let mut any = false;
            if let Ok(m) = clip::PackedMetafile::decode(b) {
                assert_eq!(clip::PackedMetafile::decode(&m.encode()), Ok(m));
                any = true;
            }
            if let Ok(p) = clip::decode_palette(b) {
                assert_eq!(clip::encode_palette(&p), b);
                any = true;
            }
            any |= clip::file_size_from_response(b).is_ok();
            any
        }),
    ]
}

fn targets_usb_sized() -> Vec<Target> {
    vec![
        tg("TsUrb::decode (Size made consistent)", |b| {
            let mut buf = b.to_vec();
            let Ok(len) = u16::try_from(buf.len()) else {
                return false;
            };
            put_u16(&mut buf, 0, len);
            let mut any = false;
            for k in URB_KINDS {
                any |= rt!(TsUrb::decode(&buf, k));
            }
            any |= rt!(TsUrb::decode_by_function(&buf));
            any
        }),
        tg("TsUrbResult::decode (Size made consistent)", |b| {
            let mut buf = b.to_vec();
            let Ok(len) = u16::try_from(buf.len()) else {
                return false;
            };
            put_u16(&mut buf, 0, len);
            let mut any = false;
            for k in URB_RESULT_KINDS {
                any |= rt!(TsUrbResult::decode(&buf, k));
            }
            any
        }),
    ]
}

// ----- fast-path reassembly sequences --------------------------------------------------------

/// Plays a sequence of updates described by `b` against a `Reassembler` and a model of what it
/// must do (3.2.5.9.3.1), and fails on any disagreement.
fn reassembly_sequence(b: &[u8], max: usize) -> bool {
    let mut r = fastpath::Reassembler::new(max);
    // The model: `None` idle; `Some((code, total))` in a sequence.
    let mut model: Option<(UpdateCode, usize)> = None;
    let mut completed = false;
    let mut i = 0;
    while i + 2 <= b.len() {
        let (op, size) = (b[i], usize::from(b[i + 1]) * 4);
        i += 2;
        let data: Vec<u8> = std::iter::repeat_n(op, size.min(4000)).collect();
        let Ok(code) = UpdateCode::from_value(op & 0x0f) else {
            continue;
        };
        let fragmentation = match (op >> 4) & 3 {
            0 => fastpath::Fragmentation::Single,
            1 => fastpath::Fragmentation::Last,
            2 => fastpath::Fragmentation::First,
            _ => fastpath::Fragmentation::Next,
        };
        let compressed = op & 0x80 != 0;
        let update = fastpath::Update {
            code,
            fragmentation,
            compression_flags: compressed.then_some(0x20),
            data: &data,
        };
        use fastpath::Fragmentation as F;
        let expect_ok = !compressed
            && match (fragmentation, model) {
                (F::Single, None) => data.len() <= max,
                (F::First, None) => data.len() <= max,
                (F::Next | F::Last, Some((c, total))) => c == code && total + data.len() <= max,
                _ => false,
            };
        let got = r.push(&update);
        assert_eq!(
            got.is_ok(),
            expect_ok,
            "reassembler and model disagree at update {i}"
        );
        match got {
            Err(_) => {
                model = None;
                assert!(!r.in_progress(), "still in progress after an error");
            }
            Ok(done) => {
                match (fragmentation, model) {
                    (F::Single, _) => {
                        let d = done.expect("a single update completes");
                        assert_eq!((d.code, d.data.len()), (code, data.len()));
                        model = None;
                        completed = true;
                    }
                    (F::First, _) => {
                        assert!(done.is_none());
                        model = Some((code, data.len()));
                    }
                    (F::Next, Some((c, total))) => {
                        assert!(done.is_none());
                        model = Some((c, total + data.len()));
                    }
                    (F::Last, Some((_, total))) => {
                        let d = done.expect("a last fragment completes");
                        assert_eq!((d.code, d.data.len()), (code, total + data.len()));
                        model = None;
                        completed = true;
                    }
                    _ => unreachable!("expect_ok excluded this"),
                }
                assert_eq!(r.in_progress(), model.is_some());
            }
        }
    }
    completed
}

fn targets_fastpath_sequences() -> Vec<Target> {
    vec![
        tg("Reassembler sequence (max 1 MiB)", |b| {
            reassembly_sequence(b, 1 << 20)
        }),
        tg("Reassembler sequence (max 300)", |b| {
            reassembly_sequence(b, 300)
        }),
        tg("Reassembler sequence (max 0)", |b| {
            reassembly_sequence(b, 0)
        }),
    ]
}

// ----- RDP 8.0 bulk with forged back-references ---------------------------------------------

/// An MSB-first bit writer for building `RDP8_BULK_ENCODED_DATA` segments.
struct BitWriter {
    bytes: Vec<u8>,
    used: usize,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            used: 0,
        }
    }

    fn put(&mut self, value: u32, bits: u32) {
        for i in (0..bits).rev() {
            if self.used % 8 == 0 {
                self.bytes.push(0);
            }
            if (value >> i) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.used % 8);
            }
            self.used += 1;
        }
    }

    /// The segment: header octet `0x24`, the bits, and the count of unused bits in the last octet.
    fn finish(mut self) -> Vec<u8> {
        let unused = (8 - self.used % 8) % 8;
        let mut v = vec![0x24];
        v.append(&mut self.bytes);
        v.push(u8::try_from(unused).expect("small"));
        v
    }
}

/// `(prefix length, prefix, value bits, base)` of the match tokens of 3.1.9.1.2.4.
const MATCH_TOKENS: [(u32, u32, u32, u32); 13] = [
    (5, 17, 5, 0),
    (5, 18, 7, 32),
    (5, 19, 9, 160),
    (5, 20, 10, 672),
    (5, 21, 12, 1696),
    (6, 44, 14, 5792),
    (6, 45, 15, 22176),
    (7, 92, 18, 54944),
    (7, 93, 20, 317_088),
    (8, 188, 20, 1_365_664),
    (8, 189, 21, 2_414_240),
    (9, 380, 22, 4_511_392),
    (9, 381, 23, 8_705_696),
];

/// One literal (`0` then 8 bits), then one match with the given token, value and length code.
fn forged_segment(
    literals: usize,
    token: usize,
    value: u32,
    length_extra: u32,
    length_ones: u32,
) -> Vec<u8> {
    let mut w = BitWriter::new();
    for i in 0..literals {
        w.put(0, 1);
        w.put(u32::try_from(i % 251).expect("small"), 8);
    }
    let (plen, prefix, vbits, _) = MATCH_TOKENS[token];
    w.put(prefix, plen);
    w.put(value & ((1u32 << vbits) - 1), vbits);
    // Length: `0` is 3; otherwise `1` and a unary count, then the extra bits.
    if length_ones == 0 {
        w.put(0, 1);
    } else {
        w.put(1, 1);
        for _ in 1..length_ones {
            w.put(1, 1);
        }
        w.put(0, 1);
        w.put(length_extra, (length_ones + 1).min(15));
    }
    w.finish()
}

fn rdp8_forged_back_references() -> usize {
    let mut cases = 0;
    for literals in [0usize, 1, 3, 40] {
        for token in 0..MATCH_TOKENS.len() {
            let base = MATCH_TOKENS[token].3;
            let vbits = MATCH_TOKENS[token].2;
            let top = (1u32 << vbits) - 1;
            for value in [0u32, 1, 2, 3, top / 2, top.saturating_sub(1), top] {
                let distance = base + value;
                // Distances at, just inside and just past the history the literals built.
                for (ones, extra) in [
                    (0u32, 0u32),
                    (1, 0),
                    (1, 1),
                    (3, 5),
                    (8, 255),
                    (14, 0x3fff),
                    (15, 0x7fff),
                ] {
                    let seg = forged_segment(literals, token, value, extra, ones);
                    for primed in [false, true] {
                        let mut d = Rdp8Decompressor::new();
                        if primed {
                            let mut sink = Vec::new();
                            d.decompress_segment(&[0x04, 1, 2, 3, 4, 5, 6, 7, 8], &mut sink)
                                .expect("raw segment");
                        }
                        let before = d.history_len();
                        let mut out = Vec::new();
                        let r = d.decompress_segment(&seg, &mut out);
                        if r.is_ok() {
                            // A match is honest only if it reached back over what existed.
                            assert!(
                                (distance as usize) <= before + literals || distance == 0,
                                "match reached before the history: distance {distance}, history {before} + {literals} literals"
                            );
                        } else {
                            // After an error the history may hold part of the segment, but it
                            // must not have shrunk.
                            assert!(d.history_len() >= before);
                        }
                        assert!(d.history_len() <= rdpkit::bulk::HISTORY_SIZE);
                        cases += 1;
                    }
                }
            }
        }
    }
    cases
}

// ----- the session driver --------------------------------------------------------------------

/// What a session did with a stream: the first error, the final state and every event and packet
/// it queued.
#[derive(Debug, PartialEq)]
struct Outcome {
    err: Option<rdpkit::Error>,
    state: session::State,
    events: Vec<session::Event>,
    sent: Vec<Vec<u8>>,
}

/// Feeds `stream` to a new session in pieces of `step` octets, draining after each.
///
/// Once `feed` has returned an error the session must be `Failed` and refuse everything that
/// follows: more octets, an empty slice, the send calls.
fn drive(stream: &[u8], step: usize) -> Outcome {
    drive_with(flow::new_session, stream, step)
}

/// [`drive`] with the session built by `new` (the Standard RDP Security sweep supplies the client
/// random up front).
fn drive_with(new: fn() -> Session, stream: &[u8], step: usize) -> Outcome {
    let mut s = new();
    let mut out = Outcome {
        err: None,
        state: session::State::AwaitConnectionConfirm,
        events: Vec::new(),
        sent: Vec::new(),
    };
    let mut pos = 0;
    while pos < stream.len() {
        let n = step.min(stream.len() - pos);
        let r = s.feed(&stream[pos..pos + n]);
        let (events, sent) = flow::drain(&mut s);
        out.events.extend(events);
        out.sent.extend(sent);
        pos += n;
        if let Err(e) = r {
            out.err = Some(e);
            assert_eq!(
                s.state(),
                session::State::Failed,
                "an error did not fail the session"
            );
            assert!(
                s.feed(&stream[pos..]).is_err(),
                "failed session took more octets"
            );
            assert!(s.feed(&[]).is_err(), "failed session took an empty slice");
            assert!(s.feed(&[0x03, 0, 0, 4]).is_err());
            assert!(s.send_channel_data(1003, vec![1]).is_err());
            assert!(s.send_static_channel(1004, b"x").is_err());
            assert!(s.send_fast_path_input(&[]).is_err());
            assert!(s.send_protected(1003, 0, b"x").is_err());
            assert!(s.provide_client_random([0; 32]).is_err());
            assert!(s.security_upgrade_done().is_err());
            assert_eq!(s.state(), session::State::Failed);
            // A failed session drops its transmit queue (second review round, F5), so which
            // packets a caller still saw depends on when it polled, not on the stream: the packets
            // of a failed run are not part of the outcome.
            assert!(
                s.poll_transmit().is_none(),
                "a failed session kept a packet"
            );
            out.sent.clear();
            break;
        }
    }
    out.state = s.state();
    out
}

/// The mutated streams: `f(description, stream)` for each.
fn session_cases(packets: &[Vec<u8>], f: &mut dyn FnMut(&str, &[u8])) {
    let stream = packets.concat();
    let mut offsets = Vec::new();
    let mut at = 0;
    for p in packets {
        offsets.push(at);
        at += p.len();
    }
    let mut rng = Rng::new(0x5E55_1011);
    for (i, p) in packets.iter().enumerate() {
        let (at, len) = (offsets[i], p.len());
        let mut cuts: Vec<usize> = [0, 1, 2, 3, 4, 5, 7, 8, len / 2, len.saturating_sub(1)]
            .into_iter()
            .filter(|c| *c < len)
            .collect();
        cuts.dedup();
        for cut in &cuts {
            f(
                &format!("packet {i} ({len} bytes): stream ends {cut} octets into it"),
                &stream[..at + cut],
            );
            // The rest of the packet is missing but the next packets follow: they are read as its
            // continuation.
            let mut m = stream[..at + cut].to_vec();
            m.extend_from_slice(&stream[at + len..]);
            f(
                &format!("packet {i} ({len} bytes): only its first {cut} octets"),
                &m,
            );
        }
        let mut positions: Vec<usize> = (0..len.min(40)).collect();
        positions.extend((0..12).map(|_| rng.below(len)));
        let mut m = stream.clone();
        for pos in positions {
            let old = m[at + pos];
            for v in BYTE_VALUES.into_iter().chain([rng.byte()]) {
                if v != old {
                    m[at + pos] = v;
                    f(
                        &format!("packet {i} ({len} bytes): octet {pos} set to {v:#04x}"),
                        &m,
                    );
                }
            }
            m[at + pos] = old;
        }
        // The TPKT length (or the fast-path length octets) forged.
        let l = u16::try_from(len).expect("packet fits");
        for v in [
            0u16,
            1,
            3,
            4,
            5,
            6,
            7,
            l.saturating_sub(1),
            l + 1,
            l.saturating_mul(2),
            0xffff,
        ] {
            let mut m = stream.clone();
            m[at + 2..at + 4].copy_from_slice(&v.to_be_bytes());
            f(
                &format!("packet {i} ({len} bytes): octets 2 and 3 set to {v:#06x}"),
                &m,
            );
        }
        // The packet dropped, repeated, and swapped with the next one.
        let mut m = stream[..at].to_vec();
        m.extend_from_slice(&stream[at + len..]);
        f(&format!("packet {i} ({len} bytes): dropped"), &m);
        let mut m = stream[..at + len].to_vec();
        m.extend_from_slice(&stream[at..]);
        f(&format!("packet {i} ({len} bytes): repeated"), &m);
        if i + 1 < packets.len() {
            let (a, b) = (&packets[i], &packets[i + 1]);
            let mut m = stream[..at].to_vec();
            m.extend_from_slice(b);
            m.extend_from_slice(a);
            m.extend_from_slice(&stream[at + a.len() + b.len()..]);
            f(
                &format!("packet {i} ({len} bytes): swapped with the next"),
                &m,
            );
        }
    }
    // Real packets followed by random octets.
    for n in 0..150 {
        let keep = rng.below(packets.len() + 1);
        let mut m: Vec<u8> = packets[..keep].concat();
        let extra = rng.below(400);
        if rng.below(2) == 0 {
            m.extend_from_slice(&[0x03, 0x00]);
            m.extend_from_slice(&u16::try_from(extra + 4).expect("small").to_be_bytes());
        }
        m.extend((0..extra).map(|_| rng.byte()));
        f(
            &format!("random case {n}: {keep} packets then {extra} random octets"),
            &m,
        );
    }
}

#[test]
fn sweep_session() {
    install();
    let packets = flow::server_packets();
    // Reaching Active is the first claim: a drifted fixture would turn the sweep into a test of
    // the first rejection only.
    assert_eq!(
        drive(&packets.concat(), usize::MAX).state,
        session::State::Active,
        "the assembled stream no longer reaches Active"
    );
    sweep_session_stream(
        "session",
        &packets,
        flow::new_session,
        "Session::feed (whole stream)",
        "Session::feed (one octet at a time = whole)",
    );
}

/// The same sweep over a Standard RDP Security session: the stream is what the test server (built
/// from the crate's own security primitives) sent while the client ran to `Active`, ending with an
/// encrypted slow-path and an encrypted fast-path update. A mutated packet then reaches RC4 and
/// the MAC check, the Security Exchange, the encrypted licensing and the encrypted finalization.
#[test]
fn sweep_session_standard_security() {
    install();
    let (packets, reached) = flow::std_server_packets();
    assert!(
        reached,
        "the Standard RDP Security fixture no longer reaches Active encrypted"
    );
    // The recorded stream, fed on its own, reaches Active with encryption established and the
    // first (client random supplied up front) session asks for nothing.
    let mut s = flow::new_std_session();
    s.feed(&packets.concat()).expect("unmutated stream");
    assert_eq!(s.state(), session::State::Active);
    assert!(s.is_encrypted(), "encryption was not established");
    let (events, _) = flow::drain(&mut s);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, session::Event::EncryptionEstablished { .. })),
        "no EncryptionEstablished event"
    );
    assert!(
        !events.contains(&session::Event::ClientRandomRequired),
        "the random was asked for although given up front"
    );
    sweep_session_stream(
        "session (standard security)",
        &packets,
        flow::new_std_session,
        "Session::feed standard security (whole stream)",
        "Session::feed standard security (one octet at a time = whole)",
    );
}

fn sweep_session_stream(
    label: &'static str,
    packets: &[Vec<u8>],
    new: fn() -> Session,
    name_whole: &'static str,
    name_split: &'static str,
) {
    let packets = packets.to_vec();
    let slot = Arc::new(Mutex::new(Slot {
        label: label.to_string(),
        input: Vec::new(),
        start: Instant::now(),
        active: false,
    }));
    WATCH.lock().expect("watch").push(Arc::clone(&slot));
    // The unmodified stream is the baseline: whole, byte by byte, and in uneven pieces, with the
    // same result, ending Active after the reactivation.
    let stream = packets.concat();
    let whole = drive_with(new, &stream, usize::MAX);
    assert_eq!(whole.err, None);
    assert_eq!(whole.state, session::State::Active);
    assert!(whole.events.len() > 10, "{}", whole.events.len());
    for step in [1usize, 2, 3, 7, 64, 1000] {
        assert_eq!(drive_with(new, &stream, step), whole, "step {step}");
    }
    let mut t_whole = tg(name_whole, move |b| {
        drive_with(new, b, usize::MAX).err.is_none()
    });
    let mut t_split = tg(name_split, move |b| {
        let w = drive_with(new, b, usize::MAX);
        let s = drive_with(new, b, 1);
        // The error, like the state and what was queued, may not depend on how the stream was
        // cut: the whole outcome is compared.
        assert_eq!(w, s, "one-octet pieces gave another result");
        w.err.is_none()
    });
    let mut f = Findings::default();
    let mut descriptions: BTreeMap<usize, String> = BTreeMap::new();
    let mut n = 0usize;
    session_cases(&packets, &mut |what, b| {
        NOTE.with(|x| what.clone_into(&mut x.borrow_mut()));
        let before = f.by_key.len();
        run_case(label, &mut t_whole, &slot, &mut f, b, false);
        // The split comparison costs two more passes: every third case.
        if n % 3 == 0 {
            run_case(label, &mut t_split, &slot, &mut f, b, false);
        }
        if f.by_key.len() > before {
            descriptions.insert(f.by_key.len(), what.to_string());
        }
        n += 1;
    });
    NOTE.with(|x| x.borrow_mut().clear());
    println!(
        "[{label}] {} cases, {} streams, slowest case {:?}",
        f.cases, n, f.slowest
    );
    let mut bad = String::new();
    for ((target, kind), (input, count, detail)) in &f.by_key {
        writeln!(
            bad,
            "  {target}: {kind} x{count}: {detail}\n    first input ({} bytes): {}",
            input.len(),
            hex(input)
        )
        .expect("string");
    }
    assert!(bad.is_empty(), "robustness findings in {label}:\n{bad}");
}

/// A Connection Confirm that selects TLS leaves the session waiting for the caller; octets before
/// `security_upgrade_done` fail it; the call is refused in any other state.
#[test]
fn session_security_upgrade_state_is_guarded() {
    let packets = flow::server_packets();
    assert_eq!(
        drive(&packets.concat(), usize::MAX).state,
        session::State::Active,
        "the assembled stream no longer reaches Active"
    );
    let mut confirm = packets[0].clone();
    // The negotiation response sits at the end of the Connection Confirm: type 2, flags, length 8,
    // selectedProtocol. Select TLS (1), and ask for it in the request.
    let n = confirm.len();
    confirm[n - 4..].copy_from_slice(&1u32.to_le_bytes());
    let new = || {
        let mut config = flow::config();
        config.connection_request.neg_req = Some(rdpkit::x224::NegReq {
            flags: 0,
            requested_protocols: 3,
        });
        Session::new(config).expect("session")
    };
    let mut s = new();
    assert!(s.security_upgrade_done().is_err());
    s.feed(&confirm).expect("confirm");
    assert_eq!(
        s.state(),
        session::State::AwaitSecurityUpgrade,
        "the Connection Confirm layout changed: the guard is not exercised"
    );
    // Octets before the caller has run the upgrade fail the session.
    assert!(s.feed(&packets[1]).is_err());
    assert_eq!(s.state(), session::State::Failed);
    let mut s = new();
    s.feed(&confirm).expect("confirm");
    s.security_upgrade_done().expect("upgrade");
    assert!(s.security_upgrade_done().is_err());
    // The response must echo the requested protocols (3.2.5.3.4).
    s.feed(&flow::connect_response_echoing(Some(3)))
        .expect("connect response");
    assert_eq!(s.state(), session::State::AwaitAttachUserConfirm);
}

// ----- parameters and exact-size cases that random bytes do not reach ------------------------

/// Runs `f` on its own thread; a panic or a run over `secs` is returned as text.
fn guard<T: Send + 'static>(
    secs: u64,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<(T, Duration), String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(f));
        let _ = tx.send(r.map(|v| (v, start.elapsed())).map_err(|e| {
            e.downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| e.downcast_ref::<String>().cloned())
                .unwrap_or_default()
        }));
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(r) => r.map_err(|m| format!("panic: {m}")),
        Err(_) => Err(format!("no result after {secs} s")),
    }
}

/// An independent SHA-1 (RFC 3174 section 5), the oracle for the crate's.
fn reference_sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&(u64::try_from(data.len()).expect("small") * 8).to_be_bytes());
    for chunk in m.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn reference_hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = if key.len() > 64 {
        reference_sha1(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let mut inner: Vec<u8> = k.iter().map(|x| x ^ 0x36).collect();
    inner.extend_from_slice(data);
    let mut outer: Vec<u8> = k.iter().map(|x| x ^ 0x5c).collect();
    outer.extend_from_slice(&reference_sha1(&inner));
    reference_sha1(&outer)
}

/// SHA-1 and HMAC-SHA1 at every size around the block and padding boundaries, against an
/// independent implementation (itself checked against the RFC 3174 "abc" vector first).
#[test]
fn security_sha1_and_hmac_agree_with_an_independent_implementation_at_edge_sizes() {
    assert_eq!(
        hex_all(&reference_sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    let data: Vec<u8> = (0..400u32).map(|i| (i * 31 + 7) as u8).collect();
    for len in (0..=200).chain([255, 256, 257, 311, 320, 391, 400]) {
        assert_eq!(
            security::sha1(&data[..len]),
            reference_sha1(&data[..len]),
            "sha1 of {len}"
        );
    }
    for key_len in [
        0usize, 1, 19, 20, 21, 55, 56, 63, 64, 65, 100, 128, 129, 400,
    ] {
        for msg_len in [0usize, 1, 55, 56, 63, 64, 65, 200] {
            assert_eq!(
                security::hmac_sha1(&data[..key_len], &data[..msg_len]),
                reference_hmac_sha1(&data[..key_len], &data[..msg_len]),
                "hmac key {key_len} message {msg_len}"
            );
        }
    }
}

fn hex_all(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").expect("string");
        s
    })
}

/// `2^e` as `len` little-endian octets.
fn pow2_le(e: usize, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[e / 8] = 1 << (e % 8);
    v
}

/// `a - b` for little-endian numbers of one length with `a >= b`.
fn sub_le(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    let mut borrow = 0i16;
    for i in 0..a.len() {
        let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        out[i] = u8::try_from(d.rem_euclid(256)).expect("octet");
        borrow = i16::from(d < 0);
    }
    out
}

/// The modular exponentiation behind every RSA operation, at every modulus size 64 to 256 octets
/// and several moduli, against results that need no big-number arithmetic: `0^e`, `1^e`,
/// `2^e` for `e` below the modulus size, `(n-1)^e` and `(n-2)^e` for odd `e`.
#[test]
fn security_mod_pow_edge_sizes_and_identities() {
    let ((), took) = guard(120, || {
        let mut rng = Rng::new(0xB16_B00B5);
        for len in (60..=264usize).step_by(4) {
            let valid = (64..=256).contains(&len);
            let mut moduli: Vec<Vec<u8>> = Vec::new();
            moduli.push(vec![0xff; len]);
            let mut sparse = vec![0u8; len];
            sparse[0] = 1;
            sparse[len - 1] = 1;
            moduli.push(sparse);
            let mut random: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            random[0] |= 1;
            random[len - 1] |= 0x80;
            moduli.push(random);
            for n in &moduli {
                let made = RsaPublicKey::new(n, 3);
                assert_eq!(made.is_ok(), valid, "modulus of {len} octets");
                if !valid {
                    continue;
                }
                for e in [3u32, 5, 7, 63, 65, 255, 499] {
                    let key = RsaPublicKey::new(n, e).expect("key");
                    let bits = len * 8 - 8;
                    assert_eq!(key.public_op(&[0]).expect("0"), vec![0; len]);
                    assert_eq!(key.public_op(&[1]).expect("1"), pow2_le(0, len));
                    assert_eq!(
                        key.public_op(&[2]).expect("2"),
                        pow2_le(e as usize, len),
                        "2^{e} mod a {len}-octet modulus"
                    );
                    assert!((e as usize) < bits);
                    if e % 2 == 1 {
                        let minus_one = sub_le(n, &pow2_le(0, len));
                        assert_eq!(key.public_op(&minus_one).expect("n-1"), minus_one);
                        let minus_two = sub_le(n, &pow2_le(1, len));
                        assert_eq!(
                            key.public_op(&minus_two).expect("n-2"),
                            sub_le(n, &pow2_le(e as usize, len)),
                            "(n-2)^{e}"
                        );
                    }
                }
                let key = RsaPublicKey::new(n, 3).expect("key");
                // Operands that must be refused: the modulus itself, one octet too long.
                assert!(key.public_op(n).is_err());
                let mut long = n.clone();
                long.push(0);
                assert!(key.public_op(&long).is_err());
                // An exponent as wide as the type allows.
                let big = RsaPublicKey::new(n, u32::MAX).expect("key");
                let r = big.public_op(&[2]).expect("2^max");
                assert_eq!(r.len(), len);
            }
        }
        // Exponents below 3 and a private exponent of zero or too long.
        let n: Vec<u8> = {
            let mut v = vec![0x55u8; 64];
            v[63] = 0x7f;
            v[0] |= 1;
            v
        };
        for e in [0u32, 1, 2] {
            assert!(RsaPublicKey::new(&n, e).is_err());
        }
        assert!(RsaPrivateKey::new(&n, &[0; 64]).is_err());
        assert!(RsaPrivateKey::new(&n, &[]).is_err());
        assert!(RsaPrivateKey::new(&n, &[1; 65]).is_err());
    })
    .expect("mod_pow identities");
    println!("[security_mod_pow] {took:?}");
}

/// A 2048-bit private operation: 2048 squarings of 64 limbs, the slowest operation of the module.
/// Timed, and bounded by the watchdog-sized limit of this file.
#[test]
fn security_largest_private_operation_finishes() {
    let (result, took) = guard(60, || {
        let mut n = vec![0xa5u8; 256];
        n[0] |= 1;
        let key = RsaPrivateKey::new(&n, &[0xff; 256]).expect("key");
        key.private_op(&[2]).expect("operation").len()
    })
    .expect("2048-bit private operation");
    assert_eq!(result, 256);
    println!("[security_private_2048] {took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
}

/// `touch` variable-length integers on every length from 0 to 9 octets with every first octet,
/// and the writers over their whole range.
#[test]
fn touch_integer_readers_every_prefix_and_writers_round_trip() {
    let fills: [&dyn Fn(usize) -> u8; 4] =
        [&|_| 0x00, &|_| 0xff, &|i| 0xa5 ^ (i as u8), &|i| i as u8];
    for first in 0..=255u8 {
        for fill in fills {
            for len in 0..=9usize {
                let mut buf: Vec<u8> = (0..len).map(fill).collect();
                if let Some(f) = buf.first_mut() {
                    *f = first;
                }
                let checks = [
                    touch::read_two_byte_unsigned(&buf).map(|x| (u64::from(x.0), x.1)),
                    touch::read_two_byte_signed(&buf).map(|x| (u64::from(x.0.unsigned_abs()), x.1)),
                    touch::read_four_byte_unsigned(&buf).map(|x| (u64::from(x.0), x.1)),
                    touch::read_four_byte_signed(&buf)
                        .map(|x| (u64::from(x.0.unsigned_abs()), x.1)),
                    touch::read_eight_byte_unsigned(&buf),
                ];
                for (i, r) in checks.iter().enumerate() {
                    let cbits = [1u32, 1, 2, 2, 3][i];
                    let expected = usize::from(first >> (8 - cbits)) + 1;
                    match r {
                        Ok((_, used)) => {
                            assert_eq!(*used, expected, "reader {i} first {first:#x} len {len}")
                        }
                        Err(e) => {
                            // Truncated when the code asks for more octets than are there; Invalid
                            // when the value does not fit the type.
                            if expected > len {
                                assert_eq!(
                                    *e,
                                    rdpkit::Error::Truncated,
                                    "reader {i} first {first:#x} len {len}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    for v in 0..=u16::MAX {
        let mut o = Vec::new();
        // The two-octet form carries 15 bits.
        if touch::write_two_byte_unsigned(&mut o, v).is_ok() {
            assert_eq!(touch::read_two_byte_unsigned(&o), Ok((v, o.len())), "{v}");
        } else {
            assert!(v >= 0x8000, "{v} refused");
            assert!(o.is_empty(), "a refused write appended octets");
        }
    }
    for v in i16::MIN..=i16::MAX {
        let mut o = Vec::new();
        if touch::write_two_byte_signed(&mut o, v).is_ok() {
            assert_eq!(touch::read_two_byte_signed(&o).map(|x| x.0), Ok(v), "{v}");
        } else {
            assert!(v.unsigned_abs() >= 0x2000, "{v} refused");
        }
    }
    let edges32: Vec<u32> = (0..32)
        .flat_map(|b| [(1u32 << b).wrapping_sub(1), 1 << b, (1u32 << b) + 1])
        .collect();
    for v in edges32.iter().copied().chain([u32::MAX, u32::MAX - 1]) {
        let mut o = Vec::new();
        if touch::write_four_byte_unsigned(&mut o, v).is_ok() {
            assert_eq!(touch::read_four_byte_unsigned(&o), Ok((v, o.len())), "{v}");
        } else {
            assert!(v >= 1 << 30, "{v} refused");
        }
        let s = i32::try_from(v).unwrap_or(i32::MIN);
        for s in [s, s.wrapping_neg()] {
            let mut o = Vec::new();
            if touch::write_four_byte_signed(&mut o, s).is_ok() {
                assert_eq!(touch::read_four_byte_signed(&o).map(|x| x.0), Ok(s), "{s}");
            }
        }
    }
    for b in 0..64 {
        for v in [
            (1u64 << b).wrapping_sub(1),
            1 << b,
            (1u64 << b).wrapping_add(1),
        ] {
            let mut o = Vec::new();
            if touch::write_eight_byte_unsigned(&mut o, v).is_ok() {
                assert_eq!(touch::read_eight_byte_unsigned(&o), Ok((v, o.len())), "{v}");
            } else {
                assert!(v >= 1 << 61, "{v} refused");
            }
        }
    }
    let mut o = Vec::new();
    assert!(touch::write_eight_byte_unsigned(&mut o, u64::MAX).is_err());
    assert!(o.is_empty(), "a refused write appended octets");
}

/// Every message and exchange of the kerberos module on every prefix of a valid ciphertext, on
/// keys of every length, with unknown key types and extreme key usages.
#[test]
fn kerberos_decrypt_truncations_bad_keys_and_extreme_usages() {
    use rdpkit::kerberos as k;
    let f = kfix::fixture();
    for (etype, cipher) in &f.ciphers {
        let key = kfix::key(*etype, 90);
        let full = key.decrypt(7, cipher).is_ok();
        assert!(full, "a valid ciphertext of type {etype} decrypts");
        for cut in 0..cipher.len() {
            assert!(
                key.decrypt(7, &cipher[..cut]).is_err(),
                "type {etype}: a ciphertext cut to {cut} of {} decrypted",
                cipher.len()
            );
            let _ = key.verify_checksum(7, &cipher[..cut], &cipher[cut..]);
        }
        let mut longer = cipher.clone();
        longer.extend_from_slice(&[0; 17]);
        assert!(key.decrypt(7, &longer).is_err());
        for usage in [0u32, 1, 7, 8, 1023, u32::MAX, u32::MAX - 1] {
            let _ = key.decrypt(usage, cipher);
            let _ = key.checksum(usage, b"data");
            let _ = key.encrypt(usage, &kfix::confounder(*etype, 1), b"data");
        }
    }
    for keytype in [-1i32, 0, 1, 16, 17, 18, 23, 24, i32::MAX, i32::MIN] {
        for len in 0..=40usize {
            let key = k::EncryptionKey::new(keytype, vec![7; len]);
            let c = vec![3u8; 48];
            let _ = key.enc_type();
            let _ = key.decrypt(7, &c);
            let _ = key.encrypt(7, &[0; 16], b"x");
            let _ = key.encrypt(7, &[], b"x");
            let _ = key.checksum(7, b"x");
            let _ = key.verify_checksum(7, b"x", &c);
            let _ = k::GssContext::new(key, true, false, 0, 0);
        }
    }
}

/// `string_to_key` with extreme iteration counts and parameter lengths.
#[test]
fn kerberos_string_to_key_extreme_parameters() {
    use rdpkit::kerberos as k;
    let ((), took) = guard(120, || {
        for etype in [17, 18] {
            for count in [
                0u32,
                1,
                2,
                4096,
                k::MAX_S2K_ITERATIONS + 1,
                u32::MAX,
                u32::MAX - 1,
                1 << 31,
            ] {
                let r = k::string_to_key(etype, b"password", b"salt", Some(&count.to_be_bytes()));
                if count == 0 || count > k::MAX_S2K_ITERATIONS {
                    assert!(r.is_err(), "count {count} accepted");
                } else {
                    assert!(r.is_ok());
                }
            }
            for n in [0usize, 1, 2, 3, 5, 8, 100] {
                assert!(k::string_to_key(etype, b"p", b"s", Some(&vec![0u8; n])).is_err());
            }
            let _ = k::string_to_key(etype, b"", b"", None);
            let _ = k::string_to_key(
                etype,
                &vec![b'x'; 1 << 16],
                &vec![b'y'; 1 << 16],
                Some(&1u32.to_be_bytes()),
            );
        }
        let _ = k::string_to_key(23, b"", b"", None);
        let _ = k::string_to_key(23, &[0xff, 0xfe, 0x80], b"", None);
        for etype in [-1, 0, 1, 16, 19, 24, i32::MAX, i32::MIN] {
            assert!(k::string_to_key(etype, b"p", b"s", None).is_err());
        }
    })
    .expect("string_to_key");
    println!("[kerberos_s2k_extremes] {took:?}");
}

/// The primitives of `kerberos::crypto` at degenerate sizes (zero, one, block boundaries).
#[test]
fn kerberos_crypto_primitives_at_degenerate_sizes() {
    use rdpkit::kerberos::crypto;
    guard(120, || {
        for out_len in [1usize, 2, 7, 8, 16, 21, 24, 32, 100] {
            for in_len in [1usize, 2, 7, 16, 17, 64] {
                let input: Vec<u8> = (0..in_len).map(|i| i as u8).collect();
                let r = crypto::n_fold(&input, out_len);
                assert_eq!(r.len(), out_len);
            }
        }
        for key_len in 0..=40usize {
            let key = vec![5u8; key_len];
            for data_len in [0usize, 1, 15, 16, 17, 31, 32, 33, 48, 100] {
                let data = vec![9u8; data_len];
                let e = crypto::cts_encrypt(&key, &data);
                let d = crypto::cts_decrypt(&key, &data);
                if let Ok(c) = e {
                    assert_eq!(crypto::cts_decrypt(&key, &c), Ok(data.clone()));
                }
                let _ = d;
            }
            for c_len in [0usize, 1, 5, 8, 12, 40] {
                let _ = crypto::derive_key(&key, &vec![1u8; c_len]);
            }
            let _ = crypto::hmac_sha1_96(&key, b"data");
        }
        for iterations in [0u32, 1, 2, 3] {
            for len in [0usize, 1, 19, 20, 21, 32, 40, 1000] {
                let out = crypto::pbkdf2_hmac_sha1(b"password", b"salt", iterations, len);
                // Zero iterations yield an empty vector, as documented.
                let want = if iterations == 0 { 0 } else { len };
                assert_eq!(out.len(), want, "iterations {iterations}");
            }
        }
        let _ = crypto::pbkdf2_hmac_sha1(b"", b"", 1, 0);
    })
    .expect("crypto primitives");
}

/// Encoders must refuse, not panic or truncate, when a list or count does not fit its field.
#[test]
fn caps_encode_of_forged_counts_and_lengths_errors() {
    let codec = |n: usize| caps::BitmapCodec {
        guid: caps::CodecGuid::from_bytes(&[7; 16]),
        codec_id: 1,
        properties: vec![0xab; n],
    };
    let too_many = CapabilitySet::BitmapCodecs(caps::BitmapCodecs {
        codecs: (0..256).map(|_| codec(1)).collect(),
    });
    assert!(too_many.encode(&mut Vec::new()).is_err(), "256 codecs");
    let wide = CapabilitySet::BitmapCodecs(caps::BitmapCodecs {
        codecs: vec![codec(70_000)],
    });
    assert!(
        wide.encode(&mut Vec::new()).is_err(),
        "70000 octets of properties"
    );
    let two = CapabilitySet::BitmapCodecs(caps::BitmapCodecs {
        codecs: vec![codec(40_000), codec(40_000)],
    });
    assert!(
        two.encode(&mut Vec::new()).is_err(),
        "set over 65535 octets"
    );
    let long = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![0; 65_532],
    };
    assert!(
        long.encode(&mut Vec::new()).is_err(),
        "unknown set of 65536 octets"
    );
    let ok = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![0; 65_531],
    };
    let mut out = Vec::new();
    ok.encode(&mut out).expect("the largest set that fits");
    assert_eq!(out.len(), 65_535);
    // A typed type code carrying the wrong amount of data decodes to an error or a set, not a panic.
    for ty in CAP_TYPES {
        for n in [0usize, 1, 3, 4, 5, 100] {
            let mut buf = ty.to_le_bytes().to_vec();
            buf.extend_from_slice(&u16::try_from(n + 4).expect("small").to_le_bytes());
            buf.extend(std::iter::repeat_n(0xff, n));
            let _ = CapabilitySet::decode(&buf);
            let mut o = Vec::new();
            let _ = CapabilitySet::Unknown {
                cap_type: ty,
                data: vec![0xff; n],
            }
            .encode(&mut o);
        }
    }
    let many: Vec<CapabilitySet> = (0..65_536)
        .map(|_| CapabilitySet::Unknown {
            cap_type: 0x7777,
            data: Vec::new(),
        })
        .collect();
    assert!(caps::encode_list(&many).is_err(), "65536 sets");
    assert!(caps::encode_list(&many[..65_535]).is_ok());
}

/// Orders whose list, count or variable part does not fit: the encoder errors, appends nothing,
/// and leaves its history as it was.
#[test]
fn orders_encode_of_forged_lists_and_counts_errors() {
    use orders::{FastGlyphData as _Unused, PrimaryOrder as P};
    let _ = std::marker::PhantomData::<_Unused>;
    let lists: Vec<(u8, Vec<u8>)> = [0u8, 1, 2, 45, 46, 255]
        .into_iter()
        .flat_map(|count| {
            [0usize, 1, 2, 3, 100, 255, 256, 70_000]
                .into_iter()
                .map(move |n| (count, vec![0x80u8; n]))
        })
        .collect();
    for (count, list) in &lists {
        let (count, list) = (*count, list.clone());
        let variants = [
            P::MultiDstBlt(orders::MultiDstBlt {
                delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::MultiPatBlt(orders::MultiPatBlt {
                delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::MultiOpaqueRect(orders::MultiOpaqueRect {
                delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::MultiScrBlt(orders::MultiScrBlt {
                delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::MultiDrawNineGrid(orders::MultiDrawNineGrid {
                delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::PolygonSc(orders::PolygonSc {
                num_delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::PolygonCb(orders::PolygonCb {
                num_delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
            P::Polyline(orders::Polyline {
                num_delta_entries: count,
                coded_delta_list: list.clone(),
                ..Default::default()
            }),
        ];
        for order in &variants {
            let mut e = orders::OrderEncoder::new();
            let mut out = Vec::new();
            let r = e.encode(None, order, &mut out);
            if r.is_ok() {
                let mut d = OrderDecoder::new();
                let (back, used) = d.decode_order(&out).expect("an encoded order decodes");
                assert_eq!(used, out.len());
                assert_eq!(
                    back,
                    Order::Primary {
                        bounds: None,
                        order: order.clone()
                    }
                );
            } else {
                assert!(out.is_empty(), "a failed encode appended octets");
                assert_eq!(e.last_order_type(), OrderDecoder::new().last_order_type());
            }
        }
    }
    for n in [0usize, 1, 255, 256, 65_535, 65_536, 70_000] {
        let glyph = P::GlyphIndex(orders::GlyphIndex {
            variable_bytes: vec![1; n],
            ..Default::default()
        });
        let fast = P::FastIndex(orders::FastText {
            variable_bytes: vec![1; n],
            ..Default::default()
        });
        let fast_glyph = P::FastGlyph(orders::FastText {
            variable_bytes: vec![1; n],
            ..Default::default()
        });
        for order in [glyph, fast, fast_glyph] {
            let mut e = orders::OrderEncoder::new();
            let mut out = Vec::new();
            if e.encode(None, &order, &mut out).is_ok() {
                let (back, used) = OrderDecoder::new()
                    .decode_order(&out)
                    .expect("an encoded order decodes");
                assert_eq!(used, out.len());
                assert_eq!(
                    back,
                    Order::Primary {
                        bounds: None,
                        order
                    }
                );
            } else {
                assert_eq!(out.len(), 0);
            }
        }
    }
    // Secondary and alternate secondary orders are not encoded.
    let mut e = orders::OrderEncoder::new();
    assert!(
        e.encode_order(&Order::SwitchSurface { bitmap_id: 1 }, &mut Vec::new())
            .is_err()
    );
}

/// `check_geometry` compares every pair of monitors: the cost of a decoded layout grows with the
/// square of its size, and a layout is as large as the message the caller accepted.
#[test]
fn disp_layout_checks_scale_to_the_largest_message() {
    let one = |i: i32| disp::Monitor {
        flags: 0,
        left: i * 200,
        top: 0,
        width: 200,
        height: 200,
        physical_width: 0,
        physical_height: 0,
        orientation: 0,
        desktop_scale_factor: 100,
        device_scale_factor: 100,
    };
    let (took, n) = guard(60, move || {
        let n = 4000;
        let layout = disp::MonitorLayoutPdu {
            monitors: (0..n).map(one).collect(),
        };
        let start = Instant::now();
        layout.check_geometry().expect("a row of monitors");
        let bytes = DispPdu::MonitorLayout(layout).encode().expect("encode");
        let back = DispPdu::decode(&bytes).expect("decode");
        let _ = back.encode();
        (start.elapsed(), n)
    })
    .expect("layout of a few thousand monitors")
    .0;
    println!("[disp_check_geometry] {n} monitors: {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    // Counts and sizes that overflow what a 32-bit length holds are refused.
    let huge = DispPdu::decode(&{
        let mut b = vec![2, 0, 0, 0];
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&[0; 16]);
        b
    });
    assert!(huge.is_err());
}

/// RDP 6.1 level-1 matches that reach outside the history, and a history filled past its size.
#[test]
fn rdp61_forged_back_references_and_history_overflow() {
    use rdpkit::bulk::{L1_COMPRESSED, L1_HISTORY_SIZE, L1_PACKET_AT_FRONT};
    let (cases, took) = guard(120, || {
        let mut cases = 0usize;
        let history = u32::try_from(L1_HISTORY_SIZE).expect("fits");
        for count in [1u16, 2, 3, 300, 65_535] {
            for len in [0u16, 1, 2, 16, 16_382, 16_383, 16_384, 65_535] {
                for out_off in [0u16, 1, 5, 100, 16_383, 65_535] {
                    for hist in [
                        0u32,
                        1,
                        2,
                        1000,
                        history - 1,
                        history,
                        history + 1,
                        u32::MAX,
                        u32::MAX - 1,
                    ] {
                        for literals in [0usize, 3, 100] {
                            let mut data = count.to_le_bytes().to_vec();
                            for _ in 0..count.min(3) {
                                data.extend_from_slice(&len.to_le_bytes());
                                data.extend_from_slice(&out_off.to_le_bytes());
                                data.extend_from_slice(&hist.to_le_bytes());
                            }
                            data.extend(std::iter::repeat_n(0x5a, literals));
                            let mut d = Rdp61Level1Decompressor::new();
                            let mut out = Vec::new();
                            let r =
                                d.decompress(L1_COMPRESSED | L1_PACKET_AT_FRONT, &data, &mut out);
                            if r.is_ok() {
                                assert!(out.len() < 16_383, "block of 16383 octets or more");
                            }
                            assert!(d.history_offset() <= L1_HISTORY_SIZE);
                            cases += 1;
                        }
                    }
                }
            }
        }
        // Without PACKET_AT_FRONT the offset only grows: fill past the history size.
        let mut d = Rdp61Level1Decompressor::new();
        let block = vec![0xa5u8; 16_000];
        let mut errors = 0;
        for _ in 0..200 {
            let mut out = Vec::new();
            if d.decompress(0x02, &block, &mut out).is_err() {
                errors += 1;
            }
            assert!(d.history_offset() <= L1_HISTORY_SIZE);
        }
        assert!(
            errors > 0,
            "the history never overflowed in 3.2 million octets"
        );
        let mut out = Vec::new();
        d.decompress(0x02 | L1_PACKET_AT_FRONT, &block, &mut out)
            .expect("a reset history takes a block");
        cases
    })
    .expect("level-1 forged matches");
    println!("[rdp61_forged] {cases} cases in {took:?}");
}

/// RDP 8.0 matches whose distance and length are forged around the history size, with an empty
/// and a primed history.
#[test]
fn rdp8_forged_back_references_respect_the_history() {
    let (cases, took) = guard(120, rdp8_forged_back_references).expect("forged matches");
    println!("[rdp8_forged] {cases} cases in {took:?}");
}

/// A decompressor that has taken a long run of literals wraps its history without a panic, and a
/// match then reaches back across the wrap.
#[test]
fn rdp8_history_wraps_and_matches_reach_across_it() {
    let ((), took) = guard(120, || {
        let mut d = Rdp8Decompressor::new();
        let chunk: Vec<u8> = (0..65_535usize).map(|i| (i % 253) as u8).collect();
        let mut segment = vec![0x04];
        segment.extend_from_slice(&chunk);
        let mut out = Vec::new();
        // 2,500,000 octets of history: fill it and go over.
        for _ in 0..40 {
            out.clear();
            d.decompress_segment(&segment, &mut out)
                .expect("raw segment");
        }
        assert_eq!(d.history_len(), rdpkit::bulk::HISTORY_SIZE);
        // A match at the largest distance the tokens can express, then a near one.
        for token in 0..MATCH_TOKENS.len() {
            for value in [0u32, 1, 1000, u32::MAX] {
                let mut sink = d.clone();
                let seg = forged_segment(2, token, value, 3, 1);
                let mut out = Vec::new();
                let _ = sink.decompress_segment(&seg, &mut out);
                assert_eq!(sink.history_len(), rdpkit::bulk::HISTORY_SIZE);
            }
        }
    })
    .expect("history wrap");
    println!("[rdp8_wrap] {took:?}");
}

// ----- sweeps over the second wave -----------------------------------------------------------

/// A primed decompressor: its history holds the octets of a valid compressed message, so
/// back-references from forged segments have something to reach.
fn primed_decompressor() -> Rdp8Decompressor {
    let mut d = Rdp8Decompressor::new();
    let seed = unhex(
        "e103002b000000110000000454686520717569636b2062726f776e200e00000004666f78206a756d7073206f7665100000002439080e91f8d8613d1e440643799c02",
    );
    d.decompress(&seed, 1 << 20).expect("valid message");
    assert!(d.history_len() > 20);
    d
}

fn targets_egfx_decompressors() -> Vec<Target> {
    let primed = primed_decompressor();
    vec![
        tg("Pdu::decode_segmented_with (fresh decompressor)", |b| {
            let mut d = Rdp8Decompressor::new();
            ok!(EgfxPdu::decode_segmented_with(b, &mut d))
        }),
        tg(
            "Pdu::decode_segmented_with (primed decompressor)",
            move |b| {
                let mut d = primed.clone();
                ok!(EgfxPdu::decode_segmented_with(b, &mut d))
            },
        ),
        tg("SegmentedData::into_bytes_with (fresh, then again)", |b| {
            let mut d = Rdp8Decompressor::new();
            match SegmentedData::decode(b) {
                Ok(s) => {
                    let first = s.clone().into_bytes_with(&mut d).is_ok();
                    // The same message again against the history the first one left.
                    let second = s.into_bytes_with(&mut d).is_ok();
                    first | second
                }
                Err(_) => false,
            }
        }),
    ]
}

fn egfx_forged_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for (literals, token, value) in [(3usize, 0usize, 1u32), (3, 1, 2), (40, 4, 0), (2, 5, 7)] {
        let seg = forged_segment(literals, token, value, 1, 1);
        let mut single = vec![0xe0];
        single.extend_from_slice(&seg);
        v.push(single);
        let mut multi = vec![0xe1, 0x01, 0x00];
        multi.extend_from_slice(&u32::try_from(literals + 3).expect("small").to_le_bytes());
        multi.extend_from_slice(&u32::try_from(seg.len()).expect("small").to_le_bytes());
        multi.extend_from_slice(&seg);
        v.push(multi);
    }
    v
}

#[test]
fn sweep_security() {
    sweep_budget(
        "security",
        &["security"],
        120,
        30,
        capped(targets_security(), 2048),
    );
}

/// RSA operands of every edge size and value, on a 512-bit key. A modular exponentiation costs
/// milliseconds in debug, so this is a fixed list, not a sweep.
#[test]
fn security_rsa_operands_of_every_edge_size() {
    let mut targets = targets_security_rsa();
    let mut rng = Rng::new(0x55AA);
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![1],
        vec![0xff; 64],
        vec![0xff; 65],
        vec![0; 64],
        vec![0; 72],
    ];
    for len in [1usize, 31, 32, 33, 62, 63, 64, 65, 71, 72, 73, 100] {
        for _ in 0..4 {
            cases.push((0..len).map(|_| rng.byte()).collect());
        }
    }
    let m = unhex(SEC_MODULUS);
    let mut below = m.clone();
    below[0] -= 1;
    cases.extend([m.clone(), below, m[..63].to_vec()]);
    for t in &mut targets {
        for c in &cases {
            let _ = (t.run)(c);
        }
    }
}
module_test!(sweep_disp, "disp", targets_disp);
module_test!(sweep_touch, "touch", targets_touch);
module_test!(sweep_orders, "orders", targets_orders);

#[test]
fn sweep_kerberos() {
    sweep("kerberos", targets_kerberos());
}

#[test]
fn sweep_kerberos_crypto() {
    sweep_budget(
        "kerberos_crypto",
        &["kerberos_crypto"],
        100,
        20,
        capped(targets_kerberos_crypto(), 2048),
    );
}

#[test]
fn sweep_caps_typed() {
    sweep_with("caps_typed", &["caps"], usize::MAX, targets_caps_typed());
}

#[test]
fn sweep_clip_files() {
    sweep_with(
        "clip_files",
        &["clip", "clipnew"],
        usize::MAX,
        targets_clip_files(),
    );
}

#[test]
fn sweep_usb_sized() {
    sweep_with(
        "usb_sized",
        &["usb", "usbnew"],
        usize::MAX,
        targets_usb_sized(),
    );
}

#[test]
fn sweep_fastpath_sequences() {
    sweep_with(
        "fastpath_sequences",
        &["fastpath_seq"],
        usize::MAX,
        targets_fastpath_sequences(),
    );
}

#[test]
fn sweep_egfx_decompressors() {
    sweep_with(
        "egfx_decompressors",
        &["egfx", "bulk", "egfx_forged"],
        usize::MAX,
        targets_egfx_decompressors(),
    );
}

#[test]
fn sweep_parameter_extremes() {
    sweep_with(
        "params",
        &[
            "clearcodec",
            "nscodec",
            "bulk",
            "display",
            "channel",
            "dvc",
            "input",
            "fastpath",
        ],
        96,
        targets_params(),
    );
}

// ---------------------------------------------------------------------------------------------
// The sweep itself must be able to fail
// ---------------------------------------------------------------------------------------------

#[test]
fn harness_detects_panic_slow_and_allocation() {
    install();
    let slot = Arc::new(Mutex::new(Slot {
        label: "harness".to_string(),
        input: Vec::new(),
        start: Instant::now(),
        active: false,
    }));
    let mut f = Findings::default();
    let mut t = tg("bad", |b| {
        assert!(b.len() < 3, "boom");
        if b.len() == 2 {
            // Slower than the threshold at its most scaled, so a loaded machine cannot excuse it.
            std::thread::sleep(SLOW * load::MAX_FACTOR + Duration::from_millis(100));
        }
        if b.len() == 1 {
            let v = std::hint::black_box(vec![1u8; 80 << 20]);
            return std::hint::black_box(v.len()) > 3;
        }
        true
    });
    for input in [&[1u8, 2, 3][..], &[1, 2], &[1]] {
        run_case("harness", &mut t, &slot, &mut f, input, false);
    }
    let kinds: Vec<&str> = f.by_key.keys().map(|(_, k)| k.as_str()).collect();
    assert!(kinds.contains(&"panic"), "{kinds:?}");
    assert!(kinds.contains(&"slow"), "{kinds:?}");
    assert!(kinds.contains(&"allocation"), "{kinds:?}");
}

#[test]
fn the_slow_threshold_scales_with_load_within_bounds() {
    install();
    let allowed = load::allowed(SLOW);
    assert!(
        allowed >= SLOW,
        "never stricter than the documented value: {allowed:?}"
    );
    assert!(allowed <= SLOW * load::MAX_FACTOR, "capped: {allowed:?}");
}

#[test]
fn rng_is_deterministic_and_spread() {
    let mut a = Rng::new(1);
    let mut b = Rng::new(1);
    let xs: Vec<u64> = (0..8).map(|_| a.next()).collect();
    let ys: Vec<u64> = (0..8).map(|_| b.next()).collect();
    assert_eq!(xs, ys);
    assert!(xs.windows(2).all(|w| w[0] != w[1]));
}

/// Regression: `decode_rle_plane` with a zero width and a huge height walked every row.
#[test]
fn rle_plane_zero_width_with_huge_height_returns() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = display::decode_rle_plane(&[], 0, usize::MAX);
        let r2 = display::decode_rle_plane(&[1, 2, 3], usize::MAX, 0);
        let _ = tx.send((r, r2));
    });
    let (r, r2) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("decode_rle_plane did not return");
    assert_eq!(r, Ok((Vec::new(), 0)));
    assert_eq!(r2, Ok((Vec::new(), 0)));
}

/// Regression: with a generous `max_message`, a first chunk announcing 4 GiB reserved 4 GiB.
#[test]
fn channel_reassembler_does_not_reserve_the_announced_length() {
    let mut chunk = Vec::new();
    chunk.extend_from_slice(&u32::MAX.to_le_bytes());
    chunk.extend_from_slice(&rdpkit::channel::CHANNEL_FLAG_FIRST.to_le_bytes());
    chunk.extend_from_slice(&[1, 2, 3, 4]);
    let mut r = ChannelReassembler::new(usize::MAX);
    alloc_counter::reset();
    assert_eq!(r.push(&chunk), Ok(None));
    assert!(alloc_counter::peak() < 1 << 20, "{}", alloc_counter::peak());
    assert!(r.in_progress());
}

/// Regression: the same for a DVC Data First PDU.
#[test]
fn dvc_reassembler_does_not_reserve_the_announced_length() {
    let pdu = DvcPdu::DataFirst {
        channel_id: 1,
        total_length: u32::MAX,
        data: vec![1, 2, 3],
    };
    let mut r = DvcReassembler::new(1, usize::MAX);
    alloc_counter::reset();
    assert_eq!(r.push(&pdu), Ok(None));
    assert!(alloc_counter::peak() < 1 << 20, "{}", alloc_counter::peak());
}

/// The assembled server stream of `tests/session_flow.rs`, copied here (functions and byte
/// constants unchanged) so the sweep does not depend on another test file.
#[allow(
    dead_code,
    unused_imports,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names
)]
mod flow {
    use rdpkit::channel;
    use rdpkit::display::parse_bitmap_update;
    use rdpkit::dvc::{self, CapsRequest, DvcPdu};
    use rdpkit::fastpath::{
        Fragmentation, InputPdu as FastInputPdu, OutputPdu, Security, Update, UpdateCode, fragment,
    };
    use rdpkit::gcc::{
        CS_MCS_MSGCHANNEL, ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse,
        SC_MCS_MSGCHANNEL, ServerBlock, ServerSecurityData, UnknownBlock,
    };
    use rdpkit::info::{
        ClientInfoPdu, InfoPacket, LicenseErrorMessage, LicensePdu, Password, SEC_HEARTBEAT,
        SEC_INFO_PKT, SEC_LICENSE_PKT, SecurityHeader,
    };
    use rdpkit::input::{FastPathEvent, PTRFLAGS_MOVE, PointerEvent};
    use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
    use rdpkit::orders::{Order, PrimaryOrder};
    use rdpkit::redirect::{
        DeactivateAll, EnhancedServerRedirection, HeartbeatPdu, InitiateMultitransportRequest,
        RequestedProtocol, SEC_TRANSPORT_REQ, Secret, SecurityCookie, ServerRedirectionPacket,
        encode_unicode_string,
    };
    use rdpkit::session::{
        Config, Event, McsPdu, Session, State, client_info, default_capabilities,
    };
    use rdpkit::share::{
        ConfirmActive, DataBody, DataPdu, DemandActive, SERVER_CHANNEL_ID, SharePdu,
    };
    use rdpkit::update::{
        ErrorInfo, PDUTYPE2_POINTER, PDUTYPE2_SET_ERROR_INFO, PDUTYPE2_UPDATE, Point,
        PointerUpdate, SaveSessionInfo,
    };
    use rdpkit::x224::{ConnectionRequest, NegReq};

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// MS-RDPBCGR 4.1.3, 416 octets.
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

    /// MS-RDPBCGR 4.1.4, 337 octets.
    fn response_dump() -> Vec<u8> {
        hex("03 00 01 51 02 f0 80 7f 66 82 01 45 0a 01 00 02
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

    /// MS-RDPBCGR 4.1.2, 19 octets.
    const CONNECTION_CONFIRM: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    /// MS-RDPBCGR 4.1.5.
    const ERECT_DOMAIN: [u8; 12] = [
        0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x04, 0x01, 0x00, 0x01, 0x00,
    ];
    /// MS-RDPBCGR 4.1.6.
    const ATTACH_USER: [u8; 8] = [0x03, 0x00, 0x00, 0x08, 0x02, 0xf0, 0x80, 0x28];
    /// MS-RDPBCGR 4.1.7.
    const ATTACH_CONFIRM: [u8; 11] = [
        0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
    ];
    /// MS-RDPBCGR 4.1.8.1.1 (Join Request) and 4.1.8.1.2 (Join Confirm), channel 1007.
    const JOIN_REQ_1007: [u8; 12] = [
        0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x38, 0x00, 0x06, 0x03, 0xef,
    ];
    const JOIN_CONF_1007: [u8; 15] = [
        0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
    ];
    /// MS-RDPBCGR 4.1.8.2.2, channel 1003.
    const JOIN_CONF_1003: [u8; 15] = [
        0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
    ];

    const USER: u16 = 1007;
    const SERVER: u16 = 1002;
    const IO: u16 = 1003;
    const SHARE_ID: u32 = 0x0001_03ea;

    const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";
    /// MS-RDPBCGR 4.3.1, decrypted: Share Control and Share Data Headers (18 octets), then
    /// `infoType` through `cbUserName` (22 octets), 558 zero octets, then the two strings.
    const V2_HEADER: &str = "70 02 17 00 ea 03 ea 03 02 00 00 01 70 02 26 00 00 00";
    const V2_FIXED: &str = "01 00 00 00 01 00 12 00 00 00 02 00 00 00 0c 00 00 00 0e 00 00 00";
    const V2_STRINGS: &str = "4e 00 54 00 44 00 45 00 56 00 00 00 \
                              65 00 6c 00 74 00 6f 00 6e 00 73 00 00 00";
    /// MS-RDPEGDI 4.1.10, the Mem3Blt order alone (22 octets).
    const MEM3BLT: &str = "49 0e 3f 8e 01 00 3c 01 1f 01 40 00 0c 00 b8 ff ff 00 3b 1e ff 7f";
    const PASSWORD: &str = "hunter2-not-a-real-secret";
    /// The MCS message channel the assembled server grants (SC_MCS_MSGCHANNEL, 2.2.1.4.5).
    const MSG: u16 = 1008;
    const DRDYNVC_CHANNEL: u16 = 1004;
    const PLAIN_CHANNEL: u16 = 1005;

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

    /// The 4.1.3 Connect Initial with the first requested channel renamed `drdynvc` and a
    /// `CS_MCS_MSGCHANNEL` block added (2.2.1.3.7: flags, zero).
    fn connect_initial() -> ConnectInitial {
        let ci = ConnectInitial::decode(&initial_dump()).unwrap();
        let mut req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
        for b in &mut req.blocks {
            if let ClientBlock::Network(n) = b {
                n.channels[0].name = *b"drdynvc\0";
            }
        }
        req.blocks.push(ClientBlock::Unknown(UnknownBlock {
            block_type: CS_MCS_MSGCHANNEL,
            data: vec![0; 4],
        }));
        ConnectInitial {
            user_data: req.encode().unwrap(),
            ..ci
        }
    }

    pub fn config() -> Config {
        Config {
            connection_request: x224_request(),
            connect_initial: connect_initial(),
            // Empty: the session answers with `default_capabilities`.
            capabilities: Vec::new(),
            source_descriptor: b"MSTSC\0".to_vec(),
        }
    }

    fn credentials() -> InfoPacket {
        client_info("NTDEV", "eltons", Password::new(PASSWORD))
    }

    fn indication(channel_id: u16, data: &[u8]) -> Vec<u8> {
        McsPdu::SendData {
            indication: true,
            initiator: SERVER,
            channel_id,
            data_priority: 1,
            segmentation: 3,
            user_data: data.to_vec(),
        }
        .to_packet()
        .unwrap()
    }

    fn request_on(channel_id: u16, data: &[u8]) -> Vec<u8> {
        McsPdu::SendData {
            indication: false,
            initiator: USER,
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
            initiator: USER,
            requested: channel,
            channel_id: Some(channel),
        }
        .to_packet()
        .unwrap()
    }

    pub fn connect_response() -> Vec<u8> {
        connect_response_echoing(None)
    }

    /// The same response with the SC_CORE `clientRequestedProtocols` echo set (2.2.1.4.2), for a
    /// request that asked for more than PROTOCOL_RDP.
    pub fn connect_response_echoing(echo: Option<u32>) -> Vec<u8> {
        connect_response_with(echo, None)
    }

    /// The Connect Initial with `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` set in the early capability
    /// flags (every optional field before them filled in, as 2.2.1.3.2 requires).
    pub fn connect_initial_skip() -> ConnectInitial {
        let ci = connect_initial();
        let mut req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                let o = &mut c.optional;
                o.post_beta2_color_depth.get_or_insert(0xca01);
                o.client_product_id.get_or_insert(1);
                o.serial_number.get_or_insert(0);
                o.high_color_depth.get_or_insert(24);
                o.supported_color_depths.get_or_insert(0xf);
                *o.early_capability_flags.get_or_insert(0) |= 0x0800;
            }
        }
        ConnectInitial {
            user_data: req.encode().unwrap(),
            ..ci
        }
    }

    /// A session whose Connect Initial offers the skip of the channel joins.
    pub fn new_skip_session() -> Session {
        let mut config = config();
        config.connect_initial = connect_initial_skip();
        let mut s = Session::new(config).unwrap();
        s.set_client_info(credentials()).unwrap();
        s
    }

    /// The server stream in which the Connect Response agrees to skip the channel joins
    /// (`RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED`): no Channel Join Confirm follows the Attach User
    /// Confirm.
    pub fn skip_server_packets() -> Vec<Vec<u8>> {
        let base = server_packets();
        let mut v = vec![
            base[0].clone(),
            connect_response_with(Some(0), Some(0x0000_0008)),
            base[2].clone(),
        ];
        v.extend(base[9..].iter().cloned());
        v
    }

    /// An Initiate Multitransport Request on the message channel.
    pub fn multitransport_request_packet(request_id: u32) -> Vec<u8> {
        let req = InitiateMultitransportRequest {
            request_id,
            requested_protocol: RequestedProtocol::UdpFecReliable,
            security_cookie: SecurityCookie([0x5c; 16]),
        };
        indication(MSG, &security_pdu(SEC_TRANSPORT_REQ, &req.encode()))
    }

    fn connect_response_with(echo: Option<u32>, early: Option<u32>) -> Vec<u8> {
        let rsp = ConnectResponse::decode(&response_dump()).unwrap();
        let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
        for b in &mut gcc.blocks {
            if let ServerBlock::Core(c) = b {
                if let Some(echo) = echo {
                    c.client_requested_protocols = Some(echo);
                }
                if let Some(early) = early {
                    c.early_capability_flags = Some(early);
                }
            }
            if let ServerBlock::Security(_) = b {
                *b = ServerBlock::Security(ServerSecurityData {
                    encryption_method: 0,
                    encryption_level: 0,
                    server_random: Vec::new(),
                    server_certificate: Vec::new(),
                });
            }
        }
        gcc.blocks.push(ServerBlock::Unknown(UnknownBlock {
            block_type: SC_MCS_MSGCHANNEL,
            data: MSG.to_le_bytes().to_vec(),
        }));
        ConnectResponse {
            user_data: gcc.encode().unwrap(),
            ..rsp
        }
        .encode()
        .unwrap()
    }

    fn data_pdu(pdu_type2: u8, body: Vec<u8>) -> Vec<u8> {
        DataPdu {
            pdu_source: SERVER_CHANNEL_ID,
            share_id: SHARE_ID,
            pad1: 0,
            stream_id: 1,
            uncompressed_length: None,
            body: DataBody::Other {
                pdu_type2,
                data: body,
            },
        }
        .encode()
        .unwrap()
    }

    fn security_pdu(flags: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        SecurityHeader::basic(flags).encode_into(&mut v);
        v.extend_from_slice(body);
        v
    }

    fn fast_path(updates: &[(UpdateCode, Fragmentation, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (code, fragmentation, data) in updates {
            Update {
                code: *code,
                fragmentation: *fragmentation,
                compression_flags: None,
                data,
            }
            .encode_into(&mut buf)
            .unwrap();
        }
        OutputPdu {
            security: Security::default(),
            updates: buf,
        }
        .encode()
        .unwrap()
    }

    fn slow_orders_update() -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0, 1, 0, 0, 0];
        body.extend(hex(MEM3BLT));
        body
    }

    fn fast_orders_update() -> Vec<u8> {
        let mut body = vec![1, 0];
        body.extend(hex(MEM3BLT));
        body
    }

    fn redirection() -> Vec<u8> {
        EnhancedServerRedirection {
            pdu_source: SERVER_CHANNEL_ID,
            pad2: [0, 0],
            packet: ServerRedirectionPacket {
                session_id: 5,
                target_net_address: Some(encode_unicode_string("10.0.0.2")),
                password: Some(Secret::new(PASSWORD.as_bytes().to_vec())),
                ..ServerRedirectionPacket::default()
            },
            pad1: None,
        }
        .encode()
        .unwrap()
    }

    fn dvc_wire(pdu: &DvcPdu) -> Vec<Vec<u8>> {
        channel::encode_chunks(&pdu.encode().unwrap(), 1600).unwrap()
    }

    /// A Bitmap Update with one 2x1, 16-bit rectangle (derived).
    fn bitmap_update() -> Vec<u8> {
        let mut b = Vec::new();
        for w in [1u16, 1, 0, 0, 1, 0, 2, 1, 16, 0x0400, 4] {
            b.extend(w.to_le_bytes());
        }
        b.extend([0xAA, 0xBB, 0xCC, 0xDD]);
        b
    }

    /// The assembled server stream, one element per packet (not captured from a server).
    pub fn server_packets() -> Vec<Vec<u8>> {
        let io = IO;
        let mut v = vec![
            CONNECTION_CONFIRM.to_vec(),
            connect_response(),
            ATTACH_CONFIRM.to_vec(),
            JOIN_CONF_1007.to_vec(),
            JOIN_CONF_1003.to_vec(),
        ];
        // The message channel is joined after the I/O channel and before the static channels.
        v.extend([MSG, 1004, 1005, 1006].map(join_confirm));
        // Licensing: a License Request-like message the caller must handle, then the 4.1.11 alert.
        let request = LicensePdu {
            msg_type: 0x01,
            flags: 3,
            body: vec![1, 2, 3, 4],
        };
        v.push(indication(
            io,
            &security_pdu(SEC_LICENSE_PKT, &request.encode().unwrap()),
        ));
        v.push(indication(
            io,
            &security_pdu(SEC_LICENSE_PKT, &hex(LICENSE_DECRYPTED)),
        ));
        // First activation.
        let finalization = [
            SERVER_SYNC,
            SERVER_COOPERATE,
            SERVER_GRANTED,
            SERVER_FONTMAP,
        ];
        v.push(indication(io, &hex(DEMAND_ACTIVE)));
        v.extend(finalization.map(|s| indication(io, &hex(s))));
        // Slow path after Active.
        let mut v2 = hex(V2_HEADER);
        v2.extend(hex(V2_FIXED));
        v2.extend(vec![0; 558]);
        v2.extend(hex(V2_STRINGS));
        v.push(indication(io, &v2));
        v.push(indication(
            io,
            &data_pdu(PDUTYPE2_SET_ERROR_INFO, ErrorInfo(0x10CB).encode()),
        ));
        v.push(indication(
            io,
            &data_pdu(
                PDUTYPE2_POINTER,
                PointerUpdate::Position(Point {
                    x: 0x0102,
                    y: 0x0304,
                })
                .encode()
                .unwrap(),
            ),
        ));
        v.push(indication(
            io,
            &data_pdu(PDUTYPE2_UPDATE, slow_orders_update()),
        ));
        v.push(indication(io, &data_pdu(PDUTYPE2_UPDATE, bitmap_update())));
        v.push(indication(
            MSG,
            &security_pdu(
                SEC_HEARTBEAT,
                &HeartbeatPdu {
                    period: 5,
                    count1: 3,
                    count2: 2,
                }
                .encode(),
            ),
        ));
        v.push(indication(io, &redirection()));
        // Fast path: orders in three fragments, a pointer, a bitmap, in one PDU and in separate ones.
        let orders = fast_orders_update();
        let pieces = fragment(&orders, 9).unwrap();
        assert_eq!(pieces.len(), 3);
        v.push(fast_path(&[(UpdateCode::Orders, pieces[0].0, pieces[0].1)]));
        v.push(fast_path(&[
            (UpdateCode::Orders, pieces[1].0, pieces[1].1),
            (UpdateCode::Orders, pieces[2].0, pieces[2].1),
        ]));
        v.push(fast_path(&[
            (
                UpdateCode::PointerPosition,
                Fragmentation::Single,
                &[0x02, 0x01, 0x04, 0x03],
            ),
            (UpdateCode::Bitmap, Fragmentation::Single, &bitmap_update()),
        ]));
        // Static channel traffic: a plain channel (chunked) and the dynamic channel transport.
        let plain = channel::encode_chunks(b"hello, channel", 6).unwrap();
        assert!(plain.len() > 1);
        v.extend(plain.iter().map(|c| indication(PLAIN_CHANNEL, c)));
        let caps = DvcPdu::CapsRequest(CapsRequest::V2([0x3333, 0x1111, 0x0a3d, 0x04a7]));
        let create = DvcPdu::CreateRequest {
            channel_id: 3,
            priority: 0,
            name: b"testdvc".to_vec(),
        };
        for pdu in [caps, create] {
            v.extend(
                dvc_wire(&pdu)
                    .iter()
                    .map(|c| indication(DRDYNVC_CHANNEL, c)),
            );
        }
        for pdu in dvc::fragment(3, &[0x71; 40], 16).unwrap() {
            v.extend(
                dvc_wire(&pdu)
                    .iter()
                    .map(|c| indication(DRDYNVC_CHANNEL, c)),
            );
        }
        v.extend(
            dvc_wire(&DvcPdu::Close { channel_id: 3 })
                .iter()
                .map(|c| indication(DRDYNVC_CHANNEL, c)),
        );
        // Deactivation-Reactivation.
        v.push(indication(
            io,
            &DeactivateAll::new(SERVER_CHANNEL_ID, SHARE_ID)
                .encode()
                .unwrap(),
        ));
        v.push(indication(io, &hex(DEMAND_ACTIVE)));
        v.extend(finalization.map(|s| indication(io, &hex(s))));
        v
    }

    use rdpkit::Error;
    use rdpkit::info::{HeaderForm, Mac, SecurityExchange};
    use rdpkit::input::decode_fast_path_events;
    use rdpkit::security::{
        EncryptionMethod, EncryptionPolicy, RSA_MAGIC, Role, RsaPrivateKey, SecurityContext,
        certificate_signing_block, terminal_services_signing_key,
    };

    const SEC_EXCHANGE_PKT: u16 = 0x0001;
    const SEC_ENCRYPT: u16 = 0x0008;
    const SEC_SECURE_CHECKSUM: u16 = 0x0800;
    const SEC_LICENSE_ENCRYPT: u16 = 0x0200;

    const KEY_MODULUS: &str = "
    37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
    50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
    /// MS-RDPBCGR 4.8: the private exponent of that key pair.
    const KEY_D: &str = "
    c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
    5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";
    /// MS-RDPBCGR 5.3.3.1.1: the Terminal Services private exponent.
    const TS_PRIVATE_EXPONENT: &str = "
    87 a7 19 32 da 11 87 55 58 00 16 16 25 65 68 f8 24 3e e6 fa e9 67 49 94 cf 92 cc 33 99 e8 08 60
    17 9a 12 9f 24 dd b1 24 99 c7 3a b8 0a 7b 0d dd 35 07 79 17 0b 51 9b b3 c7 10 01 13 e7 3f f3 5f";

    fn client_random() -> [u8; 32] {
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(7).wrapping_add(0xA1))
    }

    fn server_random() -> [u8; 32] {
        core::array::from_fn(|i| u8::try_from(i).unwrap() ^ 0x5C)
    }

    /// A proprietary certificate (2.2.1.4.3.1.1.1) over the 4.8 public key, signed as 5.3.3.1.2 says.
    /// `flip` damages one bit of the modulus after signing.
    fn certificate(flip: bool) -> Vec<u8> {
        let mut c = Vec::new();
        for v in [1u32, 1, 1] {
            c.extend(v.to_le_bytes());
        }
        c.extend(6u16.to_le_bytes());
        c.extend(0x5cu16.to_le_bytes());
        for v in [RSA_MAGIC, 72, 512, 63, 0x0001_0001] {
            c.extend(v.to_le_bytes());
        }
        c.extend(hex(KEY_MODULUS));
        c.extend([0u8; 8]);
        let signed = c.clone();
        let ts = terminal_services_signing_key();
        let key = RsaPrivateKey::new(ts.modulus(), &hex(TS_PRIVATE_EXPONENT)).unwrap();
        let sig = key.private_op(&certificate_signing_block(&signed)).unwrap();
        c.extend(8u16.to_le_bytes());
        c.extend(72u16.to_le_bytes());
        c.extend(sig);
        c.extend([0u8; 8]);
        if flip {
            c[40] ^= 1;
        }
        c
    }

    /// The 4.1.4 Connect Response with the security block replaced and the message channel granted.
    fn std_response(method: u32, level: u32, cert: &[u8], echo: Option<u32>) -> Vec<u8> {
        let rsp = ConnectResponse::decode(&response_dump()).unwrap();
        let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
        for b in &mut gcc.blocks {
            match b {
                ServerBlock::Security(_) => {
                    *b = ServerBlock::Security(ServerSecurityData {
                        encryption_method: method,
                        encryption_level: level,
                        server_random: server_random().to_vec(),
                        server_certificate: cert.to_vec(),
                    });
                }
                ServerBlock::Core(c) => {
                    if let Some(e) = echo {
                        c.client_requested_protocols = Some(e);
                    }
                }
                _ => {}
            }
        }
        gcc.blocks.push(ServerBlock::Unknown(UnknownBlock {
            block_type: SC_MCS_MSGCHANNEL,
            data: MSG.to_le_bytes().to_vec(),
        }));
        ConnectResponse {
            user_data: gcc.encode().unwrap(),
            ..rsp
        }
        .encode()
        .unwrap()
    }

    /// What the test server recorded from the client.
    #[derive(Debug)]
    enum Got {
        Exchange {
            license_encrypt: bool,
        },
        Info(Box<InfoPacket>),
        Share(Box<SharePdu>),
        Channel(u16, Vec<u8>),
        FastInput {
            secure: bool,
            events: Vec<FastPathEvent>,
        },
    }

    /// The peer: answers the client's packets with what a server would send, using this crate's own
    /// security primitives.
    struct Srv {
        method: u32,
        level: u32,
        cert: Vec<u8>,
        private: RsaPrivateKey,
        ctx: Option<SecurityContext>,
        encrypted_license: bool,
        salted: bool,
        got: Vec<Got>,
        errors: Vec<Error>,
    }

    impl Srv {
        fn new(method: u32, level: u32) -> Self {
            Self {
                method,
                level,
                cert: certificate(false),
                private: RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
                ctx: None,
                encrypted_license: false,
                salted: false,
                got: Vec::new(),
                errors: Vec::new(),
            }
        }

        /// The user data behind the security header the level calls for: Low is a Basic header with
        /// nothing encrypted (2.2.1.13.1), Client Compatible and above is encrypted (5.3.6).
        fn wrap(&mut self, flags: u16, payload: &[u8]) -> Vec<u8> {
            if self.level == 1 {
                security_pdu(flags, payload)
            } else {
                self.ctx.as_mut().unwrap().protect(flags, payload).unwrap()
            }
        }

        fn io(&mut self, payload: &[u8]) -> Vec<u8> {
            let d = self.wrap(0, payload);
            indication(IO, &d)
        }

        fn on_client(&mut self, p: &[u8]) -> Vec<Vec<u8>> {
            if p[0].trailing_zeros() >= 2 {
                self.on_fast_input(p);
                return Vec::new();
            }
            if p[5] == 0xE0 {
                return vec![CONNECTION_CONFIRM.to_vec()];
            }
            if p[7] == 0x7f {
                return vec![std_response(self.method, self.level, &self.cert, None)];
            }
            match McsPdu::decode(&p[7..]).unwrap() {
                McsPdu::ErectDomainRequest { .. } => Vec::new(),
                McsPdu::AttachUserRequest => vec![ATTACH_CONFIRM.to_vec()],
                McsPdu::ChannelJoinRequest { channel_id, .. } => vec![join_confirm(channel_id)],
                McsPdu::SendData {
                    channel_id,
                    user_data,
                    ..
                } => self.on_send_data(channel_id, &user_data),
                other => panic!("{other:?}"),
            }
        }

        fn on_send_data(&mut self, channel: u16, d: &[u8]) -> Vec<Vec<u8>> {
            let flags = u16::from_le_bytes([d[0], d[1]]);
            if channel == IO && flags & SEC_EXCHANGE_PKT != 0 {
                let ex = SecurityExchange::decode(d).unwrap();
                let cr = self
                    .private
                    .decrypt_client_random(&ex.encrypted_client_random)
                    .unwrap();
                let method = EncryptionMethod::from_u32(self.method).unwrap();
                let mut ctx =
                    SecurityContext::new(Role::Server, method, &cr, &server_random()).unwrap();
                ctx.set_salted_mac(self.salted);
                self.ctx = Some(ctx);
                self.got.push(Got::Exchange {
                    license_encrypt: ex.license_encrypt,
                });
                return Vec::new();
            }
            // Every client PDU after the exchange must be encrypted (5.3.6).
            let ctx = self.ctx.as_mut().expect("keys exist after the exchange");
            let (header, payload) = match ctx.unprotect_expecting(d, EncryptionPolicy::Required) {
                Ok(x) => x,
                Err(e) => {
                    self.errors.push(e);
                    return Vec::new();
                }
            };
            if channel != IO {
                self.got.push(Got::Channel(channel, payload));
                return Vec::new();
            }
            if header.flags & SEC_INFO_PKT != 0 {
                self.got
                    .push(Got::Info(Box::new(InfoPacket::decode(&payload).unwrap())));
                return self.licensing_and_demand_active();
            }
            let pdu = SharePdu::decode(&payload).unwrap();
            let font_list =
                matches!(&pdu, SharePdu::Data(d) if matches!(d.body, DataBody::FontList(_)));
            self.got.push(Got::Share(Box::new(pdu)));
            if font_list {
                [
                    SERVER_SYNC,
                    SERVER_COOPERATE,
                    SERVER_GRANTED,
                    SERVER_FONTMAP,
                ]
                .iter()
                .map(|s| self.io(&hex(s)))
                .collect()
            } else {
                Vec::new()
            }
        }

        fn licensing_and_demand_active(&mut self) -> Vec<Vec<u8>> {
            let flags = SEC_LICENSE_PKT | SEC_LICENSE_ENCRYPT;
            let lic = hex(LICENSE_DECRYPTED);
            let data = if self.encrypted_license {
                self.ctx.as_mut().unwrap().protect(flags, &lic).unwrap()
            } else {
                security_pdu(flags, &lic)
            };
            vec![indication(IO, &data), self.io(&hex(DEMAND_ACTIVE))]
        }

        fn on_fast_input(&mut self, p: &[u8]) {
            let (pdu, _) = FastInputPdu::decode(p, false).unwrap();
            let sig = pdu
                .security
                .signature
                .expect("fast-path input must be encrypted");
            let mut flags = SEC_ENCRYPT;
            if pdu.security.secure_checksum {
                flags |= SEC_SECURE_CHECKSUM;
            }
            let mut wire = Vec::new();
            SecurityHeader {
                flags,
                flags_hi: 0,
                mac: Mac::NonFips(sig),
            }
            .encode_into(&mut wire);
            wire.extend_from_slice(&pdu.events);
            let ctx = self.ctx.as_mut().unwrap();
            match ctx.unprotect_expecting(&wire, EncryptionPolicy::Required) {
                Ok((_, plain)) => self.got.push(Got::FastInput {
                    secure: pdu.security.secure_checksum,
                    events: decode_fast_path_events(&plain, usize::from(pdu.num_events)).unwrap(),
                }),
                Err(e) => self.errors.push(e),
            }
        }

        /// A fast-path output PDU carrying one pointer position update, encrypted when asked.
        fn fast_pointer(&mut self, encrypt: bool) -> Vec<u8> {
            let mut updates = Vec::new();
            Update {
                code: UpdateCode::PointerPosition,
                fragmentation: Fragmentation::Single,
                compression_flags: None,
                data: &[0x02, 0x01, 0x04, 0x03],
            }
            .encode_into(&mut updates)
            .unwrap();
            if !encrypt {
                return OutputPdu {
                    security: Security::default(),
                    updates,
                }
                .encode()
                .unwrap();
            }
            let wire = self.ctx.as_mut().unwrap().protect(0, &updates).unwrap();
            let (h, cipher) = SecurityHeader::decode(&wire, HeaderForm::NonFips).unwrap();
            let Mac::NonFips(signature) = h.mac else {
                panic!()
            };
            OutputPdu {
                security: Security {
                    secure_checksum: h.flags & SEC_SECURE_CHECKSUM != 0,
                    fips: None,
                    signature: Some(signature),
                },
                updates: cipher.to_vec(),
            }
            .encode()
            .unwrap()
        }

        /// The FIPS form of `fast_pointer(true)`: `fipsInformation` and the 8-octet signature
        /// of the FIPS security header in the fast-path header, the padded ciphertext as updates.
        fn fast_pointer_fips(&mut self) -> Vec<u8> {
            let mut updates = Vec::new();
            Update {
                code: UpdateCode::PointerPosition,
                fragmentation: Fragmentation::Single,
                compression_flags: None,
                data: &[0x02, 0x01, 0x04, 0x03],
            }
            .encode_into(&mut updates)
            .unwrap();
            let wire = self.ctx.as_mut().unwrap().protect(0, &updates).unwrap();
            let (h, cipher) = SecurityHeader::decode(&wire, HeaderForm::Fips).unwrap();
            let Mac::Fips {
                version,
                pad_len,
                data_signature,
            } = h.mac
            else {
                panic!()
            };
            OutputPdu {
                security: Security {
                    secure_checksum: false,
                    fips: Some(rdpkit::fastpath::FipsInfo { version, pad_len }),
                    signature: Some(data_signature),
                },
                updates: cipher.to_vec(),
            }
            .encode()
            .unwrap()
        }

        fn pointer_slow(&mut self) -> Vec<u8> {
            let body = PointerUpdate::Position(Point {
                x: 0x0102,
                y: 0x0304,
            })
            .encode()
            .unwrap();
            self.io(&data_pdu(PDUTYPE2_POINTER, body))
        }
    }

    impl Got {
        fn channel_message(&self) -> Option<(u16, Vec<u8>)> {
            match self {
                Got::Channel(c, d) => Some((*c, d.clone())),
                _ => None,
            }
        }
    }

    /// The session and its test server, joined by a byte pipe whose cuts the test chooses.
    struct Harness {
        s: Session,
        srv: Srv,
        events: Vec<Event>,
        sent: Vec<Vec<u8>>,
        cuts: Vec<usize>,
        round: usize,
        recorded: Vec<Vec<u8>>,
    }

    impl Harness {
        fn new(method: u32, level: u32, cuts: &[usize]) -> Self {
            Self::with_config(config(), method, level, cuts)
        }

        fn with_config(cfg: Config, method: u32, level: u32, cuts: &[usize]) -> Self {
            let mut s = Session::new(cfg).unwrap();
            s.set_client_info(credentials()).unwrap();
            Self {
                s,
                srv: Srv::new(method, level),
                events: Vec::new(),
                sent: Vec::new(),
                cuts: cuts.to_vec(),
                round: 0,
                recorded: Vec::new(),
            }
        }

        fn feed_cut(&mut self, bytes: &[u8]) -> Result<(), Error> {
            let mut pos = 0;
            while pos < bytes.len() {
                let n = self.cuts[self.round % self.cuts.len()].min(bytes.len() - pos);
                self.round += 1;
                self.s.feed(&bytes[pos..pos + n])?;
                pos += n;
            }
            Ok(())
        }

        /// Exchange packets until neither side has anything more to say. The caller's random is
        /// supplied when the session asks for it.
        fn pump(&mut self) -> Result<(), Error> {
            let mut pending: Vec<Vec<u8>> = Vec::new();
            loop {
                while let Some(p) = self.s.poll_transmit() {
                    let replies = self.srv.on_client(&p);
                    self.recorded.extend(replies.iter().cloned());
                    pending.extend(replies);
                    self.sent.push(p);
                }
                let mut need = false;
                while let Some(e) = self.s.poll_event() {
                    need |= e == Event::ClientRandomRequired;
                    self.events.push(e);
                }
                if need {
                    self.s.provide_client_random(client_random())?;
                    continue;
                }
                if pending.is_empty() {
                    return Ok(());
                }
                let bytes: Vec<u8> = pending.drain(..).flatten().collect();
                self.feed_cut(&bytes)?;
            }
        }

        /// Hand the session packets the test built and run the exchange on.
        fn deliver(&mut self, packets: &[Vec<u8>]) -> Result<(), Error> {
            let bytes: Vec<u8> = packets.concat();
            self.feed_cut(&bytes)?;
            self.pump()
        }

        fn active(method: u32, level: u32, cuts: &[usize]) -> Self {
            let mut h = Self::new(method, level, cuts);
            h.pump().unwrap();
            assert_eq!(h.s.state(), State::Active);
            h
        }

        fn take_events(&mut self) -> Vec<Event> {
            std::mem::take(&mut self.events)
        }
    }

    /// The server stream of a Standard RDP Security session: the test server above answers the
    /// client's packets, every packet it sends is recorded in order, then an encrypted slow-path
    /// and an encrypted fast-path pointer update follow. Returns the packets and whether the
    /// session reached `Active` with encryption established.
    pub fn std_server_packets() -> (Vec<Vec<u8>>, bool) {
        let mut h = Harness::new(2, 2, &[usize::MAX]);
        h.pump().unwrap();
        let ok = h.s.state() == State::Active && h.s.is_encrypted() && h.srv.errors.is_empty();
        let mut packets = std::mem::take(&mut h.recorded);
        packets.push(h.srv.pointer_slow());
        packets.push(h.srv.fast_pointer(true));
        (packets, ok)
    }

    /// The server stream of a FIPS session (MS-RDPBCGR 5.3.6.2): as `std_server_packets`, with
    /// Triple DES and the FIPS security header, ending with an encrypted slow-path and an
    /// encrypted fast-path pointer update.
    pub fn fips_server_packets() -> (Vec<Vec<u8>>, bool) {
        let mut h = Harness::new(0x10, 4, &[usize::MAX]);
        h.pump().unwrap();
        let ok = h.s.state() == State::Active && h.s.is_encrypted() && h.srv.errors.is_empty();
        let mut packets = std::mem::take(&mut h.recorded);
        packets.push(h.srv.pointer_slow());
        packets.push(h.srv.fast_pointer_fips());
        (packets, ok)
    }

    /// A session and its test server for a method and level the caller picks.
    pub struct Probe {
        h: Harness,
    }

    impl Probe {
        pub fn pump(&mut self) -> Result<(), Error> {
            self.h.pump()
        }

        pub fn active(&self) -> bool {
            self.h.s.state() == State::Active
        }
    }

    pub fn fips_harness(method: u32, level: u32) -> Probe {
        Probe {
            h: Harness::new(method, level, &[usize::MAX]),
        }
    }

    /// A new session with the client random supplied up front, as the recorded stream needs.
    pub fn new_std_session() -> Session {
        let mut s = Session::new(config()).unwrap();
        s.set_client_info(credentials()).unwrap();
        s.provide_client_random(client_random()).unwrap();
        s
    }

    pub fn drain(s: &mut Session) -> (Vec<Event>, Vec<Vec<u8>>) {
        let mut events = Vec::new();
        while let Some(e) = s.poll_event() {
            events.push(e);
        }
        let mut out = Vec::new();
        while let Some(p) = s.poll_transmit() {
            out.push(p);
        }
        (events, out)
    }

    pub fn new_session() -> Session {
        let mut s = Session::new(config()).unwrap();
        s.set_client_info(credentials()).unwrap();
        s
    }
}

/// The error a session reports does not depend on how its input was split. A Connection Confirm
/// whose selected protocol is 0x80, followed directly by the next packet, used to fail with
/// "octets after the Connection Confirm" when fed whole and with "octets before the security
/// upgrade is done" when fed one octet at a time. Octets after a Connection Confirm that selected
/// TLS or `CredSSP`, before `security_upgrade_done`, are one situation with one error.
#[test]
fn session_error_does_not_depend_on_how_the_stream_is_split() {
    let packets = flow::server_packets();
    let mut confirm = packets[0].clone();
    confirm[15] = 0x80;
    let stream = [confirm, packets[1].clone()].concat();
    let whole = drive(&stream, usize::MAX);
    assert_eq!(
        whole.err,
        Some(rdpkit::Error::Invalid(
            "octets before the security upgrade is done"
        ))
    );
    for step in [1usize, 2, 5, 19, 20, 1000] {
        let split = drive(&stream, step);
        assert_eq!(whole.err, split.err, "step {step}");
        assert_eq!(whole, split, "step {step}");
    }
}

// ---------------------------------------------------------------------------------------------
// Third wave: rfx decode, bulk (MPPC, RDP 6.0, RDP 6.1), touch contact tracking, typed licensing,
// the general PER reader, the Kerberos additions, CredSSP over Kerberos, encrypted fast-path input,
// RSA blobs and certificates, and the session calls added since the first two waves.
// ---------------------------------------------------------------------------------------------

use rdpkit::bulk::{
    L1_COMPRESSED, L1_INNER_COMPRESSION, L1_NO_COMPRESSION, L1_PACKET_AT_FRONT, MppcDecompressor,
    MppcKind, PACKET_AT_FRONT, PACKET_COMPR_TYPE_RDP6, PACKET_COMPRESSED, PACKET_FLUSHED,
    RDP6_HISTORY_SIZE, Rdp6BitOrder, Rdp6Decompressor,
};

// ----- rfx: decode_tile, decode_tileset, RLGR and the inverse DWT ------------------------------

/// An RLGR1 stream written by mirroring the decoder's state (3.1.8.1.7.3.1): the first coefficient
/// in run-length mode, which leaves `k` at zero, then Golomb-Rice mode for the rest. `pick(i)` gives
/// the `2 * magnitude - sign` code of coefficient `i` (at least 1, so `k` stays 0). A prefix of
/// 32 ones is the longest the decoder takes, so with the shift `kr` reaching 10 the largest
/// coefficient this can ask for is 16 896.
fn rlgr1_stream(n: usize, pick: &mut dyn FnMut(usize) -> u32) -> Vec<u8> {
    fn update(param: &mut i32, delta: i32) -> i32 {
        *param = (*param + delta).clamp(0, 80);
        *param >> 3
    }
    let mut bits: Vec<bool> = Vec::new();
    let (mut kr, mut krp) = (1i32, 8i32);
    let mut gr = |bits: &mut Vec<bool>, m: u32| {
        let width = kr as u32;
        let vk = (m >> width).min(32);
        bits.extend(std::iter::repeat_n(true, vk as usize));
        bits.push(false);
        for i in (0..width).rev() {
            bits.push((m >> i) & 1 == 1);
        }
        if vk == 0 {
            kr = update(&mut krp, -2);
        } else if vk != 1 {
            kr = update(&mut krp, vk as i32);
        }
    };
    // Coefficient 0: leave the zero-run loop, a run of zero (k = 1 is one bit), the sign, `mag - 1`.
    let m0 = pick(0).max(2);
    bits.extend([true, false, m0 & 1 == 1]);
    gr(&mut bits, (m0 + 1) / 2 - 1);
    for i in 1..n {
        gr(&mut bits, pick(i).max(1));
    }
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

fn rfx_quant(factor: u8) -> rfx::Quant {
    rfx::Quant {
        ll3: factor,
        lh3: factor,
        hl3: factor,
        hh3: factor,
        lh2: factor,
        hl2: factor,
        hh2: factor,
        lh1: factor,
        hl1: factor,
        hh1: factor,
    }
}

/// A tileset of `quants` and one tile over `data` split in three.
fn rfx_forged_tileset(b: &[u8]) -> (rfx::TileSet<'static>, Vec<u8>) {
    let hdr = fit(b, 12);
    let n = 1 + usize::from(hdr[0] % 3);
    let quants: Vec<rfx::Quant> = (0..n).map(|i| rfx_quant(6 + hdr[1 + i] % 10)).collect();
    let data = b.get(12..).unwrap_or(&[]).to_vec();
    let ts = rfx::TileSet {
        last: hdr[11] & 2 != 0,
        entropy: if hdr[11] & 1 == 0 {
            Rlgr::Rlgr1
        } else {
            Rlgr::Rlgr3
        },
        quants,
        tiles_data_size: 0,
        tiles: Vec::new(),
    };
    (ts, [&hdr[4..11], &data[..]].concat())
}

fn targets_rfx_decode() -> Vec<Target> {
    vec![
        tg("parse_messages + decode_tileset + forged tiles", |b| {
            let Ok(msgs) = rfx::parse_messages(b) else {
                return false;
            };
            for m in &msgs {
                if let rfx::Message::TileSet(ts) = m {
                    let _ = rfx::decode_tileset(ts);
                    for t in &ts.tiles {
                        let _ = rfx::decode_tile(ts, t);
                        for (qy, qcb, qcr) in [(0u8, 0u8, 0u8), (1, 2, 3), (255, 0, 0), (0, 255, 0)]
                        {
                            let mut f = t.clone();
                            f.quant_idx_y = qy;
                            f.quant_idx_cb = qcb;
                            f.quant_idx_cr = qcr;
                            f.x_idx = u16::MAX;
                            f.y_idx = u16::MAX;
                            let _ = rfx::decode_tile(ts, &f);
                        }
                    }
                }
            }
            true
        }),
        tg("decode_tile / decode_tileset (forged tileset)", |b| {
            let (mut ts, rest) = rfx_forged_tileset(b);
            let hdr = &rest[..7];
            let data = &rest[7..];
            let third = data.len() / 3;
            let tile = rfx::Tile {
                quant_idx_y: hdr[0] % 4,
                quant_idx_cb: hdr[1] % 4,
                quant_idx_cr: hdr[2] % 4,
                x_idx: u16::from_le_bytes([hdr[3], hdr[4]]),
                y_idx: u16::from_le_bytes([hdr[5], hdr[6]]),
                y_data: &data[..third],
                cb_data: &data[third..2 * third],
                cr_data: &data[2 * third..],
            };
            let one = rfx::decode_tile(&ts, &tile);
            // The same bytes as the three components in turn, so a stream that is valid for one is
            // tried as each.
            let shared = rfx::Tile {
                y_data: data,
                cb_data: data,
                cr_data: data,
                ..tile.clone()
            };
            let two = rfx::decode_tile(&ts, &shared);
            if let Ok(d) = &two {
                assert_eq!(d.pixels.len(), 4096);
                assert_eq!(d.x, u32::from(shared.x_idx) * 64);
            }
            ts.tiles = vec![tile, shared];
            let all = rfx::decode_tileset(&ts);
            assert_eq!(all.is_ok(), one.is_ok() && two.is_ok());
            two.is_ok()
        }),
        tg("rlgr_decode (every mode, extreme output sizes)", |b| {
            let mut any = false;
            for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
                for n in [0usize, 1, 2, 3, 63, 4095, 4096, 4097, 65_536] {
                    let mut out = vec![0i16; n];
                    any |= rfx::rlgr_decode(mode, b, &mut out).is_ok();
                }
            }
            any
        }),
        tg("decode_subbands (quant 6 and 15)", |b| {
            let mut any = false;
            for f in [6u8, 15] {
                for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
                    if let Ok(v) = rfx::decode_subbands(mode, b, &rfx_quant(f)) {
                        assert_eq!(v.len(), 4096);
                        any = true;
                    }
                }
            }
            any
        }),
    ]
}

#[test]
fn sweep_rfx_decode() {
    sweep_budget(
        "rfx_decode",
        &["rfx"],
        usize::MAX,
        150,
        targets_rfx_decode(),
    );
}

/// Dequantised planes of extreme magnitude: patterns that hit every addition of the lifting steps.
fn rfx_extreme_planes() -> Vec<(&'static str, Vec<i32>)> {
    let mut rng = Rng::new(0xD07);
    let mut v: Vec<(&'static str, Vec<i32>)> = vec![
        ("all i32::MAX", vec![i32::MAX; 4096]),
        ("all i32::MIN", vec![i32::MIN; 4096]),
        (
            "alternating MAX/MIN",
            (0..4096)
                .map(|i| if i % 2 == 0 { i32::MAX } else { i32::MIN })
                .collect(),
        ),
        ("all zero", vec![0; 4096]),
        ("all 2^30", vec![1 << 30; 4096]),
        ("all -2^30", vec![-(1 << 30); 4096]),
    ];
    v.push((
        "random full range",
        (0..4096).map(|_| rng.next() as u32 as i32).collect(),
    ));
    v.push((
        "random +-2^29",
        (0..4096).map(|_| (rng.next() as u32 as i32) >> 2).collect(),
    ));
    v
}

/// Planes of `i16` coefficients shifted left by `shift`: what the dequantiser makes from the wire
/// (the quantisation shift is at most 14).
fn rfx_wire_planes(shift: u32) -> Vec<Vec<i32>> {
    let mut rng = Rng::new(0x5EED + u64::from(shift));
    (0..4)
        .map(|pattern| {
            (0..4096)
                .map(|i| {
                    let v: i32 = match pattern {
                        0 => 32767,
                        1 => -32768,
                        2 => {
                            if i % 2 == 0 {
                                32767
                            } else {
                                -32768
                            }
                        }
                        _ => i32::from(rng.next() as u16 as i16),
                    };
                    v << shift
                })
                .collect()
        })
        .collect()
}

fn rfx_planes_return(shifts: &[u32]) -> Vec<String> {
    let mut bad = Vec::new();
    for &shift in shifts {
        for (i, p) in rfx_wire_planes(shift).into_iter().enumerate() {
            if let Err(e) = guard(10, move || {
                let _ = rfx::inverse_dwt_ll2(&p);
                let _ = rfx::inverse_dwt_ll1(&p);
                let _ = rfx::inverse_dwt(&p);
            }) {
                bad.push(format!("shift {shift} pattern {i}: {e}"));
            }
        }
    }
    bad
}

/// The inverse transform of planes up to a shift of 11 (quantisation factor 12) holds in a debug
/// build for the worst `i16` coefficients.
#[test]
fn rfx_inverse_dwt_survives_wire_planes_up_to_shift_11() {
    let bad = rfx_planes_return(&[0, 5, 8, 10, 11]);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Fixed (review H2): `idwt_1d` used to add `i32` samples without a bound; with
/// quantisation factor 13 to 15 (shift 12 to 14) and `i16` coefficients, the sums of the lifting
/// steps leave `i32` and a debug build panics (`attempt to add with overflow`, `src/rfx.rs`
/// `idwt_1d`); a release build wraps. Smallest plane found: every sample `i16::MAX << 13`.
#[test]
fn rfx_inverse_dwt_survives_wire_planes_at_shifts_12_to_14() {
    let bad = rfx_planes_return(&[12, 13, 14]);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Whether the transform returns for each extreme plane (not only the ones the wire can make) is
/// reported, not asserted: a plane of `i32::MAX` is outside the contract of the 11.5 fixed-point
/// format, and a debug build is entitled to refuse it. The test fails only for a hang.
#[test]
fn rfx_inverse_dwt_extreme_planes_return_or_panic_but_never_hang() {
    for (name, p) in rfx_extreme_planes() {
        let r = guard(20, move || rfx::inverse_dwt(&p).len());
        match r {
            Ok((n, _)) => assert_eq!(n, 4096, "{name}"),
            Err(e) => assert!(e.starts_with("panic"), "{name}: {e}"),
        }
    }
}

/// Colour conversion at extreme samples must not panic (it is 64-bit arithmetic).
#[test]
fn rfx_colour_conversion_extreme_samples() {
    let edge = [i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX];
    for y in edge {
        for cb in edge {
            for cr in edge {
                let px = rfx::ycbcr_to_xrgb(y, cb, cr);
                assert_eq!(px >> 24, 0);
            }
        }
    }
}

/// The largest coefficients an RLGR1 stream can carry, through the whole tile decoder, at the
/// largest quantisation shift: this is what a hostile server sends.
fn rfx_hostile_tile(pattern: usize) -> (Vec<u8>, rfx::Quant) {
    let mut rng = Rng::new(0xBAD0 + pattern as u64);
    let data = rlgr1_stream(4096, &mut |i| match pattern {
        0 => 33_791,
        1 => 33_790 + (i as u32 & 1),
        2 => 33_790 + (rng.next() as u32 & 1),
        _ => 1 + (rng.next() as u32 % 33_790),
    });
    (data, rfx_quant(15))
}

/// Decode the hostile tile of `pattern` under quantisation factor `factor`, at the largest tile
/// coordinates.
fn rfx_decode_hostile(pattern: usize, factor: u8) -> Result<usize, String> {
    let (data, _) = rfx_hostile_tile(pattern);
    guard(30, move || {
        let ts = rfx::TileSet {
            last: true,
            entropy: Rlgr::Rlgr1,
            quants: vec![rfx_quant(factor)],
            tiles_data_size: 0,
            tiles: Vec::new(),
        };
        let tile = rfx::Tile {
            quant_idx_y: 0,
            quant_idx_cb: 0,
            quant_idx_cr: 0,
            x_idx: u16::MAX,
            y_idx: u16::MAX,
            y_data: &data,
            cb_data: &data,
            cr_data: &data,
        };
        let sb = rfx::decode_tile_subbands(&ts, &tile).expect("hostile stream decodes");
        assert_eq!(sb.x, 65_535 * 64);
        assert_eq!(sb.y, 65_535 * 64);
        let t = rfx::decode_tile(&ts, &tile).map(|t| t.pixels.len());
        let all = rfx::decode_tileset(&rfx::TileSet {
            tiles: vec![tile],
            ..ts
        });
        assert_eq!(all.map(|v| v.len()), Ok(1));
        t.map_err(|e| format!("{e:?}"))
    })
    .map(|x| x.0)
    .and_then(|r| r)
}

#[test]
fn rfx_decode_tile_hostile_coefficients_at_low_quantisation_and_largest_coordinates() {
    for pattern in 0..4 {
        for factor in [6u8, 8, 10] {
            assert_eq!(
                rfx_decode_hostile(pattern, factor),
                Ok(4096),
                "pattern {pattern} factor {factor}"
            );
        }
    }
}

/// Fixed (review H2): a tile whose three components are RLGR1 streams of
/// 4096 coefficients of magnitude 16 896 (the largest the Golomb-Rice prefix limit allows: 32 ones,
/// a shift of 10; the stream is `rlgr1_stream`, 21 KB per component), under quantisation factor 11
/// (14 and 15 overflow for random magnitudes too), takes `decode_tile` into `src/rfx.rs`
/// `idwt_1d` with `attempt to add with overflow`; factors up to 10 hold. This is
/// reachable from the network in principle: the parser checks the block lengths and the 6 to 15
/// range of each factor and nothing about the entropy-coded octets (a message carrying such a tile
/// was not built end to end here).
#[test]
fn rfx_decode_tile_of_a_hostile_stream_returns_in_the_inverse_dwt() {
    let r = rfx_decode_hostile(0, 11);
    assert_eq!(r, Ok(4096));
}

/// Fixed (review H2): `decode_subbands` takes a `Quant` whose fields are
/// public, and `Quant::parse` is the only place the 6 to 15 range is enforced; a caller who builds
/// one with a factor of 0 gets a `u32` underflow (`factor - 1`) in a debug build.
#[test]
fn rfx_decode_subbands_refuses_quant_factor_zero() {
    let (data, _) = rfx_hostile_tile(0);
    assert!(rfx::decode_subbands(Rlgr::Rlgr1, &data, &rfx_quant(0)).is_err());
}

/// Fixed (review H2): a factor of 33 or more used to shift an `i32` by 32 or more.
#[test]
fn rfx_decode_subbands_refuses_quant_factor_above_15() {
    let (data, _) = rfx_hostile_tile(0);
    assert!(rfx::decode_subbands(Rlgr::Rlgr1, &data, &rfx_quant(40)).is_err());
}

// ----- bulk: MPPC, RDP 6.0 and RDP 6.1 ---------------------------------------------------------

/// MSB-first bit writer.
#[derive(Default)]
struct BitW {
    bytes: Vec<u8>,
    n: usize,
}

impl BitW {
    fn bits(&mut self, v: u32, width: u32) {
        for i in (0..width).rev() {
            if self.n % 8 == 0 {
                self.bytes.push(0);
            }
            if (v >> i) & 1 == 1 {
                *self.bytes.last_mut().expect("byte") |= 0x80 >> (self.n % 8);
            }
            self.n += 1;
        }
    }
}

/// An MPPC stream from a recipe: a byte below 0x60 is a literal, 0x60 to 0x9f a copy-tuple (two more
/// octets give the distance and the length), 0xa0 and above a run of literals that fills the history.
/// `base` is where the decompressor's history offset stands, so most distances are valid; some are
/// not, on purpose.
fn mppc_stream(kind: MppcKind, base: usize, recipe: &[u8]) -> Vec<u8> {
    let wide = kind == MppcKind::Rdp5;
    let mut w = BitW::default();
    let mut written = base;
    let mut i = 0;
    let literal = |w: &mut BitW, c: u8| {
        if c < 0x80 {
            w.bits(u32::from(c), 8);
        } else {
            w.bits(0b10, 2);
            w.bits(u32::from(c & 0x7f), 7);
        }
    };
    // The generator is part of the measured case: cap what one recipe can ask it to write.
    while i < recipe.len() && written - base < 24_000 {
        let o = recipe[i];
        i += 1;
        if o < 0x60 {
            literal(&mut w, o.wrapping_mul(7));
            written += 1;
        } else if o < 0xa0 {
            let p = recipe.get(i).copied().unwrap_or(1);
            let q = recipe.get(i + 1).copied().unwrap_or(2);
            i += 2;
            let distance =
                (usize::from(u16::from_le_bytes([p, q])) % (written + 4)).max(usize::from(o & 1));
            let len = 3 + usize::from(o & 0x1f) * (usize::from(p) % 40 + 1);
            w.bits(0b11, 2);
            // Offset classes, widest first: the prefix ones, then the offset less its base.
            let classes: &[(u32, usize)] = if wide {
                &[(16, 2368), (11, 320), (8, 64), (6, 0)]
            } else {
                &[(13, 320), (8, 64), (6, 0)]
            };
            let c = classes
                .iter()
                .position(|(_, base)| distance >= *base)
                .unwrap_or(classes.len() - 1);
            for _ in 0..c {
                w.bits(1, 1);
            }
            if c + 1 < classes.len() {
                w.bits(0, 1);
            }
            let (width, cbase) = classes[c];
            w.bits(((distance - cbase) as u32) & ((1u32 << width) - 1), width);
            // Length: 3 is one zero bit; otherwise `ones` ones, a zero and `ones + 1` bits.
            let max_ones: u32 = if wide { 14 } else { 11 };
            if len == 3 {
                w.bits(0, 1);
            } else {
                let ones = (usize::BITS - 1 - len.leading_zeros() - 1).clamp(1, max_ones);
                for _ in 0..ones {
                    w.bits(1, 1);
                }
                w.bits(0, 1);
                let base_len = 1usize << (ones + 1);
                w.bits(
                    ((len - base_len.min(len)) as u32) & ((1u32 << (ones + 1)) - 1),
                    ones + 1,
                );
            }
            written += len;
        } else {
            let run = (usize::from(o) - 0x9f) * 97;
            for k in 0..run {
                literal(&mut w, (k * 13) as u8);
            }
            written += run;
        }
    }
    w.bytes
}

/// A level-2 packet: every octet of `inner` as an MPPC literal.
fn mppc_literals(inner: &[u8]) -> Vec<u8> {
    let mut w = BitW::default();
    for &c in inner {
        if c < 0x80 {
            w.bits(u32::from(c), 8);
        } else {
            w.bits(0b10, 2);
            w.bits(u32::from(c & 0x7f), 7);
        }
    }
    w.bytes
}

/// What every MPPC call must leave true of the decompressor, whatever the input was.
fn mppc_check(
    d: &MppcDecompressor,
    before: usize,
    flags: u8,
    r: &Result<(), rdpkit::Error>,
    grew: usize,
) {
    assert!(
        d.history_offset() <= d.kind().history_size(),
        "offset beyond the history"
    );
    let plain = flags & (PACKET_FLUSHED | PACKET_AT_FRONT) == 0;
    if flags & PACKET_COMPRESSED != 0 && plain {
        match r {
            Ok(()) => assert_eq!(
                d.history_offset() - before,
                grew,
                "output length and offset disagree"
            ),
            Err(_) => assert_eq!(
                d.history_offset(),
                before,
                "the offset moved on a failed packet"
            ),
        }
    }
}

fn targets_bulk_mppc() -> Vec<Target> {
    let mut d4 = MppcDecompressor::new(MppcKind::Rdp4);
    let mut d5 = MppcDecompressor::new(MppcKind::Rdp5);
    let mut x4 = MppcDecompressor::new(MppcKind::Rdp4);
    let mut x5 = MppcDecompressor::new(MppcKind::Rdp5);
    let mut r6l = Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst);
    let mut r6m = Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst);
    vec![
        tg(
            "Mppc (flags from the first octet, long-lived history)",
            move |b| {
                let Some((f, data)) = b.split_first() else {
                    return false;
                };
                let mut any = false;
                for d in [&mut d4, &mut d5] {
                    // The packet type of the flags is made to fit, so the decoder is reached.
                    let flags = (*f & !0x0f) | d.kind().type_code();
                    let before = d.history_offset();
                    let mut out = Vec::new();
                    let r = d.decompress(flags, data, &mut out);
                    mppc_check(d, before, flags, &r, out.len());
                    any |= r.is_ok();
                    // The flags as received too (a wrong type is an error, not a panic).
                    let mut out = Vec::new();
                    let _ = d.decompress(*f, data, &mut out);
                    assert!(d.history_offset() <= d.kind().history_size());
                }
                any
            },
        ),
        tg("Mppc (every flag combination, fresh)", |b| {
            let mut any = false;
            for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
                // One decompressor per kind and case: a flush costs a memset of the whole history.
                let mut d = MppcDecompressor::new(kind);
                for hi in 0..8u8 {
                    let flags = (hi << 5) | kind.type_code();
                    let mut out = Vec::new();
                    any |= d.decompress(flags, b, &mut out).is_ok();
                    // A second packet reaches back into the first.
                    any |= d.decompress(flags & !PACKET_FLUSHED, b, &mut out).is_ok();
                    assert!(d.history_offset() <= kind.history_size());
                }
            }
            any
        }),
        tg("Mppc (stream built from the input as a recipe)", move |b| {
            let Some((sel, recipe)) = b.split_first() else {
                return false;
            };
            let mut any = false;
            for d in [&mut x4, &mut x5] {
                let mut flags = d.kind().type_code() | PACKET_COMPRESSED;
                if sel & 1 != 0 {
                    flags |= PACKET_AT_FRONT;
                }
                if sel & 2 != 0 {
                    flags |= PACKET_FLUSHED;
                }
                for part in recipe.chunks(recipe.len().max(2) / 2 + 1) {
                    let base = if flags & (PACKET_AT_FRONT | PACKET_FLUSHED) != 0 {
                        0
                    } else {
                        d.history_offset()
                    };
                    let stream = mppc_stream(d.kind(), base, part);
                    let before = d.history_offset();
                    let mut out = Vec::new();
                    let r = d.decompress(flags, &stream, &mut out);
                    mppc_check(d, before, flags, &r, out.len());
                    any |= r.is_ok();
                    flags &= !(PACKET_AT_FRONT | PACKET_FLUSHED);
                }
            }
            any
        }),
        tg(
            "Rdp6 (both bit orders, flags from the first octet)",
            move |b| {
                let Some((f, data)) = b.split_first() else {
                    return false;
                };
                let mut any = false;
                for d in [&mut r6l, &mut r6m] {
                    let flags = (*f & !0x0f) | PACKET_COMPR_TYPE_RDP6;
                    let before = d.history_offset();
                    let cache = d.offset_cache();
                    let mut out = Vec::new();
                    let r = d.decompress(flags, data, &mut out);
                    assert!(d.history_offset() <= RDP6_HISTORY_SIZE);
                    if flags & (PACKET_FLUSHED | PACKET_AT_FRONT) == 0
                        && flags & PACKET_COMPRESSED != 0
                    {
                        match &r {
                            Ok(()) => assert_eq!(d.history_offset() - before, out.len()),
                            Err(_) => {
                                assert_eq!(d.history_offset(), before);
                                assert_eq!(
                                    d.offset_cache(),
                                    cache,
                                    "the cache moved on a failed packet"
                                );
                            }
                        }
                    }
                    any |= r.is_ok();
                }
                any
            },
        ),
    ]
}

/// The canonical codes of a length table, first bit most significant (the reading of the decoder).
fn canonical_codes(lengths: &[u8]) -> Vec<u32> {
    let max = usize::from(*lengths.iter().max().expect("lengths"));
    let mut count = vec![0u32; max + 2];
    for &l in lengths {
        count[usize::from(l)] += 1;
    }
    let mut next = vec![0u32; max + 2];
    let mut code = 0u32;
    for l in 1..=max {
        next[l] = code;
        code = (code + count[l]) << 1;
    }
    lengths
        .iter()
        .map(|&l| {
            let c = next[usize::from(l)];
            next[usize::from(l)] += 1;
            c
        })
        .collect()
}

const RDP6_LEC_LENGTHS: [u8; 293] = [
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
const RDP6_L_LENGTHS: [u8; 32] = [
    4, 2, 3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 7, 8, 7, 8, 8, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];
const RDP6_COPY_OFFSET_BITS: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];
const RDP6_COPY_OFFSET_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const RDP6_LOM_BITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 6, 6, 8, 8,
];
const RDP6_LOM_BASE: [u32; 28] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 22, 26, 30, 34, 42, 50, 58, 66, 82, 98, 114, 130,
    194, 258, 514,
];

/// An RDP 6.0 packet from a recipe, in the given bit order: a byte below 0x80 a literal, 0x80 to
/// 0xbf a copy through a new distance, 0xc0 to 0xdf a copy through a cache slot (possibly empty), 0xe0
/// and above a length-of-match code 28 to 31 (refused), then the end of stream unless the recipe is
/// cut short on purpose.
fn rdp6_stream(order: Rdp6BitOrder, recipe: &[u8], end: bool) -> Vec<u8> {
    let lec = canonical_codes(&RDP6_LEC_LENGTHS);
    let lom = canonical_codes(&RDP6_L_LENGTHS);
    let mut bits: Vec<bool> = Vec::new();
    let code = |bits: &mut Vec<bool>, c: u32, len: u8| {
        for i in (0..len).rev() {
            bits.push((c >> i) & 1 == 1);
        }
    };
    let extra = |bits: &mut Vec<bool>, v: u32, n: u8| {
        for i in 0..n {
            let k = match order {
                Rdp6BitOrder::LsbFirst => i,
                Rdp6BitOrder::MsbFirst => n - 1 - i,
            };
            bits.push((v >> k) & 1 == 1);
        }
    };
    let mut i = 0;
    while i < recipe.len() {
        let o = recipe[i];
        i += 1;
        if o < 0x80 {
            let c = usize::from(o.wrapping_mul(5));
            code(&mut bits, lec[c], RDP6_LEC_LENGTHS[c]);
            continue;
        }
        let p = recipe.get(i).copied().unwrap_or(0);
        let q = recipe.get(i + 1).copied().unwrap_or(0);
        i += 2;
        if o < 0xc0 {
            let sym = 257 + usize::from(o & 31);
            code(&mut bits, lec[sym], RDP6_LEC_LENGTHS[sym]);
            let n = RDP6_COPY_OFFSET_BITS[sym - 257];
            extra(
                &mut bits,
                u32::from(u16::from_le_bytes([p, q])) & ((1u32 << n) - 1),
                n,
            );
        } else {
            let sym = 289 + usize::from(o & 3);
            code(&mut bits, lec[sym], RDP6_LEC_LENGTHS[sym]);
        }
        let l = if o >= 0xe0 {
            28 + usize::from(p & 3)
        } else {
            usize::from(q) % 28
        };
        code(&mut bits, lom[l], RDP6_L_LENGTHS[l]);
        if l < 28 {
            let n = RDP6_LOM_BITS[l];
            extra(&mut bits, u32::from(p) & ((1u32 << n) - 1), n);
        }
        let _ = RDP6_LOM_BASE;
        let _ = RDP6_COPY_OFFSET_BASE;
    }
    if end {
        code(&mut bits, lec[256], RDP6_LEC_LENGTHS[256]);
    }
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (k, b) in bits.iter().enumerate() {
        if *b {
            out[k / 8] |= match order {
                Rdp6BitOrder::LsbFirst => 1 << (k % 8),
                Rdp6BitOrder::MsbFirst => 0x80 >> (k % 8),
            };
        }
    }
    out
}

/// An RDP 6.1 level-1 packet from a recipe: `count` matches of which some are forged, then literals.
fn rdp61_packet(recipe: &[u8], inner: bool, l2_flags: u8) -> Vec<u8> {
    let mut data: Vec<u8> = Vec::new();
    let count = 1 + usize::from(recipe.first().copied().unwrap_or(0) % 5);
    data.extend_from_slice(&(count as u16).to_le_bytes());
    let mut at_out = 0u16;
    for k in 0..count {
        let r = |j: usize| recipe.get(1 + k * 4 + j).copied().unwrap_or(0);
        let len = u16::from(r(0)) * 3 % 300;
        at_out = at_out.wrapping_add(u16::from(r(1)) % 8);
        let hist = u32::from(r(2)) * 997 + u32::from(r(3)) * 7;
        let hist = if r(3) == 255 { u32::MAX - 3 } else { hist };
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&at_out.to_le_bytes());
        data.extend_from_slice(&hist.to_le_bytes());
        at_out = at_out.wrapping_add(len);
    }
    data.extend(
        recipe
            .iter()
            .cycle()
            .take(usize::from(at_out).min(400) + 40),
    );
    let mut l1 = L1_COMPRESSED;
    if recipe.first().is_some_and(|b| b & 0x40 != 0) {
        l1 |= L1_PACKET_AT_FRONT;
    }
    if inner {
        l1 |= L1_INNER_COMPRESSION;
        let mut p = vec![l1, l2_flags];
        p.extend(mppc_literals(&data));
        p
    } else {
        let mut p = vec![l1, 0];
        p.extend(data);
        p
    }
}

fn targets_bulk_chains() -> Vec<Target> {
    let mut l61 = rdpkit::bulk::Rdp61Level1Decompressor::new();
    let mut l61b = rdpkit::bulk::Rdp61Level1Decompressor::new();
    let mut r6 = [
        Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst),
        Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst),
    ];
    vec![
        tg(
            "Rdp6 (packet built from the input as a recipe, both orders)",
            move |b| {
                let mut any = false;
                let (sel, recipe) = b.split_first().map_or((0, &[][..]), |(s, r)| (*s, r));
                for (k, order) in [Rdp6BitOrder::LsbFirst, Rdp6BitOrder::MsbFirst]
                    .into_iter()
                    .enumerate()
                {
                    let stream = rdp6_stream(order, recipe, sel & 4 == 0);
                    let mut flags = PACKET_COMPRESSED | PACKET_COMPR_TYPE_RDP6;
                    if sel & 1 != 0 {
                        flags |= PACKET_AT_FRONT;
                    }
                    if sel & 2 != 0 {
                        flags |= PACKET_FLUSHED;
                    }
                    let d = &mut r6[k];
                    let before = d.history_offset();
                    let cache = d.offset_cache();
                    let mut out = Vec::new();
                    let r = d.decompress(flags, &stream, &mut out);
                    assert!(d.history_offset() <= RDP6_HISTORY_SIZE);
                    if flags & (PACKET_FLUSHED | PACKET_AT_FRONT) == 0 {
                        match &r {
                            Ok(()) => assert_eq!(d.history_offset() - before, out.len()),
                            Err(_) => {
                                assert_eq!(d.history_offset(), before);
                                assert_eq!(d.offset_cache(), cache);
                            }
                        }
                    }
                    any |= r.is_ok();
                }
                any
            },
        ),
        tg(
            "Rdp61 level 1 over level 2 (packet built from the input)",
            move |b| {
                let mut any = false;
                let sel = b.first().copied().unwrap_or(0);
                for inner in [false, true] {
                    let l2 = (sel & PACKET_FLUSHED)
                        | (sel & PACKET_AT_FRONT)
                        | MppcKind::Rdp5.type_code()
                        | PACKET_COMPRESSED;
                    let pkt = rdp61_packet(b, inner, l2);
                    let mut out = Vec::new();
                    let r = l61.decompress_packet(&pkt, &mut out);
                    assert!(l61.history_offset() <= rdpkit::bulk::L1_HISTORY_SIZE);
                    if r.is_ok() {
                        assert!(out.len() < rdpkit::bulk::L1_MAX_BLOCK);
                    }
                    any |= r.is_ok();
                }
                any
            },
        ),
        tg(
            "Rdp61 decompress_packet (input as the packet, flags forged)",
            move |b| {
                let mut any = false;
                let mut out = Vec::new();
                any |= l61b.decompress_packet(b, &mut out).is_ok();
                // Every combination of the level-1 flags over the same data.
                for flags in [
                    L1_COMPRESSED,
                    L1_NO_COMPRESSION,
                    L1_COMPRESSED | L1_PACKET_AT_FRONT,
                    L1_NO_COMPRESSION | L1_PACKET_AT_FRONT,
                    L1_COMPRESSED | L1_INNER_COMPRESSION,
                    L1_NO_COMPRESSION | L1_INNER_COMPRESSION,
                    0,
                    0xff,
                ] {
                    let mut p = vec![flags];
                    p.extend_from_slice(b);
                    let mut out = Vec::new();
                    any |= l61b.decompress_packet(&p, &mut out).is_ok();
                    assert!(l61b.history_offset() <= rdpkit::bulk::L1_HISTORY_SIZE);
                }
                any
            },
        ),
    ]
}

#[test]
fn sweep_bulk_mppc() {
    sweep_budget("bulk_mppc", &["bulk"], usize::MAX, 250, targets_bulk_mppc());
}

#[test]
fn sweep_bulk_chains() {
    let mut seeds: Vec<Vec<u8>> = vec![
        vec![0x00, 0x10, 0x20, 0x30],
        vec![0x01, 0x70, 0x03, 0x01, 0x90, 0x02, 0x00, 0x61, 0x55, 0x03],
        vec![0x04, 0xa0, 0x61, 0xff, 0x7f, 0x10, 0x08, 0x20, 0x00],
        vec![
            0x02, 0x30, 0x40, 0xb0, 0x01, 0x02, 0xc1, 0x00, 0x04, 0xe0, 0x00, 0x00,
        ],
        vec![
            0x06, 0x41, 0x05, 0x08, 0x10, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        ],
    ];
    // Real packets of the 6.1 and 6.0 kinds, whole.
    let mut rng = Rng::new(0xB01C);
    for _ in 0..6 {
        let n = 8 + rng.below(40);
        seeds.push((0..n).map(|_| rng.byte()).collect());
    }
    sweep_seeds("bulk_chains", seeds, 250, targets_bulk_chains());
}

/// Forged back-references and a history that wraps, driven in order through every decompressor,
/// with the invariants of `mppc_check`. The recipe makes long literal runs so the 8 KiB history
/// fills; `PACKET_AT_FRONT` then restarts it and a copy reaches across the old data.
#[test]
fn bulk_history_wrap_and_forged_back_references() {
    for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
        let mut d = MppcDecompressor::new(kind);
        let size = kind.history_size();
        let mut written = 0usize;
        let mut rng = Rng::new(0xF111);
        let mut full_seen = false;
        for round in 0..400 {
            // Recipes: runs of literals, then copies with valid, edge and forged distances.
            let mut recipe: Vec<u8> = Vec::new();
            for _ in 0..(1 + rng.below(12)) {
                match rng.below(4) {
                    0 => recipe.push(0xa0 + rng.below(0x5f) as u8),
                    1 => recipe.push(rng.below(0x60) as u8),
                    _ => {
                        recipe.push(0x60 + rng.below(0x40) as u8);
                        recipe.push(rng.byte());
                        recipe.push(rng.byte());
                    }
                }
            }
            let at_front = d.history_offset() + 4096 > size || round % 50 == 49;
            let mut flags = kind.type_code() | PACKET_COMPRESSED;
            if at_front {
                flags |= PACKET_AT_FRONT;
            }
            let base = if at_front { 0 } else { d.history_offset() };
            let stream = mppc_stream(kind, base, &recipe);
            let before = d.history_offset();
            let mut out = Vec::new();
            let r = d.decompress(flags, &stream, &mut out);
            mppc_check(&d, before, flags, &r, out.len());
            if r.is_ok() {
                written += out.len();
            }
            if d.history_offset() + 64 >= size {
                full_seen = true;
            }
        }
        assert!(
            written > size,
            "{kind:?}: the history never wrapped ({written} octets)"
        );
        assert!(full_seen || written > size);
    }
}

// ----- touch: ContactTracker --------------------------------------------------------------------

mod touch_oracle {
    //! An independent model of MS-RDPEI 3.1.1.1 Figure 2, written from the edge list in the
    //! tracker's documentation rather than by calling `contact_transition`.
    use rdpkit::touch::{ContactError, ContactState};

    const DOWN: u32 = 0x01;
    const UPDATE: u32 = 0x02;
    const UP: u32 = 0x04;
    const INRANGE: u32 = 0x08;
    const INCONTACT: u32 = 0x10;
    const CANCELED: u32 = 0x20;

    pub fn valid(flags: u32) -> bool {
        [
            UP,
            UP | CANCELED,
            UPDATE,
            UPDATE | CANCELED,
            DOWN | INRANGE | INCONTACT,
            UPDATE | INRANGE | INCONTACT,
            UP | INRANGE,
            UPDATE | INRANGE,
        ]
        .contains(&flags)
    }

    fn edge(from: ContactState, f: u32) -> Option<ContactState> {
        use ContactState::{Engaged, Hovering, OutOfRange};
        match (from, f) {
            (OutOfRange | Hovering, x) if x == UPDATE | INRANGE => Some(Hovering),
            (OutOfRange | Hovering, x) if x == DOWN | INRANGE | INCONTACT => Some(Engaged),
            (Hovering, x) if x == UPDATE || x == UPDATE | CANCELED => Some(OutOfRange),
            (Engaged, x) if x == UPDATE | INRANGE | INCONTACT => Some(Engaged),
            (Engaged, x) if x == UP | INRANGE => Some(Hovering),
            (Engaged, x) if x == UP || x == UP | CANCELED => Some(OutOfRange),
            _ => None,
        }
    }

    #[derive(Clone, PartialEq, Debug)]
    pub struct Model {
        pub slots: Vec<(ContactState, i32, i32)>,
    }

    impl Model {
        pub fn new() -> Self {
            Self {
                slots: vec![(ContactState::OutOfRange, 0, 0); 256],
            }
        }

        pub fn apply(
            &mut self,
            id: u8,
            f: u32,
            x: i32,
            y: i32,
        ) -> Result<ContactState, ContactError> {
            if !valid(f) {
                return Err(ContactError::InvalidFlags {
                    contact_id: id,
                    flags: f,
                });
            }
            let (from, px, py) = self.slots[usize::from(id)];
            let to = edge(from, f).ok_or(ContactError::IllegalTransition {
                contact_id: id,
                from,
                flags: f,
            })?;
            if from == ContactState::Engaged && to != ContactState::Engaged && (x, y) != (px, py) {
                return Err(ContactError::PositionChanged { contact_id: id });
            }
            self.slots[usize::from(id)] = if to == ContactState::OutOfRange {
                (ContactState::OutOfRange, 0, 0)
            } else {
                (to, x, y)
            };
            Ok(to)
        }

        pub fn active(&self) -> usize {
            self.slots
                .iter()
                .filter(|s| s.0 != ContactState::OutOfRange)
                .count()
        }
    }
}

const TOUCH_FLAGS: [u32; 12] = [
    0x04, 0x24, 0x02, 0x22, 0x19, 0x1a, 0x0c, 0x0a, // the eight allowed
    0x00, 0x01, 0x3f, 0x1b, // refused
];

fn random_contact_frame(
    rng: &mut Rng,
    tracker: &touch::ContactTracker,
) -> Vec<(u8, u32, i32, i32)> {
    let n = rng.below(5);
    (0..n)
        .map(|_| {
            // A small id space makes contacts meet; 255 and 128 are the edges of the u8.
            let id = [0u8, 1, 2, 3, 128, 255][rng.below(6)];
            // Half the time, the flags that are legal from where the contact stands.
            let flags = if rng.below(2) == 0 {
                TOUCH_FLAGS[rng.below(12)]
            } else {
                let legal: Vec<u32> = TOUCH_FLAGS[..8]
                    .iter()
                    .copied()
                    .filter(|f| touch::contact_transition(tracker.state(id), *f).is_some())
                    .collect();
                if legal.is_empty() {
                    TOUCH_FLAGS[rng.below(12)]
                } else {
                    legal[rng.below(legal.len())]
                }
            };
            let coords = [0, 1, -1, 100, i32::MAX, i32::MIN];
            let (x, y) = (coords[rng.below(6)], coords[rng.below(6)]);
            (id, flags, x, y)
        })
        .collect()
}

#[test]
fn touch_contact_tracker_random_frame_sequences_agree_with_an_independent_model() {
    let mut touch_ok = 0usize;
    let mut touch_err = 0usize;
    let mut states_seen = std::collections::BTreeSet::new();
    for seed in 0..40u64 {
        let mut rng = Rng::new(0x70C4 + seed);
        let mut tracker = touch::ContactTracker::new();
        let mut model = touch_oracle::Model::new();
        for step in 0..400 {
            let frame = random_contact_frame(&mut rng, &tracker);
            let as_touch = rng.below(2) == 0;
            let before = tracker.clone();
            // The model applies the frame all or nothing.
            let mut next = model.clone();
            let mut expected: Result<(), touch::ContactError> = Ok(());
            for (id, f, x, y) in &frame {
                if let Err(e) = next.apply(*id, *f, *x, *y) {
                    expected = Err(e);
                    break;
                }
            }
            let got = if as_touch {
                tracker.apply_touch_frame(&touch::TouchFrame {
                    frame_offset: u64::MAX,
                    contacts: frame
                        .iter()
                        .map(|(id, f, x, y)| touch::TouchContact {
                            contact_id: *id,
                            x: *x,
                            y: *y,
                            contact_flags: *f,
                            contact_rect: None,
                            orientation: None,
                            pressure: None,
                        })
                        .collect(),
                })
            } else {
                tracker.apply_pen_frame(&touch::PenFrame {
                    frame_offset: 0,
                    contacts: frame
                        .iter()
                        .map(|(id, f, x, y)| touch::PenContact {
                            device_id: *id,
                            x: *x,
                            y: *y,
                            contact_flags: *f,
                            pen_flags: None,
                            pressure: None,
                            rotation: None,
                            tilt_x: None,
                            tilt_y: None,
                        })
                        .collect(),
                })
            };
            assert_eq!(got, expected, "seed {seed} step {step}: {frame:?}");
            match &got {
                Ok(()) => {
                    model = next;
                    touch_ok += 1;
                }
                Err(_) => {
                    // All or nothing: a refused frame leaves the tracker exactly as it was.
                    assert_eq!(
                        tracker, before,
                        "seed {seed} step {step}: a refused frame changed the tracker"
                    );
                    touch_err += 1;
                }
            }
            assert_eq!(
                tracker.active_count(),
                model.active(),
                "seed {seed} step {step}"
            );
            for id in 0..=255u8 {
                let s = tracker.state(id);
                assert_eq!(
                    s,
                    model.slots[usize::from(id)].0,
                    "seed {seed} step {step} id {id}"
                );
                states_seen.insert(format!("{s:?}"));
            }
            if rng.below(97) == 0 {
                tracker.reset();
                model = touch_oracle::Model::new();
                assert_eq!(tracker.active_count(), 0);
            }
        }
    }
    assert!(
        touch_ok > 500 && touch_err > 500,
        "{touch_ok} accepted, {touch_err} refused"
    );
    assert_eq!(states_seen.len(), 3, "{states_seen:?}");
}

/// A single `apply` of every contact id and flag value in every state, with extreme positions.
#[test]
fn touch_contact_tracker_every_flag_value_in_every_state() {
    for flags in (0u32..0x80).chain([u32::MAX, 0x8000_0000, 0xffff_ffc0, 0x0100_0000]) {
        for start in 0..3 {
            let mut t = touch::ContactTracker::new();
            // Reach each starting state through legal flags.
            let setup: &[u32] = match start {
                0 => &[],
                1 => &[0x0a],
                _ => &[0x19],
            };
            for f in setup {
                t.apply(7, *f, i32::MIN, i32::MAX).expect("setup");
            }
            let before = t.clone();
            for (x, y) in [(i32::MIN, i32::MAX), (0, 0), (i32::MAX, i32::MIN)] {
                let r = t.apply(7, flags, x, y);
                if r.is_err() {
                    assert_eq!(t, before, "flags {flags:#x} start {start}");
                } else {
                    t = before.clone();
                }
            }
        }
    }
}

fn targets_touch_tracker() -> Vec<Target> {
    vec![tg("touch::Pdu::decode then ContactTracker", |b| {
        let Ok(pdu) = touch::Pdu::decode(b) else {
            return false;
        };
        let mut tracker = touch::ContactTracker::new();
        let mut pen = touch::ContactTracker::new();
        let mut errs = 0;
        match &pdu {
            touch::Pdu::Touch(ev) => {
                for fr in &ev.frames {
                    let before = tracker.clone();
                    if tracker.apply_touch_frame(fr).is_err() {
                        assert_eq!(tracker, before);
                        errs += 1;
                    }
                    assert!(tracker.active_count() <= 256);
                }
            }
            touch::Pdu::Pen(ev) => {
                for fr in &ev.frames {
                    let before = pen.clone();
                    if pen.apply_pen_frame(fr).is_err() {
                        assert_eq!(pen, before);
                        errs += 1;
                    }
                    assert!(pen.active_count() <= 256);
                }
            }
            _ => {}
        }
        let _ = errs;
        true
    })]
}

#[test]
fn sweep_touch_tracker() {
    let mut seeds = seeds("touch");
    seeds.extend(extra_seeds("touch"));
    // Frames the tracker accepts: a contact goes down, moves, lifts.
    let frame = |id: u8, flags: u32, x: i32, y: i32| touch::TouchFrame {
        frame_offset: 1000,
        contacts: vec![touch::TouchContact {
            contact_id: id,
            x,
            y,
            contact_flags: flags,
            contact_rect: None,
            orientation: Some(90),
            pressure: Some(512),
        }],
    };
    let ev = touch::Pdu::Touch(touch::TouchEvent {
        encode_time: 5,
        frames: vec![
            frame(1, 0x19, 10, 20),
            frame(1, 0x1a, 11, 21),
            frame(1, 0x04, 11, 21),
        ],
    });
    seeds.push(ev.encode().expect("touch pdu"));
    let pen = touch::Pdu::Pen(touch::PenEvent {
        encode_time: 6,
        frames: vec![touch::PenFrame {
            frame_offset: 7,
            contacts: vec![touch::PenContact {
                device_id: 0,
                x: -5,
                y: 5,
                contact_flags: 0x19,
                pen_flags: Some(1),
                pressure: Some(100),
                rotation: Some(180),
                tilt_x: Some(-30),
                tilt_y: Some(30),
            }],
        }],
    });
    seeds.push(pen.encode().expect("pen pdu"));
    sweep_seeds("touch_tracker", seeds, 300, targets_touch_tracker());
}
// ----- info: typed MS-RDPELE licensing ---------------------------------------------------------

/// The first dump of each MS-RDPELE example 4.1 to 4.7, as tests/info.rs reads them.
fn rdpele_dumps() -> Vec<Vec<u8>> {
    [
        include_str!("data/rdpele_4_1.hex"),
        include_str!("data/rdpele_4_2.hex"),
        include_str!("data/rdpele_4_3.hex"),
        include_str!("data/rdpele_4_4.hex"),
        include_str!("data/rdpele_4_5.hex"),
        include_str!("data/rdpele_4_6.hex"),
        include_str!("data/rdpele_4_7.hex"),
    ]
    .iter()
    .map(|t| {
        let digits: Vec<u8> = t
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|c| u8::try_from((c as char).to_digit(16).expect("digit")).expect("nibble"))
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    })
    .collect()
}

const LICENSE_TYPES: [u8; 10] = [0x01, 0x02, 0x03, 0x04, 0x12, 0x13, 0x15, 0xff, 0x00, 0x7f];

/// The typed message of `pdu`, re-wrapped, must read back as the same message and re-encode.
fn license_round_trip(pdu: &LicensePdu) -> bool {
    let Ok(msg) = pdu.message() else {
        return false;
    };
    assert_eq!(
        msg.msg_type(),
        pdu.msg_type,
        "typed message and preamble disagree"
    );
    let Ok(back) = LicensePdu::from_message(&msg, pdu.flags) else {
        // A message the decoder takes but the encoder refuses is a finding.
        panic!("from_message refused a message that message() produced: {msg:?}");
    };
    assert_eq!(back.msg_type, pdu.msg_type);
    assert_eq!(
        back.message(),
        Ok(msg),
        "the re-encoding reads back as another message"
    );
    back.encode().is_ok()
}

fn targets_license_typed() -> Vec<Target> {
    vec![
        tg("LicensePdu::decode then message / from_message", |b| {
            let Ok((pdu, rest)) = LicensePdu::decode(b) else {
                return false;
            };
            assert!(rest.len() <= b.len());
            license_round_trip(&pdu)
        }),
        tg("typed body under every message type", |b| {
            // The input as a body, whatever its own preamble says: the mutations of the example
            // dumps reach every layout this way.
            let mut any = false;
            for ty in LICENSE_TYPES {
                any |= license_round_trip(&LicensePdu {
                    msg_type: ty,
                    flags: 0x83,
                    body: b.to_vec(),
                });
            }
            // And with the preamble of the input stripped.
            if b.len() > 4 {
                for ty in LICENSE_TYPES {
                    any |= license_round_trip(&LicensePdu {
                        msg_type: ty,
                        flags: b[1],
                        body: b[4..].to_vec(),
                    });
                }
            }
            any
        }),
    ]
}

#[test]
fn sweep_license_typed() {
    let mut seeds = rdpele_dumps();
    assert_eq!(seeds.len(), 7);
    for (n, s) in seeds.iter().enumerate() {
        let (pdu, _) = LicensePdu::decode(s).expect("example decodes");
        assert!(
            pdu.message().is_ok(),
            "example 4.{} no longer reads as a typed message",
            n + 1
        );
    }
    // The error alert and a body-only seed of each short message.
    seeds.push(vec![
        0xff, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x00,
    ]);
    seeds.push(vec![0x15, 0x83, 0x04, 0x00]);
    sweep_seeds("license_typed", seeds, 60, targets_license_typed());
}

/// Every prefix of every example, and every single-octet value at every position of the first 200
/// octets, through the typed reader: nothing panics, and nothing allocates by a forged length.
#[test]
fn license_examples_every_prefix_and_every_octet_value() {
    let mut cases = 0usize;
    for dump in rdpele_dumps() {
        for n in 0..=dump.len() {
            if let Ok((pdu, _)) = LicensePdu::decode(&dump[..n]) {
                license_round_trip(&pdu);
            }
            cases += 1;
        }
        let mut buf = dump.clone();
        for i in 0..dump.len().min(200) {
            for v in 0..=255u8 {
                buf[i] = v;
                if let Ok((pdu, _)) = LicensePdu::decode(&buf) {
                    license_round_trip(&pdu);
                }
                cases += 1;
            }
            buf[i] = dump[i];
        }
    }
    assert!(cases > 10_000, "{cases}");
}

// ----- gcc: the general PER reader ---------------------------------------------------------------

/// An aligned-PER bit writer, mirroring the reader of `src/gcc.rs` (X.691 11.5.7, 11.9, 30.5).
#[derive(Default)]
struct PerW {
    bits: Vec<bool>,
}

impl PerW {
    fn bit(&mut self, b: bool) {
        self.bits.push(b);
    }

    fn bits(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.bits.push((v >> i) & 1 == 1);
        }
    }

    fn align(&mut self) {
        while self.bits.len() % 8 != 0 {
            self.bits.push(false);
        }
    }

    fn octets(&mut self, d: &[u8]) {
        self.align();
        for &b in d {
            self.bits(u32::from(b), 8);
        }
    }

    fn constrained(&mut self, v: u32, range: u32) {
        if range <= 1 {
        } else if range <= 255 {
            self.bits(v, u32::BITS - (range - 1).leading_zeros());
        } else if range == 256 {
            self.align();
            self.bits(v, 8);
        } else {
            self.align();
            self.bits(v, 16);
        }
    }

    fn length(&mut self, n: usize) {
        self.align();
        if n < 128 {
            self.bits(n as u32, 8);
        } else {
            self.bits(0x8000 | n as u32, 16);
        }
    }

    fn numeric(&mut self, digits: &[u8]) {
        self.constrained(digits.len() as u32 - 1, 255);
        self.align();
        for d in digits {
            self.bits(u32::from(*d), 4);
        }
    }

    fn bmp(&mut self, chars: &[u16], char_bits: u32) {
        self.constrained(chars.len() as u32, 256);
        if !chars.is_empty() {
            self.align();
            for c in chars {
                self.bits(u32::from(*c), char_bits);
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        let mut out = vec![0u8; self.bits.len() / 8];
        for (i, b) in self.bits.iter().enumerate() {
            if *b {
                out[i / 8] |= 0x80 >> (i % 8);
            }
        }
        out
    }
}

fn per_user_data(w: &mut PerW, key: &[u8; 4], value: &[u8]) {
    w.length(1);
    w.bit(true); // value present
    w.bit(true); // h221NonStandard key
    w.constrained(0, 252);
    w.octets(key);
    w.length(value.len());
    w.octets(value);
}

fn per_framed(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.extend_from_slice(&(0x8000u16 | body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// A ConferenceCreateRequest with the optional components of `present` (bit 0x80 first: the two
/// passwords, three privilege sets, two descriptions, then the user data) and `blocks` as its data.
fn per_request(present: u8, blocks: &[u8]) -> Vec<u8> {
    let mut w = PerW::default();
    w.bit(false);
    w.bits(0, 3);
    w.bit(false);
    w.bits(u32::from(present | 1), 8);
    w.bit(false);
    w.bit(true);
    w.numeric(&[1, 2, 3]);
    w.bmp(&[0x31, 0x32], 8);
    for flag in [0x80u8, 0x40] {
        if present & flag != 0 {
            w.bit(false);
            w.bit(true);
            w.numeric(&[9, 8]);
            w.bmp(&[0x41], 8);
        }
    }
    w.bits(0b101, 3);
    w.bit(false);
    w.bit(true);
    for flag in [0x20u8, 0x10, 0x08] {
        if present & flag != 0 {
            w.length(3);
            for idx in [0u32, 4, 2] {
                w.bit(false);
                w.bits(idx, 3);
            }
        }
    }
    for flag in [0x04u8, 0x02] {
        if present & flag != 0 {
            w.bmp(&[0x4141, 0x4242, 0x4343], 16);
        }
    }
    per_user_data(&mut w, b"Duca", blocks);
    per_framed(&w.finish())
}

fn per_response(tag: &[u8], blocks: &[u8]) -> Vec<u8> {
    let mut w = PerW::default();
    w.bit(false);
    w.bits(1, 3);
    w.bit(false);
    w.bit(true);
    w.constrained(5, 64_535);
    w.length(tag.len());
    w.octets(tag);
    w.bit(false);
    w.bits(0, 3);
    per_user_data(&mut w, b"McDn", blocks);
    per_framed(&w.finish())
}

fn gcc_per_seeds() -> Vec<Vec<u8>> {
    let all = seeds("gcc");
    let mut req_blocks = None;
    let mut rsp_blocks = None;
    for s in &all {
        if let Ok(r) = ConferenceCreateRequest::decode(s) {
            req_blocks.get_or_insert(r.blocks);
        }
        if let Ok(r) = ConferenceCreateResponse::decode(s) {
            rsp_blocks.get_or_insert(r.blocks);
        }
    }
    let req_data = gcc::encode_client_blocks(&req_blocks.expect("a request among the gcc seeds"))
        .expect("encode");
    let rsp_data = gcc::encode_server_blocks(&rsp_blocks.expect("a response among the gcc seeds"))
        .expect("encode");
    let mut v = Vec::new();
    for present in [
        0x00u8, 0x80, 0x40, 0xc0, 0x20, 0x10, 0x08, 0x38, 0x04, 0x02, 0x06, 0xfe,
    ] {
        v.push(per_request(present, &req_data));
    }
    for tag in [&[1u8][..], &[0, 0x80], &[1, 2, 3, 4]] {
        v.push(per_response(tag, &rsp_data));
    }
    for s in &v {
        // The fixtures are valid: a drifted writer would turn the sweep into one over refusals.
        assert!(
            ConferenceCreateRequest::decode(s).is_ok()
                || ConferenceCreateResponse::decode(s).is_ok(),
            "the PER writer's output is no longer accepted: {}",
            hex(s)
        );
    }
    v
}

fn targets_gcc_per() -> Vec<Target> {
    vec![
        tg("ConferenceCreateRequest::decode", |b| {
            rt!(ConferenceCreateRequest::decode(b))
        }),
        tg("ConferenceCreateResponse::decode", |b| {
            rt!(ConferenceCreateResponse::decode(b))
        }),
        tg("PER body behind a correct outer length", |b| {
            // The outer length is made right so the mutated PER bits are what the reader sees.
            let body = &b[..b.len().min(16_000)];
            let framed = per_framed(body);
            let a = ConferenceCreateRequest::decode(&framed).is_ok();
            let c = ConferenceCreateResponse::decode(&framed).is_ok();
            a | c
        }),
    ]
}

#[test]
fn sweep_gcc_per() {
    let seeds = gcc_per_seeds();
    sweep_seeds("gcc_per", seeds, 300, targets_gcc_per());
}

/// Every octet value at every position of the PER part of each fixture: every length determinant
/// and every bit-length field takes every value, the presence bitmap takes all 256 settings.
#[test]
fn gcc_per_every_octet_value_at_every_position() {
    let mut cases = 0usize;
    for seed in gcc_per_seeds() {
        let mut buf = seed.clone();
        let limit = buf.len().min(120);
        for i in 0..limit {
            for v in 0..=255u8 {
                buf[i] = v;
                let _ = ConferenceCreateRequest::decode(&buf);
                let _ = ConferenceCreateResponse::decode(&buf);
                cases += 2;
            }
            buf[i] = seed[i];
        }
    }
    assert!(cases > 100_000, "{cases}");
}

/// The length determinants forged one at a time: every position gets a one-octet and a two-octet
/// determinant of each interesting size, so the fixtures' counts and string lengths run from empty
/// to past the buffer.
#[test]
fn gcc_per_every_length_determinant_forged() {
    let sizes = [
        0usize, 1, 2, 3, 4, 5, 8, 15, 16, 63, 64, 126, 127, 128, 129, 254, 255, 256, 257, 1000,
        0x3ffe, 0x3fff,
    ];
    let mut cases = 0usize;
    for seed in gcc_per_seeds() {
        for i in 0..seed.len().min(160) {
            for n in sizes {
                let mut one = seed.clone();
                if n < 128 {
                    one[i] = n as u8;
                } else if i + 1 < one.len() {
                    one[i..i + 2].copy_from_slice(&(0x8000u16 | n as u16).to_be_bytes());
                }
                let _ = ConferenceCreateRequest::decode(&one);
                let _ = ConferenceCreateResponse::decode(&one);
                cases += 2;
            }
        }
    }
    assert!(cases > 10_000, "{cases}");
}

// ----- kerberos: classification, KERB-ERROR-DATA, names, AP-options, usage 9, GSS unwrap --------

fn gss_pair(style: k::WrapStyle) -> k::GssContext {
    k::GssContext::new(kfix::key(18, 150), false, false, 200, 100)
        .expect("ctx")
        .with_wrap_style(style)
}

fn gss_receiver() -> k::GssContext {
    k::GssContext::new(kfix::key(18, 150), true, false, 100, 200).expect("ctx")
}

/// Wrap, sealed and plain, under each rotation style, and one MIC: every token carries the
/// sequence number a fresh receiver expects.
fn gss_pristine() -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut wraps = Vec::new();
    for style in [
        k::WrapStyle::MsKile,
        k::WrapStyle::MsKileLiteral,
        k::WrapStyle::Rfc4121Plain,
    ] {
        for seal in [true, false] {
            wraps.push(
                gss_pair(style)
                    .wrap(b"hello world", seal, &kfix::confounder(18, 8))
                    .expect("wrap"),
            );
        }
    }
    let mic = gss_pair(k::WrapStyle::MsKile)
        .get_mic(b"hello world")
        .expect("mic");
    (wraps, mic)
}

use rdpkit::kerberos as k;

fn krb_error_with(code: i32, e_data: Option<Vec<u8>>) -> k::KrbError {
    k::KrbError {
        ctime: Some(kfix::time("20260601120000Z")),
        cusec: Some(1),
        stime: kfix::time("20260601120001Z"),
        susec: 2,
        error_code: code,
        crealm: Some(kfix::REALM.into()),
        cname: Some(k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"])),
        realm: kfix::REALM.into(),
        sname: k::PrincipalName::krbtgt(kfix::REALM),
        e_text: None,
        e_data,
    }
}

/// The targets of `group`: 0 the cheap ones (errors, names, AP options), 1 the usage 9 trial, 2 the
/// GSS tokens (each case builds contexts and runs AES).
fn targets_kerberos_more(group: u8) -> Vec<Target> {
    let range = match group {
        0 => 0..4,
        1 => 4..5,
        _ => 5..7,
    };
    targets_kerberos_more_all()
        .into_iter()
        .enumerate()
        .filter(|(i, _)| range.contains(i))
        .map(|(_, t)| t)
        .collect()
}

fn targets_kerberos_more_all() -> Vec<Target> {
    let f = kfix::fixture();
    let (tgt, rc4, aes_params) = (f.grant.clone(), f.rc4_params.clone(), {
        let mut p = f.rc4_params.clone();
        p.subkey = Some(kfix::key(18, 33));
        p
    });
    let (tgt2, rc4b) = (tgt.clone(), rc4.clone());
    let (wraps, mic) = gss_pristine();
    let (wraps2, mic2) = (wraps.clone(), mic.clone());
    vec![
        tg(
            "KrbError classify / kerb_error_data / kerb_ext_error / skew_retry_time",
            |b| {
                let mut any = false;
                if let Ok(e) = k::KrbError::decode(b) {
                    let _ = (
                        e.classify(),
                        e.kerb_error_data(),
                        e.kerb_ext_error(),
                        e.skew_retry_time(),
                        e.etype_info(),
                    );
                    any = true;
                }
                // The input as the e-data of each error code that reads it.
                for code in [
                    k::KDC_ERR_PREAUTH_REQUIRED,
                    k::KDC_ERR_PREAUTH_FAILED,
                    k::KRB_AP_ERR_SKEW,
                    k::KDC_ERR_WRONG_REALM,
                    0,
                    6,
                    i32::MAX,
                    i32::MIN,
                ] {
                    let e = krb_error_with(code, Some(b.to_vec()));
                    let kind = e.classify();
                    let _ = (e.kerb_error_data(), e.kerb_ext_error(), e.etype_info());
                    if let Some((_, usec)) = e.skew_retry_time() {
                        // A retry time is offered only for a skew error whose e-data says so.
                        assert!(matches!(
                            kind,
                            Ok(k::ErrorKind::ClockSkew {
                                recovery_offered: true,
                                ..
                            })
                        ));
                        assert_eq!(usec, e.susec);
                    }
                    if let Ok(enc) = e.encode() {
                        assert_eq!(k::KrbError::decode(&enc).as_ref(), Ok(&e));
                    }
                }
                any
            },
        ),
        tg("KerbErrorData / KerbExtError decode and re-encode", |b| {
            let mut any = false;
            if let Ok(d) = k::KerbErrorData::decode(b) {
                if let Ok(enc) = d.encode() {
                    assert_eq!(k::KerbErrorData::decode(&enc).as_ref(), Ok(&d));
                }
                any = true;
            }
            if let Ok(x) = k::KerbExtError::decode(b) {
                assert_eq!(k::KerbExtError::decode(&x.encode()), Ok(x));
                any = true;
            }
            any
        }),
        tg("names_eq / principals_eq", |b| {
            let t = b.len() / 3;
            let (x, y, z) = (
                String::from_utf8_lossy(&b[..t]).into_owned(),
                String::from_utf8_lossy(&b[t..2 * t]).into_owned(),
                String::from_utf8_lossy(&b[2 * t..]).into_owned(),
            );
            assert!(k::names_eq(&x, &x));
            for (p, q) in [(&x, &y), (&y, &z), (&x, &z)] {
                assert_eq!(
                    k::names_eq(p, q),
                    k::names_eq(q, p),
                    "names_eq is not symmetric"
                );
                // Case differences alone never separate two names (3.1.5.7).
                assert!(k::names_eq(
                    &p.to_ascii_uppercase(),
                    &p.to_ascii_lowercase()
                ));
            }
            if k::names_eq(&x, &y) && k::names_eq(&y, &z) {
                assert!(k::names_eq(&x, &z), "names_eq is not transitive");
            }
            let pa = k::PrincipalName::new(1, &[&x, &y]);
            let pb = k::PrincipalName::new(1, &[&y, &x]);
            assert!(k::principals_eq(&pa, &pa));
            assert_eq!(k::principals_eq(&pa, &pb), k::principals_eq(&pb, &pa));
            true
        }),
        tg("ap_options_authorization_data into an Authenticator", |b| {
            let opts = u32::from_le_bytes([
                b.first().copied().unwrap_or(0),
                b.get(1).copied().unwrap_or(0),
                b.get(2).copied().unwrap_or(0),
                b.get(3).copied().unwrap_or(0),
            ]);
            let Ok(ad) = k::ap_options_authorization_data(opts) else {
                return false;
            };
            let a = k::Authenticator {
                crealm: kfix::REALM.into(),
                cname: k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"]),
                cksum: None,
                // (`encode` takes a `cusec` of a million or more and `decode` refuses it back: see
                // `kerberos_authenticator_encodes_a_cusec_it_cannot_decode`.)
                cusec: opts % 1_000_000,
                ctime: kfix::time("20260601120000Z"),
                subkey: None,
                seq_number: Some(opts),
                authorization_data: Some(ad),
            };
            let enc = a.encode().expect("encode");
            assert_eq!(k::Authenticator::decode(&enc), Ok(a));
            true
        }),
        tg(
            "process_tgs_rep_probing_usage9 (RC4 subkey, AES subkey, none)",
            move |b| {
                let mut any = false;
                match k::process_tgs_rep_probing_usage9(b, &tgt, &rc4) {
                    Ok((_, outcome)) => {
                        assert!(matches!(outcome, k::Usage9Outcome::Opened(_)));
                        any = true;
                    }
                    Err(_) => {}
                }
                // An AES subkey and no subkey: no trial, so an outcome other than NotApplicable is wrong.
                for p in [&aes_params, &{
                    let mut n = rc4b.clone();
                    n.subkey = None;
                    n
                }] {
                    if let Ok((_, outcome)) = k::process_tgs_rep_probing_usage9(b, &tgt2, p) {
                        assert_eq!(outcome, k::Usage9Outcome::NotApplicable);
                        any = true;
                    }
                }
                any
            },
        ),
        tg(
            "GssContext::unwrap: nothing consumed on failure",
            move |b| {
                let mut any = false;
                let pick = (seed_of(b) % 6) as usize;
                let mut rx = gss_receiver();
                match rx.unwrap(b) {
                    Err(_) => {
                        // The refusal left the sequence number alone: a genuine token still opens.
                        assert!(
                            rx.unwrap(&wraps[pick]).is_ok(),
                            "a failed unwrap consumed the sequence number"
                        );
                    }
                    Ok(_) => {
                        any = true;
                        // Success consumed it: the same genuine token is now a replay.
                        assert!(rx.unwrap(&wraps[pick]).is_err(), "a replayed token opened");
                    }
                }
                let mut rx = gss_receiver();
                if rx.unwrap_sealed(b).is_err() {
                    assert!(
                        rx.unwrap_sealed(&wraps[0]).is_ok(),
                        "a refused sealed unwrap consumed the sequence number"
                    );
                }
                let mut rx = gss_receiver();
                if rx.verify_mic(b, b"hello world").is_err() {
                    assert!(
                        rx.verify_mic(&mic, b"hello world").is_ok(),
                        "a failed verify_mic consumed the sequence number"
                    );
                }
                any
            },
        ),
        tg(
            "GssContext::unwrap with EC and RRC forged (both rotations)",
            move |b| {
                // Take the input as a token when it has the Wrap header; else take a genuine one.
                let base: Vec<u8> = if b.len() >= 16 && b[..2] == [0x05, 0x04] {
                    b.to_vec()
                } else {
                    wraps2[(seed_of(b) % 6) as usize].clone()
                };
                let s = seed_of(b);
                let mut any = false;
                let n = base.len();
                let values = [
                    0u16,
                    1,
                    12,
                    16,
                    28,
                    44,
                    60,
                    (n - 16) as u16,
                    n as u16,
                    0xffff,
                ];
                for j in 0..6u64 {
                    let r = s
                        .rotate_left((j * 11) as u32)
                        .wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let (ec, rrc) = (values[(r % 10) as usize], values[((r >> 8) % 10) as usize]);
                    let mut t = base.clone();
                    t[4..6].copy_from_slice(&ec.to_be_bytes());
                    t[6..8].copy_from_slice(&rrc.to_be_bytes());
                    let mut rx = gss_receiver();
                    if rx.unwrap(&t).is_ok() {
                        any = true;
                    } else {
                        assert!(
                            rx.unwrap(&wraps2[0]).is_ok(),
                            "a failed unwrap consumed the sequence number"
                        );
                    }
                }
                let _ = &mic2;
                any
            },
        ),
    ]
}

fn kerberos_more_seeds(group: u8) -> Vec<Vec<u8>> {
    let f = kfix::fixture();
    if group == 1 {
        return f.rc4_reps.clone();
    }
    let (wraps, mic) = gss_pristine();
    if group == 2 {
        let mut v = wraps;
        v.push(mic);
        return v;
    }
    let mut v: Vec<Vec<u8>> = vec![f.messages[5].clone(), f.messages[6].clone()];
    let skew = k::KerbErrorData {
        data_type: k::KERB_AP_ERR_TYPE_SKEW_RECOVERY,
        data_value: None,
    }
    .encode()
    .expect("data");
    let ext = k::KerbExtError {
        status: 0xC000_006D,
        reserved: 0,
        flags: 1,
    };
    let ext_data = k::KerbErrorData {
        data_type: k::KERB_ERR_TYPE_EXTENDED,
        data_value: Some(ext.encode().to_vec()),
    }
    .encode()
    .expect("data");
    v.push(skew.clone());
    v.push(ext_data.clone());
    v.push(ext.encode().to_vec());
    for (code, data) in [
        (k::KRB_AP_ERR_SKEW, Some(skew)),
        (k::KRB_AP_ERR_SKEW, None),
        (k::KDC_ERR_PREAUTH_REQUIRED, f.messages.get(15).cloned()),
        (0x0f, Some(ext_data)),
        (k::KDC_ERR_WRONG_REALM, None),
    ] {
        v.push(krb_error_with(code, data).encode().expect("error"));
    }
    v
}

#[test]
fn sweep_kerberos_more_errors_names_and_ap_options() {
    sweep_seeds(
        "kerberos_more_errors",
        kerberos_more_seeds(0),
        150,
        targets_kerberos_more(0),
    );
}

#[test]
fn sweep_kerberos_more_tgs_rep_usage9_trial() {
    sweep_seeds(
        "kerberos_more_usage9",
        kerberos_more_seeds(1),
        25,
        capped(targets_kerberos_more(1), 2048),
    );
}

#[test]
fn sweep_kerberos_more_gss_unwrap() {
    sweep_seeds(
        "kerberos_more_gss",
        kerberos_more_seeds(2),
        10,
        capped(targets_kerberos_more(2), 2048),
    );
}

/// `Authenticator::encode` takes a `cusec` of a million or more (a `u32` field) and `decode` refuses
/// it with `Microseconds range`: the encoder writes what the decoder rejects. Not a panic; reported
/// in the notes. This pins the current behaviour so a change either way is noticed.
#[test]
fn kerberos_authenticator_encodes_a_cusec_it_cannot_decode() {
    let a = k::Authenticator {
        crealm: kfix::REALM.into(),
        cname: k::PrincipalName::new(k::name_type::PRINCIPAL, &["alice"]),
        cksum: None,
        cusec: 1_000_000,
        ctime: kfix::time("20260601120000Z"),
        subkey: None,
        seq_number: None,
        authorization_data: None,
    };
    let enc = a.encode();
    if let Ok(enc) = enc {
        assert!(
            k::Authenticator::decode(&enc).is_err(),
            "decode now takes a cusec of 1 000 000"
        );
    }
}

/// The classification functions on every error code the specifications name, with e-data absent,
/// empty, and malformed: nothing panics and the kind follows the code.
#[test]
fn kerberos_error_classification_for_every_code() {
    for code in (-3..130).chain([0x7fff, i32::MAX, i32::MIN]) {
        for data in [
            None,
            Some(Vec::new()),
            Some(vec![0x30, 0x00]),
            Some(vec![0x30]),
            Some(vec![0xff; 40]),
        ] {
            let e = krb_error_with(code, data.clone());
            let kind = e.classify();
            if data.is_none() || code != k::KDC_ERR_PREAUTH_REQUIRED {
                assert!(kind.is_ok(), "code {code} data {data:?}");
            }
            let _ = e.kerb_error_data();
            let _ = e.kerb_ext_error();
            let _ = e.skew_retry_time();
        }
    }
}

// ----- credssp over Kerberos -----------------------------------------------------------------------

mod kcs {
    //! A CredSSP client with the Kerberos mechanism and the acceptor of tests/kerberos_credssp.rs, cut
    //! down to what produces the two server messages the sweep mutates.
    use super::kfix::{confounder as conf_for, key as key_of};
    use rdpkit::credssp::{
        AuthInputs, CredSsp, CredSspConfig, Credentials, KerberosConfig, KerberosOid, TsRequest,
        client_binding_hash, server_binding_hash,
    };
    use rdpkit::kerberos::{
        ApRep, ApReq, ApReqParams, Authenticator, EncApRepPart, EncryptedData, EncryptionKey,
        GssContext, KerberosTime, PrincipalName, TOK_AP_REP, Ticket, build_ap_req, gss_flag,
        gss_frame, gss_unframe, name_type, usage,
    };
    use rdpkit::spnego::{
        NegState, NegTokenResp, NegotiationToken, decode_initial_context_token,
        decode_negotiation_token,
    };

    const CUSEC: u32 = 31_337;
    const CLIENT_SEQ: u32 = 0x0102_0304;
    const SERVER_SEQ: u32 = 0x0a0b_0c0d;

    fn ctime() -> KerberosTime {
        KerberosTime::from_unix(1_780_315_200).unwrap()
    }

    fn public_key() -> Vec<u8> {
        (0..70u8)
            .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
            .collect()
    }

    pub struct Flow {
        pub version: u32,
        pub etype: i32,
        pub isub: Option<EncryptionKey>,
        pub session: EncryptionKey,
        pub ticket: Ticket,
        pub r1: Vec<u8>,
        pub r2: Vec<u8>,
    }

    impl Flow {
        pub fn config(&self) -> KerberosConfig {
            let ap_req = build_ap_req(
                &ApReqParams {
                    ticket: &self.ticket,
                    session_key: &self.session,
                    crealm: "EXAMPLE.COM",
                    cname: &PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
                    ctime: ctime(),
                    cusec: CUSEC,
                    subkey: self.isub.as_ref(),
                    seq_number: CLIENT_SEQ,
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
            KerberosConfig {
                ap_req,
                session_key: self.session.clone(),
                subkey: self.isub.clone(),
                ctime: ctime(),
                cusec: CUSEC,
                seq_number: CLIENT_SEQ,
                oid: KerberosOid::Microsoft,
                confounders: [[0x11; 16], [0x22; 16]],
            }
        }

        pub fn client(&self) -> CredSsp {
            CredSsp::new(CredSspConfig {
                version: self.version,
                credentials: Credentials::new("DOM", "alice", "pw-not-real"),
                workstation: "WS".into(),
                ntlm_version: None,
                server_public_key: public_key(),
                client_nonce: [0x5a; 32],
                auth_inputs: AuthInputs {
                    client_challenge: [0; 8],
                    random_session_key: [0; 16],
                    current_time: 0,
                    flags: None,
                    with_mic: false,
                },
            })
            .unwrap()
            .with_kerberos(self.config())
        }
    }

    /// Run the exchange once against the acceptor and keep the two server messages.
    pub fn flow(version: u32, etype: i32, init_sub: bool, acc_sub: bool) -> Flow {
        let service_key = key_of(etype, 90);
        let session = key_of(etype, 100);
        let ticket = Ticket {
            realm: "EXAMPLE.COM".into(),
            sname: PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"]),
            enc_part: EncryptedData {
                etype,
                kvno: Some(3),
                cipher: service_key
                    .encrypt(2, &conf_for(etype, 7), session.expose_value())
                    .unwrap(),
            },
        };
        let mut f = Flow {
            version,
            etype,
            isub: init_sub.then(|| key_of(etype, 130)),
            session: session.clone(),
            ticket,
            r1: Vec::new(),
            r2: Vec::new(),
        };
        let mut c = f.client();
        let first = TsRequest::decode(&c.start().unwrap()).unwrap();
        // The acceptor, step 1: read the AP-REQ, answer with the AP-REP and a MIC.
        let init = decode_initial_context_token(&first.nego_tokens.as_ref().unwrap()[0]).unwrap();
        let mech_list = init.mech_list_der().unwrap();
        let g = gss_unframe(init.mech_token.as_ref().unwrap()).unwrap();
        let ap = ApReq::decode(&g.message).unwrap();
        let sess = EncryptionKey::new(
            ap.ticket.enc_part.etype,
            service_key
                .decrypt(2, &ap.ticket.enc_part.cipher)
                .unwrap()
                .into_vec(),
        );
        let auth = Authenticator::decode(
            &sess
                .decrypt(usage::AP_REQ_AUTH, &ap.authenticator.cipher)
                .unwrap(),
        )
        .unwrap();
        let asub = acc_sub.then(|| key_of(etype, 140));
        let base = asub
            .clone()
            .or_else(|| auth.subkey.clone())
            .unwrap_or_else(|| sess.clone());
        let mut ctx = GssContext::new(
            base,
            false,
            asub.is_some(),
            u64::from(SERVER_SEQ),
            u64::from(auth.seq_number.unwrap()),
        )
        .unwrap();
        let mic = ctx.get_mic(&mech_list).unwrap();
        let part = EncApRepPart {
            ctime: ctime(),
            cusec: auth.cusec,
            subkey: asub.clone(),
            seq_number: Some(SERVER_SEQ),
        };
        let rep = ApRep {
            enc_part: EncryptedData {
                etype: sess.keytype,
                kvno: None,
                cipher: sess
                    .encrypt(
                        usage::AP_REP_ENC_PART,
                        &conf_for(sess.keytype, 10),
                        &part.encode().unwrap(),
                    )
                    .unwrap(),
            },
        };
        let token = NegTokenResp {
            neg_state: Some(NegState::AcceptIncomplete),
            supported_mech: Some(g.mech.clone()),
            response_token: Some(gss_frame(&g.mech, TOK_AP_REP, &rep.encode().unwrap()).unwrap()),
            mech_list_mic: Some(mic),
        }
        .encode()
        .unwrap();
        let mut r1 = TsRequest::new(version);
        r1.nego_tokens = Some(vec![token]);
        f.r1 = r1.encode().unwrap();
        // Step 2: the client's MIC and `pubKeyAuth`, answered with the server's `pubKeyAuth`.
        let second_bytes = c.receive(&f.r1).unwrap();
        let second = TsRequest::decode(&second_bytes).unwrap();
        if let Some(t) = &second.nego_tokens {
            let NegotiationToken::Resp(r) = decode_negotiation_token(&t[0]).unwrap() else {
                panic!("not a NegTokenResp");
            };
            ctx.verify_mic(&r.mech_list_mic.unwrap(), &mech_list)
                .unwrap();
        }
        let got = ctx.unwrap(&second.pub_key_auth.unwrap()).unwrap();
        let pk = public_key();
        let reply = if second.version >= 5 {
            let nonce = second.client_nonce.unwrap();
            assert_eq!(got, client_binding_hash(&nonce, &pk));
            server_binding_hash(&nonce, &pk).to_vec()
        } else {
            rdpkit::credssp::public_key_plus_one(&pk)
        };
        let mut r2 = TsRequest::new(second.version);
        r2.pub_key_auth = Some(ctx.wrap(&reply, true, &[0x33; 16]).unwrap());
        f.r2 = r2.encode().unwrap();
        // The whole flow completes: the fixture is genuine.
        let mut c = f.client();
        c.start().unwrap();
        c.receive(&f.r1).unwrap();
        c.receive(&f.r2).unwrap();
        assert!(c.is_complete());
        f
    }
}

fn targets_credssp_kerberos(f: Arc<kcs::Flow>) -> Vec<Target> {
    let f2 = Arc::clone(&f);
    vec![
        tg("CredSsp (Kerberos) first server message", move |b| {
            let mut c = f.client();
            c.start().expect("start");
            let first = c.receive(b);
            if first.is_err() {
                assert!(!c.is_complete());
                // The state machine does not recover from a refusal.
                assert!(c.receive(b).is_err());
                assert!(
                    c.receive(&f.r1).is_err(),
                    "a genuine reply was taken after a refusal"
                );
            }
            first.is_ok()
        }),
        tg("CredSsp (Kerberos) second server message", move |b| {
            let mut c = f2.client();
            c.start().expect("start");
            c.receive(&f2.r1).expect("the genuine first reply");
            let second = c.receive(b);
            if second.is_err() {
                assert!(!c.is_complete());
                assert!(
                    c.receive(&f2.r2).is_err(),
                    "a genuine reply was taken after a refusal"
                );
            }
            second.is_ok()
        }),
    ]
}

fn credssp_kerberos_sweep(module: &'static str, version: u32, etype: i32, isub: bool, asub: bool) {
    let f = Arc::new(kcs::flow(version, etype, isub, asub));
    let seeds = vec![f.r1.clone(), f.r2.clone()];
    // Two seeds of about 700 octets and a client built per case: a small budget of random buffers.
    sweep_seeds(module, seeds, 40, capped(targets_credssp_kerberos(f), 4096));
}

#[test]
fn sweep_credssp_kerberos_v6_aes256_both_subkeys() {
    credssp_kerberos_sweep("credssp_kerberos_v6", 6, 18, true, true);
}

#[test]
fn sweep_credssp_kerberos_v5_aes128_no_subkeys() {
    credssp_kerberos_sweep("credssp_kerberos_v5", 5, 17, false, false);
}

#[test]
fn sweep_credssp_kerberos_v2_acceptor_subkey_only() {
    credssp_kerberos_sweep("credssp_kerberos_v2", 2, 18, false, true);
}

// ----- fastpath: encrypted input and its count octets --------------------------------------------

fn fastpath_input_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for (fips, secure, count, len) in [
        (false, false, 1u8, 4usize),
        (false, true, 15, 20),
        (true, false, 3, 9),
        (true, true, 0, 30),
        (false, false, 0, 200),
        (false, false, 7, 140),
    ] {
        let signature = Some([count.wrapping_mul(17), 1, 2, 3, 4, 5, 6, 7]);
        let pdu = InputPdu {
            security: fastpath::Security {
                secure_checksum: secure,
                fips: fips.then_some(fastpath::FipsInfo {
                    version: 1,
                    pad_len: 3,
                }),
                signature,
            },
            num_events: count,
            events: (0..len).map(|i| i as u8 ^ 0x5a).collect(),
        };
        v.push(pdu.encode().expect("encrypted input pdu"));
    }
    for n in [1u8, 15, 16, 255] {
        let pdu = InputPdu {
            security: fastpath::Security::default(),
            num_events: n,
            events: vec![0u8; usize::from(n) * 2],
        };
        v.push(pdu.encode().expect("input pdu"));
    }
    v
}

/// What `InputPdu::decode` must keep true of whatever it takes.
fn fastpath_input_checks(b: &[u8], fips: bool) -> bool {
    let Ok((v, used)) = InputPdu::decode(b, fips) else {
        return false;
    };
    assert!(used <= b.len());
    assert_eq!(
        fastpath::pdu_length(b),
        Ok(used),
        "decode and pdu_length disagree"
    );
    if v.security.signature.is_some() {
        // The cipher is not here, so the events cannot be read.
        assert!(
            v.decoded_events().is_err(),
            "encrypted events were read as plain text"
        );
        assert!(
            v.num_events <= 15,
            "an encrypted PDU claims {} events in the header",
            v.num_events
        );
    }
    assert_eq!(v.security.fips.is_some(), fips);
    if let Ok(enc) = v.encode() {
        let (w, n) = InputPdu::decode(&enc, fips).expect("decode of this crate's own encoding");
        assert_eq!(n, enc.len());
        assert_eq!(w, v, "decode of the re-encoding differs");
    }
    true
}

fn targets_fastpath_input() -> Vec<Target> {
    vec![tg(
        "InputPdu::decode, count octets and flags rewritten",
        |b| {
            let mut any = false;
            for fips in [false, true] {
                any |= fastpath_input_checks(b, fips);
                if b.is_empty() {
                    continue;
                }
                // The header count (bits 2 to 5) and the two security flags (bits 6, 7) take every
                // value, with the length field left as it is.
                for count in 0..16u8 {
                    for flags in 0..4u8 {
                        let mut m = b.to_vec();
                        m[0] = (m[0] & 0x03) | (count << 2) | (flags << 6);
                        any |= fastpath_input_checks(&m, fips);
                    }
                }
            }
            any
        },
    )]
}

#[test]
fn sweep_fastpath_input_encrypted() {
    sweep_seeds(
        "fastpath_input",
        fastpath_input_seeds(),
        400,
        targets_fastpath_input(),
    );
}

// ----- security: RSA public key blobs and certificates of extreme lengths --------------------------

fn rsa_blob(
    bitlen: u32,
    keylen: u32,
    datalen: u32,
    exponent: u32,
    modulus: &[u8],
    pad: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"RSA1");
    for w in [keylen, bitlen, datalen, exponent] {
        v.extend_from_slice(&w.to_le_bytes());
    }
    v.extend_from_slice(modulus);
    v.extend_from_slice(pad);
    v
}

fn rsa_cert(key_blob: &[u8], key_len_field: u16, sig: &[u8], sig_len_field: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&6u16.to_le_bytes());
    v.extend_from_slice(&key_len_field.to_le_bytes());
    v.extend_from_slice(key_blob);
    v.extend_from_slice(&8u16.to_le_bytes());
    v.extend_from_slice(&sig_len_field.to_le_bytes());
    v.extend_from_slice(sig);
    v
}

#[test]
fn security_rsa_blob_and_certificate_extreme_lengths() {
    let mut rng = Rng::new(0x5EC0);
    let mut accepted = 0usize;
    let mut cases = 0usize;
    let exps = [0u32, 1, 2, 3, 0x10001, 0x8000_0000, u32::MAX];
    let mut bitlens: Vec<u32> = (0..=4200).step_by(8).collect();
    bitlens.extend([
        1,
        7,
        9,
        511,
        513,
        2047,
        2049,
        0x7fff_fff8,
        0x8000_0000,
        0xffff_fff8,
        u32::MAX,
        u32::MAX - 7,
    ]);
    for &bitlen in &bitlens {
        let bytes = (bitlen / 8) as usize;
        let real = if bytes <= 300 { bytes } else { 0 };
        // The lengths the structure demands, and each one forged off by one or to an extreme.
        let exact = (bitlen / 8).wrapping_add(8);
        let exact_data = (bitlen / 8).wrapping_sub(1);
        for (keylen, datalen) in [
            (exact, exact_data),
            (exact.wrapping_add(1), exact_data),
            (exact, exact_data.wrapping_add(1)),
            (exact.wrapping_sub(1), exact_data),
            (0, 0),
            (u32::MAX, u32::MAX),
        ] {
            let modulus: Vec<u8> = (0..real).map(|_| rng.byte() | 1).collect();
            for &e in &exps[..4] {
                for pad in [&[0u8; 8][..], &[0, 0, 0, 0, 0, 0, 0, 1][..], &[][..]] {
                    let blob = rsa_blob(bitlen, keylen, datalen, e, &modulus, pad);
                    cases += 1;
                    if let Ok(key) = RsaPublicKey::from_blob(&blob) {
                        accepted += 1;
                        // A key that is accepted must be usable on operands of every size.
                        for n in [0usize, 1, key.modulus().len(), key.modulus().len() + 1, 300] {
                            let input: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                            if let Ok(out) = key.public_op(&input) {
                                assert_eq!(out.len(), key.modulus().len());
                            }
                        }
                        let _ = key.encrypt_client_random(&[0x42; 32]);
                        let _ = key.bit_len();
                    }
                }
            }
        }
    }
    assert!(
        accepted > 20 && cases > 5000,
        "{accepted} accepted of {cases}"
    );
    // Exponents and moduli of the degenerate kinds, on a size that is accepted.
    for e in exps {
        for fill in [0u8, 1, 0xff, 0x80] {
            for last in [0u8, 1, 0x80, 0xff] {
                let mut m = vec![fill; 64];
                m[63] = last;
                let blob = rsa_blob(512, 72, 63, e, &m, &[0; 8]);
                if let Ok(key) = RsaPublicKey::from_blob(&blob) {
                    for input in [vec![0u8; 64], vec![0xff; 64], vec![1], vec![]] {
                        let _ = key.public_op(&input);
                    }
                }
            }
        }
    }
    // Certificates around a good key: the two length fields take every extreme.
    let good_modulus: Vec<u8> = (0..64).map(|i| (i as u8) | 1).collect();
    let good = rsa_blob(512, 72, 63, 0x10001, &good_modulus, &[0; 8]);
    let sigs: [&[u8]; 5] = [&[1; 64], &[1; 72], &[], &[0; 64], &[1; 65]];
    let lens = [
        0u16, 1, 63, 64, 65, 71, 72, 73, 0x7fff, 0x8000, 0xfffe, 0xffff,
    ];
    let mut parsed = 0usize;
    for kl in lens {
        for sl in lens {
            for sig in sigs {
                let c = rsa_cert(&good, kl, sig, sl);
                parsed += usize::from(ProprietaryCertificate::parse(&c).is_ok());
            }
        }
    }
    // The matching lengths are the only parse that may succeed.
    for sig in sigs {
        let c = rsa_cert(&good, good.len() as u16, sig, sig.len() as u16);
        if let Ok(cert) = ProprietaryCertificate::parse(&c) {
            let _ = cert.verify_signature();
            parsed += 1;
        }
    }
    assert!(parsed >= 2, "{parsed}");
}

// ----- session: skip channel join, multitransport response, wiping the client random ------------

#[test]
fn sweep_session_skip_channel_join() {
    install();
    let packets = flow::skip_server_packets();
    assert_eq!(
        drive_with(flow::new_skip_session, &packets.concat(), usize::MAX).state,
        session::State::Active,
        "the skip-channel-join stream no longer reaches Active"
    );
    let mut s = flow::new_skip_session();
    s.feed(&packets.concat()).expect("stream");
    let (events, sent) = flow::drain(&mut s);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, session::Event::ChannelsConnected)),
        "no ChannelsConnected after the skip"
    );
    assert!(
        events
            .iter()
            .filter(|e| matches!(e, session::Event::ChannelJoined { .. }))
            .count()
            >= 4,
        "every channel counts as joined"
    );
    assert_ne!(sent.len(), 0);
    sweep_session_stream(
        "session (skip channel join)",
        &packets,
        flow::new_skip_session,
        "Session::feed skip channel join (whole stream)",
        "Session::feed skip channel join (one octet at a time = whole)",
    );
}

/// The skip is agreed only when both sides set their flag (3.2.5.3.8): the four pairings, whole and
/// one octet at a time. Only a client that offered and a server that agreed skip the joins; a
/// server that agrees to what was not offered leaves a session whose joins are never answered.
#[test]
fn session_skip_channel_join_negotiation_matrix() {
    let normal = flow::server_packets();
    let skip = flow::skip_server_packets();
    let cases: [(&str, fn() -> Session, &Vec<Vec<u8>>, bool); 4] = [
        (
            "plain client, plain server",
            flow::new_session,
            &normal,
            true,
        ),
        (
            "skip client, plain server",
            flow::new_skip_session,
            &normal,
            true,
        ),
        (
            "skip client, skip server",
            flow::new_skip_session,
            &skip,
            true,
        ),
        ("plain client, skip server", flow::new_session, &skip, false),
    ];
    for (name, new, packets, active) in cases {
        for step in [usize::MAX, 1, 3, 17] {
            let out = drive_with(new, &packets.concat(), step);
            assert_eq!(
                out.state == session::State::Active,
                active,
                "{name}, step {step}: {:?} {:?}",
                out.state,
                out.err
            );
            assert_eq!(out.err.is_none(), active, "{name}, step {step}");
        }
    }
}

/// Every prefix of the server stream (whole packets), then the calls added since the first waves:
/// the multitransport response in every state, the client random wiped, a multitransport request
/// answered once the session is active. Nothing panics; what is queued and what is refused follow
/// the state.
#[test]
fn session_multitransport_response_and_random_wiping_in_every_state() {
    use rdpkit::redirect::{InitiateMultitransportResponse, MultitransportResult};
    for (label, new, packets) in [
        (
            "plain",
            flow::new_session as fn() -> Session,
            flow::server_packets(),
        ),
        (
            "skip",
            flow::new_skip_session as fn() -> Session,
            flow::skip_server_packets(),
        ),
        (
            "standard",
            flow::new_std_session as fn() -> Session,
            flow::std_server_packets().0,
        ),
    ] {
        for k in 0..=packets.len() {
            let mut s = new();
            let mut failed = false;
            for p in &packets[..k] {
                if s.feed(p).is_err() {
                    failed = true;
                    break;
                }
            }
            let _ = flow::drain(&mut s);
            let state = s.state();
            assert_eq!(
                state == session::State::Failed,
                failed,
                "{label} prefix {k}"
            );
            for (request_id, result) in [
                (0u32, MultitransportResult::Ok),
                (u32::MAX, MultitransportResult::Abort),
                (0x8000_0000, MultitransportResult::Ok),
            ] {
                let r = s.send_multitransport_response(&InitiateMultitransportResponse {
                    request_id,
                    result,
                });
                let (_, sent) = flow::drain(&mut s);
                match r {
                    Ok(()) => {
                        assert!(
                            !failed,
                            "{label} prefix {k}: a failed session queued a response"
                        );
                        assert_eq!(sent.len(), 1, "{label} prefix {k}: {} packets", sent.len());
                        assert_eq!(sent[0][0], 0x03, "a TPKT");
                    }
                    Err(_) => assert!(
                        sent.is_empty(),
                        "{label} prefix {k}: a refused response queued a packet"
                    ),
                }
            }
            // The array is wiped whether the call succeeds or not, and wiping twice is harmless.
            for _ in 0..2 {
                let mut random = [0xa5u8; 32];
                let _ = s.provide_client_random_wiping(&mut random);
                assert_eq!(
                    random, [0u8; 32],
                    "{label} prefix {k}: the random was not wiped"
                );
                let _ = flow::drain(&mut s);
            }
            if failed {
                assert!(
                    s.send_multitransport_response(&InitiateMultitransportResponse {
                        request_id: 1,
                        result: MultitransportResult::Ok
                    })
                    .is_err()
                );
            }
        }
        // A multitransport request after the stream is an event, and its answer is queued once.
        let mut s = new();
        for p in &packets {
            s.feed(p).expect("stream");
        }
        let _ = flow::drain(&mut s);
        if s.state() == session::State::Active {
            s.feed(&flow::multitransport_request_packet(0x1234_5678))
                .expect("request");
            let (events, _) = flow::drain(&mut s);
            let id = events.iter().find_map(|e| match e {
                session::Event::Multitransport(r) => Some(r.request_id),
                _ => None,
            });
            if let Some(id) = id {
                assert_eq!(id, 0x1234_5678);
                s.send_multitransport_response(&InitiateMultitransportResponse {
                    request_id: id,
                    result: MultitransportResult::Abort,
                })
                .expect("answer");
                assert_eq!(flow::drain(&mut s).1.len(), 1);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Third wave: x509, screen, preconnect, capability profiles, FIPS, framebuffer caps, bounded
// PBKDF2, and sessions with the pre-connection PDU and FIPS
// ---------------------------------------------------------------------------------------------

mod third {
    use super::*;
    use rdpkit::egfx::{CodecId, Color32, PixelFormat, Point16, Rect16, Segment, WireToSurface1};
    use rdpkit::info;
    use rdpkit::kerberos::crypto as kcrypto;
    use rdpkit::preconnect::{self, PreconnectionPdu};
    use rdpkit::screen::{self, PointerState, Screen, Unsupported};
    use rdpkit::security::EncryptionPolicy;
    use rdpkit::security::{Des, TripleDes};
    use rdpkit::session::Event;
    use rdpkit::session::{CapabilityProfile, CodecSelection, LargePointerSize};
    use rdpkit::update::SurfaceBits;
    use rdpkit::update::{
        ColorPointer, ExBitmapData, FrameAction, LargePointer, NewPointer, Point,
    };
    use rdpkit::x509::{Certificate, ChainError, ServerCertificateChain, validate_chain};

    /// Run `target` over every input `produce` hands out, under the harness's checks (panic, one
    /// second, 64 MiB, watchdog), and assert that nothing was found. Returns the case count.
    fn run_inputs(
        label: &'static str,
        mut target: Target,
        produce: &mut dyn FnMut(&mut dyn FnMut(&[u8])),
    ) -> usize {
        install();
        let slot = Arc::new(Mutex::new(Slot {
            label: label.to_string(),
            input: Vec::new(),
            start: Instant::now(),
            active: false,
        }));
        WATCH.lock().expect("watch").push(Arc::clone(&slot));
        let mut f = Findings::default();
        produce(&mut |b| {
            run_case(label, &mut target, &slot, &mut f, b, false);
        });
        println!("[{label}] {} cases, slowest case {:?}", f.cases, f.slowest);
        let mut bad = String::new();
        for ((t, kind), (input, count, detail)) in &f.by_key {
            writeln!(
                bad,
                "  {t}: {kind} x{count}: {detail}\n    first input ({} bytes): {}",
                input.len(),
                hex(input)
            )
            .expect("string");
        }
        assert!(bad.is_empty(), "robustness findings in {label}:\n{bad}");
        f.cases
    }

    // -----------------------------------------------------------------------------------------
    // x509
    // -----------------------------------------------------------------------------------------

    // Copied from tests/x509.rs (generated by openssl there; see that file).
    const X509_ROOT: &str = concat!(
        "308201ee30820157a003020102020203e9300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
        "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
        "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f",
        "6f7430819f300d06092a864886f70d010101050003818d0030818902818100b8636525a703e2d86d917c456449e5c3a70936",
        "0c46eb96ed2899d78acfdcd009ccae9d76fff3edfde27d8e47be2750c9121c64a83b2d8433dbecbbb8b13ada19be5d35aa2e",
        "4103a0228d6c98cd52df65cb1239d510374249174203574272298bbfc41480661c264f346d79365b346e161870cbac62b691",
        "5b7010e5f516eb03030203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404030201",
        "06300d06092a864886f70d01010b050003818100a4e67fbae7f02fb475f6693266ec8910b9502a0b7923f9593aef13021206",
        "a4e26c7887f0016ec991d34d68b5c6cbff1df4c8da651404e603890d75637e42e085fa71b237b9ac0fa5392ca5eca115a06f",
        "ecc8305ab64651e2d7fd107ea0b61137eabf8dcd76a982a24dae4f8967b5fd0a7c5fef860cce0eb6075b4033201a79ac"
    );

    const X509_INTER: &str = concat!(
        "308201f930820162a003020102020203ea300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
        "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3331303130",
        "313030303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c115465737420496e",
        "7465726d65646961746530819f300d06092a864886f70d010101050003818d0030818902818100dc42e5f3cf0c15d66384b6",
        "d72155b6cc09f75df67469b80d1bf960e227942b55dedd2538cc273bc84afc35d90b1203949d1d4b52d559a49bb284a63114",
        "a4e2978e683e55ca648df0350549e5fc1f21deafd6b2866428cf82928e7adac3c0e6825d245c52604cd10e32d3557a8fd02a",
        "776b5d9cf66bf12c7d140e64237ae0748b0203010001a326302430120603551d130101ff040830060101ff020101300e0603",
        "551d0f0101ff040403020106300d06092a864886f70d01010b0500038181004ee322a29f916d8b7bee24ba6292d2b7fbae8e",
        "49107f08da8235cba7e95a4b2be0c0cf91c9eda298d313064ba6012948d84950aedb0147d7febae37852dfc78c429e064896",
        "3863ca54dd0f3d19ba29b98093c13a9de9d45ed3fa5ca5b669a21d140d39fa377fbdfac31648596120b92897bceb34d40a43",
        "aba4d7216e69d29870"
    );

    const X509_LEAF: &str = concat!(
        "308202323082019ba003020102020203eb300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b69",
        "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323630363031303030303030",
        "5a170d3237303630313030303030305a303131143012060355040a0c0b7264706b697420746573743119301706035504030c",
        "107264702e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c9637b6e",
        "42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15",
        "dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448",
        "c4b7efeaed577a54343a6cb94a301f61f0421564c85d18310203010001a3583056300c0603551d130101ff04023000300e06",
        "03551d0f0101ff0404030205a030130603551d25040c300a06082b0601050507030130210603551d11041a30188210726470",
        "2e6578616d706c652e746573748704c0000207300d06092a864886f70d01010b05000381810096410fdcf600ad0eacafffc5",
        "59dbc2b01144f005e82cd5c08772a981274f4c6cf749c1d58aad25ed97be3a75ac2050435a7dd94259468826067e67705a69",
        "8e1a0e87d04cd971b2344595420b2c67946997b8686e0cd43667e8e06afcc46d451b7690f28c5c41c5e2f35c224ab276b726",
        "e41d044f7946eb2c55e93c2b10574c2d"
    );

    const X509_LEAF_SHA1: &str = concat!(
        "3082027f308201e8a00302010202021092300d06092a864886f70d0101050500303231143012060355040a0c0b7264706b69",
        "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323631323033303533393239",
        "5a170d3335303231393035333932395a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c",
        "11736861312e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c19f5e",
        "82ff9b877c1dd378bde661b4346209272a54aa4a3fe83e113f7dc59a26c8838de675460e6556150d330d1680d51fcee2d51d",
        "648d7eb013ac7914fad70dd8c398c2453c235de6fc9c848cfbf1db0085aff6a6360395d6cd21f44f1b60c9b285c4d4e5774c",
        "d830fe68d0cd5502dff16131fb239fa4c557a00361276203650203010001a381a33081a0300e0603551d0f0101ff04040302",
        "05a030130603551d25040c300a06082b06010505070301301b0603551d110414301282107264702e6578616d706c652e7465",
        "7374301d0603551d0e04160414d6987311a23d0eb32c031e73ce120064857dc1c2303d0603551d2304363034a12ea42c302a",
        "31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f6f74820203ea300d0609",
        "2a864886f70d0101050500038181008509c64598a6b25e7924da314ee8e1290e981414b695df840c1aa6e8e0c45f3d7a7fe4",
        "550f7fc8d2379b94ae6e5b752e5177de654fb082720947190b87c6a3fc20dfcc354e6185ec0fbb837096ea2583277f38d47c",
        "3f99f27be636ea1a2a8e9f71be705d9412fa980fc758a8674156ed1b25bc65c90b47324b08e9e9eaa57755"
    );

    const X509_LEAF_CRIT: &str = concat!(
        "308201f030820159a00302010202014d300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b6974",
        "2074657374311a301806035504030c115465737420496e7465726d656469617465301e170d3236303630313030303030305a",
        "170d3237303630313030303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c11",
        "637269742e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c94ea70b",
        "3141b5822bc5547a74bd007f3c47fd4470c630a9ed0c61054eccd34b911f688102715fa74da345c1a73fb0ed0268abb03992",
        "c8bca92dfe99a14b6a629564b4f9d3d7344625a6f37b60ef1ef8a6c3e29303f2152c92b28b1deea17b3a7f2fe4f43d4890f6",
        "23cd7cc13aaa4a534a81b55396273f71060158d5add1a2db0203010001a3163014301206092b06010401868d1f010101ff04",
        "020500300d06092a864886f70d01010b050003818100707d8a26c49ccbbba59880fab83f9614489e1238782750b8809c6c0e",
        "0d143609f52d3e294af80aa335f366ac4ec72da00f2244d4e162488cb014239792e47c7cd372c1c35b450aab74b301a7a815",
        "4a596f6a809d703ec265f2998dddc245bc0b612d3f7c802c709f41c9b363e657b01219dcab2e1e8a4450248bf6e0c546b59c"
    );

    const X509_NO_BC: &str = concat!(
        "308201c53082012ea003020102020203f1300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
        "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
        "313030303030305a302631143012060355040a0c0b7264706b69742074657374310e300c06035504030c054e6f2042433081",
        "9f300d06092a864886f70d010101050003818d0030818902818100bf19379cd4aafa9c4fb4362da51f6da16cdbde441e9e7a",
        "cfb15fc19bde1b51b4a2c08c863a912941edafcb020af91119e793d7293fc8a401f0aa4ac2c0a24c2fdd7205bb08df88dd7a",
        "f790fe145a44560fe7cb59668d16ca55425f7baec62dd9203ebc2acbf2ca9f12bf8b593a9d5abb61eff13984445d6976049e",
        "94f26b5c190203010001300d06092a864886f70d01010b0500038181004d3d3530df6a9b0776c54bf98e787dbf4545b553e7",
        "db5346147cad422a16b4e2c7262aaa97ce488116f0c1ccba5665385f0aebd5968a50a697c6856866656497a25dfeffd3e3bf",
        "8f90ab6132e0ab31047588250379cb17357bb7bb80ae12fdf6ab07fbfd1ad19fd8800c5cbfc8cc923f906142bb072e04fc5d",
        "746f80c6f645d1"
    );

    fn x509_hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|c| u8::try_from((c as char).to_digit(16).expect("hex")).expect("digit"))
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    fn x509_ders() -> Vec<Vec<u8>> {
        [
            X509_ROOT,
            X509_INTER,
            X509_LEAF,
            X509_LEAF_SHA1,
            X509_LEAF_CRIT,
            X509_NO_BC,
        ]
        .iter()
        .map(|h| x509_hex(h))
        .collect()
    }

    const T_2026_12_02: i64 = 1_796_169_600;

    /// A `SERVER_CERTIFICATE` as tests/x509.rs builds it (MS-RDPBCGR 2.2.1.4.3.1, MS-RDPELE
    /// 2.2.1.4.2).
    fn container(dw_version: u32, certs: &[Vec<u8>], padding: usize) -> Vec<u8> {
        let mut v = dw_version.to_le_bytes().to_vec();
        v.extend_from_slice(&u32::try_from(certs.len()).expect("small").to_le_bytes());
        for c in certs {
            v.extend_from_slice(&u32::try_from(c.len()).expect("small").to_le_bytes());
            v.extend_from_slice(c);
        }
        v.resize(v.len() + padding, 0);
        v
    }

    fn days_in(month: u8, year: u16) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
            _ => 28,
        }
    }

    /// Everything a caller can do with a parsed certificate; whatever parses must be internally
    /// sane.
    fn exercise_cert(der: &[u8]) -> bool {
        exercise_cert_with(der, true)
    }

    /// `verify` adds the signature check under the certificate's own key (an RSA operation).
    fn exercise_cert_with(der: &[u8], verify: bool) -> bool {
        let Ok(c) = Certificate::parse(der) else {
            return false;
        };
        let _ = c.issuer.summary();
        let _ = c.subject.summary();
        let _ = format!("{:?} {:?}", c.issuer, c.subject);
        let _ = c.issuer.der();
        let _ = c.subject.is_empty();
        for t in [&c.not_before, &c.not_after] {
            let _ = t.to_unix();
            let _ = t.to_string();
            assert!(
                (1..=12).contains(&t.month)
                    && t.day >= 1
                    && t.day <= days_in(t.month, t.year)
                    && t.hour < 24
                    && t.minute < 60
                    && t.second < 60,
                "a parsed time is not a calendar time: {t}"
            );
        }
        let _ = c.is_self_issued();
        let _ = c.signature_algorithm();
        if let Ok(p) = c.rsa_key_parts() {
            let _ = p.to_public_key();
        }
        if verify {
            if let Ok(k) = c.public_key() {
                let _ = c.verify_signature(&k);
            }
        }
        assert!(
            (1..=3).contains(&c.version),
            "certificate version {}",
            c.version
        );
        true
    }

    fn chain_of(parts: &[&[u8]], anchors: &[&[u8]], now: i64, known: &[Vec<u8>]) -> bool {
        match validate_chain(parts, anchors, now) {
            Ok(r) => {
                assert!(r.anchor < anchors.len(), "anchor index {}", r.anchor);
                // The path counts the anchor.
                assert!(r.path_len <= parts.len() + 1, "path length {}", r.path_len);
                // Every certificate of a validated chain is a known-good one: a certificate that
                // is not one of the six real ones (a mutant) never validates.
                for p in parts {
                    // The anchor itself is trusted by being the anchor: its octets are not checked.
                    if *p != anchors[r.anchor] && !known.iter().any(|k| k.as_slice() == *p) {
                        let near = known
                            .iter()
                            .find(|k| {
                                k.len().abs_diff(p.len()) < 12 && k[..8] == p[..8.min(p.len())]
                            })
                            .map_or(0, |k| {
                                k.iter()
                                    .zip(p.iter())
                                    .position(|(a, b)| a != b)
                                    .unwrap_or(k.len().min(p.len()))
                            });
                        panic!(
                            "a mutated certificate validated: {} octets, first difference from a real one at {near}: {}",
                            p.len(),
                            hex(&p[near.saturating_sub(6)..(near + 12).min(p.len())])
                        );
                    }
                }
                true
            }
            Err(e) => {
                let _ = e.to_string();
                false
            }
        }
    }

    fn targets_x509() -> Vec<Target> {
        let known = x509_ders();
        let (root, inter, leaf) = (known[0].clone(), known[1].clone(), known[2].clone());
        let (known_a, known_b, known_c) = (known.clone(), known.clone(), known.clone());
        let (root_b, inter_b, leaf_b) = (root.clone(), inter.clone(), leaf.clone());
        let root_c = root.clone();
        vec![
            tg("Certificate::parse + accessors", |b| {
                exercise_cert_with(b, false)
            }),
            tg("ServerCertificateChain parse/encode/validate", move |b| {
                let Ok(c) = ServerCertificateChain::parse(b) else {
                    return false;
                };
                let wire = c.encode().expect("a parsed chain encodes");
                assert_eq!(
                    ServerCertificateChain::parse(&wire).expect("re-parse"),
                    c,
                    "parse(encode(c)) differs"
                );
                let _ = c.server_certificate();
                let _ = c.server_public_key();
                for now in [T_2026_12_02, i64::MIN] {
                    let _ = c.validate(&[&root_c], now);
                    let _ = c.validate(&[], now);
                }
                let _ = c.certificates().len();
                true
            }),
            tg("validate_chain with the input as one member", move |b| {
                let mut any = false;
                for now in [T_2026_12_02, i64::MAX] {
                    any |= chain_of(&[b], &[b], now, &known_a);
                    any |= chain_of(&[b], &[&root], now, &known_a);
                    any |= chain_of(&[&root, &inter, b], &[&root], now, &known_a);
                    any |= chain_of(&[b, &inter, &leaf], &[&root], now, &known_a);
                    any |= chain_of(&[&root, b, &leaf], &[&root], now, &known_a);
                    any |= chain_of(&[&root, &inter, &leaf], &[b], now, &known_a);
                }
                any
            }),
            tg(
                "validate_chain of the input as a SERVER_CERTIFICATE",
                move |b| {
                    // A whole mutated container: the members the container yields go to
                    // `validate_chain` against the real root.
                    let Ok(c) = ServerCertificateChain::parse(b) else {
                        return false;
                    };
                    let members: Vec<&[u8]> = c.certificates().iter().map(Vec::as_slice).collect();
                    chain_of(&members, &[&root_b], T_2026_12_02, &known_b)
                        | chain_of(&members, &[&inter_b, &leaf_b], T_2026_12_02, &known_c)
                },
            ),
        ]
    }

    #[test]
    fn sweep_x509() {
        let ders = x509_ders();
        let mut targets = targets_x509();
        let validate = targets.split_off(2);
        let container_target = targets.pop().expect("container target");
        let cert_target = targets.pop().expect("certificate target");
        // One certificate and one container: every mutation of each (about 30,000 cases a seed in
        // a debug build, a third of a millisecond each).
        sweep_seeds(
            "x509 certificate",
            vec![ders[0].clone()],
            60,
            vec![cert_target],
        );
        sweep_seeds(
            "x509 container",
            vec![container(2, &[ders[0].clone(), ders[1].clone()], 16)],
            60,
            vec![container_target],
        );
        // Chain validation does RSA operations per case (milliseconds each in a debug build): the
        // targets that validate see random buffers that start like the seeds, not every mutation.
        // The single-octet mutations of a chain are covered by their own test.
        let seeds = vec![
            ders[0].clone(),
            ders[2].clone(),
            container(2, &[ders[0].clone(), ders[1].clone(), ders[2].clone()], 20),
        ];
        for t in validate {
            let name = t.name;
            let label: &'static str = if name.contains("SERVER_CERTIFICATE") {
                "x509 validate (container, random)"
            } else {
                "x509 validate (certificate, random)"
            };
            run_inputs(label, t, &mut |f| {
                random_cases(&seeds, 0x0509, 1500, &mut |b, _| f(b));
                for s in &seeds {
                    f(s);
                    f(&s[..s.len() / 2]);
                }
            });
        }
    }

    // ----- a small DER tree, to forge lengths, tags, times and OIDs -----

    #[derive(Clone)]
    struct Der {
        tag: u8,
        /// Content of a primitive; empty for a constructed node.
        body: Vec<u8>,
        kids: Vec<Der>,
        constructed: bool,
    }

    fn der_len(buf: &[u8]) -> Option<(usize, usize)> {
        let l0 = *buf.get(1)?;
        if l0 < 0x80 {
            return Some((2, usize::from(l0)));
        }
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | usize::from(*buf.get(2 + i)?);
        }
        Some((2 + n, v))
    }

    /// Parse `buf` as a whole sequence of TLVs; `None` unless every octet is used.
    fn der_tree(buf: &[u8], depth: usize) -> Option<Vec<Der>> {
        let mut out = Vec::new();
        let mut p = 0;
        while p < buf.len() {
            let tag = buf[p];
            let (hdr, len) = der_len(&buf[p..])?;
            let end = p.checked_add(hdr)?.checked_add(len)?;
            let content = buf.get(p + hdr..end)?;
            // Only a node that is taken apart is `constructed`: below the depth limit the content
            // stays as it is.
            let constructed = tag & 0x20 != 0 && depth < 16;
            let mut node = Der {
                tag,
                body: Vec::new(),
                kids: Vec::new(),
                constructed,
            };
            if constructed {
                node.kids = der_tree(content, depth + 1)?;
            } else if tag == 0x03 && content.first() == Some(&0) && depth < 16 && len > 1 {
                // A BIT STRING that holds a whole DER structure (a SubjectPublicKeyInfo key).
                match der_tree(&content[1..], depth + 1) {
                    Some(k) if !k.is_empty() => {
                        node.kids = k;
                        node.constructed = true;
                    }
                    _ => node.body = content.to_vec(),
                }
            } else if tag == 0x04 && depth < 16 && !content.is_empty() {
                match der_tree(content, depth + 1) {
                    Some(k) if !k.is_empty() => {
                        node.kids = k;
                        node.constructed = true;
                    }
                    _ => node.body = content.to_vec(),
                }
            } else {
                node.body = content.to_vec();
            }
            out.push(node);
            p = end;
        }
        Some(out)
    }

    #[derive(Clone, Copy, PartialEq)]
    enum LenForm {
        Minimal,
        /// One redundant long-form octet (`81 05`, `83 00 01 00`).
        Padded,
        /// `0x80` and an end-of-contents marker.
        Indefinite,
        Plus(i64),
        Fixed(u32),
    }

    fn put_len(out: &mut Vec<u8>, len: usize, form: LenForm) {
        let n = u32::try_from(len).expect("small");
        match form {
            LenForm::Minimal => put_min(out, u64::from(n)),
            LenForm::Padded => {
                if n < 0x80 {
                    out.extend_from_slice(&[0x81, n as u8]);
                } else if n < 0x100 {
                    out.extend_from_slice(&[0x82, 0, n as u8]);
                } else {
                    out.extend_from_slice(&[0x83, 0, (n >> 8) as u8, n as u8]);
                }
            }
            LenForm::Indefinite => out.push(0x80),
            LenForm::Plus(d) => put_min(out, u64::try_from((i64::from(n) + d).max(0)).expect("n")),
            LenForm::Fixed(v) => put_min(out, u64::from(v)),
        }
    }

    fn put_min(out: &mut Vec<u8>, n: u64) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let bytes = n.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (8 - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
    }

    /// Serialise with every length minimal, except for the node numbered `target` (pre-order)
    /// which gets `form`, and with the tag of node `tag_at` replaced by `tag`.
    fn ser(
        nodes: &[Der],
        counter: &mut usize,
        target: usize,
        form: LenForm,
        tag_at: usize,
        tag: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for n in nodes {
            let me = *counter;
            *counter += 1;
            let content = if n.constructed {
                let mut inner = ser(&n.kids, counter, target, form, tag_at, tag);
                // BIT STRING / OCTET STRING wrappers keep their leading octet.
                if n.tag == 0x03 {
                    inner.insert(0, 0);
                }
                inner
            } else {
                n.body.clone()
            };
            if me == tag_at {
                out.extend_from_slice(tag);
            } else {
                out.push(n.tag);
            }
            let f = if me == target { form } else { LenForm::Minimal };
            put_len(&mut out, content.len(), f);
            out.extend_from_slice(&content);
            if me == target && form == LenForm::Indefinite {
                out.extend_from_slice(&[0, 0]);
            }
        }
        out
    }

    fn count_nodes(nodes: &[Der]) -> usize {
        nodes.iter().map(|n| 1 + count_nodes(&n.kids)).sum()
    }

    /// Visit every primitive node with `f(tag, &mut body)` on a copy of the tree.
    fn leaves(nodes: &mut [Der], counter: &mut usize, f: &mut dyn FnMut(usize, &mut Der)) {
        for n in nodes {
            let me = *counter;
            *counter += 1;
            if n.constructed {
                leaves(&mut n.kids, counter, f);
            } else {
                f(me, n);
            }
        }
    }

    fn reser(nodes: &[Der]) -> Vec<u8> {
        let mut c = 0;
        ser(nodes, &mut c, usize::MAX, LenForm::Minimal, usize::MAX, &[])
    }

    #[test]
    fn x509_der_tree_reserialises_the_real_certificates_byte_for_byte() {
        for der in x509_ders() {
            let tree = der_tree(&der, 0).expect("tree");
            assert_eq!(reser(&tree), der, "the forging helper is not faithful");
            assert!(count_nodes(&tree) > 30);
        }
    }

    #[test]
    fn x509_forged_lengths_tags_times_and_oids() {
        let ders = x509_ders();
        let known = ders.clone();
        let (root, inter, leaf) = (ders[0].clone(), ders[1].clone(), ders[2].clone());
        let run = Target {
            name: "Certificate::parse + validate_chain on forged DER",
            run: Box::new(move |b| {
                let ok = exercise_cert(b);
                let _ = chain_of(&[&root, &inter, b], &[&root], T_2026_12_02, &known);
                let _ = chain_of(&[b], &[b], T_2026_12_02, &known);
                let _ = chain_of(&[&leaf], &[b], T_2026_12_02, &known);
                ok
            }),
        };
        let tags: [&[u8]; 24] = [
            &[0x00],
            &[0x01],
            &[0x02],
            &[0x03],
            &[0x04],
            &[0x05],
            &[0x06],
            &[0x0c],
            &[0x13],
            &[0x16],
            &[0x17],
            &[0x18],
            &[0x30],
            &[0x31],
            &[0x80],
            &[0x81],
            &[0xa0],
            &[0xa1],
            &[0xa2],
            &[0xa3],
            &[0xff],
            &[0x1f, 0x05],
            &[0x1f, 0x81, 0x05],
            &[0x3f, 0x00],
        ];
        let forms = [
            LenForm::Padded,
            LenForm::Indefinite,
            LenForm::Plus(1),
            LenForm::Plus(-1),
            LenForm::Plus(127),
            LenForm::Plus(0x7fff),
            LenForm::Fixed(0),
            LenForm::Fixed(0x7f),
            LenForm::Fixed(0x80),
            LenForm::Fixed(0xffff),
            LenForm::Fixed(0x00ff_ffff),
            LenForm::Fixed(u32::MAX),
        ];
        let known_len = ders.len();
        let cases = run_inputs("x509 forged DER", run, &mut |f| {
            for der in &ders {
                let tree = der_tree(der, 0).expect("tree");
                let n = count_nodes(&tree);
                for target in 0..n {
                    for form in forms {
                        let mut c = 0;
                        f(&ser(&tree, &mut c, target, form, usize::MAX, &[]));
                    }
                    for tag in tags {
                        let mut c = 0;
                        f(&ser(
                            &tree,
                            &mut c,
                            usize::MAX,
                            LenForm::Minimal,
                            target,
                            tag,
                        ));
                    }
                }
            }
        });
        assert!(cases > known_len * 500, "{cases}");
    }

    /// Time strings: every position takes the characters that break a digit string, the length
    /// takes the neighbouring legal and illegal forms, and the fields take their boundary values.
    #[test]
    fn x509_time_field_mutations() {
        let ders = x509_ders();
        let known = ders.clone();
        let run = tg("Certificate::parse on forged times", move |b| {
            let ok = exercise_cert(b);
            let _ = chain_of(
                &[&known[0], &known[1], b],
                &[&known[0]],
                T_2026_12_02,
                &known,
            );
            ok
        });
        let fields: [&str; 16] = [
            "000101000000Z",
            "991231235959Z",
            "490101000000Z",
            "500101000000Z",
            "261301000000Z",
            "260001000000Z",
            "260132000000Z",
            "260230000000Z",
            "240229000000Z",
            "230229000000Z",
            "260101240000Z",
            "260101006000Z",
            "260101000060Z",
            "260101000061Z",
            "260101000000+0100",
            "2601010000Z",
        ];
        let gen_fields: [&str; 8] = [
            "20260101000000Z",
            "99991231235959Z",
            "00000101000000Z",
            "20261301000000Z",
            "20260229000000Z",
            "21000229000000Z",
            "20000229000000Z",
            "20260101000000.5Z",
        ];
        run_inputs("x509 times", run, &mut |f| {
            for der in &ders {
                let mut tree = der_tree(der, 0).expect("tree");
                let mut times = Vec::new();
                leaves(&mut tree, &mut 0, &mut |i, n| {
                    if n.tag == 0x17 || n.tag == 0x18 {
                        times.push(i);
                    }
                });
                assert!(times.len() >= 2, "a validity period has two times");
                for &at in &times {
                    let mut variants: Vec<(u8, Vec<u8>)> = Vec::new();
                    for s in fields {
                        variants.push((0x17, s.as_bytes().to_vec()));
                        variants.push((0x18, s.as_bytes().to_vec()));
                    }
                    for s in gen_fields {
                        variants.push((0x18, s.as_bytes().to_vec()));
                        variants.push((0x17, s.as_bytes().to_vec()));
                    }
                    // Per position: characters that are not digits, or are the wrong digits.
                    let mut cur = Vec::new();
                    leaves(&mut tree.clone(), &mut 0, &mut |i, n| {
                        if i == at {
                            cur = n.body.clone();
                        }
                    });
                    for pos in 0..cur.len() {
                        for ch in [b'0', b'9', b':', b'/', b'A', b' ', 0x00, 0xff, b'Z', b'-'] {
                            let mut v = cur.clone();
                            v[pos] = ch;
                            variants.push((if cur.len() == 13 { 0x17 } else { 0x18 }, v));
                        }
                    }
                    // Lengths: cut and extended.
                    for l in 0..=cur.len() + 3 {
                        let mut v = cur.clone();
                        v.resize(l, b'0');
                        variants.push((if cur.len() == 13 { 0x17 } else { 0x18 }, v));
                    }
                    for (tag, body) in variants {
                        let mut t = tree.clone();
                        leaves(&mut t, &mut 0, &mut |i, n| {
                            if i == at {
                                n.tag = tag;
                                n.body = body.clone();
                            }
                        });
                        f(&reser(&t));
                    }
                }
            }
        });
    }

    /// Object identifiers: every content octet takes every value (the signature algorithm and
    /// extension identifiers decide what the parser believes), and the lengths shrink and grow.
    #[test]
    fn x509_oid_mutations() {
        let ders = x509_ders();
        let known = ders.clone();
        let run = tg("Certificate::parse on forged OIDs", move |b| {
            let ok = exercise_cert(b);
            let _ = chain_of(
                &[&known[0], &known[1], b],
                &[&known[0]],
                T_2026_12_02,
                &known,
            );
            ok
        });
        run_inputs("x509 oids", run, &mut |f| {
            for (n, der) in ders.iter().enumerate() {
                let tree = der_tree(der, 0).expect("tree");
                let mut oids = Vec::new();
                leaves(&mut tree.clone(), &mut 0, &mut |i, node| {
                    if node.tag == 0x06 {
                        oids.push((i, node.body.clone()));
                    }
                });
                assert!(oids.len() > 5, "{}", oids.len());
                let oids_first = oids[0].0;
                for (at, body) in oids {
                    for pos in 0..body.len() {
                        // Every value for the first identifier of the real root (its signature algorithm), a
                        // spread for the rest.
                        let values: Vec<u8> = if n == 0 && at == oids_first {
                            (0..=255).collect()
                        } else {
                            vec![0x00, 0x01, 0x2a, 0x55, 0x7f, 0x80, 0x81, 0xff]
                        };
                        for v in values {
                            let mut t = tree.clone();
                            leaves(&mut t, &mut 0, &mut |i, node| {
                                if i == at {
                                    node.body[pos] = v;
                                }
                            });
                            f(&reser(&t));
                        }
                    }
                    for l in [0usize, 1, 2, body.len() + 1, body.len() + 8] {
                        let mut t = tree.clone();
                        leaves(&mut t, &mut 0, &mut |i, node| {
                            if i == at {
                                node.body.resize(l, 0x55);
                            }
                        });
                        f(&reser(&t));
                    }
                }
            }
        });
    }

    /// Every octet value at every position of the two smallest real certificates, and every
    /// position of the others for a spread of values.
    #[test]
    fn x509_every_octet_value_of_the_real_certificates() {
        let ders = x509_ders();
        let run = tg("Certificate::parse, every octet value", move |b| {
            exercise_cert_with(b, false)
        });
        run_inputs("x509 octets", run, &mut |f| {
            for (n, der) in ders.iter().enumerate().take(3) {
                let mut buf = der.clone();
                for i in 0..der.len() {
                    // Mutating a content octet of the first (smallest) certificate takes every
                    // value; the others, every 5th position.
                    if n > 0 && i % 5 != 0 {
                        continue;
                    }
                    for v in 0..=255u8 {
                        if v != der[i] {
                            buf[i] = v;
                            f(&buf);
                        }
                    }
                    buf[i] = der[i];
                }
            }
        });
    }

    /// A `SERVER_CERTIFICATE` with a huge `NumCertBlobs` or `cbCert`, every combination.
    #[test]
    fn x509_container_forged_counts_and_sizes() {
        let ders = x509_ders();
        let nums = [
            0u32,
            1,
            2,
            3,
            199,
            200,
            201,
            255,
            256,
            65_535,
            1 << 20,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
        ];
        let cbs = [0u32, 1, 2, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1, u32::MAX];
        let run = tg("ServerCertificateChain::parse forged counts", |b| {
            ServerCertificateChain::parse(b).is_ok()
        });
        run_inputs("x509 container", run, &mut |f| {
            let base = container(2, &[ders[0].clone(), ders[1].clone()], 16);
            for dw in [0u32, 1, 2, 3, 0x8000_0002, 0x8000_0001, u32::MAX] {
                for n in nums {
                    for cb in cbs {
                        let mut b = base.clone();
                        b[..4].copy_from_slice(&dw.to_le_bytes());
                        b[4..8].copy_from_slice(&n.to_le_bytes());
                        b[8..12].copy_from_slice(&cb.to_le_bytes());
                        f(&b);
                        // The second blob's size.
                        let at = 12 + ders[0].len();
                        b[at..at + 4].copy_from_slice(&cb.to_le_bytes());
                        f(&b);
                    }
                }
            }
            // Many tiny blobs: a count of 200 and 201 with the bytes really present.
            for n in [2usize, 199, 200, 201, 250] {
                for pad in [0usize, 8 + 4 * n, 8 + 4 * n + 1, 7] {
                    let certs = vec![vec![0x30, 0x00]; n];
                    f(&container(2, &certs, pad));
                }
            }
        });
        // The 200-certificate chain is accepted and 201 is not, and the limits do not move.
        let certs = vec![vec![0x30, 0x00]; 200];
        assert!(ServerCertificateChain::parse(&container(2, &certs, 8 + 800)).is_ok());
        let certs = vec![vec![0x30, 0x00]; 201];
        assert!(ServerCertificateChain::parse(&container(2, &certs, 8 + 804)).is_err());
        assert!(ServerCertificateChain::new(false, vec![vec![1]; 1]).is_err());
        assert!(ServerCertificateChain::new(false, vec![vec![1]; 201]).is_err());
        assert!(ServerCertificateChain::new(false, vec![vec![1], vec![]]).is_err());
    }

    // ----- chains: a mutated member never validates; the real chain does -----

    #[test]
    fn x509_every_single_octet_mutation_of_a_chain_member_is_refused() {
        let ders = x509_ders();
        let (root, inter, leaf) = (&ders[0], &ders[1], &ders[2]);
        // Control: the real chain validates, so a refusal below means something.
        let ok = validate_chain(&[root, inter, leaf], &[root], T_2026_12_02).expect("real chain");
        assert_eq!(ok.path_len, 3, "{ok:?}");
        let mut accepted = Vec::new();
        let mut cases = 0usize;
        for (member, original) in [(1usize, inter), (2, leaf)] {
            let mut buf = original.clone();
            for i in 0..original.len() {
                for v in [
                    0x00u8,
                    0x01,
                    0x7f,
                    0x80,
                    0xfe,
                    0xff,
                    original[i] ^ 0x01,
                    original[i] ^ 0x80,
                ] {
                    if v == original[i] {
                        continue;
                    }
                    buf[i] = v;
                    cases += 1;
                    let chain: Vec<&[u8]> = if member == 1 {
                        vec![root, &buf, leaf]
                    } else {
                        vec![root, inter, &buf]
                    };
                    if validate_chain(&chain, &[root], T_2026_12_02).is_ok() {
                        accepted.push((member, i, v));
                    }
                }
                buf[i] = original[i];
            }
        }
        println!(
            "[x509 mutated chains] {cases} cases, {} accepted",
            accepted.len()
        );
        assert!(
            accepted.is_empty(),
            "a certificate with one octet changed validated: (member, offset, value) {accepted:?}"
        );
        // Every prefix of every member, and every position dropped.
        for member in [0usize, 1, 2] {
            for n in 0..ders[member].len() {
                let mut chain = [ders[0].clone(), ders[1].clone(), ders[2].clone()];
                chain[member].truncate(n);
                let c: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
                assert!(validate_chain(&c, &[root], T_2026_12_02).is_err());
                let mut chain = [ders[0].clone(), ders[1].clone(), ders[2].clone()];
                chain[member].remove(n);
                let c: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
                assert!(validate_chain(&c, &[root], T_2026_12_02).is_err());
            }
        }
        // Reordered, repeated, missing members, extreme `now`.
        let orders: [&[usize]; 10] = [
            &[2, 1, 0],
            &[0, 2],
            &[1, 2],
            &[2],
            &[0, 1],
            &[0, 0, 0],
            &[2, 2],
            &[0, 1, 1, 2],
            &[0, 1, 2, 2],
            &[],
        ];
        for o in orders {
            let c: Vec<&[u8]> = o.iter().map(|i| ders[*i].as_slice()).collect();
            for now in [T_2026_12_02, i64::MIN, i64::MAX, 0, -1, 1 << 40] {
                let _ = validate_chain(&c, &[root], now);
                let _ = validate_chain(&c, &[], now);
            }
        }
        assert!(matches!(
            validate_chain(&[], &[root], 0),
            Err(ChainError::EmptyChain)
        ));
        let long: Vec<&[u8]> = vec![leaf.as_slice(); 201];
        assert!(matches!(
            validate_chain(&long, &[root], 0),
            Err(ChainError::ChainTooLong)
        ));
        let many: Vec<&[u8]> = vec![root.as_slice(); 200];
        let _ = validate_chain(&many, &[root], T_2026_12_02);
    }

    // ----- signatures: malleable paddings, Bleichenbacher, out of range representatives -----

    /// The big-endian octets of `n` as little-endian 32-bit limbs.
    fn limbs(be: &[u8]) -> Vec<u32> {
        let mut v: Vec<u32> = be
            .rchunks(4)
            .map(|c| c.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)))
            .collect();
        while v.len() > 1 && v.last() == Some(&0) {
            v.pop();
        }
        v
    }

    fn big_mul(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = vec![0u32; a.len() + b.len()];
        for (i, x) in a.iter().enumerate() {
            let mut carry = 0u64;
            for (j, y) in b.iter().enumerate() {
                let t = u64::from(out[i + j]) + u64::from(*x) * u64::from(*y) + carry;
                out[i + j] = t as u32;
                carry = t >> 32;
            }
            out[i + b.len()] = carry as u32;
        }
        while out.len() > 1 && out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    fn big_cmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
        let (mut a, mut b) = (a.to_vec(), b.to_vec());
        while a.len() > 1 && a.last() == Some(&0) {
            a.pop();
        }
        while b.len() > 1 && b.last() == Some(&0) {
            b.pop();
        }
        a.len()
            .cmp(&b.len())
            .then_with(|| a.iter().rev().cmp(b.iter().rev()))
    }

    fn be_from_limbs(l: &[u32], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for x in l.iter().rev() {
            out.extend_from_slice(&x.to_be_bytes());
        }
        while out.len() > len && out[0] == 0 {
            out.remove(0);
        }
        while out.len() < len {
            out.insert(0, 0);
        }
        out
    }

    /// The smallest `s` with `s^3 >= x` (`x` big-endian).
    fn cube_root_ceil(x: &[u8]) -> Vec<u32> {
        let target = limbs(x);
        let mut s = vec![0u32; target.len() / 2 + 2];
        for bit in (0..(s.len() * 32)).rev() {
            s[bit / 32] |= 1 << (bit % 32);
            let c = big_mul(&big_mul(&s, &s), &s);
            if big_cmp(&c, &target) == std::cmp::Ordering::Greater {
                s[bit / 32] &= !(1 << (bit % 32));
            }
        }
        // `s` is the floor; round up.
        let c = big_mul(&big_mul(&s, &s), &s);
        if big_cmp(&c, &target) == std::cmp::Ordering::Less {
            let mut i = 0;
            loop {
                if i == s.len() {
                    s.push(1);
                    break;
                }
                let (v, o) = s[i].overflowing_add(1);
                s[i] = v;
                if !o {
                    break;
                }
                i += 1;
            }
        }
        s
    }

    const DI_SHA1: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    const DI_SHA256: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];

    /// Rebuild `der` with its signature replaced by `sig` (a certificate whose outer length and
    /// BIT STRING are re-encoded): the TBS and the algorithm identifier are the original's.
    fn resign(der: &[u8], sig: &[u8]) -> Vec<u8> {
        let c = Certificate::parse(der).expect("certificate");
        let off = |part: &[u8]| part.as_ptr() as usize - der.as_ptr() as usize;
        let tbs_end = off(c.tbs) + c.tbs.len();
        let sig_at = off(c.signature_value);
        // The BIT STRING header sits before the signature: tag, length, unused-bits octet.
        let hdr = if c.signature_value.len() >= 0x80 {
            4
        } else {
            3
        };
        let alg = &der[tbs_end..sig_at - hdr];
        let mut inner = c.tbs.to_vec();
        inner.extend_from_slice(alg);
        inner.push(0x03);
        put_min(&mut inner, (sig.len() + 1) as u64);
        inner.push(0);
        inner.extend_from_slice(sig);
        let mut out = vec![0x30];
        put_min(&mut out, inner.len() as u64);
        out.extend_from_slice(&inner);
        out
    }

    fn emsa(di: &[u8], hash: &[u8], k: usize, pad_ff: usize) -> Vec<u8> {
        let mut em = vec![0x00, 0x01];
        em.extend(std::iter::repeat_n(0xff, pad_ff));
        em.push(0x00);
        em.extend_from_slice(di);
        em.extend_from_slice(hash);
        assert!(em.len() <= k, "{} > {k}", em.len());
        em
    }

    #[test]
    fn x509_signature_padding_forgeries_are_refused() {
        // A 512-bit key whose private half this file holds (the MS-RDPBCGR 4.8 example).
        let private = sec_private();
        let public = RsaPublicKey::new(&unhex(SEC_MODULUS), 0x0001_0001).expect("key");
        let k = public.modulus().len();
        assert_eq!(k, 64);
        let ders = x509_ders();
        let sign = |em_be: &[u8]| -> Vec<u8> {
            let mut le = em_be.to_vec();
            le.reverse();
            // A block not below the modulus cannot be signed: it stands as its own signature.
            match private.private_op(&le) {
                Ok(mut s) => {
                    s.resize(k, 0);
                    s.reverse();
                    s
                }
                Err(_) => em_be.to_vec(),
            }
        };
        for (which, der, di, hash_of) in [
            (
                "sha1",
                &ders[3],
                &DI_SHA1[..],
                (|t: &[u8]| security::sha1(t).to_vec()) as fn(&[u8]) -> Vec<u8>,
            ),
            (
                "sha256",
                &ders[2],
                &DI_SHA256[..],
                (|t: &[u8]| credssp::crypto::sha256(t).to_vec()) as fn(&[u8]) -> Vec<u8>,
            ),
        ] {
            let tbs = Certificate::parse(der).expect("parse").tbs.to_vec();
            let hash = hash_of(&tbs);
            let proper_pad = k - 3 - di.len() - hash.len();
            let wrong = hash_of(b"another message");
            let other_di: &[u8] = if which == "sha1" {
                &DI_SHA256
            } else {
                &DI_SHA1
            };
            let other_hash = if which == "sha1" {
                credssp::crypto::sha256(&tbs).to_vec()
            } else {
                security::sha1(&tbs).to_vec()
            };
            let mut flipped = hash.clone();
            flipped[0] ^= 1;
            // The control: a good signature verifies under this key.
            let good = resign(der, &sign(&emsa(di, &hash, k, proper_pad)));
            let parsed = Certificate::parse(&good).expect("re-signed certificate parses");
            assert_eq!(
                parsed.verify_signature(&public),
                Ok(()),
                "{which}: the control signature does not verify (helper is wrong)"
            );
            // No digest algorithm parameters (`NULL` omitted): a known leniency of other verifiers.
            let mut di_no_null = di.to_vec();
            di_no_null.drain(di.len() - 4..di.len() - 2);
            di_no_null[1] -= 2;
            di_no_null[3] -= 2;
            let mut di_len_plus = di.to_vec();
            di_len_plus[1] += 1;
            let mut ff_fe = emsa(di, &hash, k, proper_pad);
            ff_fe[5] = 0xfe;
            let mut zero_in_pad = emsa(di, &hash, k, proper_pad);
            zero_in_pad[7] = 0x00;
            let mut type2 = emsa(di, &hash, k, proper_pad);
            type2[1] = 0x02;
            let mut no_lead = emsa(di, &hash, k, proper_pad);
            no_lead[0] = 0x01;
            let mut trailing = emsa(di, &hash, k, proper_pad - 3);
            trailing.extend_from_slice(&[0xff, 0xff, 0xff]);
            let mut trailing_zero = emsa(di, &hash, k, proper_pad - 1);
            trailing_zero.push(0);
            let short_pad = {
                // Seven 0xff octets instead of the eight the minimum calls for, the rest zero.
                let mut v = emsa(di, &hash, k, 7);
                v.resize(k, 0);
                v
            };
            let mut hash_then_junk = emsa(di, &hash, k, proper_pad - 4);
            hash_then_junk.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            let forged: Vec<(&str, Vec<u8>)> = vec![
                ("wrong hash", emsa(di, &wrong, k, proper_pad)),
                ("flipped hash bit", emsa(di, &flipped, k, proper_pad)),
                ("other digest algorithm", {
                    let pad = k - 3 - other_di.len() - other_hash.len();
                    emsa(other_di, &other_hash, k, pad)
                }),
                ("no NULL in the algorithm identifier", {
                    let pad = k - 3 - di_no_null.len() - hash.len();
                    emsa(&di_no_null, &hash, k, pad)
                }),
                (
                    "DigestInfo length plus one",
                    emsa(&di_len_plus, &hash, k, proper_pad),
                ),
                ("0xfe in the padding", ff_fe),
                ("0x00 inside the padding", zero_in_pad),
                ("block type 2", type2),
                ("no leading 0x00", no_lead),
                ("ff-padding then trailing 0xff", trailing),
                ("trailing zero octet", trailing_zero),
                ("padding shorter than 8", short_pad),
                ("garbage after the hash", hash_then_junk),
                ("all zero", vec![0; k]),
                ("all ones", vec![0xff; k]),
                ("one", {
                    let mut v = vec![0; k];
                    v[k - 1] = 1;
                    v
                }),
            ];
            for (what, em) in &forged {
                let cert = resign(der, &sign(em));
                let parsed = Certificate::parse(&cert).expect("re-signed certificate parses");
                assert!(
                    parsed.verify_signature(&public).is_err(),
                    "{which}: a signature over `{what}` verified"
                );
            }
            // Representatives at and beyond the modulus, and zero, one, n - 1.
            let mut n_be = public.modulus().to_vec();
            n_be.reverse();
            let mut n_minus_1 = n_be.clone();
            *n_minus_1.last_mut().expect("n") -= 1;
            let mut n_plus_1 = n_be.clone();
            *n_plus_1.last_mut().expect("n") += 1;
            let mut one = vec![0u8; k];
            one[k - 1] = 1;
            for (what, s) in [
                ("s = 0", vec![0u8; k]),
                ("s = 1", one),
                ("s = n", n_be.clone()),
                ("s = n - 1", n_minus_1),
                ("s = n + 1", n_plus_1),
                ("s = all ones", vec![0xff; k]),
            ] {
                let cert = resign(der, &s);
                let parsed = Certificate::parse(&cert).expect("parses");
                assert!(
                    parsed.verify_signature(&public).is_err(),
                    "{which}: {what} verified"
                );
            }
            // A signature one octet longer or shorter than the modulus, and the good one with
            // leading zeros added.
            let good_sig = sign(&emsa(di, &hash, k, proper_pad));
            for sig in [
                [&[0u8][..], &good_sig].concat(),
                good_sig[1..].to_vec(),
                good_sig[..k - 1].to_vec(),
                [&good_sig[..], &[0u8]].concat(),
                Vec::new(),
            ] {
                let cert = resign(der, &sig);
                if let Ok(parsed) = Certificate::parse(&cert) {
                    assert!(
                        parsed.verify_signature(&public).is_err(),
                        "{which}: a signature of {} octets verified",
                        sig.len()
                    );
                }
            }
        }
    }

    /// The Bleichenbacher e = 3 forgery: a signature that is the cube root of a block with the
    /// right prefix and garbage after the hash. The issuer key here is the real root's modulus
    /// with exponent 3; no private key is involved.
    #[test]
    fn x509_bleichenbacher_cube_root_forgery_is_refused() {
        let ders = x509_ders();
        let root = Certificate::parse(&ders[0]).expect("root");
        let parts = root.rsa_key_parts().expect("parts");
        let mut modulus_le = parts.modulus_be.to_vec();
        modulus_le.reverse();
        let key3 = RsaPublicKey::new(&modulus_le, 3).expect("a key with exponent 3");
        let k = key3.modulus().len();
        assert_eq!(k, 128);
        let mut forged_count = 0usize;
        for (der, di) in [(&ders[3], &DI_SHA1[..]), (&ders[2], &DI_SHA256[..])] {
            let tbs = Certificate::parse(der).expect("parse").tbs.to_vec();
            let hash = if di.len() == 15 {
                security::sha1(&tbs).to_vec()
            } else {
                credssp::crypto::sha256(&tbs).to_vec()
            };
            for garbage_fill in [0x00u8, 0xff] {
                for pad_ff in [1usize, 2, 3, 8] {
                    // 00 01 ff.. 00 DigestInfo hash garbage...: the forgery needs the garbage
                    // to be wide enough, and it is (128 - 3 - pad - 35 octets).
                    let mut block = emsa(di, &hash, 3 + pad_ff + di.len() + hash.len(), pad_ff);
                    let used = block.len();
                    block.resize(k, garbage_fill);
                    // The cube root of the lowest block with that prefix.
                    let mut low = block.clone();
                    low[used..].fill(0);
                    let mut high = block.clone();
                    high[used..].fill(0xff);
                    let s = cube_root_ceil(&low);
                    let cube = big_mul(&big_mul(&s, &s), &s);
                    // With more padding the garbage is too narrow for a cube to land in it.
                    if big_cmp(&cube, &limbs(&high)) == std::cmp::Ordering::Greater {
                        continue;
                    }
                    forged_count += 1;
                    let sig_be = be_from_limbs(&s, k);
                    let mut sig_le = sig_be.clone();
                    sig_le.reverse();
                    // Prove the forgery is a real one: the public operation yields the prefix.
                    let mut em = key3.public_op(&sig_le).expect("public op");
                    em.resize(k, 0);
                    em.reverse();
                    assert_eq!(&em[..used], &low[..used], "the forged block has the prefix");
                    let cert = resign(der, &sig_be);
                    let parsed = Certificate::parse(&cert).expect("parses");
                    assert!(
                        parsed.verify_signature(&key3).is_err(),
                        "a Bleichenbacher forgery (pad {pad_ff}, fill {garbage_fill:#x}, digest {}) verified",
                        di.len()
                    );
                }
            }
        }
        assert!(
            forged_count >= 4,
            "only {forged_count} forgeries could be built"
        );
        // Moduli and exponents of the degenerate kinds never panic the verifier.
        for e in [0u32, 1, 2, 3, 4, 0x10001, u32::MAX] {
            for fill in [0u8, 1, 0xff, 0x80] {
                for last in [0u8, 1, 0x80, 0xff] {
                    let mut m = vec![fill; 128];
                    m[127] = last;
                    if let Ok(key) = RsaPublicKey::new(&m, e) {
                        for der in &ders {
                            if let Ok(c) = Certificate::parse(der) {
                                let _ = c.verify_signature(&key);
                            }
                        }
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // preconnect (MS-RDPEPS)
    // -----------------------------------------------------------------------------------------

    /// MS-RDPEPS 4, first example.
    const PC_V1: [u8; 16] = [
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x99, 0xc6,
        0xee,
    ];
    /// MS-RDPEPS 4, second example (the name `TestVM` with its NUL).
    const PC_TESTVM: [u8; 32] = [
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x07, 0x00, 0x54, 0x00, 0x65, 0x00, 0x73, 0x00, 0x74, 0x00, 0x56, 0x00, 0x4d, 0x00,
        0x00, 0x00,
    ];
    const PC_GUID: &str = "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB";

    fn pc_hyperv() -> Vec<u8> {
        PreconnectionPdu::hyperv(PC_GUID, true)
            .expect("blob")
            .encode()
            .expect("encode")
    }

    fn targets_preconnect() -> Vec<Target> {
        vec![
            tg(
                "PreconnectionPdu::decode (+ re-encode, decode equal)",
                |b| {
                    let Ok(p) = PreconnectionPdu::decode(b) else {
                        return false;
                    };
                    // A decoded PDU encodes (unless its blob holds a NUL, which decode refuses) and
                    // decodes to itself.
                    let wire = p.encode().expect("a decoded PDU encodes");
                    assert_eq!(PreconnectionPdu::decode(&wire).expect("again"), p);
                    true
                },
            ),
            tg("decode_prefix / v1_only / v2_only", |b| {
                let mut any = false;
                if let Ok((_, used)) = PreconnectionPdu::decode_prefix(b) {
                    assert!(used <= b.len() && used >= preconnect::V1_LEN);
                    any = true;
                }
                let v1 = PreconnectionPdu::decode_v1_only(b);
                let v2 = PreconnectionPdu::decode_v2_only(b);
                // Never both, and together they cover exactly what decode_prefix accepts.
                assert!(!(v1.is_ok() && v2.is_ok()));
                assert_eq!(any, v1.is_ok() || v2.is_ok());
                any
            }),
            tg("decode_size", |b| match preconnect::decode_size(b) {
                Ok(n) => {
                    assert!((preconnect::V1_LEN..=preconnect::MAX_LEN).contains(&n));
                    assert_ne!(n, preconnect::V1_LEN + 1);
                    true
                }
                Err(_) => false,
            }),
        ]
    }

    #[test]
    fn sweep_preconnect() {
        let seeds = vec![PC_V1.to_vec(), PC_TESTVM.to_vec(), pc_hyperv()];
        sweep_seeds("preconnect", seeds, 600, targets_preconnect());
    }

    #[test]
    fn preconnect_forged_cch_pcb_and_sizes() {
        let run = tg("PreconnectionPdu::decode forged cchPCB", |b| {
            PreconnectionPdu::decode(b).is_ok()
        });
        run_inputs("preconnect cch", run, &mut |f| {
            // A V2 PDU of `k` units, with every cchPCB.
            for k in [0usize, 1, 2, 5, 100] {
                let mut base = vec![0u8; 18 + 2 * k];
                let total = u32::try_from(base.len()).expect("small");
                base[..4].copy_from_slice(&total.to_le_bytes());
                base[8] = 2;
                for (i, c) in base[18..].chunks_exact_mut(2).enumerate() {
                    c[0] = b'a' + (i % 26) as u8;
                }
                for cch in 0..=65_535u16 {
                    base[16..18].copy_from_slice(&cch.to_le_bytes());
                    f(&base);
                }
            }
            // The largest PDU, with the extreme values of cchPCB.
            let mut big = vec![b'x'; 18 + 2 * 65_535];
            let n = big.len();
            big[..4].copy_from_slice(&u32::try_from(n).expect("small").to_le_bytes());
            big[4..8].fill(0);
            big[8..12].copy_from_slice(&2u32.to_le_bytes());
            big[12..16].fill(0);
            for i in (18..n).step_by(2) {
                big[i + 1] = 0;
            }
            for cch in [0u16, 1, 2, 65_533, 65_534, 65_535] {
                big[16..18].copy_from_slice(&cch.to_le_bytes());
                f(&big);
            }
            // cbSize of every kind: below, at and above each limit, powers of two, the extremes.
            let mut sizes: Vec<u32> = (0..=40).collect();
            for p in 0..32 {
                sizes.extend([1u32 << p, (1u32 << p) - 1, (1u32 << p) + 1]);
            }
            let max = u32::try_from(preconnect::MAX_LEN).expect("small");
            sizes.extend([max - 1, max, max + 1, max + 2, u32::MAX - 1, u32::MAX]);
            for s in sizes {
                let mut b = vec![0u8; 32];
                b[..4].copy_from_slice(&s.to_le_bytes());
                b[8] = 2;
                f(&b);
                b[8] = 1;
                f(&b);
                let mut c = vec![0u8; usize::try_from(s.min(300)).expect("small")];
                if c.len() >= 4 {
                    c[..4].copy_from_slice(&s.to_le_bytes());
                }
                f(&c);
            }
            // Unpaired surrogates, NULs inside the blob and several trailing NULs.
            for units in [
                &[0xd800u16][..],
                &[0xdc00],
                &[0xdc00, 0xd800],
                &[0xd800, 0xd800],
                &[0x61, 0x00, 0x62],
                &[0x61, 0x00, 0x00],
                &[0x00],
                &[0x00, 0x00],
                &[0xd83d, 0xde00],
                &[0xd83d, 0xde00, 0],
                &[0xfffe, 0xffff],
            ] {
                let total = 18 + 2 * units.len();
                let mut b = vec![0u8; total];
                b[..4].copy_from_slice(&u32::try_from(total).expect("small").to_le_bytes());
                b[8] = 2;
                b[16..18].copy_from_slice(&(units.len() as u16).to_le_bytes());
                for (i, u) in units.iter().enumerate() {
                    b[18 + 2 * i..20 + 2 * i].copy_from_slice(&u.to_le_bytes());
                }
                f(&b);
            }
        });
        // Whatever the builder accepts decodes to itself; the 65535-unit limit is exact.
        let mut rng = Rng::new(0x5eed_0001);
        for _ in 0..300 {
            let n = rng.below(80);
            let pcb: String = (0..n)
                .map(|_| match rng.below(4) {
                    0 => char::from(b'a' + rng.byte() % 26),
                    1 => '\u{20ac}',
                    2 => '\u{1f600}',
                    _ => char::from_u32(0x100 + u32::from(rng.byte())).expect("char"),
                })
                .collect();
            let p = PreconnectionPdu::V2 {
                id: rng.next() as u32,
                pcb,
            };
            let wire = p.encode().expect("encode");
            assert_eq!(PreconnectionPdu::decode(&wire).expect("decode"), p);
            assert_eq!(preconnect::decode_size(&wire).expect("size"), wire.len());
        }
        let fits = PreconnectionPdu::V2 {
            id: 1,
            pcb: "a".repeat(65_534),
        };
        let wire = fits.encode().expect("65534 units and the NUL fit cchPCB");
        assert_eq!(wire.len(), preconnect::MAX_LEN);
        assert_eq!(PreconnectionPdu::decode(&wire).expect("max"), fits);
        let too_long = PreconnectionPdu::V2 {
            id: 1,
            pcb: "a".repeat(65_535),
        };
        let err = too_long
            .encode()
            .expect_err("65535 units plus the NUL do not fit");
        assert!(
            !format!("{err} {err:?}").contains("aaaa"),
            "error text repeats the blob"
        );
        let surrogate_pairs = PreconnectionPdu::V2 {
            id: 1,
            pcb: "\u{1f600}".repeat(32_767),
        };
        assert!(surrogate_pairs.encode().is_ok());
        let two_many = PreconnectionPdu::V2 {
            id: 1,
            pcb: "\u{1f600}".repeat(32_768),
        };
        assert!(two_many.encode().is_err());
        // The blob never reaches Debug output or an error.
        let p = PreconnectionPdu::hyperv(PC_GUID, true).expect("hyperv");
        assert!(!format!("{p:?}").contains("BA1B"));
        for guid in [
            "",
            "x",
            "{BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB}",
            "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FG",
        ] {
            if let Err(e) = preconnect::hyperv_pcb(guid, true) {
                let text = format!("{e} {e:?}");
                assert!(guid.len() < 8 || !text.contains(&guid[..8]), "{text}");
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Capability profiles
    // -----------------------------------------------------------------------------------------

    #[test]
    fn capability_profiles_every_combination_build_encode_and_decode_equal() {
        use rdpkit::caps::{NsCodecProperties, Order};
        let orders = [
            None,
            Some(Order::supporting(&[])),
            Some(Order::supporting(&[
                0, 1, 2, 3, 4, 8, 9, 15, 16, 17, 18, 20, 21, 22, 25, 26, 27,
            ])),
            Some(Order::supporting(&(0..=255).collect::<Vec<u8>>())),
        ];
        let ns_levels = [1u8, 4, 7, 0, 8, 255];
        let codecs: Vec<Option<CodecSelection>> = {
            let mut v = vec![None];
            v.push(Some(CodecSelection::nscodec_and_remotefx()));
            v.push(Some(CodecSelection {
                nscodec: Some(NsCodecProperties::LOSSLESS),
                remotefx: None,
            }));
            v.push(Some(CodecSelection {
                nscodec: None,
                remotefx: Some(rdpkit::caps::RfxCapsContainer::rlgr1_and_rlgr3()),
            }));
            v.push(Some(CodecSelection {
                nscodec: None,
                remotefx: None,
            }));
            for l in ns_levels {
                v.push(Some(CodecSelection {
                    nscodec: Some(NsCodecProperties {
                        allow_dynamic_fidelity: l % 2 == 0,
                        allow_subsampling: l % 3 == 0,
                        color_loss_level: l,
                    }),
                    remotefx: None,
                }));
            }
            v.push(Some(CodecSelection {
                nscodec: None,
                remotefx: Some(rdpkit::caps::RfxCapsContainer {
                    capture_flags: u32::MAX,
                    icaps: Vec::new(),
                }),
            }));
            v
        };
        let chunks = [
            None,
            Some(0u32),
            Some(1599),
            Some(1600),
            Some(16_256),
            Some(16_257),
            Some(u32::MAX),
        ];
        let larges = [
            None,
            Some(LargePointerSize::Up96),
            Some(LargePointerSize::Up384),
        ];
        let mut built = 0usize;
        let mut refused = 0usize;
        let mut rng = Rng::new(0xca95);
        for fast_out in [true, false] {
            for fast_in in [true, false] {
                for surface in 0..3 {
                    for codec in &codecs {
                        for chunk in chunks {
                            for large in larges {
                                for order in &orders {
                                    for (w, h) in [(1024u16, 768u16), (0, 0), (u16::MAX, 1)] {
                                        // The calls in a random order: the builder is order-free.
                                        let mut steps: Vec<u8> = (0..7).collect();
                                        for i in (1..steps.len()).rev() {
                                            steps.swap(i, rng.below(i + 1));
                                        }
                                        let mut p = CapabilityProfile::bitmap_only();
                                        let codec_given = codec.is_some();
                                        for s in &steps {
                                            p = match s {
                                                0 => p.with_fast_path_output(fast_out),
                                                1 => p.with_fast_path_input(fast_in),
                                                2 if surface == 1 => p.with_surface_commands(),
                                                2 if surface == 2 => p.with_stream_surface_bits(),
                                                3 => match codec {
                                                    Some(c) => p.with_bitmap_codecs(c.clone()),
                                                    None => p,
                                                },
                                                4 => match chunk {
                                                    Some(c) => p.with_virtual_channel_chunk(c),
                                                    None => p,
                                                },
                                                5 => match large {
                                                    Some(l) => p.with_large_pointer(l),
                                                    None => p,
                                                },
                                                6 => match order {
                                                    Some(o) => p.with_orders(*o),
                                                    None => p,
                                                },
                                                _ => p,
                                            };
                                        }
                                        let surfaces = surface > 0 || codec_given;
                                        let bad_chunk =
                                            chunk.is_some_and(|c| !(1600..=16_256).contains(&c));
                                        let bad_level = codec.as_ref().is_some_and(|c| {
                                            c.nscodec.is_some_and(|n| {
                                                !(1..=7).contains(&n.color_loss_level)
                                            })
                                        });
                                        let must_fail = (surfaces && !fast_out) || bad_chunk;
                                        match p.build(w, h) {
                                            Ok(sets) => {
                                                assert!(
                                                    !must_fail && !bad_level,
                                                    "build accepted an impossible profile: out {fast_out} \
                                                     surface {surface} codec {codec:?} chunk {chunk:?}"
                                                );
                                                let wire = caps::encode_list(&sets)
                                                    .expect("a built list encodes");
                                                let back = caps::decode_list(&wire)
                                                    .expect("an encoded list decodes");
                                                assert_eq!(
                                                    back, sets,
                                                    "decode(encode(list)) differs"
                                                );
                                                assert_eq!(
                                                    caps::encode_list(&back).expect("again"),
                                                    wire,
                                                    "re-encoding changes the octets"
                                                );
                                                built += 1;
                                            }
                                            Err(_) => {
                                                assert!(
                                                    must_fail || bad_level || codec_given,
                                                    "build refused a legal profile: out {fast_out} \
                                                     in {fast_in} surface {surface} chunk {chunk:?}"
                                                );
                                                refused += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        println!("[capability profiles] {built} built and round-tripped, {refused} refused");
        assert!(built > 5000 && refused > 1000, "{built} {refused}");
        // The no-option profile is the default list, and a refused build leaves the profile usable.
        assert_eq!(
            CapabilityProfile::bitmap_only()
                .build(1024, 768)
                .expect("default"),
            session::default_capabilities(1024, 768)
        );
        let bad = CapabilityProfile::bitmap_only().with_virtual_channel_chunk(1);
        assert!(bad.build(1, 1).is_err());
        assert!(bad.build(1, 1).is_err());
        assert!(bad.with_virtual_channel_chunk(1600).build(1, 1).is_ok());
    }

    // -----------------------------------------------------------------------------------------
    // Framebuffer caps and the plane decoders
    // -----------------------------------------------------------------------------------------

    #[test]
    fn framebuffer_limits_at_every_edge_allocate_nothing_beyond_the_cap() {
        install();
        let depths: [u16; 11] = [0, 1, 7, 8, 15, 16, 24, 32, 33, 64, u16::MAX];
        let dims: [u16; 9] = [0, 1, 2, 3, 63, 64, 255, 1024, u16::MAX];
        let mut ok = 0usize;
        let mut refused = 0usize;
        for depth in depths {
            let bpp = match depth {
                8 => 1usize,
                15 | 16 => 2,
                24 => 3,
                32 => 4,
                _ => 0,
            };
            for w in dims {
                for h in dims {
                    let bytes = usize::from(w) * usize::from(h) * bpp;
                    for limit in [
                        0usize,
                        1,
                        bytes.saturating_sub(1),
                        bytes,
                        bytes + 1,
                        1 << 20,
                        usize::MAX / 2,
                        usize::MAX,
                        display::MAX_FRAMEBUFFER_BYTES,
                    ] {
                        // A limit that lets a 17 GB request through is the caller's decision: do
                        // not make one.
                        if bytes > (64 << 20) && limit >= bytes {
                            continue;
                        }
                        alloc_counter::reset();
                        let r = Framebuffer::with_limit(w, h, depth, limit);
                        let peak = alloc_counter::peak();
                        let want = bpp != 0 && w != 0 && h != 0 && bytes <= limit;
                        assert_eq!(
                            r.is_ok(),
                            want,
                            "with_limit({w}, {h}, {depth}, {limit}): {:?}",
                            r.as_ref().err()
                        );
                        match r {
                            Ok(fb) => {
                                assert_eq!(fb.as_bytes().len(), bytes);
                                assert!(peak <= bytes + (64 << 10), "peak {peak} for {bytes}");
                                ok += 1;
                            }
                            Err(_) => {
                                assert!(peak < 4096, "a refusal allocated {peak} octets");
                                refused += 1;
                            }
                        }
                    }
                }
            }
        }
        println!("[framebuffer limits] {ok} built, {refused} refused");
        // `new` at the documented cap: exactly 256 MiB is accepted, one pixel more is not.
        let cap = display::MAX_FRAMEBUFFER_BYTES;
        alloc_counter::reset();
        let fb = Framebuffer::new(8192, 8192, 32).expect("exactly the cap");
        assert_eq!(fb.as_bytes().len(), cap);
        assert!(alloc_counter::peak() <= cap + (64 << 10));
        drop(fb);
        for (w, h, d) in [
            (8192u16, 8193u16, 32u16),
            (8193, 8192, 32),
            (16_384, 16_384, 32),
            (u16::MAX, u16::MAX, 32),
            (u16::MAX, u16::MAX, 8),
            (u16::MAX, 4097, 8 * 2),
            (u16::MAX, 4096, 24),
        ] {
            alloc_counter::reset();
            let r = Framebuffer::new(w, h, d);
            assert!(r.is_err(), "{w}x{h} at {d} bpp was accepted");
            assert!(alloc_counter::peak() < 4096);
        }
    }

    #[test]
    fn planar_and_rle_planes_at_the_pixel_cap() {
        install();
        let max = display::MAX_FRAMEBUFFER_PIXELS;
        let need = max.div_ceil(47) + 1;
        let src = vec![0u8; need];
        // Exactly the cap: the plane is allocated and the zero control octet ends the decode; the
        // plane is one octet a pixel, so the allocation is the cap in pixels and nothing more.
        for (w, h) in [(8192usize, 8192usize), (max, 1), (1, max), (65_536, 1024)] {
            alloc_counter::reset();
            let r = display::decode_rle_plane(&src, w, h);
            let peak = alloc_counter::peak();
            assert!(r.is_err(), "{w}x{h}: {:?}", r.map(|x| x.1));
            assert!(peak <= max + (1 << 20), "{w}x{h}: peak {peak}");
        }
        // One more than the cap, and sizes that overflow `usize`: refused with no allocation.
        for (w, h) in [
            (max + 1, 1usize),
            (1, max + 1),
            (8192, 8193),
            (usize::MAX, 2),
            (usize::MAX / 2 + 1, 2),
            (usize::MAX, usize::MAX),
            (0, usize::MAX),
            (usize::MAX, 0),
            (0, 0),
        ] {
            alloc_counter::reset();
            let r = display::decode_rle_plane(&src, w, h);
            let peak = alloc_counter::peak();
            if w == 0 || h == 0 {
                assert!(r.is_ok(), "{w}x{h}");
            } else {
                assert!(r.is_err(), "{w}x{h}");
            }
            assert!(peak < 4096, "{w}x{h}: peak {peak}");
        }
        // Too little input for the claimed size: refused before the allocation.
        alloc_counter::reset();
        assert!(display::decode_rle_plane(&src[..need / 2], 8192, 8192).is_err());
        assert!(alloc_counter::peak() < 4096);
        // A planar rectangle at the framebuffer's own size: every format octet, RLE or not, with
        // the largest input the framebuffer allows, never holds more than a few planes' worth.
        let mut fb = Framebuffer::new(8192, 8192, 32).expect("fb");
        let mut data = vec![0u8; need * 4];
        let mut worst = 0usize;
        for format in [
            0x00u8,
            0x10,
            0x20,
            0x30,
            0x11,
            0x18 | 1,
            0x38 | 7,
            0x37,
            0xff,
        ] {
            data[0] = format;
            for (flags, w, h) in [
                (
                    display::BITMAP_COMPRESSION | display::NO_BITMAP_COMPRESSION_HDR,
                    8192u16,
                    8192u16,
                ),
                (
                    display::BITMAP_COMPRESSION | display::NO_BITMAP_COMPRESSION_HDR,
                    8192,
                    1,
                ),
                (
                    display::BITMAP_COMPRESSION | display::NO_BITMAP_COMPRESSION_HDR,
                    1,
                    8192,
                ),
                (
                    display::BITMAP_COMPRESSION | display::NO_BITMAP_COMPRESSION_HDR,
                    u16::MAX,
                    u16::MAX,
                ),
                (display::BITMAP_COMPRESSION, 8192, 8192),
            ] {
                alloc_counter::reset();
                let r = fb.apply_rect(&display::BitmapRect {
                    dest_left: 0,
                    dest_top: 0,
                    dest_right: w.min(8191),
                    dest_bottom: h.min(8191),
                    width: w,
                    height: h,
                    bits_per_pixel: 32,
                    flags,
                    data: &data,
                });
                worst = worst.max(alloc_counter::peak());
                let _ = r;
            }
        }
        println!("[planar at the cap] worst peak {} MiB", worst >> 20);
        // Documented ceiling: four planes of `MAX_FRAMEBUFFER_PIXELS` and the converted bitmap.
        assert!(worst <= 5 * display::MAX_FRAMEBUFFER_BYTES, "{worst}");
    }

    // -----------------------------------------------------------------------------------------
    // PBKDF2 and n-fold limits
    // -----------------------------------------------------------------------------------------

    #[test]
    fn pbkdf2_limited_with_extreme_parameters() {
        install();
        let iterations = [
            0u32,
            1,
            2,
            3,
            5,
            1000,
            1 << 24,
            (1 << 24) + 1,
            u32::MAX - 1,
            u32::MAX,
        ];
        let lens = [
            0usize,
            1,
            19,
            20,
            21,
            39,
            40,
            41,
            1023,
            1024,
            1025,
            1 << 20,
            usize::MAX / 2,
            usize::MAX - 20,
            usize::MAX - 19,
            usize::MAX - 1,
            usize::MAX,
        ];
        let maxes = [0u32, 1, 2, 5, 1000, 1 << 24, u32::MAX];
        let mut ran = 0usize;
        let mut refused = 0usize;
        for it in iterations {
            for len in lens {
                for max in maxes {
                    // Work is `blocks * iterations` HMACs: only small jobs run to the end.
                    let blocks = len.div_ceil(20).max(1) as u128;
                    let runs = it != 0
                        && it <= max
                        && len <= kcrypto::MAX_PBKDF2_LEN
                        && blocks * u128::from(it) <= 3000;
                    let refuses = it == 0 || it > max || len > kcrypto::MAX_PBKDF2_LEN;
                    if !runs && !refuses {
                        continue;
                    }
                    alloc_counter::reset();
                    let r = kcrypto::pbkdf2_hmac_sha1_limited(b"password", b"salt", it, len, max);
                    let peak = alloc_counter::peak();
                    match r {
                        Ok(k) => {
                            assert!(!refuses, "({it}, {len}, {max}) was accepted");
                            assert_eq!(k.len(), len);
                            assert!(peak < len + 4096, "peak {peak} for {len}");
                            ran += 1;
                        }
                        Err(e) => {
                            assert!(refuses, "({it}, {len}, {max}) refused: {e:?}");
                            assert!(peak < 4096, "a refusal allocated {peak} octets");
                            // Zero iterations are `Invalid` first, the ceiling next, the length last.
                            match (it == 0, it > max) {
                                (true, _) => {
                                    assert!(matches!(e, rdpkit::Error::Invalid(_)), "{e:?}")
                                }
                                (false, true) => {
                                    assert!(matches!(e, rdpkit::Error::TooLong(_)), "{e:?}")
                                }
                                _ => assert!(matches!(e, rdpkit::Error::TooLong(_)), "{e:?}"),
                            }
                            refused += 1;
                        }
                    }
                }
            }
        }
        println!("[pbkdf2] {ran} computed, {refused} refused");
        assert!(ran > 50 && refused > 500, "{ran} {refused}");
        // The unlimited wrapper returns an empty vector for what the limited one refuses.
        assert_eq!(kcrypto::pbkdf2_hmac_sha1(b"p", b"s", 0, 20).len(), 0);
        assert_eq!(kcrypto::pbkdf2_hmac_sha1(b"p", b"s", u32::MAX, 20).len(), 0);
        assert_eq!(kcrypto::pbkdf2_hmac_sha1(b"p", b"s", 1, 1025).len(), 0);
        assert_eq!(
            kcrypto::pbkdf2_hmac_sha1(b"p", b"s", 1, usize::MAX).len(),
            0
        );
        // Truncation is a prefix: the output of a length is the start of a longer one.
        let long = kcrypto::pbkdf2_hmac_sha1(b"password", b"salt", 2, 1024);
        assert_eq!(long.len(), 1024);
        for n in [0usize, 1, 19, 20, 21, 40, 41, 100, 1023] {
            assert_eq!(
                kcrypto::pbkdf2_hmac_sha1(b"password", b"salt", 2, n),
                long[..n]
            );
        }
        // Empty password and salt, and long ones, do not panic.
        for (p, s) in [(&b""[..], &b""[..]), (&[0xff; 4096][..], &[0u8; 4096][..])] {
            assert_eq!(kcrypto::pbkdf2_hmac_sha1(p, s, 1, 32).len(), 32);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Screen: random sequences of typed events
    // -----------------------------------------------------------------------------------------

    struct Gen {
        rng: Rng,
        nscodec: Vec<Vec<u8>>,
        rfx: Vec<Vec<u8>>,
        clear: Vec<Vec<u8>>,
        orders: Vec<rdpkit::orders::Order>,
        egfx_channel: u32,
    }

    fn pick<T: Copy>(rng: &mut Rng, xs: &[T]) -> T {
        xs[rng.below(xs.len())]
    }

    impl Gen {
        fn new(seed: u64) -> Self {
            let mut body = vec![1, 0];
            body.extend(unhex("490e3f8e01003c011f0140000c00b8ffff003b1eff7f"));
            let orders = rdpkit::orders::OrderDecoder::new()
                .decode_fast_path_update(&body)
                .expect("the MS-RDPEGDI 4.1.10 Mem3Blt order");
            Self {
                rng: Rng::new(seed),
                nscodec: self::seeds_of("nscodec"),
                rfx: self::seeds_of("rfx"),
                clear: self::seeds_of("clearcodec"),
                orders,
                egfx_channel: 7,
            }
        }

        fn small(&mut self) -> u16 {
            let r = &mut self.rng;
            match r.below(12) {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => pick(r, &[3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65]),
                4 => u16::MAX,
                5 => 0x8000,
                6 => 1 + r.below(300) as u16,
                _ => 1 + r.below(70) as u16,
            }
        }

        fn bytes(&mut self, max: usize) -> Vec<u8> {
            let n = self.rng.below(max + 1);
            (0..n).map(|_| self.rng.byte()).collect()
        }

        fn coord(&mut self, extent: usize) -> u16 {
            match self.rng.below(8) {
                0 => 0,
                1 => u16::MAX,
                2 => (extent as u16).wrapping_sub(1),
                3 => extent as u16,
                4 => (extent as u16).wrapping_add(1),
                5 => 0x7fff,
                _ => self.rng.below(extent + 8) as u16,
            }
        }

        fn depth(&mut self) -> u16 {
            pick(
                &mut self.rng,
                &[8, 15, 16, 24, 32, 8, 16, 32, 0, 1, 4, 7, 33, 0xffff],
            )
        }

        fn bitmap_body(&mut self, cw: usize, ch: usize) -> Vec<u8> {
            let n = self.rng.below(4);
            let mut v = vec![1, 0];
            v.extend((n as u16).to_le_bytes());
            for _ in 0..n {
                let w = self.small().min(80);
                let h = self.small().min(80);
                let bpp = self.depth();
                let left = self.coord(cw);
                let top = self.coord(ch);
                let (right, bottom) = if self.rng.below(3) == 0 {
                    (self.coord(cw), self.coord(ch))
                } else {
                    (
                        left.wrapping_add(w).wrapping_sub(1),
                        top.wrapping_add(h).wrapping_sub(1),
                    )
                };
                let flags = pick(&mut self.rng, &[0u16, 0, 0, 1, 0x401, 0x400, 0x2, 0xffff]);
                let data = if flags & 1 == 0 && self.rng.below(3) != 0 {
                    let bytes_pp = match bpp {
                        8 => 1,
                        15 | 16 => 2,
                        24 => 3,
                        _ => 4,
                    };
                    let stride = (usize::from(w) * bytes_pp).next_multiple_of(4);
                    (0..stride * usize::from(h))
                        .map(|_| self.rng.byte())
                        .collect()
                } else {
                    self.bytes(120)
                };
                for x in [
                    left,
                    top,
                    right,
                    bottom,
                    w,
                    h,
                    bpp,
                    flags,
                    data.len() as u16,
                ] {
                    v.extend(x.to_le_bytes());
                }
                v.extend(data);
            }
            v
        }

        fn palette_body(&mut self) -> Vec<u8> {
            if self.rng.below(3) == 0 {
                return self.bytes(60);
            }
            let mut v = vec![2, 0, 0, 0, 0, 1, 0, 0];
            v.extend((0..768).map(|_| self.rng.byte()));
            if self.rng.below(5) == 0 {
                v.truncate(self.rng.below(v.len()));
            }
            v
        }

        fn pointer_parts(&mut self) -> (u16, u16, u16, u16, Vec<u8>, Vec<u8>) {
            let cache = pick(&mut self.rng, &[0u16, 1, 2, 5, 255, 256, 257, 0xffff]);
            let w = pick(
                &mut self.rng,
                &[0u16, 1, 2, 3, 8, 9, 17, 32, 96, 97, 384, 385, 0xffff],
            );
            let h = pick(
                &mut self.rng,
                &[0u16, 1, 2, 3, 8, 9, 17, 32, 96, 384, 0xffff],
            );
            (cache, w, h, 0, Vec::new(), Vec::new())
        }

        fn pointer(&mut self) -> PointerUpdate {
            match self.rng.below(8) {
                0 => PointerUpdate::Position(Point {
                    x: self.small(),
                    y: self.small(),
                }),
                1 => PointerUpdate::Hidden,
                2 => PointerUpdate::Default,
                3 => PointerUpdate::Cached(pick(&mut self.rng, &[0u16, 1, 2, 5, 255, 256, 0xffff])),
                kind => {
                    let (cache, w, h, _, _, _) = self.pointer_parts();
                    let bpp = pick(&mut self.rng, &[1u16, 8, 15, 16, 24, 32, 32, 24, 0, 0xffff]);
                    let (xor, and) = if usize::from(w) * usize::from(h) < 40_000
                        && self.rng.below(5) != 0
                    {
                        let xs =
                            rdpkit::update::xor_mask_stride(w, if kind == 4 { 24 } else { bpp });
                        let ans = rdpkit::update::and_mask_stride(w);
                        let alpha = self.rng.below(2) == 0;
                        let xor: Vec<u8> = (0..xs * usize::from(h))
                            .map(|i| {
                                if alpha && i % 4 == 3 {
                                    0
                                } else {
                                    self.rng.byte()
                                }
                            })
                            .collect();
                        let and: Vec<u8> =
                            (0..ans * usize::from(h)).map(|_| self.rng.byte()).collect();
                        (xor, and)
                    } else {
                        (self.bytes(40), self.bytes(40))
                    };
                    let hot = Point {
                        x: self.small(),
                        y: self.small(),
                    };
                    match kind {
                        4 => PointerUpdate::Color(ColorPointer {
                            cache_index: cache,
                            hot_spot: hot,
                            width: w,
                            height: h,
                            xor_mask: xor,
                            and_mask: and,
                        }),
                        5 | 6 => PointerUpdate::New(NewPointer {
                            xor_bpp: bpp,
                            pointer: ColorPointer {
                                cache_index: cache,
                                hot_spot: hot,
                                width: w,
                                height: h,
                                xor_mask: xor,
                                and_mask: and,
                            },
                        }),
                        _ => PointerUpdate::Large(LargePointer {
                            xor_bpp: bpp,
                            cache_index: cache,
                            hot_spot: hot,
                            width: w,
                            height: h,
                            xor_mask: xor,
                            and_mask: and,
                        }),
                    }
                }
            }
        }

        fn codec_payload(&mut self) -> Vec<u8> {
            match self.rng.below(5) {
                0 => self.bytes(200),
                1 => pick_vec(&mut self.rng, &self.nscodec),
                2 => pick_vec(&mut self.rng, &self.rfx),
                3 => pick_vec(&mut self.rng, &self.clear),
                _ => {
                    // A seed with a few octets changed.
                    let mut v = pick_vec(&mut self.rng, &self.rfx);
                    for _ in 0..3 {
                        if !v.is_empty() {
                            let i = self.rng.below(v.len());
                            v[i] = self.rng.byte();
                        }
                    }
                    v
                }
            }
        }

        fn surface_cmds(&mut self) -> Vec<SurfaceCommand> {
            let n = self.rng.below(4);
            (0..n)
                .map(|_| {
                    if self.rng.below(6) == 0 {
                        return SurfaceCommand::FrameMarker {
                            action: if self.rng.below(2) == 0 {
                                FrameAction::Begin
                            } else {
                                FrameAction::End
                            },
                            frame_id: self.rng.next() as u32,
                        };
                    }
                    let (w, h) = (self.small(), self.small());
                    let codec_id = pick(&mut self.rng, &[0u8, 1, 1, 3, 3, 2, 0xff, 4]);
                    let bits = SurfaceBits {
                        dest_left: self.coord(100),
                        dest_top: self.coord(100),
                        dest_right: self.small(),
                        dest_bottom: self.small(),
                        bitmap: ExBitmapData {
                            bpp: pick(&mut self.rng, &[32u8, 24, 0, 0xff]),
                            codec_id,
                            width: w,
                            height: h,
                            header: None,
                            data: self.codec_payload(),
                        },
                    };
                    if self.rng.below(2) == 0 {
                        SurfaceCommand::SetBits(bits)
                    } else {
                        SurfaceCommand::StreamBits(bits)
                    }
                })
                .collect()
        }

        fn rect16(&mut self) -> Rect16 {
            let (l, t) = (self.coord(128), self.coord(128));
            if self.rng.below(4) == 0 {
                return Rect16 {
                    left: l,
                    top: t,
                    right: self.coord(128),
                    bottom: self.coord(128),
                };
            }
            Rect16 {
                left: l,
                top: t,
                right: l.saturating_add(self.small().min(100)),
                bottom: t.saturating_add(self.small().min(100)),
            }
        }

        fn surface_id(&mut self) -> u16 {
            if self.rng.below(10) == 0 {
                self.rng.next() as u16
            } else {
                self.rng.below(5) as u16
            }
        }

        fn points(&mut self) -> Vec<Point16> {
            let n = self.rng.below(4);
            (0..n)
                .map(|_| Point16 {
                    x: (self.coord(128) as i16).wrapping_mul(if self.rng.below(3) == 0 {
                        -1
                    } else {
                        1
                    }),
                    y: self.coord(128) as i16,
                })
                .collect()
        }

        fn egfx_pdu(&mut self) -> egfx::Pdu {
            let r = self.rng.below(24);
            match r {
                0..=2 => {
                    let (w, h) = if self.rng.below(12) == 0 {
                        (self.small(), self.small())
                    } else {
                        (
                            pick(&mut self.rng, &[1u16, 2, 8, 16, 64, 100, 128, 200]),
                            pick(&mut self.rng, &[1u16, 2, 8, 16, 64, 100, 128, 200]),
                        )
                    };
                    egfx::Pdu::CreateSurface {
                        surface_id: self.surface_id(),
                        width: w,
                        height: h,
                        pixel_format: PixelFormat::Xrgb8888,
                    }
                }
                3 => egfx::Pdu::DeleteSurface {
                    surface_id: self.surface_id(),
                },
                4 | 5 => egfx::Pdu::MapSurfaceToOutput {
                    surface_id: self.surface_id(),
                    output_origin_x: pick(
                        &mut self.rng,
                        &[0, 1, 50, 0x7fff_ffff, 0x8000_0000, u32::MAX],
                    ),
                    output_origin_y: pick(
                        &mut self.rng,
                        &[0, 1, 50, 0x7fff_ffff, 0x8000_0000, u32::MAX],
                    ),
                },
                6 | 7 => egfx::Pdu::SolidFill {
                    surface_id: self.surface_id(),
                    fill_pixel: Color32 {
                        b: self.rng.byte(),
                        g: self.rng.byte(),
                        r: self.rng.byte(),
                        xa: self.rng.byte(),
                    },
                    rects: {
                        let n = self.rng.below(4);
                        (0..n).map(|_| self.rect16()).collect()
                    },
                },
                8 | 9 => egfx::Pdu::SurfaceToSurface {
                    surface_id_src: self.surface_id(),
                    surface_id_dest: self.surface_id(),
                    rect_src: self.rect16(),
                    dest_pts: self.points(),
                },
                10 | 11 => egfx::Pdu::SurfaceToCache {
                    surface_id: self.surface_id(),
                    cache_key: self.rng.next(),
                    cache_slot: pick(&mut self.rng, &[0u16, 1, 2, 3, 0xffff]),
                    rect_src: self.rect16(),
                },
                12 | 13 => egfx::Pdu::CacheToSurface {
                    cache_slot: pick(&mut self.rng, &[0u16, 1, 2, 3, 0xffff]),
                    surface_id: self.surface_id(),
                    dest_pts: self.points(),
                },
                14 => egfx::Pdu::EvictCacheEntry {
                    cache_slot: pick(&mut self.rng, &[0u16, 1, 2, 3, 0xffff]),
                },
                15 => egfx::Pdu::ResetGraphics {
                    width: pick(
                        &mut self.rng,
                        &[
                            0u32,
                            1,
                            64,
                            100,
                            200,
                            0xffff,
                            0x1_0000,
                            32_766,
                            32_767,
                            u32::MAX,
                        ],
                    ),
                    height: pick(
                        &mut self.rng,
                        &[
                            0u32,
                            1,
                            64,
                            100,
                            200,
                            0xffff,
                            0x1_0000,
                            32_766,
                            32_767,
                            u32::MAX,
                        ],
                    ),
                    monitors: Vec::new(),
                },
                16..=19 => {
                    let rect = self.rect16();
                    let codec = pick(
                        &mut self.rng,
                        &[
                            CodecId::Uncompressed,
                            CodecId::Uncompressed,
                            CodecId::ClearCodec,
                            CodecId::CaVideo,
                            CodecId::Planar,
                            CodecId::Avc420,
                            CodecId::Alpha,
                            CodecId::Avc444,
                            CodecId::Avc444V2,
                        ],
                    );
                    let n = usize::from(rect.right.saturating_sub(rect.left))
                        * usize::from(rect.bottom.saturating_sub(rect.top))
                        * 4;
                    // Exactly the right size, for rectangles of a size the test can build.
                    let data =
                        if codec == CodecId::Uncompressed && n <= 1 << 20 && self.rng.below(3) != 0
                        {
                            (0..n).map(|_| self.rng.byte()).collect()
                        } else {
                            self.codec_payload()
                        };
                    egfx::Pdu::WireToSurface1(WireToSurface1 {
                        surface_id: self.surface_id(),
                        codec,
                        pixel_format: PixelFormat::Argb8888,
                        dest_rect: rect,
                        bitmap_data: data,
                    })
                }
                20 => egfx::Pdu::WireToSurface2 {
                    surface_id: self.surface_id(),
                    codec_context_id: self.rng.next() as u32,
                    pixel_format: PixelFormat::Xrgb8888,
                    bitmap_data: self.bytes(40),
                },
                21 => egfx::Pdu::MapSurfaceToWindow {
                    surface_id: self.surface_id(),
                    window_id: self.rng.next(),
                    mapped_width: self.rng.next() as u32,
                    mapped_height: self.rng.next() as u32,
                },
                22 => egfx::Pdu::MapSurfaceToScaledOutput {
                    surface_id: self.surface_id(),
                    output_origin_x: self.rng.next() as u32,
                    output_origin_y: self.rng.next() as u32,
                    target_width: self.rng.next() as u32,
                    target_height: self.rng.next() as u32,
                },
                _ => egfx::Pdu::StartFrame {
                    timestamp: self.rng.next() as u32,
                    frame_id: self.rng.next() as u32,
                },
            }
        }

        fn event(&mut self, cw: usize, ch: usize) -> Event {
            match self.rng.below(24) {
                0 => {
                    let (w, h) = if self.rng.below(5) == 0 {
                        (self.small(), self.small())
                    } else {
                        (
                            pick(&mut self.rng, &[64u16, 100, 128, 200, 1, 3]),
                            pick(&mut self.rng, &[64u16, 100, 128, 200, 1, 3]),
                        )
                    };
                    let depth = self.depth();
                    Event::ServerCapabilities {
                        capabilities: vec![CapabilitySet::Bitmap(caps::Bitmap {
                            preferred_bits_per_pixel: depth,
                            receive_1_bit_per_pixel: 1,
                            receive_4_bits_per_pixel: 1,
                            receive_8_bits_per_pixel: 1,
                            desktop_width: w,
                            desktop_height: h,
                            desktop_resize_flag: 1,
                            bitmap_compression_flag: 1,
                            high_color_flags: 0,
                            drawing_flags: 0,
                            multiple_rectangle_support: 1,
                        })],
                        session_id: 0,
                    }
                }
                1 => Event::DeactivateAll,
                2..=4 => Event::Bitmap(self.bitmap_body(cw, ch)),
                5 => Event::Palette(self.palette_body()),
                6 => {
                    let n = self.rng.below(4);
                    Event::Orders(
                        (0..n)
                            .map(|_| match self.rng.below(6) {
                                0 => rdpkit::orders::Order::FrameMarker {
                                    action: self.rng.below(2) as u32,
                                },
                                1 => rdpkit::orders::Order::SwitchSurface {
                                    bitmap_id: self.rng.next() as u16,
                                },
                                2 => rdpkit::orders::Order::SecondaryUnknown {
                                    order_type: self.rng.byte(),
                                    extra_flags: self.rng.next() as u16,
                                    body: self.bytes(8),
                                },
                                _ => self.orders[0].clone(),
                            })
                            .collect(),
                    )
                }
                7..=9 => Event::Pointer(self.pointer()),
                10 | 11 => Event::SurfaceCommands(self.surface_cmds()),
                12 => Event::Dvc(DvcPdu::CreateRequest {
                    channel_id: self.egfx_channel,
                    priority: 0,
                    name: if self.rng.below(5) == 0 {
                        b"other".to_vec()
                    } else {
                        egfx::CHANNEL_NAME.to_vec()
                    },
                }),
                13 => Event::Dvc(DvcPdu::Close {
                    channel_id: if self.rng.below(2) == 0 {
                        self.egfx_channel
                    } else {
                        self.rng.next() as u32
                    },
                }),
                14..=21 => {
                    let n = 1 + self.rng.below(3);
                    let mut data = Vec::new();
                    for _ in 0..n {
                        let p = self.egfx_pdu();
                        if let Ok(b) = p.encode() {
                            data.extend(b);
                        }
                    }
                    let wire = if self.rng.below(8) == 0 {
                        self.bytes(40)
                    } else {
                        SegmentedData::Single(Segment {
                            compressed: false,
                            data,
                        })
                        .encode()
                        .unwrap_or_default()
                    };
                    Event::DvcMessage {
                        channel_id: if self.rng.below(10) == 0 {
                            99
                        } else {
                            self.egfx_channel
                        },
                        data: wire,
                    }
                }
                22 => Event::GlobalChannelData(self.bytes(20)),
                _ => Event::Active,
            }
        }
    }

    fn pick_vec(rng: &mut Rng, v: &[Vec<u8>]) -> Vec<u8> {
        let mut s = v[rng.below(v.len())].clone();
        if rng.below(4) == 0 && !s.is_empty() {
            s.truncate(rng.below(s.len()));
        }
        s
    }

    fn seeds_of(m: &str) -> Vec<Vec<u8>> {
        let mut v = super::seeds(m);
        v.extend(super::extra_seeds(m));
        v.retain(|s| s.len() <= 4096);
        assert!(!v.is_empty(), "no seeds for {m}");
        v
    }

    fn counts(s: &Screen) -> std::collections::BTreeMap<String, u64> {
        s.unsupported()
            .into_iter()
            .map(|(k, v)| (format!("{k:?}"), v))
            .collect()
    }

    fn check_invariants(s: &Screen, what: &str) {
        if let Some((w, h)) = s.size() {
            assert!(w > 0 && h > 0, "{what}: canvas {w}x{h}");
            assert!(
                w <= usize::from(screen::MAX_DIMENSION) && h <= usize::from(screen::MAX_DIMENSION),
                "{what}: canvas {w}x{h} above MAX_DIMENSION"
            );
            assert!(
                w * h * 4 <= screen::MAX_CANVAS_BYTES,
                "{what}: canvas above the byte cap"
            );
            assert_eq!(s.bgra().expect("canvas").len(), w * h * 4, "{what}");
            if let Some(d) = s.dirty() {
                assert!(
                    d.left < d.right
                        && d.top < d.bottom
                        && d.right as usize <= w
                        && d.bottom as usize <= h,
                    "{what}: dirty {d:?} outside {w}x{h}"
                );
            }
        } else {
            assert!(
                s.bgra().is_none() && s.dirty().is_none(),
                "{what}: no size, but a canvas"
            );
        }
        match s.pointer() {
            PointerState::Shape(i) => {
                let shape = s.pointer_shape().unwrap_or_else(|| {
                    panic!("{what}: the current shape {i} is not stored");
                });
                assert!(i < screen::MAX_POINTER_CACHE, "{what}: cache index {i}");
                assert_eq!(
                    shape.rgba.len(),
                    usize::from(shape.width) * usize::from(shape.height) * 4,
                    "{what}: pointer pixel count"
                );
            }
            _ => assert!(s.pointer_shape().is_none(), "{what}"),
        }
        // The unrendered-order total is the sum of the three order kinds.
        let sum: u64 = s
            .unsupported()
            .iter()
            .filter(|(k, _)| k.is_unrendered_order())
            .map(|(_, v)| *v)
            .sum();
        assert_eq!(s.unrendered_orders(), sum, "{what}");
    }

    /// One event with the counters, the canvas on failure, the pointer cache and the allocation
    /// checked around it.
    /// Per event kind (bitmap, surface commands, graphics pipeline message, pointer, palette,
    /// other): refused and accepted counts; the last slot counts accepted events that left a dirty
    /// rectangle.
    static COVER: [std::sync::atomic::AtomicUsize; 13] =
        [const { std::sync::atomic::AtomicUsize::new(0) }; 13];

    fn apply_checked(s: &mut Screen, e: &Event, what: &str) {
        let before = counts(s);
        let canvas_before = s.bgra().map(<[u8]>::to_vec);
        let size_before = s.size();
        let cached_before: Vec<bool> = [0u16, 1, 2, 5, 255, 256, 0xffff]
            .iter()
            .map(|i| s.cached_pointer(*i).is_some())
            .collect();
        alloc_counter::reset();
        let r = s.on_event(e);
        {
            use std::sync::atomic::Ordering::Relaxed;
            let k = match e {
                Event::Bitmap(_) => 0,
                Event::SurfaceCommands(_) => 1,
                Event::DvcMessage { .. } => 2,
                Event::Pointer(_) => 3,
                Event::Palette(_) => 4,
                _ => 5,
            };
            COVER[k * 2 + usize::from(r.is_ok())].fetch_add(1, Relaxed);
            if r.is_ok() && s.dirty().is_some() {
                COVER[12].fetch_add(1, Relaxed);
            }
        }
        let peak = alloc_counter::peak();
        assert!(peak <= 640 << 20, "{what}: {} MiB held at once", peak >> 20);
        let after = counts(s);
        for (k, v) in &before {
            assert!(
                after.get(k).copied().unwrap_or(0) >= *v,
                "{what}: counter {k} went down"
            );
        }
        check_invariants(s, what);
        match e {
            Event::Orders(o) => {
                // An order is counted at most once, a frame marker never, and an unknown
                // secondary order always; the rest may have been executed.
                let most = o
                    .iter()
                    .filter(|x| !matches!(x, rdpkit::orders::Order::FrameMarker { .. }))
                    .count() as u64;
                let least = o
                    .iter()
                    .filter(|x| matches!(x, rdpkit::orders::Order::SecondaryUnknown { .. }))
                    .count() as u64;
                let got: u64 = after.values().sum::<u64>() - before.values().sum::<u64>();
                assert!(
                    (least..=most).contains(&got),
                    "{what}: {got} orders counted, not {least} to {most}"
                );
                assert!(r.is_ok(), "{what}");
            }
            Event::Bitmap(_) | Event::Palette(_) => {
                if r.is_err() && matches!(e, Event::Bitmap(_)) {
                    assert_eq!(
                        s.bgra().map(<[u8]>::to_vec),
                        canvas_before,
                        "{what}: a failed Bitmap Update drew"
                    );
                }
            }
            Event::Pointer(PointerUpdate::Cached(i)) => {
                let hit = s.cached_pointer(*i).is_some();
                let counted = after.get("PointerNotStored").copied().unwrap_or(0)
                    - before.get("PointerNotStored").copied().unwrap_or(0);
                assert_eq!(counted, u64::from(!hit), "{what}: cached pointer {i}");
                if hit {
                    assert_eq!(s.pointer(), PointerState::Shape(*i), "{what}");
                }
            }
            Event::Pointer(PointerUpdate::Hidden) => assert_eq!(s.pointer(), PointerState::Hidden),
            Event::Pointer(PointerUpdate::Default) => {
                assert_eq!(s.pointer(), PointerState::Default)
            }
            Event::DeactivateAll => assert!(s.awaiting_reactivation()),
            Event::Active | Event::GlobalChannelData(_) => {
                assert!(r.is_ok());
                assert_eq!(
                    after, before,
                    "{what}: an event that is not the screen's changed it"
                );
                assert_eq!(s.size(), size_before);
            }
            _ => {}
        }
        // Pointer cache entries are never dropped by an event (only replaced).
        for (k, i) in [0u16, 1, 2, 5, 255, 256, 0xffff].iter().enumerate() {
            if cached_before[k] {
                assert!(
                    s.cached_pointer(*i).is_some(),
                    "{what}: cache entry {i} vanished"
                );
            }
        }
        // A failed bitmap, palette or pointer update never resizes the canvas (a graphics
        // pipeline message applies its commands in order, so an earlier reset stays applied).
        if r.is_err() && matches!(e, Event::Bitmap(_) | Event::Palette(_) | Event::Pointer(_)) {
            assert_eq!(
                s.size(),
                size_before,
                "{what}: a failed event changed the size"
            );
        }
    }

    fn screen_sequence(seed: u64) {
        let mut g = Gen::new(seed);
        let mut s = Screen::new();
        if g.rng.below(2) == 0 {
            s.set_surface_codec_ids(Some(1), Some(3));
        } else {
            let a = pick(&mut g.rng, &[None, Some(0u8), Some(1), Some(3), Some(255)]);
            let b = pick(&mut g.rng, &[None, Some(0u8), Some(1), Some(3), Some(255)]);
            s.set_surface_codec_ids(a, b);
        }
        // The canvas first, most of the time.
        if g.rng.below(8) != 0 {
            s.set_desktop_size(
                pick(&mut g.rng, &[64u16, 100, 128, 200]),
                pick(&mut g.rng, &[64u16, 100, 128, 200]),
            )
            .expect("size");
        }
        // The graphics pipeline channel is announced first, most of the time.
        let create = Event::Dvc(DvcPdu::CreateRequest {
            channel_id: g.egfx_channel,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        });
        if g.rng.below(6) != 0 {
            s.on_event(&create).expect("create");
        }
        for step in 0..45 {
            let (cw, ch) = s.size().unwrap_or((64, 64));
            let e = g.event(cw, ch);
            let what = format!("seed {seed:#x} step {step}");
            apply_checked(&mut s, &e, &what);
            // Direct calls too, now and then.
            match g.rng.below(14) {
                0 => {
                    let _ = s.take_dirty();
                }
                1 => {
                    let cap = s.snapshot(rdpkit::provenance::Provenance::new("s", 1));
                    if let Ok(c) = cap {
                        assert_eq!(c.unsupported, s.unsupported(), "{what}: capture counters");
                        assert_eq!(c.unrendered_orders, s.unrendered_orders());
                        assert_eq!(c.is_complete(), s.unsupported().is_empty());
                        let (w, h) = s.size().expect("size");
                        assert_eq!(c.screenshot.payload().data().len(), w * h * 4);
                    } else {
                        assert!(s.size().is_none(), "{what}: snapshot failed with a canvas");
                    }
                    if let Some(r) = s.rgba8888() {
                        assert_eq!(r.len(), s.bgra().expect("canvas").len());
                    }
                }
                2 => {
                    let p = g.egfx_pdu();
                    let before = counts(&s);
                    let _ = s.apply_egfx(&p);
                    check_invariants(&s, &what);
                    for (k, v) in before {
                        assert!(counts(&s).get(&k).copied().unwrap_or(0) >= v);
                    }
                }
                3 => {
                    let _ = s.apply_egfx_message(&g.bytes(60));
                    check_invariants(&s, &what);
                }
                4 => {
                    let _ = s.set_desktop_size(g.small(), g.small());
                    check_invariants(&s, &what);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn sweep_screen_random_event_sequences() {
        install();
        let sequences = 700u64;
        let start = Instant::now();
        let mut slowest = Duration::ZERO;
        let slot = Arc::new(Mutex::new(Slot {
            label: "screen sequences".to_string(),
            input: Vec::new(),
            start: Instant::now(),
            active: false,
        }));
        WATCH.lock().expect("watch").push(Arc::clone(&slot));
        let mut failures = Vec::new();
        for seed in 1..=sequences {
            let seed = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            {
                let mut sl = slot.lock().expect("slot");
                sl.input = seed.to_le_bytes().to_vec();
                sl.start = Instant::now();
                sl.active = true;
            }
            let t = Instant::now();
            IN_CASE.with(|c| c.set(true));
            let r = catch_unwind(AssertUnwindSafe(|| screen_sequence(seed)));
            IN_CASE.with(|c| c.set(false));
            slot.lock().expect("slot").active = false;
            slowest = slowest.max(t.elapsed());
            if r.is_err() {
                let loc = LOCATION.with(|l| std::mem::take(&mut *l.borrow_mut()));
                failures.push(format!("seed {seed:#x}: {loc}"));
                if failures.len() >= 5 {
                    break;
                }
            }
        }
        let cover: Vec<usize> = COVER
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        println!(
            "[screen sequences] {sequences} sequences of 45 events in {:?}, slowest {slowest:?}; (refused, accepted) bitmap {:?}, surface commands {:?}, graphics pipeline {:?}, pointer {:?}, palette {:?}; {} accepted events left a dirty rectangle",
            start.elapsed(),
            (cover[0], cover[1]),
            (cover[2], cover[3]),
            (cover[4], cover[5]),
            (cover[6], cover[7]),
            (cover[8], cover[9]),
            cover[12]
        );
        // The sweep reaches the drawing paths: a generator that only produced refusals would pass.
        assert!(
            cover[1] > 100
                && cover[3] > 100
                && cover[5] > 1000
                && cover[7] > 500
                && cover[9] > 50
                && cover[12] > 500,
            "the generator no longer reaches the drawing paths: {cover:?}"
        );
        assert!(
            failures.is_empty(),
            "screen findings:\n  {}",
            failures.join("\n  ")
        );
    }

    /// The documented byte caps, each at its edge: the canvas, the surfaces together, the cache.
    #[test]
    fn screen_byte_caps_hold_at_their_edges() {
        install();
        // Dimensions.
        let mut s = Screen::new();
        for (w, h) in [
            (0u16, 5u16),
            (5, 0),
            (screen::MAX_DIMENSION + 1, 1),
            (u16::MAX, u16::MAX),
            (16_384, 16_384),
            (16_384, 4097),
        ] {
            alloc_counter::reset();
            assert!(s.set_desktop_size(w, h).is_err(), "{w}x{h}");
            assert!(
                alloc_counter::peak() < 4096,
                "{w}x{h} allocated before refusing"
            );
            assert!(s.size().is_none());
        }
        // Surfaces: 128 MiB twice reach the cap, a third byte does not fit; the count is capped.
        let mut s = Screen::new();
        s.set_desktop_size(8, 8).expect("size");
        let create = |id, w, h| egfx::Pdu::CreateSurface {
            surface_id: id,
            width: w,
            height: h,
            pixel_format: PixelFormat::Xrgb8888,
        };
        for (w, h) in [
            (0u16, 1u16),
            (1, 0),
            (screen::MAX_DIMENSION + 1, 1),
            (u16::MAX, u16::MAX),
            (8193, 8192),
        ] {
            alloc_counter::reset();
            assert!(s.apply_egfx(&create(1, w, h)).is_err(), "{w}x{h}");
            assert!(alloc_counter::peak() < (1 << 16), "{w}x{h}");
        }
        s.apply_egfx(&create(1, 8192, 4096)).expect("128 MiB");
        s.apply_egfx(&create(2, 8192, 4096)).expect("the cap");
        alloc_counter::reset();
        assert!(
            s.apply_egfx(&create(3, 1, 1)).is_err(),
            "above the surface cap"
        );
        assert!(alloc_counter::peak() < (1 << 16));
        // Deleting one frees the budget; a surface count of 1024 is the other limit.
        s.apply_egfx(&egfx::Pdu::DeleteSurface { surface_id: 1 })
            .expect("delete");
        s.apply_egfx(&egfx::Pdu::DeleteSurface { surface_id: 2 })
            .expect("delete");
        for id in 0..screen::MAX_SURFACES as u16 {
            s.apply_egfx(&create(id, 2, 2))
                .unwrap_or_else(|e| panic!("surface {id}: {e:?}"));
        }
        assert!(
            s.apply_egfx(&create(screen::MAX_SURFACES as u16, 2, 2))
                .is_err()
        );
        // Replacing one that exists is fine.
        s.apply_egfx(&create(5, 3, 3)).expect("replace");
        // The cache: 64 MiB in total.
        let mut s = Screen::new();
        s.set_desktop_size(8, 8).expect("size");
        s.apply_egfx(&create(0, 4096, 4096))
            .expect("64 MiB surface");
        let to_cache = |slot, w: u16, h: u16| egfx::Pdu::SurfaceToCache {
            surface_id: 0,
            cache_key: 1,
            cache_slot: slot,
            rect_src: Rect16 {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            },
        };
        s.apply_egfx(&to_cache(1, 4096, 4096))
            .expect("exactly the cache cap");
        alloc_counter::reset();
        assert!(
            s.apply_egfx(&to_cache(2, 1, 1)).is_err(),
            "one pixel over the cache cap"
        );
        assert!(
            alloc_counter::peak() < (1 << 20),
            "refusal allocated {}",
            alloc_counter::peak()
        );
        // Replacing the same slot does not double count, and evicting frees it.
        s.apply_egfx(&to_cache(1, 4096, 4096))
            .expect("replace the slot");
        s.apply_egfx(&egfx::Pdu::EvictCacheEntry { cache_slot: 1 })
            .expect("evict");
        s.apply_egfx(&to_cache(2, 4096, 4096))
            .expect("after the eviction");
        // The desktop: a reset to the largest legal size is refused above the byte cap or taken.
        let mut s = Screen::new();
        for (w, h) in [
            (32_766u32, 32_766u32),
            (16_384, 16_384),
            (65_536, 1),
            (1, 65_536),
            (u32::MAX, u32::MAX),
            (0, 0),
        ] {
            let r = s.apply_egfx(&egfx::Pdu::ResetGraphics {
                width: w,
                height: h,
                monitors: Vec::new(),
            });
            assert!(r.is_err(), "{w}x{h}");
        }
        // The pointer cache: indices at and above 256 are counted, not stored.
        let mut s = Screen::new();
        let shape = |i| {
            PointerUpdate::Color(ColorPointer {
                cache_index: i,
                hot_spot: Point { x: 0, y: 0 },
                width: 1,
                height: 1,
                xor_mask: vec![0, 0, 0, 0],
                and_mask: vec![0, 0],
            })
        };
        s.apply_pointer(&shape(255)).expect("255");
        assert!(s.cached_pointer(255).is_some());
        s.apply_pointer(&shape(256)).expect("counted");
        assert!(s.cached_pointer(256).is_none());
        assert_eq!(s.unsupported(), vec![(Unsupported::PointerNotStored, 1)]);
        // The canvas at the cap is the one place a sequence holds 256 MiB: once.
        let mut s = Screen::new();
        alloc_counter::reset();
        s.set_desktop_size(8192, 8192)
            .expect("exactly the canvas cap");
        assert!(
            alloc_counter::peak() <= screen::MAX_CANVAS_BYTES + (1 << 20),
            "{}",
            alloc_counter::peak()
        );
        assert_eq!(s.bgra().expect("canvas").len(), screen::MAX_CANVAS_BYTES);
        // Extreme coordinates on the full-size canvas: nothing wraps.
        for (l, t, r, b) in [
            (0u16, 0u16, u16::MAX, u16::MAX),
            (u16::MAX, u16::MAX, u16::MAX, u16::MAX),
            (8191, 8191, 8192, 8192),
        ] {
            let _ = s.apply_egfx(&egfx::Pdu::SolidFill {
                surface_id: 0,
                fill_pixel: Color32 {
                    b: 1,
                    g: 2,
                    r: 3,
                    xa: 4,
                },
                rects: vec![Rect16 {
                    left: l,
                    top: t,
                    right: r,
                    bottom: b,
                }],
            });
        }
    }

    /// The counters follow the events one for one: a table of what each unsupported kind needs.
    #[test]
    fn screen_unsupported_counters_follow_the_events() {
        let mut s = Screen::new();
        s.set_desktop_size(32, 32).expect("size");
        s.set_surface_codec_ids(Some(1), Some(3));
        let bits = |codec: u8| {
            SurfaceCommand::SetBits(SurfaceBits {
                dest_left: 0,
                dest_top: 0,
                dest_right: 4,
                dest_bottom: 4,
                bitmap: ExBitmapData {
                    // 16 bpp: unencoded data at 32 bpp is drawn.
                    bpp: if codec == 0 { 16 } else { 32 },
                    codec_id: codec,
                    width: 4,
                    height: 4,
                    header: None,
                    data: vec![0; 16],
                },
            })
        };
        s.apply_surface_commands(&[bits(0), bits(0), bits(9)])
            .expect("counted");
        assert_eq!(
            s.unsupported(),
            vec![
                (Unsupported::SurfaceBitsUnknownCodec, 1),
                (Unsupported::SurfaceBitsUnencoded, 2),
            ]
        );
        assert_eq!(
            s.unrendered_orders(),
            0,
            "surface bits are not drawing orders"
        );
        let create = Event::Dvc(DvcPdu::CreateRequest {
            channel_id: 3,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        });
        s.on_event(&create).expect("channel");
        let msg = |pdus: &[egfx::Pdu]| {
            let data: Vec<u8> = pdus
                .iter()
                .flat_map(|p| p.encode().expect("encode"))
                .collect();
            SegmentedData::Single(Segment {
                compressed: false,
                data,
            })
            .encode()
            .expect("segment")
        };
        let wire = |codec| {
            egfx::Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec,
                pixel_format: PixelFormat::Xrgb8888,
                dest_rect: Rect16 {
                    left: 0,
                    top: 0,
                    right: 2,
                    bottom: 2,
                },
                bitmap_data: vec![0; 16],
            })
        };
        let pdus = [
            egfx::Pdu::CreateSurface {
                surface_id: 1,
                width: 8,
                height: 8,
                pixel_format: PixelFormat::Xrgb8888,
            },
            wire(CodecId::Avc420),
            wire(CodecId::Avc444),
            wire(CodecId::Planar),
            wire(CodecId::Alpha),
            egfx::Pdu::WireToSurface2 {
                surface_id: 1,
                codec_context_id: 0,
                pixel_format: PixelFormat::Xrgb8888,
                bitmap_data: Vec::new(),
            },
            egfx::Pdu::MapSurfaceToWindow {
                surface_id: 1,
                window_id: 0,
                mapped_width: 1,
                mapped_height: 1,
            },
            egfx::Pdu::SolidFill {
                surface_id: 77,
                fill_pixel: Color32 {
                    b: 0,
                    g: 0,
                    r: 0,
                    xa: 0,
                },
                rects: Vec::new(),
            },
        ];
        s.on_event(&Event::DvcMessage {
            channel_id: 3,
            data: msg(&pdus),
        })
        .expect("message");
        let got: std::collections::BTreeMap<_, _> = s.unsupported().into_iter().collect();
        assert_eq!(got.get(&Unsupported::EgfxAvc), Some(&2));
        assert_eq!(got.get(&Unsupported::EgfxPlanarOrAlpha), Some(&2));
        // An empty progressive stream has no tile: the own route decodes Wire To Surface 2 now,
        // so it no longer counts it (`tests/screen.rs`, `own_progressive`).
        assert_eq!(got.get(&Unsupported::EgfxProgressive), None);
        assert_eq!(got.get(&Unsupported::EgfxMapWindowOrScaled), Some(&1));
        assert_eq!(got.get(&Unsupported::EgfxUnknownTarget), Some(&1));
        let cap = s
            .snapshot(rdpkit::provenance::Provenance::new("x", 0))
            .expect("snapshot");
        assert!(!cap.is_complete());
        assert_eq!(cap.unsupported, s.unsupported());
    }

    // -----------------------------------------------------------------------------------------
    // The FIPS path of the security layer (MS-RDPBCGR 5.3.6.2)
    // -----------------------------------------------------------------------------------------

    fn fips_pair() -> (SecurityContext, SecurityContext) {
        (
            sec_context(security::Role::Client, EncryptionMethod::Fips),
            sec_context(security::Role::Server, EncryptionMethod::Fips),
        )
    }

    fn payload_of(len: usize, salt: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt))
            .collect()
    }

    #[test]
    fn fips_round_trip_every_length_both_directions_and_the_header() {
        let (mut client, mut server) = fips_pair();
        for len in 0..=300usize {
            let data = payload_of(len, 3);
            let wire = server.protect(0x0040, &data).expect("protect");
            let pad = (8 - len % 8) % 8;
            assert_eq!(
                wire.len(),
                16 + len + pad,
                "FIPS header 16, data and padding"
            );
            let (h, rest) = SecurityHeader::decode(&wire, HeaderForm::Fips).expect("header");
            assert_eq!(rest.len(), len + pad);
            assert_eq!(h.flags & 0x0008, 0x0008, "SEC_ENCRYPT is set");
            assert_eq!(h.flags & 0x0040, 0x0040, "the caller's flags are kept");
            match h.mac {
                info::Mac::Fips { pad_len, .. } => assert_eq!(usize::from(pad_len), pad),
                other => panic!("{other:?}"),
            }
            let (back, plain) = client.unprotect(&wire).expect("unprotect");
            assert_eq!(plain, data, "length {len}");
            assert_eq!(back.flags, h.flags);
            // And the other direction on the same contexts.
            let up = client.protect(0, &data).expect("protect up");
            assert_eq!(server.unprotect(&up).expect("unprotect up").1, data);
        }
        // A policy that requires encryption takes the encrypted packet and refuses a clear one.
        let wire = server.protect(0, b"x").expect("protect");
        assert!(
            client
                .unprotect_expecting(&wire, EncryptionPolicy::Required)
                .is_ok()
        );
        let mut clear = wire.clone();
        clear[0] &= !0x08;
        assert!(
            client
                .unprotect_expecting(&clear, EncryptionPolicy::Required)
                .is_err()
        );
        // Many packets in a row stay in step (no key update under FIPS).
        for n in 0..5000usize {
            let data = payload_of(n % 41, n as u8);
            let w = server.protect(0, &data).expect("protect");
            assert_eq!(
                client.unprotect(&w).expect("unprotect").1,
                data,
                "packet {n}"
            );
        }
        // Salted-MAC and strict-form settings do not matter to the FIPS form.
        client.set_salted_mac(true);
        server.set_salted_mac(true);
        client.set_strict_mac_form(true);
        let w = server.protect(0, b"abc").expect("protect");
        assert_eq!(client.unprotect(&w).expect("unprotect").1, b"abc");
    }

    #[test]
    fn fips_every_prefix_and_every_octet_value_of_a_packet_and_the_context_survives() {
        let mut accepted_positions = std::collections::BTreeSet::new();
        let mut unexpected = Vec::new();
        let mut cases = 0usize;
        for len in [0usize, 1, 7, 8, 9, 31, 64] {
            let data = payload_of(len, 9);
            let mut server = sec_context(security::Role::Server, EncryptionMethod::Fips);
            let good = server.protect(0, &data).expect("protect");
            let fresh = || sec_context(security::Role::Client, EncryptionMethod::Fips);
            // Every prefix.
            for n in 0..good.len() {
                let mut c = fresh();
                assert!(c.unprotect(&good[..n]).is_err(), "prefix {n} of {len}");
                // A refused packet changes nothing: the real one still decrypts.
                assert_eq!(c.unprotect(&good).expect("after a refusal").1, data);
                cases += 1;
            }
            // Every octet takes every value.
            for i in 0..good.len() {
                let mut bad = good.clone();
                for v in 0..=255u8 {
                    if v == good[i] {
                        continue;
                    }
                    bad[i] = v;
                    let mut c = fresh();
                    cases += 1;
                    match c.unprotect(&bad) {
                        Err(_) => {
                            assert_eq!(
                                c.unprotect(&good).expect("after a refusal").1,
                                data,
                                "a refused mutant (octet {i} = {v:#x}) moved the packet counter"
                            );
                        }
                        Ok((_, plain)) => {
                            // Only the flags, the (ignored) version, `flagsHi` and the length
                            // field can change without the MAC noticing.
                            // The padding is not authenticated and a garbled block keeps a
                            // one- or two-octet payload by chance (1 in 256 per octet): the
                            // plaintext below is still the original. Octets 7 to 15 (`padlen`,
                            // the signature) and ciphertext blocks that hold more data are
                            // never accepted.
                            let b = i.saturating_sub(16) / 8;
                            let chance = i >= 16 && len.saturating_sub(8 * b).min(8) <= 2;
                            if i < 7 || chance {
                                accepted_positions.insert(i);
                            } else {
                                unexpected.push((len, i, v));
                            }
                            if i >= 2 {
                                assert_eq!(
                                    plain, data,
                                    "octet {i} = {v:#x} changed the data unnoticed"
                                );
                            }
                        }
                    }
                }
            }
            // `padlen` takes every value, with the ciphertext of every length.
            for pad in 0..=255u8 {
                let mut bad = good.clone();
                bad[7] = pad;
                let mut c = fresh();
                let r = c.unprotect(&bad);
                let real = (8 - len % 8) % 8;
                assert_eq!(
                    r.is_ok(),
                    usize::from(pad) == real,
                    "padlen {pad} on {len} octets"
                );
                cases += 1;
            }
        }
        println!("[fips mutations] {cases} cases; accepted octet positions {accepted_positions:?}");
        // The ciphertext, the padlen and the signature are all covered by the check.
        assert!(
            unexpected.is_empty(),
            "a mutation of the padlen, the signature or the ciphertext was accepted: (payload length, octet, value) {unexpected:?}"
        );
    }

    #[test]
    fn fips_replay_reordering_truncated_headers_and_padlen_without_data() {
        let (mut client, mut server) = fips_pair();
        let p0 = server.protect(0, b"zero").expect("protect");
        let p1 = server.protect(0, b"one").expect("protect");
        let p2 = server.protect(0, b"two").expect("protect");
        // Out of order: nothing moves.
        assert!(client.unprotect(&p1).is_err());
        assert!(client.unprotect(&p2).is_err());
        assert_eq!(client.unprotect(&p0).expect("first").1, b"zero");
        // Replay of the accepted one, and of the one before it.
        assert!(client.unprotect(&p0).is_err());
        assert!(client.unprotect(&p0).is_err());
        assert_eq!(client.unprotect(&p1).expect("second").1, b"one");
        assert!(client.unprotect(&p1).is_err());
        assert!(client.unprotect(&p0).is_err());
        assert_eq!(client.unprotect(&p2).expect("third").1, b"two");
        // A packet from the wrong direction is not the receiver's.
        let up = client.protect(0, b"up").expect("protect");
        assert!(client.unprotect(&up).is_err());
        assert_eq!(server.unprotect(&up).expect("server takes it").1, b"up");
        // Truncated headers of every length, with and without SEC_ENCRYPT.
        for flags in [0x0008u16, 0x0000, 0x0048, 0x8008, 0xffff] {
            for n in 0..40usize {
                let mut b = vec![0u8; n];
                if n >= 2 {
                    b[..2].copy_from_slice(&flags.to_le_bytes());
                }
                if n >= 6 {
                    b[4] = 0x10;
                }
                let mut c = sec_context(security::Role::Client, EncryptionMethod::Fips);
                let r = c.unprotect(&b);
                if flags & 0x0008 != 0 || flags & 0x0400 != 0 {
                    assert!(r.is_err(), "flags {flags:#x}, {n} octets");
                }
            }
        }
        // A header with a ciphertext of zero octets and every padlen.
        let (mut c, mut s) = fips_pair();
        let empty = s.protect(0, b"").expect("protect");
        assert_eq!(empty.len(), 16);
        for pad in 1..=255u8 {
            let mut bad = empty.clone();
            bad[7] = pad;
            assert!(c.unprotect(&bad).is_err(), "padlen {pad} with no data");
        }
        assert!(c.unprotect(&empty).is_ok());
        // A ciphertext that is not a multiple of 8.
        let w = s.protect(0, &[1; 8]).expect("protect");
        for cut in 1..8 {
            let mut c = sec_context(security::Role::Client, EncryptionMethod::Fips);
            assert!(c.unprotect(&w[..w.len() - cut]).is_err());
        }
        let mut longer = w.clone();
        longer.push(0);
        let mut c = sec_context(security::Role::Client, EncryptionMethod::Fips);
        assert!(c.unprotect(&longer).is_err());
    }

    #[test]
    fn des_and_triple_des_with_extreme_keys_and_every_cbc_length() {
        let blocks = [
            [0u8; 8],
            [0xff; 8],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            [0x80, 0, 0, 0, 0, 0, 0, 1],
        ];
        // The weak keys: encrypting twice is the identity.
        for key in [
            [0x01u8; 8],
            [0xfe; 8],
            [0xe0, 0xe0, 0xe0, 0xe0, 0xf1, 0xf1, 0xf1, 0xf1],
            [0x1f, 0x1f, 0x1f, 0x1f, 0x0e, 0x0e, 0x0e, 0x0e],
        ] {
            let d = Des::new(&key);
            for b in blocks {
                assert_eq!(
                    d.encrypt_block(d.encrypt_block(b)),
                    b,
                    "weak key {key:02x?}"
                );
                assert_eq!(d.decrypt_block(d.encrypt_block(b)), b);
            }
        }
        // A semi-weak pair: each undoes the other.
        let (a, b) = (
            Des::new(&[0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe]),
            Des::new(&[0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01]),
        );
        for blk in blocks {
            assert_eq!(a.encrypt_block(b.encrypt_block(blk)), blk);
        }
        // Parity bits are not part of the key: flipping them leaves the cipher alone.
        let k = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let mut kp = k;
        for x in &mut kp {
            *x ^= 1;
        }
        for blk in blocks {
            assert_eq!(
                Des::new(&k).encrypt_block(blk),
                Des::new(&kp).encrypt_block(blk)
            );
        }
        // Random keys: both directions invert each other; k1 = k2 = k3 is single DES.
        let mut rng = Rng::new(0xde5);
        for _ in 0..200 {
            let mut key = [0u8; 24];
            for x in &mut key {
                *x = rng.byte();
            }
            let t = TripleDes::new(&key);
            let mut one = [0u8; 8];
            one.copy_from_slice(&key[..8]);
            let mut same = [0u8; 24];
            for chunk in same.chunks_exact_mut(8) {
                chunk.copy_from_slice(&one);
            }
            let s3 = TripleDes::new(&same);
            let d = Des::new(&one);
            for blk in blocks {
                assert_eq!(t.decrypt_block(t.encrypt_block(blk)), blk);
                assert_eq!(s3.encrypt_block(blk), d.encrypt_block(blk));
                assert_eq!(s3.decrypt_block(blk), d.decrypt_block(blk));
            }
        }
        for key in [[0u8; 24], [0xff; 24], [0x55; 24], [0x01; 24]] {
            let t = TripleDes::new(&key);
            for blk in blocks {
                assert_eq!(t.decrypt_block(t.encrypt_block(blk)), blk);
            }
        }
        // CBC: every multiple of 8 round trips, everything else is refused, both ways.
        let t = TripleDes::new(&[0x37; 24]);
        for len in 0..=130usize {
            let data = payload_of(len, 5);
            let enc = t.cbc_encrypt(security::FIPS_IV, &data);
            let dec = t.cbc_decrypt(security::FIPS_IV, &data);
            assert_eq!(enc.is_ok(), len % 8 == 0, "{len}");
            assert_eq!(dec.is_ok(), len % 8 == 0, "{len}");
            if let Ok(e) = enc {
                assert_eq!(e.len(), len);
                assert_eq!(t.cbc_decrypt(security::FIPS_IV, &e).expect("decrypt"), data);
            }
        }
        let big = payload_of(64 << 10, 1);
        let e = t.cbc_encrypt([0xff; 8], &big).expect("encrypt");
        assert_eq!(t.cbc_decrypt([0xff; 8], &e).expect("decrypt"), big);
        // The key expansion of the extreme 168-bit keys: odd parity in every octet.
        for fill in [0u8, 0xff, 0x55, 0xaa, 0x80, 0x01] {
            let k = security::expand_fips_key(&[fill; 21]);
            for byte in k {
                assert_eq!(
                    byte.count_ones() % 2,
                    1,
                    "parity of {byte:#x} (fill {fill:#x})"
                );
            }
        }
        let keys = security::derive_fips_keys(&[0; 32], &[0xff; 32]);
        for byte in keys
            .client_to_server
            .iter()
            .chain(keys.server_to_client.iter())
        {
            assert_eq!(byte.count_ones() % 2, 1);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Sessions with the pre-connection PDU, and with FIPS
    // -----------------------------------------------------------------------------------------

    fn new_preconnect_session() -> Session {
        let mut s = flow::new_session();
        s.set_preconnection(&PreconnectionPdu::hyperv(PC_GUID, true).expect("blob"))
            .expect("fresh session");
        s
    }

    fn new_preconnect_v1_session() -> Session {
        let mut s = flow::new_session();
        s.set_preconnection(&PreconnectionPdu::V1 { id: 0xEEC6_99EB })
            .expect("fresh session");
        s
    }

    #[test]
    fn sweep_session_with_the_preconnection_pdu() {
        install();
        let packets = flow::server_packets();
        sweep_session_stream(
            "session (pre-connection PDU)",
            &packets,
            new_preconnect_session,
            "Session::feed with a pre-connection PDU (whole stream)",
            "Session::feed with a pre-connection PDU (one octet at a time = whole)",
        );
        // The PDU shifts nothing on the receive side: the same events, and the same packets
        // sent, but for the one in front.
        for new in [
            new_preconnect_session as fn() -> Session,
            new_preconnect_v1_session,
        ] {
            let with = drive_with(new, &packets.concat(), usize::MAX);
            let without = drive_with(flow::new_session, &packets.concat(), usize::MAX);
            assert_eq!(with.err, None);
            assert_eq!(with.state, without.state);
            assert_eq!(with.events, without.events);
            assert_eq!(
                with.sent[1..],
                without.sent[..],
                "the packets after the pre-connection PDU"
            );
            assert_eq!(with.sent.len(), without.sent.len() + 1);
        }
    }

    #[test]
    fn session_preconnection_is_first_and_guarded_in_every_state() {
        let pdus = [
            PreconnectionPdu::V1 { id: 7 },
            PreconnectionPdu::V2 {
                id: 0,
                pcb: String::new(),
            },
            PreconnectionPdu::hyperv(PC_GUID, true).expect("blob"),
            PreconnectionPdu::V2 {
                id: u32::MAX,
                pcb: "a".repeat(65_534),
            },
        ];
        for pdu in &pdus {
            let wire = pdu.encode().expect("encode");
            let mut s = flow::new_session();
            s.set_preconnection(pdu).expect("a fresh session takes it");
            // Twice: refused, and the queue holds what it held.
            let err = s.set_preconnection(pdu).expect_err("second time");
            assert!(
                !format!("{err} {err:?}").contains("BA1B"),
                "the blob is in an error"
            );
            assert!(
                !format!("{s:?}").contains("BA1B"),
                "the blob is in Debug output"
            );
            assert_eq!(
                s.poll_transmit().as_deref(),
                Some(&wire[..]),
                "the PDU is the first item"
            );
            let request = s.poll_transmit().expect("the Connection Request");
            assert_eq!(request[0], 0x03, "a TPKT");
            assert!(s.poll_transmit().is_none());
            // Drained: refused.
            assert!(s.set_preconnection(pdu).is_err());
            let mut s = flow::new_session();
            let _ = s.poll_transmit();
            assert!(
                s.set_preconnection(pdu).is_err(),
                "after the request was taken"
            );
            assert_eq!(s.state(), session::State::AwaitConnectionConfirm);
        }
        // After every prefix of the server stream (a whole number of packets) and in every state.
        let packets = flow::server_packets();
        for k in 0..=packets.len() {
            let mut s = new_preconnect_session();
            let _ = flow::drain(&mut s);
            for p in &packets[..k] {
                if s.feed(p).is_err() {
                    break;
                }
            }
            let state = s.state();
            let r = s.set_preconnection(&PreconnectionPdu::V1 { id: 1 });
            assert!(r.is_err(), "accepted after {k} packets");
            assert_eq!(s.state(), state, "a refused call changed the state");
        }
        // A pre-connection PDU the encoder refuses leaves the session usable.
        for bad in [
            PreconnectionPdu::V2 {
                id: 1,
                pcb: "a\0b".to_string(),
            },
            PreconnectionPdu::V2 {
                id: 1,
                pcb: "a".repeat(65_535),
            },
            PreconnectionPdu::V2 {
                id: 1,
                pcb: "\u{1f600}".repeat(32_768),
            },
        ] {
            let mut s = flow::new_session();
            let err = s.set_preconnection(&bad).expect_err("refused");
            assert!(!format!("{err} {err:?}").contains("aaaa"));
            s.set_preconnection(&PreconnectionPdu::V1 { id: 1 })
                .expect("still usable");
            assert_eq!(s.poll_transmit().expect("first")[..4], [16, 0, 0, 0]);
        }
        // Whole-stream outcome after a failure: refuses everything, including the pre-connection.
        let mut f = new_preconnect_session();
        let _ = f.feed(&[0xff; 64]);
        assert_eq!(f.state(), session::State::Failed);
        assert!(
            f.set_preconnection(&PreconnectionPdu::V1 { id: 1 })
                .is_err()
        );
    }

    #[test]
    fn sweep_session_fips() {
        install();
        let (packets, reached) = flow::fips_server_packets();
        assert!(
            reached,
            "the FIPS fixture no longer reaches Active encrypted"
        );
        let mut s = flow::new_std_session();
        s.feed(&packets.concat())
            .expect("the unmutated FIPS stream");
        assert_eq!(s.state(), session::State::Active);
        assert!(s.is_encrypted());
        let (events, sent) = flow::drain(&mut s);
        assert!(
            events.iter().any(|e| matches!(
                e,
                session::Event::EncryptionEstablished {
                    method: EncryptionMethod::Fips,
                    level: 4
                }
            )),
            "the session did not establish FIPS"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, session::Event::Pointer(_))),
            "the encrypted pointer update was not delivered"
        );
        assert_ne!(sent.len(), 0);
        sweep_session_stream(
            "session (FIPS)",
            &packets,
            flow::new_std_session,
            "Session::feed FIPS (whole stream)",
            "Session::feed FIPS (one octet at a time = whole)",
        );
    }

    /// FIPS negotiation: the method and the level must agree (MS-RDPBCGR 2.2.1.4.3); every other
    /// pairing fails the session, and the failure does not depend on how the stream is cut.
    #[test]
    fn session_fips_method_and_level_pairings() {
        install();
        let (mut connected, mut refused, mut unencodable) = (0usize, 0usize, 0usize);
        for method in [0u32, 1, 2, 8, 0x10, 0x20, u32::MAX] {
            for level in [0u32, 1, 2, 3, 4, 5, u32::MAX] {
                // The test server cannot build a Connect Response the GCC encoder refuses (a
                // method with no level, say); those pairings are not the session's to judge.
                // (IN_CASE keeps the expected panic of the test server off the console.)
                IN_CASE.with(|c| c.set(true));
                let built = catch_unwind(AssertUnwindSafe(|| {
                    let mut h = flow::fips_harness(method, level);
                    let r = h.pump();
                    (r.is_ok(), h.active())
                }));
                IN_CASE.with(|c| c.set(false));
                let Ok((ok, active)) = built else {
                    unencodable += 1;
                    continue;
                };
                let agree = (method == 0x10) == (level == 4);
                if method == 0x10 && level == 4 {
                    assert!(ok && active, "FIPS with level 4 must connect");
                } else if !agree {
                    assert!(
                        !ok || !active,
                        "method {method:#x} with level {level} connected"
                    );
                }
                if ok && active {
                    connected += 1;
                } else {
                    refused += 1;
                }
            }
        }
        println!(
            "[fips pairings] {connected} connected, {refused} refused, {unencodable} not buildable by the test server"
        );
        assert!(connected >= 2 && refused >= 5, "{connected} {refused}");
    }
}
