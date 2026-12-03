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
use rdpkit::redirect::{
    self, AutoDetectRequest, AutoDetectResponse, DeactivateAll, EnhancedServerRedirection,
    HeartbeatPdu, InitiateMultitransportRequest, InitiateMultitransportResponse,
    MultitransportChannelData, ServerRedirectionPacket,
};
use rdpkit::rfx::{self, Rlgr};
use rdpkit::share::{
    ConfirmActive, DataPdu, DemandActive, ShareControlHeader, ShareDataHeader, SharePdu,
};
use rdpkit::spnego;
use rdpkit::update::{
    self, AutoReconnectStatus, ErrorInfo, ExBitmapData, FrameAcknowledge, MonitorLayout, PlaySound,
    PointerUpdate, RefreshRect, SaveSessionInfo, SetKeyboardImeStatus, SetKeyboardIndicators,
    SuppressOutput, SurfaceCommand, SynchronizeUpdate,
};
use rdpkit::usb::{self, TsUrb, TsUrbKind, TsUrbResult, TsUrbResultKind};
use rdpkit::webauthn::{self, Value as CborValue};
use rdpkit::x224::{self, ConnectionConfirm, ConnectionRequest, NegData};

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// Largest memory one decode of an input under 64 KiB may hold at once.
const ALLOC_LIMIT: usize = 64 << 20;
/// A case slower than this is a finding.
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
}

fn install() {
    START.call_once(|| {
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
        f.note(&label, "panic", input, loc);
    }
    if took >= SLOW {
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

fn sweep_with(
    module: &'static str,
    seed_modules: &[&str],
    max_seed: usize,
    mut targets: Vec<Target>,
) {
    install();
    let seeds = {
        let mut s = Vec::new();
        for m in seed_modules {
            s.extend(self::seeds(m));
            s.extend(extra_seeds(m));
        }
        s.retain(|x| x.len() <= max_seed);
        s
    };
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
        random_cases(&all, 0x00C0_FFEE ^ module.len() as u64, 400, &mut |b, _| {
            run_case(module, t, &slot, &mut f, b, false);
        });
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
            std::thread::sleep(Duration::from_millis(1100));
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
