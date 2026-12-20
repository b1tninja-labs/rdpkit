//! Load-aware "slow case" threshold shared by the robustness harnesses (`robustness*.rs`).
//!
//! A case is slow when its wall-clock time reaches a threshold (one second unless the sweep says
//! otherwise). On a machine running dozens of other builds the wall clock measures the machine as
//! much as the code, so a case that takes 0.2 s alone can take 1.9 s and fail with no logic fault.
//!
//! The check keeps the wall-clock measurement of the case itself and scales only the threshold,
//! and only after a case has already reached it. `allowed` then times a fixed piece of CPU work
//! (the same work every call, independent of the case under test) and compares it with the
//! quickest the same work has run in this process. A machine twice as busy as it was when the
//! harness started runs the work about twice as slowly, and the threshold doubles.
//!
//! What stays caught: an algorithmic blowup is slower than any plausible load (the factor is
//! capped at [`MAX_FACTOR`]), and sleeping, spinning or quadratic work does not slow the
//! calibration, so the factor stays at one. The scale never goes below one, so the threshold
//! never gets stricter than the documented value. `HANG` (the watchdog) stays on the plain wall
//! clock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The most the threshold is scaled by, whatever the calibration measures. A blowup that only a
/// 4x threshold hides is still a finding on a quiet machine; a loaded machine slower than this
/// needs its load removed, not a looser test.
#[allow(dead_code)] // only `robustness.rs` uses it (the harness self-test)
pub const MAX_FACTOR: u32 = 4;

/// Quickest calibration run seen so far, in nanoseconds (`u64::MAX` before the first).
static QUICKEST: AtomicU64 = AtomicU64::new(u64::MAX);

/// Fixed CPU work: a dependent xorshift chain the optimiser cannot fold away.
fn work() -> Duration {
    let start = Instant::now();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..3_000_000u32 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x = std::hint::black_box(x);
    }
    std::hint::black_box(x);
    start.elapsed()
}

fn run_once() -> u64 {
    let n = u64::try_from(work().as_nanos()).unwrap_or(u64::MAX).max(1);
    QUICKEST.fetch_min(n, Ordering::Relaxed);
    n
}

/// Record the baseline: the quickest of a few runs, taken when the harness starts.
pub fn seed() {
    for _ in 0..5 {
        run_once();
    }
}

/// The load factor now: the median of three runs over the quickest run ever seen, within
/// `1..=MAX_FACTOR`.
fn factor() -> f64 {
    let mut runs = [run_once(), run_once(), run_once()];
    runs.sort_unstable();
    let quickest = QUICKEST.load(Ordering::Relaxed);
    #[allow(clippy::cast_precision_loss)]
    let f = runs[1] as f64 / quickest as f64;
    f.clamp(1.0, f64::from(MAX_FACTOR))
}

/// The threshold to apply to a case that has reached `slow`: `slow` scaled by the load now.
/// Call it only for a case that has already reached `slow`, since it costs about 0.1 s.
pub fn allowed(slow: Duration) -> Duration {
    slow.mul_f64(factor())
}
