//! A per-thread counting wrapper around the system allocator, for `tests/robustness.rs`.
//!
//! Every thread keeps a running balance of live bytes and the highest balance seen since the last
//! [`reset`]. A single request of [`HUGE`] bytes or more is not served: the thread records the
//! size and parks forever, so a watchdog thread can name the case and abort (an out-of-memory
//! abort would not say which input asked).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A single allocation request at or above this many bytes is treated as a forged-length bug.
pub const HUGE: usize = 1 << 30;

static HUGE_HIT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

struct Counting;

fn grow(n: usize) {
    if n >= HUGE {
        HUGE_HIT.store(n, Ordering::SeqCst);
        loop {
            std::thread::park();
        }
    }
    let n = isize::try_from(n).unwrap_or(isize::MAX);
    LIVE.with(|l| {
        let v = l.get().wrapping_add(n);
        l.set(v);
        PEAK.with(|p| {
            if v > p.get() {
                p.set(v);
            }
        });
    });
}

fn shrink(n: usize) {
    let n = isize::try_from(n).unwrap_or(isize::MAX);
    LIVE.with(|l| l.set(l.get().wrapping_sub(n)));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrink(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > layout.size() {
            grow(new_size - layout.size());
        } else {
            shrink(layout.size() - new_size);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Start a measurement on this thread: balance and peak go to zero.
pub fn reset() {
    LIVE.with(|l| l.set(0));
    PEAK.with(|p| p.set(0));
}

/// The highest number of bytes this thread held above the balance at the last [`reset`].
#[must_use]
pub fn peak() -> usize {
    usize::try_from(PEAK.with(Cell::get)).unwrap_or(0)
}

/// The size of the first refused [`HUGE`] request, or 0 if none happened.
#[must_use]
pub fn huge_request() -> usize {
    HUGE_HIT.load(Ordering::SeqCst)
}
