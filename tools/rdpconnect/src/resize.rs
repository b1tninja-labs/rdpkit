//! The debounce of the viewer's resize requests: a pure state machine fed `(time, size)` events and polled with the
//! time and whether the Display Control channel is usable, so that it is testable without a connection.
//!
//! A window being dragged produces a request per pixel; the server must see one layout once the size has been quiet
//! for [`QUIET_MS`]. A request made before the channel is open is held (there is no give-up time, unlike the script's
//! `resize` step) and sent once when the channel opens. A size equal to the last one sent on the same channel is not
//! sent again.

/// Milliseconds of quiet after the last request before a layout is sent.
pub const QUIET_MS: u64 = 300;

/// The smallest and largest desktop edge a resize request is clamped to (MS-RDPEDISP 2.2.2.2.1: 200 to 8192).
pub const RESIZE_MIN: u32 = 200;
/// See [`RESIZE_MIN`].
pub const RESIZE_MAX: u32 = 8192;

/// A window size as a desktop size the layout may carry: the width made even, then both edges clamped to
/// [`RESIZE_MIN`]..=[`RESIZE_MAX`].
#[must_use]
pub fn clamp_size(width: u32, height: u32) -> (u32, u32) {
    (
        (width & !1).clamp(RESIZE_MIN, RESIZE_MAX),
        height.clamp(RESIZE_MIN, RESIZE_MAX),
    )
}

/// See the module documentation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Debounce {
    pending: Option<(u32, u32)>,
    last_event: u64,
    sent: Option<(u32, u32)>,
    generation: u32,
}

impl Debounce {
    /// A request for `size` at `now_ms`. The latest request replaces the pending one and restarts the quiet time.
    pub fn request(&mut self, now_ms: u64, size: (u32, u32)) {
        self.pending = Some(size);
        self.last_event = now_ms;
    }

    /// Whether a request is waiting.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The size to send now, if any: a request has been quiet for [`QUIET_MS`], `ready` says the channel is open and
    /// the server limits are known, and the size differs from the last one sent on this `generation` of the channel
    /// (a changed `generation` means the channel was opened afresh, which forgets what was sent).
    pub fn poll(&mut self, now_ms: u64, ready: bool, generation: u32) -> Option<(u32, u32)> {
        if generation != self.generation {
            self.generation = generation;
            self.sent = None;
        }
        let size = self.pending?;
        if !ready || now_ms.saturating_sub(self.last_event) < QUIET_MS {
            return None;
        }
        self.pending = None;
        if self.sent == Some(size) {
            return None;
        }
        self.sent = Some(size);
        Some(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drag_burst_emits_one_layout_after_the_quiet_time() {
        let mut d = Debounce::default();
        let mut out = Vec::new();
        for (i, w) in (800..900u32).step_by(2).enumerate() {
            let t = 1000 + i as u64 * 16;
            d.request(t, (w, 600));
            out.extend(d.poll(t, true, 1));
        }
        assert!(out.is_empty(), "nothing during the drag");
        let last = 1000 + 49 * 16;
        assert_eq!(d.poll(last + QUIET_MS - 1, true, 1), None);
        assert_eq!(d.poll(last + QUIET_MS, true, 1), Some((898, 600)));
        assert_eq!(d.poll(last + QUIET_MS + 5000, true, 1), None, "only once");
        assert!(!d.pending());
    }

    #[test]
    fn a_request_before_the_channel_opens_is_held_and_sent_once() {
        let mut d = Debounce::default();
        d.request(0, (1280, 720));
        assert_eq!(d.poll(60_000, false, 0), None, "no give-up while closed");
        assert!(d.pending());
        assert_eq!(d.poll(60_001, true, 1), Some((1280, 720)));
        assert_eq!(d.poll(70_000, true, 1), None);
    }

    #[test]
    fn an_identical_repeat_is_not_sent_again_but_a_new_channel_sends_it() {
        let mut d = Debounce::default();
        d.request(0, (1024, 768));
        assert_eq!(d.poll(400, true, 1), Some((1024, 768)));
        d.request(1000, (1024, 768));
        assert_eq!(d.poll(1400, true, 1), None);
        d.request(2000, (1100, 768));
        assert_eq!(d.poll(2400, true, 1), Some((1100, 768)));
        d.request(3000, (1100, 768));
        assert_eq!(d.poll(3400, true, 2), Some((1100, 768)), "channel reopened");
    }

    #[test]
    fn the_latest_request_wins_and_restarts_the_quiet_time() {
        let mut d = Debounce::default();
        d.request(0, (800, 600));
        d.request(250, (900, 700));
        assert_eq!(d.poll(300, true, 1), None);
        assert_eq!(d.poll(550, true, 1), Some((900, 700)));
    }
}
