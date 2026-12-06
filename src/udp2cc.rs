//! A congestion controller for the RDP-UDP2 sender ([`crate::udp2`]), sans-I/O and deterministic.
//!
//! **What the specification gives.** MS-RDPEUDP2 3.1.1.2.1 says the layers above the sender window
//! "SHOULD include" a Congestion Controller "for inferring the runtime network conditions", and
//! MS-RDPEUDP 1.7 says version 3 "improves performance on networks with inherent loss by using a
//! delay-based rate control algorithm". Neither names an algorithm, a constant or a message. The
//! only rules for the older protocol that carry over in spirit are those of MS-RDPEUDP 3.1.1.8:
//! the sender MUST implement some form of congestion control, a `NewReno` variant is acceptable, and
//! it reacts to a loss **once per round-trip time** even when several losses fall in that time.
//!
//! **What this is.** Every number below is a *chosen reading* (see `docs/notes/udp.md`, "Congestion
//! control for RDP-UDP2"), none is read from a peer: a window in packets, grown and shrunk by the
//! queueing delay the acknowledgments reveal.
//!
//! * The base round-trip time is the smallest sample of the last one to two
//!   [`BASE_RTT_EPOCH_US`]. The queue the sender itself has built is estimated as
//!   `window x (latest_rtt - base) / latest_rtt` packets, from the latest sample of the round (a
//!   Vegas-style estimate; no specification stands behind it; the smallest sample of a round was
//!   tried first and hides a queue that formed during the round).
//! * Once per round (the last round's round-trip time) the estimate is compared: below [`ALPHA`]
//!   packets of queue the window grows by one; above [`BETA`] it falls to what the pipe holds
//!   plus [`ALPHA`], by at most half in one round. In slow start it
//!   doubles per round until the queue estimate passes [`GAMMA`], then it is set to what the pipe
//!   held plus [`ALPHA`].
//! * A loss reacts once per round-trip, by the factor [`LOSS_NUMERATOR`]/[`LOSS_DENOMINATOR`], not
//!   by half, and only when the queue estimate is at least [`BETA`] packets: this is the "network
//!   with inherent loss" reading, a loss that no queue explains does not collapse the rate (a
//!   first version that reacted to every loss held 25 packets of a 400 packet pipe under 1%
//!   random loss). A blackout (every outstanding packet lost by time-out) falls to
//!   [`MIN_WINDOW`] and restarts slow start below half the old window.
//! * Growth needs the window to be in use: a round in which fewer than [`UTILISATION_NUM`] /
//!   [`UTILISATION_DEN`] of the window was ever in flight does not grow it.
//!
//! The controller holds no clock (the caller supplies microseconds, any monotonic scale; a clock
//! that goes backwards is treated as standing still), no random source and no I/O. The same calls
//! always give the same window.

/// The window before any acknowledgment, in packets (chosen reading: the same ten as the RDP-UDP
/// 1/2 machine in `udp`, also unread in any text).
pub const INITIAL_WINDOW: u32 = 10;
/// The smallest window, in packets (chosen reading; as in `udp`).
pub const MIN_WINDOW: u32 = 2;
/// The largest window, in packets: 2^15, the largest receive window a peer can announce
/// ([`crate::udp2::MAX_LOG_WINDOW`] is 15; 2.2.1.1).
pub const MAX_WINDOW: u32 = 1 << 15;
/// Grow when the estimated own queue is below this many packets (chosen reading).
pub const ALPHA: u32 = 2;
/// Shrink when the estimated own queue is above this many packets (chosen reading).
pub const BETA: u32 = 4;
/// Leave slow start when the estimated own queue passes this many packets (chosen reading).
pub const GAMMA: u32 = 1;
/// A loss multiplies the window by this over [`LOSS_DENOMINATOR`] (chosen reading: 7/8).
pub const LOSS_NUMERATOR: u32 = 7;
/// See [`LOSS_NUMERATOR`].
pub const LOSS_DENOMINATOR: u32 = 8;
/// A base round-trip time sample is kept for between one and two of these (chosen reading: 10 s).
pub const BASE_RTT_EPOCH_US: u64 = 10_000_000;
/// The length of a round before the first sample, in microseconds (chosen reading: 100 ms).
pub const FALLBACK_RTT_US: u64 = 100_000;
/// No round is shorter than this, in microseconds (chosen reading: 1 ms).
pub const MIN_ROUND_US: u64 = 1_000;
/// A round only grows the window if this fraction of it was in flight at some time...
pub const UTILISATION_NUM: u32 = 3;
/// ... see [`UTILISATION_NUM`] (chosen reading: three quarters).
pub const UTILISATION_DEN: u32 = 4;

/// The controller. See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    window: u32,
    ssthresh: u32,
    slow_start: bool,
    now_us: u64,
    // base round-trip time, two epochs
    base_cur: Option<u64>,
    base_prev: Option<u64>,
    epoch_start_us: u64,
    // the round
    round_start_us: Option<u64>,
    round_last_rtt: Option<u64>,
    round_full: bool,
    last_round_rtt: Option<u64>,
    // once-per-RTT loss reaction
    recover_until_us: u64,
    // counters, for the caller's statistics
    loss_reactions: u64,
    losses_ignored: u64,
    blackouts: u64,
    /// the queue estimate of the last judged round, in thousandths of a packet
    queued_milli: Option<u128>,
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}

impl Controller {
    /// A controller at [`INITIAL_WINDOW`], in slow start.
    #[must_use]
    pub fn new() -> Self {
        Self {
            window: INITIAL_WINDOW,
            ssthresh: MAX_WINDOW,
            slow_start: true,
            now_us: 0,
            base_cur: None,
            base_prev: None,
            epoch_start_us: 0,
            round_start_us: None,
            round_last_rtt: None,
            round_full: false,
            last_round_rtt: None,
            recover_until_us: 0,
            loss_reactions: 0,
            losses_ignored: 0,
            blackouts: 0,
            queued_milli: None,
        }
    }

    /// The window in packets: the most that may be in flight (Pending) at once.
    #[must_use]
    pub fn window(&self) -> u32 {
        self.window
    }

    /// Whether another packet may be sent with `in_flight` already outstanding.
    #[must_use]
    pub fn can_send(&self, in_flight: u32) -> bool {
        in_flight < self.window
    }

    /// Whether the controller is in slow start.
    #[must_use]
    pub fn in_slow_start(&self) -> bool {
        self.slow_start
    }

    /// The base round-trip time (smallest recent sample), if any.
    #[must_use]
    pub fn base_rtt_us(&self) -> Option<u64> {
        match (self.base_cur, self.base_prev) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Loss reactions taken (a loss inside the recovery round-trip is not one).
    #[must_use]
    pub fn loss_reactions(&self) -> u64 {
        self.loss_reactions
    }

    /// Losses that were not reacted to because no queue explained them (see [`Controller::on_loss`]).
    #[must_use]
    pub fn losses_ignored(&self) -> u64 {
        self.losses_ignored
    }

    /// Blackouts taken.
    #[must_use]
    pub fn blackouts(&self) -> u64 {
        self.blackouts
    }

    /// A packet rate that spreads the window over one round-trip: packets per second. `None`
    /// before a round-trip sample exists. For a caller that paces; the endpoint does not.
    #[must_use]
    pub fn pacing_rate_pps(&self) -> Option<u64> {
        let rtt = self.last_round_rtt.or_else(|| self.base_rtt_us())?;
        Some(u64::from(self.window).saturating_mul(1_000_000) / rtt.max(1))
    }

    fn step_clock(&mut self, now_us: u64) -> u64 {
        if now_us > self.now_us {
            self.now_us = now_us;
        }
        self.now_us
    }

    fn note_base(&mut self, now: u64, rtt: u64) {
        if now.saturating_sub(self.epoch_start_us) >= BASE_RTT_EPOCH_US {
            self.base_prev = self.base_cur;
            self.base_cur = None;
            self.epoch_start_us = now;
        }
        self.base_cur = Some(self.base_cur.map_or(rtt, |b| b.min(rtt)));
    }

    /// Acknowledgments arrived: `acked` packets left the in-flight set (zero is allowed),
    /// `in_flight` is how many were outstanding before they did, and `rtt_us` is a round-trip
    /// sample if the acknowledgment carried one (3.1.5.6 and 3.1.5.7 give the receiver's delay;
    /// the caller subtracts it).
    pub fn on_ack(&mut self, now_us: u64, acked: u32, in_flight: u32, rtt_us: Option<u64>) {
        let now = self.step_clock(now_us);
        if let Some(r) = rtt_us {
            let r = r.max(1);
            self.note_base(now, r);
            self.round_last_rtt = Some(r);
        }
        if acked > 0
            && u64::from(in_flight) * u64::from(UTILISATION_DEN)
                >= u64::from(self.window) * u64::from(UTILISATION_NUM)
        {
            self.round_full = true;
        }
        let start = *self.round_start_us.get_or_insert(now);
        let len = self
            .last_round_rtt
            .unwrap_or(FALLBACK_RTT_US)
            .max(MIN_ROUND_US);
        if now.saturating_sub(start) >= len {
            self.end_round(now);
        }
    }

    fn end_round(&mut self, now: u64) {
        let Some(rtt) = self.round_last_rtt else {
            // no sample this round: nothing to judge, wait another round
            self.round_start_us = Some(now);
            return;
        };
        let base = self.base_rtt_us().unwrap_or(rtt).min(rtt);
        let full = self.round_full;
        self.last_round_rtt = Some(rtt);
        self.round_start_us = Some(now);
        self.round_last_rtt = None;
        self.round_full = false;
        // queue estimate in thousandths of a packet
        let queued_milli =
            u128::from(self.window) * 1000 * u128::from(rtt - base) / u128::from(rtt.max(1));
        self.queued_milli = Some(queued_milli);
        if self.slow_start {
            if queued_milli > u128::from(GAMMA) * 1000 || self.window >= self.ssthresh {
                // what the pipe held, plus the queue this controller tolerates
                let pipe = u128::from(self.window) * u128::from(base) / u128::from(rtt.max(1));
                #[allow(clippy::cast_possible_truncation)] // bounded by the window
                let w = (pipe as u32).saturating_add(ALPHA);
                self.window = w.clamp(MIN_WINDOW, self.window.max(MIN_WINDOW));
                self.slow_start = false;
            } else if full {
                self.window = self
                    .window
                    .saturating_mul(2)
                    .min(self.ssthresh)
                    .min(MAX_WINDOW);
            }
            return;
        }
        if queued_milli < u128::from(ALPHA) * 1000 {
            if full {
                self.window = (self.window + 1).min(MAX_WINDOW);
            }
        } else if queued_milli > u128::from(BETA) * 1000 {
            // back to what the pipe holds plus ALPHA, by at most half in one round
            let pipe = u128::from(self.window) * u128::from(base) / u128::from(rtt.max(1));
            #[allow(clippy::cast_possible_truncation)] // bounded by the window
            let target = (pipe as u32).saturating_add(ALPHA);
            self.window = target
                .max(self.window / 2)
                .min(self.window.saturating_sub(1))
                .max(MIN_WINDOW);
        }
    }

    /// `lost` packets were declared lost (3.1.1.2.3). When the last judged round estimated a queue
    /// of at least [`BETA`] packets, the first loss of a round-trip multiplies the window by
    /// [`LOSS_NUMERATOR`]/[`LOSS_DENOMINATOR`] and ends slow start; further losses before one
    /// round-trip time has passed are ignored (MS-RDPEUDP 3.1.1.8, last paragraph, read to apply
    /// here). A loss with less queue than that behind it is the "inherent loss" of MS-RDPEUDP 1.7,
    /// read as: delay is the signal, a loss alone is not, so it is counted
    /// ([`Controller::losses_ignored`]) and the window is left alone. Before any round has been
    /// judged a loss always reacts.
    pub fn on_loss(&mut self, now_us: u64, lost: u32) {
        let now = self.step_clock(now_us);
        if lost == 0 || now < self.recover_until_us {
            return;
        }
        if self
            .queued_milli
            .is_some_and(|q| q < u128::from(BETA) * 1000)
        {
            self.losses_ignored += 1;
            return;
        }
        // the window is at most 2^15, so the product fits
        let reduced = self.window * LOSS_NUMERATOR / LOSS_DENOMINATOR;
        self.window = reduced.max(MIN_WINDOW);
        self.ssthresh = self.window;
        self.slow_start = false;
        self.loss_reactions += 1;
        self.recover_until_us = now.saturating_add(self.round_len());
        // the round in progress measured the old window
        self.round_start_us = Some(now);
        self.round_last_rtt = None;
        self.round_full = false;
    }

    /// Every outstanding packet was lost by time-out: nothing came back for a whole loss
    /// time-out. The window falls to [`MIN_WINDOW`], slow start restarts, and the threshold is
    /// half the old window.
    pub fn on_blackout(&mut self, now_us: u64) {
        let now = self.step_clock(now_us);
        self.ssthresh = (self.window / 2).max(MIN_WINDOW);
        self.window = MIN_WINDOW;
        self.slow_start = true;
        self.blackouts += 1;
        self.recover_until_us = now.saturating_add(self.round_len());
        self.round_start_us = Some(now);
        self.round_last_rtt = None;
        self.round_full = false;
    }

    fn round_len(&self) -> u64 {
        self.last_round_rtt
            .or_else(|| self.base_rtt_us())
            .unwrap_or(FALLBACK_RTT_US)
            .max(MIN_ROUND_US)
    }
}
