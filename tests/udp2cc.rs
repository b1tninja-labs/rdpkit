//! Rows `rdp.udp2.congestion`: the delay-based congestion controller of `udp2cc` and its use in the
//! `udp2` endpoint.
//!
//! No specification gives an algorithm or a constant, so there is no vector: the tests drive the
//! controller over a simulated bottleneck (a fixed service rate, a propagation delay, a drop-tail
//! buffer, optional random loss from a fixed generator) and assert what the algorithm is chosen to
//! do. The simulation is self-consistency, not interoperability: no Windows peer has been seen
//! to run version 3 (`docs/notes/udp.md`).

#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use std::collections::VecDeque;

use rdpkit::udp2::{Config, Connection, Event, Packet};
use rdpkit::udp2cc::{
    ALPHA, BETA, Controller, INITIAL_WINDOW, LOSS_DENOMINATOR, LOSS_NUMERATOR, MAX_WINDOW,
    MIN_WINDOW,
};

// ---------------------------------------------------------------------------------------------
// A deterministic bottleneck
// ---------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    /// True with probability `ppm` per million.
    fn chance(&mut self, ppm: u64) -> bool {
        self.next() % 1_000_000 < ppm
    }
}

#[derive(Clone, Copy)]
struct Link {
    /// Packets the bottleneck serves per millisecond.
    cap_per_ms: u64,
    /// Round trip with an empty queue, in milliseconds.
    base_rtt_ms: u64,
    /// Packets the drop-tail buffer holds.
    buffer: usize,
    /// Random (non-congestive) loss, per million packets.
    loss_ppm: u64,
}

impl Link {
    fn bdp(&self) -> u64 {
        self.cap_per_ms * self.base_rtt_ms
    }
}

#[derive(Default)]
struct Trace {
    windows: Vec<u32>,
    queues: Vec<usize>,
    served: u64,
    random_drops: u64,
    buffer_drops: u64,
    max_queue: usize,
}

impl Trace {
    fn mean_window(&self, from_ms: usize, to_ms: usize) -> u64 {
        let s = &self.windows[from_ms..to_ms];
        s.iter().map(|&w| u64::from(w)).sum::<u64>() / s.len() as u64
    }
}

/// Run `ms` milliseconds; `change(t, &mut Link)` may alter the link at the start of millisecond `t`.
fn simulate(
    mut link: Link,
    ms: u64,
    seed: u64,
    mut change: impl FnMut(u64, &mut Link),
    mut ctl: Controller,
) -> (Trace, Controller) {
    let mut rng = Rng(seed);
    let mut tr = Trace::default();
    // the bottleneck queue holds the send time of each packet
    let mut queue: VecDeque<u64> = VecDeque::new();
    // acknowledgments in flight back: (arrival_ms, send_ms)
    let mut acks: VecDeque<(u64, u64)> = VecDeque::new();
    // loss notices: arrival_ms
    let mut notices: VecDeque<u64> = VecDeque::new();
    let mut in_flight: u32 = 0;
    for t in 0..ms {
        change(t, &mut link);
        let now_us = t * 1000;
        // acknowledgments due now
        let mut acked = 0u32;
        let mut min_rtt = u64::MAX;
        let before = in_flight;
        while acks.front().is_some_and(|&(at, _)| at <= t) {
            let (_, sent) = acks.pop_front().unwrap();
            acked += 1;
            min_rtt = min_rtt.min((t - sent).max(1) * 1000);
        }
        if acked > 0 {
            in_flight -= acked;
            ctl.on_ack(now_us, acked, before, Some(min_rtt));
        }
        // loss notices due now
        let mut lost = 0u32;
        while notices.front().is_some_and(|&at| at <= t) {
            notices.pop_front();
            lost += 1;
        }
        if lost > 0 {
            in_flight -= lost;
            ctl.on_loss(now_us, lost);
        }
        // the sender fills its window
        while ctl.can_send(in_flight) {
            in_flight += 1;
            if queue.len() >= link.buffer {
                tr.buffer_drops += 1;
                notices.push_back(t + link.base_rtt_ms + queue.len() as u64 / link.cap_per_ms);
            } else {
                queue.push_back(t);
            }
        }
        tr.max_queue = tr.max_queue.max(queue.len());
        tr.queues.push(queue.len());
        // the bottleneck serves; the acknowledgment returns after the base round trip
        for _ in 0..link.cap_per_ms {
            let Some(sent) = queue.pop_front() else { break };
            tr.served += 1;
            if rng.chance(link.loss_ppm) {
                tr.random_drops += 1;
                notices.push_back(t + link.base_rtt_ms);
            } else {
                acks.push_back((t + link.base_rtt_ms, sent));
            }
        }
        tr.windows.push(ctl.window());
    }
    (tr, ctl)
}

const NOBODY: fn(u64, &mut Link) = |_, _| {};

fn clean_link() -> Link {
    Link {
        cap_per_ms: 10,
        base_rtt_ms: 40,
        buffer: 4000,
        loss_ppm: 0,
    }
}

// ---------------------------------------------------------------------------------------------
// The controller on its own
// ---------------------------------------------------------------------------------------------

#[test]
fn the_constants_are_the_chosen_ones() {
    // docs/notes/udp.md lists these; a change must change the note and the row together
    assert_eq!(INITIAL_WINDOW, 10);
    assert_eq!(MIN_WINDOW, 2);
    assert_eq!(MAX_WINDOW, 1 << 15);
    assert_eq!((ALPHA, BETA), (2, 4));
    assert_eq!((LOSS_NUMERATOR, LOSS_DENOMINATOR), (7, 8));
    let c = Controller::new();
    assert_eq!(c.window(), INITIAL_WINDOW);
    assert!(c.in_slow_start());
    assert!(c.can_send(INITIAL_WINDOW - 1));
    assert!(!c.can_send(INITIAL_WINDOW));
    assert_eq!(c.base_rtt_us(), None);
    assert_eq!(c.pacing_rate_pps(), None);
}

#[test]
fn slow_start_doubles_per_round_and_ends_at_the_queue() {
    let (tr, c) = simulate(clean_link(), 2000, 1, NOBODY, Controller::new());
    // 10 packets per ms x 40 ms = a pipe of 400 packets: 10, 20, 40, ... passes it in six
    // doublings; the first round has no sample yet and lasts the fallback of 100 ms
    let first_big = tr.windows.iter().position(|&w| w >= 300).unwrap();
    assert!(
        (100..=100 + 6 * 45).contains(&first_big),
        "slow start reaches the pipe in the fallback round and six round trips, took {first_big} ms"
    );
    assert!(!c.in_slow_start(), "the queue ended slow start");
    assert_eq!(tr.buffer_drops, 0, "a deep buffer: nothing overflowed");
}

#[test]
fn on_a_clean_path_the_window_settles_near_the_pipe_and_the_queue_stays_small() {
    let link = clean_link();
    let (tr, _) = simulate(link, 20_000, 2, NOBODY, Controller::new());
    let bdp = link.bdp();
    let mean = tr.mean_window(10_000, 20_000);
    assert!(
        mean >= bdp && mean <= bdp + 2 * u64::from(BETA) + 4,
        "mean window {mean} for a pipe of {bdp}"
    );
    // the link is kept busy (within 5% of capacity)...
    let capacity = 20_000 * link.cap_per_ms;
    assert!(tr.served * 100 >= capacity * 90, "served {}", tr.served);
    // ...and once settled the controller's own queue stays within a few packets of its target
    // (the overshoot of slow start, one round of doubling, is before that)
    let settled = tr.queues[10_000..].iter().copied().max().unwrap() as u64;
    assert!(
        settled <= 3 * u64::from(BETA) + 2 * link.cap_per_ms, // the simulated clock ticks 1 ms = 10 packets
        "settled queue {settled} against a pipe of {bdp}"
    );
    assert!(
        (tr.max_queue as u64) < 3 * bdp,
        "slow start overshoots by under two pipes: queue {}",
        tr.max_queue
    );
}

#[test]
fn random_loss_does_not_collapse_the_rate() {
    let mut link = clean_link();
    link.loss_ppm = 10_000; // 1% that no queue explains
    let (tr, c) = simulate(link, 60_000, 3, NOBODY, Controller::new());
    let bdp = link.bdp();
    let mean = tr.mean_window(20_000, 60_000);
    assert!(
        mean * 100 >= bdp * 90,
        "mean window {mean} stays above 90% of the pipe {bdp} under 1% random loss"
    );
    assert!(
        c.losses_ignored() > 100,
        "losses no queue explains were seen and not reacted to: {}",
        c.losses_ignored()
    );
    assert!(
        tr.served * 100 >= 60_000 * link.cap_per_ms * 85,
        "the link stays busy: {}",
        tr.served
    );
}

#[test]
fn a_shrinking_pipe_shrinks_the_window() {
    let link = clean_link();
    let (tr, _) = simulate(
        link,
        30_000,
        4,
        |t, l| {
            if t == 10_000 {
                l.cap_per_ms = 4; // the pipe falls from 400 to 160 packets
            }
        },
        Controller::new(),
    );
    let before = tr.mean_window(8_000, 10_000);
    let after = tr.mean_window(25_000, 30_000);
    assert!(before >= 400, "{before}");
    assert!(
        (160..=160 + 2 * u64::from(BETA) + 4).contains(&after),
        "window {after} follows the pipe of 160"
    );
}

#[test]
fn a_growing_pipe_is_found_again() {
    let mut link = clean_link();
    link.cap_per_ms = 4;
    let (tr, _) = simulate(
        link,
        40_000,
        5,
        |t, l| {
            if t == 10_000 {
                l.cap_per_ms = 10;
            }
        },
        Controller::new(),
    );
    let after = tr.mean_window(35_000, 40_000);
    assert!(after >= 380, "additive growth reached {after} of 400");
}

#[test]
fn a_small_buffer_makes_drops_and_the_window_follows_them_down() {
    let mut link = clean_link();
    link.buffer = 50;
    let (tr, c) = simulate(link, 30_000, 6, NOBODY, Controller::new());
    assert!(tr.buffer_drops > 0);
    assert!(c.loss_reactions() > 0);
    let mean = tr.mean_window(10_000, 30_000);
    assert!(mean >= link.bdp() / 2, "still uses the path: {mean}");
    assert!(
        mean <= link.bdp() + link.buffer as u64,
        "never past pipe and buffer: {mean}"
    );
}

#[test]
fn one_reaction_per_round_trip() {
    let mut c = Controller::new();
    // an RTT of 50 ms is known and the window grows by slow start
    for i in 0..14 {
        let w = c.window();
        c.on_ack(i * 50_000, w, w, Some(50_000));
    }
    let w = c.window();
    assert!(w > 20, "{w}");
    // a queue shows (the round trip doubles): that is what lets a loss count
    let mut now = 14 * 50_000;
    for _ in 0..3 {
        now += 110_000;
        c.on_ack(now, 1, c.window(), Some(100_000));
    }
    let w = c.window();
    assert!(!c.in_slow_start());
    let base = now;
    c.on_loss(base + 1_000_000, 1);
    let reduced = c.window();
    assert!(reduced < w && reduced >= w * 7 / 8 - 1, "{w} -> {reduced}");
    for k in 1..=10 {
        c.on_loss(base + 1_000_000 + k * 1000, 3); // ten more losses within the same round trip
    }
    assert_eq!(c.window(), reduced, "ignored inside the round trip");
    assert_eq!(c.loss_reactions(), 1);
    c.on_loss(base + 1_000_000 + 150_000, 1); // after it
    assert!(c.window() < reduced);
    assert_eq!(c.loss_reactions(), 2);
    assert!(!c.in_slow_start());
}

#[test]
fn a_loss_always_gives_at_least_one_packet_but_never_below_the_minimum() {
    let mut c = Controller::new();
    // a window of 10 would be 8 by 7/8; of 3 it would be 2; of 2 stays
    c.on_loss(0, 1);
    assert_eq!(c.window(), 8);
    let mut t = 0;
    let mut last = c.window();
    for _ in 0..20 {
        t += 1_000_000;
        c.on_loss(t, 1);
        assert!(c.window() <= last && c.window() >= MIN_WINDOW);
        if last > MIN_WINDOW {
            assert!(c.window() < last, "{last} -> {}", c.window());
        }
        last = c.window();
    }
    assert_eq!(c.window(), MIN_WINDOW);
}

#[test]
fn a_blackout_falls_to_the_minimum_and_slow_start_resumes_to_half() {
    let (_, mut c) = simulate(clean_link(), 5_000, 7, NOBODY, Controller::new());
    let w = c.window();
    assert!(w > 100);
    c.on_blackout(5_000_000);
    assert_eq!(c.window(), MIN_WINDOW);
    assert!(c.in_slow_start());
    assert_eq!(c.blackouts(), 1);
    // it doubles back up while no queue shows, and stops growing by doubling at half the old window
    let mut now = 5_000_000;
    for _ in 0..40 {
        if !c.in_slow_start() {
            break;
        }
        now += 41_000;
        c.on_ack(now, c.window(), c.window(), Some(40_000));
    }
    assert!(!c.in_slow_start());
    assert_eq!(
        c.window(),
        w / 2,
        "slow start stops at the threshold, not above it"
    );
}

#[test]
fn additive_growth_is_one_packet_per_round() {
    let mut c = Controller::new();
    let mut now = 0;
    // leave slow start with a loss (nothing judged yet, so it reacts), then run clean rounds
    c.on_loss(0, 1);
    assert!(!c.in_slow_start());
    let w0 = c.window();
    // acknowledgments 100 ms apart, each ending a round (the loss started the first), window in
    // use, no queue: exactly one packet per round
    for _ in 0..20 {
        now += 100_000;
        c.on_ack(now, 1, c.window(), Some(40_000));
    }
    assert_eq!(c.window() - w0, 20, "one packet per round");
    // never more than one per round, whatever the number of acknowledgments
    let before = c.window();
    for _ in 0..1000 {
        c.on_ack(now, 50, c.window(), Some(40_000)); // the same instant: one round at most
    }
    assert!(c.window() <= before + 1);
}

#[test]
fn growth_needs_the_window_to_be_in_use() {
    let mut c = Controller::new();
    let mut now = 0;
    // acknowledgments with almost nothing in flight: the application sends little
    for _ in 0..50 {
        now += 100_000;
        c.on_ack(now, 1, 1, Some(40_000));
    }
    assert_eq!(c.window(), INITIAL_WINDOW, "idle: no growth");
    for _ in 0..3 {
        now += 100_000;
        c.on_ack(now, 8, 8, Some(40_000));
    }
    assert!(c.window() > INITIAL_WINDOW, "in use: growth");
}

#[test]
fn the_window_is_bounded_whatever_it_is_told() {
    let mut c = Controller::new();
    let mut rng = Rng(99);
    let mut now = 0u64;
    for _ in 0..50_000 {
        let r = rng.next();
        // the clock may even go backwards
        now = now.wrapping_add(r % 50_000).saturating_sub(r % 7);
        match r % 5 {
            0 => c.on_loss(now, (r >> 8) as u32 % 5),
            1 => c.on_blackout(now),
            2 => c.on_ack(now, 0, 0, None),
            3 => c.on_ack(now, (r >> 8) as u32, u32::MAX, Some(0)),
            _ => c.on_ack(now, 1000, 1000, Some(r % 3_000_000_000)),
        }
        assert!(
            (MIN_WINDOW..=MAX_WINDOW).contains(&c.window()),
            "{}",
            c.window()
        );
    }
    // extremes: the largest possible numbers must not panic or overflow
    c.on_ack(u64::MAX, u32::MAX, u32::MAX, Some(u64::MAX));
    c.on_loss(u64::MAX, u32::MAX);
    c.on_blackout(u64::MAX);
    c.on_ack(0, 1, 1, Some(1));
    assert!((MIN_WINDOW..=MAX_WINDOW).contains(&c.window()));
}

#[test]
fn the_same_trace_gives_the_same_windows() {
    let mut link = clean_link();
    link.loss_ppm = 5_000;
    link.buffer = 120;
    let a = simulate(link, 15_000, 42, NOBODY, Controller::new()).0;
    let b = simulate(link, 15_000, 42, NOBODY, Controller::new()).0;
    assert_eq!(a.windows, b.windows);
    let c = simulate(link, 15_000, 43, NOBODY, Controller::new()).0;
    assert_ne!(a.windows, c.windows, "another loss pattern, another trace");
}

#[test]
fn the_base_round_trip_forgets_after_two_epochs() {
    let mut c = Controller::new();
    c.on_ack(0, 1, 1, Some(10_000));
    assert_eq!(c.base_rtt_us(), Some(10_000));
    c.on_ack(5_000_000, 1, 1, Some(30_000));
    assert_eq!(c.base_rtt_us(), Some(10_000));
    c.on_ack(10_000_000, 1, 1, Some(30_000)); // epoch rolls: the 10 ms sample is the previous one
    assert_eq!(c.base_rtt_us(), Some(10_000));
    c.on_ack(20_000_000, 1, 1, Some(30_000)); // and now it is gone (a route change)
    assert_eq!(c.base_rtt_us(), Some(30_000));
}

// ---------------------------------------------------------------------------------------------
// In the endpoint
// ---------------------------------------------------------------------------------------------

fn cc_config() -> Config {
    let mut c = Config::new(1232);
    c.congestion_control = true;
    c
}

fn decode(wire: &[u8]) -> Packet {
    let (layout, _) = rdpkit::udp2::from_wire(wire).unwrap();
    Packet::decode(&layout).unwrap()
}

#[test]
fn off_by_default_and_on_by_choice() {
    let a = Connection::new(Config::new(1232)).unwrap();
    assert_eq!(a.congestion_window(), None);
    let a = Connection::new(cc_config()).unwrap();
    assert_eq!(a.congestion_window(), Some(INITIAL_WINDOW));
}

#[test]
fn the_endpoint_sends_no_more_than_the_window_before_any_acknowledgment() {
    let mut a = Connection::new(cc_config()).unwrap();
    for i in 0..40u8 {
        a.send(&[i; 20]).unwrap();
    }
    let mut n = 0;
    while let Some(w) = a.poll_transmit(0) {
        if decode(&w).data.is_some() {
            n += 1;
        }
    }
    assert_eq!(n, INITIAL_WINDOW, "the initial window, not the peer's 2^10");
    // without the controller the same sender sends everything
    let mut a = Connection::new(Config::new(1232)).unwrap();
    for i in 0..40u8 {
        a.send(&[i; 20]).unwrap();
    }
    let mut n = 0;
    while let Some(w) = a.poll_transmit(0) {
        if decode(&w).data.is_some() {
            n += 1;
        }
    }
    assert_eq!(n, 40);
}

#[test]
fn a_silent_peer_collapses_the_window_and_a_partial_loss_does_not() {
    // every outstanding packet times out: a blackout, the window falls to the minimum
    let mut a = Connection::new(cc_config()).unwrap();
    for i in 0..10u8 {
        a.send(&[i; 20]).unwrap();
    }
    while a.poll_transmit(0).is_some() {}
    assert_eq!(a.congestion_window(), Some(INITIAL_WINDOW));
    while a.poll_transmit(5_000_000).is_some() {}
    assert_eq!(a.congestion_window(), Some(MIN_WINDOW));
    // only the older packets time out while newer ones are still within the time-out: a loss
    let mut a = Connection::new(cc_config()).unwrap();
    for i in 0..6u8 {
        a.send(&[i; 20]).unwrap();
    }
    // two packets at 0 s, four more at 0.9 s; at 1.0 s the first two are older than the 1 s
    // time-out (nothing was acknowledged yet) and the other four are not
    assert!(a.poll_transmit(0).is_some());
    assert!(a.poll_transmit(0).is_some());
    for _ in 0..4 {
        assert!(a.poll_transmit(900_000).is_some());
    }
    let _ = a.poll_transmit(1_000_000);
    let w = a.congestion_window().unwrap();
    assert_eq!(
        w,
        INITIAL_WINDOW * LOSS_NUMERATOR / LOSS_DENOMINATOR,
        "a loss reacts by 7/8, not a collapse"
    );
}

/// Two endpoints over a link with a fixed one-way delay and loss from a generator; returns what
/// `b` delivered and a's final window.
fn transfer(loss_ppm: u64, seed: u64, count: usize) -> (Vec<Vec<u8>>, u32, u64) {
    let mut a = Connection::new(cc_config()).unwrap();
    let mut b = Connection::new(Config::new(1232)).unwrap();
    let mut rng = Rng(seed);
    for i in 0..count {
        a.send(&(i as u32).to_le_bytes()).unwrap();
    }
    let delay = 20_000u64;
    // (arrival, to_b, datagram)
    let mut wire: VecDeque<(u64, bool, Vec<u8>)> = VecDeque::new();
    let mut got = Vec::new();
    let mut now = 1_000_000u64;
    let mut max_window = 0;
    for _ in 0..200_000 {
        while wire.front().is_some_and(|f| f.0 <= now) {
            let (_, to_b, d) = wire.pop_front().unwrap();
            let end = if to_b { &mut b } else { &mut a };
            end.handle_datagram(now, &d).unwrap();
        }
        for (end, to_b) in [(&mut a, true), (&mut b, false)] {
            while let Some(d) = end.poll_transmit(now) {
                if !rng.chance(loss_ppm) {
                    wire.push_back((now + delay, to_b, d));
                }
            }
            while let Some(e) = end.poll_event() {
                if let (Event::Data(x), false) = (e, to_b) {
                    got.push(x);
                }
            }
        }
        max_window = max_window.max(a.congestion_window().unwrap());
        if got.len() == count {
            break;
        }
        now += 1_000;
    }
    (got, max_window, a.stats().resent)
}

#[test]
fn a_reliable_transfer_completes_in_order_with_the_controller_on_a_clean_path() {
    let (got, max_window, resent) = transfer(0, 1, 600);
    assert_eq!(got.len(), 600);
    for (i, d) in got.iter().enumerate() {
        assert_eq!(d, &(i as u32).to_le_bytes());
    }
    assert!(max_window > INITIAL_WINDOW, "the window grew: {max_window}");
    assert_eq!(resent, 0);
}

#[test]
fn a_reliable_transfer_completes_in_order_with_the_controller_over_loss() {
    for seed in 1..4 {
        let (got, _, resent) = transfer(30_000, seed, 400);
        assert_eq!(got.len(), 400, "seed {seed}");
        for (i, d) in got.iter().enumerate() {
            assert_eq!(d, &(i as u32).to_le_bytes(), "seed {seed}");
        }
        assert!(resent > 0, "seed {seed}: something was lost and resent");
    }
}
